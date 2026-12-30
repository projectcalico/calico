// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fv_test

import (
	"context"
	"regexp"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/containers"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/tcpdump"
	"github.com/projectcalico/calico/felix/fv/workload"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	client "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

var _ = describeBPFDSRVXLANModeTests()

func describeBPFDSRVXLANModeTests() bool {
	if !BPFMode() {
		return true
	}
	const nodePort = 30333
	desc := "_BPF_ _BPF-SAFE_ BPF DSR external service VXLAN mode"
	return infrastructure.DatastoreDescribe(desc, []apiconfig.DatastoreType{apiconfig.Kubernetes}, func(getInfra infrastructure.InfraFactory) {
		var (
			infra          infrastructure.DatastoreInfra
			tc             infrastructure.TopologyContainers
			calicoClient   client.Interface
			externalClient *containers.Container
			tunneled       *tcpdump.TCPDump
			direct         *tcpdump.TCPDump
		)

		// start opens a flow from the external client via node 1 to a backend on node 0.
		start := func(mode api.BPFExternalServiceVXLANMode, protocol string) *PersistentConnection {
			opts := infrastructure.DefaultTopologyOptions()
			opts.IPIPMode = api.IPIPModeNever
			opts.ExtraEnvVars["FELIX_BPFLogLevel"] = "Debug"
			// Connect-time load balancing would also apply to the external client.
			opts.ExtraEnvVars["FELIX_BPFConnectTimeLoadBalancing"] = string(api.BPFConnectTimeLBDisabled)
			opts.ExtraEnvVars["FELIX_BPFHostNetworkedNATWithoutCTLB"] = string(api.BPFHostNetworkedNATEnabled)
			opts.ExtraEnvVars["FELIX_BPFExternalServiceMode"] = "dsr"
			opts.ExtraEnvVars["FELIX_BPFExternalServiceVXLANMode"] = string(mode)
			infra = getInfra()
			tc, calicoClient = infrastructure.StartNNodeTopology(2, opts, infra)

			infrastructure.AssignIP("w0", "10.65.0.2", tc.Felixes[0].Hostname, calicoClient)
			w0 := workload.Run(tc.Felixes[0], "w0", "default", "10.65.0.2", "8055", protocol)
			w0.ConfigureInInfra(infra)
			externalClient = infrastructure.RunExtClient(infra, "ext-client")

			svc := k8sService("dsr-svc", "10.101.0.10", w0, 80, 8055, nodePort, protocol)
			k8sClient := infra.(*infrastructure.K8sDatastoreInfra).K8sClient
			_, err := k8sClient.CoreV1().Services(svc.Namespace).Create(context.Background(), svc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(checkSvcEndpoints(k8sClient, svc), "10s").Should(Equal(1))

			ensureAllNodesBPFProgramsAttached(tc.Felixes)
			cc := &Checker{Protocol: protocol}
			cc.ExpectSome(externalClient, TargetIP(tc.Felixes[1].IP), nodePort)
			cc.CheckConnectivity()

			forwarded := regexp.MustCompile(regexp.QuoteMeta(externalClient.IP) + `\.\d+ > ` + regexp.QuoteMeta(tc.Felixes[1].IP) + `\.30333: `)
			tunneled = tc.Felixes[0].AttachTCPDump("eth0")
			tunneled.AddMatcher("pkt", forwarded)
			tunneled.Start(infra, "udp", "port", "4789")
			direct = tc.Felixes[0].AttachTCPDump("eth0")
			direct.AddMatcher("pkt", forwarded)
			direct.Start(infra, "dst", "port", "30333")

			pc := &PersistentConnection{
				Runtime:             externalClient,
				RuntimeName:         externalClient.Name,
				IP:                  tc.Felixes[1].IP,
				Port:                nodePort,
				Protocol:            protocol,
				MonitorConnectivity: true,
				Timeout:             60 * time.Second,
			}
			Expect(pc.Start()).NotTo(HaveOccurred())
			return pc
		}

		// expectOnly checks that the flow is alive and all of its packets take one path.
		expectOnly := func(pc *PersistentConnection, used, unused *tcpdump.TCPDump) {
			GinkgoHelper()
			// Let packets that already left get through.
			time.Sleep(time.Second)
			usedBefore, unusedBefore, pongs := used.MatchCount("pkt"), unused.MatchCount("pkt"), pc.PongCount()
			Eventually(pc.PongCount, "10s", "300ms").Should(BeNumerically(">", pongs+3), "flow is stuck")
			Expect(used.MatchCount("pkt")).To(BeNumerically(">", usedBefore))
			Expect(unused.MatchCount("pkt")).To(Equal(unusedBefore))
		}

		for _, protocol := range []string{"tcp", "udp"} {
			It("should tunnel all "+protocol+" packets with Always", func() {
				pc := start(api.BPFExternalServiceVXLANModeAlways, protocol)
				defer pc.Stop()
				time.Sleep(3 * time.Second)
				expectOnly(pc, tunneled, direct)
				Expect(direct.MatchCount("pkt")).To(BeZero())
			})

			It("should tunnel only the start of a "+protocol+" flow within a subnet with CrossSubnet", func() {
				pc := start(api.BPFExternalServiceVXLANModeCrossSubnet, protocol)
				defer pc.Stop()
				Eventually(tunneled.MatchCountFn("pkt"), "10s", "100ms").Should(BeNumerically(">", 0))
				Eventually(direct.MatchCountFn("pkt"), "10s", "300ms").Should(BeNumerically(">", 0))
				expectOnly(pc, direct, tunneled)

				By("Shrinking the subnet so that the nodes no longer share it")
				node, err := calicoClient.Nodes().Get(context.Background(), tc.Felixes[1].Hostname, options.GetOptions{})
				Expect(err).NotTo(HaveOccurred())
				node.Spec.BGP.IPv4Address = tc.Felixes[1].IP + "/32"
				before := tunneled.MatchCount("pkt")
				_, err = calicoClient.Nodes().Update(context.Background(), node, options.SetOptions{})
				Expect(err).NotTo(HaveOccurred())
				Eventually(tunneled.MatchCountFn("pkt"), "10s", "300ms").Should(BeNumerically(">", before))
				expectOnly(pc, tunneled, direct)
			})
		}
	})
}
