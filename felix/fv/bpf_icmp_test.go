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
	"fmt"
	"regexp"
	"strconv"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"

	"github.com/projectcalico/calico/felix/bpf/nat"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/tcpdump"
	"github.com/projectcalico/calico/felix/fv/workload"
)

func bpfICMPTests(bt *bpfTestContext) {
	Context("with icmp blocked from workloads, external client", func() {
		var (
			tgtPort     int
			tgtWorkload *workload.Workload
		)

		BeforeEach(func() {
			icmp := numorstring.ProtocolFromString("icmp")
			if bt.testOpts.ipv6 {
				icmp = numorstring.ProtocolFromString("icmpv6")
			}
			bt.pol.Spec.Ingress = []api.Rule{
				{Action: "Allow", Source: api.EntityRule{Nets: []string{bt.anyNet()}}},
			}
			bt.pol.Spec.Egress = []api.Rule{
				{Action: "Allow", Source: api.EntityRule{Nets: []string{bt.anyNet()}}},
				{Action: "Deny", Protocol: &icmp},
			}
			bt.pol = bt.updatePolicy(bt.pol)
		})

		JustBeforeEach(func() {
			bt.createService(k8sService("test-service", bt.clusterIP,
				tgtWorkload, 80, tgtPort, int32(bt.npPort), bt.testOpts.protocol), 1)

			// Sync with all felixes because some fwd tests with "none"
			// connectivity need this to be set on all sides as they will not
			// retry when there is no connectivity.
			Eventually(func() bool {
				for _, flx := range bt.tc.Felixes {
					m, be, _ := dumpNATMapsAny(bt.ipFamily(), flx)
					v, ok := m[bt.natFrontendKey(bt.containerIP(flx.Container), bt.npPort)]
					if !ok || v.Count() == 0 {
						return false
					}
					if _, ok := be[nat.NewNATBackendKey(v.ID(), 0)]; !ok {
						return false
					}
				}
				return true
			}, 5*time.Second).Should(BeTrue())

			// Sync with policy. The workload-to-workload port unreachable
			// tests send a single probe from w[1][1] that is never retried,
			// so prove its cross-node path works first.
			bt.cc.ExpectSome(bt.w[1][0], bt.w[0][0])
			bt.cc.ExpectSome(bt.w[1][1], bt.w[0][0])
			bt.cc.CheckConnectivity()
		})

		// expectICMP checks that src gets no connection to dst:dstPort and
		// that dump sees an ICMP error matching matcher.
		expectICMP := func(dump *tcpdump.TCPDump, matcher string, capturePort int,
			src ConnectionSource, dst ConnectionTarget, dstPort uint16,
		) {
			dump.SetLogEnabled(true)
			dump.AddMatcher("ICMP", regexp.MustCompile(matcher))
			dump.Start(bt.infra, bt.testOpts.protocol, "port", strconv.Itoa(capturePort), "or", bt.tcpdumpICMPFilter())

			bt.cc.ExpectNone(src, dst, dstPort)
			bt.cc.CheckConnectivity()
			Eventually(func() int { return dump.MatchCount("ICMP") }, 10*time.Second, 200*time.Millisecond).
				Should(BeNumerically(">", 0), matcher)
		}

		Describe("with dead workload", func() {
			if bt.testOpts.connTimeEnabled {
				// FIXME externalClient also does conntime balancing
				return
			}

			BeforeEach(func() {
				bt.deadWorkload.ConfigureInInfra(bt.infra)
				tgtPort = 8057
				tgtWorkload = bt.deadWorkload
			})

			It("should get host unreachable from nodeport via node1->node0 fwd", func() {
				err := bt.tc.Felixes[0].ExecMayFail("ip", "route", "add", "unreachable", bt.deadWorkload.IP)
				Expect(err).NotTo(HaveOccurred())

				node1, client := bt.felixIP(1), bt.containerIP(bt.externalClient)
				matcher := fmt.Sprintf("IP %s > %s: ICMP host %s unreachable", node1, client, node1)
				if bt.testOpts.ipv6 {
					matcher = fmt.Sprintf("IP6 %s > %s: ICMP6, destination unreachable, unreachable route %s",
						node1, client, node1)
				}
				expectICMP(bt.externalClient.AttachTCPDump("any"), matcher, int(bt.npPort),
					bt.externalClient, TargetIP(node1), bt.npPort)
			})
		})

		Describe("with wrong target port", func() {
			// TCP would send RST instead of ICMP, it is enough to test one way of
			// triggering the ICMP message
			if bt.testOpts.protocol != "udp" {
				return
			}

			BeforeEach(func() {
				tgtPort = 0xdead
				tgtWorkload = bt.w[0][0]
			})

			// The external client does its own connect-time balancing.
			if !bt.testOpts.connTimeEnabled {
				It("should get port unreachable via node1->node0 fwd", func() {
					node1, client := bt.felixIP(1), bt.containerIP(bt.externalClient)
					expectICMP(bt.externalClient.AttachTCPDump("any"),
						bt.tcpdumpUDPPortUnreachableRe(node1, client, node1, int(bt.npPort)), int(bt.npPort),
						bt.externalClient, TargetIP(node1), bt.npPort)
				})
			}

			It("should get port unreachable workload to workload", func() {
				expectICMP(bt.w[1][1].AttachTCPDump(),
					bt.tcpdumpUDPPortUnreachableRe(tgtWorkload.IP, bt.w[1][1].IP, tgtWorkload.IP, tgtPort), tgtPort,
					bt.w[1][1], TargetIP(tgtWorkload.IP), uint16(tgtPort))
			})

			It("should get port unreachable workload to workload through NP", func() {
				// With CTLB the client connects straight to the backend, so the
				// ICMP error quotes the backend; without it, the nodeport.
				matcher := bt.tcpdumpUDPPortUnreachableRe(tgtWorkload.IP, bt.w[1][1].IP, bt.felixIP(1), int(bt.npPort))
				capturePort := int(bt.npPort)
				if bt.testOpts.connTimeEnabled {
					matcher = bt.tcpdumpUDPPortUnreachableRe(tgtWorkload.IP, bt.w[1][1].IP, bt.w[0][0].IP, tgtPort)
					capturePort = tgtPort
				}
				expectICMP(bt.w[1][1].AttachTCPDump(), matcher, capturePort,
					bt.w[1][1], TargetIP(bt.felixIP(1)), bt.npPort)
			})
		})
	})
}
