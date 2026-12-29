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
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	"github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/workload"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	clientv3 "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

// A node that does not run BPF accepts an inner frame only when it is
// addressed to its VXLAN device, so pods on a BPF node must send the VTEP MACs.
// IPv4 only: a BPF node sends IPv6 to the IPv4 VTEP MAC, which a node without BPF drops.
var _ = infrastructure.DatastoreDescribe("_BPF_ _BPF-SAFE_ VXLAN between a BPF node and a node without BPF",
	[]apiconfig.DatastoreType{apiconfig.Kubernetes}, func(getInfra infrastructure.InfraFactory) {
		var (
			infra infrastructure.DatastoreInfra
			tc    infrastructure.TopologyContainers
			w     [2]*workload.Workload
			cc    *connectivity.Checker
		)

		BeforeEach(func() {
			if !BPFMode() {
				Skip("Needs the BPF programs built for BPF mode.")
			}
			infra = getInfra()

			opts := createVXLANBaseTopologyOptions(api.VXLANModeAlways, false, "CalicoIPAM", false)
			opts.TestManagesBPF = true
			var client clientv3.Interface
			tc, client = infrastructure.StartNNodeTopology(2, opts, infra)
			assignTunnelAddresses(infra, tc, client)
			infra.AddDefaultAllow()

			for i := range w {
				wIP := fmt.Sprintf("10.65.%d.2", i)
				wName := fmt.Sprintf("w%d", i)
				infrastructure.AssignIP(wName, wIP, tc.Felixes[i].Hostname, client)
				w[i] = workload.Run(tc.Felixes[i], wName, "default", wIP, "8055", "tcp")
				w[i].ConfigureInInfra(infra)
			}

			By("Enabling BPF on the first node only")
			bpfEnabled := true
			fc := api.NewFelixConfiguration()
			fc.Name = "node." + tc.Felixes[0].Hostname
			fc.Spec.BPFEnabled = &bpfEnabled
			_, err := client.FelixConfigurations().Create(context.Background(), fc, options.SetOptions{})
			Expect(err).NotTo(HaveOccurred())
			ensureBPFProgramsAttached(tc.Felixes[0])
			ensureRoutesProgrammed(tc.Felixes)

			cc = &connectivity.Checker{}
		})

		It("should have pod connectivity in both directions", func() {
			cc.ExpectSome(w[0], w[1])
			cc.ExpectSome(w[1], w[0])
			cc.CheckConnectivity()
		})

		// A host sends from its tunnel address, which has a route of its own.
		It("should let a host without BPF reach pods on the BPF node", func() {
			cc.ExpectSome(tc.Felixes[1], w[0])
			cc.CheckConnectivity()
		})

		It("should resolve the remote node IP on the VXLAN device of the BPF node", func() {
			Eventually(func() string {
				out, _ := tc.Felixes[0].ExecOutput("ip", "neigh", "show", "dev", "vxlan.calico")
				return out
			}, "10s", "200ms").Should(ContainSubstring(tc.Felixes[1].IP + " lladdr"))
		})
	})
