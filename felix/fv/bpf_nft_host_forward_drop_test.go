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
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	"github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/workload"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	client "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
)

// The host's iptables FORWARD policy is DROP, as Docker and the CIS guides set it. In nftables mode
// Felix's own accepts are in a different base chain, which can't override that drop.
var _ = infrastructure.DatastoreDescribe("_BPF-SAFE_ BPF in nftables mode with an iptables FORWARD DROP policy", []apiconfig.DatastoreType{apiconfig.EtcdV3}, func(getInfra infrastructure.InfraFactory) {
	var (
		infra  infrastructure.DatastoreInfra
		tc     infrastructure.TopologyContainers
		client client.Interface
		w      [2]*workload.Workload
		cc     *connectivity.Checker
	)

	ourRules := func(f *infrastructure.Felix, chain string) func() []string {
		return func() []string {
			out, err := f.ExecOutput("iptables-nft", "-w", "5", "-S", chain)
			Expect(err).NotTo(HaveOccurred())
			var ours []string
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, "calico-host-accept:") {
					ours = append(ours, l)
				}
			}
			return ours
		}
	}

	BeforeEach(func() {
		if !BPFMode() || !NFTMode() {
			Skip("Only BPF in nftables mode puts its accepts outside the host's iptables chains.")
		}
		infra = getInfra()
		opts := infrastructure.DefaultTopologyOptions()
		opts.IPIPMode = api.IPIPModeNever
		tc, client = infrastructure.StartNNodeTopology(2, opts, infra)
		infra.AddDefaultAllow()

		for ii := range w {
			w[ii] = workload.Run(tc.Felixes[ii], fmt.Sprintf("w%d", ii), "default",
				fmt.Sprintf("10.65.%d.2", ii), "8055", "tcp")
			w[ii].ConfigureInInfra(infra)
		}
		ensureAllNodesBPFProgramsAttached(tc.Felixes)

		for _, f := range tc.Felixes {
			f.Exec("iptables-nft", "-w", "5", "-P", "FORWARD", "DROP")
		}
		cc = &connectivity.Checker{}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			for _, f := range tc.Felixes {
				f.Exec("iptables-nft-save", "-t", "filter")
				logNFTDiags(f)
			}
		}
	})

	It("forwards workload traffic between the nodes", func() {
		for _, f := range tc.Felixes {
			Eventually(ourRules(f, "FORWARD"), "30s", "1s").ShouldNot(BeEmpty())
		}
		cc.ExpectSome(w[0], w[1])
		cc.ExpectSome(w[1], w[0])
		cc.CheckConnectivity()
	})

	It("doesn't duplicate its rules across a restart", func() {
		f := tc.Felixes[0]
		Eventually(ourRules(f, "FORWARD"), "30s", "1s").ShouldNot(BeEmpty())
		before := ourRules(f, "FORWARD")()
		f.Restart()
		ensureAllNodesBPFProgramsAttached(tc.Felixes)
		Consistently(ourRules(f, "FORWARD"), "10s", "1s").Should(ConsistOf(before))

		cc.ExpectSome(w[1], w[0])
		cc.CheckConnectivity()
	})

	It("removes its rules when BPF is disabled", func() {
		f := tc.Felixes[0]
		Eventually(ourRules(f, "FORWARD"), "30s", "1s").ShouldNot(BeEmpty())
		disabled := false
		infrastructure.UpdateFelixConfiguration(client, func(fc *api.FelixConfiguration) {
			fc.Spec.BPFEnabled = &disabled
		})
		Eventually(ourRules(f, "FORWARD"), "60s", "1s").Should(BeEmpty())
		Eventually(ourRules(f, "INPUT"), "10s", "1s").Should(BeEmpty())
	})
})
