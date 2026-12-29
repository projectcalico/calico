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
var _ = infrastructure.DatastoreDescribe("_BPF_ _BPF-SAFE_ BPF in nftables mode with an iptables FORWARD DROP policy", []apiconfig.DatastoreType{apiconfig.EtcdV3}, func(getInfra infrastructure.InfraFactory) {
	var (
		infra  infrastructure.DatastoreInfra
		tc     infrastructure.TopologyContainers
		client client.Interface
		w      [2]*workload.Workload
		hostW  [2]*workload.Workload
		cc     *connectivity.Checker
	)

	ourRules := func(f *infrastructure.Felix, chain string) func() []string {
		return func() []string {
			out, err := f.ExecOutput("iptables-nft", "-w", "5", "-S", chain)
			Expect(err).NotTo(HaveOccurred())
			var ours []string
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, `"cali:`) {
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
		// Traffic leaving the pool is masqueraded on the host, so it goes through FORWARD.
		opts.NATOutgoingEnabled = true
		opts.ExtraEnvVars["FELIX_NFTABLESREFRESHINTERVAL"] = "10"
		// The policy is set before Felix starts, as Docker or a hardening guide would have.
		opts.DelayFelixStart = true
		tc, client = infrastructure.StartNNodeTopology(2, opts, infra)
		for _, f := range tc.Felixes {
			f.Exec("iptables-nft", "-w", "5", "-P", "FORWARD", "DROP")
			f.TriggerDelayedStart()
		}
		infra.AddDefaultAllow()

		for ii := range w {
			name, ip := fmt.Sprintf("w%d", ii), fmt.Sprintf("10.65.%d.2", ii)
			infrastructure.AssignIP(name, ip, tc.Felixes[ii].Hostname, client)
			w[ii] = workload.Run(tc.Felixes[ii], name, "default", ip, "8055", "tcp")
			w[ii].ConfigureInInfra(infra)
			hostW[ii] = workload.Run(tc.Felixes[ii], fmt.Sprintf("host%d", ii), "", tc.Felixes[ii].IP, "8055", "tcp")
		}
		ensureRoutesProgrammed(tc.Felixes)
		ensureAllNodesBPFProgramsAttached(tc.Felixes)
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
		cc.ExpectSome(w[0], w[1])
		cc.ExpectSome(w[1], w[0])
		cc.ExpectSome(w[0], hostW[1])
		cc.ExpectSome(w[1], hostW[0])
		cc.CheckConnectivity()
		for _, f := range tc.Felixes {
			Expect(ourRules(f, "FORWARD")()).NotTo(BeEmpty())
		}
	})

	It("puts its rules back when something flushes the chain", func() {
		f := tc.Felixes[0]
		Eventually(ourRules(f, "FORWARD"), "30s", "1s").ShouldNot(BeEmpty())
		before := ourRules(f, "FORWARD")()
		f.Exec("iptables-nft", "-w", "5", "-F", "FORWARD")
		Eventually(ourRules(f, "FORWARD"), "30s", "1s").Should(Equal(before))
	})

	It("doesn't duplicate its rules across a restart", func() {
		f := tc.Felixes[0]
		Eventually(ourRules(f, "FORWARD"), "30s", "1s").ShouldNot(BeEmpty())
		before := ourRules(f, "FORWARD")()
		f.Restart()
		ensureAllNodesBPFProgramsAttached(tc.Felixes)
		Consistently(ourRules(f, "FORWARD"), "10s", "1s").Should(Equal(before))

		cc.ExpectSome(w[1], w[0])
		cc.CheckConnectivity()
	})
})
