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

package intdataplane

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/iptables"
	"github.com/projectcalico/calico/felix/rules"
)

// recordingTable keeps the rules inserted into it.
type recordingTable struct {
	generictables.NoopTable
	ipVersion uint8
	rules     map[string][]generictables.Rule
}

func newRecordingTable(ipVersion uint8) *recordingTable {
	return &recordingTable{ipVersion: ipVersion, rules: map[string][]generictables.Rule{}}
}

func (t *recordingTable) IPVersion() uint8 { return t.ipVersion }

func (t *recordingTable) InsertOrAppendRules(chain string, rs []generictables.Rule) {
	t.rules[chain] = append(t.rules[chain], rs...)
}

// accepted renders the matches of the rules that accept, or jump to the workload dispatch chain,
// which the host's table accepts instead.
func (t *recordingTable) accepted(chain string) []string {
	var out []string
	for _, r := range t.rules[chain] {
		switch a := r.Action.(type) {
		case iptables.AcceptAction:
		case iptables.JumpAction:
			if a.Target != rules.ChainToWorkloadDispatch {
				continue
			}
		default:
			continue
		}
		out = append(out, r.Match.Render())
	}
	return out
}

var _ = Describe("BPF accepts in the host's filter table", func() {
	var rulesConfig rules.Config

	BeforeEach(func() {
		rulesConfig = rules.Config{
			WorkloadIfacePrefixes: []string{"cali", "tap"},
			EndpointToHostAction:  "DROP",
			MarkAccept:            0x10, MarkPass: 0x20, MarkDrop: 0x40, MarkScratch0: 0x80, MarkScratch1: 0x100, MarkEndpoint: 0xf000,
			WireguardEnabled: true, WireguardListeningPort: 51820,
			WireguardEnabledV6: true, WireguardListeningPortV6: 51821,
		}
	})

	DescribeTable("match those setUpIptablesBPF writes in iptables mode",
		func(ipVersion uint8, endpointToHost string) {
			rulesConfig.EndpointToHostAction = endpointToHost
			calico, host := newRecordingTable(ipVersion), newRecordingTable(ipVersion)
			d := &InternalDataplane{
				config:           Config{RulesConfig: rulesConfig, BPFIpv6Enabled: true},
				ruleRenderer:     rules.NewRenderer(rulesConfig, false),
				actions:          iptables.Actions(),
				newMatch:         iptables.Match,
				filterTables:     []generictables.Table{calico},
				hostFilterTables: []hostFilterTable{host},
			}
			d.setUpIptablesBPF()
			d.setUpHostFilterBPF()

			for _, chain := range []string{"FORWARD", "INPUT"} {
				Expect(calico.accepted(chain)).NotTo(BeEmpty())
				Expect(host.accepted(chain)).To(ConsistOf(calico.accepted(chain)), chain)
				Expect(host.accepted(chain)).To(HaveLen(len(host.rules[chain])), "should only accept")
			}
		},
		Entry("IPv4, endpoint to host DROP", uint8(4), "DROP"),
		Entry("IPv4, endpoint to host ACCEPT", uint8(4), "ACCEPT"),
		Entry("IPv6, endpoint to host DROP", uint8(6), "DROP"),
		Entry("IPv6, endpoint to host ACCEPT", uint8(6), "ACCEPT"),
	)

	It("leaves the host's IPv6 table alone when BPF is IPv4 only", func() {
		host := newRecordingTable(6)
		d := &InternalDataplane{
			config:           Config{RulesConfig: rulesConfig},
			hostFilterTables: []hostFilterTable{host},
		}
		d.setUpHostFilterBPF()
		Expect(host.rules).To(BeEmpty())
	})
})
