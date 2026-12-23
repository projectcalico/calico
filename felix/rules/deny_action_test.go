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

package rules_test

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/ipsets"
	. "github.com/projectcalico/calico/felix/iptables"
	"github.com/projectcalico/calico/felix/nftables/nftrender"
	"github.com/projectcalico/calico/felix/proto"
	. "github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/felix/types"
)

// denyActionTestConfig returns a renderer config with only the marks and deny action these tests need.
func denyActionTestConfig(filterDenyAction string) Config {
	return Config{
		IPSetConfigV4:         ipsets.NewIPVersionConfig(ipsets.IPFamilyV4, "cali", nil, nil),
		IPSetConfigV6:         ipsets.NewIPVersionConfig(ipsets.IPFamilyV6, "cali", nil, nil),
		WorkloadIfacePrefixes: []string{"cali"},
		MarkAccept:            0x8,
		MarkPass:              0x10,
		MarkScratch0:          0x20,
		MarkScratch1:          0x40,
		MarkDrop:              0x80,
		MarkEndpoint:          0xff00,
		MarkNonCaliEndpoint:   0x0100,
		FilterDenyAction:      filterDenyAction,
	}
}

// chainActions returns the action of every rule in the given chains, in order.
func chainActions(chains ...*generictables.Chain) []generictables.Action {
	var actions []generictables.Action
	for _, chain := range chains {
		for _, rule := range chain.Rules {
			actions = append(actions, rule.Action)
		}
	}
	return actions
}

var _ = Describe("Deny action outside the filter table", func() {
	for _, nft := range []bool{false, true} {
		var reject, drop generictables.Action = RejectAction{}, DropAction{}
		if nft {
			reject, drop = nftrender.RejectAction{}, nftrender.DropAction{}
		}

		Describe(fmt.Sprintf("nftables=%v", nft), func() {
			var renderer RuleRenderer

			tiers := tiersToSinglePolGroups([]*proto.TierInfo{{
				Name:            "default",
				IngressPolicies: []*proto.PolicyID{{Name: "a", Kind: v3.KindGlobalNetworkPolicy}},
				EgressPolicies:  []*proto.PolicyID{{Name: "a", Kind: v3.KindGlobalNetworkPolicy}},
			}})

			BeforeEach(func() {
				renderer = NewRenderer(denyActionTestConfig("REJECT"), nft)
			})

			It("should REJECT in host endpoint filter chains", func() {
				chains := renderer.HostEndpointToFilterChains("eth0", tiers, tiers, NewEndpointMarkMapper(0xff00, 0x0100), []string{"prof1"})
				Expect(chainActions(chains...)).To(ContainElement(reject))
			})

			It("should DROP in the raw cali-PREROUTING RPF check", func() {
				for _, ipVersion := range []uint8{4, 6} {
					actions := chainActions(renderer.StaticRawTableChains(ipVersion)...)
					Expect(actions).To(ContainElement(drop))
					Expect(actions).NotTo(ContainElement(reject))
				}
			})

			It("should DROP in host endpoint mangle egress chains", func() {
				actions := chainActions(renderer.HostEndpointToMangleEgressChains("eth0", tiers, []string{"prof1"})...)
				Expect(actions).To(ContainElement(drop))
				Expect(actions).NotTo(ContainElement(reject))
			})

			It("should DROP in host endpoint pre-DNAT mangle chains", func() {
				actions := chainActions(renderer.HostEndpointToMangleIngressChains("eth0", tiers)...)
				Expect(actions).To(ContainElement(drop))
				Expect(actions).NotTo(ContainElement(reject))
			})

			policyID := &types.PolicyID{Name: "a", Kind: v3.KindGlobalNetworkPolicy}
			profileID := &types.ProfileID{Name: "prof1"}

			// policyAndProfileChains renders a policy and a profile outbound chain whose rules all
			// use ruleAction, as the filter table gets them.
			policyAndProfileChains := func(ruleAction string) []*generictables.Chain {
				policy := &proto.Policy{
					InboundRules:  []*proto.Rule{{Action: ruleAction}},
					OutboundRules: []*proto.Rule{{Action: ruleAction}},
				}
				profile := &proto.Profile{OutboundRules: []*proto.Rule{{Action: ruleAction}}}
				_, profileOutbound := renderer.ProfileToIptablesChains(profileID, profile, 4)
				return append(renderer.PolicyToIptablesChains(policyID, policy, 4), profileOutbound)
			}

			It("should swap REJECT for DROP in copies of policy and profile chains", func() {
				filterChains := policyAndProfileChains("deny")
				nonFilterChains := renderer.NonFilterTableChains(filterChains)

				Expect(chainActions(nonFilterChains...)).To(ContainElement(drop))
				Expect(chainActions(nonFilterChains...)).NotTo(ContainElement(reject))

				// The filter table keeps its own chains, still rejecting.
				Expect(chainActions(filterChains...)).To(ContainElement(reject))
				Expect(chainActions(filterChains...)).NotTo(ContainElement(drop))
			})

			It("should share chains that never deny with the filter table", func() {
				filterChains := policyAndProfileChains("allow")
				nonFilterChains := renderer.NonFilterTableChains(filterChains)
				Expect(nonFilterChains).To(HaveLen(len(filterChains)))
				for i := range filterChains {
					Expect(nonFilterChains[i]).To(BeIdenticalTo(filterChains[i]))
				}
			})

			It("should share every chain with the filter table when the deny action is DROP", func() {
				renderer = NewRenderer(denyActionTestConfig("DROP"), nft)
				filterChains := policyAndProfileChains("deny")
				Expect(chainActions(filterChains...)).To(ContainElement(drop))
				nonFilterChains := renderer.NonFilterTableChains(filterChains)
				for i := range filterChains {
					Expect(nonFilterChains[i]).To(BeIdenticalTo(filterChains[i]))
				}
			})
		})
	}
})
