// Copyright (c) 2017-2026 Tigera, Inc. All rights reserved.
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
	"strings"

	"github.com/google/go-cmp/cmp"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/format"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/ipsets"
	. "github.com/projectcalico/calico/felix/iptables"
	"github.com/projectcalico/calico/felix/proto"
	. "github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/felix/types"
)

func init() {
	// Stop Gomega from chopping off diffs in logs.
	format.MaxLength = 0
}

var (
	_ = Describe("Endpoints", endpointRulesTests(false, "DROP"))
	_ = Describe("Endpoints with flowlogs", endpointRulesTests(true, "DROP"))
)

var (
	// Expected ID suffixes for policies used in tests.
	// These don't exceed the length limit for iptables chain names, so
	// they do not get hashed.
	gnpAI = "gnp/ai"
	gnpBI = "gnp/bi"
	gnpAE = "gnp/ae"
	gnpBE = "gnp/be"

	gnpC   = "gnp/c"
	gnpAFI = "gnp/afi"
	gnpBFI = "gnp/bfi"
	gnpAFE = "gnp/afe"
	gnpBFE = "gnp/bfe"
)

func endpointRulesTests(flowLogsEnabled bool, dropActionOverride string) func() {
	return func() {
		const (
			ProtoUDP          = 17
			ProtoIPIP         = 4
			VXLANPort         = 4789
			EgressIPVXLANPort = 4790
			VXLANVNI          = 4096
		)

		for _, trueOrFalse := range []bool{true, false} {
			var denyAction generictables.Action
			denyAction = DropAction{}
			denyActionCommand := "DROP"
			denyActionString := "Drop"
			if trueOrFalse {
				denyAction = RejectAction{}
				denyActionCommand = "REJECT"
				denyActionString = "Reject"
			}

			kubeIPVSEnabled := trueOrFalse
			rrConfigNormalMangleReturn := Config{
				FlowLogsEnabled:        flowLogsEnabled,
				IPIPEnabled:            true,
				IPIPTunnelAddress:      nil,
				IPSetConfigV4:          ipsets.NewIPVersionConfig(ipsets.IPFamilyV4, "cali", nil, nil),
				IPSetConfigV6:          ipsets.NewIPVersionConfig(ipsets.IPFamilyV6, "cali", nil, nil),
				MarkAccept:             0x8,
				MarkPass:               0x10,
				MarkScratch0:           0x20,
				MarkScratch1:           0x40,
				MarkDrop:               0x80,
				MarkEndpoint:           0xff00,
				MarkNonCaliEndpoint:    0x0100,
				KubeIPVSSupportEnabled: kubeIPVSEnabled,
				MangleAllowAction:      "RETURN",
				FilterDenyAction:       denyActionCommand,
				VXLANPort:              4789,
				VXLANVNI:               4096,
			}

			rrConfigConntrackDisabledReturnAction := Config{
				FlowLogsEnabled:         flowLogsEnabled,
				IPIPEnabled:             true,
				IPIPTunnelAddress:       nil,
				IPSetConfigV4:           ipsets.NewIPVersionConfig(ipsets.IPFamilyV4, "cali", nil, nil),
				IPSetConfigV6:           ipsets.NewIPVersionConfig(ipsets.IPFamilyV6, "cali", nil, nil),
				MarkAccept:              0x8,
				MarkPass:                0x10,
				MarkScratch0:            0x20,
				MarkScratch1:            0x40,
				MarkDrop:                0x80,
				MarkEndpoint:            0xff00,
				MarkNonCaliEndpoint:     0x0100,
				KubeIPVSSupportEnabled:  kubeIPVSEnabled,
				DisableConntrackInvalid: true,
				FilterAllowAction:       "RETURN",
				FilterDenyAction:        denyActionCommand,
				VXLANPort:               4789,
				VXLANVNI:                4096,
			}

			var (
				renderer              RuleRenderer
				epMarkMapper          EndpointMarkMapper
				commonRuleBuilderOpts = []ruleBuilderOpt{
					withFlowLogs(flowLogsEnabled),
					withDropActionOverride(dropActionOverride),
					withDenyAction(denyAction, denyActionString),
					withVXLANPort(VXLANPort),
				}
			)

			Context("with normal config", func() {
				BeforeEach(func() {
					renderer = NewRenderer(rrConfigNormalMangleReturn, false)
					epMarkMapper = NewEndpointMarkMapper(rrConfigNormalMangleReturn.MarkEndpoint,
						rrConfigNormalMangleReturn.MarkNonCaliEndpoint)
				})

				It("should render a minimal workload endpoint", func() {
					toWlRules := newRuleBuilder(commonRuleBuilderOpts...).build()
					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234", epMarkMapper,
						true,
						nil,
						nil,
						nil,
					)).To(Equal(expected))
				})

				It("should render a workload endpoint with connection transition logging", func() {
					cfg := rrConfigNormalMangleReturn
					cfg.LogConnectionTransitions = true
					cfg.MarkConnStateLog = 0x10000
					connStateRenderer := NewRenderer(cfg, false)

					toWlOpts := append(commonRuleBuilderOpts,
						withConnStateLog(0x10000),
					)
					toWlRules := newRuleBuilder(toWlOpts...).build()
					fromWlOpts := append(commonRuleBuilderOpts,
						withConnStateLog(0x10000),
						withEgress(),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					actual := connStateRenderer.WorkloadEndpointToIptablesChains(
						"cali1234", epMarkMapper,
						true,
						nil,
						nil,
						nil,
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should skip the connection transition check rule in pre-DNAT mangle chains", func() {
					// Mangle cali-PREROUTING accepts RELATED,ESTABLISHED traffic before the
					// pre-DNAT chains run, so the check rule could never match there and is
					// not rendered (the builder omits it for pre-DNAT chains too).
					cfg := rrConfigNormalMangleReturn
					cfg.LogConnectionTransitions = true
					cfg.MarkConnStateLog = 0x10000
					connStateRenderer := NewRenderer(cfg, false)

					fromHostOpts := append(commonRuleBuilderOpts,
						withConnStateLog(0x10000),
						withPolicies(gnpC),
						forHostEndpoint(),
						withPreDNATPolicies(),
						withDenyAction(DropAction{}, "Drop"),
					)
					fromHostRules := newRuleBuilder(fromHostOpts...).build()
					expected := []*generictables.Chain{
						{
							Name:  "cali-fh-eth0",
							Rules: fromHostRules,
						},
					}
					actual := connStateRenderer.HostEndpointToMangleIngressChains(
						"eth0",
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name:            "default",
							IngressPolicies: []*proto.PolicyID{{Name: "c", Kind: v3.KindGlobalNetworkPolicy}},
						}}),
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should render host endpoint forward (ApplyOnForward) chains with connection transition logging", func() {
					cfg := rrConfigNormalMangleReturn
					cfg.LogConnectionTransitions = true
					cfg.MarkConnStateLog = 0x10000
					connStateRenderer := NewRenderer(cfg, false)

					toHostOpts := append(commonRuleBuilderOpts,
						withConnStateLog(0x10000),
						withEgress(),
						withPolicies(gnpAE, gnpBE),
						withProfiles("prof1", "prof2"),
						forHostEndpoint(),
					)
					toHostRules := newRuleBuilder(toHostOpts...).build()

					fromHostOpts := append(commonRuleBuilderOpts,
						withConnStateLog(0x10000),
						withPolicies(gnpAI, gnpBI),
						withProfiles("prof1", "prof2"),
						forHostEndpoint(),
					)
					fromHostRules := newRuleBuilder(fromHostOpts...).build()

					toHostFWOpts := append(commonRuleBuilderOpts,
						withConnStateLog(0x10000),
						withPolicies(gnpAFE, gnpBFE),
						withForwardPolicies(),
						withEgress(),
						forHostEndpoint(),
					)
					toHostFWRules := newRuleBuilder(toHostFWOpts...).build()

					fromHostFWOpts := append(commonRuleBuilderOpts,
						withConnStateLog(0x10000),
						withPolicies(gnpAFI, gnpBFI),
						withForwardPolicies(),
						forHostEndpoint(),
					)
					fromHostFWRules := newRuleBuilder(fromHostFWOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-th-eth0",
							Rules: toHostRules,
						},
						{
							Name:  "cali-fh-eth0",
							Rules: fromHostRules,
						},
						{
							Name:  "cali-thfw-eth0",
							Rules: toHostFWRules,
						},
						{
							Name:  "cali-fhfw-eth0",
							Rules: fromHostFWRules,
						},
						{
							Name:  "cali-sm-eth0",
							Rules: setEndpointMarkRules(0xa200, 0xff00),
						},
					})
					actual := connStateRenderer.HostEndpointToFilterChains("eth0",
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name: "default",
							IngressPolicies: []*proto.PolicyID{
								{Name: "ai", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bi", Kind: v3.KindGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "ae", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "be", Kind: v3.KindGlobalNetworkPolicy},
							},
						}}),
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name: "default",
							IngressPolicies: []*proto.PolicyID{
								{Name: "afi", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bfi", Kind: v3.KindGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "afe", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bfe", Kind: v3.KindGlobalNetworkPolicy},
							},
						}}),
						epMarkMapper,
						[]string{"prof1", "prof2"},
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should render a disabled workload endpoint", func() {
					opts := append(commonRuleBuilderOpts,
						withDisabledEndpoint(),
					)
					rules := newRuleBuilder(opts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: rules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: rules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234", epMarkMapper,
						false,
						nil,
						nil,
						nil,
					)).To(Equal(expected))
				})

				It("should render a fully-loaded workload endpoint", func() {
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpAI, gnpBI),
						withProfiles("prof1", "prof2"),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withPolicies(gnpAE, gnpBE),
						withProfiles("prof1", "prof2"),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					actual := renderer.WorkloadEndpointToIptablesChains(
						"cali1234",
						epMarkMapper,
						true,
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name: "default",
							IngressPolicies: []*proto.PolicyID{
								{Name: "ai", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bi", Kind: v3.KindGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "ae", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "be", Kind: v3.KindGlobalNetworkPolicy},
							},
						}}),
						[]string{"prof1", "prof2"},
						nil,
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should render a workload endpoint with policy groups", func() {
					polGrpInABC := &PolicyGroup{
						Direction: PolicyDirectionInbound,
						Policies: []*types.PolicyID{
							{Name: "a"},
							{Name: "b"},
							{Name: "c"},
						},
						Selector: "all()",
					}
					polGrpInEF := &PolicyGroup{
						Direction: PolicyDirectionInbound,
						Policies: []*types.PolicyID{
							{Name: "e"},
							{Name: "f"},
						},
						Selector: "someLabel == 'bar'",
					}
					polGrpOutAB := &PolicyGroup{
						Direction: PolicyDirectionOutbound,
						Policies: []*types.PolicyID{
							{Name: "a"},
							{Name: "b"},
						},
						Selector: "all()",
					}
					polGrpOutDE := &PolicyGroup{
						Direction: PolicyDirectionOutbound,
						Policies: []*types.PolicyID{
							{Name: "d"},
							{Name: "e"},
						},
						Selector: "someLabel == 'bar'",
					}

					toWlRulesOpts := append(commonRuleBuilderOpts,
						withPolicyGroups(polGrpInABC, polGrpInEF),
						withProfiles("prof1", "prof2"),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withPolicyGroups(polGrpOutAB, polGrpOutDE),
						withProfiles("prof1", "prof2"),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})

					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234",
						epMarkMapper,
						true,
						[]TierPolicyGroups{
							{
								Name: "default",
								IngressPolicies: []*PolicyGroup{
									polGrpInABC,
									polGrpInEF,
								},
								EgressPolicies: []*PolicyGroup{
									polGrpOutAB,
									polGrpOutDE,
								},
							},
						},
						[]string{"prof1", "prof2"},
						nil,
					)).To(Equal(expected))
				})

				It("should render a fully-loaded workload endpoint - one staged policy, one enforced", func() {
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withPolicies("staged:ai", gnpBI),
						withProfiles("prof1", "prof2"),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withPolicies(gnpAE, "staged:be"),
						withProfiles("prof1", "prof2"),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					actual := renderer.WorkloadEndpointToIptablesChains(
						"cali1234",
						epMarkMapper,
						true,
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name: "default",
							IngressPolicies: []*proto.PolicyID{
								{Name: "ai", Kind: v3.KindStagedGlobalNetworkPolicy},
								{Name: "bi", Kind: v3.KindGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "ae", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "be", Kind: v3.KindStagedGlobalNetworkPolicy},
							},
						}}),
						[]string{"prof1", "prof2"},
						nil,
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should render a fully-loaded workload endpoint - both staged, end-of-tier action is pass", func() {
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withPolicies("staged:ai", "staged:bi"),
						withProfiles("prof1", "prof2"),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withPolicies("staged:ae", "staged:be"),
						withProfiles("prof1", "prof2"),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234",
						epMarkMapper,
						true,
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name: "default",
							IngressPolicies: []*proto.PolicyID{
								{Name: "ai", Kind: v3.KindStagedGlobalNetworkPolicy},
								{Name: "bi", Kind: v3.KindStagedGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "ae", Kind: v3.KindStagedGlobalNetworkPolicy},
								{Name: "be", Kind: v3.KindStagedGlobalNetworkPolicy},
							},
						}}),
						[]string{"prof1", "prof2"},
						nil,
					)).To(Equal(expected))
				})

				It("should render a fully-loaded workload endpoint - staged policy group, end-of-tier pass", func() {
					polGrpIngress := &PolicyGroup{
						Direction: PolicyDirectionInbound,
						Policies: []*types.PolicyID{
							{Name: "ai", Kind: v3.KindStagedGlobalNetworkPolicy},
							{Name: "bi", Kind: v3.KindStagedGlobalNetworkPolicy},
						},
						Selector: "all()",
					}
					polGrpEgress := &PolicyGroup{
						Direction: PolicyDirectionOutbound,
						Policies: []*types.PolicyID{
							{Name: "ae", Kind: v3.KindStagedGlobalNetworkPolicy},
							{Name: "be", Kind: v3.KindStagedGlobalNetworkPolicy},
						},
						Selector: "all()",
					}
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withPolicyGroups(polGrpIngress),
						withProfiles("prof1", "prof2"),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withPolicyGroups(polGrpEgress),
						withProfiles("prof1", "prof2"),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})

					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234",
						epMarkMapper,
						true,
						[]TierPolicyGroups{
							{
								Name:            "default",
								IngressPolicies: []*PolicyGroup{polGrpIngress},
								EgressPolicies:  []*PolicyGroup{polGrpEgress},
							},
						},
						[]string{"prof1", "prof2"},
						nil,
					)).To(Equal(expected))
				})

				It("should render a fully-loaded workload endpoint with tier DefaultAction is Pass", func() {
					// Suffixes for policy IDs "ai" and "bi".
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpAI, gnpBI),
						withProfiles("prof1", "prof2"),
						withTierPassAction(),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withPolicies(gnpAE, gnpBE),
						withProfiles("prof1", "prof2"),
						withTierPassAction(),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					actual := renderer.WorkloadEndpointToIptablesChains(
						"cali1234",
						epMarkMapper,
						true,
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name:          "default",
							DefaultAction: "Pass",
							IngressPolicies: []*proto.PolicyID{
								{Name: "ai", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bi", Kind: v3.KindGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "ae", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "be", Kind: v3.KindGlobalNetworkPolicy},
							},
						}}),
						[]string{"prof1", "prof2"},
						nil,
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should render a host endpoint", func() {
					actual := renderer.HostEndpointToFilterChains("eth0",
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name: "default",
							IngressPolicies: []*proto.PolicyID{
								{Name: "ai", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bi", Kind: v3.KindGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "ae", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "be", Kind: v3.KindGlobalNetworkPolicy},
							},
						}}),
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name: "default",
							IngressPolicies: []*proto.PolicyID{
								{Name: "afi", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bfi", Kind: v3.KindGlobalNetworkPolicy},
							},
							EgressPolicies: []*proto.PolicyID{
								{Name: "afe", Kind: v3.KindGlobalNetworkPolicy},
								{Name: "bfe", Kind: v3.KindGlobalNetworkPolicy},
							},
						}}),
						epMarkMapper,
						[]string{"prof1", "prof2"},
					)

					toHostOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withPolicies(gnpAE, gnpBE),
						withProfiles("prof1", "prof2"),
						forHostEndpoint(),
					)
					toHostRules := newRuleBuilder(toHostOpts...).build()

					fromHostOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpAI, gnpBI),
						withProfiles("prof1", "prof2"),
						forHostEndpoint(),
					)
					fromHostRules := newRuleBuilder(fromHostOpts...).build()

					toHostFWOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpAFE, gnpBFE),
						withForwardPolicies(),
						withEgress(),
						forHostEndpoint(),
					)
					toHostFWRules := newRuleBuilder(toHostFWOpts...).build()

					fromHostFWOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpAFI, gnpBFI),
						withForwardPolicies(),
						forHostEndpoint(),
					)
					fromHostFWRules := newRuleBuilder(fromHostFWOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-th-eth0",
							Rules: toHostRules,
						},
						{
							Name:  "cali-fh-eth0",
							Rules: fromHostRules,
						},
						{
							Name:  "cali-thfw-eth0",
							Rules: toHostFWRules,
						},
						{
							Name:  "cali-fhfw-eth0",
							Rules: fromHostFWRules,
						},
						{
							Name:  "cali-sm-eth0",
							Rules: setEndpointMarkRules(0xa200, 0xff00),
						},
					})
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should render host endpoint raw chains with untracked policies", func() {
					toHostOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpC),
						forHostEndpoint(),
						withUntrackedPolicies(),
						withEgress(),
					)
					toHostRules := newRuleBuilder(toHostOpts...).build()

					fromHostOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpC),
						forHostEndpoint(),
						withUntrackedPolicies(),
					)
					fromHostRules := newRuleBuilder(fromHostOpts...).build()

					expected := []*generictables.Chain{
						{
							Name:  "cali-th-eth0",
							Rules: toHostRules,
						},
						{
							Name:  "cali-fh-eth0",
							Rules: fromHostRules,
						},
					}
					Expect(renderer.HostEndpointToRawChains("eth0",
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name:            "default",
							IngressPolicies: []*proto.PolicyID{{Name: "c", Kind: v3.KindGlobalNetworkPolicy}},
							EgressPolicies:  []*proto.PolicyID{{Name: "c", Kind: v3.KindGlobalNetworkPolicy}},
						}}),
					)).To(Equal(expected))
				})

				It("should render host endpoint mangle chains with pre-DNAT policies", func() {
					fromHostOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpC),
						forHostEndpoint(),
						withPreDNATPolicies(),
						withDenyAction(DropAction{}, "Drop"),
					)
					fromHostRules := newRuleBuilder(fromHostOpts...).build()
					expected := []*generictables.Chain{
						{
							Name:  "cali-fh-eth0",
							Rules: fromHostRules,
						},
					}
					actual := renderer.HostEndpointToMangleIngressChains(
						"eth0",
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name:            "default",
							IngressPolicies: []*proto.PolicyID{{Name: "c", Kind: v3.KindGlobalNetworkPolicy}},
						}}),
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})

				It("should render a workload endpoint with packet rate limiting QoSControls", func() {
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withQoSPacketRate(2000, 4000),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withQoSPacketRate(1000, 2000),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					}
					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234", epMarkMapper,
						true,
						nil,
						nil,
						&proto.QoSControls{
							EgressPacketRate:   1000,
							IngressPacketRate:  2000,
							EgressPacketBurst:  2000,
							IngressPacketBurst: 4000,
						},
					)).To(Equal(trimSMChain(kubeIPVSEnabled, expected)))
				})

				It("should render a workload endpoint with connection limiting QoSControls", func() {
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withQoSMaxConnections(20),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withQoSMaxConnections(10),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234", epMarkMapper,
						true,
						nil,
						nil,
						&proto.QoSControls{
							EgressMaxConnections:  10,
							IngressMaxConnections: 20,
						},
					)).To(Equal(expected))
				})
			})

			Describe("with ctstate=INVALID disabled", func() {
				BeforeEach(func() {
					renderer = NewRenderer(rrConfigConntrackDisabledReturnAction, false)
					epMarkMapper = NewEndpointMarkMapper(rrConfigConntrackDisabledReturnAction.MarkEndpoint,
						rrConfigConntrackDisabledReturnAction.MarkNonCaliEndpoint)
				})

				It("should render a minimal workload endpoint", func() {
					toWlRulesOpts := append(commonRuleBuilderOpts,
						withInvalidCTStateDisabled(),
					)
					toWlRules := newRuleBuilder(toWlRulesOpts...).build()

					fromWlOpts := append(commonRuleBuilderOpts,
						withEgress(),
						withInvalidCTStateDisabled(),
					)
					fromWlRules := newRuleBuilder(fromWlOpts...).build()

					expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
						{
							Name:  "cali-tw-cali1234",
							Rules: toWlRules,
						},
						{
							Name:  "cali-fw-cali1234",
							Rules: fromWlRules,
						},
						{
							Name:  "cali-sm-cali1234",
							Rules: setEndpointMarkRules(0xd400, 0xff00),
						},
					})
					Expect(renderer.WorkloadEndpointToIptablesChains(
						"cali1234",
						epMarkMapper,
						true,
						nil,
						nil,
						nil,
					)).To(Equal(expected))
				})

				It("should render host endpoint mangle chains with pre-DNAT policies", func() {
					fromHostOpts := append(commonRuleBuilderOpts,
						withPolicies(gnpC),
						forHostEndpoint(),
						withPreDNATPolicies(),
						withInvalidCTStateDisabled(),
					)
					fromHostRules := newRuleBuilder(fromHostOpts...).build()

					expected := []*generictables.Chain{
						{
							Name:  "cali-fh-eth0",
							Rules: fromHostRules,
						},
					}
					actual := renderer.HostEndpointToMangleIngressChains(
						"eth0",
						tiersToSinglePolGroups([]*proto.TierInfo{{
							Name:            "default",
							IngressPolicies: []*proto.PolicyID{{Name: "c", Kind: v3.KindGlobalNetworkPolicy}},
						}}),
					)
					Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
				})
			})

			Describe("Disabling adding drop encap rules", func() {
				Context("VXLAN allowed, IPIP dropped", func() {
					It("should render a minimal workload endpoint without VXLAN drop encap rule and with IPIP drop encap rule", func() {
						rrConfigNormalMangleReturn.AllowVXLANPacketsFromWorkloads = true
						renderer = NewRenderer(rrConfigNormalMangleReturn, false)
						epMarkMapper = NewEndpointMarkMapper(rrConfigNormalMangleReturn.MarkEndpoint,
							rrConfigNormalMangleReturn.MarkNonCaliEndpoint)

						toWlRules := newRuleBuilder(commonRuleBuilderOpts...).build()
						fromWlOpts := append(commonRuleBuilderOpts,
							withEgress(),
							withAllowVXLAN(),
						)
						fromWlRules := newRuleBuilder(fromWlOpts...).build()

						expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
							{
								Name:  "cali-tw-cali1234",
								Rules: toWlRules,
							},
							{
								Name:  "cali-fw-cali1234",
								Rules: fromWlRules,
							},
							{
								Name:  "cali-sm-cali1234",
								Rules: setEndpointMarkRules(0xd400, 0xff00),
							},
						})
						Expect(renderer.WorkloadEndpointToIptablesChains(
							"cali1234", epMarkMapper,
							true,
							nil,
							nil,
							nil,
						)).To(Equal(expected))
					})
				})

				Context("VXLAN dropped, IPIP allowed", func() {
					It("should render a minimal workload endpoint with VXLAN drop encap rule and without IPIP drop encap rule", func() {
						rrConfigNormalMangleReturn.AllowIPIPPacketsFromWorkloads = true
						renderer = NewRenderer(rrConfigNormalMangleReturn, false)
						epMarkMapper = NewEndpointMarkMapper(rrConfigNormalMangleReturn.MarkEndpoint,
							rrConfigNormalMangleReturn.MarkNonCaliEndpoint)

						actual := renderer.WorkloadEndpointToIptablesChains(
							"cali1234", epMarkMapper,
							true,
							nil,
							nil,
							nil,
						)

						toWlRules := newRuleBuilder(commonRuleBuilderOpts...).build()
						fromWlOpts := append(commonRuleBuilderOpts,
							withEgress(),
							withAllowIPIP(),
						)
						fromWlRules := newRuleBuilder(fromWlOpts...).build()

						expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
							{
								Name:  "cali-tw-cali1234",
								Rules: toWlRules,
							},
							{
								Name:  "cali-fw-cali1234",
								Rules: fromWlRules,
							},
							{
								Name:  "cali-sm-cali1234",
								Rules: setEndpointMarkRules(0xd400, 0xff00),
							},
						})
						Expect(actual).To(Equal(expected), cmp.Diff(actual, expected))
					})
				})

				Context("VXLAN and IPIP allowed", func() {
					It("should render a minimal workload endpoint without both VXLAN and IPIP drop encap rule", func() {
						rrConfigNormalMangleReturn.AllowVXLANPacketsFromWorkloads = true
						rrConfigNormalMangleReturn.AllowIPIPPacketsFromWorkloads = true
						renderer = NewRenderer(rrConfigNormalMangleReturn, false)
						epMarkMapper = NewEndpointMarkMapper(rrConfigNormalMangleReturn.MarkEndpoint,
							rrConfigNormalMangleReturn.MarkNonCaliEndpoint)

						toWlRules := newRuleBuilder(commonRuleBuilderOpts...).build()
						fromWlOpts := append(commonRuleBuilderOpts,
							withEgress(),
							withAllowIPIP(),
							withAllowVXLAN(),
						)
						fromWlRules := newRuleBuilder(fromWlOpts...).build()

						expected := trimSMChain(kubeIPVSEnabled, []*generictables.Chain{
							{
								Name:  "cali-tw-cali1234",
								Rules: toWlRules,
							},
							{
								Name:  "cali-fw-cali1234",
								Rules: fromWlRules,
							},
							{
								Name:  "cali-sm-cali1234",
								Rules: setEndpointMarkRules(0xd400, 0xff00),
							},
						})

						Expect(renderer.WorkloadEndpointToIptablesChains(
							"cali1234", epMarkMapper,
							true,
							nil,
							nil,
							nil,
						)).To(Equal(expected))
					})
				})
				AfterEach(func() {
					rrConfigNormalMangleReturn.AllowIPIPPacketsFromWorkloads = false
					rrConfigNormalMangleReturn.AllowVXLANPacketsFromWorkloads = false
				})
			})
		}
	}
}

func trimSMChain(ipvsEnable bool, chains []*generictables.Chain) []*generictables.Chain {
	result := []*generictables.Chain{}
	for _, chain := range chains {
		if !ipvsEnable && strings.HasPrefix(chain.Name, "cali-sm") {
			continue
		}
		result = append(result, chain)
	}

	return result
}

func tiersToSinglePolGroups(tiers []*proto.TierInfo) (tierGroups []TierPolicyGroups) {
	for _, t := range tiers {
		tg := TierPolicyGroups{
			Name:          t.Name,
			DefaultAction: t.DefaultAction,
		}
		for _, n := range t.IngressPolicies {
			conv := types.ProtoToPolicyID(n)
			tg.IngressPolicies = append(tg.IngressPolicies, &PolicyGroup{
				Policies: []*types.PolicyID{&conv},
			})
		}
		for _, n := range t.EgressPolicies {
			conv := types.ProtoToPolicyID(n)
			tg.EgressPolicies = append(tg.EgressPolicies, &PolicyGroup{
				Policies: []*types.PolicyID{&conv},
			})
		}
		tierGroups = append(tierGroups, tg)
	}

	return
}

var _ = Describe("PolicyGroups", func() {
	It("should make sensible UIDs", func() {
		pgs := []PolicyGroup{
			{
				Direction: PolicyDirectionInbound,
				Policies:  nil,
				Selector:  "all()",
			},
			{
				Direction: PolicyDirectionInbound,
				Policies:  nil,
				Selector:  "all()",
			},
			{
				Direction: PolicyDirectionOutbound,
				Policies:  nil,
				Selector:  "all()",
			},
			{
				Direction: PolicyDirectionInbound,
				Policies:  []*types.PolicyID{{Name: "a"}},
				Selector:  "all()",
			},
			{
				Direction: PolicyDirectionInbound,
				Policies:  nil,
				Selector:  "a == 'b'",
			},
			{
				Direction: PolicyDirectionInbound,
				Policies:  []*types.PolicyID{{Name: "a"}, {Name: "b"}},
				Selector:  "all()",
			},
			{
				Direction: PolicyDirectionInbound,
				Policies:  []*types.PolicyID{{Name: "ab"}},
				Selector:  "all()",
			},
			{
				Direction: PolicyDirectionInbound,
				Policies:  []*types.PolicyID{{Name: "aaa"}, {Name: "bbb"}},
				Selector:  "all()",
			},
			{
				Direction: PolicyDirectionInbound,
				// Between this and the entry above, we check that the data
				// sent to the hasher is delimited somehow.
				Policies: []*types.PolicyID{{Name: "aaab"}, {Name: "bb"}},
				Selector: "all()",
			},
		}

		seenUIDs := map[string]PolicyGroup{}
		for _, pg := range pgs {
			uid := pg.UniqueID()
			Expect(seenUIDs).NotTo(HaveKey(uid), fmt.Sprintf("UID clash with %v", pg))
			Expect(pg.UniqueID()).To(Equal(uid), "UID different on each call")
		}
	})

	It("should detect staged policies", func() {
		pg := PolicyGroup{
			Direction: PolicyDirectionInbound,
			Policies: []*types.PolicyID{
				{
					Namespace: "namespace",
					Name:      "foo",
					Kind:      v3.KindStagedNetworkPolicy,
				},
			},
			Selector: "all()",
		}
		Expect(pg.HasNonStagedPolicies()).To(BeFalse())

		pg.Policies = []*types.PolicyID{
			{
				Name: "bar",
				Kind: v3.KindStagedGlobalNetworkPolicy,
			},
		}
		Expect(pg.HasNonStagedPolicies()).To(BeFalse())

		pg.Policies = []*types.PolicyID{
			{
				Namespace: "namespace",
				Name:      "foo",
				Kind:      v3.KindStagedNetworkPolicy,
			},
			{
				Namespace: "namespace",
				Name:      "bar",
				Kind:      v3.KindGlobalNetworkPolicy,
			},
		}
		Expect(pg.HasNonStagedPolicies()).To(BeTrue())
	})
})

var (
	// Chain names for policy ID "a".
	cali_pi_a = PolicyChainName("cali-pi-", &types.PolicyID{Name: "a", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_a = PolicyChainName("cali-po-", &types.PolicyID{Name: "a", Kind: v3.KindGlobalNetworkPolicy}, false)

	// Chain names for policy ID "b".
	cali_pi_b = PolicyChainName("cali-pi-", &types.PolicyID{Name: "b", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_b = PolicyChainName("cali-po-", &types.PolicyID{Name: "b", Kind: v3.KindGlobalNetworkPolicy}, false)

	// Chain names for policy ID "c".
	cali_pi_c = PolicyChainName("cali-pi-", &types.PolicyID{Name: "c", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_c = PolicyChainName("cali-po-", &types.PolicyID{Name: "c", Kind: v3.KindGlobalNetworkPolicy}, false)

	// Chain names for policy ID "d".
	cali_pi_d = PolicyChainName("cali-pi-", &types.PolicyID{Name: "d", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_d = PolicyChainName("cali-po-", &types.PolicyID{Name: "d", Kind: v3.KindGlobalNetworkPolicy}, false)

	// Chain names for policy ID "e".
	cali_pi_e = PolicyChainName("cali-pi-", &types.PolicyID{Name: "e", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_e = PolicyChainName("cali-po-", &types.PolicyID{Name: "e", Kind: v3.KindGlobalNetworkPolicy}, false)

	// Chain names for policy ID "f".
	cali_pi_f = PolicyChainName("cali-pi-", &types.PolicyID{Name: "f", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_f = PolicyChainName("cali-po-", &types.PolicyID{Name: "f", Kind: v3.KindGlobalNetworkPolicy}, false)

	cali_po_g = PolicyChainName("cali-po-", &types.PolicyID{Name: "g", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_h = PolicyChainName("cali-po-", &types.PolicyID{Name: "h", Kind: v3.KindGlobalNetworkPolicy}, false)
	cali_po_i = PolicyChainName("cali-po-", &types.PolicyID{Name: "i", Kind: v3.KindGlobalNetworkPolicy}, false)
)

var _ = DescribeTable("PolicyGroup chains",
	func(group PolicyGroup, expectedRules []generictables.Rule) {
		renderer := NewRenderer(Config{
			MarkAccept:          0x8,
			MarkPass:            0x10,
			MarkScratch0:        0x20,
			MarkScratch1:        0x40,
			MarkDrop:            0x80,
			MarkEndpoint:        0xff00,
			MarkNonCaliEndpoint: 0x0100,
		}, false)
		chains := renderer.PolicyGroupToIptablesChains(&group)
		Expect(chains).To(HaveLen(1))
		Expect(chains[0].Name).ToNot(BeEmpty())
		Expect(chains[0].Name).To(Equal(group.ChainName()))
		Expect(chains[0].Rules).To(Equal(expectedRules), cmp.Diff(chains[0].Rules, expectedRules))
	},
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionInbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			jumpToPolicyGroup(cali_pi_a, 0),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionInbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			jumpToPolicyGroup(cali_pi_a, 0),
			jumpToPolicyGroup(cali_pi_b, 0x18),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionInbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			jumpToPolicyGroup(cali_pi_a, 0),
			jumpToPolicyGroup(cali_pi_b, 0x18),
			jumpToPolicyGroup(cali_pi_c, 0x18),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionInbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "d", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			jumpToPolicyGroup(cali_pi_a, 0),
			jumpToPolicyGroup(cali_pi_b, 0x18),
			jumpToPolicyGroup(cali_pi_c, 0x18),
			jumpToPolicyGroup(cali_pi_d, 0x18),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionInbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "d", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "e", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			jumpToPolicyGroup(cali_pi_a, 0),
			jumpToPolicyGroup(cali_pi_b, 0x18),
			jumpToPolicyGroup(cali_pi_c, 0x18),
			jumpToPolicyGroup(cali_pi_d, 0x18),
			jumpToPolicyGroup(cali_pi_e, 0x18),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionInbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "d", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "e", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "f", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			jumpToPolicyGroup(cali_pi_a, 0),
			jumpToPolicyGroup(cali_pi_b, 0x18),
			jumpToPolicyGroup(cali_pi_c, 0x18),
			jumpToPolicyGroup(cali_pi_d, 0x18),
			jumpToPolicyGroup(cali_pi_e, 0x18),
			{
				// Only get a return action every 5 rules and only if it's
				// not the last action.
				Match:   Match().MarkNotClear(0x18),
				Action:  ReturnAction{},
				Comment: []string{"Return on verdict"},
			},
			jumpToPolicyGroup(cali_pi_f, 0),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionOutbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "d", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "e", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "f", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "g", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			jumpToPolicyGroup(cali_po_a, 0),
			jumpToPolicyGroup(cali_po_b, 0x18),
			jumpToPolicyGroup(cali_po_c, 0x18),
			jumpToPolicyGroup(cali_po_d, 0x18),
			jumpToPolicyGroup(cali_po_e, 0x18),
			{
				Match:   Match().MarkNotClear(0x18),
				Action:  ReturnAction{},
				Comment: []string{"Return on verdict"},
			},
			jumpToPolicyGroup(cali_po_f, 0),
			jumpToPolicyGroup(cali_po_g, 0x18),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionOutbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "d", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "e", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "f", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "g", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "h", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "i", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			// Match criteria and return rules get skipped until we hit the
			// first non-staged policy.
			jumpToPolicyGroup(cali_po_c, 0),
			jumpToPolicyGroup(cali_po_d, 0x18),
			jumpToPolicyGroup(cali_po_e, 0x18),
			jumpToPolicyGroup(cali_po_f, 0x18),
			jumpToPolicyGroup(cali_po_g, 0x18),
			{
				Match:   Match().MarkNotClear(0x18),
				Action:  ReturnAction{},
				Comment: []string{"Return on verdict"},
			},
			jumpToPolicyGroup(cali_po_h, 0),
			jumpToPolicyGroup(cali_po_i, 0x18),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionOutbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "d", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "e", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "f", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "g", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			// Match criteria and return rules get skipped until we hit the
			// first non-staged policy.
			jumpToPolicyGroup(cali_po_d, 0),
			jumpToPolicyGroup(cali_po_f, 0x18),
			jumpToPolicyGroup(cali_po_g, 0x18),
		},
	),
	polGroupEntry(
		PolicyGroup{
			Direction: PolicyDirectionOutbound,
			Policies: []*types.PolicyID{
				{Name: "a", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "b", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "c", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "d", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "e", Kind: v3.KindStagedGlobalNetworkPolicy},
				{Name: "f", Kind: v3.KindGlobalNetworkPolicy},
				{Name: "g", Kind: v3.KindGlobalNetworkPolicy},
			},
			Selector: "all()",
		},
		[]generictables.Rule{
			// Match criteria and return rules get skipped until we hit the
			// first non-staged policy.
			jumpToPolicyGroup(cali_po_f, 0),
			jumpToPolicyGroup(cali_po_g, 0x18),
		},
	),
)

func polGroupEntry(group PolicyGroup, rules []generictables.Rule) TableEntry {
	return Entry(fmt.Sprintf("%v", group), group, rules)
}

func jumpToPolicyGroup(target string, clearMark uint32) generictables.Rule {
	match := Match()
	if clearMark != 0 {
		match = Match().MarkClear(clearMark)
	}
	return generictables.Rule{
		Match:  match,
		Action: JumpAction{Target: target},
	}
}

type ruleBuilderOpt func(*ruleBuilder)

func withEgress() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.egress = true
	}
}

func withDenyAction(action generictables.Action, actionStr string) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.denyAction = action
		r.denyActionString = actionStr
	}
}

func withAllowIPIP() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.dropIPIP = false
	}
}

func withAllowVXLAN() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.dropVXLAN = false
	}
}

func withVXLANPort(vxlanPort int) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.vxlanPort = vxlanPort
	}
}

func withPolicies(policies ...string) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.policies = append(r.policies, policies...)
	}
}

func withPolicyGroups(groups ...*PolicyGroup) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.policyGroups = append(r.policyGroups, groups...)
	}
}

func withProfiles(profiles ...string) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.profiles = append(r.profiles, profiles...)
	}
}

func withTierPassAction() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.tierPassAction = true
	}
}

func withQoSPacketRate(rate, burst int64) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.qosControlsEnabled = true
		r.qosPacketRate = rate
		r.qosPacketBurst = burst
	}
}

func withQoSMaxConnections(maxConn int64) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.qosMaxConn = maxConn
	}
}

func withFlowLogs(flowLogsEnabled bool) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.flowLogsEnabled = flowLogsEnabled
	}
}

func withInvalidCTStateDisabled() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.invalidCTStateDisabled = true
	}
}

func withForwardPolicies() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.forForward = true
	}
}

func withUntrackedPolicies() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.forUntrack = true
	}
}

func withPreDNATPolicies() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.forPreDNAT = true
	}
}

func withDisabledEndpoint() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.disabled = true
	}
}

func withConnStateLog(mark uint32) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.connStateLogMark = mark
	}
}

func withDropActionOverride(action string) ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.dropActionOverride = action
	}
}

func forHostEndpoint() ruleBuilderOpt {
	return func(r *ruleBuilder) {
		r.forHostEndpoint = true
		// IPIP and VXLAN must be allowed to/from a host.
		r.dropIPIP = false
		r.dropVXLAN = false
	}
}

type ruleBuilder struct {
	disabled bool

	forHostEndpoint bool
	forForward      bool
	forUntrack      bool
	forPreDNAT      bool

	invalidCTStateDisabled bool
	egress                 bool
	direction              string
	denyAction             generictables.Action
	denyActionString       string

	dropIPIP  bool
	dropVXLAN bool
	vxlanPort int

	policyGroups []*PolicyGroup
	policies     []string
	profiles     []string

	tierPassAction bool

	qosControlsEnabled bool
	qosPacketRate      int64
	qosPacketBurst     int64
	qosMaxConn         int64

	flowLogsEnabled bool

	dropActionOverride string

	connStateLogMark uint32
}

func newRuleBuilder(opts ...ruleBuilderOpt) *ruleBuilder {
	b := &ruleBuilder{
		dropIPIP:  true,
		dropVXLAN: true,
	}
	for _, o := range opts {
		o(b)
	}

	b.direction = "ingress"
	if b.egress {
		b.direction = "egress"
	}
	return b
}

func (b *ruleBuilder) build() []generictables.Rule {
	var rules []generictables.Rule
	if b.disabled {
		return b.getDropActionOverrideRules(Match(), "Endpoint admin disabled")
	}
	// Add rules only if endpoint is not disabled.

	// Initially, add QoS control rules.
	if b.qosControlsEnabled {
		rules = append(rules, b.qosControlRules(b.qosPacketRate, b.qosPacketBurst)...)
	}

	// Add connection tracking rules, unless building rules for host endpoints with untracked policies.
	if !b.forUntrack {
		rules = append(rules, b.conntrackRules()...)
	}

	// Add the rest of QoS control, i.e. max connection rules.
	if b.qosMaxConn > 0 {
		rules = append(rules, b.qosMaxConnectionRule(b.qosMaxConn))
	}

	// Host endpoints get extra failsafe rules except for forward policies.
	if b.forHostEndpoint && !b.forForward {
		rules = append(rules, b.failSafeRule())
	}

	// Clean marks.
	rules = append(rules, clearMarkRule(0x18, ""))

	// Drop VXLAN traffic originating from workloads, if not allowed.
	if b.dropVXLAN && b.direction == "egress" {
		rules = append(rules, b.dropVXLANTunnel())
	}

	// Drop IPIP traffic originating from workloads, if not allowed.
	if b.dropIPIP && b.direction == "egress" {
		rules = append(rules, b.dropIPIPTunnel())
	}

	// Add rules for policies.
	rules = append(rules, b.matchPolicies()...)

	// For host endpoints, profiles are only added for normal policies.
	if b.forHostEndpoint && (b.forForward || b.forUntrack || b.forPreDNAT) {
		return rules
	}

	// Add rules for profiles.
	rules = append(rules, b.matchProfiles()...)
	return rules
}

func (b *ruleBuilder) conntrackRules() []generictables.Rule {
	var rules []generictables.Rule

	if b.connStateLogMark != 0 && !b.forPreDNAT {
		rules = append(rules, generictables.Rule{
			Match: Match().
				ConnMarkMatchesWithMask(b.connStateLogMark, b.connStateLogMark).
				ConntrackState("RELATED,ESTABLISHED"),
			Action: JumpAction{Target: "cali-log-conn"},
		})
	}

	// For PreDNAT policies.
	if b.forHostEndpoint && b.forPreDNAT {
		if b.invalidCTStateDisabled {
			rules = append(rules, conntrackAcceptRule())
			return rules
		}

		rules = append(rules, conntrackRulesWithInvalidStateDisabled()...)
		rules = append(rules, b.conntrackDenyInvalidConnections())
		return rules
	}

	// Host endpoint forward chains return instead of accepting, so that
	// established traffic still reaches the workload chains.
	if b.forHostEndpoint && b.forForward {
		rules = append(rules, conntrackRulesWithInvalidStateDisabled()...)
		if !b.invalidCTStateDisabled {
			rules = append(rules, b.conntrackDenyInvalidConnections())
		}
		return rules
	}

	// For normal policies
	if b.invalidCTStateDisabled {
		rules = append(rules, conntrackRulesWithInvalidStateDisabled()...)
	} else {
		rules = append(rules,
			conntrackAcceptRule(),
			b.conntrackDenyInvalidConnections(),
		)
	}

	return rules
}

func conntrackRulesWithInvalidStateDisabled() []generictables.Rule {
	return []generictables.Rule{
		{
			Match:  Match().ConntrackState("RELATED,ESTABLISHED"),
			Action: SetMarkAction{Mark: 0x8},
		},
		{
			Match:  Match().ConntrackState("RELATED,ESTABLISHED"),
			Action: ReturnAction{},
		},
	}
}

func conntrackAcceptRule() generictables.Rule {
	return generictables.Rule{
		Match:  Match().ConntrackState("RELATED,ESTABLISHED"),
		Action: AcceptAction{},
	}
}

func (b *ruleBuilder) conntrackDenyInvalidConnections() generictables.Rule {
	return generictables.Rule{
		Match:  Match().ConntrackState("INVALID"),
		Action: b.denyAction,
	}
}

func (b *ruleBuilder) dropVXLANTunnel() generictables.Rule {
	// Drop VXLAN traffic originating from workloads, if not allowed.
	return generictables.Rule{
		Match: Match().ProtocolNum(ProtoUDP).
			DestPorts(uint16(b.vxlanPort)),
		Action:  b.denyAction,
		Comment: []string{fmt.Sprintf("%s VXLAN encapped packets originating in workloads", b.denyActionString)},
	}
}

func (b *ruleBuilder) dropIPIPTunnel() generictables.Rule {
	// Drop IPIP traffic originating from workloads, if not allowed.
	return generictables.Rule{
		Match:   Match().ProtocolNum(ProtoIPIP),
		Action:  b.denyAction,
		Comment: []string{fmt.Sprintf("%s IPinIP encapped packets originating in workloads", b.denyActionString)},
	}
}

func (b *ruleBuilder) qosControlRules(rate, burst int64) []generictables.Rule {
	return []generictables.Rule{
		clearMarkRule(0x20, fmt.Sprintf("Clear %v packet rate limit mark", b.direction)),
		{
			Match:   Match(),
			Action:  LimitPacketRateAction{Rate: rate, Burst: burst, Mark: 0x20},
			Comment: []string{fmt.Sprintf("Mark packets within %v packet rate limit", b.direction)},
		},
		{
			Match:   Match().NotMarkMatchesWithMask(0x20, 0x20),
			Action:  DropAction{},
			Comment: []string{fmt.Sprintf("Drop packets over %v packet rate limit", b.direction)},
		},
		clearMarkRule(0x20, fmt.Sprintf("Clear %v packet rate limit mark", b.direction)),
	}
}

func (b *ruleBuilder) qosMaxConnectionRule(conn int64) generictables.Rule {
	return generictables.Rule{
		Match:   Match(),
		Action:  LimitNumConnectionsAction{Num: conn, RejectWith: generictables.RejectWithTCPReset},
		Comment: []string{fmt.Sprintf("Reject connections over %v connection limit", b.direction)},
	}
}

func (b *ruleBuilder) failSafeRule() generictables.Rule {
	if b.egress {
		return generictables.Rule{
			Match:  Match(),
			Action: JumpAction{Target: "cali-failsafe-out"},
		}
	} else {
		return generictables.Rule{
			Match:  Match(),
			Action: JumpAction{Target: "cali-failsafe-in"},
		}
	}
}

func (b *ruleBuilder) nflogAction(dropAction, forProfile bool) generictables.Rule {
	group := 1
	dir := "I" // Ingress
	if b.egress {
		group = 2
		dir = "E" // Egress
	}
	action := "D" // Drop
	if !dropAction {
		action = "P" // Pass
	}
	kind := "P" // Policy
	if forProfile {
		kind = "R" // Profile
	}

	var prefix string
	if forProfile {
		prefix = fmt.Sprintf("%v%v%v", action, kind, dir)
	} else {
		prefix = fmt.Sprintf("%v%v%v|default", action, kind, dir)
	}

	var match generictables.MatchCriteria
	if forProfile {
		match = Match()
	} else {
		match = Match().MarkClear(0x10)
	}

	return generictables.Rule{
		Match:  match,
		Action: NflogAction{Group: uint16(group), Prefix: prefix},
	}
}

func clearMarkRule(mark uint32, comment string) generictables.Rule {
	var comments []string
	if comment != "" {
		comments = append(comments, comment)
	}
	return generictables.Rule{
		Match:   Match(),
		Action:  ClearMarkAction{Mark: mark},
		Comment: comments,
	}
}

func (b *ruleBuilder) matchPolicies() []generictables.Rule {
	var rules []generictables.Rule

	// No policy or policy group defined.
	if len(b.policies) == 0 && len(b.policyGroups) == 0 {
		return rules
	}

	// In these tests, all policies are in the default tier.
	// Add start of tier rule, for the default tier.
	rules = append(rules, clearMarkRule(0x10, "Start of tier default"))

	var endOfTierDrop bool
	// Add rules for policy groups.
	for _, g := range b.policyGroups {
		if g.HasNonStagedPolicies() {
			rules = append(rules, jumpToPolicyGroup(g.ChainName(), 0x10))
			rules = append(rules, returnIfAccepted())
			endOfTierDrop = true
		}
	}

	// Add rules for policies.
	for _, p := range b.policies {
		if strings.Contains(p, "staged:") {
			// Skip staged policies.
			continue
		}
		endOfTierDrop = true
		target := fmt.Sprintf("cali-pi-%v", p)
		if b.egress {
			target = fmt.Sprintf("cali-po-%v", p)
		}
		rules = append(rules, generictables.Rule{
			Match:  Match().MarkClear(0x10),
			Action: JumpAction{Target: target},
		})

		if b.forHostEndpoint && b.forUntrack {
			// Extra NOTRACK action before returning in raw table.
			rules = append(rules, generictables.Rule{
				Match:  Match().MarkSingleBitSet(0x8),
				Action: NoTrackAction{},
			})
		}
		rules = append(rules, returnIfAccepted())
	}

	// No drop actions or profiles in raw table.
	if b.forHostEndpoint && (b.forUntrack || b.forPreDNAT) {
		return rules
	}

	if b.tierPassAction {
		endOfTierDrop = false
	}

	ruleComment := fmt.Sprintf("End of tier default. %s if no policies passed packet", b.denyActionString)
	if b.flowLogsEnabled {
		rules = append(rules, b.nflogAction(endOfTierDrop, false))
	}
	if endOfTierDrop {
		rules = append(rules, b.getDropActionOverrideRules(Match().MarkClear(0x10), ruleComment)...)
	}
	return rules
}

func (b *ruleBuilder) matchProfiles() []generictables.Rule {
	var rules []generictables.Rule
	for _, p := range b.profiles {
		target := fmt.Sprintf("cali-pri-%v", p)
		if b.egress {
			target = fmt.Sprintf("cali-pro-%v", p)
		}
		rules = append(rules,
			generictables.Rule{
				Match:  Match(),
				Action: JumpAction{Target: target},
			},
			generictables.Rule{
				Match:   Match().MarkSingleBitSet(0x8),
				Action:  ReturnAction{},
				Comment: []string{"Return if profile accepted"},
			},
		)
	}

	ruleComment := fmt.Sprintf("%s if no profiles matched", b.denyActionString)
	if b.flowLogsEnabled {
		rules = append(rules, b.nflogAction(true, true))
	}

	rules = append(rules, b.getDropActionOverrideRules(Match(), ruleComment)...)

	return rules
}

func (b *ruleBuilder) getDropActionOverrideRules(matchCriteria generictables.MatchCriteria, comment string) []generictables.Rule {
	var rules []generictables.Rule
	if strings.HasPrefix(b.dropActionOverride, "LOG") {
		rules = append(rules,
			generictables.Rule{
				Match:   matchCriteria,
				Action:  Actions().Log("calico-drop"),
				Comment: []string{comment},
			})
	}
	if strings.HasSuffix(b.dropActionOverride, "ACCEPT") {
		rules = append(rules,
			generictables.Rule{
				Match:   matchCriteria,
				Action:  Actions().Allow(),
				Comment: []string{comment},
			})
	} else {
		rules = append(rules,
			generictables.Rule{
				Match:   matchCriteria,
				Action:  b.denyAction,
				Comment: []string{comment},
			})
	}
	return rules
}

func returnIfAccepted() generictables.Rule {
	return generictables.Rule{
		Match:   Match().MarkSingleBitSet(0x8),
		Action:  ReturnAction{},
		Comment: []string{"Return if policy accepted"},
	}
}

func setEndpointMarkRules(mark, mask uint32) []generictables.Rule {
	return []generictables.Rule{{
		Match:  Match(),
		Action: SetMaskedMarkAction{Mark: mark, Mask: 0xff00},
	}}
}
