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

package validation_test

import (
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestBGPFilter_V4_Validation(t *testing.T) {
	tests := []struct {
		name    string
		obj     client.Object
		wantErr string
	}{
		{
			name: "V4 cidr without matchOperator is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV4: []v3.BGPFilterRuleV4{
						{CIDR: "10.0.0.0/24", Action: v3.Accept},
					},
				},
			},
			wantErr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V4 matchOperator without cidr is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV4: []v3.BGPFilterRuleV4{
						{MatchOperator: v3.MatchOperatorEqual, Action: v3.Accept},
					},
				},
			},
			wantErr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V4 prefixLength without cidr is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV4: []v3.BGPFilterRuleV4{
						{
							PrefixLength: &v3.BGPFilterPrefixLengthV4{Min: ptr.To[int32](24)},
							Action:       v3.Accept,
						},
					},
				},
			},
			wantErr: "cidr is required when prefixLength is set",
		},
		{
			name: "V4 cidr + matchOperator is accepted",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV4: []v3.BGPFilterRuleV4{
						{CIDR: "10.0.0.0/24", MatchOperator: v3.MatchOperatorEqual, Action: v3.Accept},
					},
				},
			},
		},
		{
			name: "V4 invalid action is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV4: []v3.BGPFilterRuleV4{
						{CIDR: "10.0.0.0/24", MatchOperator: v3.MatchOperatorEqual, Action: "InvalidAction"},
					},
				},
			},
			wantErr: "spec.exportV4[0].action",
		},
		{
			name: "V4 invalid CIDR format is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ImportV4: []v3.BGPFilterRuleV4{
						{CIDR: "invalid-cidr", MatchOperator: v3.MatchOperatorEqual, Action: v3.Accept},
					},
				},
			},
			wantErr: "spec.importV4[0].cidr",
		},
		{
			name: "V4 invalid matchOperator is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV4: []v3.BGPFilterRuleV4{
						{CIDR: "10.0.0.0/24", MatchOperator: "InvalidOperator", Action: v3.Accept},
					},
				},
			},
			wantErr: "spec.exportV4[0].matchOperator",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr != "" {
				expectCreateFails(t, tt.obj, tt.wantErr)
			} else {
				expectCreateSucceeds(t, tt.obj)
			}
		})
	}
}

func TestBGPFilter_V6_Validation(t *testing.T) {
	tests := []struct {
		name    string
		obj     client.Object
		wantErr string
	}{
		{
			name: "V6 cidr without matchOperator is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV6: []v3.BGPFilterRuleV6{
						{CIDR: "fd00::/64", Action: v3.Accept},
					},
				},
			},
			wantErr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V6 matchOperator without cidr is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV6: []v3.BGPFilterRuleV6{
						{MatchOperator: v3.MatchOperatorEqual, Action: v3.Accept},
					},
				},
			},
			wantErr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V6 prefixLength without cidr is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV6: []v3.BGPFilterRuleV6{
						{
							PrefixLength: &v3.BGPFilterPrefixLengthV6{Min: ptr.To[int32](64)},
							Action:       v3.Accept,
						},
					},
				},
			},
			wantErr: "cidr is required when prefixLength is set",
		},
		{
			name: "V6 cidr + matchOperator is accepted",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV6: []v3.BGPFilterRuleV6{
						{CIDR: "fd00::/64", MatchOperator: v3.MatchOperatorEqual, Action: v3.Accept},
					},
				},
			},
		},
		{
			// The longest form a valid entry can take, at 49 characters.
			name: "V6 cidr with embedded IPv4 is accepted",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV6: []v3.BGPFilterRuleV6{
						{
							CIDR:          "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128",
							MatchOperator: v3.MatchOperatorEqual,
							Action:        v3.Accept,
						},
					},
				},
			},
		},
		{
			name: "V6 invalid matchOperator is rejected",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{
					ExportV6: []v3.BGPFilterRuleV6{
						{CIDR: "fd00::/64", MatchOperator: "InvalidOperator", Action: v3.Reject},
					},
				},
			},
			wantErr: "spec.exportV6[0].matchOperator",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr != "" {
				expectCreateFails(t, tt.obj, tt.wantErr)
			} else {
				expectCreateSucceeds(t, tt.obj)
			}
		})
	}
}

// Rule, operation and community validation, beyond the CIDR checks above.
func TestBGPFilter_RuleValidation(t *testing.T) {
	tests := []struct {
		name    string
		obj     client.Object
		wantErr string
	}{
		{
			name: "basic valid BGPFilter",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec:       v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{{CIDR: "10.0.0.0/24", MatchOperator: v3.MatchOperatorIn, Action: v3.Accept}}},
			},
		},
		{
			name: "invalid BGPFilter with bad action",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{CIDR: "10.0.0.0/24", Action: "InvalidAction"},
				}},
			},
			wantErr:   "spec.exportV4[0].action",
		},
		{
			name: "invalid BGPFilter with bad CIDR",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ImportV4: []v3.BGPFilterRuleV4{
					{CIDR: "invalid-cidr", Action: v3.Accept},
				}},
			},
			wantErr:   "spec.importV4[0].cidr",
		},
		{
			name: "invalid BGPFilter with matchOperator",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV6: []v3.BGPFilterRuleV6{
					{CIDR: "fd00:1234:abcd::/64", MatchOperator: "InvalidOperator", Action: v3.Reject},
				}},
			},
			wantErr:   "spec.exportV6[0].matchOperator",
		},

		// --- CEL: operations only with Accept ---
		{
			name: "valid operations with Accept action",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{SetPriority: &v3.BGPFilterSetPriority{Value: ptr.To(100)}},
						},
					},
				}},
			},
		},
		{
			name: "invalid operations with Reject action (V4)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Reject,
						Operations: []v3.BGPFilterOperation{
							{SetPriority: &v3.BGPFilterSetPriority{Value: ptr.To(100)}},
						},
					},
				}},
			},
			wantErr:   "operations may only be used with action Accept",
		},
		{
			name: "invalid operations with Reject action (V6)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ImportV6: []v3.BGPFilterRuleV6{
					{
						Action: v3.Reject,
						Operations: []v3.BGPFilterOperation{
							{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65000:100"))}},
						},
					},
				}},
			},
			wantErr:   "operations may only be used with action Accept",
		},

		// --- CEL: exactly one operation field per entry ---
		{
			name: "valid operation with exactly one field (addCommunity)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65000:100"))}},
						},
					},
				}},
			},
		},
		{
			name: "invalid operation with two fields set",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{
								AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65000:100"))},
								SetPriority:  &v3.BGPFilterSetPriority{Value: ptr.To(100)},
							},
						},
					},
				}},
			},
			wantErr:   "must have at most 1",
		},
		{
			name: "invalid operation with all three fields set",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{
								AddCommunity:  &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65000:100"))},
								PrependASPath: &v3.BGPFilterPrependASPath{Prefix: []numorstring.ASNumber{65000}},
								SetPriority:   &v3.BGPFilterSetPriority{Value: ptr.To(100)},
							},
						},
					},
				}},
			},
			wantErr:   "must have at most 1",
		},

		// --- CEL: source not allowed on import rules ---
		{
			name: "valid source on export rule",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Source: v3.BGPFilterSourceRemotePeers, Action: v3.Accept},
				}},
			},
		},
		// --- CEL: community value format validation ---
		{
			name: "valid standard community in match",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ImportV4: []v3.BGPFilterRuleV4{
					{
						Action:      v3.Accept,
						Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"65000:100"}},
					},
				}},
			},
		},
		{
			name: "valid large community in match",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ImportV4: []v3.BGPFilterRuleV4{
					{
						Action:      v3.Accept,
						Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"65000:100:200"}},
					},
				}},
			},
		},
		{
			name: "invalid standard community with value > 65535",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ImportV4: []v3.BGPFilterRuleV4{
					{
						Action:      v3.Accept,
						Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"70000:100"}},
					},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid community with bad format",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ImportV4: []v3.BGPFilterRuleV4{
					{
						Action:      v3.Accept,
						Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"not-a-community"}},
					},
				}},
			},
			wantErr:   "Invalid value",
		},

		// --- AddCommunity value format validation ---
		{
			name: "valid standard community in AddCommunity operation",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("100:200"))}},
						},
					},
				}},
			},
		},
		{
			name: "valid large community in AddCommunity operation",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65000:100:200"))}},
						},
					},
				}},
			},
		},
		{
			name: "invalid AddCommunity with standard community value > 65535",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65536:100"))}},
						},
					},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid AddCommunity with bad format",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{
						Action: v3.Accept,
						Operations: []v3.BGPFilterOperation{
							{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("garbage"))}},
						},
					},
				}},
			},
			wantErr:   "Invalid value",
		},

		// --- Comprehensive community value pattern boundary tests ---

		// Standard community: 16-bit boundary values
		{
			name: "standard community 0:0 (minimum)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"0:0"}}},
				}},
			},
		},
		{
			name: "standard community 65535:65535 (maximum)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"65535:65535"}}},
				}},
			},
		},
		{
			name: "standard community 1:1 (single digit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"1:1"}}},
				}},
			},
		},
		{
			name: "standard community 9999:9999 (4-digit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"9999:9999"}}},
				}},
			},
		},
		{
			name: "standard community 59999:59999 (upper mid range)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"59999:59999"}}},
				}},
			},
		},
		{
			name: "standard community 65535:0 (max:min)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"65535:0"}}},
				}},
			},
		},
		{
			name: "invalid standard community 65536:0 (first component over 16-bit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"65536:0"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid standard community 0:65536 (second component over 16-bit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"0:65536"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid standard community 99999:0 (5-digit over range)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"99999:0"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid standard community 100000:0 (6 digits)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"100000:0"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid standard community with leading zero 01:02",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"01:02"}}},
				}},
			},
			wantErr:   "Invalid value",
		},

		// Large community: 32-bit boundary values
		{
			name: "large community 0:0:0 (minimum)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"0:0:0"}}},
				}},
			},
		},
		{
			name: "large community 4294967295:4294967295:4294967295 (maximum)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"4294967295:4294967295:4294967295"}}},
				}},
			},
		},
		{
			name: "large community 1:1:1 (single digit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"1:1:1"}}},
				}},
			},
		},
		{
			name: "large community 999999999:999999999:999999999 (9-digit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"999999999:999999999:999999999"}}},
				}},
			},
		},
		{
			name: "invalid large community 4294967296:0:0 (first component over 32-bit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"4294967296:0:0"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid large community 0:4294967296:0 (second component over 32-bit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"0:4294967296:0"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid large community 0:0:4294967296 (third component over 32-bit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"0:0:4294967296"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid large community with leading zero 01:02:03",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"01:02:03"}}},
				}},
			},
			wantErr:   "Invalid value",
		},

		// Malformed community strings
		{
			name: "invalid community: empty string",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{""}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid community: single number",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"12345"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid community: four colons",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"1:2:3:4"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid community: non-numeric",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"abc:def"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid community: negative number",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"-1:100"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid community: spaces",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"100 : 200"}}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid community: trailing colon",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Communities: &v3.BGPFilterCommunityMatch{Values: []v3.BGPCommunityValue{"100:200:"}}},
				}},
			},
			wantErr:   "Invalid value",
		},

		// AddCommunity also uses BGPCommunityValue — spot-check boundaries
		{
			name: "AddCommunity with max standard community 65535:65535",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Operations: []v3.BGPFilterOperation{
						{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65535:65535"))}},
					}},
				}},
			},
		},
		{
			name: "AddCommunity with max large community",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Operations: []v3.BGPFilterOperation{
						{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("4294967295:4294967295:4294967295"))}},
					}},
				}},
			},
		},
		{
			name: "invalid AddCommunity 65536:65536 (over 16-bit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Operations: []v3.BGPFilterOperation{
						{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("65536:65536"))}},
					}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid AddCommunity 4294967296:0:0 (over 32-bit)",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Operations: []v3.BGPFilterOperation{
						{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("4294967296:0:0"))}},
					}},
				}},
			},
			wantErr:   "Invalid value",
		},
		{
			name: "invalid AddCommunity with leading zero",
			obj: &v3.BGPFilter{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("bgpfilter")},
				Spec: v3.BGPFilterSpec{ExportV4: []v3.BGPFilterRuleV4{
					{Action: v3.Accept, Operations: []v3.BGPFilterOperation{
						{AddCommunity: &v3.BGPFilterAddCommunity{Value: ptr.To(v3.BGPCommunityValue("0100:200"))}},
					}},
				}},
			},
			wantErr:   "Invalid value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr != "" {
				expectCreateFails(t, tt.obj, tt.wantErr)
			} else {
				expectCreateSucceeds(t, tt.obj)
			}
		})
	}
}
