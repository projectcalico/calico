// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package v3

import (
	"context"
	"strings"
	"testing"
	"time"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/libcalico-go/lib/errors"
)

func init() {
	SetCRDValidationEnabled(true)
}

// crdTestCase defines a single CRD validation test. Each case passes a
// runtime.Object through the full Validate() path and checks whether an
// error containing errSubstr is produced.
type crdTestCase struct {
	name      string
	obj       runtime.Object
	errSubstr string // empty means no error expected
}

// runCRDTests is the shared test runner for CRD validation test tables.
func runCRDTests(t *testing.T, tests []crdTestCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.obj)
			if tt.errSubstr == "" {
				if err != nil {
					t.Errorf("expected no error, got: %v", err)
				}
				return
			}

			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			verr, ok := err.(errors.ErrorValidation)
			if !ok {
				t.Fatalf("expected ErrorValidation, got %T: %v", err, err)
			}
			for _, f := range verr.ErroredFields {
				if strings.Contains(f.Reason, tt.errSubstr) {
					return
				}
			}
			t.Errorf("expected error containing %q, got: %v", tt.errSubstr, err)
		})
	}
}

// TestCRDValidation_Tier tests CEL x-kubernetes-validations on Tier resources.
func TestCRDValidation_Tier(t *testing.T) {
	defaultOrder := apiv3.DefaultTierOrder
	kubeAdminOrder := apiv3.KubeAdminTierOrder
	customOrder := float64(100)
	deny := apiv3.Deny
	pass := apiv3.Pass

	runCRDTests(t, []crdTestCase{
		{
			name: "default tier with Deny passes",
			obj: &apiv3.Tier{
				TypeMeta:   metav1.TypeMeta{Kind: "Tier", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.TierSpec{Order: &defaultOrder, DefaultAction: &deny},
			},
		},
		{
			name: "default tier with Pass fails",
			obj: &apiv3.Tier{
				TypeMeta:   metav1.TypeMeta{Kind: "Tier", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.TierSpec{Order: &defaultOrder, DefaultAction: &pass},
			},
			errSubstr: "default",
		},
		{
			name: "kube-admin tier with Pass passes",
			obj: &apiv3.Tier{
				TypeMeta:   metav1.TypeMeta{Kind: "Tier", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "kube-admin"},
				Spec:       apiv3.TierSpec{Order: &kubeAdminOrder, DefaultAction: &pass},
			},
		},
		{
			name: "kube-admin tier with Deny fails",
			obj: &apiv3.Tier{
				TypeMeta:   metav1.TypeMeta{Kind: "Tier", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "kube-admin"},
				Spec:       apiv3.TierSpec{Order: &kubeAdminOrder, DefaultAction: &deny},
			},
			errSubstr: "kube-admin",
		},
		{
			name: "custom tier with any action passes",
			obj: &apiv3.Tier{
				TypeMeta:   metav1.TypeMeta{Kind: "Tier", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "my-tier"},
				Spec:       apiv3.TierSpec{Order: &customOrder, DefaultAction: &pass},
			},
		},
		{
			// CRD validation should work even without TypeMeta set,
			// since we infer Kind from the Go type.
			name: "without TypeMeta still validates",
			obj: &apiv3.Tier{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.TierSpec{Order: &defaultOrder, DefaultAction: &pass},
			},
			errSubstr: "default",
		},
		{
			name: "default tier with wrong order fails",
			obj: &apiv3.Tier{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.TierSpec{Order: &customOrder, DefaultAction: &deny},
			},
			errSubstr: "default tier order must be 1000000",
		},
		{
			name: "kube-admin tier with wrong order fails",
			obj: &apiv3.Tier{
				ObjectMeta: metav1.ObjectMeta{Name: "kube-admin"},
				Spec:       apiv3.TierSpec{Order: &customOrder, DefaultAction: &pass},
			},
			errSubstr: "kube-admin tier order must be 1000",
		},
		{
			name: "kube-baseline tier with wrong order fails",
			obj: &apiv3.Tier{
				ObjectMeta: metav1.ObjectMeta{Name: "kube-baseline"},
				Spec:       apiv3.TierSpec{Order: &customOrder, DefaultAction: &pass},
			},
			errSubstr: "kube-baseline tier order must be 10000000",
		},
	})
}

// TestCRDValidation_BGPPeer tests OpenAPI schema enum constraints on BGPPeer.
func TestCRDValidation_BGPPeer(t *testing.T) {
	validMode := apiv3.NextHopMode(apiv3.NextHopModeAuto)
	invalidMode := apiv3.NextHopMode("Invalid")

	runCRDTests(t, []crdTestCase{
		{
			name: "valid nextHopMode passes",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec:       apiv3.BGPPeerSpec{NextHopMode: &validMode},
			},
		},
		{
			name: "invalid nextHopMode fails enum",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec:       apiv3.BGPPeerSpec{NextHopMode: &invalidMode},
			},
			errSubstr: "supported values",
		},
	})
}

// TestCRDValidation_BGPPeer_PeerIP tests the CEL XValidation rule on the peerIP
// field, covering valid formats, port boundary values, and edge cases where
// CEL's int() would accept a leading '+' sign or an unbracketed IPv6 address
// would be mistaken for IPv4+port.
func TestCRDValidation_BGPPeer_PeerIP(t *testing.T) {
	const wantErr = "peerIP must be an IP address"
	runCRDTests(t, []crdTestCase{
		{
			name: "empty peerIP passes",
			obj:  &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: ""}},
		},
		{
			name: "plain IPv4 passes",
			obj:  &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "10.0.0.1"}},
		},
		{
			name: "plain IPv6 passes",
			obj:  &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "fd00::1"}},
		},
		{
			name: "IPv4 with port passes",
			obj:  &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "10.0.0.1:179"}},
		},
		{
			name: "IPv6 with port passes",
			obj:  &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "[fd00::1]:179"}},
		},
		{
			name: "IPv4 with max port passes",
			obj:  &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "10.0.0.1:65535"}},
		},
		{
			name: "IPv4 with min port passes",
			obj:  &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "10.0.0.1:1"}},
		},
		{
			name:      "invalid IP fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "notanip"}},
			errSubstr: wantErr,
		},
		{
			name:      "IPv4 with port 0 fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "10.0.0.1:0"}},
			errSubstr: wantErr,
		},
		{
			name:      "IPv4 with port > 65535 fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "10.0.0.1:65536"}},
			errSubstr: wantErr,
		},
		{
			name:      "IPv6 with port 0 fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "[fd00::1]:0"}},
			errSubstr: wantErr,
		},
		{
			name:      "IPv6 with port > 65535 fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "[fd00::1]:65536"}},
			errSubstr: wantErr,
		},
		{
			name:      "IPv4 with signed port +80 fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "10.0.0.1:+80"}},
			errSubstr: wantErr,
		},
		{
			name:      "IPv6 with signed port +80 fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "[fd00::1]:+80"}},
			errSubstr: wantErr,
		},
		{
			name:      "unbracketed IPv6 with port fails",
			obj:       &apiv3.BGPPeer{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Spec: apiv3.BGPPeerSpec{PeerIP: "1:2:3:4:5:6:7:8:179"}},
			errSubstr: wantErr,
		},
	})
}

// TestCRDValidation_BGPPeer_ASNumber tests CEL rules involving asNumber, which
// is a uint32 Go type. Verifies the JSON round-trip in toUnstructured() produces
// the correct int type for CEL evaluation.
func TestCRDValidation_BGPPeer_ASNumber(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "localWorkloadSelector with asNumber passes",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					LocalWorkloadSelector: "color == 'red'",
					ASNumber:              numorstring.ASNumber(65401),
				},
			},
		},
		{
			name: "localWorkloadSelector without asNumber fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					LocalWorkloadSelector: "color == 'red'",
				},
			},
			errSubstr: "asNumber is required",
		},
		{
			name: "peerSelector with asNumber fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerSelector: "has(label)",
					ASNumber:     numorstring.ASNumber(65401),
				},
			},
			errSubstr: "asNumber must be empty",
		},
	})
}

// TestCRDValidation_IPPool tests OpenAPI schema enum constraints on IPPool.
func TestCRDValidation_IPPool(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "valid ipipMode passes",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:     "10.0.0.0/24",
					IPIPMode: apiv3.IPIPModeAlways,
				},
			},
		},
		{
			name: "invalid ipipMode fails enum",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:     "10.0.0.0/24",
					IPIPMode: apiv3.IPIPMode("BadMode"),
				},
			},
			errSubstr: "supported values",
		},
		{
			name: "invalid vxlanMode fails enum",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:      "10.0.0.0/24",
					VXLANMode: apiv3.VXLANMode("BadMode"),
				},
			},
			errSubstr: "supported values",
		},
	})
}

// TestCRDDefaults_Tier verifies that Validate() applies CRD schema defaults
// to Tier objects. The CRD defaults spec.defaultAction to "Deny", which also
// satisfies the CEL rule requiring the 'default' tier to have action "Deny".
func TestCRDDefaults_Tier(t *testing.T) {
	defaultOrder := apiv3.DefaultTierOrder
	tier := &apiv3.Tier{
		TypeMeta:   metav1.TypeMeta{Kind: "Tier", APIVersion: "projectcalico.org/v3"},
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec:       apiv3.TierSpec{Order: &defaultOrder},
	}

	// Without defaulting this would fail CEL validation (default tier
	// requires defaultAction == "Deny").
	if err := Validate(tier); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	if tier.Spec.DefaultAction == nil || *tier.Spec.DefaultAction != apiv3.Deny {
		t.Errorf("expected DefaultAction %q after defaulting, got %v", apiv3.Deny, tier.Spec.DefaultAction)
	}
}

// TestCRDDefaults_IPPool verifies that Validate() defaults
// spec.assignmentMode to "Automatic".
func TestCRDDefaults_IPPool(t *testing.T) {
	pool := &apiv3.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
		Spec:       apiv3.IPPoolSpec{CIDR: "10.0.0.0/24"},
	}

	// IPPool has other struct validation issues but assignmentMode should
	// still be defaulted.
	_ = Validate(pool)

	if pool.Spec.AssignmentMode == nil || *pool.Spec.AssignmentMode != apiv3.Automatic {
		t.Errorf("expected AssignmentMode %q after defaulting, got %v", apiv3.Automatic, pool.Spec.AssignmentMode)
	}
}

// TestCRDDefaults_DoesNotOverwrite verifies that explicit values are not
// overwritten by CRD defaults.
func TestCRDDefaults_DoesNotOverwrite(t *testing.T) {
	customOrder := float64(100)
	allow := apiv3.Allow
	tier := &apiv3.Tier{
		ObjectMeta: metav1.ObjectMeta{Name: "my-tier"},
		Spec:       apiv3.TierSpec{Order: &customOrder, DefaultAction: &allow},
	}

	_ = Validate(tier)

	if *tier.Spec.DefaultAction != apiv3.Allow {
		t.Errorf("expected DefaultAction to remain %q, got %q", apiv3.Allow, *tier.Spec.DefaultAction)
	}
}

// TestCRDDefaults_NetworkPolicy verifies that string fields get defaulted.
// The NetworkPolicy CRD defaults spec.tier to "default".
func TestCRDDefaults_NetworkPolicy(t *testing.T) {
	np := &apiv3.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
		Spec:       apiv3.NetworkPolicySpec{},
	}

	_ = Validate(np)

	if np.Spec.Tier != "default" {
		t.Errorf("expected Tier %q after defaulting, got %q", "default", np.Spec.Tier)
	}
}

// TestCRDDefaults_BGPConfiguration verifies that Validate() defaults
// logSeverityScreen to "Info".
func TestCRDDefaults_BGPConfiguration(t *testing.T) {
	bgp := &apiv3.BGPConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec:       apiv3.BGPConfigurationSpec{},
	}

	_ = Validate(bgp)

	if bgp.Spec.LogSeverityScreen != "Info" {
		t.Errorf("expected LogSeverityScreen %q after defaulting, got %q", "Info", bgp.Spec.LogSeverityScreen)
	}
}

// TestCRDDefaults_FelixConfiguration verifies that Validate() defaults
// nftablesMode to "Auto".
func TestCRDDefaults_FelixConfiguration(t *testing.T) {
	fc := &apiv3.FelixConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec:       apiv3.FelixConfigurationSpec{},
	}

	_ = Validate(fc)

	if fc.Spec.NFTablesMode == nil || *fc.Spec.NFTablesMode != apiv3.NFTablesModeAuto {
		t.Errorf("expected NFTablesMode %q after defaulting, got %v", apiv3.NFTablesModeAuto, fc.Spec.NFTablesMode)
	}
}

// TestCRDDefaults_StagedGlobalNetworkPolicy verifies that multiple defaults
// are applied to the same resource. The CRD defaults both stagedAction to
// "Set" and tier to "default".
func TestCRDDefaults_StagedGlobalNetworkPolicy(t *testing.T) {
	sgnp := &apiv3.StagedGlobalNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-staged-policy"},
		Spec:       apiv3.StagedGlobalNetworkPolicySpec{},
	}

	_ = Validate(sgnp)

	if sgnp.Spec.StagedAction != apiv3.StagedActionSet {
		t.Errorf("expected StagedAction %q after defaulting, got %q", apiv3.StagedActionSet, sgnp.Spec.StagedAction)
	}
	if sgnp.Spec.Tier != "default" {
		t.Errorf("expected Tier %q after defaulting, got %q", "default", sgnp.Spec.Tier)
	}
}

// TestCRDDefaults_StringFieldDoesNotOverwrite verifies that a non-empty
// string field is not overwritten by the CRD default.
func TestCRDDefaults_StringFieldDoesNotOverwrite(t *testing.T) {
	np := &apiv3.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
		Spec:       apiv3.NetworkPolicySpec{Tier: "my-custom-tier"},
	}

	_ = Validate(np)

	if np.Spec.Tier != "my-custom-tier" {
		t.Errorf("expected Tier to remain %q, got %q", "my-custom-tier", np.Spec.Tier)
	}
}

// TestCRDValidation_CombinedWithStructValidation verifies that both Go struct
// validation errors and CRD validation errors are reported together.
func TestCRDValidation_CombinedWithStructValidation(t *testing.T) {
	// Create a 'default' tier with wrong action (CEL error) AND wrong order (struct error).
	pass := apiv3.Pass
	wrongOrder := float64(999)
	tier := &apiv3.Tier{
		TypeMeta:   metav1.TypeMeta{Kind: "Tier", APIVersion: "projectcalico.org/v3"},
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec:       apiv3.TierSpec{Order: &wrongOrder, DefaultAction: &pass},
	}

	err := Validate(tier)
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}

	verr, ok := err.(errors.ErrorValidation)
	if !ok {
		t.Fatalf("expected ErrorValidation, got %T: %v", err, err)
	}

	// Should have at least 2 errors: one from struct validation (wrong order)
	// and one from CEL (wrong defaultAction for 'default' tier).
	if len(verr.ErroredFields) < 2 {
		t.Errorf("expected at least 2 errored fields (struct + CRD), got %d: %v", len(verr.ErroredFields), verr.ErroredFields)
	}

	foundCEL := false
	for _, f := range verr.ErroredFields {
		if strings.Contains(f.Reason, "default") && strings.Contains(f.Reason, "Deny") {
			foundCEL = true
			break
		}
	}
	if !foundCEL {
		t.Errorf("expected CEL error about default tier needing Deny, got: %v", err)
	}
}

// TestCRDValidation_ICMPFields tests the CEL rule that ICMP code requires type.
func TestCRDValidation_ICMPFields(t *testing.T) {
	icmpCode := 3
	icmpType := 8
	icmpProto := numorstring.ProtocolFromString("ICMP")

	runCRDTests(t, []crdTestCase{
		{
			name: "ICMP code without type fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Allow,
							Protocol: &icmpProto,
							ICMP:     &apiv3.ICMPFields{Code: &icmpCode},
						},
					},
				},
			},
			errSubstr: "ICMP code specified without an ICMP type",
		},
		{
			name: "ICMP with both type and code passes",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Allow,
							Protocol: &icmpProto,
							ICMP:     &apiv3.ICMPFields{Type: &icmpType, Code: &icmpCode},
						},
					},
				},
			},
		},
	})
}

// TestCRDValidation_HostEndpoint tests CEL rules on HostEndpointSpec.
func TestCRDValidation_HostEndpoint(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "no interfaceName and no expectedIPs fails",
			obj: &apiv3.HostEndpoint{
				TypeMeta:   metav1.TypeMeta{Kind: "HostEndpoint", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-hep"},
				Spec: apiv3.HostEndpointSpec{
					Node: "node1",
				},
			},
			errSubstr: "at least one of interfaceName or expectedIPs must be specified",
		},
		{
			name: "no node fails",
			obj: &apiv3.HostEndpoint{
				TypeMeta:   metav1.TypeMeta{Kind: "HostEndpoint", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-hep"},
				Spec: apiv3.HostEndpointSpec{
					InterfaceName: "eth0",
				},
			},
			errSubstr: "node must be specified",
		},
		{
			name: "valid with interfaceName and node passes",
			obj: &apiv3.HostEndpoint{
				TypeMeta:   metav1.TypeMeta{Kind: "HostEndpoint", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-hep"},
				Spec: apiv3.HostEndpointSpec{
					Node:          "node1",
					InterfaceName: "eth0",
				},
			},
		},
		{
			name: "valid with expectedIPs and node passes",
			obj: &apiv3.HostEndpoint{
				TypeMeta:   metav1.TypeMeta{Kind: "HostEndpoint", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-hep"},
				Spec: apiv3.HostEndpointSpec{
					Node:        "node1",
					ExpectedIPs: []string{"10.0.0.1"},
				},
			},
		},
	})
}

// TestCRDValidation_BGPFilter tests CEL rules on BGPFilterRuleV4/V6 and
// MinProperties/MaxProperties on BGPFilterOperation.
func TestCRDValidation_BGPFilter(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "V4 CIDR without matchOperator fails",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV4: []apiv3.BGPFilterRuleV4{
						{
							CIDR:   "10.0.0.0/8",
							Action: apiv3.Accept,
						},
					},
				},
			},
			errSubstr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V4 matchOperator without CIDR fails",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV4: []apiv3.BGPFilterRuleV4{
						{
							MatchOperator: apiv3.MatchOperatorIn,
							Action:        apiv3.Accept,
						},
					},
				},
			},
			errSubstr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V4 prefixLength without CIDR fails",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV4: []apiv3.BGPFilterRuleV4{
						{
							PrefixLength: &apiv3.BGPFilterPrefixLengthV4{Min: ptr.To[int32](16)},
							Action:       apiv3.Accept,
						},
					},
				},
			},
			errSubstr: "cidr is required when prefixLength is set",
		},
		{
			name: "V4 both CIDR and matchOperator passes",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV4: []apiv3.BGPFilterRuleV4{
						{
							CIDR:          "10.0.0.0/8",
							MatchOperator: apiv3.MatchOperatorIn,
							Action:        apiv3.Accept,
						},
					},
				},
			},
		},
		{
			name: "V6 CIDR without matchOperator fails",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV6: []apiv3.BGPFilterRuleV6{
						{
							CIDR:   "fd00::/48",
							Action: apiv3.Accept,
						},
					},
				},
			},
			errSubstr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V6 matchOperator without CIDR fails",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV6: []apiv3.BGPFilterRuleV6{
						{
							MatchOperator: apiv3.MatchOperatorEqual,
							Action:        apiv3.Accept,
						},
					},
				},
			},
			errSubstr: "cidr and matchOperator must both be set or both be empty",
		},
		{
			name: "V6 both CIDR and matchOperator passes",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV6: []apiv3.BGPFilterRuleV6{
						{
							CIDR:          "fd00::/48",
							MatchOperator: apiv3.MatchOperatorEqual,
							Action:        apiv3.Accept,
						},
					},
				},
			},
		},
		{
			name: "operation with no fields set fails minProperties",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV4: []apiv3.BGPFilterRuleV4{
						{
							Action:     apiv3.Accept,
							Operations: []apiv3.BGPFilterOperation{{}},
						},
					},
				},
			},
			errSubstr: "must have at least 1 item",
		},
		{
			name: "operation with two fields set fails maxProperties",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV4: []apiv3.BGPFilterRuleV4{
						{
							Action: apiv3.Accept,
							Operations: []apiv3.BGPFilterOperation{
								{
									AddCommunity: &apiv3.BGPFilterAddCommunity{Value: ptr.To(apiv3.BGPCommunityValue("65000:1"))},
									SetPriority:  &apiv3.BGPFilterSetPriority{Value: ptr.To(100)},
								},
							},
						},
					},
				},
			},
			errSubstr: "must have at most 1 item",
		},
		{
			name: "operation with single field passes",
			obj: &apiv3.BGPFilter{
				TypeMeta:   metav1.TypeMeta{Kind: "BGPFilter", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-filter"},
				Spec: apiv3.BGPFilterSpec{
					ExportV4: []apiv3.BGPFilterRuleV4{
						{
							Action: apiv3.Accept,
							Operations: []apiv3.BGPFilterOperation{
								{
									SetPriority: &apiv3.BGPFilterSetPriority{Value: ptr.To(100)},
								},
							},
						},
					},
				},
			},
		},
	})
}

// TestCRDValidation_BGPPeer_CrossField tests the 6 cross-field CEL rules on BGPPeerSpec.
func TestCRDValidation_BGPPeer_CrossField(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "node and nodeSelector both set fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					Node:         "node1",
					NodeSelector: "has(label)",
				},
			},
			errSubstr: "node and nodeSelector cannot both be set",
		},
		{
			name: "peerIP and peerSelector both set fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerIP:       "10.0.0.1",
					PeerSelector: "has(label)",
				},
			},
			errSubstr: "peerIP and peerSelector cannot both be set",
		},
		{
			name: "asNumber and peerSelector both set fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerSelector: "has(label)",
					ASNumber:     numorstring.ASNumber(65401),
				},
			},
			errSubstr: "asNumber must be empty when peerSelector is set",
		},
		{
			name: "localWorkloadSelector without asNumber fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					LocalWorkloadSelector: "color == 'red'",
				},
			},
			errSubstr: "asNumber is required when localWorkloadSelector is set",
		},
		{
			name: "localWorkloadSelector with peerIP fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					LocalWorkloadSelector: "color == 'red'",
					ASNumber:              numorstring.ASNumber(65401),
					PeerIP:                "10.0.0.1",
				},
			},
			errSubstr: "peerIP must be empty when localWorkloadSelector is set",
		},
		{
			name: "localWorkloadSelector with peerSelector fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					LocalWorkloadSelector: "color == 'red'",
					ASNumber:              numorstring.ASNumber(65401),
					PeerSelector:          "has(label)",
				},
			},
			errSubstr: "peerSelector must be empty when localWorkloadSelector is set",
		},
		{
			name: "valid node and peerIP passes",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					Node:   "node1",
					PeerIP: "10.0.0.1",
				},
			},
		},
		{
			name: "reachableBy without peerIP fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerSelector: "all()",
					ReachableBy:  "10.0.0.254",
				},
			},
			errSubstr: "reachableBy must be empty when peerIP is empty",
		},
		{
			name: "reachableBy with peerIP passes",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerIP:      "10.0.0.1",
					ASNumber:    numorstring.ASNumber(64512),
					ReachableBy: "10.0.0.254",
				},
			},
		},
		{
			name: "keepOriginalNextHop with nextHopMode fails",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerIP:              "10.0.0.1",
					ASNumber:            numorstring.ASNumber(64512),
					KeepOriginalNextHop: true,
					NextHopMode:         ptr.To(apiv3.NextHopMode(apiv3.NextHopModeSelf)),
				},
			},
			errSubstr: "keepOriginalNextHop and nextHopMode cannot both be set",
		},
		{
			name: "keepOriginalNextHop alone passes",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerIP:              "10.0.0.1",
					ASNumber:            numorstring.ASNumber(64512),
					KeepOriginalNextHop: true,
				},
			},
		},
		{
			name: "nextHopMode alone passes",
			obj: &apiv3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-peer"},
				Spec: apiv3.BGPPeerSpec{
					PeerIP:      "10.0.0.1",
					ASNumber:    numorstring.ASNumber(64512),
					NextHopMode: ptr.To(apiv3.NextHopMode(apiv3.NextHopModeKeep)),
				},
			},
		},
	})
}

// TestCRDValidation_GlobalNetworkPolicy tests CEL rules on GlobalNetworkPolicySpec.
func TestCRDValidation_GlobalNetworkPolicy(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "doNotTrack and preDNAT both true fails",
			obj: &apiv3.GlobalNetworkPolicy{
				TypeMeta:   metav1.TypeMeta{Kind: "GlobalNetworkPolicy", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					DoNotTrack:     true,
					PreDNAT:        true,
					ApplyOnForward: true,
				},
			},
			errSubstr: "preDNAT and doNotTrack cannot both be true",
		},
		{
			name: "preDNAT with egress rules fails",
			obj: &apiv3.GlobalNetworkPolicy{
				TypeMeta:   metav1.TypeMeta{Kind: "GlobalNetworkPolicy", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					PreDNAT:        true,
					ApplyOnForward: true,
					Egress: []apiv3.Rule{
						{Action: apiv3.Allow},
					},
				},
			},
			errSubstr: "preDNAT policy cannot have any egress rules",
		},
		{
			name: "preDNAT with Egress type fails",
			obj: &apiv3.GlobalNetworkPolicy{
				TypeMeta:   metav1.TypeMeta{Kind: "GlobalNetworkPolicy", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					PreDNAT:        true,
					ApplyOnForward: true,
					Types:          []apiv3.PolicyType{apiv3.PolicyTypeEgress},
				},
			},
			errSubstr: "preDNAT policy cannot have 'Egress' type",
		},
		{
			name: "applyOnForward false with doNotTrack true fails",
			obj: &apiv3.GlobalNetworkPolicy{
				TypeMeta:   metav1.TypeMeta{Kind: "GlobalNetworkPolicy", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					DoNotTrack:     true,
					ApplyOnForward: false,
				},
			},
			errSubstr: "applyOnForward must be true",
		},
		{
			name: "valid preDNAT with ingress and applyOnForward passes",
			obj: &apiv3.GlobalNetworkPolicy{
				TypeMeta:   metav1.TypeMeta{Kind: "GlobalNetworkPolicy", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					PreDNAT:        true,
					ApplyOnForward: true,
					Ingress: []apiv3.Rule{
						{Action: apiv3.Allow},
					},
				},
			},
		},
		{
			name: "GNP selector with global() fails",
			obj: &apiv3.GlobalNetworkPolicy{
				TypeMeta:   metav1.TypeMeta{Kind: "GlobalNetworkPolicy", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					Selector: "global()",
				},
			},
			errSubstr: "global() can only be used in an EntityRule namespaceSelector",
		},
		{
			name: "GNP namespaceSelector with global() fails",
			obj: &apiv3.GlobalNetworkPolicy{
				TypeMeta:   metav1.TypeMeta{Kind: "GlobalNetworkPolicy", APIVersion: "projectcalico.org/v3"},
				ObjectMeta: metav1.ObjectMeta{Name: "test-gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					NamespaceSelector: "global()",
				},
			},
			errSubstr: "global() can only be used in an EntityRule namespaceSelector",
		},
	})
}

// TestCRDValidation_NetworkPolicy_GlobalSelector tests CEL rules on NetworkPolicySpec.
func TestCRDValidation_NetworkPolicy_GlobalSelector(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "NP selector with global() fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-np", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Selector: "global()",
				},
			},
			errSubstr: "global() can only be used in an EntityRule namespaceSelector",
		},
		{
			name: "NP serviceAccountSelector with global() fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-np", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					ServiceAccountSelector: "global()",
				},
			},
			errSubstr: "global() can only be used in an EntityRule namespaceSelector",
		},
		{
			name: "NP with normal selector passes",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-np", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Selector: "all()",
				},
			},
		},
	})
}

// TestCRDValidation_FelixConfiguration tests the CEL rule that routeTableRange
// and routeTableRanges cannot both be set.
func TestCRDValidation_FelixConfiguration(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "routeTableRange and routeTableRanges both set fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.FelixConfigurationSpec{
					RouteTableRange:  &apiv3.RouteTableRange{Min: 1, Max: 250},
					RouteTableRanges: &apiv3.RouteTableRanges{{Min: 1, Max: 250}},
				},
			},
			errSubstr: "routeTableRange and routeTableRanges cannot both be set",
		},
		{
			name: "only routeTableRanges set passes",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.FelixConfigurationSpec{
					RouteTableRanges: &apiv3.RouteTableRanges{{Min: 1, Max: 250}},
				},
			},
		},
	})
}

// TestCRDValidation_BGPConfiguration tests CEL rules on BGPConfigurationSpec
// for nodeMeshPassword and nodeMeshMaxRestartTime.
func TestCRDValidation_BGPConfiguration(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "asNumber 0 fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					ASNumber: ptr.To(numorstring.ASNumber(0)),
				},
			},
			errSubstr: "asNumber",
		},
		{
			name: "asNumber 1 passes",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					ASNumber: ptr.To(numorstring.ASNumber(1)),
				},
			},
		},
		{
			name: "prometheusMetricsPort 0 fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					PrometheusMetricsPort: ptr.To(0),
				},
			},
			errSubstr: "prometheusMetricsPort",
		},
		{
			name: "prometheusMetricsPort 65536 fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					PrometheusMetricsPort: ptr.To(65536),
				},
			},
			errSubstr: "prometheusMetricsPort",
		},
		{
			name: "prometheusMetricsPort 9900 passes",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					PrometheusMetricsEnabled: ptr.To(true),
					PrometheusMetricsPort:    ptr.To(9900),
				},
			},
		},
		{
			name: "prometheusMetricsEnabled on a per-node BGPConfiguration fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "node.node-1"},
				Spec: apiv3.BGPConfigurationSpec{
					PrometheusMetricsEnabled: ptr.To(false),
				},
			},
			errSubstr: "can only be set on the default BGPConfiguration",
		},
		{
			name: "prometheusMetricsPort on a per-node BGPConfiguration fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "node.node-1"},
				Spec: apiv3.BGPConfigurationSpec{
					PrometheusMetricsPort: ptr.To(9901),
				},
			},
			errSubstr: "can only be set on the default BGPConfiguration",
		},
		{
			name: "enabled metrics on the default BGP listenPort fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					PrometheusMetricsEnabled: ptr.To(true),
					PrometheusMetricsPort:    ptr.To(179),
				},
			},
			errSubstr: "prometheusMetricsPort must differ from the BGP listenPort",
		},
		{
			name: "enabled metrics on their default port with BGP listenPort 9900 fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					ListenPort:               9900,
					PrometheusMetricsEnabled: ptr.To(true),
				},
			},
			errSubstr: "prometheusMetricsPort must differ from the BGP listenPort",
		},
		{
			name: "disabled metrics on the BGP listenPort passes",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					ListenPort:               9900,
					PrometheusMetricsEnabled: ptr.To(false),
					PrometheusMetricsPort:    ptr.To(9900),
				},
			},
		},
		{
			name: "nodeMeshPassword with nodeToNodeMeshEnabled false fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					NodeToNodeMeshEnabled: ptr.To(false),
					NodeMeshPassword: &apiv3.BGPPassword{
						SecretKeyRef: nil,
					},
				},
			},
			errSubstr: "nodeMeshPassword cannot be set when nodeToNodeMeshEnabled is false",
		},
		{
			name: "nodeMeshMaxRestartTime with nodeToNodeMeshEnabled false fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					NodeToNodeMeshEnabled:  ptr.To(false),
					NodeMeshMaxRestartTime: &metav1.Duration{Duration: 120 * time.Second},
				},
			},
			errSubstr: "nodeMeshMaxRestartTime cannot be set when nodeToNodeMeshEnabled is false",
		},
		{
			name: "nodeMeshPassword with nodeToNodeMeshEnabled true passes",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					NodeToNodeMeshEnabled: ptr.To(true),
					NodeMeshPassword: &apiv3.BGPPassword{
						SecretKeyRef: nil,
					},
				},
			},
		},
	})
}

// The legacy crd.projectcalico.org CRD, which shares the default-only rule, does not require a spec.
func TestCRDValidation_BGPConfiguration_DefaultOnlyRuleWithoutSpec(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "projectcalico.org/v3",
		"kind":       apiv3.KindBGPConfiguration,
		"metadata":   map[string]any{"name": "node.node-1"},
	}
	for _, err := range (&crdSchemaRegistry{}).DefaultAndValidate(context.Background(), apiv3.KindBGPConfiguration, obj, nil) {
		if strings.Contains(err.Error(), "default BGPConfiguration") {
			t.Errorf("default-only rule failed on a BGPConfiguration without spec: %v", err)
		}
	}
}

// TestCRDValidation_IPPool_CrossField tests CEL cross-field rules on IPPoolSpec.
func TestCRDValidation_IPPool_CrossField(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "IPIP and VXLAN both enabled fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:      "10.0.0.0/24",
					IPIPMode:  apiv3.IPIPModeAlways,
					VXLANMode: apiv3.VXLANModeAlways,
				},
			},
			errSubstr: "ipipMode and vxlanMode cannot both be enabled",
		},
		{
			name: "LoadBalancer use with IPIP enabled fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:        "10.0.0.0/24",
					IPIPMode:    apiv3.IPIPModeAlways,
					AllowedUses: []apiv3.IPPoolAllowedUse{apiv3.IPPoolAllowedUseLoadBalancer},
				},
			},
			errSubstr: "LoadBalancer IP pool cannot have IPIP or VXLAN enabled",
		},
		{
			name: "LoadBalancer combined with Workload use fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:        "10.0.0.0/24",
					AllowedUses: []apiv3.IPPoolAllowedUse{apiv3.IPPoolAllowedUseLoadBalancer, apiv3.IPPoolAllowedUseWorkload},
				},
			},
			errSubstr: "LoadBalancer cannot be combined with Workload or Tunnel",
		},
		{
			name: "IPv6 CIDR with IPIP mode fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:     "fd00::/120",
					IPIPMode: apiv3.IPIPModeAlways,
				},
			},
			errSubstr: "IPIP is not supported on IPv6 pools",
		},
		{
			name: "valid IPv4 with IPIP passes",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:     "10.0.0.0/24",
					IPIPMode: apiv3.IPIPModeAlways,
				},
			},
		},
		{
			name: "LB pool with disableBGPExport fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:             "10.0.0.0/24",
					AllowedUses:      []apiv3.IPPoolAllowedUse{apiv3.IPPoolAllowedUseLoadBalancer},
					DisableBGPExport: true,
					NodeSelector:     "all()",
				},
			},
			errSubstr: "LoadBalancer IP pools cannot disable BGP export",
		},
		{
			name: "LB pool with wrong nodeSelector fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:         "10.0.0.0/24",
					AllowedUses:  []apiv3.IPPoolAllowedUse{apiv3.IPPoolAllowedUseLoadBalancer},
					NodeSelector: "has(node-role)",
				},
			},
			errSubstr: "IP Pool with AllowedUse LoadBalancer must have nodeSelector set to all()",
		},
		{
			name: "LB pool with correct config passes",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:         "10.0.0.0/24",
					AllowedUses:  []apiv3.IPPoolAllowedUse{apiv3.IPPoolAllowedUseLoadBalancer},
					NodeSelector: "all()",
				},
			},
		},
		{
			name: "Tunnel pool with namespaceSelector fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:              "10.0.0.0/24",
					AllowedUses:       []apiv3.IPPoolAllowedUse{apiv3.IPPoolAllowedUseTunnel},
					NamespaceSelector: "has(ns-label)",
				},
			},
			errSubstr: "IP Pool with AllowedUse Tunnel cannot have namespaceSelector",
		},
		{
			name: "nodeSelector with global() fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:         "10.0.0.0/24",
					NodeSelector: "global()",
				},
			},
			errSubstr: "global() selector is not valid for IPPool nodeSelector",
		},
		{
			name: "namespaceSelector with global() fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "test-pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:              "10.0.0.0/24",
					NamespaceSelector: "global()",
				},
			},
			errSubstr: "global() selector is not valid for IPPool namespaceSelector",
		},
	})
}

// TestCRDValidation_Rule tests CEL rules on the Rule type.
func TestCRDValidation_Rule(t *testing.T) {
	udpProto := numorstring.ProtocolFromString("UDP")
	tcpProto := numorstring.ProtocolFromString("TCP")

	runCRDTests(t, []crdTestCase{
		{
			name: "HTTP match with non-TCP protocol fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Allow,
							Protocol: &udpProto,
							HTTP:     &apiv3.HTTPMatch{Methods: []string{"GET"}},
						},
					},
				},
			},
			errSubstr: "rules with HTTP match must have protocol TCP or unset",
		},
		{
			name: "HTTP match on Deny rule fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Deny,
							Protocol: &tcpProto,
							HTTP:     &apiv3.HTTPMatch{Methods: []string{"GET"}},
						},
					},
				},
			},
			errSubstr: "HTTP match is only valid on Allow rules",
		},
		{
			name: "destination ports with destination services fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Allow,
							Protocol: &tcpProto,
							Destination: apiv3.EntityRule{
								Services: &apiv3.ServiceMatch{Name: "my-svc"},
								Ports:    []numorstring.Port{numorstring.SinglePort(80)},
							},
						},
					},
				},
			},
			errSubstr: "ports and notPorts cannot be specified with services",
		},
		{
			name: "valid HTTP match with TCP on Allow rule passes",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Allow,
							Protocol: &tcpProto,
							HTTP:     &apiv3.HTTPMatch{Methods: []string{"GET"}},
						},
					},
				},
			},
		},
	})
}

// TestCRDValidation_Rule_ICMP tests CEL rules for ICMP protocol/ipVersion constraints.
func TestCRDValidation_Rule_ICMP(t *testing.T) {
	icmpProto := numorstring.ProtocolFromString("ICMP")
	icmpv6Proto := numorstring.ProtocolFromString("ICMPv6")
	tcpProto := numorstring.ProtocolFromString("TCP")
	icmpType := 8

	runCRDTests(t, []crdTestCase{
		{
			name: "ICMP fields without ICMP protocol fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Allow,
							Protocol: &tcpProto,
							ICMP:     &apiv3.ICMPFields{Type: &icmpType},
						},
					},
				},
			},
			errSubstr: "ICMP fields require protocol to be ICMP or ICMPv6",
		},
		{
			name: "ICMP fields with ICMP protocol passes",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:   apiv3.Allow,
							Protocol: &icmpProto,
							ICMP:     &apiv3.ICMPFields{Type: &icmpType},
						},
					},
				},
			},
		},
		{
			name: "ICMP protocol with ipVersion 6 fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:    apiv3.Allow,
							Protocol:  &icmpProto,
							IPVersion: ptr.To(6),
						},
					},
				},
			},
			errSubstr: "protocol ICMP requires ipVersion 4",
		},
		{
			name: "ICMPv6 protocol with ipVersion 4 fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:    apiv3.Allow,
							Protocol:  &icmpv6Proto,
							IPVersion: ptr.To(4),
						},
					},
				},
			},
			errSubstr: "protocol ICMPv6 requires ipVersion 6",
		},
		{
			name: "ICMP protocol with ipVersion 4 passes",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action:    apiv3.Allow,
							Protocol:  &icmpProto,
							IPVersion: ptr.To(4),
						},
					},
				},
			},
		},
	})
}

// TestCRDValidation_EntityRule tests CEL rules on the EntityRule type.
func TestCRDValidation_EntityRule(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "services with namespaceSelector fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Services:          &apiv3.ServiceMatch{Name: "svc1"},
								NamespaceSelector: "all()",
							},
						},
					},
				},
			},
			errSubstr: "cannot specify NamespaceSelector and Services on the same rule",
		},
		{
			name: "services with selector fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Services: &apiv3.ServiceMatch{Name: "svc1"},
								Selector: "all()",
							},
						},
					},
				},
			},
			errSubstr: "cannot specify Selector/NotSelector and Services on the same rule",
		},
		{
			name: "services with serviceAccounts fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Services:        &apiv3.ServiceMatch{Name: "svc1"},
								ServiceAccounts: &apiv3.ServiceAccountMatch{Names: []string{"sa1"}},
							},
						},
					},
				},
			},
			errSubstr: "cannot specify ServiceAccounts and Services on the same rule",
		},
		{
			name: "services with nets fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Services: &apiv3.ServiceMatch{Name: "svc1"},
								Nets:     []string{"10.0.0.0/8"},
							},
						},
					},
				},
			},
			errSubstr: "cannot specify Nets/NotNets and Services on the same rule",
		},
		{
			name: "services without name fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Services: &apiv3.ServiceMatch{},
							},
						},
					},
				},
			},
			errSubstr: "must specify a service name",
		},
		{
			name: "selector with global() fails",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Selector: "global()",
							},
						},
					},
				},
			},
			errSubstr: "global() can only be used in an EntityRule namespaceSelector",
		},
		{
			name: "services with name alone passes",
			obj: &apiv3.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "default"},
				Spec: apiv3.NetworkPolicySpec{
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Services: &apiv3.ServiceMatch{Name: "svc1"},
							},
						},
					},
				},
			},
		},
	})
}

// TestCRDValidation_FelixConfig_Addresses tests IPv4/IPv6 address heuristic CEL rules.
func TestCRDValidation_FelixConfig_Addresses(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "natOutgoingAddress with IPv6 fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{NATOutgoingAddress: "fd00::1"},
			},
			errSubstr: "natOutgoingAddress must be a valid IPv4 address",
		},
		{
			name: "natOutgoingAddress with invalid string fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{NATOutgoingAddress: "not-an-ip"},
			},
			errSubstr: "natOutgoingAddress must be a valid IPv4 address",
		},
		{
			name: "natOutgoingAddress with IPv4 passes",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{NATOutgoingAddress: "10.0.0.1"},
			},
		},
		{
			name: "deviceRouteSourceAddressIPv6 with invalid string fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{DeviceRouteSourceAddressIPv6: "not-an-ip"},
			},
			errSubstr: "deviceRouteSourceAddressIPv6 must be a valid IPv6 address",
		},
		{
			name: "deviceRouteSourceAddressIPv6 with IPv4 fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{DeviceRouteSourceAddressIPv6: "10.0.0.1"},
			},
			errSubstr: "deviceRouteSourceAddressIPv6 must be a valid IPv6 address",
		},
		{
			name: "deviceRouteSourceAddressIPv6 with IPv6 passes",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{DeviceRouteSourceAddressIPv6: "fd00::1"},
			},
		},
	})
}

// TestCRDValidation_RouteTableRange tests CEL rules on RouteTableRange.
func TestCRDValidation_RouteTableRange(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "valid range passes",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{RouteTableRange: &apiv3.RouteTableRange{Min: 1, Max: 250}},
			},
		},
		{
			name: "min=0 fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{RouteTableRange: &apiv3.RouteTableRange{Min: 0, Max: 250}},
			},
			errSubstr: "must be a range of route table indices within 1..250",
		},
		{
			name: "max > 250 fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{RouteTableRange: &apiv3.RouteTableRange{Min: 1, Max: 251}},
			},
			errSubstr: "must be a range of route table indices within 1..250",
		},
		{
			name: "min > max fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{RouteTableRange: &apiv3.RouteTableRange{Min: 200, Max: 100}},
			},
			errSubstr: "must be a range of route table indices within 1..250",
		},
	})
}

// TestCRDValidation_RouteTableIDRange tests CEL rules on RouteTableIDRange.
func TestCRDValidation_RouteTableIDRange(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "valid range passes",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{RouteTableRanges: &apiv3.RouteTableRanges{{Min: 1, Max: 100}}},
			},
		},
		{
			name: "min=0 fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{RouteTableRanges: &apiv3.RouteTableRanges{{Min: 0, Max: 100}}},
			},
			errSubstr: "min must be >= 1",
		},
		{
			name: "min > max fails",
			obj: &apiv3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       apiv3.FelixConfigurationSpec{RouteTableRanges: &apiv3.RouteTableRanges{{Min: 200, Max: 100}}},
			},
			errSubstr: "min must not be greater than max",
		},
	})
}

// TestCRDValidation_BGPConfiguration_Communities tests CEL rules for BGP community cross-references.
func TestCRDValidation_BGPConfiguration_Communities(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "communities without prefixAdvertisements fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					Communities: []apiv3.Community{
						{Name: "my-community", Value: "65001:100"},
					},
				},
			},
			errSubstr: "communities are defined but not used in prefixAdvertisements",
		},
		{
			name: "communities with prefixAdvertisements passes",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					Communities: []apiv3.Community{
						{Name: "my-community", Value: "65001:100"},
					},
					PrefixAdvertisements: []apiv3.PrefixAdvertisement{
						{CIDR: "10.0.0.0/24", Communities: []string{"my-community"}},
					},
				},
			},
		},
		{
			name: "prefixAdvertisement referencing undefined community fails",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					Communities: []apiv3.Community{
						{Name: "my-community", Value: "65001:100"},
					},
					PrefixAdvertisements: []apiv3.PrefixAdvertisement{
						{CIDR: "10.0.0.0/24", Communities: []string{"nonexistent"}},
					},
				},
			},
			errSubstr: "community used is invalid or not defined",
		},
		{
			name: "prefixAdvertisement using inline community value passes",
			obj: &apiv3.BGPConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: apiv3.BGPConfigurationSpec{
					PrefixAdvertisements: []apiv3.PrefixAdvertisement{
						{CIDR: "10.0.0.0/24", Communities: []string{"65001:100"}},
					},
				},
			},
		},
	})
}

// TestCRDValidation_ListTypeSet covers the x-kubernetes-list-type: set
// uniqueness invariant, which the kube-apiserver enforces from the structural
// schema rather than from OpenAPI or CEL.
func TestCRDValidation_ListTypeSet(t *testing.T) {
	runCRDTests(t, []crdTestCase{
		{
			name: "networkSet with distinct nets passes",
			obj: &apiv3.NetworkSet{
				ObjectMeta: metav1.ObjectMeta{Name: "netset", Namespace: "default"},
				Spec: apiv3.NetworkSetSpec{
					Nets: []string{"10.0.0.1/32", "10.0.0.2/32"},
				},
			},
		},
		{
			name: "networkSet with a repeated net fails",
			obj: &apiv3.NetworkSet{
				ObjectMeta: metav1.ObjectMeta{Name: "netset", Namespace: "default"},
				Spec: apiv3.NetworkSetSpec{
					Nets: []string{"10.0.0.1/32", "10.0.0.1/32"},
				},
			},
			errSubstr: `Duplicate value: "10.0.0.1/32"`,
		},
		{
			name: "globalNetworkSet with a repeated net fails",
			obj: &apiv3.GlobalNetworkSet{
				ObjectMeta: metav1.ObjectMeta{Name: "gnetset"},
				Spec: apiv3.GlobalNetworkSetSpec{
					Nets: []string{"10.0.0.0/8", "10.0.0.0/8"},
				},
			},
			errSubstr: `Duplicate value: "10.0.0.0/8"`,
		},
		{
			name: "entity rule with a repeated net fails",
			obj: &apiv3.GlobalNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "gnp"},
				Spec: apiv3.GlobalNetworkPolicySpec{
					Selector: "all()",
					Ingress: []apiv3.Rule{
						{
							Action: apiv3.Allow,
							Source: apiv3.EntityRule{
								Nets: []string{"10.0.0.0/8", "10.0.0.0/8"},
							},
						},
					},
				},
			},
			errSubstr: `Duplicate value: "10.0.0.0/8"`,
		},
		{
			name: "ipPool with a repeated allowedUse fails",
			obj: &apiv3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "pool"},
				Spec: apiv3.IPPoolSpec{
					CIDR:        "192.168.0.0/16",
					AllowedUses: []apiv3.IPPoolAllowedUse{apiv3.IPPoolAllowedUseWorkload, apiv3.IPPoolAllowedUseWorkload},
				},
			},
			errSubstr: `Duplicate value: "Workload"`,
		},
	})
}
