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
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// These three were defaulted on write by libcalico-go, which the native CRD path
// does not run. The values match Felix's own built-in defaults.
func TestFelixConfiguration_SchemaDefaults(t *testing.T) {
	name := uniqueName("felixconfig-defaults")
	mustCreate(t, &v3.FelixConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       v3.FelixConfigurationSpec{},
	})

	got := &v3.FelixConfiguration{}
	if err := testClient.Get(context.Background(), client.ObjectKey{Name: name}, got); err != nil {
		t.Fatalf("failed to get config: %v", err)
	}

	if got.Spec.FloatingIPs == nil || *got.Spec.FloatingIPs != v3.FloatingIPsDisabled {
		t.Errorf("expected spec.floatingIPs=%q, got %v", v3.FloatingIPsDisabled, got.Spec.FloatingIPs)
	}
	if got.Spec.BPFConnectTimeLoadBalancing == nil || *got.Spec.BPFConnectTimeLoadBalancing != v3.BPFConnectTimeLBTCP {
		t.Errorf("expected spec.bpfConnectTimeLoadBalancing=%q, got %v", v3.BPFConnectTimeLBTCP, got.Spec.BPFConnectTimeLoadBalancing)
	}
	if got.Spec.BPFHostNetworkedNATWithoutCTLB == nil || *got.Spec.BPFHostNetworkedNATWithoutCTLB != v3.BPFHostNetworkedNATEnabled {
		t.Errorf("expected spec.bpfHostNetworkedNATWithoutCTLB=%q, got %v", v3.BPFHostNetworkedNATEnabled, got.Spec.BPFHostNetworkedNATWithoutCTLB)
	}
}

// Felix treats an absent programClusterRoutes as EnabledIPIPOnly, so the schema default puts that
// in the datastore where a reader can see it.
func TestFelixConfiguration_ProgramClusterRoutesDefault(t *testing.T) {
	defaulted := uniqueName("felixconfig-cluster-routes")
	mustCreate(t, &v3.FelixConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: defaulted},
		Spec:       v3.FelixConfigurationSpec{},
	})

	got := &v3.FelixConfiguration{}
	if err := testClient.Get(context.Background(), client.ObjectKey{Name: defaulted}, got); err != nil {
		t.Fatalf("failed to get config: %v", err)
	}
	if got.Spec.ProgramClusterRoutes == nil || *got.Spec.ProgramClusterRoutes != v3.EnabledIPIPOnly {
		t.Errorf("expected spec.programClusterRoutes=%q, got %v", v3.EnabledIPIPOnly, got.Spec.ProgramClusterRoutes)
	}

	explicit := uniqueName("felixconfig-cluster-routes")
	mustCreate(t, &v3.FelixConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: explicit},
		Spec:       v3.FelixConfigurationSpec{ProgramClusterRoutes: ptr.To(v3.Disabled)},
	})

	got = &v3.FelixConfiguration{}
	if err := testClient.Get(context.Background(), client.ObjectKey{Name: explicit}, got); err != nil {
		t.Fatalf("failed to get config: %v", err)
	}
	if got.Spec.ProgramClusterRoutes == nil || *got.Spec.ProgramClusterRoutes != v3.Disabled {
		t.Errorf("expected spec.programClusterRoutes=%q, got %v", v3.Disabled, got.Spec.ProgramClusterRoutes)
	}
}

func TestFelixConfiguration_Validation(t *testing.T) {
	tests := []struct {
		name    string
		obj     client.Object
		wantErr string
	}{
		{
			name: "routeTableRange and routeTableRanges both set is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec: v3.FelixConfigurationSpec{
					RouteTableRange:  &v3.RouteTableRange{Min: 1, Max: 250},
					RouteTableRanges: &v3.RouteTableRanges{{Min: 1, Max: 250}},
				},
			},
			wantErr: "routeTableRange and routeTableRanges cannot both be set",
		},
		{
			name: "routeTableRange alone is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec: v3.FelixConfigurationSpec{
					RouteTableRange: &v3.RouteTableRange{Min: 1, Max: 250},
				},
			},
		},
		{
			name: "routeTableRanges alone is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec: v3.FelixConfigurationSpec{
					RouteTableRanges: &v3.RouteTableRanges{{Min: 1, Max: 250}},
				},
			},
		},
		{
			name: "natOutgoingAddress with IPv6 is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{NATOutgoingAddress: "fd00::1"},
			},
			wantErr: "natOutgoingAddress must be a valid IPv4 address",
		},
		{
			name: "natOutgoingAddress with invalid string is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{NATOutgoingAddress: "not-an-ip"},
			},
			wantErr: "natOutgoingAddress must be a valid IPv4 address",
		},
		{
			name: "natOutgoingAddress with IPv4 is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{NATOutgoingAddress: "10.0.0.1"},
			},
		},
		{
			name: "deviceRouteSourceAddress with IPv6 is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{DeviceRouteSourceAddress: "fd00::1"},
			},
			wantErr: "deviceRouteSourceAddress must be a valid IPv4 address",
		},
		{
			name: "deviceRouteSourceAddress with invalid string is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{DeviceRouteSourceAddress: "not-an-ip"},
			},
			wantErr: "deviceRouteSourceAddress must be a valid IPv4 address",
		},
		{
			name: "deviceRouteSourceAddressIPv6 with IPv4 is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{DeviceRouteSourceAddressIPv6: "10.0.0.1"},
			},
			wantErr: "deviceRouteSourceAddressIPv6 must be a valid IPv6 address",
		},
		{
			name: "deviceRouteSourceAddressIPv6 with invalid string is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{DeviceRouteSourceAddressIPv6: "not-an-ip"},
			},
			wantErr: "deviceRouteSourceAddressIPv6 must be a valid IPv6 address",
		},
		{
			name: "deviceRouteSourceAddressIPv6 with IPv6 is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{DeviceRouteSourceAddressIPv6: "fd00::1"},
			},
		},
		{
			name: "routeTableRange min=0 is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRange: &v3.RouteTableRange{Min: 0, Max: 250}},
			},
			wantErr: "must be a range of route table indices within 1..250",
		},
		{
			name: "routeTableRange max > 250 is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRange: &v3.RouteTableRange{Min: 1, Max: 251}},
			},
			wantErr: "must be a range of route table indices within 1..250",
		},
		{
			name: "routeTableRange min > max is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRange: &v3.RouteTableRange{Min: 200, Max: 100}},
			},
			wantErr: "must be a range of route table indices within 1..250",
		},
		{
			name: "routeTableIDRange min=0 is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRanges: &v3.RouteTableRanges{{Min: 0, Max: 100}}},
			},
			wantErr: "min must be >= 1",
		},
		{
			name: "routeTableIDRange min > max is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRanges: &v3.RouteTableRanges{{Min: 200, Max: 100}}},
			},
			wantErr: "min must not be greater than max",
		},
		{
			name: "routeTableIDRange max above 32 bits is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRanges: &v3.RouteTableRanges{{Min: 4294967000, Max: 4294967296}}},
			},
			wantErr: "max must be <= 4294967295",
		},
		{
			name: "routeTableRanges covering 65535 tables is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRanges: &v3.RouteTableRanges{{Min: 1, Max: 252}, {Min: 256, Max: 65538}}},
			},
		},
		{
			name: "routeTableRanges covering more than 65535 tables is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{RouteTableRanges: &v3.RouteTableRanges{{Min: 1, Max: 252}, {Min: 256, Max: 65539}}},
			},
			wantErr: "routeTableRanges must cover at most 65535 tables in total",
		},
		{
			name: "kubeNodePortRanges with numeric ports and ranges is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec: v3.FelixConfigurationSpec{KubeNodePortRanges: &[]numorstring.Port{
					numorstring.SinglePort(30000),
					{MinPort: 30001, MaxPort: 32767},
				}},
			},
		},
		{
			name: "kubeNodePortRanges with a named port is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{KubeNodePortRanges: &[]numorstring.Port{{PortName: "http"}}},
			},
			wantErr: "kubeNodePortRanges must not contain named ports",
		},
		{
			name: "externalNodesList with IPv4 CIDRs and addresses is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{ExternalNodesCIDRList: &[]string{"10.0.0.0/24", "192.168.1.1"}},
			},
		},
		{
			name: "externalNodesList with an IPv6 CIDR is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{ExternalNodesCIDRList: &[]string{"fd00::/64"}},
			},
			wantErr: "externalNodesList entries must be IPv4 CIDRs or IPv4 addresses",
		},
		{
			name: "externalNodesList with an invalid CIDR is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{ExternalNodesCIDRList: &[]string{"10.0.0.0/33"}},
			},
			wantErr: "externalNodesList entries must be IPv4 CIDRs or IPv4 addresses",
		},
		{
			name: "openstackRegion that is a DNS label is accepted",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{OpenstackRegion: strings.Repeat("r", 46)},
			},
		},
		{
			name: "openstackRegion longer than 46 characters is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{OpenstackRegion: strings.Repeat("r", 47)},
			},
			wantErr: "spec.openstackRegion: Too long",
		},
		{
			name: "openstackRegion that is not a DNS label is rejected",
			obj: &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: uniqueName("felixconfig")},
				Spec:       v3.FelixConfigurationSpec{OpenstackRegion: "Region_One"},
			},
			wantErr: "spec.openstackRegion: Invalid value",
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

// Most bounds come from the libcalico-go struct tags, which only the calicoctl
// path enforced before they reached the schema.
func TestFelixConfiguration_NumericBounds(t *testing.T) {
	bounded := []struct {
		field string
		min   int64
		max   int64
	}{
		{field: "debugPort", min: 0, max: 65535},
		{field: "bpfExtToServiceConnmark", min: 0, max: 4294967295},
		{field: "bpfKubeProxyHealthzPort", min: 0, max: 65535},
		{field: "ipv4NormalRoutePriority", min: 1, max: 2147483646},
		{field: "ipv4ElevatedRoutePriority", min: 1, max: 2147483646},
		{field: "ipv6NormalRoutePriority", min: 1, max: 2147483646},
		{field: "ipv6ElevatedRoutePriority", min: 1, max: 2147483646},
		{field: "wireguardListeningPort", min: 1, max: 65535},
		{field: "wireguardListeningPortV6", min: 1, max: 65535},
		{field: "wireguardRoutingRulePriority", min: 1, max: 32765},
		{field: "bpfMaglevMaxEndpointsPerService", min: 1, max: 3000},
		{field: "bpfMaglevMaxServices", min: 1, max: 3000},
		{field: "metadataPort", min: 0, max: 65535},
		{field: "healthPort", min: 0, max: 65535},
		{field: "prometheusMetricsPort", min: 0, max: 65535},
		{field: "vxlanPort", min: 1, max: 65535},
		{field: "vxlanVNI", min: 1, max: 16777215},
		{field: "deviceRouteProtocol", min: 0, max: 255},
		{field: "maxIpsetSize", min: 1024, max: 4294967295},
		{field: "bpfMapSizeNATFrontend", min: 1024, max: 4294967295},
		{field: "bpfMapSizeNATBackend", min: 1024, max: 4294967295},
		{field: "bpfMapSizeNATAffinity", min: 1024, max: 4294967295},
		{field: "bpfMapSizeRoute", min: 1024, max: 4294967295},
		{field: "bpfMapSizeConntrack", min: 1024, max: 4294967295},
		{field: "bpfMapSizeConntrackCleanupQueue", min: 1024, max: 4294967295},
		{field: "bpfMapSizeIPSets", min: 1024, max: 4294967295},
		{field: "bpfMapSizeIfState", min: 128, max: 4294967295},
		{field: "bpfMapSizePerCpuConntrack", min: 0, max: 4294967295},
	}

	newConfig := func(field string, value int64) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "projectcalico.org/v3",
				"kind":       "FelixConfiguration",
				"metadata":   map[string]interface{}{"name": uniqueName("felixconfig")},
				"spec":       map[string]interface{}{field: value},
			},
		}
	}

	for _, b := range bounded {
		t.Run(b.field+" below minimum", func(t *testing.T) {
			expectCreateFails(t, newConfig(b.field, b.min-1), b.field)
		})
		t.Run(b.field+" above maximum", func(t *testing.T) {
			expectCreateFails(t, newConfig(b.field, b.max+1), b.field)
		})
		t.Run(b.field+" at the bounds", func(t *testing.T) {
			expectCreateSucceeds(t, newConfig(b.field, b.min))
			expectCreateSucceeds(t, newConfig(b.field, b.max))
		})
	}
}

// A failsafe port is a uint16, so a stored value outside that range can't be
// decoded and breaks every reader of the FelixConfiguration list.
func TestFelixConfiguration_FailsafePortBounds(t *testing.T) {
	newConfig := func(field string, port int64) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "projectcalico.org/v3",
				"kind":       "FelixConfiguration",
				"metadata":   map[string]interface{}{"name": uniqueName("felixconfig")},
				"spec": map[string]interface{}{
					field: []interface{}{
						map[string]interface{}{"protocol": "tcp", "port": port},
					},
				},
			},
		}
	}

	for _, field := range []string{"failsafeInboundHostPorts", "failsafeOutboundHostPorts"} {
		t.Run(field+" below minimum", func(t *testing.T) {
			expectCreateFails(t, newConfig(field, 0), "port")
		})
		t.Run(field+" negative", func(t *testing.T) {
			expectCreateFails(t, newConfig(field, -1), "port")
		})
		t.Run(field+" above maximum", func(t *testing.T) {
			expectCreateFails(t, newConfig(field, 65536), "port")
		})
		t.Run(field+" at the bounds", func(t *testing.T) {
			expectCreateSucceeds(t, newConfig(field, 1))
			expectCreateSucceeds(t, newConfig(field, 65535))
		})
	}
}

func newFailsafeConfig(field string, entries ...map[string]interface{}) *unstructured.Unstructured {
	items := make([]interface{}, len(entries))
	for i, e := range entries {
		items[i] = e
	}
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "projectcalico.org/v3",
			"kind":       "FelixConfiguration",
			"metadata":   map[string]interface{}{"name": uniqueName("felixconfig")},
			"spec":       map[string]interface{}{field: items},
		},
	}
}

// Felix lowercases the protocol and accepts only tcp and udp; an empty protocol
// means tcp. It parses the net with ParseCIDROrIP, so a bare address is as valid
// as a CIDR.
func TestFelixConfiguration_FailsafeEntryValidation(t *testing.T) {
	const (
		protocolErr = "protocol must be TCP or UDP"
		netErr      = "net must be an IP address or CIDR"
	)

	tests := []struct {
		name     string
		protocol string
		net      string
		wantErr  string
	}{
		{name: "uppercase TCP", protocol: "TCP"},
		{name: "lowercase udp", protocol: "udp"},
		{name: "mixed case Tcp", protocol: "Tcp"},
		{name: "empty protocol", protocol: ""},
		{name: "SCTP", protocol: "SCTP", wantErr: protocolErr},
		{name: "unknown protocol", protocol: "icmp", wantErr: protocolErr},
		{name: "IPv4 CIDR", protocol: "TCP", net: "10.0.0.0/8"},
		{name: "IPv6 CIDR", protocol: "TCP", net: "fd00::/64"},
		{name: "bare IPv4 address", protocol: "TCP", net: "10.0.0.1"},
		{name: "unmasked CIDR", protocol: "TCP", net: "10.0.0.1/8"},
		{name: "prefix length out of range", protocol: "TCP", net: "10.0.0.0/33", wantErr: netErr},
		{name: "net not an address", protocol: "TCP", net: "garbage", wantErr: netErr},
	}

	for _, field := range []string{"failsafeInboundHostPorts", "failsafeOutboundHostPorts"} {
		for _, tt := range tests {
			t.Run(field+" "+tt.name, func(t *testing.T) {
				entry := map[string]interface{}{"port": int64(22), "protocol": tt.protocol}
				if tt.net != "" {
					entry["net"] = tt.net
				}
				obj := newFailsafeConfig(field, entry)
				if tt.wantErr != "" {
					expectCreateFails(t, obj, tt.wantErr)
				} else {
					expectCreateSucceeds(t, obj)
				}
			})
		}
	}
}

var invalidFailsafeEntry = map[string]interface{}{"protocol": "SCTP", "port": int64(22), "net": "garbage"}

// Failsafe entries stored before the protocol and net rules existed must not
// block updates that leave the failsafe list alone.  Ratcheting only applies to
// an object that is already stored, and the CRD now refuses to create one with an
// invalid entry, so the test stores it under a CRD without the rules, as an
// upgrade would.
func TestFelixConfiguration_FailsafeEntryValidationRatchets(t *testing.T) {
	ctx := context.Background()

	stored := newFailsafeConfig("failsafeInboundHostPorts", invalidFailsafeEntry)
	withoutFailsafeEntryRules(t, func() {
		mustCreate(t, stored)
	})

	t.Run("unrelated field change is allowed", func(t *testing.T) {
		if err := testClient.Get(ctx, client.ObjectKeyFromObject(stored), stored); err != nil {
			t.Fatalf("failed to get object: %v", err)
		}
		_ = unstructured.SetNestedField(stored.Object, "Debug", "spec", "logSeverityScreen")
		if err := testClient.Update(ctx, stored); err != nil {
			t.Fatalf("expected update to succeed but got: %v", err)
		}
	})

	t.Run("failsafe list change is validated", func(t *testing.T) {
		if err := testClient.Get(ctx, client.ObjectKeyFromObject(stored), stored); err != nil {
			t.Fatalf("failed to get object: %v", err)
		}
		_ = unstructured.SetNestedSlice(stored.Object, []interface{}{
			invalidFailsafeEntry,
			map[string]interface{}{"protocol": "TCP", "port": int64(179)},
		}, "spec", "failsafeInboundHostPorts")
		expectUpdateFails(t, stored, "protocol must be TCP or UDP")
	})
}

// withoutFailsafeEntryRules runs fn while the FelixConfiguration CRD lacks the
// failsafeInboundHostPorts protocol and net rules, then restores the real CRD.
func withoutFailsafeEntryRules(t *testing.T, fn func()) {
	t.Helper()
	ctx := context.Background()

	crd := &unstructured.Unstructured{}
	crd.SetAPIVersion("apiextensions.k8s.io/v1")
	crd.SetKind("CustomResourceDefinition")
	if err := testClient.Get(ctx, client.ObjectKey{Name: "felixconfigurations.projectcalico.org"}, crd); err != nil {
		t.Fatalf("failed to get CRD: %v", err)
	}
	originalSpec, _, _ := unstructured.NestedMap(crd.Object, "spec")

	setCRDSpec := func(spec map[string]interface{}) {
		t.Helper()
		if err := testClient.Get(ctx, client.ObjectKeyFromObject(crd), crd); err != nil {
			t.Fatalf("failed to get CRD: %v", err)
		}
		if err := unstructured.SetNestedMap(crd.Object, spec, "spec"); err != nil {
			t.Fatalf("failed to set CRD spec: %v", err)
		}
		if err := testClient.Update(ctx, crd); err != nil {
			t.Fatalf("failed to update CRD: %v", err)
		}
	}
	// The apiserver picks up a CRD schema change asynchronously, so probe until
	// an invalid entry is accepted or rejected as expected.
	waitForRules := func(wantRules bool) {
		t.Helper()
		for range 100 {
			probe := newFailsafeConfig("failsafeInboundHostPorts", invalidFailsafeEntry)
			err := testClient.Create(ctx, probe)
			if err == nil {
				_ = testClient.Delete(ctx, probe)
			}
			if (err != nil) == wantRules {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("CRD schema change did not take effect")
	}

	unvalidatedSpec := runtime.DeepCopyJSON(originalSpec)
	itemsPath := []string{"schema", "openAPIV3Schema", "properties", "spec", "properties", "failsafeInboundHostPorts", "items", "properties"}
	versions, _, _ := unstructured.NestedSlice(unvalidatedSpec, "versions")
	for _, v := range versions {
		version := v.(map[string]interface{})
		items, _, _ := unstructured.NestedMap(version, itemsPath...)
		for _, prop := range []string{"protocol", "net"} {
			unstructured.RemoveNestedField(items, prop, "x-kubernetes-validations")
			unstructured.RemoveNestedField(items, prop, "maxLength")
		}
		if err := unstructured.SetNestedMap(version, items, itemsPath...); err != nil {
			t.Fatalf("failed to strip validations: %v", err)
		}
	}
	_ = unstructured.SetNestedSlice(unvalidatedSpec, versions, "versions")

	setCRDSpec(unvalidatedSpec)
	defer func() {
		setCRDSpec(originalSpec)
		waitForRules(true)
	}()
	waitForRules(false)

	fn()
}

// Felix compiles these with regexp.Compile. The schema rule evaluates each value
// as a regexp, so the rejection carries the parse error rather than a rule message.
func TestFelixConfiguration_RegexpFields(t *testing.T) {
	fields := []string{
		"logDebugFilenameRegex",
		"nftablesFlowTableDataIfacePattern",
		"bpfDataIfacePattern",
		"bpfL3IfacePattern",
		"bpfDisableGROForIfaces",
		"mtuIfacePattern",
	}

	newConfig := func(field, value string) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]interface{}{
				"apiVersion": "projectcalico.org/v3",
				"kind":       "FelixConfiguration",
				"metadata":   map[string]interface{}{"name": uniqueName("felixconfig")},
				"spec":       map[string]interface{}{field: value},
			},
		}
	}

	for _, field := range fields {
		t.Run(field+" valid regexp", func(t *testing.T) {
			expectCreateSucceeds(t, newConfig(field, "^(en.*|eth[0-9]+)$"))
		})
		t.Run(field+" invalid regexp", func(t *testing.T) {
			expectCreateFails(t, newConfig(field, "eth["), "error parsing regexp")
		})
	}
}

// notADuration is how CEL reports a string that duration() can't parse.
const notADuration = "type conversion error from 'string' to 'google.protobuf.Duration'"

// TestFelixConfiguration_Durations feeds raw strings to the duration fields. A
// typed object can't carry a string that metav1.Duration fails to decode, and a
// stored object like that breaks every client that lists FelixConfigurations.
func TestFelixConfiguration_Durations(t *testing.T) {
	for _, tc := range []struct {
		field, value string
		wantErr      string
	}{
		{field: "routeRefreshInterval", value: "90s"},
		{field: "routeRefreshInterval", value: "1m30s"},
		{field: "routeRefreshInterval", value: "1.5s"},
		{field: "routeRefreshInterval", value: "250ms"},
		{field: "routeRefreshInterval", value: "0s"},
		{field: "routeRefreshInterval", value: "-1s", wantErr: "must be a non-negative duration"},
		{field: "routeRefreshInterval", value: "5", wantErr: notADuration},
		{field: "routeRefreshInterval", value: `1\x5s`, wantErr: notADuration},
		{field: "routeRefreshInterval", value: "", wantErr: notADuration},

		{field: "netlinkTimeout", value: "10s"},
		{field: "netlinkTimeout", value: "0s", wantErr: "must be a positive duration"},
		{field: "usageReportingInterval", value: "0s", wantErr: "must be a positive duration"},
		{field: "flowLogsFlushInterval", value: "0s", wantErr: "must be a positive duration"},
		{field: "endpointReportingDelay", value: "0s", wantErr: "must be a positive duration"},

		{field: "bpfKubeProxyMinSyncPeriod", value: "0s"},
		{field: "bpfKubeProxyMinSyncPeriod", value: "1h"},
		{field: "bpfKubeProxyMinSyncPeriod", value: "61m", wantErr: "must be a duration between 0s and 1h"},
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			checkFelixConfigSpec(t, map[string]any{tc.field: tc.value}, tc.wantErr)
		})
	}

	t.Run("healthTimeoutOverrides", func(t *testing.T) {
		checkFelixConfigSpec(t, map[string]any{
			"healthTimeoutOverrides": []any{map[string]any{"name": "CalculationGraph", "timeout": "-1s"}},
		}, "must be a non-negative duration")
	})
}

// TestFelixConfiguration_AllDurationsValidated makes sure a new duration field
// can't be added without a rule that rejects an undecodable value.
func TestFelixConfiguration_AllDurationsValidated(t *testing.T) {
	durationType := reflect.TypeFor[*metav1.Duration]()
	specType := reflect.TypeFor[v3.FelixConfigurationSpec]()
	for i := range specType.NumField() {
		f := specType.Field(i)
		if f.Type != durationType {
			continue
		}
		jsonName, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		t.Run(jsonName, func(t *testing.T) {
			checkFelixConfigSpec(t, map[string]any{jsonName: "5"}, notADuration)
		})
	}
}

// checkFelixConfigSpec creates a FelixConfiguration with the given raw spec and
// checks that it is rejected with wantErr, or accepted if wantErr is empty.
func checkFelixConfigSpec(t *testing.T, spec map[string]any, wantErr string) {
	t.Helper()
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "projectcalico.org/v3",
		"kind":       "FelixConfiguration",
		"metadata":   map[string]any{"name": uniqueName("felixconfig")},
		"spec":       spec,
	}}
	if wantErr == "" {
		expectCreateSucceeds(t, obj)
		return
	}
	expectCreateFails(t, obj, wantErr)
}

func TestFelixConfiguration_IntegerRules(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    map[string]any
		wantErr string
	}{
		{name: "bpfExportBufferSizeMB zero", spec: map[string]any{"bpfExportBufferSizeMB": int64(0)}, wantErr: "greater than or equal to 1"},

		{name: "vxlanMTU auto", spec: map[string]any{"vxlanMTU": int64(0)}},
		{name: "vxlanMTU 68", spec: map[string]any{"vxlanMTU": int64(68)}},
		{name: "vxlanMTU too small", spec: map[string]any{"vxlanMTU": int64(67)}, wantErr: "must be 0 (auto-detect) or at least 68"},
		{name: "wireguardMTUV6 too small", spec: map[string]any{"wireguardMTUV6": int64(1279)}, wantErr: "must be 0 (auto-detect) or at least 1280"},

		{name: "bpfMapSizePerCpuConntrack disabled", spec: map[string]any{"bpfMapSizePerCpuConntrack": int64(0)}},
		{name: "bpfMapSizePerCpuConntrack 1", spec: map[string]any{"bpfMapSizePerCpuConntrack": int64(1)}, wantErr: "must be 0 (disabled) or at least 1024"},
		{name: "bpfMapSizePerCpuConntrack 1023", spec: map[string]any{"bpfMapSizePerCpuConntrack": int64(1023)}, wantErr: "must be 0 (disabled) or at least 1024"},
		{name: "bpfMapSizePerCpuConntrack 1024", spec: map[string]any{"bpfMapSizePerCpuConntrack": int64(1024)}},

		{name: "vxlanSrcPort range", spec: map[string]any{"vxlanSrcPortMin": int64(1000), "vxlanSrcPortMax": int64(2000)}},
		{name: "vxlanSrcPort both zero", spec: map[string]any{"vxlanSrcPortMin": int64(0), "vxlanSrcPortMax": int64(0)}},
		{name: "vxlanSrcPortMin only", spec: map[string]any{"vxlanSrcPortMin": int64(1000)}, wantErr: "must both be set or both be unset"},
		{name: "vxlanSrcPortMax only", spec: map[string]any{"vxlanSrcPortMax": int64(1000)}, wantErr: "must both be set or both be unset"},
		{name: "vxlanSrcPort inverted", spec: map[string]any{"vxlanSrcPortMin": int64(2000), "vxlanSrcPortMax": int64(1000)}, wantErr: "must be less than vxlanSrcPortMax"},
		{name: "vxlanSrcPort equal", spec: map[string]any{"vxlanSrcPortMin": int64(1000), "vxlanSrcPortMax": int64(1000)}, wantErr: "must be less than vxlanSrcPortMax"},

		{name: "iptablesMarkMask default", spec: map[string]any{"iptablesMarkMask": int64(0xffff0000)}},
		{name: "iptablesMarkMask 5 bits", spec: map[string]any{"iptablesMarkMask": int64(0x8000000f)}},
		{name: "iptablesMarkMask 4 bits", spec: map[string]any{"iptablesMarkMask": int64(0xf)}, wantErr: "must have at least 5 bits set"},
		{name: "nftablesMarkMask zero", spec: map[string]any{"nftablesMarkMask": int64(0)}, wantErr: "must have at least 5 bits set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkFelixConfigSpec(t, tc.spec, tc.wantErr)
		})
	}
}
