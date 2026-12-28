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
	"encoding/json"
	"fmt"
	"testing"

	"github.com/projectcalico/api/pkg/lib/numorstring"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestPortRange_Validation(t *testing.T) {
	obj := func(kind, ns string, spec map[string]any) *unstructured.Unstructured {
		meta := map[string]any{"name": uniqueName("ports")}
		if ns != "" {
			meta["namespace"] = ns
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "projectcalico.org/v3", "kind": kind, "metadata": meta, "spec": spec,
		}}
	}
	rule := func(field string, ports ...any) map[string]any {
		return map[string]any{"ingress": []any{map[string]any{
			"action": "Allow", "protocol": "TCP", "destination": map[string]any{field: ports},
		}}}
	}
	nodePorts := func(ranges ...any) map[string]any {
		return map[string]any{"kubeNodePortRanges": ranges}
	}

	for _, tc := range []struct {
		name string
		obj  *unstructured.Unstructured
	}{
		{"GlobalNetworkPolicy ports", obj("GlobalNetworkPolicy", "", rule("ports", "9000:8000"))},
		{"GlobalNetworkPolicy notPorts", obj("GlobalNetworkPolicy", "", rule("notPorts", "9000:8000"))},
		{"NetworkPolicy ports", obj("NetworkPolicy", "default", rule("ports", "9000:8000"))},
		{"StagedGlobalNetworkPolicy ports", obj("StagedGlobalNetworkPolicy", "", rule("ports", "9000:8000"))},
		{"FelixConfiguration kubeNodePortRanges", obj("FelixConfiguration", "", nodePorts("32767:30000"))},
		{"FelixConfiguration natPortRange", obj("FelixConfiguration", "", map[string]any{"natPortRange": "9000:8000"})},
		{"FelixConfiguration bpfPSNATPorts", obj("FelixConfiguration", "", map[string]any{"bpfPSNATPorts": "9000:8000"})},
	} {
		t.Run("rejects descending range in "+tc.name, func(t *testing.T) {
			expectCreateFails(t, tc.obj, "port ranges must be written low:high")
		})
	}

	// Endpoint port names are Kubernetes port names, at most 15 characters, so a longer rule name can never match.
	for _, tc := range []struct {
		name string
		obj  *unstructured.Unstructured
	}{
		{"GlobalNetworkPolicy ports", obj("GlobalNetworkPolicy", "", rule("ports", "abcdefghijklmnop"))},
		{"FelixConfiguration natPortRange", obj("FelixConfiguration", "", map[string]any{"natPortRange": "abcdefghijklmnop"})},
		{"FelixConfiguration bpfPSNATPorts", obj("FelixConfiguration", "", map[string]any{"bpfPSNATPorts": "abcdefghijklmnop"})},
	} {
		t.Run("rejects a 16-character named port in "+tc.name, func(t *testing.T) {
			expectCreateFails(t, tc.obj, "15")
		})
	}

	for _, tc := range []struct {
		name string
		obj  *unstructured.Unstructured
	}{
		{"ascending, single, integer and named ports", obj("GlobalNetworkPolicy", "", rule("ports", "8000:9000", "80", 443, "http"))},
		{"a 15-character named port and the widest range", obj("GlobalNetworkPolicy", "", rule("notPorts", "abcdefghijklmno", "00001:65535"))},
		{"the default kubeNodePortRanges", obj("FelixConfiguration", "", nodePorts("30000:32767"))},
	} {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			expectCreateSucceeds(t, tc.obj)
		})
	}
}

// The Go clients fail to list a kind when one object of it holds a port they cannot decode, so each
// port field must reject what numorstring.Port does, and accept the rest.
func TestPort_ValidationMatchesDecoding(t *testing.T) {
	rule := func(port any, entity, field string) map[string]any {
		return map[string]any{"action": "Allow", "protocol": "TCP", entity: map[string]any{field: []any{port}}}
	}
	fields := []struct {
		name, kind, ns string
		numericOnly    bool
		spec           func(port any) map[string]any
	}{
		{name: "ports", kind: "GlobalNetworkPolicy", spec: func(p any) map[string]any {
			return map[string]any{"ingress": []any{rule(p, "destination", "ports")}}
		}},
		{name: "notPorts", kind: "GlobalNetworkPolicy", spec: func(p any) map[string]any {
			return map[string]any{"egress": []any{rule(p, "source", "notPorts")}}
		}},
		{name: "ports", kind: "NetworkPolicy", ns: "default", spec: func(p any) map[string]any {
			return map[string]any{"egress": []any{rule(p, "destination", "ports")}}
		}},
		{name: "ports", kind: "StagedNetworkPolicy", ns: "default", spec: func(p any) map[string]any {
			return map[string]any{"ingress": []any{rule(p, "source", "ports")}}
		}},
		{name: "ports", kind: "StagedGlobalNetworkPolicy", spec: func(p any) map[string]any {
			return map[string]any{"ingress": []any{rule(p, "destination", "ports")}}
		}},
		{name: "kubeNodePortRanges", kind: "FelixConfiguration", numericOnly: true, spec: func(p any) map[string]any {
			return map[string]any{"kubeNodePortRanges": []any{p}}
		}},
		{name: "natPortRange", kind: "FelixConfiguration", spec: func(p any) map[string]any {
			return map[string]any{"natPortRange": p}
		}},
		{name: "bpfPSNATPorts", kind: "FelixConfiguration", spec: func(p any) map[string]any {
			return map[string]any{"bpfPSNATPorts": p}
		}},
	}
	for _, port := range []struct {
		value any
		named bool
		err   string // empty if the port decodes
	}{
		{value: 0},
		{value: 65535},
		{value: "65535"},
		{value: "1:65535"},
		{value: "http-1_.x", named: true},
		{value: -1, err: "with ports from 0 to 65535"},
		{value: 65536, err: "with ports from 0 to 65535"},
		{value: "65536", err: "should match"},
		{value: "1:65536", err: "should match"},
		{value: "70000:70001", err: "should match"},
		{value: "1:2:3", err: "should match"},
		{value: "80, 443", err: "should match"},
		{value: "", err: "should match"},
	} {
		raw, err := json.Marshal(port.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, new(numorstring.Port)); (err == nil) != (port.err == "") {
			t.Fatalf("decoding %s: want API error %q, got decode error %v", raw, port.err, err)
		}
		for _, f := range fields {
			meta := map[string]any{"name": uniqueName("port")}
			if f.ns != "" {
				meta["namespace"] = f.ns
			}
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "projectcalico.org/v3", "kind": f.kind, "metadata": meta, "spec": f.spec(port.value),
			}}
			t.Run(fmt.Sprintf("%s %s %s", f.kind, f.name, raw), func(t *testing.T) {
				switch {
				case port.err != "":
					expectCreateFails(t, obj, port.err)
				case port.named && f.numericOnly:
					expectCreateFails(t, obj, "must not contain named ports")
				default:
					expectCreateSucceeds(t, obj)
				}
			})
		}
	}
}
