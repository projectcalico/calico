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

package scenarios

import "testing"

func TestRejectedFor(t *testing.T) {
	for _, tc := range []struct {
		msg, field string
		want       bool
	}{
		{`spec.ingress[0].destination.ports: Invalid value`, "spec.ingress[0].destination.ports", true},
		{`Port: Invalid value: {}: port range invalid`, "spec.ingress[0].destination.ports", true},
		{`Destination.Ports: Invalid value`, "spec.ingress[0].destination.ports", true},
		{`Destination.NotNets: Invalid value`, "spec.egress[0].destination.notNets", true},
		{`Source.Nets: Invalid value`, "spec.ingress[0].source.nets", true},
		{`Spec.Egress: Invalid value`, "spec.egress", true},
		{`Rule: Invalid value`, "spec.ingress[0]", false},
		{`Selector: Invalid value: network`, "spec.ingress[0].source.nets", false},
		{`IPPool CIDR must be strictly masked`, "IPPool CIDR must be strictly masked", true},
		{`Port: Invalid value`, "tier name must be a DNS label", false},
	} {
		if got := rejectedFor(tc.msg, tc.field); got != tc.want {
			t.Errorf("rejectedFor(%q, %q) = %v, want %v", tc.msg, tc.field, got, tc.want)
		}
	}
}
