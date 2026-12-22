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

package windows

import (
	"encoding/json"
	"testing"
)

func TestVXLANHostEPIsCurrent(t *testing.T) {
	const (
		networkID = "BACFC408-A202-474B-8E21-275352CFAB85"
		mgmtIP    = "10.0.0.5"
	)
	paPolicy := func(pa string) []json.RawMessage {
		return []json.RawMessage{json.RawMessage(`{"PA":"` + pa + `","Type":"PA"}`)}
	}

	for _, tc := range []struct {
		name       string
		epNetwork  string
		epPolicies []json.RawMessage
		want       bool
	}{
		// The IDs HNS actually reported for one network in Windows FV.
		{"network ID differs only in case", "bacfc408-a202-474b-8e21-275352cfab85", paPolicy(mgmtIP), true},
		{"network ID same case", networkID, paPolicy(mgmtIP), true},
		{"different network", "00000000-a202-474b-8e21-275352cfab85", paPolicy(mgmtIP), false},
		{"stale PA", networkID, paPolicy("10.0.0.6"), false},
		{"empty management IP in PA", networkID, paPolicy(""), false},
		{"no PA policy", networkID, []json.RawMessage{json.RawMessage(`{"Type":"OutBoundNAT"}`)}, false},
		{"no policies", networkID, nil, false},
		{"malformed policy skipped", networkID, append([]json.RawMessage{json.RawMessage(`{`)}, paPolicy(mgmtIP)...), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := vxlanHostEPIsCurrent(tc.epNetwork, tc.epPolicies, networkID, mgmtIP); got != tc.want {
				t.Errorf("vxlanHostEPIsCurrent(%q, %s) = %v, want %v", tc.epNetwork, tc.epPolicies, got, tc.want)
			}
		})
	}
}
