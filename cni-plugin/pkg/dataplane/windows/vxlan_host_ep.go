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
	"strings"

	"github.com/buger/jsonparser"
)

// vxlanHostEPIsCurrent reports whether an existing VXLAN host endpoint belongs
// to the given network and carries a PA policy for its management IP.
//
// HNS reports the same GUID in different case from different objects (the
// network's ID upper case, the endpoint's VirtualNetwork lower case), so the
// IDs must be compared case-insensitively.  Recreating the endpoint needlessly
// is not harmless: kube-proxy uses its IP as the source VIP and claims that IP
// for an endpoint of its own if it ever finds the host endpoint missing, after
// which the host endpoint can't be recreated.
func vxlanHostEPIsCurrent(epNetworkID string, epPolicies []json.RawMessage, networkID, managementIP string) bool {
	if !strings.EqualFold(epNetworkID, networkID) {
		return false
	}
	for _, policy := range epPolicies {
		policyType, _ := jsonparser.GetUnsafeString(policy, "Type")
		if policyType != "PA" {
			continue
		}
		pa, _ := jsonparser.GetUnsafeString(policy, "PA")
		if pa == managementIP {
			return true
		}
	}
	return false
}
