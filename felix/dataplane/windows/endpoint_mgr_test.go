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

package windataplane

import (
	"testing"

	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/dataplane/windows/hns"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/types"
)

func TestPolicyUpdateMarksEndpointsForRefresh(t *testing.T) {
	nsPolicy := &proto.PolicyID{Name: "allow-web", Namespace: "demo", Kind: "NetworkPolicy"}
	globalPolicy := &proto.PolicyID{Name: "deny-all", Kind: "GlobalNetworkPolicy"}
	otherPolicy := &proto.PolicyID{Name: "unrelated", Namespace: "demo", Kind: "NetworkPolicy"}

	endpoint := &proto.WorkloadEndpoint{
		Name:       "pod-1",
		ProfileIds: []string{"kns.demo"},
		Tiers: []*proto.TierInfo{
			{Name: "security", IngressPolicies: []*proto.PolicyID{globalPolicy}},
			{Name: "default", EgressPolicies: []*proto.PolicyID{nsPolicy}},
		},
	}

	for _, tc := range []struct {
		name      string
		update    any
		wantMarks bool
	}{
		{
			name:      "namespaced policy in a later tier",
			update:    &proto.ActivePolicyUpdate{Id: nsPolicy, Policy: &proto.Policy{}},
			wantMarks: true,
		},
		{
			name:      "global policy in the first tier",
			update:    &proto.ActivePolicyUpdate{Id: globalPolicy, Policy: &proto.Policy{}},
			wantMarks: true,
		},
		{
			name:      "profile",
			update:    &proto.ActiveProfileUpdate{Id: &proto.ProfileID{Name: "kns.demo"}, Profile: &proto.Profile{}},
			wantMarks: true,
		},
		{
			name:   "policy the endpoint doesn't use",
			update: &proto.ActivePolicyUpdate{Id: otherPolicy, Policy: &proto.Policy{}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			RegisterTestingT(t)

			id := types.WorkloadEndpointID{OrchestratorId: "k8s", WorkloadId: "demo/pod-1", EndpointId: "eth0"}
			m := &endpointManager{
				activeWlEndpoints:   map[types.WorkloadEndpointID]*proto.WorkloadEndpoint{id: endpoint},
				activeWlACLPolicies: map[types.WorkloadEndpointID][]*hns.ACLPolicy{},
				pendingWlEpUpdates:  map[types.WorkloadEndpointID]*proto.WorkloadEndpoint{},
			}

			m.OnUpdate(tc.update)

			if tc.wantMarks {
				Expect(m.pendingWlEpUpdates).To(HaveKeyWithValue(id, endpoint))
			} else {
				Expect(m.pendingWlEpUpdates).To(BeEmpty())
			}
		})
	}
}
