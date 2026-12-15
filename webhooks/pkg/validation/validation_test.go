// Copyright (c) 2026 Tigera, Inc. All rights reserved.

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

package validation

import (
	"encoding/json"
	"testing"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// badSelector is a selector that fails to parse because its parenthesis is never closed.
const badSelector = "has("

// otherBadSelector fails to parse too, but differs from badSelector, so swapping one for the other is a new error.
const otherBadSelector = "has(("

// toRaw marshals an object into the raw JSON an admission request carries.
func toRaw(t *testing.T, obj any) runtime.RawExtension {
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	return runtime.RawExtension{Raw: raw}
}

// poolWithSelectors returns a valid IPPool except for the given node and namespace selectors.
func poolWithSelectors(nodeSelector, namespaceSelector string) *apiv3.IPPool {
	pool := apiv3.NewIPPool()
	pool.Name = "pool"
	pool.Spec.CIDR = "10.0.0.0/16"
	pool.Spec.NodeSelector = nodeSelector
	pool.Spec.NamespaceSelector = namespaceSelector
	return pool
}

// poolBeingDeleted returns the pool with a deletion timestamp and the given finalizers, as the API server stores it
// while finalizers run.
func poolBeingDeleted(pool *apiv3.IPPool, finalizers ...string) *apiv3.IPPool {
	now := metav1.Now()
	pool.DeletionTimestamp = &now
	pool.Finalizers = finalizers
	return pool
}

// peerWithSelectors returns a valid BGPPeer except for the given node and peer selectors.
func peerWithSelectors(nodeSelector, peerSelector string) *apiv3.BGPPeer {
	peer := apiv3.NewBGPPeer()
	peer.Name = "peer"
	peer.Spec.NodeSelector = nodeSelector
	peer.Spec.PeerSelector = peerSelector
	return peer
}

// peerWithLocalWorkloadSelector returns a valid BGPPeer that peers with the local workloads the selector matches.
func peerWithLocalWorkloadSelector(localWorkloadSelector string) *apiv3.BGPPeer {
	peer := apiv3.NewBGPPeer()
	peer.Name = "peer"
	peer.Spec.LocalWorkloadSelector = localWorkloadSelector
	peer.Spec.ASNumber = numorstring.ASNumber(64512)
	return peer
}

// review builds an admission review for the kind and operation, leaving out the old object when it is empty.
func review(kind string, op v1.Operation, newObj, oldObj runtime.RawExtension) v1.AdmissionReview {
	return v1.AdmissionReview{Request: &v1.AdmissionRequest{
		UID:       "test-uid",
		Kind:      metav1.GroupVersionKind{Group: "projectcalico.org", Version: "v3", Kind: kind},
		Operation: op,
		Object:    newObj,
		OldObject: oldObj,
	}}
}

// admitCase is one admission request and whether the webhook should allow it.
type admitCase struct {
	name        string
	op          v1.Operation
	newObj      runtime.RawExtension
	oldObj      runtime.RawExtension
	expectAllow bool
}

// runAdmitCases runs each case through the webhook as the given kind and checks the verdict. A denial must be an
// Invalid status that names the kind.
func runAdmitCases(t *testing.T, kind string, tests []admitCase) {
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := admit(review(kind, tt.op, tt.newObj, tt.oldObj))
			assert.Equal(t, tt.expectAllow, resp.Allowed, "response: %+v", resp.Result)
			if !tt.expectAllow {
				assert.Equal(t, metav1.StatusReasonInvalid, resp.Result.Reason)
				assert.Contains(t, resp.Result.Message, kind)
			}
		})
	}
}

func TestAdmitIPPool(t *testing.T) {
	poolWithoutCIDR := poolWithSelectors("", "")
	poolWithoutCIDR.Spec.CIDR = ""

	runAdmitCases(t, apiv3.KindIPPool, []admitCase{
		{
			name:        "create with valid selectors is allowed",
			op:          v1.Create,
			newObj:      toRaw(t, poolWithSelectors("all()", "has(team)")),
			expectAllow: true,
		},
		{
			name:        "create with no selectors is allowed",
			op:          v1.Create,
			newObj:      toRaw(t, poolWithSelectors("", "")),
			expectAllow: true,
		},
		{
			name:        "create with invalid nodeSelector is denied",
			op:          v1.Create,
			newObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			expectAllow: false,
		},
		{
			name:        "create with invalid namespaceSelector is denied",
			op:          v1.Create,
			newObj:      toRaw(t, poolWithSelectors("", badSelector)),
			expectAllow: false,
		},
		{
			name:        "create that fails a non-selector check is denied",
			op:          v1.Create,
			newObj:      toRaw(t, poolWithoutCIDR),
			expectAllow: false,
		},
		{
			name:        "update that leaves an invalid selector unchanged is allowed",
			op:          v1.Update,
			newObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			oldObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			expectAllow: true,
		},
		{
			name:        "update that changes a valid selector to an invalid one is denied",
			op:          v1.Update,
			newObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			oldObj:      toRaw(t, poolWithSelectors("all()", "")),
			expectAllow: false,
		},
		{
			name:        "update that changes an invalid selector to another invalid one is denied",
			op:          v1.Update,
			newObj:      toRaw(t, poolWithSelectors(otherBadSelector, "")),
			oldObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			expectAllow: false,
		},
		{
			name:        "update that fixes an invalid selector is allowed",
			op:          v1.Update,
			newObj:      toRaw(t, poolWithSelectors("all()", "")),
			oldObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			expectAllow: true,
		},
		{
			name:        "update that adds a bad namespaceSelector beside an unchanged bad nodeSelector is denied",
			op:          v1.Update,
			newObj:      toRaw(t, poolWithSelectors(badSelector, badSelector)),
			oldObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			expectAllow: false,
		},
		{
			name:        "update with no stored object checks every error",
			op:          v1.Update,
			newObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			expectAllow: false,
		},
		{
			name:        "update whose stored object can't be decoded checks every error",
			op:          v1.Update,
			newObj:      toRaw(t, poolWithSelectors(badSelector, "")),
			oldObj:      runtime.RawExtension{Raw: []byte(`{"spec": "not an object"}`)},
			expectAllow: false,
		},
		{
			name:        "removing the last finalizer from a terminating pool with an invalid selector is allowed",
			op:          v1.Update,
			newObj:      toRaw(t, poolBeingDeleted(poolWithSelectors(badSelector, ""))),
			oldObj:      toRaw(t, poolBeingDeleted(poolWithSelectors(badSelector, ""), "example.com/cleanup")),
			expectAllow: true,
		},
		{
			name:        "update that gives a terminating pool an invalid selector is denied",
			op:          v1.Update,
			newObj:      toRaw(t, poolBeingDeleted(poolWithSelectors(badSelector, ""), "example.com/cleanup")),
			oldObj:      toRaw(t, poolBeingDeleted(poolWithSelectors("all()", ""), "example.com/cleanup")),
			expectAllow: false,
		},
		{
			name:        "create whose body can't be decoded is allowed",
			op:          v1.Create,
			newObj:      runtime.RawExtension{Raw: []byte(`{"spec": "not an object"}`)},
			expectAllow: true,
		},
	})
}

func TestAdmitBGPPeer(t *testing.T) {
	runAdmitCases(t, apiv3.KindBGPPeer, []admitCase{
		{
			name:        "create with valid selectors is allowed",
			op:          v1.Create,
			newObj:      toRaw(t, peerWithSelectors("all()", "has(rack)")),
			expectAllow: true,
		},
		{
			name:        "create with invalid nodeSelector is denied",
			op:          v1.Create,
			newObj:      toRaw(t, peerWithSelectors(badSelector, "")),
			expectAllow: false,
		},
		{
			name:        "create with invalid peerSelector is denied",
			op:          v1.Create,
			newObj:      toRaw(t, peerWithSelectors("", badSelector)),
			expectAllow: false,
		},
		{
			name:        "create with valid localWorkloadSelector is allowed",
			op:          v1.Create,
			newObj:      toRaw(t, peerWithLocalWorkloadSelector("has(bgp)")),
			expectAllow: true,
		},
		{
			name:        "create with invalid localWorkloadSelector is denied",
			op:          v1.Create,
			newObj:      toRaw(t, peerWithLocalWorkloadSelector(badSelector)),
			expectAllow: false,
		},
		{
			name:        "update that leaves an invalid selector unchanged is allowed",
			op:          v1.Update,
			newObj:      toRaw(t, peerWithSelectors("", badSelector)),
			oldObj:      toRaw(t, peerWithSelectors("", badSelector)),
			expectAllow: true,
		},
		{
			name:        "update to an invalid peerSelector is denied",
			op:          v1.Update,
			newObj:      toRaw(t, peerWithSelectors("", badSelector)),
			oldObj:      toRaw(t, peerWithSelectors("", "all()")),
			expectAllow: false,
		},
	})
}

func TestAdmitAllowsKindsItDoesNotValidate(t *testing.T) {
	// A kind with no entry in newObjectForKind is let through, even with a selector that doesn't parse.
	policy := apiv3.NewGlobalNetworkPolicy()
	policy.Name = "policy"
	policy.Spec.Selector = badSelector
	resp := admit(review(apiv3.KindGlobalNetworkPolicy, v1.Create, toRaw(t, policy), runtime.RawExtension{}))
	assert.True(t, resp.Allowed)
}
