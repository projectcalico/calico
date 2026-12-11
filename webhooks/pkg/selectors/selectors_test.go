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

package selectors

import (
	"encoding/json"
	"testing"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const badSelector = "has("

// poolWith returns an IPPool with the given selectors, as raw JSON.
func poolWith(t *testing.T, nodeSelector, namespaceSelector string, deleting bool) runtime.RawExtension {
	pool := apiv3.IPPool{
		ObjectMeta: metav1.ObjectMeta{Name: "pool"},
		Spec: apiv3.IPPoolSpec{
			CIDR:              "10.0.0.0/16",
			NodeSelector:      nodeSelector,
			NamespaceSelector: namespaceSelector,
		},
	}
	if deleting {
		now := metav1.Now()
		pool.DeletionTimestamp = &now
	}
	raw, err := json.Marshal(pool)
	require.NoError(t, err)
	return runtime.RawExtension{Raw: raw}
}

// peerWith returns a BGPPeer with the given selectors, as raw JSON.
func peerWith(t *testing.T, nodeSelector, peerSelector string) runtime.RawExtension {
	peer := apiv3.BGPPeer{
		ObjectMeta: metav1.ObjectMeta{Name: "peer"},
		Spec:       apiv3.BGPPeerSpec{NodeSelector: nodeSelector, PeerSelector: peerSelector},
	}
	raw, err := json.Marshal(peer)
	require.NoError(t, err)
	return runtime.RawExtension{Raw: raw}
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

func TestAdmitIPPool(t *testing.T) {
	tests := []admitCase{
		{
			name:        "create with valid selectors is allowed",
			op:          v1.Create,
			newObj:      poolWith(t, "all()", "has(team)", false),
			expectAllow: true,
		},
		{
			name:        "create with no selectors is allowed",
			op:          v1.Create,
			newObj:      poolWith(t, "", "", false),
			expectAllow: true,
		},
		{
			name:        "create with invalid nodeSelector is denied",
			op:          v1.Create,
			newObj:      poolWith(t, badSelector, "", false),
			expectAllow: false,
		},
		{
			name:        "create with invalid namespaceSelector is denied",
			op:          v1.Create,
			newObj:      poolWith(t, "", badSelector, false),
			expectAllow: false,
		},
		{
			name:        "update that leaves an invalid selector unchanged is allowed",
			op:          v1.Update,
			newObj:      poolWith(t, badSelector, "", false),
			oldObj:      poolWith(t, badSelector, "", false),
			expectAllow: true,
		},
		{
			name:        "update that changes a valid selector to an invalid one is denied",
			op:          v1.Update,
			newObj:      poolWith(t, badSelector, "", false),
			oldObj:      poolWith(t, "all()", "", false),
			expectAllow: false,
		},
		{
			name:        "update that changes an invalid selector to another invalid one is denied",
			op:          v1.Update,
			newObj:      poolWith(t, "has(", "", false),
			oldObj:      poolWith(t, "has((", "", false),
			expectAllow: false,
		},
		{
			name:        "update that fixes an invalid selector is allowed",
			op:          v1.Update,
			newObj:      poolWith(t, "all()", "", false),
			oldObj:      poolWith(t, badSelector, "", false),
			expectAllow: true,
		},
		{
			name:        "update that adds a bad namespaceSelector beside an unchanged bad nodeSelector is denied",
			op:          v1.Update,
			newObj:      poolWith(t, badSelector, badSelector, false),
			oldObj:      poolWith(t, badSelector, "", false),
			expectAllow: false,
		},
		{
			name:        "update of an object being deleted is allowed",
			op:          v1.Update,
			newObj:      poolWith(t, "has(", "", true),
			oldObj:      poolWith(t, "all()", "", false),
			expectAllow: true,
		},
		{
			name:        "delete is allowed",
			op:          v1.Delete,
			oldObj:      poolWith(t, badSelector, "", false),
			expectAllow: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Run the request through the webhook and check the verdict.
			resp := admit(review("IPPool", tt.op, tt.newObj, tt.oldObj))
			assert.Equal(t, tt.expectAllow, resp.Allowed)
			if !tt.expectAllow {
				assert.Equal(t, metav1.StatusReasonInvalid, resp.Result.Reason)
				assert.Contains(t, resp.Result.Message, "IPPool")
			}
		})
	}
}

func TestAdmitBGPPeer(t *testing.T) {
	tests := []admitCase{
		{
			name:        "create with valid selectors is allowed",
			op:          v1.Create,
			newObj:      peerWith(t, "all()", "has(rack)"),
			expectAllow: true,
		},
		{
			name:        "create with invalid nodeSelector is denied",
			op:          v1.Create,
			newObj:      peerWith(t, badSelector, ""),
			expectAllow: false,
		},
		{
			name:        "create with invalid peerSelector is denied",
			op:          v1.Create,
			newObj:      peerWith(t, "", badSelector),
			expectAllow: false,
		},
		{
			name:        "update that leaves an invalid selector unchanged is allowed",
			op:          v1.Update,
			newObj:      peerWith(t, "", badSelector),
			oldObj:      peerWith(t, "", badSelector),
			expectAllow: true,
		},
		{
			name:        "update to an invalid peerSelector is denied",
			op:          v1.Update,
			newObj:      peerWith(t, "", badSelector),
			oldObj:      peerWith(t, "", "all()"),
			expectAllow: false,
		},
		{
			name:        "delete is allowed",
			op:          v1.Delete,
			oldObj:      peerWith(t, badSelector, badSelector),
			expectAllow: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Run the request through the webhook and check the verdict.
			resp := admit(review("BGPPeer", tt.op, tt.newObj, tt.oldObj))
			assert.Equal(t, tt.expectAllow, resp.Allowed)
			if !tt.expectAllow {
				assert.Equal(t, metav1.StatusReasonInvalid, resp.Result.Reason)
				assert.Contains(t, resp.Result.Message, "BGPPeer")
			}
		})
	}
}

func TestAdmitIgnoresUnrelatedFieldsAndKinds(t *testing.T) {
	// A pool that is invalid for a reason other than its selectors (no CIDR) must still be admitted.
	pool := apiv3.IPPool{ObjectMeta: metav1.ObjectMeta{Name: "pool"}, Spec: apiv3.IPPoolSpec{BlockSize: 3}}
	raw, err := json.Marshal(pool)
	require.NoError(t, err)
	resp := admit(review("IPPool", v1.Create, runtime.RawExtension{Raw: raw}, runtime.RawExtension{}))
	assert.True(t, resp.Allowed)

	// A kind the webhook does not know has no selectors to check.
	resp = admit(review("GlobalNetworkPolicy", v1.Create, runtime.RawExtension{Raw: []byte(`{}`)}, runtime.RawExtension{}))
	assert.True(t, resp.Allowed)
}
