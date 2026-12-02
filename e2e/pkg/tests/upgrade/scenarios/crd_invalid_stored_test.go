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

import (
	"context"
	"net/http"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestTouchStored(t *testing.T) {
	gvr := schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "globalnetworkpolicies"}
	// The shape kube-apiserver gives a webhook denial: the webhook's reason is
	// kept, and a missing code becomes 403.
	webhookInvalid := &apierrors.StatusError{ErrStatus: metav1.Status{
		Status:  metav1.StatusFailure,
		Code:    http.StatusForbidden,
		Reason:  metav1.StatusReasonInvalid,
		Message: `admission webhook "tiered-rbac.api.projectcalico.org" denied the request: Invalid GlobalNetworkPolicy: error with field Source.Nets = '10.0.0.1' (invalid CIDR)`,
	}}
	webhookForbidden := &apierrors.StatusError{ErrStatus: metav1.Status{
		Status:  metav1.StatusFailure,
		Code:    http.StatusForbidden,
		Reason:  metav1.StatusReasonForbidden,
		Message: `admission webhook "tiered-rbac.api.projectcalico.org" denied the request: user can't update policy in tier default`,
	}}
	crdInvalid := apierrors.NewInvalid(schema.GroupKind{Group: "projectcalico.org", Kind: "GlobalNetworkPolicy"}, "p",
		nil)

	for name, tc := range map[string]struct {
		patchErr   error
		aggregated bool
		wantErr    bool
	}{
		"accepted":                               {},
		"rejected for its field":                 {patchErr: apierrors.NewBadRequest("spec.ingress[0].source.nets: bad"), wantErr: false},
		"webhook validation":                     {patchErr: webhookInvalid, wantErr: false},
		"webhook denial that isn't validation":   {patchErr: webhookForbidden, wantErr: true},
		"CRD rejection not for its field":        {patchErr: crdInvalid, wantErr: true},
		"aggregated rejection not for its field": {patchErr: crdInvalid, aggregated: true, wantErr: false},
	} {
		t.Run(name, func(t *testing.T) {
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "projectcalico.org/v3",
				"kind":       "GlobalNetworkPolicy",
				"metadata": map[string]any{
					"name":        "p",
					"annotations": map[string]any{invalidFieldAnnotation: "spec.ingress[0].source.nets"},
				},
			}}
			client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
				map[schema.GroupVersionResource]string{gvr: "GlobalNetworkPolicyList"}, obj.DeepCopy())
			client.PrependReactor("patch", "globalnetworkpolicies", func(k8stesting.Action) (bool, runtime.Object, error) {
				return tc.patchErr != nil, nil, tc.patchErr
			})

			err := touchStored(context.Background(), client.Resource(gvr), obj, tc.aggregated)
			if (err != nil) != tc.wantErr {
				t.Fatalf("touchStored() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
