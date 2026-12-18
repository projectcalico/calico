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

package migrators

import (
	"context"
	"testing"

	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// uidCheckingClient returns a fake client holding objs that refuses a delete
// whose UID precondition doesn't match the stored object, as a real API server
// does. The plain fake client only checks resourceVersion preconditions.
func uidCheckingClient(t *testing.T, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := apiv3.AddToScheme(scheme); err != nil {
		t.Fatalf("building scheme: %v", err)
	}
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()

	return interceptor.NewClient(base, interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			deleteOpts := &client.DeleteOptions{}
			deleteOpts.ApplyOptions(opts)

			stored, ok := obj.DeepCopyObject().(client.Object)
			if !ok {
				t.Fatalf("%T is not a client.Object", obj)
			}
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), stored); err != nil {
				return err
			}

			// A real API server reports a UID mismatch as a Conflict.
			if deleteOpts.Preconditions != nil && deleteOpts.Preconditions.UID != nil && *deleteOpts.Preconditions.UID != stored.GetUID() {
				return kerrors.NewConflict(schema.GroupResource{Group: "projectcalico.org", Resource: "tiers"}, obj.GetName(), nil)
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
}

// tierWithUID returns a Tier as ListV3 or the API server would hold it.
func tierWithUID(uid types.UID) *apiv3.Tier {
	return &apiv3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "security", UID: uid}}
}

// TestDeleteV3ChecksUID verifies that DeleteV3 removes the copy it listed, and
// refuses an object with the same name but another UID, which is what the v1
// original looks like when a delete reaches the aggregated API server.
func TestDeleteV3ChecksUID(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Name: "security"}

	t.Run("deletes the listed copy", func(t *testing.T) {
		g := NewWithT(t)
		rt := uidCheckingClient(t, tierWithUID("copy-uid"))
		m := New[apiv3.Tier, apiv3.TierList](apiv3.KindTier, 1, nil, rt)

		g.Expect(m.DeleteV3(ctx, tierWithUID("copy-uid"))).To(Succeed())
		err := rt.Get(ctx, key, &apiv3.Tier{})
		g.Expect(kerrors.IsNotFound(err)).To(BeTrue(), "expected the copy to be gone, got %v", err)
	})

	t.Run("keeps an object with another UID", func(t *testing.T) {
		g := NewWithT(t)
		rt := uidCheckingClient(t, tierWithUID("v1-original-uid"))
		m := New[apiv3.Tier, apiv3.TierList](apiv3.KindTier, 1, nil, rt)

		err := m.DeleteV3(ctx, tierWithUID("copy-uid"))
		g.Expect(kerrors.IsConflict(err)).To(BeTrue(), "expected a Conflict, got %v", err)
		g.Expect(rt.Get(ctx, key, &apiv3.Tier{})).To(Succeed(), "the v1 original must survive")
	})
}
