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
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestScheduledNodeWaitsForBinding(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "srv"}}
	kube := fake.NewClientset(pod)
	gets := 0
	kube.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		gets++
		p := pod.DeepCopy()
		if gets >= 3 {
			p.Spec.NodeName = "node-a"
		}
		return true, p, nil
	})

	node, err := scheduledNode(context.Background(), kube, "ns", "srv", time.Millisecond, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if node != "node-a" {
		t.Fatalf("got node %q, want node-a", node)
	}
}

func TestScheduledNodeTimesOutUnscheduled(t *testing.T) {
	kube := fake.NewClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "srv"}})
	if node, err := scheduledNode(context.Background(), kube, "ns", "srv", time.Millisecond, 20*time.Millisecond); err == nil {
		t.Fatalf("got node %q and no error for a pod that never binds", node)
	}
}
