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
	"regexp"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPodsOnWrongImage(t *testing.T) {
	imageRE := regexp.MustCompile(`^quay\.io/calico/[a-z0-9-]+:v3\.34\.0$`)
	pod := func(name, image string, phase corev1.PodPhase) corev1.Pod {
		return corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: image}}},
			Status:     corev1.PodStatus{Phase: phase},
		}
	}
	pods := []corev1.Pod{
		pod("upgraded", "quay.io/calico/operator:v3.34.0", corev1.PodRunning),
		// The pre-upgrade security-group Job's pod, orphaned when the Job was recreated.
		pod("old-job-pod", "quay.io/tigera/operator:v1.42.8", corev1.PodSucceeded),
		pod("failed-job-pod", "quay.io/tigera/operator:v1.42.8", corev1.PodFailed),
		pod("stale", "quay.io/tigera/operator:v1.42.8", corev1.PodRunning),
		pod("pending", "quay.io/calico/node:v3.33.0", corev1.PodPending),
	}
	errs := podsOnWrongImage("tigera-operator", pods, imageRE)
	if len(errs) != 2 {
		t.Fatalf("want the running and pending pods on old images flagged, got %v", errs)
	}
	for i, want := range []string{
		"pod tigera-operator/stale container c runs quay.io/tigera/operator:v1.42.8",
		"pod tigera-operator/pending container c runs quay.io/calico/node:v3.33.0",
	} {
		if errs[i].Error() != want {
			t.Errorf("error %d = %q, want %q", i, errs[i], want)
		}
	}
}
