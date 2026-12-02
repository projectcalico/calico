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
	"errors"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

const rolloutTimeout = 5 * time.Minute

var (
	installationGVR = schema.GroupVersionResource{Group: "operator.tigera.io", Version: "v1", Resource: "installations"}
	tigeraStatusGVR = schema.GroupVersionResource{Group: "operator.tigera.io", Version: "v1", Resource: "tigerastatuses"}
)

// waitForOperatorRollout waits until the operator has rendered a change into
// Deployment or DaemonSet ns/name (applied reports it from the pod template),
// that change has rolled out, and TigeraStatus status is Available. A spec
// that patched an operator CR must not return before then, or the next spec
// starts on a cluster still rolling.
func waitForOperatorRollout(ctx context.Context, e *upgrade.Env, status, kind, ns, name string, applied func(appsv1.DeploymentSpec, appsv1.DaemonSetSpec) bool) error {
	err := pollKeepingCause(ctx, 5*time.Second, rolloutTimeout, func(ctx context.Context) error {
		return rolledOut(ctx, e, kind, ns, name, applied)
	})
	if err != nil {
		return fmt.Errorf("waiting for %s %s/%s to roll out: %w", kind, ns, name, err)
	}
	return waitForTigeraStatus(ctx, e, status)
}

// pollKeepingCause polls until check passes, and on timeout reports the last
// answer check gave before the deadline. The final poll runs on an expired
// context, so its error is only ever the deadline.
func pollKeepingCause(ctx context.Context, interval, timeout time.Duration, check func(context.Context) error) error {
	var lastErr error
	err := wait.PollUntilContextTimeout(ctx, interval, timeout, true, func(ctx context.Context) (bool, error) {
		err := check(ctx)
		if ctx.Err() == nil || lastErr == nil {
			lastErr = err
		}
		return err == nil, nil
	})
	if err != nil {
		return errors.Join(err, lastErr)
	}
	return nil
}

func rolledOut(ctx context.Context, e *upgrade.Env, kind, ns, name string, applied func(appsv1.DeploymentSpec, appsv1.DaemonSetSpec) bool) error {
	switch kind {
	case "Deployment":
		d, err := e.Kube.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if !applied(d.Spec, appsv1.DaemonSetSpec{}) {
			return fmt.Errorf("the operator hasn't applied the change yet")
		}
		want := int32(1)
		if d.Spec.Replicas != nil {
			want = *d.Spec.Replicas
		}
		s := d.Status
		if s.ObservedGeneration < d.Generation || s.UpdatedReplicas != want || s.AvailableReplicas != want || s.Replicas != want {
			return fmt.Errorf("generation %d observed %d, %d updated / %d available / %d total of %d", d.Generation, s.ObservedGeneration, s.UpdatedReplicas, s.AvailableReplicas, s.Replicas, want)
		}
		return nil
	case "DaemonSet":
		d, err := e.Kube.AppsV1().DaemonSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if !applied(appsv1.DeploymentSpec{}, d.Spec) {
			return fmt.Errorf("the operator hasn't applied the change yet")
		}
		s := d.Status
		if s.ObservedGeneration < d.Generation || s.UpdatedNumberScheduled != s.DesiredNumberScheduled || s.NumberAvailable != s.DesiredNumberScheduled {
			return fmt.Errorf("generation %d observed %d, %d updated / %d available of %d", d.Generation, s.ObservedGeneration, s.UpdatedNumberScheduled, s.NumberAvailable, s.DesiredNumberScheduled)
		}
		return nil
	}
	return fmt.Errorf("kind %s: want Deployment or DaemonSet", kind)
}

// waitForTigeraStatuses waits until every TigeraStatus is Available and none
// is Progressing or Degraded.
// waitForTigeraStatus waits on one status only: an unrelated component that
// is degraded on this cluster must not fail the scenario.
func waitForTigeraStatus(ctx context.Context, e *upgrade.Env, name string) error {
	var lastErr error
	err := wait.PollUntilContextTimeout(ctx, 5*time.Second, rolloutTimeout, true, func(ctx context.Context) (bool, error) {
		ts, err := e.Dynamic.Resource(tigeraStatusGVR).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			lastErr = err
			return false, nil
		}
		conds, _, _ := unstructured.NestedSlice(ts.Object, "status", "conditions")
		state := map[string]string{}
		degraded := ""
		for _, c := range conds {
			m, _ := c.(map[string]any)
			t, _ := m["type"].(string)
			st, _ := m["status"].(string)
			state[t] = st
			if t == "Degraded" && st == "True" {
				degraded, _ = m["message"].(string)
			}
		}
		if state["Available"] != "True" || state["Progressing"] == "True" || state["Degraded"] == "True" {
			lastErr = fmt.Errorf("not settled: %v %s", state, degraded)
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return fmt.Errorf("waiting for TigeraStatus %s to be Available: %w", name, errors.Join(err, lastErr))
	}
	return nil
}
