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
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
	"github.com/projectcalico/calico/e2e/pkg/utils/images"
)

//go:embed testdata/operator-downgrade
var operatorDowngradeFS embed.FS

const (
	freshPodReadyTimeout  = 3 * time.Minute
	freshPodDeleteTimeout = 2 * time.Minute
)

// downgradeWorkloads are the Calico workloads whose images must be back on the
// downlevel release after the rollback. An empty ns is the Calico namespace,
// which differs by installer.
var downgradeWorkloads = []struct{ ns, kind, name, container string }{
	{"", "DaemonSet", "calico-node", "calico-node"},
	{"", "Deployment", "calico-typha", "calico-typha"},
	{"", "Deployment", "calico-kube-controllers", "calico-kube-controllers"},
	{operatorNamespace, "Deployment", "tigera-operator", "tigera-operator"},
}

// A user who upgrades and then rolls back as the docs describe must end up on
// the older release with working pod networking. The cell upgrades to the
// candidate and back before verify, so the probes span both rollouts.
//
// A downgrade from 3.34 needs the documented preparation first (CORE-14020:
// the older CNP CRD is rejected; CORE-14037: a left-behind admission policy
// denies every pod sandbox), which the cell runs. The two checks that fail
// together tell which part of that procedure stopped working.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:      "operator-downgrade",
		Area:      area.Operator,
		From:      []string{"v3.33"},
		Downgrade: true,
		Labels:    []any{describe.Requires(capability.Operator)},
		Fixtures:  upgrade.Sub(operatorDowngradeFS, "testdata/operator-downgrade"),
		Probes: []upgrade.Probe{
			// Two calico-node rollouts in one window, so a looser allowance than
			// a single upgrade's.
			{Name: "svc", Client: "cli", Target: "svc:srv:80", Protocol: "http", Expect: upgrade.AlwaysAllowed, MaxConsecutiveFails: 10, MaxTotalFails: 60},
			{Name: "pod", Client: "cli", Target: "pod:srv-a:80", Protocol: "http", Expect: upgrade.AlwaysAllowed, MaxConsecutiveFails: 10, MaxTotalFails: 60},
		},
		Seed:   seedDowngradeImages,
		Verify: verifyDowngrade,
	})
}

func seedDowngradeImages(ctx context.Context, e *upgrade.Env) error {
	imgs, err := workloadImages(ctx, e)
	if err != nil {
		return err
	}
	data, err := json.Marshal(imgs)
	if err != nil {
		return err
	}
	e.Record.Values["images"] = string(data)

	// Only the statuses present before the upgrade: apiserver exists only
	// when the cell installs the aggregated API server.
	var statuses []string
	for _, name := range []string{"calico", "apiserver"} {
		_, err := e.Dynamic.Resource(tigeraStatusGVR).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading TigeraStatus %s: %w", name, err)
		}
		statuses = append(statuses, name)
	}
	e.Record.Values["statuses"] = strings.Join(statuses, ",")
	return nil
}

// workloadImages skips a workload that doesn't exist (no Typha on a small
// cluster), so seed and verify compare the same set.
func workloadImages(ctx context.Context, e *upgrade.Env) (map[string]string, error) {
	out := map[string]string{}
	for _, w := range downgradeWorkloads {
		ns := w.ns
		if ns == "" {
			ns = e.CalicoNamespace
		}
		var spec corev1.PodSpec
		switch w.kind {
		case "DaemonSet":
			d, err := e.Kube.AppsV1().DaemonSets(ns).Get(ctx, w.name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			spec = d.Spec.Template.Spec
		case "Deployment":
			d, err := e.Kube.AppsV1().Deployments(ns).Get(ctx, w.name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			spec = d.Spec.Template.Spec
		}
		for _, c := range spec.Containers {
			if c.Name == w.container {
				out[ns+"/"+w.name] = c.Image
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("found none of the Calico workloads in %s or %s", e.CalicoNamespace, operatorNamespace)
	}
	return out, nil
}

// verifyDowngrade reports every check rather than the first failure: which
// ones fail together tells the two known bugs apart.
func verifyDowngrade(ctx context.Context, e *upgrade.Env) error {
	var errs []error

	ginkgo.By("Checking CI recorded a successful downgrade")
	if e.Window.Downgrade != "succeeded" {
		errs = append(errs, fmt.Errorf("the downgrade step reported %q (see downgrade.log.gz)", e.Window.Downgrade))
	}

	ginkgo.By("Checking the Calico workloads are back on their pre-upgrade images")
	var want map[string]string
	if err := json.Unmarshal([]byte(e.Record.Values["images"]), &want); err != nil {
		return fmt.Errorf("seed record images: %w", err)
	}
	got, err := workloadImages(ctx, e)
	if err != nil {
		return err
	}
	for _, k := range sortedKeys(want) {
		if !sameRelease(got[k], want[k]) {
			errs = append(errs, fmt.Errorf("%s runs %q, want the pre-upgrade %q", k, got[k], want[k]))
		}
	}

	statuses := strings.Split(e.Record.Values["statuses"], ",")
	ginkgo.By(fmt.Sprintf("Checking TigeraStatus %v have settled", statuses))
	for _, name := range statuses {
		if name == "" {
			continue
		}
		if err := waitForTigeraStatus(ctx, e, name); err != nil {
			errs = append(errs, err)
		}
	}

	ginkgo.By("Checking a new pod gets networking, and can be deleted, on every node")
	errs = append(errs, freshPodsOnEveryNode(ctx, e)...)
	return errors.Join(errs...)
}

// sameRelease ignores the registry, which an upgrade and the install it
// reverts may spell differently for the same release.
func sameRelease(a, b string) bool {
	ta, tb := imageTag(a), imageTag(b)
	if ta == "" || tb == "" {
		return a == b
	}
	return ta == tb
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// freshPodsOnEveryNode exercises CNI ADD and DEL on each node, which is where
// a stale admission policy denies the CNI plugin's pod annotation patch.
func freshPodsOnEveryNode(ctx context.Context, e *upgrade.Env) []error {
	nodes, err := e.Kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return []error{err}
	}
	pods := e.Kube.CoreV1().Pods(e.Namespace)
	var created []string
	var errs []error
	for _, n := range nodes.Items {
		if !schedulable(n) {
			continue
		}
		p := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "fresh-", Namespace: e.Namespace},
			Spec: corev1.PodSpec{
				NodeName:                      n.Name,
				TerminationGracePeriodSeconds: ptr.To[int64](1),
				Containers:                    []corev1.Container{{Name: "pause", Image: images.Agnhost, Args: []string{"pause"}}},
			},
		}
		c, err := pods.Create(ctx, p, metav1.CreateOptions{})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating a pod on %s: %w", n.Name, err))
			continue
		}
		created = append(created, c.Name)
	}
	if len(created) == 0 && len(errs) == 0 {
		return []error{fmt.Errorf("no schedulable node to start a pod on")}
	}

	for _, name := range created {
		err := wait.PollUntilContextTimeout(ctx, 2*time.Second, freshPodReadyTimeout, true, func(ctx context.Context) (bool, error) {
			p, err := pods.Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return false, nil
			}
			for _, c := range p.Status.Conditions {
				if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
					return true, nil
				}
			}
			return false, nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("pod %s not Ready within %s%s", name, freshPodReadyTimeout, podEvents(ctx, e, name)))
		}
	}

	for _, name := range created {
		if err := pods.Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("deleting pod %s: %w", name, err))
			continue
		}
	}
	for _, name := range created {
		err := wait.PollUntilContextTimeout(ctx, 2*time.Second, freshPodDeleteTimeout, true, func(ctx context.Context) (bool, error) {
			_, err := pods.Get(ctx, name, metav1.GetOptions{})
			return apierrors.IsNotFound(err), nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("pod %s still exists %s after deletion%s", name, freshPodDeleteTimeout, podEvents(ctx, e, name)))
		}
	}
	return errs
}

func schedulable(n corev1.Node) bool {
	if n.Spec.Unschedulable {
		return false
	}
	for _, t := range n.Spec.Taints {
		if t.Effect == corev1.TaintEffectNoSchedule || t.Effect == corev1.TaintEffectNoExecute {
			return false
		}
	}
	return true
}

// podEvents quotes the sandbox failures that name the policy or plugin that
// refused the pod.
func podEvents(ctx context.Context, e *upgrade.Env, pod string) string {
	evs, err := e.Kube.CoreV1().Events(e.Namespace).List(ctx, metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("involvedObject.name", pod).String(),
	})
	if err != nil {
		return fmt.Sprintf(" (events unreadable: %v)", err)
	}
	var lines []string
	for _, ev := range evs.Items {
		if ev.Type == corev1.EventTypeWarning {
			lines = append(lines, fmt.Sprintf("%s: %s", ev.Reason, ev.Message))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	// The latest few are enough; the kubelet repeats the same failure.
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return "; warnings: " + strings.Join(lines, " | ")
}
