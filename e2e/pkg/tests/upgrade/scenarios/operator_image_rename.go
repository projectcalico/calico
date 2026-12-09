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
	"regexp"
	"strings"

	"github.com/onsi/ginkgo/v2"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/kubernetes/test/e2e/framework"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
)

//go:embed testdata/operator-image-rename
var operatorImageRenameFS embed.FS

const operatorNamespace = "tigera-operator"

// Upgrading an operator install moves every image to calico/<component> on
// one tag and retires the tigera/operator image. The fixture pods prove the
// image switch restarts nothing outside Calico's own rollout.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "operator-image-rename",
		Area:     area.Operator,
		From:     []string{"v3.32", "v3.33"},
		Labels:   []any{describe.Requires(capability.Operator)},
		Fixtures: upgrade.Sub(operatorImageRenameFS, "testdata/operator-image-rename"),
		Probes: []upgrade.Probe{
			{Name: "client", Client: "client", Target: "svc:server:80", Protocol: "http", Expect: upgrade.AlwaysAllowed, MaxTotalFails: 5},
		},
		Seed:   seedFixturePodUIDs,
		Verify: verifyOperatorImages,
	})
}

func seedFixturePodUIDs(ctx context.Context, e *upgrade.Env) error {
	uids, err := fixturePodUIDs(ctx, e)
	if err != nil {
		return err
	}
	if len(uids) != 3 {
		return fmt.Errorf("want 2 server pods and the client, found %v", uids)
	}
	data, err := json.Marshal(uids)
	if err != nil {
		return err
	}
	e.Record.Values["fixturePods"] = string(data)
	return nil
}

func fixturePodUIDs(ctx context.Context, e *upgrade.Env) (map[string]string, error) {
	pods, err := e.Kube.CoreV1().Pods(e.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "app in (server, client)"})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, p := range pods.Items {
		// Probers copy the client's labels.
		if _, isProber := p.Labels["e2e-upgrade/probe"]; !isProber {
			out[p.Name] = string(p.UID)
		}
	}
	return out, nil
}

func verifyOperatorImages(ctx context.Context, e *upgrade.Env) error {
	var errs []error

	ginkgo.By("Checking every Calico image is calico/<component> on the calico-node tag")
	imageRE, err := expectedImageRE(ctx, e)
	if err != nil {
		return err
	}
	framework.Logf("expecting images to match %s", imageRE)
	namespaces := []string{operatorNamespace, e.CalicoNamespace}
	if _, err := e.Kube.CoreV1().Namespaces().Get(ctx, "calico-apiserver", metav1.GetOptions{}); err == nil {
		namespaces = append(namespaces, "calico-apiserver")
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	for _, ns := range namespaces {
		pods, err := e.Kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return err
		}
		errs = append(errs, podsOnWrongImage(ns, pods.Items, imageRE)...)
	}

	ginkgo.By("Checking no tigera/operator ReplicaSet is still scaled up")
	rss, err := e.Kube.AppsV1().ReplicaSets(operatorNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, rs := range rss.Items {
		if rs.Spec.Replicas == nil || *rs.Spec.Replicas == 0 {
			continue
		}
		for _, c := range rs.Spec.Template.Spec.Containers {
			if strings.Contains(c.Image, "tigera/operator") {
				errs = append(errs, fmt.Errorf("ReplicaSet %s still wants %d replicas of %s", rs.Name, *rs.Spec.Replicas, c.Image))
			}
		}
	}

	// Rancher's admission webhook rejects the operator's namespace pod-security
	// label changes without this verb; the RBAC rule is checked on any cluster.
	ginkgo.By("Checking the operator may update pod security on Rancher projects")
	sar := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
		User: "system:serviceaccount:tigera-operator:tigera-operator",
		ResourceAttributes: &authorizationv1.ResourceAttributes{
			Group: "management.cattle.io", Resource: "projects", Verb: "updatepsa",
		},
	}}
	res, err := e.Kube.AuthorizationV1().SubjectAccessReviews().Create(ctx, sar, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("SubjectAccessReview: %w", err)
	}
	if !res.Status.Allowed {
		errs = append(errs, fmt.Errorf("the operator may not updatepsa on management.cattle.io projects: %s", res.Status.Reason))
	}

	ginkgo.By("Checking the fixture pods were neither replaced nor restarted")
	var want map[string]string
	if err := json.Unmarshal([]byte(e.Record.Values["fixturePods"]), &want); err != nil {
		return fmt.Errorf("seed record fixturePods: %w", err)
	}
	for name, uid := range want {
		p, err := e.Kube.CoreV1().Pods(e.Namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			errs = append(errs, fmt.Errorf("fixture pod %s: %w", name, err))
			continue
		}
		if string(p.UID) != uid {
			errs = append(errs, fmt.Errorf("fixture pod %s was replaced during the upgrade", name))
		}
		for _, cs := range p.Status.ContainerStatuses {
			if cs.RestartCount > 0 {
				errs = append(errs, fmt.Errorf("fixture pod %s container %s restarted %d times", name, cs.Name, cs.RestartCount))
			}
		}
	}

	// A rollout's pods are new and have no last state, so any here means a
	// crash after the upgrade settled.
	ginkgo.By("Checking no Calico container crashed after the upgrade settled")
	pods, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, p := range pods.Items {
		for _, cs := range append(p.Status.InitContainerStatuses, p.Status.ContainerStatuses...) {
			if t := cs.LastTerminationState.Terminated; t != nil && t.FinishedAt.After(e.Window.End) {
				errs = append(errs, fmt.Errorf("container %s/%s/%s exited at %s (%s, code %d), after the upgrade ended", e.CalicoNamespace, p.Name, cs.Name, t.FinishedAt, t.Reason, t.ExitCode))
			}
		}
	}
	return errors.Join(errs...)
}

// podsOnWrongImage skips finished pods: they run nothing, and recreating a
// Job orphans the old Job's finished pod (CORE-14077), which keeps the
// pre-upgrade image.
func podsOnWrongImage(ns string, pods []corev1.Pod, imageRE *regexp.Regexp) []error {
	var errs []error
	for _, p := range pods {
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, c := range append(p.Spec.InitContainers, p.Spec.Containers...) {
			if !imageRE.MatchString(c.Image) || strings.Contains(c.Image, "tigera/operator") {
				errs = append(errs, fmt.Errorf("pod %s/%s container %s runs %s", ns, p.Name, c.Name, c.Image))
			}
		}
	}
	return errs
}

// expectedImageRE builds the pattern every Calico image must match from the
// Installation, the way the operator composes image names, pinned to the
// calico-node image's tag.
func expectedImageRE(ctx context.Context, e *upgrade.Env) (*regexp.Regexp, error) {
	obj, err := e.Dynamic.Resource(installationGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("reading Installation default: %w", err)
	}
	inst := &operatorv1.Installation{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, inst); err != nil {
		return nil, fmt.Errorf("decoding Installation default: %w", err)
	}
	registry := inst.Spec.Registry
	if registry == "" {
		registry = "quay.io/"
	}
	if !strings.HasSuffix(registry, "/") {
		registry += "/"
	}
	path := "calico"
	if inst.Spec.ImagePath != "" {
		path = inst.Spec.ImagePath
	}

	ds, err := e.Kube.AppsV1().DaemonSets(e.CalicoNamespace).Get(ctx, "calico-node", metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	tag := ""
	for _, c := range ds.Spec.Template.Spec.Containers {
		if c.Name == "calico-node" {
			tag = imageTag(c.Image)
		}
	}
	tagRE := `:[^:@/]+`
	if tag != "" {
		tagRE = ":" + regexp.QuoteMeta(tag)
	}
	return regexp.MustCompile("^" + regexp.QuoteMeta(registry+path+"/"+inst.Spec.ImagePrefix) +
		`[a-z0-9-]+(` + tagRE + `|@sha256:[0-9a-f]{64})$`), nil
}

// imageTag returns an image reference's tag, "" if it is pinned by digest.
func imageTag(image string) string {
	if strings.Contains(image, "@") {
		return ""
	}
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		return image[i+1:]
	}
	return ""
}
