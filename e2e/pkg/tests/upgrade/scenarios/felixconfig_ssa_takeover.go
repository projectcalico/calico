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
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/onsi/ginkgo/v2"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/kubernetes/test/e2e/framework"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

const (
	// userHealthPort is not 9199, the operator's own OpenShift default, which
	// would pass there without the operator deferring anything.
	userHealthPort    = 9189
	userFieldManager  = "e2e-upgrade-user"
	operatorManager   = "operator.tigera.io/installation"
	ownedFieldsAnnot  = "operator.tigera.io/owned-fields"
	settledWatchSpan  = 2 * time.Minute
	operatorDeployKey = "kubectl.kubernetes.io/restartedAt"
)

// When the operator first server-side applies the configuration it shares
// with users, a value a user set on a field the operator also writes must
// survive: the operator defers on the conflict instead of forcing it back.
// healthPort takes the same path as every other deferred field and only
// costs a calico-node roll. The operator must then settle rather than keep
// rewriting the object.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:    "felixconfig-ssa-takeover",
		Area:    area.Operator,
		From:    []string{"v3.32", "v3.33"},
		Labels:  []any{describe.Requires(capability.Operator)},
		Serial:  true, // changes FelixConfiguration and BGPConfiguration default
		Seed:    seedUserConfig,
		Verify:  verifyUserConfigKept,
		Restore: restoreUserConfig,
	})
}

// configGVRs are where the operator writes: the backing CRDs behind an
// aggregated API server, or the v3 CRDs. Writing there makes the test's
// field manager, not the API server's, own the user's fields.
func configGVRs(ctx context.Context, e *upgrade.Env) (fc, bgp schema.GroupVersionResource, err error) {
	mode, err := upgrade.APIMode(ctx, e)
	if err != nil {
		return fc, bgp, err
	}
	gv := schema.GroupVersion{Group: "projectcalico.org", Version: "v3"}
	if mode == upgrade.ModeV1 {
		gv = schema.GroupVersion{Group: "crd.projectcalico.org", Version: "v1"}
	}
	return gv.WithResource("felixconfigurations"), gv.WithResource("bgpconfigurations"), nil
}

func seedUserConfig(ctx context.Context, e *upgrade.Env) error {
	fcGVR, bgpGVR, err := configGVRs(ctx, e)
	if err != nil {
		return err
	}

	fc, err := e.Dynamic.Resource(fcGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading FelixConfiguration default: %w", err)
	}
	old := ""
	if v, ok, _ := unstructured.NestedInt64(fc.Object, "spec", "healthPort"); ok {
		old = strconv.FormatInt(v, 10)
	}
	if old == strconv.Itoa(userHealthPort) {
		// Left by an earlier seed that never reached verify.
		old = ""
	}
	e.Record.Values["oldHealthPort"] = old
	if err := setHealthPort(ctx, e, fcGVR, strconv.Itoa(userHealthPort)); err != nil {
		return err
	}

	bgp, err := e.Dynamic.Resource(bgpGVR).Get(ctx, "default", metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		bgp = &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": bgpGVR.GroupVersion().String(),
			"kind":       "BGPConfiguration",
			"metadata":   map[string]any{"name": "default"},
			"spec":       map[string]any{"logSeverityScreen": "Warning"},
		}}
		e.Record.Values["bgpCreated"] = "true"
		if bgp, err = e.Dynamic.Resource(bgpGVR).Create(ctx, bgp, metav1.CreateOptions{FieldManager: userFieldManager}); err != nil {
			return fmt.Errorf("creating BGPConfiguration default: %w", err)
		}
	case err != nil:
		return fmt.Errorf("reading BGPConfiguration default: %w", err)
	default:
		sev, _, _ := unstructured.NestedString(bgp.Object, "spec", "logSeverityScreen")
		e.Record.Values["oldBGPLogSeverity"] = sev
		if bgp, err = patchSpec(ctx, e, bgpGVR, map[string]any{"logSeverityScreen": "Warning"}); err != nil {
			return fmt.Errorf("patching BGPConfiguration default: %w", err)
		}
	}
	spec, err := json.Marshal(bgp.Object["spec"])
	if err != nil {
		return err
	}
	e.Record.Values["bgpSpec"] = string(spec)
	return nil
}

func patchSpec(ctx context.Context, e *upgrade.Env, gvr schema.GroupVersionResource, spec map[string]any) (*unstructured.Unstructured, error) {
	patch, err := json.Marshal(map[string]any{"spec": spec})
	if err != nil {
		return nil, err
	}
	return e.Dynamic.Resource(gvr).Patch(ctx, "default", types.MergePatchType, patch, metav1.PatchOptions{FieldManager: userFieldManager})
}

// setHealthPort sets FelixConfiguration's healthPort, "" removing it, and
// waits for calico-node to roll with it. A removed port goes back to the
// operator's default, which depends on the platform.
func setHealthPort(ctx context.Context, e *upgrade.Env, fcGVR schema.GroupVersionResource, port string) error {
	var val any
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil {
			return err
		}
		val = n
	}
	if _, err := patchSpec(ctx, e, fcGVR, map[string]any{"healthPort": val}); err != nil {
		return fmt.Errorf("setting FelixConfiguration healthPort to %q: %w", port, err)
	}
	return waitForOperatorRollout(ctx, e, "calico", "DaemonSet", e.CalicoNamespace, "calico-node", func(_ appsv1.DeploymentSpec, d appsv1.DaemonSetSpec) bool {
		return healthPortApplied(podEnv(d.Template.Spec, "calico-node", "FELIX_HEALTHPORT"), port)
	})
}

// healthPortApplied reports whether calico-node's rendered health port got
// reflects FelixConfiguration healthPort port. The operator always renders
// one, so a removed port shows only as the user port going away.
func healthPortApplied(got, port string) bool {
	if port == "" {
		return got != "" && got != strconv.Itoa(userHealthPort)
	}
	return got == port
}

func restoreUserConfig(ctx context.Context, e *upgrade.Env) error {
	fcGVR, bgpGVR, err := configGVRs(ctx, e)
	if err != nil {
		return err
	}
	var errs []error
	if old, ok := e.Record.Values["oldHealthPort"]; ok {
		errs = append(errs, setHealthPort(ctx, e, fcGVR, old))
	}
	if e.Record.Values["bgpCreated"] == "true" {
		if err := e.Dynamic.Resource(bgpGVR).Delete(ctx, "default", metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("deleting BGPConfiguration default: %w", err))
		}
	} else if old, ok := e.Record.Values["oldBGPLogSeverity"]; ok {
		var val any
		if old != "" {
			val = old
		}
		if _, err := patchSpec(ctx, e, bgpGVR, map[string]any{"logSeverityScreen": val}); err != nil {
			errs = append(errs, fmt.Errorf("restoring BGPConfiguration logSeverityScreen: %w", err))
		}
	}
	return errors.Join(errs...)
}

func verifyUserConfigKept(ctx context.Context, e *upgrade.Env) error {
	fcGVR, bgpGVR, err := configGVRs(ctx, e)
	if err != nil {
		return err
	}
	var errs []error

	ginkgo.By("Checking the user's healthPort survived the operator's first apply")
	fc, err := e.Dynamic.Resource(fcGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading FelixConfiguration default: %w", err)
	}
	if err := expectHealthPort(fc); err != nil {
		errs = append(errs, err)
	}
	if v, ok := fc.GetAnnotations()[ownedFieldsAnnot]; ok {
		errs = append(errs, fmt.Errorf("FelixConfiguration default still has annotation %s=%s", ownedFieldsAnnot, v))
	}
	var managers []string
	for _, mf := range fc.GetManagedFields() {
		managers = append(managers, mf.Manager)
	}
	if !slices.Contains(managers, operatorManager) {
		errs = append(errs, fmt.Errorf("FelixConfiguration default field managers %v lack %s; the operator never applied", managers, operatorManager))
	}

	ginkgo.By("Checking BGPConfiguration default is as seed left it")
	bgp, err := e.Dynamic.Resource(bgpGVR).Get(ctx, "default", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading BGPConfiguration default: %w", err)
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(e.Record.Values["bgpSpec"]), &want); err != nil {
		return fmt.Errorf("seed record bgpSpec: %w", err)
	}
	// Round-trip so both sides hold the same JSON number types.
	gotJSON, err := json.Marshal(bgp.Object["spec"])
	if err != nil {
		return err
	}
	var got map[string]any
	if err := json.Unmarshal(gotJSON, &got); err != nil {
		return err
	}
	// Newer CRDs default extra fields (e.g. programClusterRoutes) on read, so
	// only the fields seed left must survive unchanged.
	for k, v := range want {
		if !reflect.DeepEqual(got[k], v) {
			errs = append(errs, fmt.Errorf("BGPConfiguration default spec is %s, seed left %s", gotJSON, e.Record.Values["bgpSpec"]))
			break
		}
	}

	ginkgo.By("Checking the operator leaves FelixConfiguration alone once settled")
	if n, err := upgrade.WatchChanges(ctx, e, fcGVR, "", "default", settledWatchSpan); err != nil {
		errs = append(errs, err)
	} else if n != 0 {
		errs = append(errs, fmt.Errorf("FelixConfiguration default changed %d times in %s with nothing changing it", n, settledWatchSpan))
	}

	ginkgo.By("Restarting the operator and checking its first reconcile writes at most once")
	stamp := time.Now().UTC().Format(time.RFC3339)
	patch := fmt.Sprintf(`{"spec":{"template":{"metadata":{"annotations":{%q:%q}}}}}`, operatorDeployKey, stamp)
	if _, err := e.Kube.AppsV1().Deployments(operatorNamespace).Patch(ctx, "tigera-operator", types.StrategicMergePatchType, []byte(patch), metav1.PatchOptions{}); err != nil {
		return errors.Join(append(errs, fmt.Errorf("restarting the operator: %w", err))...)
	}
	// Watching from the restart, not from the rollout's end, so the new
	// operator's first reconcile is counted.
	if n, err := upgrade.WatchChanges(ctx, e, fcGVR, "", "default", settledWatchSpan); err != nil {
		errs = append(errs, err)
	} else if n > 1 {
		errs = append(errs, fmt.Errorf("FelixConfiguration default changed %d times in %s after an operator restart, want at most 1", n, settledWatchSpan))
	} else {
		framework.Logf("FelixConfiguration default changed %d times after the operator restart", n)
	}
	if err := waitForOperatorRollout(ctx, e, "calico", "Deployment", operatorNamespace, "tigera-operator", func(d appsv1.DeploymentSpec, _ appsv1.DaemonSetSpec) bool {
		return d.Template.Annotations[operatorDeployKey] == stamp
	}); err != nil {
		errs = append(errs, fmt.Errorf("operator rollout after restart: %w", err))
	}
	if fc, err = e.Dynamic.Resource(fcGVR).Get(ctx, "default", metav1.GetOptions{}); err != nil {
		errs = append(errs, err)
	} else if err := expectHealthPort(fc); err != nil {
		errs = append(errs, fmt.Errorf("after the operator restart: %w", err))
	}
	return errors.Join(errs...)
}

func expectHealthPort(fc *unstructured.Unstructured) error {
	v, ok, _ := unstructured.NestedInt64(fc.Object, "spec", "healthPort")
	if !ok || v != userHealthPort {
		return fmt.Errorf("FelixConfiguration default healthPort is %v (set %t), want the user's %d", v, ok, userHealthPort)
	}
	return nil
}
