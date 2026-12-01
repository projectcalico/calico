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
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/kubernetes/test/e2e/framework"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

//go:embed testdata/crd-invalid-stored
var crdInvalidFS embed.FS

// invalidFieldAnnotation names, on every corpus object, part of the error
// v3.34's CRD gives when it rejects that object.
const invalidFieldAnnotation = "e2e.projectcalico.org/invalid-field"

var calicoCRDGVR = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}

// crdInvalidProbes is shared with crd-invalid-stored-v1, whose fixtures are
// a copy of this scenario's.
var crdInvalidProbes = []upgrade.Probe{
	{Name: "client", Client: "client", Target: "svc:target:80", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},
	{Name: "blocked", Client: "blocked", Target: "svc:target:80", Protocol: "tcp", Expect: upgrade.AlwaysDenied},
	// The from-streams match a namespace-less service rule to nothing.
	{Name: "svcclient", Client: "svcclient", Target: "svc:target:80", Protocol: "tcp", Expect: upgrade.Expect{Before: upgrade.Allowed, During: upgrade.Any, After: upgrade.Denied}},
}

// Objects stored under older, looser validation must stay readable and
// deletable once stricter CRD rules are installed over them, and must not
// disturb how valid policy is enforced. An object a user can neither fix nor
// delete after an upgrade is release-blocking.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "crd-invalid-stored",
		Area:     area.NetworkPolicy,
		From:     []string{"v3.32", "v3.33"},
		Fixtures: upgrade.Sub(crdInvalidFS, "testdata/crd-invalid-stored"),
		Probes:   crdInvalidProbes,
		Seed:     seedInvalidObjects,
		Verify:   verifyInvalidObjects,
	})
}

// seedInvalidObjects stores whatever the from-stream accepts. Which objects
// that is varies by stream and is not itself the test.
func seedInvalidObjects(ctx context.Context, e *upgrade.Env) error {
	objs, err := upgrade.Objects(upgrade.Sub(crdInvalidFS, "testdata/crd-invalid-stored/seeds"))
	if err != nil {
		return err
	}
	var seeds []upgrade.ObjRef
	for _, o := range objs {
		ref, stored, err := createSeed(ctx, e, o)
		if err != nil {
			return err
		}
		if stored {
			seeds = append(seeds, ref)
		}
	}
	framework.Logf("stored %d of %d invalid objects", len(seeds), len(objs))
	data, err := json.Marshal(seeds)
	if err != nil {
		return err
	}
	e.Record.Values["seeds"] = string(data)
	return nil
}

// createSeed reports a rejection as not stored, and returns an error only
// when the answer says nothing about the from-stream's validation.
func createSeed(ctx context.Context, e *upgrade.Env, o *unstructured.Unstructured) (upgrade.ObjRef, bool, error) {
	ref, err := upgrade.Create(ctx, e, o)
	switch {
	case err == nil:
		// Recorded so a passing verify deletes the cluster-scoped ones.
		e.Record.Objects = append(e.Record.Objects, ref)
		return ref, true, nil
	// A leftover from an earlier failed run isn't a rejection; counting it as
	// one would silently shrink the corpus.
	case apierrors.IsAlreadyExists(err):
		return ref, false, fmt.Errorf("%s %s is left from an earlier run; delete it and re-seed: %w", o.GetKind(), o.GetName(), err)
	case transient(ctx, err):
		return ref, false, fmt.Errorf("creating %s %s: %w", o.GetKind(), o.GetName(), err)
	}
	framework.Logf("from-stream rejected %s %s: %v", o.GetKind(), o.GetName(), err)
	return ref, false, nil
}

// transient is an API server that couldn't answer.
func transient(ctx context.Context, err error) bool {
	return apierrors.IsServiceUnavailable(err) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err) ||
		apierrors.IsTooManyRequests(err) || ctx.Err() != nil
}

func verifyInvalidObjects(ctx context.Context, e *upgrade.Env) error {
	var seeds []upgrade.ObjRef
	if err := json.Unmarshal([]byte(e.Record.Values["seeds"]), &seeds); err != nil {
		return fmt.Errorf("seed record seeds: %w", err)
	}
	mode, err := upgrade.APIMode(ctx, e)
	if err != nil {
		return err
	}
	// The aggregated API server stores v3 objects in the v1 CRDs, so those are
	// the ones the upgrade tightens.
	group := "projectcalico.org"
	if mode == upgrade.ModeV1 {
		group = "crd.projectcalico.org"
	}
	framework.Logf("API mode %s: checking the %s CRDs", mode, group)

	var errs []error
	if err := checkCRDsUpgraded(ctx, e, group); err != nil {
		errs = append(errs, err)
	}
	if len(seeds) == 0 {
		framework.Logf("the from-stream rejected every object; only the probes and the new-policy check test this upgrade")
	}
	errs = append(errs, checkStoredSeeds(ctx, e, seeds, "e2e-upgrade-crd-invalid-stored")...)
	if err := checkNewPolicyEnforced(ctx, e); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// checkCRDsUpgraded tells a CRD upgrade that didn't happen apart from one
// that happened and admits everything: the label and fix checks pass on both.
func checkCRDsUpgraded(ctx context.Context, e *upgrade.Env, group string) error {
	list, err := e.Dynamic.Resource(calicoCRDGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("listing CRDs: %w", err)
	}
	var errs []error
	n := 0
	for _, c := range list.Items {
		if g, _, _ := unstructured.NestedString(c.Object, "spec", "group"); g != group {
			continue
		}
		n++
		if !crdEstablished(&c) {
			errs = append(errs, fmt.Errorf("CRD %s is not Established after the upgrade", c.GetName()))
		}
	}
	if n == 0 {
		errs = append(errs, fmt.Errorf("no CRDs in group %s after the upgrade", group))
	}

	name := "globalnetworkpolicies." + group
	gnp, err := upgrade.Get(ctx, e, calicoCRDGVR, "", name)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("reading CRD %s: %w", name, err))...)
	}
	data, err := json.Marshal(gnp.Object)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	if !bytes.Contains(data, []byte("low:high")) {
		errs = append(errs, fmt.Errorf("CRD %s has no port-range rule (no %q in it): the upgrade didn't install v3.34's CRDs", name, "low:high"))
	}
	return errors.Join(errs...)
}

func crdEstablished(c *unstructured.Unstructured) bool {
	conds, _, _ := unstructured.NestedSlice(c.Object, "status", "conditions")
	for _, ci := range conds {
		if m, ok := ci.(map[string]any); ok && m["type"] == "Established" && m["status"] == "True" {
			return true
		}
	}
	return false
}

// checkStoredSeeds reads, touches, fixes where the corpus has a fix, and
// deletes every seed. prefix is the corpus's name prefix.
func checkStoredSeeds(ctx context.Context, e *upgrade.Env, seeds []upgrade.ObjRef, prefix string) []error {
	fixes := map[string]seedFix{
		prefix + "-desc-port": {types.JSONPatchType, `[{"op":"replace","path":"/spec/ingress/0/destination/ports/0","value":"8000:9000"}]`},
	}
	var errs []error
	for _, s := range seeds {
		gvr, _, err := upgrade.Resource(e, s.APIVersion, s.Kind)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var res dynamic.ResourceInterface = e.Dynamic.Resource(gvr)
		if s.Namespace != "" {
			res = e.Dynamic.Resource(gvr).Namespace(s.Namespace)
		}

		ginkgo.By(fmt.Sprintf("Reading, touching, fixing and deleting stored %s %s", s.Kind, s.Name))
		obj, err := res.Get(ctx, s.Name, metav1.GetOptions{})
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s is no longer readable through %s: %w", s.Kind, s.Name, s.APIVersion, err))
			continue
		}
		if err := touchStored(ctx, res, obj); err != nil {
			errs = append(errs, err)
		}
		if f, ok := fixes[s.Name]; ok {
			if _, err := res.Patch(ctx, s.Name, f.typ, []byte(f.patch), metav1.PatchOptions{}); err != nil {
				errs = append(errs, fmt.Errorf("fixing stored %s %s in place with %s was rejected: %w", s.Kind, s.Name, f.patch, err))
			}
		}

		if err := res.Delete(ctx, s.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("%s %s can't be deleted: %w", s.Kind, s.Name, err))
			continue
		}
		if err := wait.PollUntilContextTimeout(ctx, time.Second, time.Minute, true, func(ctx context.Context) (bool, error) {
			_, err := res.Get(ctx, s.Name, metav1.GetOptions{})
			return apierrors.IsNotFound(err), nil
		}); err != nil {
			errs = append(errs, fmt.Errorf("%s %s still exists a minute after a successful delete", s.Kind, s.Name))
		}
	}
	return errs
}

type seedFix struct {
	typ   types.PatchType
	patch string
}

// touchStored makes a metadata-only update. Ratcheting admits it on most
// kinds, and a rule ratcheting can't apply rejects it; a rejection for any
// other reason means the object can no longer be managed.
func touchStored(ctx context.Context, res dynamic.ResourceInterface, obj *unstructured.Unstructured) error {
	field := obj.GetAnnotations()[invalidFieldAnnotation]
	if field == "" {
		return fmt.Errorf("stored %s %s has no %s annotation", obj.GetKind(), obj.GetName(), invalidFieldAnnotation)
	}
	patch := []byte(`{"metadata":{"labels":{"crdv":"touched"}}}`)
	_, err := res.Patch(ctx, obj.GetName(), types.MergePatchType, patch, metav1.PatchOptions{})
	switch {
	case err == nil:
		framework.Logf("label update on stored %s %s accepted", obj.GetKind(), obj.GetName())
	case rejectedFor(err.Error(), field):
		framework.Logf("label update on stored %s %s rejected for %s: %v", obj.GetKind(), obj.GetName(), field, err)
	default:
		return fmt.Errorf("label update on stored %s %s was rejected, and not for its invalid field %q: %w", obj.GetKind(), obj.GetName(), field, err)
	}
	return nil
}

// The aggregated API server names fields by Go struct path and often only
// the leaf ("Port: Invalid value"), where the CRD gives the JSON path
// ("spec.ingress[0].destination.ports"), so a path also matches on its leaf.
func rejectedFor(msg, field string) bool {
	if strings.Contains(msg, field) {
		return true
	}
	if !strings.HasPrefix(field, "spec.") {
		return false
	}
	leaf := field[strings.LastIndex(field, ".")+1:]
	if i := strings.IndexByte(leaf, '['); i >= 0 {
		leaf = leaf[:i]
	}
	alts := []string{regexp.QuoteMeta(leaf)}
	if strings.HasSuffix(leaf, "s") && !strings.HasSuffix(leaf, "ss") {
		alts = append(alts, regexp.QuoteMeta(strings.TrimSuffix(leaf, "s")))
	}
	return regexp.MustCompile(`(?i)\b(?:` + strings.Join(alts, "|") + `)\b`).MatchString(msg)
}

// checkNewPolicyEnforced creates policy only after probe judging ends, so it
// can't turn the client probe's After slice red.
func checkNewPolicyEnforced(ctx context.Context, e *upgrade.Env) (err error) {
	const name = "e2e-upgrade-crd-invalid-stored-new"
	gnp := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "projectcalico.org/v3",
		"kind":       "GlobalNetworkPolicy",
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"order":             int64(10),
			"selector":          "app == 'crdv-target'",
			"namespaceSelector": fmt.Sprintf("kubernetes.io/metadata.name == '%s'", e.Namespace),
			"types":             []any{"Ingress"},
			"ingress":           []any{map[string]any{"action": "Deny", "source": map[string]any{"selector": "role == 'ok'"}}},
		},
	}}
	ginkgo.By("Checking that a GlobalNetworkPolicy created after the upgrade is enforced")
	gvr, _, err := upgrade.Resource(e, gnp.GetAPIVersion(), gnp.GetKind())
	if err != nil {
		return err
	}
	if _, err := upgrade.Create(ctx, e, gnp); err != nil {
		return fmt.Errorf("creating GlobalNetworkPolicy %s after the upgrade: %w", name, err)
	}
	defer func() {
		if derr := e.Dynamic.Resource(gvr).Delete(ctx, name, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
			err = errors.Join(err, fmt.Errorf("deleting GlobalNetworkPolicy %s: %w", name, derr))
		}
	}()
	if err := upgrade.ConnectOnce(ctx, e, "client", "svc:target:80", "tcp", upgrade.Denied); err != nil {
		return fmt.Errorf("GlobalNetworkPolicy %s, created after the upgrade, doesn't deny client: %w", name, err)
	}
	if err := upgrade.ConnectOnce(ctx, e, "plain", "svc:target:80", "tcp", upgrade.Allowed); err != nil {
		return fmt.Errorf("plain can't reach target either, so client's denial proves nothing about policy: %w", err)
	}
	return nil
}
