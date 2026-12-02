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
	"slices"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/kubernetes/test/e2e/framework"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

//go:embed testdata/crd-invalid-stored-v1
var crdInvalidV1FS embed.FS

const crdInvalidV1Prefix = "e2e-upgrade-crd-invalid-stored-v1"

var (
	treatedAsMissingRE = regexp.MustCompile(`Validation failed; treating as missing`)
	// The key in the line carries the name, minus any "default." tier prefix
	// depending on the release; matching from the scenario prefix covers both.
	// It can't match the bare namespace, which is followed by "," or "/".
	crdInvalidV1NameRE = regexp.MustCompile(crdInvalidV1Prefix + `[-.][a-z0-9.-]*[a-z0-9]`)
)

// In v1 mode the aggregated API server validates v3 writes, but objects
// written straight to its crd.projectcalico.org/v1 backing store skip that.
// After the upgrade they must stay readable through projectcalico.org/v3,
// Felix must keep dropping the invalid ones, and the v1 CRDs must reject new
// invalid writes themselves.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "crd-invalid-stored-v1",
		Area:     area.NetworkPolicy,
		From:     []string{"v3.32", "v3.33"},
		Labels:   []any{describe.Requires(capability.AggregatedAPI)},
		Fixtures: upgrade.Sub(crdInvalidV1FS, "testdata/crd-invalid-stored-v1"),
		Probes:   crdInvalidProbes,
		Seed:     seedInvalidV1Objects,
		Verify:   verifyInvalidV1Objects,
	})
}

// v1Seed is one stored object under both of its names.
type v1Seed struct {
	V1 upgrade.ObjRef `json:"v1"`
	V3 upgrade.ObjRef `json:"v3"`
}

func seedInvalidV1Objects(ctx context.Context, e *upgrade.Env) error {
	if err := requireV1Mode(ctx, e); err != nil {
		return err
	}
	start := time.Now()
	objs, err := upgrade.Objects(upgrade.Sub(crdInvalidV1FS, "testdata/crd-invalid-stored-v1/seeds"))
	if err != nil {
		return err
	}
	delegated := delegatedPolicy(e.Namespace)
	objs = append(objs, delegated)

	var seeds []v1Seed
	for _, o := range objs {
		ref, stored, err := createSeed(ctx, e, o)
		if err != nil {
			return err
		}
		if !stored {
			if o == delegated {
				return fmt.Errorf("the from-stream's v1 CRD rejected GlobalNetworkPolicy %s, so nothing tests that Felix drops it", o.GetName())
			}
			continue
		}
		v3, err := v3Name(ctx, e, ref)
		if err != nil && transient(ctx, err) {
			return fmt.Errorf("reading %s %s back through projectcalico.org/v3: %w", ref.Kind, ref.Name, err)
		}
		if err != nil {
			framework.Logf("%s %s is stored but not served through projectcalico.org/v3, so dropped from the seeds: %v", ref.Kind, ref.Name, err)
			continue
		}
		seeds = append(seeds, v1Seed{V1: ref, V3: v3})
	}
	framework.Logf("stored %d of %d invalid objects", len(seeds), len(objs))

	// Felix drops an invalid object silently but for this line, so it is the
	// only evidence of what the from-stream treats as missing.
	want := crdInvalidV1Prefix + "-delegated"
	var missing []string
	if err := wait.PollUntilContextTimeout(ctx, 5*time.Second, 2*time.Minute, false, func(ctx context.Context) (bool, error) {
		var err error
		missing, err = treatedAsMissing(ctx, e, start)
		if err != nil {
			return false, err
		}
		return time.Since(start) >= 30*time.Second && slices.Contains(missing, want), nil
	}); err != nil {
		return fmt.Errorf("no %q log line named %s within 2m (names seen: %v): either the from-stream programs it, or the line's format changed: %w",
			treatedAsMissingRE, want, missing, err)
	}
	framework.Logf("the from-stream treats as missing: %v", missing)

	data, err := json.Marshal(seeds)
	if err != nil {
		return err
	}
	e.Record.Values["seeds"] = string(data)
	data, err = json.Marshal(missing)
	if err != nil {
		return err
	}
	e.Record.Values["missingBefore"] = string(data)
	return nil
}

// delegatedPolicy would deny client if Felix programmed it. Its second rule
// gives a numeric port with no protocol, which the from-streams' v1 CRDs
// store and their Felix rejects, so only Felix's validation keeps client
// Allowed.
func delegatedPolicy(ns string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "crd.projectcalico.org/v1",
		"kind":       "GlobalNetworkPolicy",
		"metadata": map[string]any{
			"name":        "default." + crdInvalidV1Prefix + "-delegated",
			"annotations": map[string]any{invalidFieldAnnotation: "spec.ingress[1]"},
		},
		"spec": map[string]any{
			"tier":              "default",
			"order":             int64(10),
			"namespaceSelector": fmt.Sprintf("kubernetes.io/metadata.name == '%s'", ns),
			"selector":          "app == 'crdv-target'",
			"types":             []any{"Ingress"},
			"ingress": []any{
				map[string]any{"action": "Deny", "protocol": "TCP", "source": map[string]any{"selector": "e2e-upgrade-crdv-role == 'ok'"}},
				map[string]any{"action": "Allow", "destination": map[string]any{"ports": []any{int64(80)}}},
			},
		},
	}}
}

func requireV1Mode(ctx context.Context, e *upgrade.Env) error {
	mode, err := upgrade.APIMode(ctx, e)
	if err != nil {
		return err
	}
	if mode != upgrade.ModeV1 {
		return fmt.Errorf("API mode is %s, but this scenario needs the aggregated Calico API server; the lane should exclude label RequiresCalicoAPIServer", mode)
	}
	return nil
}

// v3Name finds a v1 object's projectcalico.org/v3 name. Releases differ on
// whether a default-tier policy's v3 name keeps the "default." prefix.
func v3Name(ctx context.Context, e *upgrade.Env, v1 upgrade.ObjRef) (upgrade.ObjRef, error) {
	const v3API = "projectcalico.org/v3"
	gvr, _, err := upgrade.Resource(e, v3API, v1.Kind)
	if err != nil {
		return upgrade.ObjRef{}, err
	}
	names := []string{v1.Name}
	if n, ok := strings.CutPrefix(v1.Name, "default."); ok && strings.HasSuffix(v1.Kind, "NetworkPolicy") {
		names = []string{n, v1.Name}
	}
	var errs []error
	for _, n := range names {
		_, err := upgrade.Get(ctx, e, gvr, v1.Namespace, n)
		if err == nil {
			return upgrade.ObjRef{APIVersion: v3API, Kind: v1.Kind, Namespace: v1.Namespace, Name: n}, nil
		}
		if !apierrors.IsNotFound(err) {
			return upgrade.ObjRef{}, err
		}
		errs = append(errs, err)
	}
	return upgrade.ObjRef{}, errors.Join(errs...)
}

// treatedAsMissing returns the sorted names of this scenario's objects that
// Felix's validation dropped since the given time. With Typha the filter
// runs there and Felix never sees the object, so only Typha logs it.
func treatedAsMissing(ctx context.Context, e *upgrade.Env, since time.Time) ([]string, error) {
	sel := "k8s-app=calico-node"
	typha, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{LabelSelector: "k8s-app=calico-typha"})
	if err != nil {
		return nil, fmt.Errorf("listing Typha pods: %w", err)
	}
	if len(typha.Items) > 0 {
		sel = "k8s-app=calico-typha"
	}
	lines, err := upgrade.LogMatches(ctx, e, e.CalicoNamespace, sel, treatedAsMissingRE, since)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, ls := range lines {
		for _, l := range ls {
			names = append(names, crdInvalidV1NameRE.FindAllString(l, -1)...)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func verifyInvalidV1Objects(ctx context.Context, e *upgrade.Env) error {
	var seeds []v1Seed
	if err := json.Unmarshal([]byte(e.Record.Values["seeds"]), &seeds); err != nil {
		return fmt.Errorf("seed record seeds: %w", err)
	}
	var before []string
	if err := json.Unmarshal([]byte(e.Record.Values["missingBefore"]), &before); err != nil {
		return fmt.Errorf("seed record missingBefore: %w", err)
	}
	if err := requireV1Mode(ctx, e); err != nil {
		return err
	}

	var errs []error
	if err := checkCRDsUpgraded(ctx, e, "crd.projectcalico.org"); err != nil {
		errs = append(errs, err)
	}

	ginkgo.By("Checking that Felix still drops every object the from-stream dropped")
	after, err := treatedAsMissing(ctx, e, e.Window.Start)
	if err != nil {
		errs = append(errs, err)
	} else {
		var programmed, extra []string
		for _, n := range before {
			if !slices.Contains(after, n) {
				programmed = append(programmed, n)
			}
		}
		for _, n := range after {
			if !slices.Contains(before, n) {
				extra = append(extra, n)
			}
		}
		if len(extra) > 0 {
			framework.Logf("the upgraded release also treats as missing: %v", extra)
		}
		if len(programmed) > 0 {
			errs = append(errs, fmt.Errorf("after the upgrade no %q line names %v, which the from-stream dropped as invalid (after the upgrade: %v)",
				treatedAsMissingRE, programmed, after))
		}
	}

	errs = append(errs, checkNewV1WritesRejected(ctx, e)...)

	refs := make([]upgrade.ObjRef, 0, len(seeds))
	for _, s := range seeds {
		refs = append(refs, s.V3)
	}
	errs = append(errs, checkStoredSeeds(ctx, e, refs, crdInvalidV1Prefix, upgrade.ModeV1)...)
	return errors.Join(errs...)
}

// checkNewV1WritesRejected writes straight to the v1 CRDs, past the
// aggregated API server, as the seeds were.
func checkNewV1WritesRejected(ctx context.Context, e *upgrade.Env) []error {
	cases := []struct {
		obj  *unstructured.Unstructured
		want string
	}{
		{
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "crd.projectcalico.org/v1",
				"kind":       "GlobalNetworkPolicy",
				"metadata":   map[string]any{"name": "default." + crdInvalidV1Prefix + "-new-desc-port"},
				"spec": map[string]any{
					"tier":     "default",
					"selector": "app == 'crdv-none'",
					"ingress": []any{map[string]any{
						"action": "Allow", "protocol": "TCP",
						"destination": map[string]any{"ports": []any{"9000:8000"}},
					}},
				},
			}},
			want: "port ranges must be written low:high",
		},
		{
			obj: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "crd.projectcalico.org/v1",
				"kind":       "Tier",
				"metadata":   map[string]any{"name": crdInvalidV1Prefix + ".new"},
				"spec":       map[string]any{"order": int64(501)},
			}},
			want: "tier name must be a DNS label",
		},
	}
	var errs []error
	for _, c := range cases {
		kind, name := c.obj.GetKind(), c.obj.GetName()
		ginkgo.By(fmt.Sprintf("Checking that the v1 CRD rejects new invalid %s %s", kind, name))
		_, err := upgrade.Create(ctx, e, c.obj)
		switch {
		case err == nil:
			errs = append(errs, fmt.Errorf("the v1 CRD accepted new invalid %s %s; want an error containing %q", kind, name, c.want))
			gvr, _, rerr := upgrade.Resource(e, c.obj.GetAPIVersion(), kind)
			if rerr == nil {
				rerr = e.Dynamic.Resource(gvr).Delete(ctx, name, metav1.DeleteOptions{})
			}
			if rerr != nil && !apierrors.IsNotFound(rerr) {
				errs = append(errs, fmt.Errorf("deleting %s %s: %w", kind, name, rerr))
			}
		case !strings.Contains(err.Error(), c.want):
			errs = append(errs, fmt.Errorf("the v1 CRD rejected new invalid %s %s, but not with %q: %w", kind, name, c.want, err))
		}
	}
	return errs
}
