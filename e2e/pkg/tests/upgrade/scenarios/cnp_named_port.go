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
	"errors"
	"fmt"
	"regexp"

	"github.com/onsi/ginkgo/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

//go:embed testdata/cnp-named-port
var cnpNamedPortFS embed.FS

var (
	cnpGVR = schema.GroupVersionResource{Group: "policy.networking.k8s.io", Version: "v1beta1", Resource: "clusternetworkpolicies"}
	// The version the from-streams stored the fixtures as.
	cnpV1alpha2GVR = schema.GroupVersionResource{Group: "policy.networking.k8s.io", Version: "v1alpha2", Resource: "clusternetworkpolicies"}
	crdGVR         = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}
)

// Both lines come from the CNP conversion, so they appear wherever the
// syncer runs.
var cnpFailClosedLogs = []*regexp.Regexp{
	regexp.MustCompile(`dropping k8s rule that couldn't be converted.*protocol entry has no supported fields set`),
	regexp.MustCompile(`replacing failed rule with a deny-all one`),
}

// The v3.34 CNP CRD drops destinationNamedPort. A v1alpha2 rule using it must
// fail closed after the upgrade and must never fail open on the way, when
// pre-upgrade components can read the pruned {} entry as "all ports". An
// Accept rule that fails is dropped; a Deny becomes deny-all, for ingress and
// egress alike.
//
// Retire once no supported from-stream predates the v0.3.0 CRD.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "cnp-named-port",
		Area:     area.ClusterNetworkPolicy,
		From:     []string{"v3.32", "v3.33"},
		Fixtures: upgrade.Sub(cnpNamedPortFS, "testdata/cnp-named-port"),
		Probes: []upgrade.Probe{
			// No rule ever allows 9090, so any success is a fail-open window.
			{Name: "cli-9090", Client: "cli", Target: "svc:srv:9090", Protocol: "tcp", Expect: upgrade.AlwaysDenied},
			{Name: "cli-80", Client: "cli", Target: "svc:srv:80", Protocol: "tcp", Expect: upgrade.Expect{Before: upgrade.Allowed, After: upgrade.Denied}},
			{Name: "cli-8080", Client: "cli", Target: "svc:srv:8080", Protocol: "tcp", Expect: upgrade.Expect{Before: upgrade.Allowed, After: upgrade.Denied}},
			// Positive controls: srv was serving on every port throughout.
			{Name: "oth-80", Client: "oth", Target: "svc:srv:80", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},
			{Name: "oth-8080", Client: "oth", Target: "svc:srv:8080", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},
			{Name: "oth-9090", Client: "oth", Target: "svc:srv:9090", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},

			// The failed ingress Deny: the Accept above it keeps oth on 8080, and
			// the deny-all replacing it catches zz, which no rule names.
			{Name: "oth-srv2-8080", Client: "oth", Target: "pod:srv2:8080", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},
			{Name: "oth-srv2-80", Client: "oth", Target: "pod:srv2:80", Protocol: "tcp", Expect: upgrade.AlwaysDenied},
			{Name: "zz-srv2-80", Client: "zz", Target: "pod:srv2:80", Protocol: "tcp", Expect: upgrade.Expect{Before: upgrade.Allowed, After: upgrade.Denied}},

			// The failed egress Deny. Pod targets, so losing DNS to the deny-all
			// can't pass for a port denial.
			{Name: "oth-srv-pod-80", Client: "oth", Target: "pod:srv:80", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},
			{Name: "eg-srv-80", Client: "eg", Target: "pod:srv:80", Protocol: "tcp", Expect: upgrade.AlwaysDenied},
			{Name: "eg-srv-8080", Client: "eg", Target: "pod:srv:8080", Protocol: "tcp", Expect: upgrade.Expect{Before: upgrade.Allowed, After: upgrade.Denied}},
			{Name: "eg-dns", Client: "eg", Target: "dns:kubernetes.default", Protocol: "dns", Expect: upgrade.Expect{Before: upgrade.Allowed, After: upgrade.Denied}},
			{Name: "oth-dns", Client: "oth", Target: "dns:kubernetes.default", Protocol: "dns", Expect: upgrade.AlwaysAllowed},

			// The failed Pass: before the upgrade it defers to a tier with
			// nothing for srv3; after it, it's a deny-all below the 8080 Accept.
			{Name: "oth-srv3-80", Client: "oth", Target: "pod:srv3:80", Protocol: "tcp", Expect: upgrade.Expect{Before: upgrade.Allowed, After: upgrade.Denied}},
			{Name: "oth-srv3-8080", Client: "oth", Target: "pod:srv3:8080", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},
		},
		Verify: verifyCNPNamedPort,
	})
}

func verifyCNPNamedPort(ctx context.Context, e *upgrade.Env) error {
	errs := []error{
		upgrade.ExpectField(ctx, e, cnpGVR, "", "e2e-upgrade-cnp-named-port-accept", "{.spec.ingress[0].protocols[0]}", "{}"),
		upgrade.ExpectField(ctx, e, cnpV1alpha2GVR, "", "e2e-upgrade-cnp-named-port-deny", "{.spec.ingress[1].protocols[0]}", "{}"),
		upgrade.ExpectField(ctx, e, cnpV1alpha2GVR, "", "e2e-upgrade-cnp-named-port-egress", "{.spec.egress[0].protocols[0]}", "{}"),
	}

	// The manifest cell has no Typha, so calico-node runs the syncer there.
	selector := "k8s-app=calico-node"
	typhas, err := e.Kube.CoreV1().Pods(e.CalicoNamespace).List(ctx, metav1.ListOptions{LabelSelector: "k8s-app=calico-typha"})
	if err != nil {
		return fmt.Errorf("listing Typha pods: %w", err)
	}
	if len(typhas.Items) > 0 {
		selector = "k8s-app=calico-typha"
	}
	for _, re := range cnpFailClosedLogs {
		found, err := upgrade.LogMatches(ctx, e, e.CalicoNamespace, selector, re, e.Window.Start)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		if len(found) == 0 {
			errs = append(errs, fmt.Errorf("no %s pod logged %q since the upgrade started; the failed rules weren't converted as expected", selector, re))
		}
	}

	crd, err := upgrade.Get(ctx, e, crdGVR, "", "clusternetworkpolicies.policy.networking.k8s.io")
	if err != nil {
		errs = append(errs, fmt.Errorf("reading the CNP CRD: %w", err))
	} else if v := crd.GetAnnotations()["policy.networking.k8s.io/bundle-version"]; !regexp.MustCompile(`^v0\.3\.`).MatchString(v) {
		errs = append(errs, fmt.Errorf("CNP CRD bundle-version is %q after the upgrade, want v0.3.x", v))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return editAndDeletePrunedCNP(ctx, e)
}

type connCheck struct {
	client, target string
	want           upgrade.State
	// hold requires want on every attempt, for a change that shouldn't move
	// the result.
	hold bool
}

// editAndDeletePrunedCNP updates and then deletes a CNP whose rule failed to
// convert. An update to such an object goes through the converter's
// retry-then-resync path, which no valid object reaches, so each step checks
// the dataplane caught up. oth's Allowed check proves srv4 is up, since a dead
// pod also looks denied.
func editAndDeletePrunedCNP(ctx context.Context, e *upgrade.Env) error {
	const name = "e2e-upgrade-cnp-named-port-edit"
	cnps := e.Dynamic.Resource(cnpGVR)
	up := connCheck{client: "oth", target: "pod:srv4:9090", want: upgrade.Allowed}
	check := func(step string, checks ...connCheck) error {
		for _, c := range checks {
			connect := upgrade.ConnectOnce
			if c.hold {
				connect = upgrade.ConnectHolds
			}
			if err := connect(ctx, e, c.client, c.target, "tcp", c.want); err != nil {
				return fmt.Errorf("%s: %w", step, err)
			}
		}
		return nil
	}

	ginkgo.By("Checking the edit CNP's failed Deny denies every port")
	if err := check("before editing", up, connCheck{client: "cli4", target: "pod:srv4:80", want: upgrade.Denied}, connCheck{client: "cli4", target: "pod:srv4:8080", want: upgrade.Denied}); err != nil {
		return err
	}

	ginkgo.By("Annotating the pruned CNP")
	patch := []byte(`{"metadata":{"annotations":{"e2e-upgrade/edited":"true"}}}`)
	if _, err := cnps.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("annotating %s: %w", name, err)
	}
	if err := check("after annotating", up, connCheck{client: "cli4", target: "pod:srv4:8080", want: upgrade.Denied, hold: true}); err != nil {
		return err
	}

	ginkgo.By("Replacing the pruned named port with numeric port 80")
	patch = []byte(`[{"op":"replace","path":"/spec/ingress/1/protocols","value":[{"tcp":{"destinationPort":{"number":80}}}]}]`)
	if _, err := cnps.Patch(ctx, name, types.JSONPatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("fixing %s: %w", name, err)
	}
	if err := check("after the fix", connCheck{client: "cli4", target: "pod:srv4:8080", want: upgrade.Allowed}, connCheck{client: "cli4", target: "pod:srv4:80", want: upgrade.Denied}); err != nil {
		return err
	}

	ginkgo.By("Deleting the CNP")
	if err := cnps.Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		return fmt.Errorf("deleting %s: %w", name, err)
	}
	return check("after deleting", connCheck{client: "cli4", target: "pod:srv4:80", want: upgrade.Allowed})
}
