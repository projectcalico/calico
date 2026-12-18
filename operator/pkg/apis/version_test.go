// Copyright (c) 2026 Tigera, Inc. All rights reserved.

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

package apis

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	discoveryfake "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"

	"github.com/projectcalico/calico/operator/pkg/controller/migration/datastoremigration"
)

func mapResourceList() *metav1.APIResourceList {
	return &metav1.APIResourceList{
		GroupVersion: "admissionregistration.k8s.io/v1beta1",
		APIResources: []metav1.APIResource{{Name: "mutatingadmissionpolicies", Kind: "MutatingAdmissionPolicy"}},
	}
}

// emptyDynamicClient returns a dynamic fake with no DatastoreMigration CRs, so the migration check
// finds nothing and useV3CRDs falls through to API discovery.
func emptyDynamicClient(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			datastoremigration.GroupVersionV1.WithResource(datastoremigration.Resource):      "DatastoreMigrationList",
			datastoremigration.GroupVersionV1beta1.WithResource(datastoremigration.Resource): "DatastoreMigrationList",
		},
		objs...,
	)
}

func TestUseV3CRDs(t *testing.T) {
	v1 := &metav1.APIResourceList{GroupVersion: "crd.projectcalico.org/v1"}
	v3 := &metav1.APIResourceList{GroupVersion: "projectcalico.org/v3"}

	cases := []struct {
		name      string
		apiGroup  string
		resources []*metav1.APIResourceList
		want      bool
		wantErr   bool
	}{
		{"v1 present stays v1", "", []*metav1.APIResourceList{v1, mapResourceList()}, false, false},
		{"both present stays v1", "", []*metav1.APIResourceList{v1, v3, mapResourceList()}, false, false},
		{"v3 present with MAP stays v3", "", []*metav1.APIResourceList{v3, mapResourceList()}, true, false},
		{"v3 present without MAP errors", "", []*metav1.APIResourceList{v3}, false, true},
		{"greenfield capable goes v3", "", []*metav1.APIResourceList{mapResourceList()}, true, false},
		{"greenfield not capable errors", "", []*metav1.APIResourceList{}, false, true},

		{"override v3 with MAP goes v3", "projectcalico.org/v3", []*metav1.APIResourceList{mapResourceList()}, true, false},
		{"override v3 without MAP errors", "projectcalico.org/v3", []*metav1.APIResourceList{}, false, true},
		{"override v1 ignores MAP", "crd.projectcalico.org/v1", []*metav1.APIResourceList{}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Always set it: the build container exports CALICO_API_GROUP, which
			// would otherwise decide the cases that mean to exercise discovery.
			t.Setenv("CALICO_API_GROUP", tc.apiGroup)
			c := fake.NewClientset()
			c.Resources = tc.resources
			got, err := useV3CRDs(c.Discovery(), emptyDynamicClient())
			if (err != nil) != tc.wantErr {
				t.Fatalf("useV3CRDs() err = %v, wantErr %t", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("useV3CRDs() = %t, want %t", got, tc.want)
			}
		})
	}
}

// A cluster that migrated on v3.32 has a Converged v1beta1 CR and no v1 CRD, and still
// has to be detected as migrated.
// TODO: remove in v3.34, alongside GroupVersionV1beta1.
func TestCheckDatastoreMigrationFallsBackToLegacyGVR(t *testing.T) {
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": datastoremigration.GroupVersionV1beta1.String(),
		"kind":       datastoremigration.Kind,
		"metadata":   map[string]interface{}{"name": "v1-to-v3"},
		"status":     map[string]interface{}{"phase": datastoremigration.PhaseConverged},
	}}

	dc := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			datastoremigration.GroupVersionV1beta1.WithResource(datastoremigration.Resource): "DatastoreMigrationList",
		},
		obj,
	)

	cs := fake.NewClientset()
	cs.Resources = []*metav1.APIResourceList{{
		GroupVersion: datastoremigration.GroupVersionV1beta1.String(),
		APIResources: []metav1.APIResource{{Name: datastoremigration.Resource, Kind: datastoremigration.Kind}},
	}}

	migrated, err := checkDatastoreMigration(cs.Discovery(), dc)
	if err != nil {
		t.Fatalf("checkDatastoreMigration() error = %v", err)
	}
	if !migrated.converged {
		t.Errorf("checkDatastoreMigration() = false, want true (should fall back to the legacy v1beta1 resource)")
	}
}

// A cluster with no DatastoreMigration CRD at all must not look migrated.
func TestCheckDatastoreMigrationWithoutCRD(t *testing.T) {
	cs := fake.NewClientset()

	migrated, err := checkDatastoreMigration(cs.Discovery(), emptyDynamicClient())
	if err != nil {
		t.Fatalf("checkDatastoreMigration() error = %v", err)
	}
	if migrated.converged || migrated.exists {
		t.Errorf("checkDatastoreMigration() = %+v, want nothing found", migrated)
	}
}

// A discovery failure must error rather than read as "no migration".
func TestCheckDatastoreMigrationReportsDiscoveryFailure(t *testing.T) {
	cs := fake.NewClientset()
	disco, ok := cs.Discovery().(*discoveryfake.FakeDiscovery)
	if !ok {
		t.Fatalf("discovery client is %T, want *discoveryfake.FakeDiscovery", cs.Discovery())
	}
	disco.PrependReactor("get", "resource", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})

	if _, err := checkDatastoreMigration(disco, emptyDynamicClient()); err == nil {
		t.Error("checkDatastoreMigration() error = nil, want an error")
	}
}

func TestIsMutatingAdmissionPolicyServed(t *testing.T) {
	cases := []struct {
		name      string
		resources []*metav1.APIResourceList
		want      bool
	}{
		{
			name: "served when MAP resource present",
			resources: []*metav1.APIResourceList{{
				GroupVersion: "admissionregistration.k8s.io/v1beta1",
				APIResources: []metav1.APIResource{{Name: "mutatingadmissionpolicies", Kind: "MutatingAdmissionPolicy"}},
			}},
			want: true,
		},
		{
			name: "not served when group present without MAP kind",
			resources: []*metav1.APIResourceList{{
				GroupVersion: "admissionregistration.k8s.io/v1",
				APIResources: []metav1.APIResource{{Name: "validatingwebhookconfigurations", Kind: "ValidatingWebhookConfiguration"}},
			}},
			want: false,
		},
		{
			name:      "not served on empty cluster",
			resources: []*metav1.APIResourceList{},
			want:      false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientset()
			c.Resources = tc.resources
			got := MutatingAdmissionPolicyServed(c.Discovery())
			if got != tc.want {
				t.Errorf("MutatingAdmissionPolicyServed() = %t, want %t", got, tc.want)
			}
		})
	}
}

// apiServiceObject builds the v3.projectcalico.org APIService, with a service behind it when
// aggregated is true (v1 mode) and without one when it is Local (v3 mode).
func apiServiceObject(aggregated bool) *unstructured.Unstructured {
	spec := map[string]interface{}{
		"group":   "projectcalico.org",
		"version": "v3",
	}
	if aggregated {
		spec["service"] = map[string]interface{}{
			"namespace": "calico-system",
			"name":      "calico-api",
		}
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "apiregistration.k8s.io/v1",
		"kind":       "APIService",
		"metadata": map[string]interface{}{
			"name": "v3.projectcalico.org",
		},
		"spec": spec,
	}}
}

// v3CRDObject builds the CRD whose presence shows the projectcalico.org/v3 CRDs are installed.
func v3CRDObject() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]interface{}{"name": v3CRDName},
	}}
}

// v3ClusterInfoObject builds the projectcalico.org/v3 ClusterInformation that kube-controllers keeps
// in every running v3 cluster, and that aborting a migration removes.
func v3ClusterInfoObject() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "projectcalico.org/v3",
		"kind":       "ClusterInformation",
		"metadata":   map[string]interface{}{"name": "default"},
	}}
}

// migrationObject builds a DatastoreMigration CR in the given phase, optionally already being deleted.
func migrationObject(phase string, terminating bool) *unstructured.Unstructured {
	meta := map[string]interface{}{"name": "v1-to-v3"}
	if terminating {
		meta["deletionTimestamp"] = "2026-12-01T00:00:00Z"
	}
	obj := map[string]interface{}{
		"apiVersion": datastoremigration.GroupVersionV1.String(),
		"kind":       datastoremigration.Kind,
		"metadata":   meta,
	}
	if phase != "" {
		obj["status"] = map[string]interface{}{"phase": phase}
	}
	return &unstructured.Unstructured{Object: obj}
}

// bothGroupsCase is one cluster shape for TestUseV3CRDsWithBothGroupsServed and the mode it should get.
type bothGroupsCase struct {
	name      string
	resources []*metav1.APIResourceList
	objs      []runtime.Object
	want      bool
	wantErr   bool
}

// When both API groups are served, the mode is chosen from the running cluster: a Local
// APIService with v3 CRDs and no DatastoreMigration CR is native v3, and everything else stays v1.
func TestUseV3CRDsWithBothGroupsServed(t *testing.T) {
	groups := []*metav1.APIResourceList{
		{GroupVersion: "crd.projectcalico.org/v1"},
		{GroupVersion: "projectcalico.org/v3"},
		mapResourceList(),
		{
			GroupVersion: datastoremigration.GroupVersionV1.String(),
			APIResources: []metav1.APIResource{{Name: datastoremigration.Resource, Kind: datastoremigration.Kind}},
		},
	}
	noMAP := groups[:2]

	local := apiServiceObject(false)
	aggregated := apiServiceObject(true)
	crd := v3CRDObject()
	clusterInfo := v3ClusterInfoObject()
	cases := []bothGroupsCase{
		{
			name:      "native v3 handed the v1 CRDs goes v3",
			resources: groups,
			objs:      []runtime.Object{local, crd, clusterInfo},
			want:      true,
		},
		{
			name:      "native v3 handed the v1 CRDs without MAP errors",
			resources: noMAP,
			objs:      []runtime.Object{local, crd, clusterInfo},
			wantErr:   true,
		},
		{
			name:      "v1 with an aggregated APIService stays v1",
			resources: groups,
			objs:      []runtime.Object{aggregated, crd},
		},
		{
			name:      "v1 mid-migration with v3 CRDs applied stays v1",
			resources: groups,
			objs:      []runtime.Object{aggregated, crd, migrationObject(datastoremigration.PhaseMigrating, false)},
		},
		{
			name:      "aborted migration left the APIService Local, CR terminating, stays v1",
			resources: groups,
			objs:      []runtime.Object{local, crd, migrationObject(datastoremigration.PhaseMigrating, true)},
		},
		{
			name:      "aborted migration left the APIService Local, CR migrating, stays v1",
			resources: groups,
			objs:      []runtime.Object{local, crd, migrationObject(datastoremigration.PhaseMigrating, false)},
		},
		{
			// The abort had no aggregated APIService to restore, so the leftover v3 CRDs got a Local one.
			// Only the missing v3 ClusterInformation tells this apart from native v3.
			name:      "aborted migration with its CR gone stays v1",
			resources: groups,
			objs:      []runtime.Object{local, crd},
		},
		{
			name:      "Local APIService with a pending CR stays v1",
			resources: groups,
			objs:      []runtime.Object{local, crd, migrationObject(datastoremigration.PhasePending, false)},
		},
		{
			name:      "converged CR goes v3 even with an aggregated APIService",
			resources: groups,
			objs:      []runtime.Object{aggregated, crd, migrationObject(datastoremigration.PhaseConverged, false)},
			want:      true,
		},
		{
			name:      "missing APIService stays v1",
			resources: groups,
			objs:      []runtime.Object{crd},
		},
		{
			name:      "Local APIService without the v3 CRD stays v1",
			resources: groups,
			objs:      []runtime.Object{local},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Build a fake cluster from the case's served groups and objects, then ask for the mode.
			t.Setenv("CALICO_API_GROUP", "")
			c := fake.NewClientset()
			c.Resources = tc.resources
			got, err := useV3CRDs(c.Discovery(), emptyDynamicClient(tc.objs...))
			if (err != nil) != tc.wantErr {
				t.Fatalf("useV3CRDs() err = %v, wantErr %t", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("useV3CRDs() = %t, want %t", got, tc.want)
			}
		})
	}
}

// A failed APIService read leaves the evidence ambiguous, so both-groups clusters stay v1.
func TestUseV3CRDsStaysV1WhenAPIServiceLookupFails(t *testing.T) {
	t.Setenv("CALICO_API_GROUP", "")
	c := fake.NewClientset()
	c.Resources = []*metav1.APIResourceList{
		{GroupVersion: "crd.projectcalico.org/v1"},
		{GroupVersion: "projectcalico.org/v3"},
		mapResourceList(),
	}
	dyn := emptyDynamicClient(apiServiceObject(false), v3CRDObject())
	dyn.PrependReactor("get", "apiservices", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})

	got, err := useV3CRDs(c.Discovery(), dyn)
	if err != nil {
		t.Fatalf("useV3CRDs() err = %v", err)
	}
	if got {
		t.Error("useV3CRDs() = true, want v1 when the APIService can't be read")
	}
}

func TestV3CRDsInstalled(t *testing.T) {
	const crdPath = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/ippools.projectcalico.org"
	cases := []struct {
		name    string
		status  int
		want    bool
		wantErr bool
	}{
		{name: "installed", status: http.StatusOK, want: true},
		{name: "missing", status: http.StatusNotFound, want: false},
		{name: "lookup fails", status: http.StatusInternalServerError, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				// Anything but the v3 CRD's path means the helper looked in the wrong place.
				if req.URL.Path != crdPath {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()
			cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
			if err != nil {
				t.Fatal(err)
			}

			got, err := V3CRDsInstalled(context.Background(), cs.Discovery().RESTClient())
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("V3CRDsInstalled() = %v, want %v", got, tc.want)
			}
		})
	}
}
