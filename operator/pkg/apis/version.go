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
	"fmt"
	"os"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/projectcalico/calico/operator/pkg/controller/migration/datastoremigration"
)

const (
	mutatingAdmissionPolicyGroup = "admissionregistration.k8s.io"
	mutatingAdmissionPolicyKind  = "MutatingAdmissionPolicy"

	// v3CRDName is a CRD that exists only when the projectcalico.org/v3 CRDs are installed.
	v3CRDName = "ippools.projectcalico.org"
)

var (
	apiServiceGVR    = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}
	crdGVR           = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}
	v3ClusterInfoGVR = schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "clusterinformations"}
)

var log = ctrl.Log.WithName("apis")

// errV3RequiresMAP is returned when v3 CRD mode is needed but the cluster can't serve
// MutatingAdmissionPolicy. v3 mode relies on it to default policy types, so we refuse to run degraded.
var errV3RequiresMAP = errors.New("calico requires MutatingAdmissionPolicy, which is GA from Kubernetes 1.36 and a beta feature gate on 1.34 and 1.35; this cluster does not serve it")

// UseV3CRDS detects whether we should use the crd.projectcalico.org/v1 or
// projectcalico.org/v3 API group for Calico CRDs.
func UseV3CRDS(cfg *rest.Config) (bool, error) {
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return false, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return false, err
	}
	return useV3CRDs(cs.Discovery(), dyn)
}

// useV3CRDs holds the actual decision logic, taking the discovery and dynamic clients as
// interfaces so tests exercise it end-to-end with fakes rather than poking at internal helpers.
//
//   - A converged or completed DatastoreMigration CR means v3, whatever else is installed.
//   - If only the v1 CRDs are present, the cluster is an existing install still to migrate, so use
//     v1. The installation controller then migrates it to v3.
//   - If only the v3 CRDs are present, the cluster is already on v3; never downgrade it, but v3
//     mode needs MutatingAdmissionPolicy, so error out if the cluster can't serve it.
//   - If both groups are served, that alone says nothing: a v1 cluster serves projectcalico.org
//     through the aggregated API server. Go by the running mode instead. v3 wins only when the
//     v3.projectcalico.org APIService is Local (no service behind it), the v3 CRDs and the v3
//     ClusterInformation exist, and no DatastoreMigration CR is in flight. Anything else, including
//     the leftovers of an aborted migration, is ambiguous and keeps v1.
//   - If neither is present, this is a brand-new install, which always uses v3. A cluster that
//     can't serve MutatingAdmissionPolicy is refused with an error.
func useV3CRDs(disco discovery.DiscoveryInterface, dyn dynamic.Interface) (bool, error) {
	if apiGroup := os.Getenv("CALICO_API_GROUP"); apiGroup != "" {
		log.Info("CALICO_API_GROUP environment variable is set, using its value to determine API group", "CALICO_API_GROUP", apiGroup)
		return requireMAPForV3(apiGroup == "projectcalico.org/v3", disco)
	}

	// Check if a DatastoreMigration CR exists in a state that indicates v3 CRDs
	// should be used. This handles operator restarts during or after migration.
	// This runs before the manager cache is started, so we use a dynamic client
	// directly rather than the cached datastoremigration.GetPhase().
	migration, migrationErr := checkDatastoreMigration(disco, dyn)
	if migrationErr != nil {
		log.Info("Failed to check DatastoreMigration CR, falling through to API discovery", "error", migrationErr)
	} else if migration.converged {
		return requireMAPForV3(true, disco)
	}

	apiGroups, err := disco.ServerGroups()
	if err != nil {
		return false, err
	}

	v3present, v1present := false, false
	for _, g := range apiGroups.Groups {
		switch g.Name {
		case v3.GroupName:
			v3present = true
		case "crd.projectcalico.org":
			v1present = true
		}
	}

	// Only v1 CRDs present means an existing install still to migrate; stay on v1 without paying
	// for the MutatingAdmissionPolicy lookup.
	if v1present && !v3present {
		log.Info("Detected API groups from API server", "v3present", v3present, "v1present", v1present)
		return false, nil
	}

	// Both groups are served. A v1 cluster serves projectcalico.org through the aggregated API
	// server, so look at what is actually running to tell it from a native v3 cluster that was
	// handed the v1 CRDs.
	if v1present {
		// Gather what the cluster shows about its running mode and log it, so the choice is traceable.
		evidence := runningModeEvidence(dyn, migration, migrationErr)
		log.Info("Detected API groups from API server, both served", "evidence", evidence.String())
		if !evidence.isNativeV3() {
			// The evidence is missing or points at v1, so stay on v1 rather than risk a wrong switch.
			return false, nil
		}

		// This is a native v3 cluster that was also handed the v1 CRDs, so use v3 if it can serve it.
		return requireMAPForV3(true, disco)
	}

	// v1 is absent, so this is either an existing v3 install or a new install. Both use v3, which
	// needs MutatingAdmissionPolicy to default policy types.
	log.Info("Detected API groups from API server", "v3present", v3present, "v1present", v1present)
	return requireMAPForV3(true, disco)
}

// requireMAPForV3 gates a v3 decision on MutatingAdmissionPolicy support. When v3 is chosen but
// the cluster can't serve MAP we return an error and refuse to operate; a v1 decision passes
// through untouched (and skips the discovery call). Used by the paths that assert v3 without
// cluster CRD evidence - the CALICO_API_GROUP override and a converged DatastoreMigration.
func requireMAPForV3(useV3 bool, disco discovery.DiscoveryInterface) (bool, error) {
	if useV3 && !MutatingAdmissionPolicyServed(disco) {
		return false, errV3RequiresMAP
	}
	return useV3, nil
}

// migrationStatus summarizes the DatastoreMigration CRs in the cluster.
type migrationStatus struct {
	// converged is true when a CR is in a post-migration phase, which means v3 CRDs.
	converged bool

	// exists is true when any CR exists, in any phase.
	exists bool
}

// checkDatastoreMigration reports what the DatastoreMigration CRs say. Runs before the manager
// cache exists.
func checkDatastoreMigration(disco discovery.DiscoveryInterface, dyn dynamic.Interface) (migrationStatus, error) {
	gv, ok, err := datastoremigration.ServedGroupVersion(disco)
	if err != nil {
		return migrationStatus{}, err
	}
	if !ok {
		return migrationStatus{}, nil
	}

	list, err := dyn.Resource(gv.WithResource(datastoremigration.Resource)).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return migrationStatus{}, err
	}

	// Record whether any CR exists, then look for one in a post-migration phase.
	result := migrationStatus{exists: len(list.Items) > 0}
	for _, item := range list.Items {
		status, ok := item.Object["status"].(map[string]any)
		if !ok {
			continue
		}
		phase, _ := status["phase"].(string)
		if phase == datastoremigration.PhaseConverged || phase == datastoremigration.PhaseComplete {
			log.Info("DatastoreMigration CR found in post-migration phase, using v3 CRDs", "name", item.GetName(), "phase", phase)
			result.converged = true
			return result, nil
		}
	}
	return result, nil
}

// modeEvidence is what the cluster shows about which mode is running when both API groups are
// served. Each field is only true when it was positively observed.
type modeEvidence struct {
	// apiServiceLocal is true when v3.projectcalico.org has no service behind it, so the API server
	// serves it from the v3 CRDs. It is false for an aggregated, missing or unreadable APIService.
	apiServiceLocal bool

	// v3CRDsInstalled is true when the v3 CRDs exist.
	v3CRDsInstalled bool

	// migrationCleared is true when the DatastoreMigration lookup succeeded and found no CR.
	migrationCleared bool

	// v3ClusterInfoExists is true when the projectcalico.org/v3 ClusterInformation exists. A running v3
	// cluster always has one, and aborting a migration removes the one it made.
	v3ClusterInfoExists bool

	// lookupErr holds any errors hit while reading the evidence.
	lookupErr error
}

// isNativeV3 reports whether the evidence is unambiguously a native v3 cluster.
func (e modeEvidence) isNativeV3() bool {
	return e.apiServiceLocal && e.v3CRDsInstalled && e.migrationCleared && e.v3ClusterInfoExists
}

// String formats the evidence for the log line that records why a mode was chosen.
func (e modeEvidence) String() string {
	return fmt.Sprintf(
		"apiServiceLocal=%t v3CRDsInstalled=%t migrationCleared=%t v3ClusterInfoExists=%t lookupErr=%v",
		e.apiServiceLocal,
		e.v3CRDsInstalled,
		e.migrationCleared,
		e.v3ClusterInfoExists,
		e.lookupErr,
	)
}

// runningModeEvidence gathers the evidence that decides the mode when both groups are served. A
// failed lookup leaves its field false so the result reads as ambiguous.
func runningModeEvidence(dyn dynamic.Interface, migration migrationStatus, migrationErr error) modeEvidence {
	// The migration evidence comes from the earlier DatastoreMigration lookup. It only counts as
	// cleared when that lookup worked and found no CR at all.
	result := modeEvidence{lookupErr: migrationErr}
	result.migrationCleared = migrationErr == nil && !migration.exists

	ctx := context.Background()
	apiService, err := dyn.Resource(apiServiceGVR).Get(ctx, "v3.projectcalico.org", metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		// No APIService at all, so nothing says which mode is running.
	case err != nil:
		// The read failed, so record the error and leave the APIService evidence unset.
		result.lookupErr = errors.Join(result.lookupErr, err)
	default:
		// A service in the spec means the calico-apiserver Deployment serves the group (v1 mode).
		// No service means the API server serves it locally from CRDs (v3 mode).
		_, hasService, nestedErr := unstructured.NestedMap(apiService.Object, "spec", "service")
		if nestedErr != nil {
			// The service field isn't a map, so we can't tell which mode this is. Leave it unset.
			result.lookupErr = errors.Join(result.lookupErr, nestedErr)
		} else {
			result.apiServiceLocal = !hasService
		}
	}

	_, err = dyn.Resource(crdGVR).Get(ctx, v3CRDName, metav1.GetOptions{})
	switch {
	case err == nil:
		// The v3 CRD exists.
		result.v3CRDsInstalled = true
	case !apierrors.IsNotFound(err):
		// The read failed for a reason other than the CRD being absent, so record the error.
		result.lookupErr = errors.Join(result.lookupErr, err)
	}

	// An aborted migration leaves v3 CRDs and a Local APIService behind, but no v3 ClusterInformation.
	_, err = dyn.Resource(v3ClusterInfoGVR).Get(ctx, "default", metav1.GetOptions{})
	switch {
	case err == nil:
		result.v3ClusterInfoExists = true
	case !apierrors.IsNotFound(err):
		// The read failed for a reason other than the object being absent, so record the error.
		result.lookupErr = errors.Join(result.lookupErr, err)
	}
	return result
}

// V3CRDsInstalled reports whether the projectcalico.org/v3 CRDs are installed, which the datastore
// migration needs before it starts. It asks the API server directly rather than a cache, so each
// call is one request.
func V3CRDsInstalled(ctx context.Context, rc rest.Interface) (bool, error) {
	err := rc.Get().AbsPath("/apis/apiextensions.k8s.io/v1/customresourcedefinitions", v3CRDName).Do(ctx).Error()
	switch {
	case err == nil:
		return true, nil
	case apierrors.IsNotFound(err):
		return false, nil
	default:
		return false, err
	}
}

// MutatingAdmissionPolicyServed reports whether the cluster serves the MutatingAdmissionPolicy
// API (any version). v3 CRD mode relies on a MutatingAdmissionPolicy to default policy types, so
// the operator refuses to run in v3 mode, or migrate to it, without one.
func MutatingAdmissionPolicyServed(disco discovery.DiscoveryInterface) bool {
	_, resourceLists, err := disco.ServerGroupsAndResources()
	if err != nil {
		// A partial ErrGroupDiscoveryFailed just means some aggregated APIService is unhealthy; the
		// healthy groups (including the core admissionregistration.k8s.io that serves MAP) still come
		// back, so continue with what we got. Any other error is a real discovery failure.
		if !discovery.IsGroupDiscoveryFailedError(err) {
			log.Error(err, "Failed to discover server resources while checking for MutatingAdmissionPolicy")
			return false
		}
		log.Info("Some API groups failed discovery while checking for MutatingAdmissionPolicy; continuing with the groups that succeeded", "error", err)
	}
	for _, rl := range resourceLists {
		gv, parseErr := schema.ParseGroupVersion(rl.GroupVersion)
		if parseErr != nil || gv.Group != mutatingAdmissionPolicyGroup {
			continue
		}
		for _, r := range rl.APIResources {
			if r.Kind == mutatingAdmissionPolicyKind {
				return true
			}
		}
	}
	return false
}
