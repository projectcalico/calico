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

package installation

import (
	"context"
	"fmt"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/controller/migration/datastoremigration"
)

const (
	// datastoreMigrationName names the DatastoreMigration the operator creates for a v1-mode cluster.
	datastoreMigrationName = "v1-to-v3"

	// datastoreMigrationWarningKey identifies the migration's warning in the status manager.
	datastoreMigrationWarningKey = "datastore-migration"

	msgMigrationNeedsMAP = "This version of Calico requires Kubernetes 1.36 or later, or the MutatingAdmissionPolicy beta on 1.34 and 1.35, to migrate to projectcalico.org/v3 CRDs. The dataplane keeps running, but the projectcalico.org/v3 API is unavailable until then."
	msgMigrating         = "Migrating Calico resources to projectcalico.org/v3 CRDs. The projectcalico.org/v3 API is unavailable until it finishes; see 'kubectl get datastoremigration v1-to-v3'."
	msgMigrationBlocked  = "The datastore migration to projectcalico.org/v3 is blocked: "
	msgMigrationNeedsCRD = "Install the DatastoreMigration CRD (datastoremigrations.migration.projectcalico.org) to migrate to projectcalico.org/v3 CRDs; the operator doesn't manage CRDs on this cluster. The projectcalico.org/v3 API is unavailable until then."
	msgMigrationNeedsV3  = "Install the projectcalico.org/v3 CRDs so the datastore migration can start; the operator doesn't manage CRDs on this cluster. The projectcalico.org/v3 API is unavailable until then."
)

// reconcileDatastoreMigration moves a v1-mode cluster onto projectcalico.org/v3 CRDs. It starts a
// DatastoreMigration once the components have finished rolling out, and reports the migration's
// progress in the calico TigeraStatus. It returns true when it is waiting on something a later
// reconcile should check again, such as the rollout finishing.
func (r *ReconcileInstallation) reconcileDatastoreMigration(ctx context.Context, log logr.Logger) (bool, error) {
	// A v3-mode cluster has nothing to migrate, and an in-process operator can't finish a migration.
	if r.opts.UseV3CRDs || r.opts.SkipDatastoreMigration {
		return false, nil
	}

	// Until the DatastoreMigration CRD exists the watch isn't up, and a read could miss a migration.
	// The CRD normally lands well before a rollout finishes, so no requeue.
	if !r.migrationWatchReady.IsReady() {
		// An operator that doesn't manage CRDs never installs this one, so say what's missing.
		if !r.opts.ManageCRDs {
			r.status.SetWarning(datastoreMigrationWarningKey, msgMigrationNeedsCRD)
		}
		return false, nil
	}

	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(datastoremigration.ServedVersion().WithKind(datastoremigration.ListKind))
	if err := r.client.List(ctx, list); err != nil {
		return false, fmt.Errorf("failed to list DatastoreMigrations: %w", err)
	}

	// A migration already exists, whoever made it and whatever its state, so report on it instead
	// of starting another.
	if len(list.Items) > 0 {
		r.reportDatastoreMigration(&list.Items[0], log)
		return false, nil
	}

	// v3 CRD mode needs MutatingAdmissionPolicy, so migrating without it would leave a cluster the
	// operator then refuses to run.
	if r.mapServed == nil || !r.mapServed() {
		r.status.ClearWarning(datastoreMigrationWarningKey)
		r.status.SetDegraded(operatorv1.ResourceNotReady, msgMigrationNeedsMAP, nil, log)
		return false, nil
	}

	// The migration locks the datastore, so hold off until the upgrade has finished rolling out.
	if !r.status.IsAvailable() || r.status.IsProgressing() {
		return true, nil
	}

	migration := &unstructured.Unstructured{}
	migration.SetGroupVersionKind(datastoremigration.ServedVersion().WithKind(datastoremigration.Kind))
	migration.SetName(datastoreMigrationName)
	if err := unstructured.SetNestedField(migration.Object, datastoremigration.TypeAPIServerToCRDs, "spec", "type"); err != nil {
		return false, fmt.Errorf("failed to build DatastoreMigration: %w", err)
	}
	if err := r.client.Create(ctx, migration); err != nil && !apierrors.IsAlreadyExists(err) {
		return false, fmt.Errorf("failed to create DatastoreMigration %s: %w", datastoreMigrationName, err)
	}
	log.Info("Started the datastore migration to projectcalico.org/v3 CRDs", "name", datastoreMigrationName)
	r.status.SetWarning(datastoreMigrationWarningKey, r.notStartedMessage())
	return false, nil
}

// reportDatastoreMigration sets the calico TigeraStatus from a migration's phase. A blocked
// migration degrades it with the migration's own message, and one still running shows a warning.
func (r *ReconcileInstallation) reportDatastoreMigration(migration *unstructured.Unstructured, log logr.Logger) {
	// A missing status leaves the value empty, which the default branch handles.
	phase, _, _ := unstructured.NestedString(migration.Object, "status", "phase") //nolint:errcheck
	switch phase {
	case datastoremigration.PhaseFailed, datastoremigration.PhaseWaitingForConflictResolution:
		message, _, _ := unstructured.NestedString(migration.Object, "status", "message") //nolint:errcheck
		r.status.ClearWarning(datastoreMigrationWarningKey)
		r.status.SetDegraded(operatorv1.ResourceNotReady, msgMigrationBlocked+message, nil, log)
	case datastoremigration.PhaseComplete:
		r.status.ClearWarning(datastoreMigrationWarningKey)
	case "", datastoremigration.PhasePending:
		// Not started yet, which may mean it's waiting on CRDs the operator can't install.
		r.status.SetWarning(datastoreMigrationWarningKey, r.notStartedMessage())
	default:
		// Migrating or Converged. The operator restarts into v3 mode on Converged.
		r.status.SetWarning(datastoreMigrationWarningKey, msgMigrating)
	}
}

// notStartedMessage is the warning for a migration that hasn't started. kube-controllers won't
// start one until the projectcalico.org/v3 CRDs exist, and an operator that doesn't manage CRDs
// never installs them, so in that case it names what's missing.
func (r *ReconcileInstallation) notStartedMessage() string {
	// A nil check means no way to look, so claim nothing is missing rather than raise a false alarm.
	if !r.opts.ManageCRDs && r.v3CRDsInstalled != nil && !r.v3CRDsInstalled() {
		return msgMigrationNeedsV3
	}
	return msgMigrating
}
