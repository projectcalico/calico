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

package migration

import (
	"context"
	"errors"
	"testing"

	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
	rtclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	migrationv1 "github.com/projectcalico/calico/kube-controllers/pkg/apis/migration/v1"
	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/migration/migrators"
)

// scriptedTierMigrator is a Tier migrator whose v1 list, existing v3 copy and
// create result are set by the test.
type scriptedTierMigrator struct {
	recordingMigrator
	v1Tiers      []rtclient.Object
	existingV3   rtclient.Object
	specsEqual   bool
	createErr    error
	createCalled bool
}

func (s *scriptedTierMigrator) ListV1(_ context.Context) ([]rtclient.Object, error) {
	return s.v1Tiers, nil
}

func (s *scriptedTierMigrator) GetV3(_ context.Context, _, _ string) (rtclient.Object, error) {
	return s.existingV3, nil
}

func (s *scriptedTierMigrator) CreateV3(_ context.Context, _ rtclient.Object) error {
	s.createCalled = true
	return s.createErr
}

func (s *scriptedTierMigrator) SpecsEqual(_, _ rtclient.Object) bool {
	return s.specsEqual
}

var _ migrators.ResourceMigrator = &scriptedTierMigrator{}

// dottedTier is a Tier name that v1 accepts and v3 validation rejects.
const dottedTier = "crdv.dotted"

// invalidTierError is what the v3 API returns for a Tier with a dotted name.
func invalidTierError() error {
	return kerrors.NewInvalid(
		schema.GroupKind{Group: "projectcalico.org", Kind: "Tier"},
		dottedTier,
		field.ErrorList{field.Invalid(field.NewPath("metadata", "name"), dottedTier, "tier name must be a DNS label (no dots)")},
	)
}

// crWithPhase builds a DatastoreMigration as the informer would hand it over.
func crWithPhase(resourceVersion, phase, message string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{
			"name":            defaultMigrationName,
			"resourceVersion": resourceVersion,
			"generation":      int64(1),
			"finalizers":      []any{finalizerName},
		},
		"status": map[string]any{
			"phase":   phase,
			"message": message,
		},
	}}
}

// TestNeedsReconcile verifies that only changes the reconcile loop acts on wake
// it. The status-only case is the one that bypassed the retry backoff.
func TestNeedsReconcile(t *testing.T) {
	migrating := string(migrationv1.DatastoreMigrationPhaseMigrating)

	t.Run("status message change is ignored", func(t *testing.T) {
		g := NewWithT(t)
		oldCR := crWithPhase("1", migrating, "Migrating resources")
		newCR := crWithPhase("2", migrating, "creating v3 Tier/crdv.dotted: invalid")
		g.Expect(needsReconcile(oldCR, newCR)).To(BeFalse())
	})

	t.Run("progress-only status change is ignored", func(t *testing.T) {
		g := NewWithT(t)
		oldCR := crWithPhase("1", migrating, "")
		newCR := crWithPhase("2", migrating, "")
		g.Expect(unstructured.SetNestedField(newCR.Object, "3 / 20", "status", "progress", "typeProgress")).To(Succeed())
		g.Expect(needsReconcile(oldCR, newCR)).To(BeFalse())
	})

	t.Run("phase change wakes the loop", func(t *testing.T) {
		g := NewWithT(t)
		oldCR := crWithPhase("1", string(migrationv1.DatastoreMigrationPhasePending), "")
		newCR := crWithPhase("2", migrating, "")
		g.Expect(needsReconcile(oldCR, newCR)).To(BeTrue())
	})

	t.Run("resync of an unchanged object wakes the loop", func(t *testing.T) {
		g := NewWithT(t)
		g.Expect(needsReconcile(crWithPhase("7", migrating, ""), crWithPhase("7", migrating, ""))).To(BeTrue())
	})

	t.Run("deletion wakes the loop", func(t *testing.T) {
		g := NewWithT(t)
		oldCR := crWithPhase("1", migrating, "")
		newCR := crWithPhase("2", migrating, "")
		now := metav1.Now()
		newCR.SetDeletionTimestamp(&now)
		g.Expect(needsReconcile(oldCR, newCR)).To(BeTrue())
	})

	t.Run("spec change wakes the loop", func(t *testing.T) {
		g := NewWithT(t)
		oldCR := crWithPhase("1", migrating, "")
		newCR := crWithPhase("2", migrating, "")
		newCR.SetGeneration(2)
		g.Expect(needsReconcile(oldCR, newCR)).To(BeTrue())
	})

	t.Run("finalizer change wakes the loop", func(t *testing.T) {
		g := NewWithT(t)
		oldCR := crWithPhase("1", migrating, "")
		newCR := crWithPhase("2", migrating, "")
		newCR.SetFinalizers(nil)
		g.Expect(needsReconcile(oldCR, newCR)).To(BeTrue())
	})

	t.Run("annotation change wakes the loop", func(t *testing.T) {
		g := NewWithT(t)
		oldCR := crWithPhase("1", migrating, "")
		newCR := crWithPhase("2", migrating, "")
		newCR.SetAnnotations(map[string]string{savedAPIServiceAnnotation: "{}"})
		g.Expect(needsReconcile(oldCR, newCR)).To(BeTrue())
	})
}

// TestValidationRejectionFailsMigration verifies that a v1 object the v3 API
// rejects fails the migration, names the object, and then hands the datastore
// back. Retrying instead would loop forever with the datastore locked.
func TestValidationRejectionFailsMigration(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()

	backendClient := &mockBackendClient{clusterInfo: mainlineV1ClusterInfo()}
	cr := migratingCR(t)
	cr.UID = "migration-uid"
	cr.Status.DatastoreLockedAt = ptr.To(metav1.Now())
	controller, fakeAPIReg, _ := newErrorTestController(t, backendClient, cr)

	bad := &scriptedTierMigrator{
		v1Tiers:   []rtclient.Object{&apiv3.Tier{ObjectMeta: metav1.ObjectMeta{Name: dottedTier}}},
		createErr: invalidTierError(),
	}
	controller.migrators = []migrators.ResourceMigrator{bad}

	// The migration pass hits the rejection and must not queue a retry.
	controller.queue.Add(defaultMigrationName)
	g.Expect(controller.processNextWorkItem()).To(BeTrue())
	g.Expect(bad.createCalled).To(BeTrue())
	g.Expect(controller.queue.NumRequeues(defaultMigrationName)).To(Equal(0), "a validation rejection must not be retried")

	migration := &migrationv1.DatastoreMigration{}
	g.Expect(controller.rtClient.Get(ctx, types.NamespacedName{Name: defaultMigrationName}, migration)).To(Succeed())
	g.Expect(migration.Status.Phase).To(Equal(migrationv1.DatastoreMigrationPhaseFailed))
	g.Expect(migration.Status.Message).To(ContainSubstring("Tier/" + dottedTier))
	g.Expect(migration.Status.Message).To(ContainSubstring("tier name must be a DNS label"))

	// The phase change wakes the loop again. That pass releases the lock.
	g.Expect(v1DatastoreReady(g, backendClient)).To(Equal(ptr.To(false)), "v1 is still locked until the Failed pass runs")
	controller.queue.Add(defaultMigrationName)
	g.Expect(controller.processNextWorkItem()).To(BeTrue())

	g.Expect(v1DatastoreReady(g, backendClient)).To(Equal(ptr.To(true)), "Failed must release the v1 lock")
	apiSvc, err := fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
	g.Expect(err).NotTo(HaveOccurred(), "Failed must restore the aggregated APIService")
	g.Expect(apiSvc.Spec.Service).NotTo(BeNil())

	// The CR keeps its finalizer and its Failed message for kubectl to show.
	g.Expect(controller.rtClient.Get(ctx, types.NamespacedName{Name: defaultMigrationName}, migration)).To(Succeed())
	g.Expect(migration.Status.Phase).To(Equal(migrationv1.DatastoreMigrationPhaseFailed))
	g.Expect(migration.Status.Message).To(ContainSubstring("Tier/" + dottedTier))
	g.Expect(hasFinalizer(migration)).To(BeTrue())

	// Once released, further passes leave the cluster alone.
	controller.queue.Add(defaultMigrationName)
	g.Expect(controller.processNextWorkItem()).To(BeTrue())
	g.Expect(controller.queue.NumRequeues(defaultMigrationName)).To(Equal(0))
}

// TestTransientCreateErrorIsNotTerminal is the negative case for the test above:
// an error that is not a validation rejection, including a 400 that isn't about
// the object, still goes through the retry path.
func TestTransientCreateErrorIsNotTerminal(t *testing.T) {
	transientErrors := map[string]error{
		"forbidden":   kerrors.NewForbidden(schema.GroupResource{Group: "projectcalico.org", Resource: "tiers"}, "ok", nil),
		"bad request": kerrors.NewBadRequest("the server could not decode the request"),
	}
	for name, createErr := range transientErrors {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)

			bc := &mockBackendClient{clusterInfo: mainlineV1ClusterInfo()}
			m, _, _ := newErrorTestController(t, bc, migratingCR(t))
			m.migrators = []migrators.ResourceMigrator{&scriptedTierMigrator{
				v1Tiers:   []rtclient.Object{&apiv3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "ok"}}},
				createErr: createErr,
			}}

			m.queue.Add(defaultMigrationName)
			g.Expect(m.processNextWorkItem()).To(BeTrue())
			g.Expect(m.queue.NumRequeues(defaultMigrationName)).To(Equal(1))

			dm := &migrationv1.DatastoreMigration{}
			g.Expect(m.rtClient.Get(context.Background(), types.NamespacedName{Name: defaultMigrationName}, dm)).To(Succeed())
			g.Expect(dm.Status.Phase).To(Equal(migrationv1.DatastoreMigrationPhaseMigrating))
		})
	}
}

// TestOwnCopiesAreNotConflicts verifies that a v3 object this migration created
// on an earlier attempt is not reported as a conflict when the v3 API has since
// defaulted its spec, while an object from anywhere else still is.
func TestOwnCopiesAreNotConflicts(t *testing.T) {
	v1Tier := &apiv3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "security"}}
	existing := func(stamp string) *apiv3.Tier {
		tier := &apiv3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "security"}}
		if stamp != "" {
			tier.Annotations = map[string]string{migratedByAnnotation: stamp}
		}
		return tier
	}

	t.Run("created by this migration", func(t *testing.T) {
		g := NewWithT(t)
		mig := &scriptedTierMigrator{v1Tiers: []rtclient.Object{v1Tier}, existingV3: existing("mine"), specsEqual: false}

		result, err := MigrateResourceType(context.Background(), mig, "mine")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(result.Conflicts).To(BeEmpty())
		g.Expect(result.Skipped).To(Equal(1))

		conflicts, err := DetectConflicts(context.Background(), []migrators.ResourceMigrator{mig}, "mine")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(conflicts).To(BeEmpty())
	})

	t.Run("created by someone else", func(t *testing.T) {
		g := NewWithT(t)
		mig := &scriptedTierMigrator{v1Tiers: []rtclient.Object{v1Tier}, existingV3: existing("theirs"), specsEqual: false}

		result, err := MigrateResourceType(context.Background(), mig, "mine")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(result.Conflicts).To(HaveLen(1))

		conflicts, err := DetectConflicts(context.Background(), []migrators.ResourceMigrator{mig}, "mine")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(conflicts).To(HaveLen(1))
	})

	t.Run("unstamped object is never claimed by an empty migration ID", func(t *testing.T) {
		g := NewWithT(t)
		mig := &scriptedTierMigrator{v1Tiers: []rtclient.Object{v1Tier}, existingV3: existing(""), specsEqual: false}

		conflicts, err := DetectConflicts(context.Background(), []migrators.ResourceMigrator{mig}, "")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(conflicts).To(HaveLen(1))
	})
}

// failedCR returns a DatastoreMigration CR that a terminal error moved to Failed.
// A locked CR got far enough to take the v1 lock. An unlocked one failed in its
// Pending pre-checks, but keeps the saved APIService so a stray rollback would show.
func failedCR(t *testing.T, locked bool) *migrationv1.DatastoreMigration {
	t.Helper()
	cr := migratingCR(t)
	cr.UID = "migration-uid"
	cr.Status.Phase = migrationv1.DatastoreMigrationPhaseFailed
	cr.Status.Message = "creating v3 Tier/" + dottedTier + ": invalid"
	if locked {
		cr.Status.DatastoreLockedAt = ptr.To(metav1.Now())
	} else {
		cr.Status.StartedAt = nil
	}
	return cr
}

// TestHandleFailed verifies that a Failed migration rolls back once, only if it
// took the v1 lock, and that a rollback error keeps the Failed message.
func TestHandleFailed(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Name: defaultMigrationName}

	t.Run("rolls back once and records it", func(t *testing.T) {
		g := NewWithT(t)
		bc := &mockBackendClient{clusterInfo: lockedV1ClusterInfo()}
		m, fakeAPIReg, _ := newErrorTestController(t, bc, failedCR(t, true))

		m.queue.Add(defaultMigrationName)
		g.Expect(m.processNextWorkItem()).To(BeTrue())
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(true)))
		_, err := fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
		g.Expect(err).NotTo(HaveOccurred(), "rollback must restore the aggregated APIService")

		dm := &migrationv1.DatastoreMigration{}
		g.Expect(m.rtClient.Get(ctx, key, dm)).To(Succeed())
		g.Expect(meta.IsStatusConditionTrue(dm.Status.Conditions, conditionTypeRolledBack)).To(BeTrue())
		g.Expect(dm.Status.Message).To(ContainSubstring("Tier/" + dottedTier))

		// Lock v1 again by hand. The recorded rollback means a resync leaves it alone.
		bc.clusterInfo = lockedV1ClusterInfo()
		m.queue.Add(defaultMigrationName)
		g.Expect(m.processNextWorkItem()).To(BeTrue())
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)))
	})

	t.Run("never locked leaves the cluster alone", func(t *testing.T) {
		g := NewWithT(t)
		bc := &mockBackendClient{clusterInfo: mainlineV1ClusterInfo()}
		m, fakeAPIReg, _ := newErrorTestController(t, bc, failedCR(t, false))

		m.queue.Add(defaultMigrationName)
		g.Expect(m.processNextWorkItem()).To(BeTrue())

		// The CR still holds a saved APIService, so a rollback would have recreated it.
		_, err := fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
		g.Expect(kerrors.IsNotFound(err)).To(BeTrue(), "expected no APIService, got %v", err)

		dm := &migrationv1.DatastoreMigration{}
		g.Expect(m.rtClient.Get(ctx, key, dm)).To(Succeed())
		g.Expect(meta.FindStatusCondition(dm.Status.Conditions, conditionTypeRolledBack)).To(BeNil())
	})

	t.Run("rollback error keeps the Failed message and polls", func(t *testing.T) {
		g := NewWithT(t)
		bc := &mockBackendClient{
			clusterInfo:          lockedV1ClusterInfo(),
			clusterInfoUpdateErr: errors.New("etcdserver: request timed out"),
		}
		m, _, _ := newErrorTestController(t, bc, failedCR(t, true))

		// The generic retry path would bump the rate limiter and overwrite the message.
		m.queue.Add(defaultMigrationName)
		g.Expect(m.processNextWorkItem()).To(BeTrue())
		g.Expect(m.queue.NumRequeues(defaultMigrationName)).To(Equal(0))
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)))

		dm := &migrationv1.DatastoreMigration{}
		g.Expect(m.rtClient.Get(ctx, key, dm)).To(Succeed())
		g.Expect(dm.Status.Phase).To(Equal(migrationv1.DatastoreMigrationPhaseFailed))
		g.Expect(dm.Status.Message).To(ContainSubstring("Tier/" + dottedTier))
		expectRollbackFailed(g, dm, "request timed out")

		// The same error on the next poll must not write status again.
		m.queue.Add(defaultMigrationName)
		g.Expect(m.processNextWorkItem()).To(BeTrue())
		again := &migrationv1.DatastoreMigration{}
		g.Expect(m.rtClient.Get(ctx, key, again)).To(Succeed())
		g.Expect(again.ResourceVersion).To(Equal(dm.ResourceVersion))
	})

	t.Run("APIService restore error keeps v1 locked", func(t *testing.T) {
		g := NewWithT(t)
		bc := &mockBackendClient{clusterInfo: lockedV1ClusterInfo()}
		m, fakeAPIReg, _ := newErrorTestController(t, bc, failedCR(t, true))
		fakeAPIReg.PrependReactor("create", "apiservices", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiservices is forbidden")
		})

		// Unlocking v1 first would let components write to v1 while v3 still
		// resolves to the CRDs, and those writes would vanish once the APIService returns.
		m.queue.Add(defaultMigrationName)
		g.Expect(m.processNextWorkItem()).To(BeTrue())
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)))

		dm := &migrationv1.DatastoreMigration{}
		g.Expect(m.rtClient.Get(ctx, key, dm)).To(Succeed())
		expectRollbackFailed(g, dm, "apiservices is forbidden")
	})
}

// expectRollbackFailed checks that dm shows a stuck rollback as RolledBack=False,
// with the rollback error in the message.
func expectRollbackFailed(g Gomega, dm *migrationv1.DatastoreMigration, rollbackErr string) {
	cond := meta.FindStatusCondition(dm.Status.Conditions, conditionTypeRolledBack)
	g.Expect(cond).NotTo(BeNil(), "a failed rollback must show in the RolledBack condition")
	g.Expect(cond.Status).To(Equal(metav1.ConditionFalse))
	g.Expect(cond.Reason).To(Equal(conditionReasonRollbackFailed))
	g.Expect(cond.Message).To(ContainSubstring(rollbackErr))
}

// copyBehindAggregatedAPI is a Tier migrator holding one v3 copy made by the
// migration in failedCR. Its first deletes return a Conflict, as when the
// delete reaches the v1 original through the aggregated API server.
type copyBehindAggregatedAPI struct {
	recordingMigrator
	conflictsLeft int
	deleted       bool
}

func (c *copyBehindAggregatedAPI) ListV3(_ context.Context) ([]rtclient.Object, error) {
	if c.deleted {
		return nil, nil
	}
	copied := &apiv3.Tier{ObjectMeta: metav1.ObjectMeta{
		Name:        "security",
		UID:         "copy-uid",
		Annotations: map[string]string{migratedByAnnotation: "migration-uid"},
	}}
	return []rtclient.Object{copied}, nil
}

func (c *copyBehindAggregatedAPI) DeleteV3(_ context.Context, obj rtclient.Object) error {
	if c.conflictsLeft > 0 {
		c.conflictsLeft--
		return kerrors.NewConflict(schema.GroupResource{Group: "projectcalico.org", Resource: "tiers"}, obj.GetName(), nil)
	}
	c.deleted = true
	return nil
}

var _ migrators.ResourceMigrator = &copyBehindAggregatedAPI{}

// conflictOnFirstClusterInfoDelete wraps the controller's client so its first
// v3 ClusterInformation delete returns a Conflict, as the aggregated API server
// does when the delete's UID precondition names the v3 copy.
func conflictOnFirstClusterInfoDelete(m *migrationController) {
	conflictsLeft := 1
	m.rtClient = interceptor.NewClient(m.rtClient, interceptor.Funcs{
		Delete: func(ctx context.Context, c rtclient.WithWatch, obj rtclient.Object, opts ...rtclient.DeleteOption) error {
			if _, ok := obj.(*apiv3.ClusterInformation); ok && conflictsLeft > 0 {
				conflictsLeft--
				return kerrors.NewConflict(schema.GroupResource{Group: "projectcalico.org", Resource: "clusterinformations"}, obj.GetName(), nil)
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
}

// TestRollbackRetriesConflictingDeletes verifies that a rollback delete which
// reaches an object with another UID leaves v1 locked and retries, instead of
// recording a rollback that left the v3 copy behind.
func TestRollbackRetriesConflictingDeletes(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Name: defaultMigrationName}

	// rolledBack runs one reconcile and reports whether it recorded the rollback.
	rolledBack := func(g Gomega, m *migrationController) bool {
		m.queue.Add(defaultMigrationName)
		g.Expect(m.processNextWorkItem()).To(BeTrue())
		dm := &migrationv1.DatastoreMigration{}
		g.Expect(m.rtClient.Get(ctx, key, dm)).To(Succeed())
		return meta.IsStatusConditionTrue(dm.Status.Conditions, conditionTypeRolledBack)
	}

	t.Run("v3 copy", func(t *testing.T) {
		g := NewWithT(t)
		bc := &mockBackendClient{clusterInfo: lockedV1ClusterInfo()}
		m, _, _ := newErrorTestController(t, bc, failedCR(t, true))
		copied := &copyBehindAggregatedAPI{conflictsLeft: 1}
		m.migrators = []migrators.ResourceMigrator{copied}

		g.Expect(rolledBack(g, m)).To(BeFalse())
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)))

		g.Expect(rolledBack(g, m)).To(BeTrue())
		g.Expect(copied.deleted).To(BeTrue())
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(true)))
	})

	t.Run("v3 ClusterInformation", func(t *testing.T) {
		g := NewWithT(t)
		bc := &mockBackendClient{clusterInfo: lockedV1ClusterInfo()}
		m, _, _ := newErrorTestController(t, bc, failedCR(t, true))
		g.Expect(m.rtClient.Create(ctx, &apiv3.ClusterInformation{ObjectMeta: metav1.ObjectMeta{
			Name:        clusterInfoName,
			Annotations: map[string]string{migratedByAnnotation: "migration-uid"},
		}})).To(Succeed())
		conflictOnFirstClusterInfoDelete(m)

		g.Expect(rolledBack(g, m)).To(BeFalse())
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)))

		g.Expect(rolledBack(g, m)).To(BeTrue())
		err := m.rtClient.Get(ctx, types.NamespacedName{Name: clusterInfoName}, &apiv3.ClusterInformation{})
		g.Expect(kerrors.IsNotFound(err)).To(BeTrue(), "expected the v3 ClusterInformation to be gone, got %v", err)
		g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(true)))
	})
}
