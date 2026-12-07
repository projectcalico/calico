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
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/sirupsen/logrus"
	apiextclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/util/workqueue"
	apiregv1 "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
	fakeapiregclient "k8s.io/kube-aggregator/pkg/client/clientset_generated/clientset/fake"
	"k8s.io/utils/ptr"
	rtclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	migrationv1 "github.com/projectcalico/calico/kube-controllers/pkg/apis/migration/v1"
	"github.com/projectcalico/calico/kube-controllers/tests/testutils"
	"github.com/projectcalico/calico/lib/logrusr"
	libtestutils "github.com/projectcalico/calico/libcalico-go/lib/testutils"
)

var (
	fvTestEnv       *testutils.TestEnv
	fvDynamicClient dynamic.Interface
	fvCRDClient     apiextclient.Interface
	fvRTClient      rtclient.WithWatch
)

// dmKey is the NamespacedName for the well-known migrationv1.DatastoreMigration CR.
var dmKey = types.NamespacedName{Name: defaultMigrationName}

// expectNoError fatally exits if err is non-nil. Used in TestMain where there
// is no *testing.T available.
func expectNoError(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "envtest setup: %v\n", err)
		os.Exit(1)
	}
}

// TestMain starts a real kube-apiserver via envtest with all Calico CRDs
// installed (v3, v1, and migrationv1.DatastoreMigration). The apiserver runs for the
// lifetime of the test binary; individual tests get real API semantics
// (status subresources, finalizer/deletion, informers) without needing a
// full cluster.
func init() {
	logrus.SetFormatter(&logrusr.Formatter{})
	logrus.SetLevel(logrus.DebugLevel)
}

func TestMain(m *testing.M) {
	repoRoot := libtestutils.FindRepoRoot()
	migrationCRDPath := filepath.Join(repoRoot, "kube-controllers", "pkg", "apis", "migration", "v1", "crd")

	var err error
	fvTestEnv, err = testutils.NewTestEnv(migrationCRDPath)
	expectNoError(err)

	// Build a controller-runtime client with the migration scheme registered
	// in addition to the core and Calico schemes.
	scheme := runtime.NewScheme()
	expectNoError(clientgoscheme.AddToScheme(scheme))
	expectNoError(apiv3.AddToScheme(scheme))
	expectNoError(migrationv1.AddToScheme(scheme))
	fvRTClient, err = rtclient.NewWithWatch(fvTestEnv.RestConfig, rtclient.Options{Scheme: scheme})
	expectNoError(err)

	fvDynamicClient, err = dynamic.NewForConfig(fvTestEnv.RestConfig)
	expectNoError(err)
	fvCRDClient, err = apiextclient.NewForConfig(fvTestEnv.RestConfig)
	expectNoError(err)

	code := m.Run()
	if err := fvTestEnv.Stop(); err != nil {
		fmt.Fprintf(os.Stderr, "envtest teardown: %v\n", err)
	}
	os.Exit(code)
}

// newAggregatedAPIServiceObj returns an aggregated (non-automanaged) APIService
// for v3.projectcalico.org, suitable for seeding the fake apiregistration client.
func newAggregatedAPIServiceObj() *apiregv1.APIService {
	return &apiregv1.APIService{
		ObjectMeta: metav1.ObjectMeta{
			Name: apiServiceName,
		},
		Spec: apiregv1.APIServiceSpec{
			Group:                "projectcalico.org",
			Version:              "v3",
			GroupPriorityMinimum: 1500,
			VersionPriority:      200,
			Service: &apiregv1.ServiceReference{
				Namespace: "calico-system",
				Name:      "calico-api",
			},
		},
	}
}

// TestLifecycle_Mainline exercises the full migration lifecycle against a real
// kube-apiserver: seed v1 resources in a mock backend, create a migrationv1.DatastoreMigration
// CR, and verify the controller drives through Pending → Migrating → Converged →
// Complete with correct v3 resources, OwnerRef remapping, progress tracking, and
// APIService save/delete behavior.
func TestLifecycle_Mainline(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	h := newFVHelper(t, g, ctx)

	bc := &mockBackendClient{
		resources:   mainlineV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
	}

	// Fake APIService client (avoids envtest auto-recreating automanaged APIServices)
	fakeAPIReg := fakeapiregclient.NewSimpleClientset(newAggregatedAPIServiceObj())

	// Set up phase gate to observe intermediate states.
	gate := newPhaseGate(
		migrationv1.DatastoreMigrationPhaseMigrating,
		migrationv1.DatastoreMigrationPhaseConverged,
	)
	gatedClient := gate.wrapClient(fvRTClient)

	// Build and start the controller.
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })

	ctrl := NewController(ControllerConfig{
		Ctx:           ctx,
		K8sClient:     fvTestEnv.K8sClient,
		BackendClient: bc,
		RTClient:      gatedClient,
		DynamicClient: fvDynamicClient,
		APIRegClient:  fakeAPIReg.ApiregistrationV1(),
		CRDClient:     fvCRDClient,
		Migrators:     NewMigrators(bc, fvRTClient),
		DrainPeriod:   100 * time.Millisecond,
		RestartFunc:   func() {},
	})
	go ctrl.Run(stop)

	// Create the migrationv1.DatastoreMigration CR.
	dm := &migrationv1.DatastoreMigration{
		ObjectMeta: metav1.ObjectMeta{Name: defaultMigrationName},
		Spec:       migrationv1.DatastoreMigrationSpec{Type: migrationv1.DatastoreMigrationTypeAPIServerToCRDs},
	}
	g.Expect(fvRTClient.Create(ctx, dm)).To(Succeed())
	t.Cleanup(func() { cleanupMigrationResources(t, ctx) })

	// Phase: Migrating
	g.Expect(gate.waitForPhase(migrationv1.DatastoreMigrationPhaseMigrating, 10*time.Second)).To(Succeed())

	dm = h.expectPhase(migrationv1.DatastoreMigrationPhaseMigrating)
	g.Expect(dm.Status.StartedAt).NotTo(BeNil())
	g.Expect(hasFinalizer(dm)).To(BeTrue())

	gate.release(migrationv1.DatastoreMigrationPhaseMigrating)

	// Phase: Converged
	g.Expect(gate.waitForPhase(migrationv1.DatastoreMigrationPhaseConverged, 10*time.Second)).To(Succeed())
	dm = h.expectPhase(migrationv1.DatastoreMigrationPhaseConverged)

	// Tiers should exist in v3 with the internal annotation stripped.
	tier1 := &apiv3.Tier{}
	h.getV3Resource("default", tier1)
	g.Expect(tier1.Spec.Order).To(Equal(ptr.To(apiv3.DefaultTierOrder)))
	g.Expect(tier1.Annotations).NotTo(HaveKey("projectcalico.org/metadata"))

	tier2 := &apiv3.Tier{}
	h.getV3Resource("security", tier2)
	g.Expect(tier2.Spec.Order).To(Equal(ptr.To(float64(200))))

	// GNP should have default. prefix stripped.
	gnp := &apiv3.GlobalNetworkPolicy{}
	h.getV3Resource("deny-all", gnp)
	g.Expect(gnp.Spec.Selector).To(Equal("all()"))

	// OwnerRef UID should have been remapped to the v3 Tier's UID.
	g.Expect(gnp.OwnerReferences).To(HaveLen(1))
	g.Expect(gnp.OwnerReferences[0].Name).To(Equal("default"))
	g.Expect(gnp.OwnerReferences[0].UID).To(Equal(tier1.UID), "OwnerRef UID should be remapped to v3 Tier UID")

	// IPAMHandle with uppercase characters should have its metadata.name lowercased
	// while preserving the original HandleID in spec.handleID.
	handle := &apiv3.IPAMHandle{}
	h.getV3Resource("lb-ccbyvdwersl9wuokfbkypbft2m9xxf822zvhn2yspts", handle)
	g.Expect(handle.Spec.HandleID).To(Equal("lb-CcByVDWerSL9WUOKfbkyPBft2m9Xxf822Zvhn2YSpts"))

	// Progress tracking should be populated. All migrators are registered
	// but only the seeded types (Tier, GNP, IPAMHandle) produce resources; the rest
	// report zero.
	g.Expect(dm.Status.Progress.Migrated).To(Equal(int32(4)), "2 tiers + 1 GNP + 1 IPAMHandle = 4 migrated")
	g.Expect(dm.Status.Progress.TypeDetails).To(HaveLen(len(NewMigrators(bc, fvRTClient))))

	// v3 ClusterInformation should have DatastoreReady=true (unlocked after converging).
	ci := &apiv3.ClusterInformation{}
	h.getV3Resource(clusterInfoName, ci)
	g.Expect(ci.Spec.DatastoreReady).To(Equal(ptr.To(true)))

	// APIService should have been deleted from the fake client.
	_, err := fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
	g.Expect(err).To(HaveOccurred(), "APIService should have been deleted during migration")

	// Saved APIService annotation should be present on the CR.
	g.Expect(dm.Annotations).To(HaveKey(savedAPIServiceAnnotation))

	gate.release(migrationv1.DatastoreMigrationPhaseConverged)

	// Create calico-node DaemonSet and wait for Complete.
	h.createReadyCalicoNodeDS()

	g.Eventually(func(g Gomega) {
		fvh := newFVHelper(t, g, ctx)
		dm := fvh.expectPhase(migrationv1.DatastoreMigrationPhaseComplete)
		g.Expect(dm.Status.CompletedAt).NotTo(BeNil())
	}, 10*time.Second, 200*time.Millisecond).Should(Succeed())
}

// TestLifecycle_BackendListError verifies that the controller retries when the
// v1 backend returns a transient error during migration. The error is injected
// for Tier resources after the RBAC pre-check and conflict detection pass,
// causing the migration phase to fail. Once the error is cleared, the controller
// retries and completes the migration normally.
func TestLifecycle_BackendListError(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	h := newFVHelper(t, g, ctx)

	bc := &mockBackendClient{
		resources:      mainlineV1Resources(),
		clusterInfo:    mainlineV1ClusterInfo(),
		listErrors:     map[string]error{apiv3.KindTier: fmt.Errorf("simulated backend unavailable")},
		listErrorAfter: 2,
	}

	gate := newPhaseGate(migrationv1.DatastoreMigrationPhaseConverged)
	startController(t, ctx, bc, gate)
	createMigrationCR(t, ctx)

	// Wait for the controller to have hit the error at least once.
	g.Eventually(func() bool {
		bc.mu.Lock()
		defer bc.mu.Unlock()
		if bc.listCounts == nil {
			return false
		}
		return bc.listCounts[apiv3.KindTier] > bc.listErrorAfter
	}, 10*time.Second, 100*time.Millisecond).Should(BeTrue(), "controller should have hit the backend error")

	// Clear the error so the next retry succeeds.
	bc.mu.Lock()
	bc.listErrors = nil
	bc.mu.Unlock()

	g.Expect(gate.waitForPhase(migrationv1.DatastoreMigrationPhaseConverged, 30*time.Second)).To(Succeed())
	dm := h.expectPhase(migrationv1.DatastoreMigrationPhaseConverged)
	g.Expect(dm.Status.Progress.Migrated).To(BeNumerically(">", 0), "should have migrated resources after error cleared")

	gate.release(migrationv1.DatastoreMigrationPhaseConverged)

	h.createReadyCalicoNodeDS()
	g.Eventually(func(g Gomega) {
		fvh := newFVHelper(t, g, ctx)
		fvh.expectPhase(migrationv1.DatastoreMigrationPhaseComplete)
	}, 10*time.Second, 200*time.Millisecond).Should(Succeed())
}

// TestLifecycle_ConflictResolution verifies that when a v3 resource exists with
// a different spec than v1, the controller transitions to
// WaitingForConflictResolution with a Conflict condition, then proceeds through
// to Converged once the user fixes the conflict.
func TestLifecycle_ConflictResolution(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	h := newFVHelper(t, g, ctx)

	bc := &mockBackendClient{
		resources:   conflictV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
	}

	// Pre-create a v3 Tier with a different Order than the v1 source.
	// This triggers conflict detection in handlePending. We use a non-default
	// tier because CEL validation locks the default tier's Order and DefaultAction.
	conflictingTier := &apiv3.Tier{
		ObjectMeta: metav1.ObjectMeta{Name: "custom"},
		Spec:       apiv3.TierSpec{Order: ptr.To(float64(999)), DefaultAction: actionPtr(apiv3.Deny)},
	}
	g.Expect(fvRTClient.Create(ctx, conflictingTier)).To(Succeed())
	t.Cleanup(func() {
		if err := fvRTClient.Delete(ctx, &apiv3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "custom"}}); err != nil {
			t.Logf("cleanup: deleting tier: %v", err)
		}
	})

	// Gate at WaitingForConflictResolution and Converged.
	gate := newPhaseGate(
		migrationv1.DatastoreMigrationPhaseWaitingForConflictResolution,
		migrationv1.DatastoreMigrationPhaseConverged,
	)
	startController(t, ctx, bc, gate)
	createMigrationCR(t, ctx)

	// Wait for the controller to detect the conflict.
	g.Expect(gate.waitForPhase(migrationv1.DatastoreMigrationPhaseWaitingForConflictResolution, 10*time.Second)).To(Succeed())

	dm := h.expectPhase(migrationv1.DatastoreMigrationPhaseWaitingForConflictResolution)
	g.Expect(dm.Status.Conditions).To(HaveLen(1))
	g.Expect(dm.Status.Conditions[0].Type).To(Equal(conditionTypeConflict))
	g.Expect(dm.Status.Conditions[0].Reason).To(Equal(conditionReasonResourceMismatch))
	g.Expect(dm.Status.Conditions[0].Message).To(ContainSubstring("Tier/custom"))

	gate.release(migrationv1.DatastoreMigrationPhaseWaitingForConflictResolution)

	// Fix the conflict by updating the v3 Tier's Order to match v1.
	tier := &apiv3.Tier{}
	h.getV3Resource("custom", tier)
	tier.Spec.Order = ptr.To(float64(100))
	g.Expect(fvRTClient.Update(ctx, tier)).To(Succeed())

	// The controller should re-check, find no conflicts, transition through
	// Pending → Migrating → Converged.
	g.Expect(gate.waitForPhase(migrationv1.DatastoreMigrationPhaseConverged, 10*time.Second)).To(Succeed())
	dm = h.expectPhase(migrationv1.DatastoreMigrationPhaseConverged)

	// The previously-conflicting tier should now be skipped (specs match),
	// so Migrated=0, Skipped=1 for that type.
	g.Expect(dm.Status.Progress.Skipped).To(BeNumerically(">=", 1))

	// Conflict conditions should be cleared.
	g.Expect(dm.Status.Conditions).To(BeEmpty())

	gate.release(migrationv1.DatastoreMigrationPhaseConverged)

	// Complete the lifecycle.
	h.createReadyCalicoNodeDS()

	g.Eventually(func(g Gomega) {
		fvh := newFVHelper(t, g, ctx)
		fvh.expectPhase(migrationv1.DatastoreMigrationPhaseComplete)
	}, 10*time.Second, 200*time.Millisecond).Should(Succeed())
}

// TestPending_LockOrderingAndDrain verifies the Pending phase locks v1 before
// unregistering the APIService, drains via a requeue rather than a sleep, and
// skips the prechecks when it re-enters after the requeue.
func TestPending_LockOrderingAndDrain(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	logCtx := logrus.WithField("test", t.Name())

	log := &orderLog{}
	bc := &mockBackendClient{
		resources:   mainlineV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
		events:      log,
	}
	fakeAPIReg := recordingAPIRegClient(log)
	m := newTestController(ctx, bc, fakeAPIReg, recordingRTClient(fvRTClient, log), time.Hour)

	createMigrationCR(t, ctx)
	dm := &migrationv1.DatastoreMigration{}
	g.Expect(fvRTClient.Get(ctx, dmKey, dm)).To(Succeed())

	// First pass: prechecks run, v1 is locked, and the drain requeues before
	// the APIService is touched.
	err := m.handlePending(logCtx, dm)
	var requeue requeueAfter
	g.Expect(errors.As(err, &requeue)).To(BeTrue(), "expected a requeue for the drain, got: %v", err)
	g.Expect(time.Duration(requeue)).To(BeNumerically(">", 0))
	g.Expect(dm.Status.DatastoreLockedAt).NotTo(BeNil())
	g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)))
	g.Expect(log.snapshot()).To(Equal([]string{eventLockV1}), "v1 must be locked and nothing else done yet")

	_, err = fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
	g.Expect(err).NotTo(HaveOccurred(), "APIService must survive the drain")

	// Second pass while the drain is still running: nothing at all should
	// happen, in particular no ListV1 from the prechecks.
	listsAfterFirstPass := bc.listCount(apiv3.KindTier)
	g.Expect(listsAfterFirstPass).To(BeNumerically(">", 0))
	err = m.handlePending(logCtx, dm)
	g.Expect(errors.As(err, &requeue)).To(BeTrue(), "expected a requeue for the drain, got: %v", err)
	g.Expect(bc.listCount(apiv3.KindTier)).To(Equal(listsAfterFirstPass), "prechecks should be skipped on re-entry")

	// Third pass with the drain elapsed: the APIService goes away and the
	// migration starts.
	m.drainPeriod = 0
	g.Expect(m.handlePending(logCtx, dm)).To(Succeed())
	g.Expect(dm.Status.Phase).To(Equal(migrationv1.DatastoreMigrationPhaseMigrating))
	_, err = fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
	g.Expect(kerrors.IsNotFound(err)).To(BeTrue(), "APIService should be deleted after the drain, got: %v", err)
	g.Expect(log.snapshot()).To(Equal([]string{eventLockV1, eventDeleteAPIService}))

	// handleMigrating locks v3, and only after the APIService is gone.
	g.Expect(m.handleMigrating(logCtx, dm)).To(Succeed())
	g.Expect(log.snapshot()).To(Equal([]string{eventLockV1, eventDeleteAPIService, eventLockV3}))
}

// TestPending_RecordsLockBeforeTakingIt verifies that Pending saves
// DatastoreLockedAt before it locks v1, so an abort always knows to unlock, and
// that a lock taken on a retry restarts the drain.
func TestPending_RecordsLockBeforeTakingIt(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	logCtx := logrus.WithField("test", t.Name())

	// The first lock attempt fails, as if the backend were briefly unavailable.
	bc := &mockBackendClient{
		resources:            mainlineV1Resources(),
		clusterInfo:          mainlineV1ClusterInfo(),
		clusterInfoUpdateErr: errors.New("simulated backend unavailable"),
	}
	fakeAPIReg := recordingAPIRegClient(&orderLog{})
	m := newTestController(ctx, bc, fakeAPIReg, fvRTClient, time.Minute)

	createMigrationCR(t, ctx)
	dm := &migrationv1.DatastoreMigration{}
	g.Expect(fvRTClient.Get(ctx, dmKey, dm)).To(Succeed())

	// The failed lock still leaves the lock recorded in the stored CR.
	g.Expect(m.handlePending(logCtx, dm)).To(MatchError(ContainSubstring("simulated backend unavailable")))
	g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(true)))
	stored := &migrationv1.DatastoreMigration{}
	g.Expect(fvRTClient.Get(ctx, dmKey, stored)).To(Succeed())
	g.Expect(stored.Status.DatastoreLockedAt).NotTo(BeNil(), "the lock must be recorded before it is taken")

	// Backdate the record past the drain, so only a restarted drain can hold
	// the APIService on the retry.
	dm.Status.DatastoreLockedAt = ptr.To(metav1.NewTime(time.Now().Add(-time.Hour)))
	g.Expect(fvRTClient.Status().Update(ctx, dm)).To(Succeed())

	// The retry takes the lock and restarts the drain instead of moving on.
	bc.clusterInfoUpdateErr = nil
	err := m.handlePending(logCtx, dm)
	var requeue requeueAfter
	g.Expect(errors.As(err, &requeue)).To(BeTrue(), "expected the drain to restart, got: %v", err)
	g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)))
	g.Expect(dm.Status.DatastoreLockedAt.Time).To(BeTemporally("~", time.Now(), 5*time.Second))
	_, err = fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
	g.Expect(err).NotTo(HaveOccurred(), "APIService must survive the restarted drain")
}

// TestPending_ConflictsParkWithV1Locked verifies that conflicts detected in the
// Pending phase leave the CR in WaitingForConflictResolution with v1 locked and
// the APIService already unregistered.
func TestPending_ConflictsParkWithV1Locked(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	logCtx := logrus.WithField("test", t.Name())

	log := &orderLog{}
	bc := &mockBackendClient{
		resources:   conflictV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
		events:      log,
	}
	fakeAPIReg := recordingAPIRegClient(log)
	m := newTestController(ctx, bc, fakeAPIReg, recordingRTClient(fvRTClient, log), 0)

	conflictingTier := &apiv3.Tier{
		ObjectMeta: metav1.ObjectMeta{Name: "custom"},
		Spec:       apiv3.TierSpec{Order: ptr.To(float64(999)), DefaultAction: actionPtr(apiv3.Deny)},
	}
	g.Expect(fvRTClient.Create(ctx, conflictingTier)).To(Succeed())

	createMigrationCR(t, ctx)
	dm := &migrationv1.DatastoreMigration{}
	g.Expect(fvRTClient.Get(ctx, dmKey, dm)).To(Succeed())

	g.Expect(m.handlePending(logCtx, dm)).To(Succeed())
	g.Expect(dm.Status.Phase).To(Equal(migrationv1.DatastoreMigrationPhaseWaitingForConflictResolution))
	g.Expect(dm.Status.Conditions).To(HaveLen(1))
	g.Expect(v1DatastoreReady(g, bc)).To(Equal(ptr.To(false)), "v1 should stay locked while parked on conflicts")
	g.Expect(log.snapshot()).To(Equal([]string{eventLockV1, eventDeleteAPIService}))
}

// TestLifecycle_Rollback verifies that deleting the migrationv1.DatastoreMigration CR while
// in the Migrating phase aborts the migration: the APIService is restored from
// the saved annotation, v1 ClusterInformation is unlocked, migrated v3
// resources are cleaned up, and the finalizer is removed so the CR is deleted.
func TestLifecycle_Rollback(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()

	bc := &mockBackendClient{
		resources:   mainlineV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
	}

	// Gate at Converged — migration has run (v3 resources created, APIService
	// saved/deleted) but the controller hasn't transitioned yet. We'll delete
	// the CR after verifying the post-migration state, then release the gate
	// to let the controller see the DeletionTimestamp and run the abort path.
	gate := newPhaseGate(migrationv1.DatastoreMigrationPhaseConverged)
	fakeAPIReg := startController(t, ctx, bc, gate)
	createMigrationCR(t, ctx)

	g.Expect(gate.waitForPhase(migrationv1.DatastoreMigrationPhaseConverged, 10*time.Second)).To(Succeed())

	// At this point migration completed: v3 resources exist, APIService was
	// deleted from the fake client, and the annotation was saved.
	_, err := fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
	g.Expect(err).To(HaveOccurred(), "APIService should be deleted after migration")

	// Delete the CR to trigger abort. The controller is blocked on the
	// Converged gate, so it can't process the deletion yet. We need the CR
	// in Migrating (not Converged) for abort to run. Rewrite the phase back
	// to Migrating before releasing the gate — this simulates a crash/restart
	// where the phase hadn't been persisted as Converged yet.
	dm := &migrationv1.DatastoreMigration{}
	g.Expect(fvRTClient.Get(ctx, dmKey, dm)).To(Succeed())
	migrationID := string(dm.UID)
	dm.Status.Phase = migrationv1.DatastoreMigrationPhaseMigrating
	g.Expect(fvRTClient.Status().Update(ctx, dm)).To(Succeed())

	// Now delete the CR. The finalizer prevents immediate garbage collection.
	g.Expect(fvRTClient.Delete(ctx, dm)).To(Succeed())

	// Release the gate. The controller will re-read the CR, see
	// DeletionTimestamp + phase=Migrating, and run handleAbort.
	gate.release(migrationv1.DatastoreMigrationPhaseConverged)

	// The CR should be fully deleted once the finalizer is removed.
	// The abort path lists all v3 types for cleanup (slow with 22 types
	// against envtest), so allow extra time.
	g.Eventually(func(g Gomega) {
		err := fvRTClient.Get(ctx, dmKey, &migrationv1.DatastoreMigration{})
		g.Expect(kerrors.IsNotFound(err)).To(BeTrue(), "CR should be deleted after abort, got: %v", err)
	}, 30*time.Second, 200*time.Millisecond).Should(Succeed())

	// Verify abort restored the APIService.
	apiSvc, err := fakeAPIReg.ApiregistrationV1().APIServices().Get(ctx, apiServiceName, metav1.GetOptions{})
	g.Expect(err).NotTo(HaveOccurred(), "APIService should be restored after abort")
	g.Expect(apiSvc.Spec.Service).NotTo(BeNil(), "restored APIService should be aggregated (have a Service ref)")

	// Verify v1 ClusterInformation was unlocked.
	v1KVP := bc.getClusterInfo()
	g.Expect(v1KVP).NotTo(BeNil())
	v1CI, ok := v1KVP.Value.(*apiv3.ClusterInformation)
	g.Expect(ok).To(BeTrue())
	g.Expect(v1CI.Spec.DatastoreReady).To(Equal(ptr.To(true)), "v1 ClusterInformation should be unlocked after abort")

	// Verify migrated v3 resources were cleaned up. The "default" and
	// "security" tiers were stamped with this migration's UID, so they should
	// be deleted during abort.
	tierList := &apiv3.TierList{}
	g.Expect(fvRTClient.List(ctx, tierList)).To(Succeed())
	for _, tier := range tierList.Items {
		g.Expect(tier.Annotations).NotTo(HaveKeyWithValue(migratedByAnnotation, migrationID), "tier %s should have been cleaned up", tier.Name)
	}
}

// TestLifecycle_DeletionBlockedThenCompleted verifies that deleting the CR
// while Converged blocks (the migration can't be rolled back at that point),
// and that once the migration reaches Complete, the finalizer runs cleanup
// of v1 CRDs and removes itself so the CR is garbage collected.
func TestLifecycle_DeletionBlockedThenCompleted(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	h := newFVHelper(t, g, ctx)

	bc := &mockBackendClient{
		resources:   mainlineV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
	}

	gate := newPhaseGate(migrationv1.DatastoreMigrationPhaseConverged)
	startController(t, ctx, bc, gate)
	createMigrationCR(t, ctx)

	// Wait for Converged.
	g.Expect(gate.waitForPhase(migrationv1.DatastoreMigrationPhaseConverged, 10*time.Second)).To(Succeed())
	h.expectPhase(migrationv1.DatastoreMigrationPhaseConverged)

	// Delete the CR while Converged. The finalizer prevents garbage
	// collection, and the controller should report that rollback is blocked.
	dm := &migrationv1.DatastoreMigration{}
	g.Expect(fvRTClient.Get(ctx, dmKey, dm)).To(Succeed())
	g.Expect(fvRTClient.Delete(ctx, dm)).To(Succeed())

	gate.release(migrationv1.DatastoreMigrationPhaseConverged)

	g.Eventually(func(g Gomega) {
		dm := &migrationv1.DatastoreMigration{}
		g.Expect(fvRTClient.Get(ctx, dmKey, dm)).To(Succeed())
		g.Expect(dm.Status.Message).To(ContainSubstring("cannot be rolled back"))
		g.Expect(dm.DeletionTimestamp).NotTo(BeNil())
	}, 10*time.Second, 200*time.Millisecond).Should(Succeed())

	// Now create the calico-node DaemonSet to let the migration reach
	// Complete. Once Complete, the deletion finalizer should clean up v1
	// CRDs and remove itself.
	h.createReadyCalicoNodeDS()

	g.Eventually(func(g Gomega) {
		err := fvRTClient.Get(ctx, dmKey, &migrationv1.DatastoreMigration{})
		g.Expect(kerrors.IsNotFound(err)).To(BeTrue(), "CR should be deleted after completed cleanup, got: %v", err)
	}, 10*time.Second, 200*time.Millisecond).Should(Succeed())
}

// TestStatusWriteFailuresSurface checks how a rejected status write is handled
// on the terminal-error and conflict-polling paths. handleTerminalError returns
// the failure, since it used to swallow it and a status the apiserver refuses
// to accept would then stay invisible to anyone reading the CR. handleWaiting
// deliberately does not: it keeps its fixed poll cadence and only logs the
// failure, since routing it through backoff would delay noticing conflict
// resolution by many minutes.
func TestStatusWriteFailuresSurface(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()

	createMigrationCR(t, ctx)

	// Pre-create a v3 Tier whose spec differs from the v1 source, so it is
	// handleWaiting's conflict branch that runs. Same setup as
	// TestLifecycle_ConflictResolution, and for the same reason: a non-default
	// tier, because CEL validation locks the default tier's fields.
	conflictingTier := &apiv3.Tier{
		ObjectMeta: metav1.ObjectMeta{Name: "custom"},
		Spec:       apiv3.TierSpec{Order: ptr.To(float64(999)), DefaultAction: actionPtr(apiv3.Deny)},
	}
	g.Expect(fvRTClient.Create(ctx, conflictingTier)).To(Succeed())
	t.Cleanup(func() {
		if err := fvRTClient.Delete(ctx, &apiv3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "custom"}}); err != nil {
			t.Logf("cleanup: deleting tier: %v", err)
		}
	})

	rejected := fmt.Errorf("simulated status write rejection")
	failingClient := interceptor.NewClient(fvRTClient, interceptor.Funcs{
		SubResourceUpdate: func(
			ctx context.Context,
			client rtclient.Client,
			subResourceName string,
			obj rtclient.Object,
			opts ...rtclient.SubResourceUpdateOption,
		) error {
			if _, ok := obj.(*migrationv1.DatastoreMigration); ok {
				return rejected
			}
			return client.SubResource(subResourceName).Update(ctx, obj, opts...)
		},
	})

	bc := &mockBackendClient{
		resources:   conflictV1Resources(),
		clusterInfo: mainlineV1ClusterInfo(),
	}
	m := &migrationController{
		ctx:                 ctx,
		rtClient:            failingClient,
		migrators:           NewMigrators(bc, fvRTClient),
		waitingPollInterval: 500 * time.Millisecond,
	}

	t.Run("terminal error", func(t *testing.T) {
		g := NewWithT(t)
		g.Expect(m.handleTerminalError(fmt.Errorf("unsupported migration type"))).To(MatchError(rejected))
	})

	t.Run("terminal error requeues instead of forgetting", func(t *testing.T) {
		g := NewWithT(t)

		// Force reconcile down its terminal path by handing it a spec type it does
		// not support. The CRD enum won't let one be written, so it gets injected on
		// the way out of the Get instead.
		terminalClient := interceptor.NewClient(failingClient, interceptor.Funcs{
			Get: func(ctx context.Context, client rtclient.WithWatch, key rtclient.ObjectKey, obj rtclient.Object, opts ...rtclient.GetOption) error {
				if err := client.Get(ctx, key, obj, opts...); err != nil {
					return err
				}
				if dm, ok := obj.(*migrationv1.DatastoreMigration); ok {
					dm.Spec.Type = migrationv1.DatastoreMigrationType("Unsupported")
				}
				return nil
			},
		})

		tm := &migrationController{
			ctx:      ctx,
			rtClient: terminalClient,
			queue:    workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		}
		defer tm.queue.ShutDown()

		tm.queue.Add(defaultMigrationName)
		g.Expect(tm.processNextWorkItem()).To(BeTrue())

		// A forgotten key never comes back. The rate limiter's first delay is a few
		// milliseconds, so a requeue shows up almost immediately.
		g.Eventually(tm.queue.Len, 5*time.Second, 10*time.Millisecond).Should(Equal(1),
			"a terminal error whose status write failed must be requeued, not forgotten")
	})

	t.Run("conflicts still present", func(t *testing.T) {
		g := NewWithT(t)
		dm := newFVHelper(t, g, ctx).getMigration()

		err := m.handleWaiting(logrus.WithField("test", t.Name()), dm)

		// The status write failure must not propagate as an error: it is only
		// logged, so the fixed poll cadence below is what actually retries it.
		g.Expect(err).NotTo(MatchError(rejected))

		var requeue requeueAfter
		g.Expect(errors.As(err, &requeue)).To(BeTrue(), "a failed conflict-status write must still requeue at the fixed poll interval")
		g.Expect(time.Duration(requeue)).To(Equal(m.waitingPollInterval))
	})
}
