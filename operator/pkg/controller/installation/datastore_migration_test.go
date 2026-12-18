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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/apis"
	"github.com/projectcalico/calico/operator/pkg/controller/migration/datastoremigration"
	"github.com/projectcalico/calico/operator/pkg/controller/options"
	"github.com/projectcalico/calico/operator/pkg/controller/status"
	"github.com/projectcalico/calico/operator/pkg/controller/utils"
	ctrlrfake "github.com/projectcalico/calico/operator/pkg/ctrlruntime/client/fake"
)

var _ = Describe("datastore migration", func() {
	const (
		msgNoMAP     = "This version of Calico requires Kubernetes 1.36 or later, or the MutatingAdmissionPolicy beta on 1.34 and 1.35, to migrate to projectcalico.org/v3 CRDs. The dataplane keeps running, but the projectcalico.org/v3 API is unavailable until then."
		msgMigrating = "Migrating Calico resources to projectcalico.org/v3 CRDs. The projectcalico.org/v3 API is unavailable until it finishes; see 'kubectl get datastoremigration v1-to-v3'."
		msgBlocked   = "The datastore migration to projectcalico.org/v3 is blocked: "
		warningKey   = "datastore-migration"
		msgNeedsCRD  = "Install the DatastoreMigration CRD (datastoremigrations.migration.projectcalico.org) to migrate to projectcalico.org/v3 CRDs; the operator doesn't manage CRDs on this cluster. The projectcalico.org/v3 API is unavailable until then."
		msgNeedsV3   = "Install the projectcalico.org/v3 CRDs so the datastore migration can start; the operator doesn't manage CRDs on this cluster. The projectcalico.org/v3 API is unavailable until then."
	)

	var (
		ctx        context.Context
		cli        client.Client
		mockStatus *status.MockStatus
		r          *ReconcileInstallation
	)

	BeforeEach(func() {
		ctx = context.Background()
		scheme := runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
		cli = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()

		mockStatus = &status.MockStatus{}
		mockStatus.On("SetWarning", mock.Anything, mock.Anything).Return().Maybe()
		mockStatus.On("ClearWarning", mock.Anything).Return().Maybe()
		mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return().Maybe()

		migrationWatchReady := &utils.ReadyFlag{}
		migrationWatchReady.MarkAsReady()
		r = &ReconcileInstallation{
			client:              cli,
			status:              mockStatus,
			migrationWatchReady: migrationWatchReady,
			opts:                options.ControllerOptions{Variant: operatorv1.Calico},
			mapServed:           func() bool { return true },
			v3CRDsInstalled:     func() bool { return true },
		}
	})

	// rolledOut makes the status manager report the upgrade as finished.
	rolledOut := func() {
		mockStatus.On("IsAvailable").Return(true).Maybe()
		mockStatus.On("IsProgressing").Return(false).Maybe()
	}

	// migrations lists every DatastoreMigration in the cluster.
	migrations := func() []unstructured.Unstructured {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(datastoremigration.ServedVersion().WithKind(datastoremigration.ListKind))
		Expect(cli.List(ctx, list)).NotTo(HaveOccurred())
		return list.Items
	}

	// createMigration adds a DatastoreMigration in the given phase, as kube-controllers would leave it.
	createMigration := func(name, phase, message string, finalizers ...string) {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(datastoremigration.ServedVersion().WithKind(datastoremigration.Kind))
		u.SetName(name)
		u.SetFinalizers(finalizers)
		Expect(unstructured.SetNestedField(u.Object, "APIServerToCRDs", "spec", "type")).To(Succeed())
		Expect(unstructured.SetNestedField(u.Object, phase, "status", "phase")).To(Succeed())
		Expect(unstructured.SetNestedField(u.Object, message, "status", "message")).To(Succeed())
		Expect(cli.Create(ctx, u)).To(Succeed())
	}

	It("starts the migration once the upgrade has rolled out, with no APIServer CR", func() {
		rolledOut()

		waiting, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeFalse())

		items := migrations()
		Expect(items).To(HaveLen(1))
		Expect(items[0].GetName()).To(Equal("v1-to-v3"))
		specType, _, err := unstructured.NestedString(items[0].Object, "spec", "type")
		Expect(err).NotTo(HaveOccurred())
		Expect(specType).To(Equal("APIServerToCRDs"))
		mockStatus.AssertCalled(GinkgoT(), "SetWarning", warningKey, msgMigrating)
	})

	It("does nothing in v3 mode", func() {
		rolledOut()
		r.opts.UseV3CRDs = true

		waiting, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeFalse())

		Expect(migrations()).To(BeEmpty())
		mockStatus.AssertNotCalled(GinkgoT(), "SetWarning", mock.Anything, mock.Anything)
		mockStatus.AssertNotCalled(GinkgoT(), "SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	It("starts nothing when the operator runs in-process and can't restart itself", func() {
		rolledOut()
		r.opts.SkipDatastoreMigration = true

		waiting, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeFalse())
		Expect(migrations()).To(BeEmpty())
	})

	It("waits for the migration watch before reading or creating anything", func() {
		rolledOut()
		r.migrationWatchReady = &utils.ReadyFlag{}

		waiting, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeFalse())
		Expect(migrations()).To(BeEmpty())
	})

	It("warns that the CRD is needed when the operator doesn't manage CRDs and it never appears", func() {
		rolledOut()
		r.migrationWatchReady = &utils.ReadyFlag{}
		r.opts.ManageCRDs = false

		_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		mockStatus.AssertCalled(GinkgoT(), "SetWarning", warningKey, msgNeedsCRD)
	})

	It("says nothing about the CRD while an operator that manages CRDs is still installing it", func() {
		rolledOut()
		r.migrationWatchReady = &utils.ReadyFlag{}
		r.opts.ManageCRDs = true

		_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		mockStatus.AssertNotCalled(GinkgoT(), "SetWarning", mock.Anything, mock.Anything)
	})

	It("starts the migration but asks for the v3 CRDs when the operator doesn't manage CRDs and they're missing", func() {
		rolledOut()
		r.opts.ManageCRDs = false
		r.v3CRDsInstalled = func() bool { return false }

		_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())

		Expect(migrations()).To(HaveLen(1))
		mockStatus.AssertCalled(GinkgoT(), "SetWarning", warningKey, msgNeedsV3)
		mockStatus.AssertNotCalled(GinkgoT(), "SetWarning", warningKey, msgMigrating)
	})

	DescribeTable("asks for the v3 CRDs while a migration that hasn't started waits on them",
		func(phase string) {
			rolledOut()
			r.opts.ManageCRDs = false
			r.v3CRDsInstalled = func() bool { return false }
			createMigration("v1-to-v3", phase, "")

			_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
			Expect(err).NotTo(HaveOccurred())
			mockStatus.AssertCalled(GinkgoT(), "SetWarning", warningKey, msgNeedsV3)
		},
		Entry("no phase yet", ""),
		Entry("Pending", datastoremigration.PhasePending),
	)

	It("reports the migration as running once the v3 CRDs are installed", func() {
		rolledOut()
		r.opts.ManageCRDs = false
		createMigration("v1-to-v3", datastoremigration.PhasePending, "")

		_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		mockStatus.AssertCalled(GinkgoT(), "SetWarning", warningKey, msgMigrating)
	})

	It("doesn't look for the v3 CRDs when the operator manages CRDs", func() {
		rolledOut()
		r.opts.ManageCRDs = true
		r.v3CRDsInstalled = func() bool { return false }

		_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		mockStatus.AssertCalled(GinkgoT(), "SetWarning", warningKey, msgMigrating)
	})

	It("degrades and starts nothing when the cluster can't serve MutatingAdmissionPolicy", func() {
		rolledOut()
		r.mapServed = func() bool { return false }

		waiting, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeFalse())

		Expect(migrations()).To(BeEmpty())
		mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceNotReady, msgNoMAP, nil, mock.Anything)
	})

	It("waits while the upgrade is still progressing", func() {
		mockStatus.On("IsAvailable").Return(true).Maybe()
		mockStatus.On("IsProgressing").Return(true).Maybe()

		waiting, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeTrue())
		Expect(migrations()).To(BeEmpty())
	})

	It("waits while the components are not yet available", func() {
		mockStatus.On("IsAvailable").Return(false).Maybe()
		mockStatus.On("IsProgressing").Return(false).Maybe()

		waiting, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeTrue())
		Expect(migrations()).To(BeEmpty())
	})

	DescribeTable("reports a migration in flight without creating another",
		func(phase string) {
			rolledOut()
			createMigration("v1-to-v3", phase, "")

			_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
			Expect(err).NotTo(HaveOccurred())

			Expect(migrations()).To(HaveLen(1))
			mockStatus.AssertCalled(GinkgoT(), "SetWarning", warningKey, msgMigrating)
			mockStatus.AssertNotCalled(GinkgoT(), "SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		},
		Entry("no phase yet", ""),
		Entry("Pending", datastoremigration.PhasePending),
		Entry("Migrating", datastoremigration.PhaseMigrating),
		Entry("Converged", datastoremigration.PhaseConverged),
	)

	DescribeTable("degrades with the migration's own message when it is blocked",
		func(phase string) {
			rolledOut()
			createMigration("v1-to-v3", phase, "2 resources conflict")

			_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
			Expect(err).NotTo(HaveOccurred())

			Expect(migrations()).To(HaveLen(1))
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceNotReady, msgBlocked+"2 resources conflict", nil, mock.Anything)
		},
		Entry("Failed", datastoremigration.PhaseFailed),
		Entry("WaitingForConflictResolution", datastoremigration.PhaseWaitingForConflictResolution),
	)

	It("reports nothing once the migration is complete", func() {
		rolledOut()
		createMigration("v1-to-v3", datastoremigration.PhaseComplete, "")

		_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())

		Expect(migrations()).To(HaveLen(1))
		mockStatus.AssertNotCalled(GinkgoT(), "SetWarning", mock.Anything, mock.Anything)
		mockStatus.AssertNotCalled(GinkgoT(), "SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		mockStatus.AssertCalled(GinkgoT(), "ClearWarning", warningKey)
	})

	It("creates nothing while someone else's migration is being deleted", func() {
		rolledOut()
		createMigration("user-made", datastoremigration.PhaseMigrating, "", "migration.projectcalico.org/rollback")
		existing := &unstructured.Unstructured{}
		existing.SetGroupVersionKind(datastoremigration.ServedVersion().WithKind(datastoremigration.Kind))
		existing.SetName("user-made")
		Expect(cli.Delete(ctx, existing)).To(Succeed())

		_, err := r.reconcileDatastoreMigration(ctx, logf.Log)
		Expect(err).NotTo(HaveOccurred())

		items := migrations()
		Expect(items).To(HaveLen(1))
		Expect(items[0].GetName()).To(Equal("user-made"))
		Expect(items[0].GetDeletionTimestamp()).NotTo(BeNil())
		Expect(items[0].GetDeletionTimestamp().Time).NotTo(Equal(metav1.Time{}.Time))
	})
})
