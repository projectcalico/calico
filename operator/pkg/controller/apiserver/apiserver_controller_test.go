// Copyright (c) 2020-2026 Tigera, Inc. All rights reserved.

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

package apiserver

import (
	"context"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/stretchr/testify/mock"
	admregv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	kerror "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	apiregv1 "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/admission"
	"github.com/projectcalico/calico/operator/pkg/apis"
	"github.com/projectcalico/calico/operator/pkg/common"
	"github.com/projectcalico/calico/operator/pkg/common/discovery"
	"github.com/projectcalico/calico/operator/pkg/components"
	"github.com/projectcalico/calico/operator/pkg/controller/certificatemanager"
	"github.com/projectcalico/calico/operator/pkg/controller/options"
	"github.com/projectcalico/calico/operator/pkg/controller/status"
	"github.com/projectcalico/calico/operator/pkg/controller/utils"
	ctrlrfake "github.com/projectcalico/calico/operator/pkg/ctrlruntime/client/fake"
	"github.com/projectcalico/calico/operator/pkg/dns"
	"github.com/projectcalico/calico/operator/pkg/render"
	rmeta "github.com/projectcalico/calico/operator/pkg/render/common/meta"
	"github.com/projectcalico/calico/operator/pkg/render/common/secret"
	"github.com/projectcalico/calico/operator/pkg/tls"
	"github.com/projectcalico/calico/operator/test"
)

var _ = Describe("apiserver controller tests", func() {
	var (
		cli                   client.Client
		scheme                *runtime.Scheme
		ctx                   context.Context
		mockStatus            *status.MockStatus
		installation          *operatorv1.Installation
		certificateManagement *operatorv1.CertificateManagement
		apiSecret             *corev1.Secret
	)

	notReady := &utils.ReadyFlag{}
	ready := &utils.ReadyFlag{}
	ready.MarkAsReady()

	BeforeEach(func() {
		// Set up the scheme
		scheme = runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).ShouldNot(HaveOccurred())
		Expect(appsv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
		Expect(rbacv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
		Expect(admregv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())

		ctx = context.Background()
		cli = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()

		// Create a CertificateManagement instance for tests that need it.
		ca, err := tls.MakeCA(rmeta.DefaultOperatorCASignerName())
		Expect(err).NotTo(HaveOccurred())
		cert, _, _ := ca.Config.GetPEMBytes() // create a valid pem block
		certificateManagement = &operatorv1.CertificateManagement{CACert: cert}

		replicas := int32(2)
		installation = &operatorv1.Installation{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "default",
				Generation: 2,
			},
			Status: operatorv1.InstallationStatus{
				Variant: operatorv1.Calico,
			},
			Spec: operatorv1.InstallationSpec{
				ControlPlaneReplicas: &replicas,
				Variant:              operatorv1.Calico,
				Registry:             "some.registry.org/",
			},
		}
		installation.Status.Computed = &installation.Spec

		// Apply prerequisites for the basic reconcile to succeed.
		certificateManager, err := certificatemanager.Create(cli, nil, "cluster.local", common.OperatorNamespace(), certificatemanager.AllowCACreation())
		Expect(err).NotTo(HaveOccurred())
		Expect(cli.Create(context.Background(), certificateManager.KeyPair().Secret(common.OperatorNamespace()))).NotTo(HaveOccurred())
		Expect(cli.Create(ctx, &operatorv1.APIServer{ObjectMeta: metav1.ObjectMeta{Name: "tigera-secure"}})).ToNot(HaveOccurred())
		Expect(cli.Create(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())
		cryptoCA, err := tls.MakeCA("byo-ca")
		Expect(err).NotTo(HaveOccurred())
		apiSecret, err = secret.CreateTLSSecret(cryptoCA, "calico-apiserver-certs", common.OperatorNamespace(), "key.key", "cert.crt", time.Hour, nil, dns.GetServiceDNSNames(render.APIServerServiceName, "calico-system", dns.DefaultClusterDomain)...)
		Expect(err).NotTo(HaveOccurred())
		// Set up a mock status
		mockStatus = &status.MockStatus{}
		mockStatus.On("AddDaemonsets", mock.Anything).Return()
		mockStatus.On("AddDeployments", mock.Anything).Return()
		mockStatus.On("AddStatefulSets", mock.Anything).Return()
		mockStatus.On("AddCronJobs", mock.Anything)
		mockStatus.On("IsAvailable").Return(true)
		mockStatus.On("OnCRFound").Return()
		mockStatus.On("ClearDegraded")
		mockStatus.On("SetWarning", mock.Anything, mock.Anything).Return()
		mockStatus.On("ClearWarning", mock.Anything).Return()
		mockStatus.On("AddCertificateSigningRequests", mock.Anything)
		mockStatus.On("RemoveCertificateSigningRequests", mock.Anything)
		mockStatus.On("RemoveDeployments", mock.Anything)
		mockStatus.On("ReadyToMonitor")
		mockStatus.On("SetMetaData", mock.Anything).Return()
		mockStatus.On("SetDegraded", operatorv1.ResourceReadError, mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
		mockStatus.On("SetDegraded", operatorv1.ResourceNotReady, mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
	})

	Context("verify reconciliation", func() {
		It("should use builtin images", func() {
			installation.Spec.CertificateManagement = certificateManagement
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			d := appsv1.Deployment{
				TypeMeta: metav1.TypeMeta{Kind: "Deployment", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "calico-apiserver",
					Namespace: "calico-system",
				},
			}
			Expect(test.GetResource(cli, &d)).To(BeNil())
			Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
			apiserver := test.GetContainer(d.Spec.Template.Spec.Containers, "calico-apiserver")
			Expect(apiserver).ToNot(BeNil())
			Expect(apiserver.Image).To(Equal(
				fmt.Sprintf("some.registry.org/%s%s:%s",
					components.CalicoImagePath,
					components.ComponentCalico.Image,
					components.ComponentCalico.Version)))
			Expect(d.Spec.Template.Spec.InitContainers).To(HaveLen(1))
			csrinit := test.GetContainer(d.Spec.Template.Spec.InitContainers, "calico-apiserver-certs-key-cert-provisioner")
			Expect(csrinit).ToNot(BeNil())
			Expect(csrinit.Image).To(Equal(
				fmt.Sprintf("some.registry.org/%s%s:%s",
					components.CalicoImagePath,
					components.ComponentCalico.Image,
					components.ComponentCalico.Version)))
		})
		It("should use images from imageset", func() {
			installation.Spec.CertificateManagement = certificateManagement
			Expect(cli.Create(ctx, installation)).To(BeNil())

			Expect(cli.Create(ctx, &operatorv1.ImageSet{
				ObjectMeta: metav1.ObjectMeta{Name: "calico-" + components.CalicoRelease},
				Spec: operatorv1.ImageSetSpec{
					Images: []operatorv1.Image{
						{Image: "calico/calico", Digest: "sha256:calicohash"},
					},
				},
			})).ToNot(HaveOccurred())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			d := appsv1.Deployment{
				TypeMeta: metav1.TypeMeta{Kind: "Deployment", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "calico-apiserver",
					Namespace: "calico-system",
				},
			}
			Expect(test.GetResource(cli, &d)).To(BeNil())
			Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
			apiserver := test.GetContainer(d.Spec.Template.Spec.Containers, "calico-apiserver")
			Expect(apiserver).ToNot(BeNil())
			Expect(apiserver.Image).To(Equal(
				fmt.Sprintf("some.registry.org/%s%s@%s",
					components.CalicoImagePath,
					components.ComponentCalico.Image,
					"sha256:calicohash")))
			csrinit := test.GetContainer(d.Spec.Template.Spec.InitContainers, "calico-apiserver-certs-key-cert-provisioner")
			Expect(csrinit).ToNot(BeNil())
			Expect(csrinit.Image).To(Equal(
				fmt.Sprintf("some.registry.org/%s%s@%s",
					components.CalicoImagePath,
					components.ComponentCalico.Image,
					"sha256:calicohash")))
		})

		It("should not add OwnerReference to user-supplied apiserver TLS cert secrets", func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())

			secretName := render.CalicoAPIServerTLSSecretName

			Expect(cli.Create(ctx, apiSecret)).ShouldNot(HaveOccurred())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
					ClusterDomain:    dns.DefaultClusterDomain,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			apiSecret2 := &corev1.Secret{}
			Expect(cli.Get(ctx, client.ObjectKey{Namespace: common.OperatorNamespace(), Name: secretName}, apiSecret2)).ShouldNot(HaveOccurred())
			Expect(apiSecret2.GetOwnerReferences()).To(HaveLen(0))
		})

		It("should add OwnerReference apiserver cert operator managed secrets", func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())

			secretName := "calico-apiserver-certs"

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			secret := &corev1.Secret{}
			Expect(cli.Get(ctx, client.ObjectKey{Namespace: common.OperatorNamespace(), Name: secretName}, secret)).ShouldNot(HaveOccurred())
			Expect(secret.GetOwnerReferences()).To(HaveLen(1))
		})

		It("should render calico-system policy when tier and tier watch are ready", func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			policies := v3.NetworkPolicyList{}
			Expect(cli.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(1))
			Expect(policies.Items[0].Name).To(Equal("calico-system.apiserver-access"))
		})

		It("should omit calico-system policy and not degrade when tier is not ready", func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())
			Expect(cli.Delete(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})

			Expect(err).ShouldNot(HaveOccurred())
			policies := v3.NetworkPolicyList{}
			Expect(cli.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(0))
		})

		It("should omit calico-system policy and not degrade when tier watch is not ready", func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      notReady,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})

			Expect(err).ShouldNot(HaveOccurred())
			policies := v3.NetworkPolicyList{}
			Expect(cli.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(0))
		})

		It("should render calico-system policy when installation is calico when tier and tier watch are ready", func() {
			Expect(netv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			installation.Spec.Variant = operatorv1.Calico
			installation.Status.Variant = operatorv1.Calico
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})

			Expect(err).ShouldNot(HaveOccurred())
			policies := v3.NetworkPolicyList{}
			Expect(cli.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(1))
			Expect(policies.Items[0].Name).To(Equal("calico-system.apiserver-access"))
		})

		It("should omit calico-system policy and not degrade when installation is calico when tier is not ready", func() {
			Expect(netv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			installation.Spec.Variant = operatorv1.Calico
			installation.Status.Variant = operatorv1.Calico
			Expect(cli.Create(ctx, installation)).To(BeNil())
			Expect(cli.Delete(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})

			Expect(err).ShouldNot(HaveOccurred())
			policies := v3.NetworkPolicyList{}
			Expect(cli.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(0))
		})

		It("should omit calico-system policy and not degrade when installation is calico when tier watch is not ready", func() {
			Expect(netv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			installation.Spec.Variant = operatorv1.Calico
			installation.Status.Variant = operatorv1.Calico
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      notReady,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})

			Expect(err).ShouldNot(HaveOccurred())
			policies := v3.NetworkPolicyList{}
			Expect(cli.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(0))
		})

		It("should create the cert secrets in the calico-system namespace", func() {
			Expect(netv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			installation.Spec.Variant = operatorv1.Calico
			installation.Status.Variant = operatorv1.Calico
			Expect(cli.Create(ctx, installation)).To(BeNil())
			Expect(cli.Delete(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})

			Expect(err).ShouldNot(HaveOccurred())

			certSecret := corev1.Secret{}
			Expect(cli.Get(ctx, client.ObjectKey{Name: "calico-apiserver-certs", Namespace: "calico-system"}, &certSecret)).ToNot(HaveOccurred())
		})
	})

	Context("Reconcile for Condition status", func() {
		generation := int64(2)
		BeforeEach(func() {
			Expect(cli.Create(ctx, installation)).NotTo(HaveOccurred())
		})
		It("should reconcile with creating new status condition with one item", func() {
			ts := &operatorv1.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "apiserver"},
				Spec:       operatorv1.TigeraStatusSpec{},
				Status: operatorv1.TigeraStatusStatus{
					Conditions: []operatorv1.TigeraStatusCondition{
						{
							Type:               operatorv1.ComponentAvailable,
							Status:             operatorv1.ConditionTrue,
							Reason:             string(operatorv1.AllObjectsAvailable),
							Message:            "All Objects are available",
							ObservedGeneration: generation,
						},
					},
				},
			}
			Expect(cli.Create(ctx, ts)).NotTo(HaveOccurred())
			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "apiserver",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())
			instance, _, err := utils.GetAPIServer(ctx, r.client)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(instance.Status.Conditions).To(HaveLen(1))

			Expect(instance.Status.Conditions[0].Type).To(Equal("Ready"))
			Expect(string(instance.Status.Conditions[0].Status)).To(Equal(string(operatorv1.ConditionTrue)))
			Expect(instance.Status.Conditions[0].Reason).To(Equal(string(operatorv1.AllObjectsAvailable)))
			Expect(instance.Status.Conditions[0].Message).To(Equal("All Objects are available"))
			Expect(instance.Status.Conditions[0].ObservedGeneration).To(Equal(generation))
		})
		It("should reconcile with empty tigerastatus conditions ", func() {
			ts := &operatorv1.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "apiserver"},
				Spec:       operatorv1.TigeraStatusSpec{},
				Status:     operatorv1.TigeraStatusStatus{},
			}
			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			Expect(cli.Create(ctx, ts)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "apiserver",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())
			instance, _, err := utils.GetAPIServer(ctx, r.client)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(instance.Status.Conditions).To(HaveLen(0))
		})
		It("should reconcile with creating new status condition  with multiple conditions as true", func() {
			ts := &operatorv1.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "apiserver"},
				Spec:       operatorv1.TigeraStatusSpec{},
				Status: operatorv1.TigeraStatusStatus{
					Conditions: []operatorv1.TigeraStatusCondition{
						{
							Type:               operatorv1.ComponentAvailable,
							Status:             operatorv1.ConditionTrue,
							Reason:             string(operatorv1.AllObjectsAvailable),
							Message:            "All Objects are available",
							ObservedGeneration: generation,
						},
						{
							Type:               operatorv1.ComponentProgressing,
							Status:             operatorv1.ConditionTrue,
							Reason:             string(operatorv1.ResourceNotReady),
							Message:            "Progressing Installation.operatorv1.tigera.io",
							ObservedGeneration: generation,
						},
						{
							Type:               operatorv1.ComponentDegraded,
							Status:             operatorv1.ConditionTrue,
							Reason:             string(operatorv1.ResourceUpdateError),
							Message:            "Error resolving ImageSet for components",
							ObservedGeneration: generation,
						},
					},
				},
			}
			Expect(cli.Create(ctx, ts)).NotTo(HaveOccurred())
			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "apiserver",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())
			instance, _, err := utils.GetAPIServer(ctx, r.client)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(instance.Status.Conditions).To(HaveLen(3))

			Expect(instance.Status.Conditions[0].Type).To(Equal("Ready"))
			Expect(string(instance.Status.Conditions[0].Status)).To(Equal(string(operatorv1.ConditionTrue)))
			Expect(instance.Status.Conditions[0].Reason).To(Equal(string(operatorv1.AllObjectsAvailable)))
			Expect(instance.Status.Conditions[0].Message).To(Equal("All Objects are available"))
			Expect(instance.Status.Conditions[0].ObservedGeneration).To(Equal(generation))

			Expect(instance.Status.Conditions[1].Type).To(Equal("Progressing"))
			Expect(string(instance.Status.Conditions[1].Status)).To(Equal(string(operatorv1.ConditionTrue)))
			Expect(instance.Status.Conditions[1].Reason).To(Equal(string(operatorv1.ResourceNotReady)))
			Expect(instance.Status.Conditions[1].Message).To(Equal("Progressing Installation.operatorv1.tigera.io"))
			Expect(instance.Status.Conditions[1].ObservedGeneration).To(Equal(generation))

			Expect(instance.Status.Conditions[2].Type).To(Equal("Degraded"))
			Expect(string(instance.Status.Conditions[2].Status)).To(Equal(string(operatorv1.ConditionTrue)))
			Expect(instance.Status.Conditions[2].Reason).To(Equal(string(operatorv1.ResourceUpdateError)))
			Expect(instance.Status.Conditions[2].Message).To(Equal("Error resolving ImageSet for components"))
			Expect(instance.Status.Conditions[2].ObservedGeneration).To(Equal(generation))
		})
		It("should reconcile with creating new status condition and toggle Available to true & others to false", func() {
			ts := &operatorv1.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "apiserver"},
				Spec:       operatorv1.TigeraStatusSpec{},
				Status: operatorv1.TigeraStatusStatus{
					Conditions: []operatorv1.TigeraStatusCondition{
						{
							Type:               operatorv1.ComponentAvailable,
							Status:             operatorv1.ConditionTrue,
							Reason:             string(operatorv1.AllObjectsAvailable),
							Message:            "All Objects are available",
							ObservedGeneration: generation,
						},
						{
							Type:               operatorv1.ComponentProgressing,
							Status:             operatorv1.ConditionFalse,
							Reason:             string(operatorv1.NotApplicable),
							Message:            "Not Applicable",
							ObservedGeneration: generation,
						},
						{
							Type:               operatorv1.ComponentDegraded,
							Status:             operatorv1.ConditionFalse,
							Reason:             string(operatorv1.NotApplicable),
							Message:            "Not Applicable",
							ObservedGeneration: generation,
						},
					},
				},
			}
			Expect(cli.Create(ctx, ts)).NotTo(HaveOccurred())
			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
			installation.Status.Conditions = []metav1.Condition{
				{
					Type:               "Ready",
					Status:             metav1.ConditionStatus(operatorv1.ConditionFalse),
					Reason:             string(operatorv1.NotApplicable),
					Message:            "Not Applicable",
					LastTransitionTime: metav1.NewTime(time.Now()),
				},
				{
					Type:               "Progressing",
					Status:             metav1.ConditionStatus(operatorv1.ConditionTrue),
					LastTransitionTime: metav1.NewTime(time.Now()),
					Reason:             string(operatorv1.ResourceNotReady),
					Message:            "All resources are not available",
				},
				{
					Type:               "Degraded",
					Status:             metav1.ConditionStatus(operatorv1.ConditionFalse),
					Reason:             string(operatorv1.NotApplicable),
					Message:            "Not Applicable",
					LastTransitionTime: metav1.NewTime(time.Now()),
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "apiserver",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())
			instance, _, err := utils.GetAPIServer(ctx, r.client)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(instance.Status.Conditions).To(HaveLen(3))

			Expect(instance.Status.Conditions[0].Type).To(Equal("Ready"))
			Expect(string(instance.Status.Conditions[0].Status)).To(Equal(string(operatorv1.ConditionTrue)))
			Expect(instance.Status.Conditions[0].Reason).To(Equal(string(operatorv1.AllObjectsAvailable)))
			Expect(instance.Status.Conditions[0].Message).To(Equal("All Objects are available"))
			Expect(instance.Status.Conditions[0].ObservedGeneration).To(Equal(generation))

			Expect(instance.Status.Conditions[1].Type).To(Equal("Progressing"))
			Expect(string(instance.Status.Conditions[1].Status)).To(Equal(string(operatorv1.ConditionFalse)))
			Expect(instance.Status.Conditions[1].Reason).To(Equal(string(operatorv1.NotApplicable)))
			Expect(instance.Status.Conditions[1].Message).To(Equal("Not Applicable"))
			Expect(instance.Status.Conditions[1].ObservedGeneration).To(Equal(generation))

			Expect(instance.Status.Conditions[2].Type).To(Equal("Degraded"))
			Expect(string(instance.Status.Conditions[2].Status)).To(Equal(string(operatorv1.ConditionFalse)))
			Expect(instance.Status.Conditions[2].Reason).To(Equal(string(operatorv1.NotApplicable)))
			Expect(instance.Status.Conditions[2].Message).To(Equal("Not Applicable"))
			Expect(instance.Status.Conditions[2].ObservedGeneration).To(Equal(generation))
		})
	})

	Context("webhook tests", func() {
		It("should create webhook deployment when UseV3CRDs is true", func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
					UseV3CRDs:        true,
					ClusterDomain:    dns.DefaultClusterDomain,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			d := appsv1.Deployment{
				TypeMeta:   metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
				ObjectMeta: metav1.ObjectMeta{Name: "calico-webhooks", Namespace: common.CalicoNamespace},
			}
			Expect(test.GetResource(cli, &d)).To(BeNil())
			Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
			Expect(d.Spec.Template.Spec.Containers[0].Name).To(Equal("calico-webhooks"))
		})

		It("should let the webhooks issue CSRs when certificate management is enabled", func() {
			installation.Spec.CertificateManagement = certificateManagement
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
					UseV3CRDs:        true,
					ClusterDomain:    dns.DefaultClusterDomain,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			d := appsv1.Deployment{
				TypeMeta:   metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
				ObjectMeta: metav1.ObjectMeta{Name: "calico-webhooks", Namespace: common.CalicoNamespace},
			}
			Expect(test.GetResource(cli, &d)).To(BeNil())
			csrInit := test.GetContainer(d.Spec.Template.Spec.InitContainers, "calico-webhooks-tls-key-cert-provisioner")
			Expect(csrInit).NotTo(BeNil())
			Expect(csrInit.Image).To(Equal(d.Spec.Template.Spec.Containers[0].Image))

			for _, sa := range []string{"calico-apiserver", "calico-webhooks"} {
				crb := rbacv1.ClusterRoleBinding{}
				Expect(cli.Get(ctx, client.ObjectKey{Name: sa + ":csr-creator"}, &crb)).NotTo(HaveOccurred())
				Expect(crb.Subjects).To(ConsistOf(rbacv1.Subject{Kind: "ServiceAccount", Name: sa, Namespace: common.CalicoNamespace}))
			}
		})

		It("should create webhook deployment for OSS with UseV3CRDs", func() {
			replicas := int32(2)
			ossInstallation := &operatorv1.Installation{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "default",
					Generation: 2,
				},
				Status: operatorv1.InstallationStatus{
					Variant: operatorv1.Calico,
				},
				Spec: operatorv1.InstallationSpec{
					ControlPlaneReplicas: &replicas,
					Variant:              operatorv1.Calico,
					Registry:             "some.registry.org/",
				},
			}
			ossInstallation.Status.Computed = &ossInstallation.Spec
			Expect(cli.Create(ctx, ossInstallation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
					UseV3CRDs:        true,
					ClusterDomain:    dns.DefaultClusterDomain,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			d := appsv1.Deployment{
				TypeMeta:   metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
				ObjectMeta: metav1.ObjectMeta{Name: "calico-webhooks", Namespace: common.CalicoNamespace},
			}
			Expect(test.GetResource(cli, &d)).To(BeNil())
			Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
			Expect(d.Spec.Template.Spec.Containers[0].Name).To(Equal("calico-webhooks"))
		})

		It("should not create webhook deployment when UseV3CRDs is false", func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())

			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
					UseV3CRDs:        false,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			d := appsv1.Deployment{
				TypeMeta:   metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
				ObjectMeta: metav1.ObjectMeta{Name: "calico-webhooks", Namespace: common.CalicoNamespace},
			}
			err = test.GetResource(cli, &d)
			Expect(kerror.IsNotFound(err)).To(BeTrue())
		})

		It("should reject invalid CalicoWebhooksDeployment on APIServer CR", func() {
			instance := &operatorv1.APIServer{
				ObjectMeta: metav1.ObjectMeta{Name: "tigera-secure"},
				Spec: operatorv1.APIServerSpec{
					CalicoWebhooksDeployment: &operatorv1.CalicoWebhooksDeployment{
						Metadata: &operatorv1.Metadata{
							Labels: map[string]string{
								"NoUppercaseOrSpecialCharsLike=Equals": "b",
							},
						},
					},
				},
			}
			err := validateAPIServerResource(instance)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("CalicoWebhooksDeployment"))
		})
	})

	Context("ValidatingAdmissionPolicy ConfigMap params", func() {
		servesVAPv1 := discovery.NewStaticAPIDiscovery(map[schema.GroupKind]string{
			{Group: admission.APIGroup, Kind: admission.KindValidatingPolicy}: admission.VersionV1,
		})

		reconcileWith := func(useV3CRDs bool, d *discovery.APIDiscovery) {
			r := ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
					UseV3CRDs:        useV3CRDs,
					APIDiscovery:     d,
				},
			}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())
		}

		createBoundPolicy := func(name, paramKind string) {
			Expect(cli.Create(ctx, &admregv1.ValidatingAdmissionPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: admregv1.ValidatingAdmissionPolicySpec{
					ParamKind: &admregv1.ParamKind{APIVersion: "v1", Kind: paramKind},
				},
			})).To(Succeed())
			Expect(cli.Create(ctx, &admregv1.ValidatingAdmissionPolicyBinding{
				ObjectMeta: metav1.ObjectMeta{Name: name + "-binding"},
				Spec:       admregv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: name},
			})).To(Succeed())
		}

		expectAccess := func(granted bool) {
			cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: render.ConfigMapParamsAccessName}}
			crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: render.ConfigMapParamsAccessName}}
			if !granted {
				Expect(kerror.IsNotFound(test.GetResource(cli, cr))).To(BeTrue())
				Expect(kerror.IsNotFound(test.GetResource(cli, crb))).To(BeTrue())
				return
			}
			Expect(test.GetResource(cli, cr)).To(Succeed())
			Expect(cr.Rules).To(ConsistOf(rbacv1.PolicyRule{
				APIGroups: []string{""},
				Resources: []string{"configmaps"},
				Verbs:     []string{"get", "list", "watch"},
			}))
			Expect(test.GetResource(cli, crb)).To(Succeed())
			Expect(crb.Subjects).To(ConsistOf(rbacv1.Subject{
				Kind:      "ServiceAccount",
				Name:      render.APIServerServiceAccountName,
				Namespace: render.APIServerNamespace,
			}))
		}

		BeforeEach(func() {
			Expect(cli.Create(ctx, installation)).To(Succeed())
		})

		It("does not grant access when no bound policy takes a ConfigMap param", func() {
			Expect(cli.Create(ctx, &admregv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "unbound"},
				Spec: admregv1.ValidatingAdmissionPolicySpec{ParamKind: &admregv1.ParamKind{APIVersion: "v1", Kind: "ConfigMap"}}})).To(Succeed())
			createBoundPolicy("secret-param", "Secret")
			reconcileWith(false, servesVAPv1)
			expectAccess(false)
		})

		It("grants access when a bound policy takes a ConfigMap param", func() {
			createBoundPolicy("clo-protected-sa-pods", "ConfigMap")
			reconcileWith(false, servesVAPv1)
			expectAccess(true)
		})

		It("keeps access after the policy and binding are removed", func() {
			createBoundPolicy("clo-protected-sa-pods", "ConfigMap")
			reconcileWith(false, servesVAPv1)
			expectAccess(true)

			Expect(cli.Delete(ctx, &admregv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: "clo-protected-sa-pods-binding"}})).To(Succeed())
			Expect(cli.Delete(ctx, &admregv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "clo-protected-sa-pods"}})).To(Succeed())
			reconcileWith(false, servesVAPv1)
			expectAccess(true)
		})

		It("does not grant access when the cluster does not serve ValidatingAdmissionPolicy v1", func() {
			createBoundPolicy("clo-protected-sa-pods", "ConfigMap")
			reconcileWith(false, nil)
			expectAccess(false)
		})

		It("does not grant access without an aggregation API server", func() {
			createBoundPolicy("clo-protected-sa-pods", "ConfigMap")
			reconcileWith(true, servesVAPv1)
			expectAccess(false)
		})
	})

	Context("API server cutover", func() {
		var r ReconcileAPIServer

		BeforeEach(func() {
			Expect(cli.Create(ctx, installation)).To(BeNil())
			Expect(cli.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tigera-system"}})).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, &apiregv1.APIService{
				ObjectMeta: metav1.ObjectMeta{Name: render.APIServiceName},
				Spec: apiregv1.APIServiceSpec{
					Group:   "projectcalico.org",
					Version: "v3",
					Service: &apiregv1.ServiceReference{Name: "tigera-api", Namespace: "tigera-system"},
				},
			})).NotTo(HaveOccurred())

			r = ReconcileAPIServer{
				ext:                 noopExtensions.APIServer(),
				client:              cli,
				scheme:              scheme,
				status:              mockStatus,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				opts: options.ControllerOptions{
					Variant:          operatorv1.Calico,
					DetectedProvider: operatorv1.ProviderNone,
				},
			}
		})

		apiService := func() *apiregv1.APIService {
			s := &apiregv1.APIService{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: render.APIServiceName}, s)).NotTo(HaveOccurred())
			return s
		}

		It("leaves the previous API server in service while the new one is not ready", func() {
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			Expect(apiService().Spec.Service.Namespace).To(Equal("tigera-system"))
			Expect(cli.Get(ctx, types.NamespacedName{Name: "tigera-system"}, &corev1.Namespace{})).NotTo(HaveOccurred())

			// The workload it will hand over to is still created, so it has a chance to become ready.
			d := &appsv1.Deployment{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: render.APIServerName, Namespace: render.APIServerNamespace}, d)).NotTo(HaveOccurred())
		})

		It("repoints the APIService once the new API server is ready", func() {
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			d := &appsv1.Deployment{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: render.APIServerName, Namespace: render.APIServerNamespace}, d)).NotTo(HaveOccurred())
			d.Status.ReadyReplicas = 2
			Expect(cli.Status().Update(ctx, d)).NotTo(HaveOccurred())

			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			Expect(apiService().Spec.Service.Namespace).To(Equal(render.APIServerNamespace))
			err = cli.Get(ctx, types.NamespacedName{Name: "tigera-system"}, &corev1.Namespace{})
			Expect(kerror.IsNotFound(err)).To(BeTrue())
		})

		It("writes the API server's own policy before the workload while holding", func() {
			r.client = &orderRecordingClient{Client: cli}
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			recorder, ok := r.client.(*orderRecordingClient)
			Expect(ok).To(BeTrue())
			Expect(recorder.created).To(ContainElement(render.APIServerPolicyName))
			Expect(recorder.created).To(ContainElement(render.APIServerName))
			Expect(indexOf(recorder.created, render.APIServerPolicyName)).To(BeNumerically("<", indexOf(recorder.created, render.APIServerName)))
		})

		It("does not hold on a cluster that has already migrated", func() {
			s := apiService()
			s.Spec.Service.Namespace = render.APIServerNamespace
			Expect(cli.Update(ctx, s)).NotTo(HaveOccurred())

			hold, err := holdAPIServiceCutover(ctx, cli)
			Expect(err).NotTo(HaveOccurred())
			Expect(hold).To(BeFalse())
		})
	})
})

// orderRecordingClient records the names of objects created through it, in order.
type orderRecordingClient struct {
	client.Client

	created []string
}

func (c *orderRecordingClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	c.created = append(c.created, obj.GetName())
	return c.Client.Create(ctx, obj, opts...)
}

func indexOf(names []string, name string) int {
	for i, n := range names {
		if n == name {
			return i
		}
	}
	return -1
}
