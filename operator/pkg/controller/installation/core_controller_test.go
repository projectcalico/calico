// Copyright (c) 2019-2026 Tigera, Inc. All rights reserved.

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
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	"github.com/stretchr/testify/mock"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	admissionregistrationv1alpha1 "k8s.io/api/admissionregistration/v1alpha1"
	admissionv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	schedv1 "k8s.io/api/scheduling/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	operator "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/admission"
	"github.com/projectcalico/calico/operator/pkg/apis"
	"github.com/projectcalico/calico/operator/pkg/common"
	"github.com/projectcalico/calico/operator/pkg/common/discovery"
	"github.com/projectcalico/calico/operator/pkg/components"
	"github.com/projectcalico/calico/operator/pkg/controller"
	"github.com/projectcalico/calico/operator/pkg/controller/certificatemanager"
	"github.com/projectcalico/calico/operator/pkg/controller/managedfields"
	"github.com/projectcalico/calico/operator/pkg/controller/options"
	"github.com/projectcalico/calico/operator/pkg/controller/status"
	"github.com/projectcalico/calico/operator/pkg/controller/typhaautoscaler"
	"github.com/projectcalico/calico/operator/pkg/controller/utils"
	ctrlrfake "github.com/projectcalico/calico/operator/pkg/ctrlruntime/client/fake"
	"github.com/projectcalico/calico/operator/pkg/dns"
	"github.com/projectcalico/calico/operator/pkg/extensions"
	"github.com/projectcalico/calico/operator/pkg/render"
	"github.com/projectcalico/calico/operator/pkg/render/common/secret"
	"github.com/projectcalico/calico/operator/pkg/tls"
	"github.com/projectcalico/calico/operator/pkg/tls/certificatemanagement"
	"github.com/projectcalico/calico/operator/test"
)

// extendedVariant is a variant an extension serves, standing in for any variant but Calico.
const extendedVariant operator.ProductVariant = "Extended"

var errMismatchedError = fmt.Errorf("installation spec.kubernetesProvider '%s' does not match auto-detected value 'OpenShift'", operator.ProviderDockerEE)

type fakeNamespaceMigration struct{ needsMigration bool }

func (f *fakeNamespaceMigration) NeedsCoreNamespaceMigration(ctx context.Context) (bool, error) {
	return f.needsMigration, nil
}

func (f *fakeNamespaceMigration) Run(ctx context.Context, log logr.Logger) error {
	return nil
}

func (f *fakeNamespaceMigration) NeedCleanup() bool {
	return false
}

func (f *fakeNamespaceMigration) CleanupMigration(ctx context.Context, log logr.Logger) error {
	return nil
}

func (f *fakeNamespaceMigration) RemoveKubeSystemWebhooks(ctx context.Context, log logr.Logger) (bool, error) {
	return false, nil
}

var _ = Describe("Testing core-controller installation", func() {
	var c client.Client
	var ctx context.Context
	var cancel context.CancelFunc
	var r ReconcileInstallation
	var cr *operator.Installation
	var scheme *runtime.Scheme
	var mockStatus *status.MockStatus

	DescribeTable("checking rendering configuration",
		func(detectedProvider, configuredProvider operator.Provider, expectedErr error) {
			configuredInstallation := &operator.Installation{}
			configuredInstallation.Spec.KubernetesProvider = configuredProvider

			err := mergeProvider(configuredInstallation, detectedProvider)
			if expectedErr == nil {
				Expect(err).To(BeNil())
				Expect(configuredInstallation.Spec.KubernetesProvider).To(Equal(detectedProvider))
			} else {
				Expect(err).To(Equal(expectedErr))
			}
		},
		Entry("Same detected/configured provider", operator.ProviderOpenShift, operator.ProviderOpenShift, nil),
		Entry("Different detected/configured provider", operator.ProviderOpenShift, operator.ProviderDockerEE, errMismatchedError),
		Entry("Same detected/configured managed provider", operator.ProviderEKS, operator.ProviderEKS, nil),
	)

	notReady := &utils.ReadyFlag{}
	ready := &utils.ReadyFlag{}
	ready.MarkAsReady()

	Context("mainline tests", func() {
		BeforeEach(func() {
			// The schema contains all objects that should be known to the fake client when the test runs.
			scheme = runtime.NewScheme()
			Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
			Expect(appsv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(rbacv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(schedv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
			Expect(storagev1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

			// Create a client that will have a crud interface of k8s objects.
			c = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()
			ctx, cancel = context.WithCancel(context.Background())

			// Create an object we can use throughout the test to do the compliance reconcile loops.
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
			mockStatus.On("ReadyToMonitor")
			mockStatus.On("SetMetaData", mock.Anything).Return()

			// As the parameters in the client changes, we expect the outcomes of the reconcile loops to change.
			r = ReconcileInstallation{
				ext: coreExtensions.Installation(),
				opts: options.ControllerOptions{
					DetectedProvider: operator.ProviderNone,
					Variant:          operator.Calico,
					ShutdownContext:  ctx,
				},
				config:              nil, // there is no fake for config
				client:              c,
				fieldManager:        managedfields.New(c),
				scheme:              scheme,
				status:              mockStatus,
				typhaAutoscaler:     typhaautoscaler.New(c, common.TyphaDeploymentName, fixedReplicaCounter(1), mockStatus),
				namespaceMigration:  &fakeNamespaceMigration{},
				migrationChecked:    true,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				newComponentHandler: utils.NewComponentHandler,
			}

			r.typhaAutoscaler.Start(ctx)
			certificateManager, err := certificatemanager.Create(c, nil, "", common.OperatorNamespace(), certificatemanager.AllowCACreation())
			Expect(err).NotTo(HaveOccurred())

			Expect(c.Create(ctx, certificateManager.KeyPair().Secret(common.OperatorNamespace()))).NotTo(HaveOccurred())
			Expect(c.Create(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())

			// We start off with a 'standard' installation, with nothing special
			Expect(c.Create(
				ctx,
				&operator.Installation{
					ObjectMeta: metav1.ObjectMeta{Name: "default"},
					Spec: operator.InstallationSpec{
						Variant:               operator.Calico,
						Registry:              "some.registry.org/",
						CertificateManagement: &operator.CertificateManagement{CACert: certificateManager.KeyPair().GetCertificatePEM()},
					},
					Status: operator.InstallationStatus{
						Variant: operator.Calico,
						Computed: &operator.InstallationSpec{
							Registry: "some.registry.org/",
							// The test is provider agnostic.
							KubernetesProvider: operator.ProviderNone,
						},
					},
				})).NotTo(HaveOccurred())

			// In most clusters, the IP pool controller is responsible for creating IP pools. The Installation controller waits for this,
			// so we need to create those pools here.
			pool := v3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "default-pool-v4"},
				Spec: v3.IPPoolSpec{
					CIDR:         "192.168.0.0/16",
					NATOutgoing:  true,
					BlockSize:    26,
					NodeSelector: "all()",
					VXLANMode:    v3.VXLANModeAlways,
				},
			}
			Expect(c.Create(ctx, &pool)).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			cancel()
		})

		Context("with Goldmane installed", func() {
			BeforeEach(func() {
				// Create a Goldmane CR.
				By("Creating Goldmane CR")
				goldmane := &operator.Goldmane{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
				Expect(c.Create(ctx, goldmane)).NotTo(HaveOccurred())

				// Edit the Installation, as Goldmane requires Calico.
				cr = &operator.Installation{}
				Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, cr)).NotTo(HaveOccurred())
				cr.Spec.Variant = operator.Calico
				Expect(c.Update(ctx, cr)).NotTo(HaveOccurred())

				// SetDegraded will be called.
				mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
			})

			It("should wait for the Goldmane Service to have an IP", func() {
				// First reconcile should succeed, but not create any resources.
				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				ds := appsv1.DaemonSet{}
				err = c.Get(ctx, types.NamespacedName{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace}, &ds)
				Expect(err).To(HaveOccurred())

				// Create the Goldmane Service.
				By("Creating Goldmane Service")
				svc := &corev1.Service{
					ObjectMeta: metav1.ObjectMeta{Name: "goldmane", Namespace: common.CalicoNamespace},
					Spec: corev1.ServiceSpec{
						ClusterIP: "1.2.3.4",
					},
				}
				Expect(c.Create(ctx, svc)).NotTo(HaveOccurred())

				// Next reconcile should create all resources.
				_, err = r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())
				err = c.Get(ctx, types.NamespacedName{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace}, &ds)
				Expect(err).ToNot(HaveOccurred())

				// Host alisas should be set on the DaemonSet Pod.
				Expect(ds.Spec.Template.Spec.HostAliases).To(HaveLen(1))
				Expect(ds.Spec.Template.Spec.HostAliases[0].IP).To(Equal("1.2.3.4"))
			})
		})

		Context("DNS configuration", func() {
			operatorDeployment := func(policy corev1.DNSPolicy, dnsConfig *corev1.PodDNSConfig) *appsv1.Deployment {
				return &appsv1.Deployment{
					ObjectMeta: metav1.ObjectMeta{Name: common.OperatorName(), Namespace: common.OperatorNamespace()},
					Spec: appsv1.DeploymentSpec{
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{DNSPolicy: policy, DNSConfig: dnsConfig},
						},
					},
				}
			}

			nodeDaemonSet := func() appsv1.DaemonSet {
				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				ds := appsv1.DaemonSet{}
				key := types.NamespacedName{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace}
				Expect(c.Get(ctx, key, &ds)).NotTo(HaveOccurred())
				return ds
			}

			It("should use the node's resolver when the operator has no explicit dnsConfig", func() {
				Expect(c.Create(ctx, operatorDeployment(corev1.DNSClusterFirstWithHostNet, nil))).NotTo(HaveOccurred())

				ds := nodeDaemonSet()
				Expect(ds.Spec.Template.Spec.DNSPolicy).To(Equal(corev1.DNSDefault))
				Expect(ds.Spec.Template.Spec.DNSConfig).To(BeNil())
			})

			It("should inherit the operator's DNS settings when it has an explicit dnsConfig", func() {
				dnsConfig := &corev1.PodDNSConfig{Nameservers: []string{"10.96.0.10", "169.254.169.253"}}
				Expect(c.Create(ctx, operatorDeployment(corev1.DNSNone, dnsConfig))).NotTo(HaveOccurred())

				ds := nodeDaemonSet()
				Expect(ds.Spec.Template.Spec.DNSPolicy).To(Equal(corev1.DNSNone))
				Expect(ds.Spec.Template.Spec.DNSConfig).To(Equal(dnsConfig))
			})

			It("should use the node's resolver when the operator Deployment is missing", func() {
				ds := nodeDaemonSet()
				Expect(ds.Spec.Template.Spec.DNSPolicy).To(Equal(corev1.DNSDefault))
				Expect(ds.Spec.Template.Spec.DNSConfig).To(BeNil())
			})
		})

		It("degrades with a configuration reason when the extension rejects the configuration", func() {
			mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
			r.ext = rejectingInstallation{coreExtensions.Installation()}

			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).To(HaveOccurred())
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operator.InvalidConfigurationError, "the extension rejected the configuration", mock.Anything, mock.Anything)
		})

		Context("image tests", func() {
			It("should use builtin images", func() {
				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				d := appsv1.Deployment{
					TypeMeta: metav1.TypeMeta{Kind: "Deployment", APIVersion: "v1"},
					ObjectMeta: metav1.ObjectMeta{
						Name:      "calico-kube-controllers",
						Namespace: common.CalicoNamespace,
					},
				}
				Expect(test.GetResource(c, &d)).To(BeNil())
				Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
				controller := test.GetContainer(d.Spec.Template.Spec.Containers, "calico-kube-controllers")
				Expect(controller).ToNot(BeNil())
				Expect(controller.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						components.ComponentCalico.Version)))

				d = appsv1.Deployment{
					TypeMeta: metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
					ObjectMeta: metav1.ObjectMeta{
						Name:      common.TyphaDeploymentName,
						Namespace: common.CalicoNamespace,
					},
				}
				Expect(test.GetResource(c, &d)).To(BeNil())
				Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
				typha := test.GetContainer(d.Spec.Template.Spec.Containers, "calico-typha")
				Expect(typha).ToNot(BeNil())
				Expect(typha.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						components.ComponentCalico.Version)))
				Expect(d.Spec.Template.Spec.InitContainers).To(HaveLen(1))
				csrinit := test.GetContainer(d.Spec.Template.Spec.InitContainers, fmt.Sprintf("%s-key-cert-provisioner", render.TyphaTLSSecretName))
				Expect(csrinit).ToNot(BeNil())
				Expect(csrinit.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						components.ComponentCalico.Version)))

				ds := appsv1.DaemonSet{
					TypeMeta: metav1.TypeMeta{Kind: "DaemonSet", APIVersion: "apps/v1"},
					ObjectMeta: metav1.ObjectMeta{
						Name:      common.NodeDaemonSetName,
						Namespace: common.CalicoNamespace,
					},
				}
				Expect(test.GetResource(c, &ds)).To(BeNil())
				Expect(ds.Spec.Template.Spec.Containers).To(HaveLen(1))
				node := test.GetContainer(ds.Spec.Template.Spec.Containers, "calico-node")
				Expect(node).ToNot(BeNil())
				Expect(node.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalicoNode.Image,
						components.ComponentCalicoNode.Version)))
				Expect(ds.Spec.Template.Spec.InitContainers).To(HaveLen(5))
				fv := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "flexvol-driver")
				Expect(fv).ToNot(BeNil())
				Expect(fv.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						components.ComponentCalico.Version)))
				cni := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "install-cni")
				Expect(cni).ToNot(BeNil())
				Expect(cni.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						components.ComponentCalico.Version)))
				cniPlugins := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "cni-plugins")
				Expect(cniPlugins).ToNot(BeNil())
				Expect(cniPlugins.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalicoCNIPlugins.Image,
						components.ComponentCalicoCNIPlugins.Version)))
				csrinit = test.GetContainer(ds.Spec.Template.Spec.InitContainers, fmt.Sprintf("%s-key-cert-provisioner", render.NodeTLSSecretName))
				Expect(csrinit).ToNot(BeNil())
				Expect(csrinit.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						components.ComponentCalico.Version)))
				bpfInit := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
				Expect(bpfInit).ToNot(BeNil())
				Expect(bpfInit.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalicoNode.Image,
						components.ComponentCalicoNode.Version)))
			})

			It("should use images from imageset", func() {
				imageSet := &operator.ImageSet{
					ObjectMeta: metav1.ObjectMeta{Name: "calico-" + components.CalicoRelease},
					Spec: operator.ImageSetSpec{
						Images: []operator.Image{
							{Image: "calico/calico", Digest: "sha256:calicohash"},
							{Image: "calico/node", Digest: "sha256:nodehash"},
							{Image: "calico/third-party-cni-plugins", Digest: "sha256:cnipluginshash"},
						},
					},
				}
				Expect(c.Create(ctx, imageSet)).ToNot(HaveOccurred())

				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				d := appsv1.Deployment{
					TypeMeta: metav1.TypeMeta{Kind: "Deployment", APIVersion: "v1"},
					ObjectMeta: metav1.ObjectMeta{
						Name:      "calico-kube-controllers",
						Namespace: common.CalicoNamespace,
					},
				}
				Expect(test.GetResource(c, &d)).To(BeNil())
				Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
				controller := test.GetContainer(d.Spec.Template.Spec.Containers, "calico-kube-controllers")
				Expect(controller).ToNot(BeNil())
				Expect(controller.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						"sha256:calicohash")))

				d = appsv1.Deployment{
					TypeMeta: metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
					ObjectMeta: metav1.ObjectMeta{
						Name:      common.TyphaDeploymentName,
						Namespace: common.CalicoNamespace,
					},
				}
				Expect(test.GetResource(c, &d)).To(BeNil())
				Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
				typha := test.GetContainer(d.Spec.Template.Spec.Containers, "calico-typha")
				Expect(typha).ToNot(BeNil())
				Expect(typha.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						"sha256:calicohash")))
				Expect(d.Spec.Template.Spec.InitContainers).To(HaveLen(1))
				csrinit := test.GetContainer(d.Spec.Template.Spec.InitContainers, fmt.Sprintf("%s-key-cert-provisioner", render.TyphaTLSSecretName))
				Expect(csrinit).ToNot(BeNil())
				Expect(csrinit.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						"sha256:calicohash")))

				ds := appsv1.DaemonSet{
					TypeMeta: metav1.TypeMeta{Kind: "DaemonSet", APIVersion: "apps/v1"},
					ObjectMeta: metav1.ObjectMeta{
						Name:      common.NodeDaemonSetName,
						Namespace: common.CalicoNamespace,
					},
				}
				Expect(test.GetResource(c, &ds)).To(BeNil())
				Expect(ds.Spec.Template.Spec.Containers).To(HaveLen(1))
				node := test.GetContainer(ds.Spec.Template.Spec.Containers, "calico-node")
				Expect(node).ToNot(BeNil())
				Expect(node.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalicoNode.Image,
						"sha256:nodehash")))
				Expect(ds.Spec.Template.Spec.InitContainers).To(HaveLen(5))
				fv := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "flexvol-driver")
				Expect(fv).ToNot(BeNil())
				Expect(fv.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						"sha256:calicohash")))
				cni := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "install-cni")
				Expect(cni).ToNot(BeNil())
				Expect(cni.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						"sha256:calicohash")))
				cniPlugins := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "cni-plugins")
				Expect(cniPlugins).ToNot(BeNil())
				Expect(cniPlugins.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalicoCNIPlugins.Image,
						"sha256:cnipluginshash")))
				csrinit = test.GetContainer(ds.Spec.Template.Spec.InitContainers, fmt.Sprintf("%s-key-cert-provisioner", render.NodeTLSSecretName))
				Expect(csrinit).ToNot(BeNil())
				Expect(csrinit.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						"sha256:calicohash")))

				bpfInit := test.GetContainer(ds.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
				Expect(bpfInit).ToNot(BeNil())
				Expect(bpfInit.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s@%s",
						components.CalicoImagePath,
						components.ComponentCalicoNode.Image,
						"sha256:nodehash")))
				inst := operator.Installation{
					ObjectMeta: metav1.ObjectMeta{
						Name: "default",
					},
				}
				Expect(test.GetResource(c, &inst)).To(BeNil())
				Expect(inst.Status.ImageSet).To(Equal("calico-" + components.CalicoRelease))
			})

			It("should error if correct variant imageset with wrong version", func() {
				mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
				imageSet := &operator.ImageSet{
					ObjectMeta: metav1.ObjectMeta{Name: "calico-wrong"},
				}
				Expect(c.Create(ctx, imageSet)).ToNot(HaveOccurred())

				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).Should(HaveOccurred())
			})
			It("should succeed if other variant imageset exists", func() {
				imageSet := &operator.ImageSet{
					ObjectMeta: metav1.ObjectMeta{Name: "other-versiondoesntmatter"},
				}
				Expect(c.Create(ctx, imageSet)).ToNot(HaveOccurred())

				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())
				d := appsv1.Deployment{
					TypeMeta: metav1.TypeMeta{Kind: "Deployment", APIVersion: "v1"},
					ObjectMeta: metav1.ObjectMeta{
						Name:      "calico-kube-controllers",
						Namespace: common.CalicoNamespace,
					},
				}
				Expect(test.GetResource(c, &d)).To(BeNil())
				Expect(d.Spec.Template.Spec.Containers).To(HaveLen(1))
				controller := test.GetContainer(d.Spec.Template.Spec.Containers, "calico-kube-controllers")
				Expect(controller).ToNot(BeNil())
				Expect(controller.Image).To(Equal(
					fmt.Sprintf("some.registry.org/%s%s:%s",
						components.CalicoImagePath,
						components.ComponentCalico.Image,
						components.ComponentCalico.Version)))
			})

			It("should update version", func() {
				instance := &operator.Installation{}
				Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, instance)).NotTo(HaveOccurred())

				instance.Status.CalicoVersion = "v3.14"
				Expect(c.Update(ctx, instance)).NotTo(HaveOccurred())

				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, instance)).NotTo(HaveOccurred())
				Expect(instance.Status.CalicoVersion).To(Equal(components.CalicoRelease))
			})
		})
	})

	Context("Docker EE defaults", func() {
		It("Sets the default ipv4 autodetection method to skipInterface", func() {
			installation := &operator.Installation{
				Spec: operator.InstallationSpec{
					KubernetesProvider: operator.ProviderDockerEE,
				},
			}
			currentPools := v3.IPPoolList{}
			currentPools.Items = append(currentPools.Items, v3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "default-pool-v4"},
				Spec: v3.IPPoolSpec{
					CIDR:         "192.168.0.0/16",
					NATOutgoing:  true,
					BlockSize:    26,
					NodeSelector: "all()",
					VXLANMode:    v3.VXLANModeAlways,
				},
			})
			Expect(MergeAndFillDefaults(installation, nil, &currentPools, operator.Calico)).To(BeNil())
			Expect(installation.Spec.CalicoNetwork.NodeAddressAutodetectionV4.SkipInterface).Should(Equal("^br-.*"))
			Expect(installation.Spec.CalicoNetwork.NodeAddressAutodetectionV6).Should(BeNil())
		})
	})

	DescribeTable("test Node Affinity defaults",
		func(expected bool, provider operator.Provider, result []corev1.NodeSelectorTerm) {
			installation := &operator.Installation{
				Spec: operator.InstallationSpec{
					KubernetesProvider: provider,
				},
			}
			Expect(MergeAndFillDefaults(installation, nil, nil, operator.Calico)).To(BeNil())
			if expected {
				Expect(installation.Spec.TyphaAffinity).ToNot(BeNil())
				Expect(installation.Spec.TyphaAffinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms).Should(Equal(result))
			} else {
				Expect(installation.Spec.TyphaAffinity).To(BeNil())
			}
		},
		Entry("AKS provider sets default",
			true,
			operator.ProviderAKS,
			[]corev1.NodeSelectorTerm{{
				MatchExpressions: []corev1.NodeSelectorRequirement{
					{
						Key:      "type",
						Operator: corev1.NodeSelectorOpNotIn,
						Values:   []string{"virtual-node"},
					},
					{
						Key:      "kubernetes.azure.com/cluster",
						Operator: corev1.NodeSelectorOpExists,
					},
				},
			}},
		),
		Entry("Expect no default value for DockerEE provider",
			false,
			operator.ProviderDockerEE,
			[]corev1.NodeSelectorTerm{},
		),
	)

	Context("node and typha certificates", func() {
		var certificateManager certificatemanager.CertificateManager

		BeforeEach(func() {
			// The schema contains all objects that should be known to the fake client when the test runs.
			scheme = runtime.NewScheme()
			Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
			Expect(appsv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(rbacv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(schedv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
			Expect(storagev1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

			// Create a client that will have a crud interface of k8s objects.
			c = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()
			ctx, cancel = context.WithCancel(context.Background())

			// Create an object we can use throughout the test to do the compliance reconcile loops.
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
			mockStatus.On("ReadyToMonitor")
			mockStatus.On("SetMetaData", mock.Anything).Return()

			// As the parameters in the client changes, we expect the outcomes of the reconcile loops to change.
			r = ReconcileInstallation{
				ext: coreExtensions.Installation(),
				opts: options.ControllerOptions{
					DetectedProvider: operator.ProviderNone,
					Variant:          operator.Calico,
					ClusterDomain:    dns.DefaultClusterDomain,
				},
				config:              nil, // there is no fake for config
				client:              c,
				fieldManager:        managedfields.New(c),
				scheme:              scheme,
				status:              mockStatus,
				typhaAutoscaler:     typhaautoscaler.New(c, common.TyphaDeploymentName, fixedReplicaCounter(1), mockStatus),
				namespaceMigration:  &fakeNamespaceMigration{},
				migrationChecked:    true,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				newComponentHandler: utils.NewComponentHandler,
			}
			r.typhaAutoscaler.Start(ctx)

			cr = &operator.Installation{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: operator.InstallationSpec{
					Variant:  operator.Calico,
					Registry: "some.registry.org/",
				},
				Status: operator.InstallationStatus{
					Variant: operator.Calico,
					Computed: &operator.InstallationSpec{
						Registry: "some.registry.org/",
						// The test is provider agnostic.
						KubernetesProvider: operator.ProviderNone,
					},
				},
			}
			// We start off with a 'standard' installation, with nothing special
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())

			// In most clusters, the IP pool controller is responsible for creating IP pools. The Installation controller waits for this,
			// so we need to create those pools here.
			pool := v3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "default-pool-v4"},
				Spec: v3.IPPoolSpec{
					CIDR:         "192.168.0.0/16",
					NATOutgoing:  true,
					BlockSize:    26,
					NodeSelector: "all()",
					VXLANMode:    v3.VXLANModeAlways,
				},
			}
			Expect(c.Create(ctx, &pool)).NotTo(HaveOccurred())

			var err error
			certificateManager, err = certificatemanager.Create(c, nil, "", common.OperatorNamespace(), certificatemanager.AllowCACreation())
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Create(ctx, certificateManager.KeyPair().Secret(common.OperatorNamespace()))) // Persist the root-ca in the operator namespace.
			Expect(c.Create(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			cancel()
		})

		It("should create node and typha TLS cert secrets if not provided and add OwnerReference to those", func() {
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			secret := &corev1.Secret{}
			cfgMap := &corev1.ConfigMap{}

			Expect(c.Get(ctx, client.ObjectKey{Name: "tigera-ca-bundle", Namespace: common.CalicoNamespace}, cfgMap)).ShouldNot(HaveOccurred())
			Expect(cfgMap.GetOwnerReferences()).To(HaveLen(1))

			Expect(c.Get(ctx, client.ObjectKey{Name: render.NodeTLSSecretName, Namespace: common.OperatorNamespace()}, secret)).ShouldNot(HaveOccurred())
			Expect(secret.GetOwnerReferences()).To(HaveLen(1))

			Expect(c.Get(ctx, client.ObjectKey{Name: render.TyphaTLSSecretName, Namespace: common.OperatorNamespace()}, secret)).ShouldNot(HaveOccurred())
			Expect(secret.GetOwnerReferences()).To(HaveLen(1))
		})

		It("should not add OwnerReference to user supplied node and typha certs", func() {
			testCA := test.MakeTestCA("core-test")
			crtContent := &bytes.Buffer{}
			keyContent := &bytes.Buffer{}
			Expect(testCA.Config.WriteCertConfig(crtContent, keyContent)).NotTo(HaveOccurred())

			// Take CA cert and create ConfigMap
			caConfigMap := &corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      render.TyphaCAConfigMapName,
					Namespace: common.OperatorNamespace(),
				},
				Data: map[string]string{
					render.TyphaCABundleName: crtContent.String(),
				},
			}
			Expect(c.Create(ctx, caConfigMap)).NotTo(HaveOccurred())

			nodeSecret, err := secret.CreateTLSSecret(testCA,
				render.NodeTLSSecretName, common.OperatorNamespace(), "key.key",
				"cert.crt", tls.DefaultCertificateDuration, nil, render.FelixCommonName,
			)
			nodeSecret.Data[render.CommonName] = []byte(render.FelixCommonName)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(c.Create(ctx, nodeSecret)).NotTo(HaveOccurred())

			typhaSecret, err := secret.CreateTLSSecret(testCA,
				render.TyphaTLSSecretName, common.OperatorNamespace(), "key.key",
				"cert.crt", tls.DefaultCertificateDuration, nil, render.TyphaCommonName,
			)
			typhaSecret.Data[render.CommonName] = []byte(render.TyphaCommonName)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(c.Create(ctx, typhaSecret)).NotTo(HaveOccurred())

			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			Expect(test.GetResource(c, nodeSecret)).To(BeNil())
			Expect(nodeSecret.GetOwnerReferences()).To(HaveLen(0))

			Expect(test.GetResource(c, typhaSecret)).To(BeNil())
			Expect(typhaSecret.GetOwnerReferences()).To(HaveLen(0))
		})
	})

	Context("Reconcile tests", func() {
		createNodeDaemonSet := func() {
			Expect(c.Create(
				ctx,
				&appsv1.DaemonSet{
					ObjectMeta: metav1.ObjectMeta{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace},
					Spec: appsv1.DaemonSetSpec{
						Template: corev1.PodTemplateSpec{
							ObjectMeta: metav1.ObjectMeta{},
							Spec: corev1.PodSpec{
								Containers: []corev1.Container{{Name: render.CalicoNodeObjectName}},
							},
						},
					},
				})).NotTo(HaveOccurred())
		}

		BeforeEach(func() {
			// The schema contains all objects that should be known to the fake client when the test runs.
			scheme = runtime.NewScheme()
			Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
			Expect(appsv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(rbacv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(schedv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
			Expect(storagev1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
			Expect(discoveryv1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

			// Create a client that will have a crud interface of k8s objects.
			c = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()
			ctx, cancel = context.WithCancel(context.Background())

			// Create an object we can use throughout the test to do the core reconcile loops.
			mockStatus = &status.MockStatus{}
			mockStatus.On("AddDaemonsets", mock.Anything).Return()
			mockStatus.On("AddDeployments", mock.Anything).Return()
			mockStatus.On("IsAvailable").Return(true)
			mockStatus.On("OnCRFound").Return()
			mockStatus.On("ClearDegraded")
			mockStatus.On("SetWarning", mock.Anything, mock.Anything).Return()
			mockStatus.On("ClearWarning", mock.Anything).Return()
			mockStatus.On("AddCertificateSigningRequests", mock.Anything)
			mockStatus.On("ReadyToMonitor")
			mockStatus.On("SetMetaData", mock.Anything).Return()

			// As the parameters in the client changes, we expect the outcomes of the reconcile loops to change.
			r = ReconcileInstallation{
				ext: coreExtensions.Installation(),
				opts: options.ControllerOptions{
					DetectedProvider: operator.ProviderNone,
					Variant:          operator.Calico,
					ShutdownContext:  ctx,
				},
				config:              nil, // there is no fake for config
				client:              c,
				fieldManager:        managedfields.New(c),
				scheme:              scheme,
				status:              mockStatus,
				typhaAutoscaler:     typhaautoscaler.New(c, common.TyphaDeploymentName, fixedReplicaCounter(1), mockStatus),
				namespaceMigration:  &fakeNamespaceMigration{},
				migrationChecked:    true,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				newComponentHandler: utils.NewComponentHandler,
			}

			r.typhaAutoscaler.Start(ctx)
			ca, err := tls.MakeCA("test")
			Expect(err).NotTo(HaveOccurred())
			cert, _, _ := ca.Config.GetPEMBytes() // create a valid pem block

			// In most clusters, the IP pool controller is responsible for creating IP pools. The Installation controller waits for this,
			// so we need to create those pools here.
			pool := v3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "default-pool-v4"},
				Spec: v3.IPPoolSpec{
					CIDR:         "192.168.0.0/16",
					NATOutgoing:  true,
					BlockSize:    26,
					NodeSelector: "all()",
					VXLANMode:    v3.VXLANModeAlways,
				},
			}
			Expect(c.Create(ctx, &pool)).NotTo(HaveOccurred())

			// We start off with a 'standard' installation, with nothing special
			cr = &operator.Installation{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: operator.InstallationSpec{
					Variant:               operator.Calico,
					Registry:              "some.registry.org/",
					CertificateManagement: &operator.CertificateManagement{CACert: cert},
					ImagePullSecrets: []corev1.LocalObjectReference{{
						Name: "tigera-pull-secret",
					}},
				},
				Status: operator.InstallationStatus{},
			}
			Expect(c.Create(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())
			pullSecrets := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tigera-pull-secret", Namespace: common.OperatorNamespace()}}
			Expect(c.Create(ctx, pullSecrets)).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			cancel()
		})

		Context("with LinuxDataplane=Nftables", func() {
			BeforeEach(func() {
				By("Setting the dataplane to nftables in the Installation")
				nft := operator.LinuxDataplaneNftables
				cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{
					LinuxDataplane: &nft,
				}
				Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			})

			It("should set NFTablesMode to Enabled on FelixConfiguration", func() {
				By("r.Reconcile()")
				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				By("Checking that the FelixConfiguration has NFTablesMode Enabled")
				fc := &v3.FelixConfiguration{}
				err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
				Expect(err).ShouldNot(HaveOccurred())
				Expect(fc.Spec.NFTablesMode).ToNot(BeNil())
				Expect(*fc.Spec.NFTablesMode).To(Equal(v3.NFTablesModeAuto))
			})

			It("should set NFTablesMode to Disabled if nftables mode is changed", func() {
				// Reconcile. This should set NFTablesMode to true.
				_, err := r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				// Set the dataplane to IPTables.
				err = c.Get(ctx, types.NamespacedName{Name: "default"}, cr)
				Expect(err).ShouldNot(HaveOccurred())
				ipt := operator.LinuxDataplaneIptables
				cr.Spec.CalicoNetwork.LinuxDataplane = &ipt
				Expect(c.Update(ctx, cr)).NotTo(HaveOccurred())

				// Reconcile again. This should disble NFTablesMode.
				_, err = r.Reconcile(ctx, reconcile.Request{})
				Expect(err).ShouldNot(HaveOccurred())

				By("checking that the FelixConfiguration has NFTablesMode Disabled")
				fc := &v3.FelixConfiguration{}
				err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
				Expect(err).ShouldNot(HaveOccurred())
				Expect(fc.Spec.NFTablesMode).NotTo(BeNil())
				Expect(*fc.Spec.NFTablesMode).To(Equal(v3.NFTablesMode(v3.NFTablesModeDisabled)))
			})
		})

		Context("with LinuxDataplane=BPF and BPFNetworkBootstrap=Enabled", func() {
			createResource := func(obj client.Object) {
				Expect(c.Create(ctx, obj)).NotTo(HaveOccurred())
			}
			createK8sSvcEpConfigMap := func() {
				createResource(
					&corev1.ConfigMap{
						ObjectMeta: metav1.ObjectMeta{Name: render.K8sSvcEndpointConfigMapName, Namespace: common.OperatorNamespace()},
						Data: map[string]string{
							"KUBERNETES_SERVICE_HOST": "10.96.0.1",
							"KUBERNETES_SERVICE_PORT": "443",
						},
					})
			}
			createK8sService := func() {
				createResource(
					&corev1.Service{
						ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default"},
						Spec: corev1.ServiceSpec{
							IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
							ClusterIP:  "1.2.3.4",
							Ports: []corev1.ServicePort{
								{Name: "https", Port: 443, TargetPort: intstr.FromInt32(443)},
							},
						},
					})
			}
			createEndpointSlice := func() {
				createResource(
					&discoveryv1.EndpointSlice{
						ObjectMeta:  metav1.ObjectMeta{Name: "kubernetes-epv4", Namespace: "default", Labels: map[string]string{"kubernetes.io/service-name": "kubernetes"}},
						AddressType: discoveryv1.AddressTypeIPv4,
						Endpoints: []discoveryv1.Endpoint{
							{Addresses: []string{"5.6.7.8", "5.6.7.9", "5.6.7.10"}},
						},
						Ports: []discoveryv1.EndpointPort{{Port: ptr.To(int32(6443))}},
					})
			}

			When("the LinuxDataplane is not BPF", func() {
				It("should fail if BPFNetworkBootstrap is enabled", func() {
					By("Setting the dataplane to Iptables and enabling network bootstrap")
					mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()

					ipt := operator.LinuxDataplaneIptables
					enabled := operator.BPFNetworkBootstrapEnabled
					cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{
						LinuxDataplane:      &ipt,
						BPFNetworkBootstrap: &enabled,
					}
					Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())

					By("Creating the other required resources")
					createK8sService()
					createEndpointSlice()

					By("r.Reconcile()")
					_, err := r.Reconcile(ctx, reconcile.Request{})
					Expect(err).Should(HaveOccurred())
					Expect(err.Error()).To(ContainSubstring("bpfNetworkBootstrap is enabled but linuxDataplane is not set to BPF"))
				})
			})

			When("the LinuxDataplane is BPF", func() {
				BeforeEach(func() {
					By("Setting the dataplane to BPF and Enabling network bootstrap")
					mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()

					bpf := operator.LinuxDataplaneBPF
					enabled := operator.BPFNetworkBootstrapEnabled
					cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{
						LinuxDataplane:      &bpf,
						BPFNetworkBootstrap: &enabled,
					}
					Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
				})
				DescribeTable("should fail if requirements are not met",
					func(funcs []func(), expectedErrorSubstring string) {
						for _, f := range funcs {
							f()
						}
						By("r.Reconcile()")
						_, err := r.Reconcile(ctx, reconcile.Request{})
						Expect(err).Should(HaveOccurred())
						Expect(err.Error()).To(ContainSubstring(expectedErrorSubstring))
					},
					Entry("kubernetes service endpoint is already defined",
						[]func(){createK8sSvcEpConfigMap, createK8sService, createEndpointSlice},
						"kubernetes service endpoint is defined by the kubernetes-service-endpoints ConfigMap",
					),
					Entry("kubernetes service not found",
						[]func(){createEndpointSlice}, "failed to get kubernetes service",
					),
					Entry("kubernetes endpoint slices not found",
						[]func(){createK8sService}, "failed to get kubernetes endpoint slices",
					),
				)

				It("should set NFTablesMode to Enabled on FelixConfiguration", func() {
					createK8sService()
					createEndpointSlice()

					By("r.Reconcile()")
					_, err := r.Reconcile(ctx, reconcile.Request{})
					Expect(err).ShouldNot(HaveOccurred())

					By("Checking that the FelixConfiguration has NFTablesMode Enabled")
					fc := &v3.FelixConfiguration{}
					err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
					Expect(err).ShouldNot(HaveOccurred())
					Expect(fc.Spec.NFTablesMode).ToNot(BeNil())
					Expect(*fc.Spec.NFTablesMode).To(Equal(v3.NFTablesMode(v3.NFTablesModeEnabled)))
				})

				It("should push env vars to ebpf-bootstrap", func() {
					createK8sService()
					createEndpointSlice()

					By("r.Reconcile()")
					_, err := r.Reconcile(ctx, reconcile.Request{})
					Expect(err).ShouldNot(HaveOccurred())

					By("Checking that the Installation has the right config")
					install := &operator.Installation{}
					err = c.Get(ctx, types.NamespacedName{Name: "default"}, install)
					Expect(err).ShouldNot(HaveOccurred())
					Expect(install.Spec.CalicoNetwork).ToNot(BeNil())
					Expect(install.Spec.CalicoNetwork.BPFNetworkBootstrap).ToNot(BeNil())
					Expect(*install.Spec.CalicoNetwork.BPFNetworkBootstrap).To(Equal(operator.BPFNetworkBootstrapEnabled))
					Expect(install.Spec.BPFNetworkBootstrapEnabled()).To(BeTrue())

					By("Checking that the FelixConfiguration has BPF Enabled")
					fc := &v3.FelixConfiguration{}
					err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
					Expect(err).ShouldNot(HaveOccurred())
					Expect(fc.Spec.BPFEnabled).ToNot(BeNil())
					Expect(*fc.Spec.BPFEnabled).To(BeTrue())

					By("Checking ebpf-bootstrap init container has correct env vars")
					calicoNode := &appsv1.DaemonSet{}
					err = c.Get(ctx, types.NamespacedName{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace}, calicoNode)
					Expect(err).ShouldNot(HaveOccurred())
					initContainer := test.GetContainer(calicoNode.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
					Expect(initContainer).NotTo(BeNil())
					Expect(initContainer.Name).To(Equal("ebpf-bootstrap"))
					Expect(initContainer.Env).To(ContainElements(
						corev1.EnvVar{Name: "KUBERNETES_SERVICE_IPS_PORTS", Value: "1.2.3.4:443"},
						corev1.EnvVar{Name: "KUBERNETES_APISERVER_ENDPOINTS", Value: "5.6.7.8:6443,5.6.7.9:6443,5.6.7.10:6443"},
					))
				})
				It("should support dual-stack clusters - IPv4 and IPv6", func() {
					Expect(c.Create(
						ctx,
						&corev1.Service{
							ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default"},
							Spec: corev1.ServiceSpec{
								IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol},
								ClusterIPs: []string{"1.2.3.4", "fd00::1"},
								Ports: []corev1.ServicePort{
									{Name: "https", Port: 443, TargetPort: intstr.FromInt32(443)},
								},
							},
						})).NotTo(HaveOccurred())
					Expect(c.Create(
						ctx,
						&discoveryv1.EndpointSlice{
							ObjectMeta:  metav1.ObjectMeta{Name: "kubernetes-ep1", Namespace: "default", Labels: map[string]string{"kubernetes.io/service-name": "kubernetes"}},
							AddressType: discoveryv1.AddressTypeIPv4,
							Endpoints: []discoveryv1.Endpoint{
								{Addresses: []string{"5.6.7.8", "5.6.7.9", "5.6.7.10"}},
							},
							Ports: []discoveryv1.EndpointPort{{Port: ptr.To(int32(6443))}},
						})).NotTo(HaveOccurred())
					Expect(c.Create(
						ctx,
						&discoveryv1.EndpointSlice{
							ObjectMeta:  metav1.ObjectMeta{Name: "kubernetes-ep2", Namespace: "default", Labels: map[string]string{"kubernetes.io/service-name": "kubernetes"}},
							AddressType: discoveryv1.AddressTypeIPv6,
							Endpoints: []discoveryv1.Endpoint{
								{Addresses: []string{"fd00::1", "fd00::2", "fd00::3"}},
							},
							Ports: []discoveryv1.EndpointPort{{Port: ptr.To(int32(6443))}},
						})).NotTo(HaveOccurred())

					By("r.Reconcile()")
					_, err := r.Reconcile(ctx, reconcile.Request{})
					Expect(err).ShouldNot(HaveOccurred())

					By("Checking ebpf-bootstrap init container has correct env vars")
					calicoNode := &appsv1.DaemonSet{}
					err = c.Get(ctx, types.NamespacedName{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace}, calicoNode)
					Expect(err).ShouldNot(HaveOccurred())
					initContainer := test.GetContainer(calicoNode.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
					Expect(initContainer).NotTo(BeNil())
					Expect(initContainer.Name).To(Equal("ebpf-bootstrap"))
					Expect(initContainer.Env).To(ContainElements(
						corev1.EnvVar{Name: "KUBERNETES_SERVICE_IPS_PORTS", Value: "1.2.3.4:443,[fd00::1]:443"},
						corev1.EnvVar{Name: "KUBERNETES_APISERVER_ENDPOINTS", Value: "5.6.7.8:6443,5.6.7.9:6443,5.6.7.10:6443,[fd00::1]:6443,[fd00::2]:6443,[fd00::3]:6443"},
					))
				})
			})
		})

		It("should push 'CALICO_CGROUP_PATH' env var to ebpf-bootstrap if specified in FelixConfiguration", func() {
			customPath := "/foo/bar/path"
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
				Spec: v3.FelixConfigurationSpec{
					CgroupV2Path: customPath,
				},
			}
			Expect(c.Create(ctx, fc)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())

			By("r.Reconcile()")
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			By("Checking ebpf-bootstrap init container has correct env var")
			calicoNode := &appsv1.DaemonSet{}
			err = c.Get(ctx, types.NamespacedName{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace}, calicoNode)
			Expect(err).ShouldNot(HaveOccurred())
			initContainer := test.GetContainer(calicoNode.Spec.Template.Spec.InitContainers, "ebpf-bootstrap")
			Expect(initContainer).NotTo(BeNil())
			Expect(initContainer.Name).To(Equal("ebpf-bootstrap"))
			Expect(initContainer.Env).To(ContainElements(
				corev1.EnvVar{Name: "CALICO_CGROUP_PATH", Value: customPath},
			))
		})

		It("should Reconcile with default config", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// We should get a felix configuration with the health port defaulted (but nothing else).
			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.HealthPort).NotTo(BeNil())
			Expect(*fc.Spec.HealthPort).To(Equal(9099))

			// This is only set on EKS / GKE.
			Expect(fc.Spec.RouteTableRange).To(BeNil())

			// Should set the BPFEnabled field.
			Expect(fc.Spec.BPFEnabled).NotTo(BeNil())
			Expect(*fc.Spec.BPFEnabled).To(BeFalse())
		})

		It("should reconcile namespace, role binding and pull secrets", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			result, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(0 * time.Second))

			namespace := corev1.Namespace{
				TypeMeta: metav1.TypeMeta{Kind: "Namespace", APIVersion: "v1"},
			}
			Expect(c.Get(ctx, client.ObjectKey{
				Name: common.CalicoNamespace,
			}, &namespace)).NotTo(HaveOccurred())
			Expect(namespace.Labels["pod-security.kubernetes.io/enforce"]).To(Equal("privileged"))
			Expect(namespace.Labels["pod-security.kubernetes.io/enforce-version"]).To(Equal("latest"))

			// Expect operator role binding to be created
			rb := rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{},
			}
			Expect(c.Get(ctx, client.ObjectKey{
				Name:      render.TigeraOperatorSecrets,
				Namespace: common.CalicoNamespace,
			}, &rb)).NotTo(HaveOccurred())
			Expect(rb.OwnerReferences).To(HaveLen(1))
			ownerRoleBinding := rb.OwnerReferences[0]
			Expect(ownerRoleBinding.Kind).To(Equal("Installation"))

			// Expect pull secrets to be created
			pullSecrets := corev1.Secret{
				TypeMeta: metav1.TypeMeta{Kind: "Secret", APIVersion: "v1"},
			}
			Expect(c.Get(ctx, client.ObjectKey{
				Name:      "tigera-pull-secret",
				Namespace: common.CalicoNamespace,
			}, &pullSecrets)).NotTo(HaveOccurred())
			Expect(pullSecrets.OwnerReferences).To(HaveLen(1))
			pullSecret := pullSecrets.OwnerReferences[0]
			Expect(pullSecret.Kind).To(Equal("Installation"))
		})

		It("should poll for teardown progress while the Installation is being deleted", func() {
			mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return().Maybe()

			// A healthy reconcile settles with no requeue, so nothing polls for progress.
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			result, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeZero())

			// Delete the Installation while it still holds its finalizers, which leaves it terminating.
			Expect(c.Get(ctx, utils.DefaultInstanceKey, cr)).NotTo(HaveOccurred())
			Expect(cr.Finalizers).To(ContainElement(render.OperatorCompleteFinalizer))
			Expect(c.Delete(ctx, cr)).NotTo(HaveOccurred())

			// Teardown waits on objects the controller doesn't watch, so the reconcile has to come back on its own.
			result, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(utils.FinalizerRemovalRetry))

			// The Installation is still there, so teardown hasn't finished.
			Expect(c.Get(ctx, utils.DefaultInstanceKey, cr)).NotTo(HaveOccurred())
			Expect(cr.DeletionTimestamp).NotTo(BeNil())
		})

		It("should not poll once the Installation is gone", func() {
			result, err := r.pollWhileTerminating(ctx, reconcile.Result{})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeZero())
		})

		It("should not poll while the Installation isn't being deleted", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			result, err := r.pollWhileTerminating(ctx, reconcile.Result{})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeZero())
		})

		It("should keep a requeue that is already sooner than the poll", func() {
			cr.Finalizers = []string{render.OperatorCompleteFinalizer}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			Expect(c.Delete(ctx, cr)).NotTo(HaveOccurred())

			result, err := r.pollWhileTerminating(ctx, reconcile.Result{RequeueAfter: time.Second})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(time.Second))

			result, err = r.pollWhileTerminating(ctx, reconcile.Result{RequeueAfter: utils.StandardRetry})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(utils.FinalizerRemovalRetry))
		})

		It("should not patch FelixConfig and BGPConfig when ClusterRouteMode not set", func() {
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.ProgramClusterRoutes).To(BeNil())

			bgpConfig := &v3.BGPConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)
			Expect(err).Should(HaveOccurred())
		})

		It("should take both cluster routing values back when ClusterRoutingMode is removed", func() {
			bird := operator.ClusterRoutingModeBIRD
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{ClusterRoutingMode: &bird}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, fc)).NotTo(HaveOccurred())
			Expect(fc.Spec.ProgramClusterRoutes).To(Equal(ptr.To("Disabled")))
			bgpConfig := &v3.BGPConfiguration{}
			Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)).NotTo(HaveOccurred())
			Expect(bgpConfig.Spec.ProgramClusterRoutes).To(Equal(ptr.To("Enabled")))

			Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, cr)).NotTo(HaveOccurred())
			cr.Spec.CalicoNetwork.ClusterRoutingMode = nil
			Expect(c.Update(ctx, cr)).NotTo(HaveOccurred())
			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// Felix and BIRD have to give the routes up together.  One retracting alone leaves
			// both programming the IPIP routes, which is worse than leaving both stale.
			fc = &v3.FelixConfiguration{}
			Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, fc)).NotTo(HaveOccurred())
			Expect(fc.Spec.ProgramClusterRoutes).To(BeNil())
			bgpConfig = &v3.BGPConfiguration{}
			Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)).NotTo(HaveOccurred())
			Expect(bgpConfig.Spec.ProgramClusterRoutes).To(BeNil())
		})

		It("should correctly patch FelixConfig and BGPConfig with ClusterRouteMode set to BIRD", func() {
			bird := operator.ClusterRoutingModeBIRD
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{ClusterRoutingMode: &bird}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*fc.Spec.ProgramClusterRoutes).To(Equal("Disabled"))

			bgpConfig := &v3.BGPConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(bgpConfig.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*bgpConfig.Spec.ProgramClusterRoutes).To(Equal("Enabled"))
		})

		It("should correctly patch FelixConfig and BGPConfig with ClusterRouteMode set to Felix", func() {
			felix := operator.ClusterRoutingModeFelix
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{ClusterRoutingMode: &felix}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*fc.Spec.ProgramClusterRoutes).To(Equal("Enabled"))

			bgpConfig := &v3.BGPConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(bgpConfig.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*bgpConfig.Spec.ProgramClusterRoutes).To(Equal("Disabled"))
		})

		It("should correctly patch FelixConfig and BGPConfig with ClusterRouteMode set to FelixIPIPOnly", func() {
			felixIPIPOnly := operator.ClusterRoutingModeFelixIPIPOnly
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{ClusterRoutingMode: &felixIPIPOnly}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*fc.Spec.ProgramClusterRoutes).To(Equal("EnabledIPIPOnly"))

			bgpConfig := &v3.BGPConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(bgpConfig.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*bgpConfig.Spec.ProgramClusterRoutes).To(Equal("EnabledNoEncapOnly"))
		})

		It("should create the default BGPConfig and FelixConfig with ClusterRoutingMode set", func() {
			bgpConfig := &v3.BGPConfiguration{}
			err := c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)
			Expect(err).Should(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).Should(HaveOccurred())

			felix := operator.ClusterRoutingModeFelix
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{ClusterRoutingMode: &felix}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*fc.Spec.ProgramClusterRoutes).To(Equal("Enabled"))

			bgpConfig = &v3.BGPConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, bgpConfig)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(bgpConfig.Spec.ProgramClusterRoutes).NotTo(BeNil())
			Expect(*bgpConfig.Spec.ProgramClusterRoutes).To(Equal("Disabled"))
		})

		It("should set vxlanVNI to 10000 when provider is DockerEE", func() {
			cr.Spec.KubernetesProvider = operator.ProviderDockerEE
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.VXLANVNI).NotTo(BeNil())
			Expect(*fc.Spec.VXLANVNI).To(Equal(10000))
		})

		It("should set vxlanPort to 8472 and nftables to disabled when provider is DockerEE and BPF is enabled", func() {
			cr.Spec.KubernetesProvider = operator.ProviderDockerEE
			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())
			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.VXLANPort).NotTo(BeNil())
			Expect(*fc.Spec.VXLANPort).To(Equal(8472))
			Expect(fc.Spec.NFTablesMode).NotTo(BeNil())
			Expect(*fc.Spec.NFTablesMode).To(Equal(v3.NFTablesMode(v3.NFTablesModeDisabled)))
		})

		It("should set bpfHostConntrackByPass to false when provider is DockerEE and BPF enabled", func() {
			cr.Spec.KubernetesProvider = operator.ProviderDockerEE
			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFHostConntrackBypass).NotTo(BeNil())
			Expect(*fc.Spec.BPFHostConntrackBypass).To(BeFalse())
		})

		It("should set BPFKubeProxyHealthzPort to 0 when BPF is enabled and operator does not manage kube-proxy", func() {
			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFKubeProxyHealthzPort).NotTo(BeNil())
			Expect(*fc.Spec.BPFKubeProxyHealthzPort).To(Equal(0))
		})

		It("should not set BPFKubeProxyHealthzPort when BPF is disabled", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFKubeProxyHealthzPort).To(BeNil())
		})

		It("should not set BPFKubeProxyHealthzPort when BPF is enabled and operator manages kube-proxy", func() {
			network := operator.LinuxDataplaneBPF
			kpManagement := operator.KubeProxyManagementEnabled
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{
				LinuxDataplane:      &network,
				KubeProxyManagement: &kpManagement,
			}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFKubeProxyHealthzPort).To(BeNil())
		})

		It("should not overwrite an existing user-set BPFKubeProxyHealthzPort", func() {
			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}

			userPort := 12345
			Expect(c.Create(ctx, &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       v3.FelixConfigurationSpec{BPFKubeProxyHealthzPort: &userPort},
			})).NotTo(HaveOccurred())

			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFKubeProxyHealthzPort).NotTo(BeNil())
			Expect(*fc.Spec.BPFKubeProxyHealthzPort).To(Equal(12345))
		})

		It("should not set BPFKubeProxyHealthzPort while calico-node is still on an older version", func() {
			// A calico-node DaemonSet is already running and the status reports no version
			// yet, so nodes may predate the value.
			createNodeDaemonSet()

			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFKubeProxyHealthzPort).To(BeNil())
		})

		It("should set BPFKubeProxyHealthzPort once calico-node reports the target version", func() {
			createNodeDaemonSet()

			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())

			cr.Status.Variant = operator.Calico
			cr.Status.CalicoVersion = components.CalicoRelease
			Expect(c.Status().Update(ctx, cr)).NotTo(HaveOccurred())

			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFKubeProxyHealthzPort).NotTo(BeNil())
			Expect(*fc.Spec.BPFKubeProxyHealthzPort).To(Equal(0))
		})

		It("should not set BPFKubeProxyHealthzPort while the kube-system migration is pending", func() {
			// calico-node pods from the manifest install are still serving nodes out of
			// kube-system, so the operator's own DaemonSet says nothing about them.
			r.namespaceMigration = &fakeNamespaceMigration{needsMigration: true}

			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(fc.Spec.BPFKubeProxyHealthzPort).To(BeNil())
		})

		It("should set BPFEnabled to ture on FelixConfiguration if BPF is enabled on installation", func() {
			createNodeDaemonSet()

			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			// Should set the BPFEnabled field.
			Expect(fc.Spec.BPFEnabled).NotTo(BeNil())
			Expect(*fc.Spec.BPFEnabled).To(BeTrue())
		})

		It("should set BPFEnabled to true on FelixConfiguration on a fresh install in BPF Mode", func() {
			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			// Should set the BPFEnabled field.
			Expect(fc.Spec.BPFEnabled).NotTo(BeNil())
			Expect(*fc.Spec.BPFEnabled).To(BeTrue())
		})

		It("should set BPFEnabled to false on FelixConfiguration if BPF is disabled on installation", func() {
			createNodeDaemonSet()

			// Enable BPF.
			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			// Should set the BPFEnabled field.
			Expect(fc.Spec.BPFEnabled).NotTo(BeNil())
			Expect(*fc.Spec.BPFEnabled).To(BeTrue())

			// Set dataplane to IPTables.
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, cr)
			Expect(err).ShouldNot(HaveOccurred())
			network = operator.LinuxDataplaneIptables
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Update(ctx, cr)).NotTo(HaveOccurred())
			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc = &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			// Should set the BPFEnabled field.
			Expect(fc.Spec.BPFEnabled).NotTo(BeNil())
			Expect(*fc.Spec.BPFEnabled).To(BeFalse())
		})

		It("should set BPFEnabled on FelixConfiguration if FELIX_BPFENABLED Env var is set by old version of operator", func() {
			createNodeDaemonSet()

			ds := &appsv1.DaemonSet{}
			err := c.Get(ctx,
				types.NamespacedName{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace},
				ds)
			Expect(err).NotTo(HaveOccurred())
			ds.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{
				{Name: "FELIX_BPFENABLED", Value: "true", ValueFrom: nil},
			}
			Expect(c.Update(ctx, ds)).NotTo(HaveOccurred())

			network := operator.LinuxDataplaneBPF
			cr.Spec.CalicoNetwork = &operator.CalicoNetworkSpec{LinuxDataplane: &network}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())

			// Should set the BPFEnabled field.
			Expect(fc.Spec.BPFEnabled).NotTo(BeNil())
			Expect(*fc.Spec.BPFEnabled).To(BeTrue())
		})

		It("should Reconcile with AWS CNI config", func() {
			cr.Spec.CNI = &operator.CNISpec{Type: operator.PluginAmazonVPC}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// Check that FelixConfiguration is created with RouteTableRange
			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.RouteTableRange).NotTo(BeNil())
			Expect(*fc.Spec.RouteTableRange).To(Equal(v3.RouteTableRange{Min: 65, Max: 99}))
		})

		It("should Reconcile with GKE CNI config", func() {
			cr.Spec.CNI = &operator.CNISpec{Type: operator.PluginGKE}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// Check that FelixConfiguration is created with RouteTableRange
			fc := &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.RouteTableRange).NotTo(BeNil())
			Expect(*fc.Spec.RouteTableRange).To(Equal(v3.RouteTableRange{Min: 10, Max: 250}))
		})

		It("should Reconcile with AWS CNI and not change existing FelixConfig", func() {
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
				Spec: v3.FelixConfigurationSpec{
					RouteTableRange:   &v3.RouteTableRange{Min: 15, Max: 55},
					LogSeverityScreen: "Error",
				},
			}
			err := c.Create(ctx, fc)
			Expect(err).ShouldNot(HaveOccurred())
			cr.Spec.CNI = &operator.CNISpec{Type: operator.PluginAmazonVPC}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// Check that FelixConfiguration has not changed
			fc = &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.RouteTableRange).NotTo(BeNil())
			Expect(*fc.Spec.RouteTableRange).To(Equal(v3.RouteTableRange{Min: 15, Max: 55}))
			Expect(fc.Spec.LogSeverityScreen).To(Equal("Error"))
		})

		It("should Reconcile with AWS CNI and update existing FelixConfig", func() {
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
				Spec: v3.FelixConfigurationSpec{
					LogSeverityScreen: "Error",
				},
			}
			err := c.Create(ctx, fc)
			Expect(err).ShouldNot(HaveOccurred())
			cr.Spec.CNI = &operator.CNISpec{Type: operator.PluginAmazonVPC}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// Check that FelixConfiguration is created with RouteTableRange
			fc = &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.RouteTableRange).NotTo(BeNil())
			Expect(*fc.Spec.RouteTableRange).To(Equal(v3.RouteTableRange{Min: 65, Max: 99}))
			Expect(fc.Spec.LogSeverityScreen).To(Equal("Error"))
		})

		It("should Reconcile with FelixConfig natPortRange set", func() {
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
				Spec: v3.FelixConfigurationSpec{
					NATPortRange: &numorstring.Port{MinPort: 15, MaxPort: 55},
				},
			}
			err := c.Create(ctx, fc)
			Expect(err).ShouldNot(HaveOccurred())
			cr.Spec.CNI = &operator.CNISpec{Type: operator.PluginAmazonVPC}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err = r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// Check that FelixConfiguration has not changed
			fc = &v3.FelixConfiguration{}
			err = c.Get(ctx, types.NamespacedName{Name: "default"}, fc)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(fc.Spec.NATPortRange).NotTo(BeNil())
			Expect(*fc.Spec.NATPortRange).To(Equal(numorstring.Port{MinPort: 15, MaxPort: 55}))
		})

		It("should Reconcile with GKE and create a resource quota", func() {
			cr.Spec.KubernetesProvider = operator.ProviderGKE
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			rq := corev1.ResourceQuota{
				TypeMeta: metav1.TypeMeta{Kind: "ResourceQuota", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "calico-critical-pods",
					Namespace: common.CalicoNamespace,
				},
			}
			Expect(test.GetResource(c, &rq)).To(BeNil())
		})

		It("should Reconcile with no active operator ConfigMap", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			cm := corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "active-operator",
					Namespace: common.CalicoNamespace,
				},
			}
			Expect(test.GetResource(c, &cm)).To(BeNil())
			Expect(cm.Data["active-namespace"]).To(Equal("tigera-operator"))
		})

		It("should exit Reconcile when active operator is a different namespace", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, &corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "active-operator",
					Namespace: common.CalicoNamespace,
				},
				Data: map[string]string{"active-namespace": "other-namespace"},
			})).NotTo(HaveOccurred())

			exited := false
			osExitOverride = func(_ int) { exited = true }
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).Should(HaveOccurred())
			Expect(exited).Should(BeTrue())
		})

		It("should not exit Reconcile when active operator is current namespace", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, &corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "active-operator",
					Namespace: common.CalicoNamespace,
				},
				Data: map[string]string{"active-namespace": "tigera-operator"},
			})).NotTo(HaveOccurred())

			exited := false
			osExitOverride = func(_ int) { exited = false }
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())
			Expect(exited).Should(BeFalse())
			cm := corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "active-operator",
					Namespace: common.CalicoNamespace,
				},
			}
			Expect(test.GetResource(c, &cm)).To(BeNil())
			Expect(cm.Data["active-namespace"]).To(Equal("tigera-operator"))
		})

		It("should not overwrite active-operator CM when it already exists", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, &corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "active-operator",
					Namespace: common.CalicoNamespace,
				},
				Data: map[string]string{
					"active-namespace": "tigera-operator",
					"extra-dummy":      "dummy-value",
				},
			})).NotTo(HaveOccurred())

			exited := false
			osExitOverride = func(_ int) { exited = false }
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())
			Expect(exited).Should(BeFalse())
			cm := corev1.ConfigMap{
				TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "active-operator",
					Namespace: common.CalicoNamespace,
				},
			}
			Expect(test.GetResource(c, &cm)).To(BeNil())
			Expect(cm.Data["active-namespace"]).To(Equal("tigera-operator"))
			Expect(cm.Data).To(HaveKey("extra-dummy"))
		})

		It("should reconcile with creating new installation status condition with one item", func() {
			generation := int64(2)
			ts := &operator.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "calico"},
				Spec:       operator.TigeraStatusSpec{},
				Status: operator.TigeraStatusStatus{
					Conditions: []operator.TigeraStatusCondition{
						{
							Type:               operator.ComponentAvailable,
							Status:             operator.ConditionTrue,
							Reason:             string(operator.AllObjectsAvailable),
							Message:            "All Objects are available",
							ObservedGeneration: generation,
						},
					},
				},
			}
			Expect(c.Create(ctx, ts)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "calico",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())

			err = c.Get(ctx, types.NamespacedName{Name: "default"}, cr)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cr.Status.Conditions).To(HaveLen(1))

			Expect(cr.Status.Conditions[0].Type).To(Equal("Ready"))
			Expect(string(cr.Status.Conditions[0].Status)).To(Equal(string(operator.ConditionTrue)))
			Expect(cr.Status.Conditions[0].Reason).To(Equal(string(operator.AllObjectsAvailable)))
			Expect(cr.Status.Conditions[0].Message).To(Equal("All Objects are available"))
		})

		It("should reconcile with Empty tigera status condition", func() {
			ts := &operator.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "calico"},
				Spec:       operator.TigeraStatusSpec{},
				Status:     operator.TigeraStatusStatus{},
			}
			Expect(c.Create(ctx, ts)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "calico",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())

			err = c.Get(ctx, types.NamespacedName{Name: "default"}, cr)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cr.Status.Conditions).To(HaveLen(0))
		})

		It("should reconcile with creating new installation status with multiple conditions as true", func() {
			generation := int64(2)
			ts := &operator.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "calico"},
				Spec:       operator.TigeraStatusSpec{},
				Status: operator.TigeraStatusStatus{
					Conditions: []operator.TigeraStatusCondition{
						{
							Type:               operator.ComponentAvailable,
							Status:             operator.ConditionTrue,
							Reason:             string(operator.AllObjectsAvailable),
							Message:            "All Objects are available",
							ObservedGeneration: generation,
						},
						{
							Type:               operator.ComponentProgressing,
							Status:             operator.ConditionTrue,
							Reason:             string(operator.ResourceNotReady),
							Message:            "Progressing Installation.operator.tigera.io",
							ObservedGeneration: generation,
						},
						{
							Type:               operator.ComponentDegraded,
							Status:             operator.ConditionTrue,
							Reason:             string(operator.ResourceUpdateError),
							Message:            "Error resolving ImageSet for components",
							ObservedGeneration: generation,
						},
					},
				},
			}
			Expect(c.Create(ctx, ts)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "calico",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())

			err = c.Get(ctx, types.NamespacedName{Name: "default"}, cr)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cr.Status.Conditions).To(HaveLen(3))

			Expect(cr.Status.Conditions[0].Type).To(Equal("Ready"))
			Expect(string(cr.Status.Conditions[0].Status)).To(Equal(string(operator.ConditionTrue)))
			Expect(cr.Status.Conditions[0].Reason).To(Equal(string(operator.AllObjectsAvailable)))
			Expect(cr.Status.Conditions[0].Message).To(Equal("All Objects are available"))
			Expect(cr.Status.Conditions[0].ObservedGeneration).To(Equal(int64(2)))

			Expect(cr.Status.Conditions[1].Type).To(Equal("Progressing"))
			Expect(string(cr.Status.Conditions[1].Status)).To(Equal(string(operator.ConditionTrue)))
			Expect(cr.Status.Conditions[1].Reason).To(Equal(string(operator.ResourceNotReady)))
			Expect(cr.Status.Conditions[1].Message).To(Equal("Progressing Installation.operator.tigera.io"))
			Expect(cr.Status.Conditions[1].ObservedGeneration).To(Equal(int64(2)))

			Expect(cr.Status.Conditions[2].Type).To(Equal("Degraded"))
			Expect(string(cr.Status.Conditions[2].Status)).To(Equal(string(operator.ConditionTrue)))
			Expect(cr.Status.Conditions[2].Reason).To(Equal(string(operator.ResourceUpdateError)))
			Expect(cr.Status.Conditions[2].Message).To(Equal("Error resolving ImageSet for components"))
			Expect(cr.Status.Conditions[2].ObservedGeneration).To(Equal(int64(2)))
		})

		It("should reconcile with Existing conditions and toggle Available to true & others to false", func() {
			generation := int64(2)
			ts := &operator.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{Name: "calico"},
				Spec:       operator.TigeraStatusSpec{},
				Status: operator.TigeraStatusStatus{
					Conditions: []operator.TigeraStatusCondition{
						{
							Type:               operator.ComponentAvailable,
							Status:             operator.ConditionTrue,
							Reason:             string(operator.AllObjectsAvailable),
							Message:            "All Objects are available",
							ObservedGeneration: generation,
						},
						{
							Type:               operator.ComponentProgressing,
							Status:             operator.ConditionFalse,
							Reason:             string(operator.NotApplicable),
							Message:            "Not Applicable",
							ObservedGeneration: generation,
						},
						{
							Type:               operator.ComponentDegraded,
							Status:             operator.ConditionFalse,
							Reason:             string(operator.NotApplicable),
							Message:            "Not Applicable",
							ObservedGeneration: generation,
						},
					},
				},
			}
			Expect(c.Create(ctx, ts)).NotTo(HaveOccurred())
			cr.Status.Conditions = []metav1.Condition{
				{
					Type:               "Ready",
					Status:             metav1.ConditionStatus(operator.ConditionFalse),
					Reason:             string(operator.NotApplicable),
					Message:            "Not Applicable",
					LastTransitionTime: metav1.NewTime(time.Now()),
				},
				{
					Type:               "Progressing",
					Status:             metav1.ConditionStatus(operator.ConditionTrue),
					LastTransitionTime: metav1.NewTime(time.Now()),
					Reason:             string(operator.ResourceNotReady),
					Message:            "All resources are not available",
				},
				{
					Type:               "Degraded",
					Status:             metav1.ConditionStatus(operator.ConditionFalse),
					Reason:             string(operator.NotApplicable),
					Message:            "Not Applicable",
					LastTransitionTime: metav1.NewTime(time.Now()),
				},
			}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{
				Name:      "calico",
				Namespace: "",
			}})
			Expect(err).ShouldNot(HaveOccurred())

			err = c.Get(ctx, types.NamespacedName{Name: "default"}, cr)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cr.Status.Conditions).To(HaveLen(3))

			Expect(cr.Status.Conditions[0].Type).To(Equal("Ready"))
			Expect(string(cr.Status.Conditions[0].Status)).To(Equal(string(operator.ConditionTrue)))
			Expect(cr.Status.Conditions[0].Reason).To(Equal(string(operator.AllObjectsAvailable)))
			Expect(cr.Status.Conditions[0].Message).To(Equal("All Objects are available"))
			Expect(cr.Status.Conditions[0].ObservedGeneration).To(Equal(int64(2)))

			Expect(cr.Status.Conditions[1].Type).To(Equal("Progressing"))
			Expect(string(cr.Status.Conditions[1].Status)).To(Equal(string(operator.ConditionFalse)))
			Expect(cr.Status.Conditions[1].Reason).To(Equal(string(operator.NotApplicable)))
			Expect(cr.Status.Conditions[1].Message).To(Equal("Not Applicable"))
			Expect(cr.Status.Conditions[1].ObservedGeneration).To(Equal(int64(2)))

			Expect(cr.Status.Conditions[2].Type).To(Equal("Degraded"))
			Expect(string(cr.Status.Conditions[2].Status)).To(Equal(string(operator.ConditionFalse)))
			Expect(cr.Status.Conditions[2].Reason).To(Equal(string(operator.NotApplicable)))
			Expect(cr.Status.Conditions[2].Message).To(Equal("Not Applicable"))
			Expect(cr.Status.Conditions[2].ObservedGeneration).To(Equal(int64(2)))
		})

		It("should render calico-system policy when tier and tier watch are ready", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())

			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			policies := v3.NetworkPolicyList{}
			Expect(c.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(2))
			Expect(policies.Items[0].Name).To(Equal("calico-system.default-deny"))
			Expect(policies.Items[1].Name).To(Equal("calico-system.kube-controller-access"))

			defaultDenyPolicy := policies.Items[0]
			Expect(defaultDenyPolicy.Spec.Selector).To(Equal("k8s-app != 'calico-apiserver'"))
		})

		It("should omit calico-system policy and not degrade when tier is not ready", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			Expect(c.Delete(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())

			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			policies := v3.NetworkPolicyList{}
			Expect(c.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(0))
		})

		It("should omit calico-system policy and not degrade when tier watch is not ready", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			r.tierWatchReady = notReady

			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			policies := v3.NetworkPolicyList{}
			Expect(c.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(0))
		})

		It("should omit calico-system policy and not degrade when installation is calico", func() {
			cr.Spec.Variant = operator.Calico
			cr.Status.Variant = operator.Calico
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			r.opts.Variant = operator.Calico
			Expect(c.Delete(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())

			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			policies := v3.NetworkPolicyList{}
			Expect(c.List(ctx, &policies)).ToNot(HaveOccurred())
			Expect(policies.Items).To(HaveLen(0))
		})

		It("should record a default Azure config if provider is AKS", func() {
			cr.Spec.KubernetesProvider = operator.ProviderAKS

			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			policyMode := operator.PolicyModeDefault
			azure := &operator.Azure{
				PolicyMode: &policyMode,
			}
			instance := &operator.Installation{}

			err = c.Get(ctx, types.NamespacedName{Name: "default"}, instance)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(instance.Spec.Azure).To(BeNil())
			Expect(instance.Status.Defaults).NotTo(BeNil())
			Expect(instance.Status.Defaults.Azure).To(Equal(azure))
			Expect(instance.Status.Computed.Azure).To(Equal(azure))
		})

		It("should not record a default Azure config if provider is not AKS", func() {
			cr.Spec.KubernetesProvider = operator.ProviderEKS

			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			instance := &operator.Installation{}

			err = c.Get(ctx, types.NamespacedName{Name: "default"}, instance)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(instance.Spec.Azure).To(BeNil())
			Expect(instance.Status.Defaults.Azure).To(BeNil())
		})

		It("should merge the overlay Installation into the computed spec", func() {
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())
			Expect(c.Create(ctx, &operator.Installation{
				ObjectMeta: metav1.ObjectMeta{Name: "overlay"},
				Spec: operator.InstallationSpec{
					ControlPlaneReplicas: ptr.To[int32](3),
				},
			})).NotTo(HaveOccurred())

			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			instance := &operator.Installation{}
			Expect(c.Get(ctx, types.NamespacedName{Name: "default"}, instance)).ShouldNot(HaveOccurred())

			Expect(instance.Spec.ControlPlaneReplicas).To(BeNil())
			Expect(instance.Status.Computed.ControlPlaneReplicas).To(Equal(ptr.To[int32](3)))
		})
	})

	Context("Using EKS networking", func() {
		var certificateManager certificatemanager.CertificateManager

		BeforeEach(func() {
			// The schema contains all objects that should be known to the fake client when the test runs.
			scheme = runtime.NewScheme()
			Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
			Expect(appsv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(rbacv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(schedv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
			Expect(storagev1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

			// Create a client that will have a crud interface of k8s objects.
			c = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()
			ctx, cancel = context.WithCancel(context.Background())

			// Create an object we can use throughout the test to do the compliance reconcile loops.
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
			mockStatus.On("ReadyToMonitor")
			mockStatus.On("SetMetaData", mock.Anything).Return()

			// As the parameters in the client changes, we expect the outcomes of the reconcile loops to change.
			r = ReconcileInstallation{
				ext: coreExtensions.Installation(),
				opts: options.ControllerOptions{
					DetectedProvider: operator.ProviderNone,
					Variant:          operator.Calico,
					ClusterDomain:    dns.DefaultClusterDomain,
				},
				config:              nil, // there is no fake for config
				client:              c,
				fieldManager:        managedfields.New(c),
				scheme:              scheme,
				status:              mockStatus,
				typhaAutoscaler:     typhaautoscaler.New(c, common.TyphaDeploymentName, fixedReplicaCounter(1), mockStatus),
				namespaceMigration:  &fakeNamespaceMigration{},
				migrationChecked:    true,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				newComponentHandler: utils.NewComponentHandler,
			}
			r.typhaAutoscaler.Start(ctx)

			cr = &operator.Installation{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec: operator.InstallationSpec{
					Variant:            operator.Calico,
					Registry:           "some.registry.org/",
					KubernetesProvider: operator.ProviderEKS,
					CNI: &operator.CNISpec{
						Type: operator.PluginAmazonVPC,
						IPAM: &operator.IPAMSpec{
							Type: operator.IPAMPluginAmazonVPC,
						},
					},
				},
				Status: operator.InstallationStatus{
					Variant: operator.Calico,
					Computed: &operator.InstallationSpec{
						Registry: "some.registry.org/",
						// The test is provider agnostic.
						KubernetesProvider: operator.ProviderNone,
					},
				},
			}
			Expect(c.Create(ctx, cr)).NotTo(HaveOccurred())

			// NOTE: We do NOT create an IP pool for this test suite, as it is not needed for the Amazon VPC plugin.

			var err error
			certificateManager, err = certificatemanager.Create(c, nil, "", common.OperatorNamespace(), certificatemanager.AllowCACreation())
			Expect(err).NotTo(HaveOccurred())
			Expect(c.Create(ctx, certificateManager.KeyPair().Secret(common.OperatorNamespace()))) // Persist the root-ca in the operator namespace.
			Expect(c.Create(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			cancel()
		})

		It("should reconcile successfully and create resources", func() {
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			secret := &corev1.Secret{}
			cfgMap := &corev1.ConfigMap{}

			Expect(c.Get(ctx, client.ObjectKey{Name: "tigera-ca-bundle", Namespace: common.CalicoNamespace}, cfgMap)).ShouldNot(HaveOccurred())
			Expect(cfgMap.GetOwnerReferences()).To(HaveLen(1))

			Expect(c.Get(ctx, client.ObjectKey{Name: render.NodeTLSSecretName, Namespace: common.OperatorNamespace()}, secret)).ShouldNot(HaveOccurred())
			Expect(secret.GetOwnerReferences()).To(HaveLen(1))

			Expect(c.Get(ctx, client.ObjectKey{Name: render.TyphaTLSSecretName, Namespace: common.OperatorNamespace()}, secret)).ShouldNot(HaveOccurred())
			Expect(secret.GetOwnerReferences()).To(HaveLen(1))
		})

	})

	Context("with a fake component handler", func() {
		var componentHandler *fakeComponentHandler

		BeforeEach(func() {
			// The schema contains all objects that should be known to the fake client when the test runs.
			scheme = runtime.NewScheme()
			Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
			Expect(appsv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(rbacv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(schedv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
			Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
			Expect(storagev1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

			// Create a client that will have a crud interface of k8s objects.
			c = ctrlrfake.DefaultFakeClientBuilder(scheme).Build()
			ctx, cancel = context.WithCancel(context.Background())

			// Create an object we can use throughout the test to do the compliance reconcile loops.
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
			mockStatus.On("ReadyToMonitor")
			mockStatus.On("SetMetaData", mock.Anything).Return()

			componentHandler = newFakeComponentHandler()
			r = ReconcileInstallation{
				ext: coreExtensions.Installation(),
				opts: options.ControllerOptions{
					DetectedProvider: operator.ProviderNone,
					Variant:          operator.Calico,
					ShutdownContext:  ctx,
				},
				config:              nil, // there is no fake for config
				client:              c,
				fieldManager:        managedfields.New(c),
				scheme:              scheme,
				status:              mockStatus,
				typhaAutoscaler:     typhaautoscaler.New(c, common.TyphaDeploymentName, fixedReplicaCounter(1), mockStatus),
				namespaceMigration:  &fakeNamespaceMigration{},
				migrationChecked:    true,
				tierWatchReady:      ready,
				migrationWatchReady: &utils.ReadyFlag{},
				newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
					return componentHandler
				},
			}

			r.typhaAutoscaler.Start(ctx)
			certificateManager, err := certificatemanager.Create(c, nil, "", common.OperatorNamespace(), certificatemanager.AllowCACreation())
			Expect(err).NotTo(HaveOccurred())

			Expect(c.Create(ctx, certificateManager.KeyPair().Secret(common.OperatorNamespace()))).NotTo(HaveOccurred())
			Expect(c.Create(ctx, &v3.Tier{ObjectMeta: metav1.ObjectMeta{Name: "calico-system"}})).NotTo(HaveOccurred())

			// We start off with a 'standard' installation, with nothing special
			Expect(c.Create(
				ctx,
				&operator.Installation{
					ObjectMeta: metav1.ObjectMeta{Name: "default"},
					Spec: operator.InstallationSpec{
						Variant:               operator.Calico,
						Registry:              "some.registry.org/",
						CertificateManagement: &operator.CertificateManagement{CACert: certificateManager.KeyPair().GetCertificatePEM()},
					},
					Status: operator.InstallationStatus{
						Variant: operator.Calico,
						Computed: &operator.InstallationSpec{
							Registry: "some.registry.org/",
							// The test is provider agnostic.
							KubernetesProvider: operator.ProviderNone,
						},
					},
				})).NotTo(HaveOccurred())

			// In most clusters, the IP pool controller is responsible for creating IP pools. The Installation controller waits for this,
			// so we need to create those pools here.
			pool := v3.IPPool{
				ObjectMeta: metav1.ObjectMeta{Name: "default-pool-v4"},
				Spec: v3.IPPoolSpec{
					CIDR:         "192.168.0.0/16",
					NATOutgoing:  true,
					BlockSize:    26,
					NodeSelector: "all()",
					VXLANMode:    v3.VXLANModeAlways,
				},
			}
			Expect(c.Create(ctx, &pool)).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			cancel()
		})

		// This test ensures that all resources with the CNIFinalizer applied to them are also returned by
		// render.CNIPluginFinalizedObjects.
		It("should have the correct number of resources with CNIFinalizer", func() {
			// Trigger a reconcile.
			_, err := r.Reconcile(ctx, reconcile.Request{})
			Expect(err).ShouldNot(HaveOccurred())

			// Review the resources that were created to count the resources with a CNIFinalizer set.
			numCreated := 0
			for _, o := range componentHandler.objectsToCreate {
				for _, f := range o.GetFinalizers() {
					if f == render.CNIFinalizer {
						numCreated++
						break
					}
				}
			}
			Expect(numCreated).To(Equal(len(render.CNIPluginFinalizedObjects())))
		})
	})
})

func newFakeComponentHandler() *fakeComponentHandler {
	return &fakeComponentHandler{
		objectsToCreate: make([]client.Object, 0),
		objectsToDelete: make([]client.Object, 0),
	}
}

type fakeComponentHandler struct {
	objectsToCreate []client.Object
	objectsToDelete []client.Object
}

func (f *fakeComponentHandler) SetCreateOnly() {
}

func (f *fakeComponentHandler) CreateOrUpdateOrDelete(ctx context.Context, component render.Component, _ status.StatusManager) error {
	c, d := component.Objects()
	f.objectsToCreate = append(f.objectsToCreate, c...)
	f.objectsToDelete = append(f.objectsToDelete, d...)
	return nil
}

var _ = Describe("allNodesRunTargetVersion", func() {
	const targetVersion = "v3.32.0"

	install := func(statusVariant operator.ProductVariant, statusVersion string) *operator.Installation {
		return &operator.Installation{
			Spec:   operator.InstallationSpec{Variant: operator.Calico},
			Status: operator.InstallationStatus{Variant: statusVariant, CalicoVersion: statusVersion},
		}
	}

	DescribeTable("deciding whether older calico-node pods may still be running",
		func(install *operator.Installation, needNsMigration, nodeDSExists, expected bool) {
			Expect(allNodesRunTargetVersion(install, needNsMigration, nodeDSExists, targetVersion)).To(Equal(expected))
		},
		Entry("fresh install, no DaemonSet yet", install("", ""), false, false, true),
		Entry("migration pending, no DaemonSet yet", install("", ""), true, false, false),
		Entry("migration pending alongside a DaemonSet", install(operator.Calico, targetVersion), true, true, false),
		Entry("DaemonSet running, no version reported yet", install("", ""), false, true, false),
		Entry("version upgrade in flight", install(operator.Calico, "v3.31.7"), false, true, false),
		Entry("variant change in flight", install(extendedVariant, targetVersion), false, true, false),
		Entry("target version rolled out", install(operator.Calico, targetVersion), false, true, true),
	)
})

var _ = Describe("updateMutatingAdmissionPolicies", func() {
	var (
		ctx              context.Context
		cancel           context.CancelFunc
		r                ReconcileInstallation
		scheme           *runtime.Scheme
		mockStatus       *status.MockStatus
		componentHandler *fakeComponentHandler
		log              logr.Logger
		installation     *operator.Installation
	)

	clientFor := func(initial ...client.Object) client.Client {
		return ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(initial...).Build()
	}

	discoveryFor := func(mapVersion string) *discovery.APIDiscovery {
		m := map[schema.GroupKind]string{}
		if mapVersion != "" {
			m[admission.PolicyGroupKind] = mapVersion
		}
		return discovery.NewStaticAPIDiscovery(m)
	}

	BeforeEach(func() {
		log = logr.Discard()
		ctx, cancel = context.WithCancel(context.Background())

		scheme = runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
		Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1alpha1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionv1beta1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

		mockStatus = &status.MockStatus{}
		mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()

		componentHandler = newFakeComponentHandler()
		installation = &operator.Installation{
			ObjectMeta: metav1.ObjectMeta{Name: "default"},
			Spec: operator.InstallationSpec{
				Variant: operator.Calico,
			},
		}
	})

	AfterEach(func() {
		cancel()
	})

	It("should create v1 MAPs when v1 is served", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(6))

		var mapCount, mapbCount int
		for _, obj := range componentHandler.objectsToCreate {
			switch obj.(type) {
			case *admissionregistrationv1.MutatingAdmissionPolicy:
				mapCount++
				Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.ManagedMAPLabel, admission.ManagedMAPLabelValue))
			case *admissionregistrationv1.MutatingAdmissionPolicyBinding:
				mapbCount++
				Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.ManagedMAPLabel, admission.ManagedMAPLabelValue))
			}
		}
		Expect(mapCount).To(Equal(3))
		Expect(mapbCount).To(Equal(3))
	})

	It("should create v1beta1 MAPs when only v1beta1 is served", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1Beta1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(6))

		var mapCount, mapbCount int
		for _, obj := range componentHandler.objectsToCreate {
			switch obj.(type) {
			case *admissionv1beta1.MutatingAdmissionPolicy:
				mapCount++
			case *admissionv1beta1.MutatingAdmissionPolicyBinding:
				mapbCount++
			}
		}
		Expect(mapCount).To(Equal(3))
		Expect(mapbCount).To(Equal(3))
	})

	It("should create v1alpha1 MAPs when only v1alpha1 is served", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1Alpha1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(6))

		var mapCount, mapbCount int
		for _, obj := range componentHandler.objectsToCreate {
			switch obj.(type) {
			case *admissionregistrationv1alpha1.MutatingAdmissionPolicy:
				mapCount++
			case *admissionregistrationv1alpha1.MutatingAdmissionPolicyBinding:
				mapbCount++
			}
		}
		Expect(mapCount).To(Equal(3))
		Expect(mapbCount).To(Equal(3))
	})

	It("should not create MAPs when no served version exists and should set degraded", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(""),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(BeEmpty())
		mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operator.ResourceNotReady, mock.Anything, mock.Anything, mock.Anything)
	})

	It("should not manage the v3 policies when v3CRDs=false", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    false,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.managesV3AdmissionPolicies()).To(BeFalse())
	})

	It("should not manage the v3 policies when manageCRDs=false", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   false,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.managesV3AdmissionPolicies()).To(BeFalse())
	})

	It("should delete stale v1 MAPs with managed label", func() {
		staleMAP := &admissionregistrationv1.MutatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "stale-policy",
				Labels: map[string]string{admission.ManagedMAPLabel: admission.ManagedMAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetV3CRDs)},
			},
		}
		staleMAPB := &admissionregistrationv1.MutatingAdmissionPolicyBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "stale-binding",
				Labels: map[string]string{admission.ManagedMAPLabel: admission.ManagedMAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetV3CRDs)},
			},
		}

		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client: clientFor(staleMAP, staleMAPB),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(6))
		Expect(componentHandler.objectsToDelete).To(HaveLen(2))
		deletedNames := map[string]bool{}
		for _, obj := range componentHandler.objectsToDelete {
			deletedNames[obj.GetName()] = true
		}
		Expect(deletedNames).To(HaveKey("stale-policy"))
		Expect(deletedNames).To(HaveKey("stale-binding"))
	})

	It("should leave the CNI annotation policies alone", func() {
		cniPolicy := &admissionregistrationv1.MutatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "strip-cni-annotations.projectcalico.org",
				Labels: map[string]string{admission.ManagedMAPLabel: admission.ManagedMAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetCNIAnnotations)},
			},
		}

		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client: clientFor(cniPolicy),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToDelete).To(BeEmpty())
	})

	It("should give a released v3 policy its set without deleting it", func() {
		// Earlier operators labelled the v3 policies managed, with no set.
		released := &admissionregistrationv1.MutatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "policytypes.policy.projectcalico.org",
				Labels: map[string]string{admission.ManagedMAPLabel: admission.ManagedMAPLabelValue},
			},
		}

		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client: clientFor(released),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToDelete).To(BeEmpty())
		var found bool
		for _, obj := range componentHandler.objectsToCreate {
			if obj.GetName() == released.Name {
				found = true
				Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.PolicySetLabel, string(admission.PolicySetV3CRDs)))
			}
		}
		Expect(found).To(BeTrue())
	})

	It("should not delete MAPs that are in the desired set", func() {
		var initial []client.Object
		for _, n := range []string{"policytypes.policy.projectcalico.org", "tierlabel.policy.projectcalico.org", "ippool.policy.projectcalico.org"} {
			initial = append(initial, &admissionregistrationv1.MutatingAdmissionPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:   n,
					Labels: map[string]string{admission.ManagedMAPLabel: admission.ManagedMAPLabelValue},
				},
			})
		}
		for _, n := range []string{"set-policytypes-binding", "set-tier-label-binding", "set-ippool-defaults-binding"} {
			initial = append(initial, &admissionregistrationv1.MutatingAdmissionPolicyBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:   n,
					Labels: map[string]string{admission.ManagedMAPLabel: admission.ManagedMAPLabelValue},
				},
			})
		}

		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(initial...),
			fieldManager: managedfields.New(clientFor(initial...)),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(6))
		Expect(componentHandler.objectsToDelete).To(BeEmpty())
	})

	It("should create nothing for a variant that ships no policies", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		installation.Spec.Variant = extendedVariant

		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(BeEmpty())
	})

})

var _ = Describe("updateValidatingAdmissionPolicies", func() {
	var (
		ctx              context.Context
		cancel           context.CancelFunc
		r                ReconcileInstallation
		scheme           *runtime.Scheme
		mockStatus       *status.MockStatus
		componentHandler *fakeComponentHandler
		log              logr.Logger
		installation     *operator.Installation
	)

	clientFor := func(initial ...client.Object) client.Client {
		return ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(initial...).Build()
	}

	discoveryFor := func(vapVersion string) *discovery.APIDiscovery {
		m := map[schema.GroupKind]string{}
		if vapVersion != "" {
			m[admission.ValidatingPolicyGroupKind] = vapVersion
		}
		return discovery.NewStaticAPIDiscovery(m)
	}

	BeforeEach(func() {
		log = logr.Discard()
		ctx, cancel = context.WithCancel(context.Background())

		scheme = runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
		Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1alpha1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionv1beta1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

		mockStatus = &status.MockStatus{}
		mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()

		componentHandler = newFakeComponentHandler()
		installation = &operator.Installation{
			ObjectMeta: metav1.ObjectMeta{Name: "default"},
			Spec: operator.InstallationSpec{
				Variant: operator.Calico,
			},
		}
	})

	AfterEach(func() {
		cancel()
	})

	It("should create v1 VAPs when v1 is served", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(2))

		var vapCount, vapbCount int
		for _, obj := range componentHandler.objectsToCreate {
			switch obj.(type) {
			case *admissionregistrationv1.ValidatingAdmissionPolicy:
				vapCount++
				Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.ManagedVAPLabel, admission.ManagedVAPLabelValue))
			case *admissionregistrationv1.ValidatingAdmissionPolicyBinding:
				vapbCount++
				Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.ManagedVAPLabel, admission.ManagedVAPLabelValue))
			}
		}
		Expect(vapCount).To(Equal(1))
		Expect(vapbCount).To(Equal(1))
	})

	It("should create v1beta1 VAPs when only v1beta1 is served", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1Beta1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(2))

		var vapCount, vapbCount int
		for _, obj := range componentHandler.objectsToCreate {
			switch obj.(type) {
			case *admissionv1beta1.ValidatingAdmissionPolicy:
				vapCount++
			case *admissionv1beta1.ValidatingAdmissionPolicyBinding:
				vapbCount++
			}
		}
		Expect(vapCount).To(Equal(1))
		Expect(vapbCount).To(Equal(1))
	})

	It("should create v1alpha1 VAPs when only v1alpha1 is served", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1Alpha1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(2))
	})

	It("should skip without degrading when no served version exists", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(""),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(BeEmpty())
		mockStatus.AssertNotCalled(GinkgoT(), "SetDegraded", operator.ResourceNotReady, mock.Anything, mock.Anything, mock.Anything)
	})

	It("should not manage the v3 policies when v3CRDs=false", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    false,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.managesV3AdmissionPolicies()).To(BeFalse())
	})

	It("should delete stale v1 VAPs with managed label", func() {
		staleVAP := &admissionregistrationv1.ValidatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "stale-policy",
				Labels: map[string]string{admission.ManagedVAPLabel: admission.ManagedVAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetV3CRDs)},
			},
		}
		staleVAPB := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "stale-binding",
				Labels: map[string]string{admission.ManagedVAPLabel: admission.ManagedVAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetV3CRDs)},
			},
		}

		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client: clientFor(staleVAP, staleVAPB),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(HaveLen(2))
		Expect(componentHandler.objectsToDelete).To(HaveLen(2))
		deletedNames := map[string]bool{}
		for _, obj := range componentHandler.objectsToDelete {
			deletedNames[obj.GetName()] = true
		}
		Expect(deletedNames).To(HaveKey("stale-policy"))
		Expect(deletedNames).To(HaveKey("stale-binding"))
	})

	It("should leave the CNI annotation policies alone", func() {
		cniPolicy := &admissionregistrationv1.ValidatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "protect-cni-annotations.projectcalico.org",
				Labels: map[string]string{admission.ManagedVAPLabel: admission.ManagedVAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetCNIAnnotations)},
			},
		}

		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client: clientFor(cniPolicy),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToDelete).To(BeEmpty())
	})

	It("should create nothing for a variant that ships no policies", func() {
		r = ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   true,
				UseV3CRDs:    true,
				APIDiscovery: discoveryFor(admission.VersionV1),
			},
			client:       clientFor(),
			fieldManager: managedfields.New(clientFor()),
			scheme:       scheme,
			status:       mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}

		installation.Spec.Variant = extendedVariant

		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetV3CRDs)).NotTo(HaveOccurred())
		Expect(componentHandler.objectsToCreate).To(BeEmpty())
	})

})

// The policies over the Calico CNI plugin's pod annotations are reconciled in their own pass, after
// the components, so the CNI plugin's ClusterRole carries the permission they check first.
var _ = Describe("CNI annotation admission policies", func() {
	const (
		vapName = "protect-cni-annotations.projectcalico.org"
		mapName = "strip-cni-annotations.projectcalico.org"
	)

	var (
		ctx              context.Context
		cancel           context.CancelFunc
		scheme           *runtime.Scheme
		mockStatus       *status.MockStatus
		componentHandler *fakeComponentHandler
		log              logr.Logger
		installation     *operator.Installation
	)

	// reconcilerFor returns a reconciler that manages CRDs, with or without v3 CRDs. An empty
	// version means the cluster doesn't serve that kind.
	reconcilerFor := func(manageCRDs, v3CRDs bool, vapVersion, mapVersion string, initial ...client.Object) ReconcileInstallation {
		m := map[schema.GroupKind]string{}
		if vapVersion != "" {
			m[admission.ValidatingPolicyGroupKind] = vapVersion
		}
		if mapVersion != "" {
			m[admission.PolicyGroupKind] = mapVersion
		}
		return ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				ManageCRDs:   manageCRDs,
				UseV3CRDs:    v3CRDs,
				APIDiscovery: discovery.NewStaticAPIDiscovery(m),
			},
			client: ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(initial...).Build(),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}
	}

	reconcileBoth := func(r ReconcileInstallation) {
		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, log, admission.PolicySetCNIAnnotations)).NotTo(HaveOccurred())
		Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetCNIAnnotations)).NotTo(HaveOccurred())
	}

	names := func(objs []client.Object) []string {
		var out []string
		for _, obj := range objs {
			out = append(out, obj.GetName())
		}
		return out
	}

	BeforeEach(func() {
		log = logr.Discard()
		ctx, cancel = context.WithCancel(context.Background())

		scheme = runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
		Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1alpha1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionv1beta1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())

		mockStatus = &status.MockStatus{}
		mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()

		componentHandler = newFakeComponentHandler()
		installation = &operator.Installation{
			ObjectMeta: metav1.ObjectMeta{Name: "default"},
			Spec: operator.InstallationSpec{
				Variant: operator.Calico,
				CNI:     &operator.CNISpec{Type: operator.PluginCalico},
			},
		}
	})

	AfterEach(func() {
		cancel()
	})

	It("should install both policies, labelled managed and in their own set", func() {
		for _, v3CRDs := range []bool{false, true} {
			componentHandler = newFakeComponentHandler()
			reconcileBoth(reconcilerFor(true, v3CRDs, admission.VersionV1, admission.VersionV1))

			Expect(names(componentHandler.objectsToCreate)).To(ConsistOf(vapName, vapName, mapName, mapName), "v3CRDs=%v", v3CRDs)
			for _, obj := range componentHandler.objectsToCreate {
				if obj.GetName() == vapName {
					Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.ManagedVAPLabel, admission.ManagedVAPLabelValue))
				} else {
					Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.ManagedMAPLabel, admission.ManagedMAPLabelValue))
				}
				Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.PolicySetLabel, string(admission.PolicySetCNIAnnotations)))
			}
			Expect(componentHandler.objectsToDelete).To(BeEmpty())
		}
	})

	It("should leave the v3 policies alone", func() {
		r := reconcilerFor(true, true, admission.VersionV1, admission.VersionV1,
			&admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "protect-builtin-tiers.projectcalico.org", Labels: map[string]string{admission.ManagedVAPLabel: admission.ManagedVAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetV3CRDs)}}},
			&admissionregistrationv1.MutatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "policytypes.policy.projectcalico.org", Labels: map[string]string{admission.ManagedMAPLabel: admission.ManagedMAPLabelValue, admission.PolicySetLabel: string(admission.PolicySetV3CRDs)}}},
		)
		reconcileBoth(r)

		Expect(names(componentHandler.objectsToCreate)).To(ConsistOf(vapName, vapName, mapName, mapName))
		Expect(componentHandler.objectsToDelete).To(BeEmpty())
	})

	It("should install the mutating policy at the served version", func() {
		for _, version := range []string{admission.VersionV1, admission.VersionV1Beta1, admission.VersionV1Alpha1} {
			componentHandler = newFakeComponentHandler()
			r := reconcilerFor(true, false, "", version)

			Expect(r.updateMutatingAdmissionPolicies(ctx, installation, log, admission.PolicySetCNIAnnotations)).NotTo(HaveOccurred())
			Expect(names(componentHandler.objectsToCreate)).To(ConsistOf(mapName, mapName), version)
			for _, obj := range componentHandler.objectsToCreate {
				Expect(obj.GetObjectKind().GroupVersionKind().Version).To(Equal(version))
			}
		}
	})

	It("should install them even when the operator doesn't manage CRDs", func() {
		reconcileBoth(reconcilerFor(false, false, admission.VersionV1, admission.VersionV1))

		Expect(names(componentHandler.objectsToCreate)).To(ConsistOf(vapName, vapName, mapName, mapName))
		Expect(componentHandler.objectsToDelete).To(BeEmpty())
	})

	It("should install both policies whatever the CNI plugin", func() {
		for _, plugin := range []operator.CNIPluginType{operator.PluginCalico, operator.PluginAmazonVPC, operator.PluginAzureVNET, operator.PluginGKE} {
			componentHandler = newFakeComponentHandler()
			installation.Spec.CNI = &operator.CNISpec{Type: plugin}
			reconcileBoth(reconcilerFor(true, false, admission.VersionV1, admission.VersionV1))

			Expect(names(componentHandler.objectsToCreate)).To(ConsistOf(vapName, vapName, mapName, mapName), string(plugin))
			Expect(componentHandler.objectsToDelete).To(BeEmpty(), string(plugin))
		}
	})

	It("should skip without degrading when no version is served, and warn once", func() {
		mapNotServedWarnOnce.Reset()
		vapNotServedWarnOnce.Reset()
		var warnings []string
		log = funcr.New(func(_, args string) { warnings = append(warnings, args) }, funcr.Options{})
		r := reconcilerFor(true, false, "", "")

		for range 3 {
			reconcileBoth(r)
		}
		Expect(componentHandler.objectsToCreate).To(BeEmpty())
		mockStatus.AssertNotCalled(GinkgoT(), "SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		Expect(warnings).To(HaveLen(2))
		Expect(warnings[0]).To(ContainSubstring("[WARNING] Kubernetes cluster does not serve ValidatingAdmissionPolicy"))
		Expect(warnings[1]).To(ContainSubstring("[WARNING] Kubernetes cluster does not serve MutatingAdmissionPolicy"))
	})
})

// The AWS VPC CNI's annotation is protected by its own policy, left out on AWS VPC CNI installs
// while aws-node is missing or runs as an account the calico-aws-vpc-annotations binding doesn't name.
var _ = Describe("AWS VPC CNI annotation admission policy", func() {
	const vapName = "protect-aws-vpc-annotations.projectcalico.org"

	var (
		ctx              context.Context
		scheme           *runtime.Scheme
		componentHandler *fakeComponentHandler
		installation     *operator.Installation
	)

	awsNode := func(sa string) *appsv1.DaemonSet {
		return &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "aws-node", Namespace: metav1.NamespaceSystem},
			Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
				ServiceAccountName: sa,
			}}},
		}
	}

	reconcilerWith := func(initial ...client.Object) ReconcileInstallation {
		mockStatus := &status.MockStatus{}
		mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
		return ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				APIDiscovery: discovery.NewStaticAPIDiscovery(map[schema.GroupKind]string{admission.ValidatingPolicyGroupKind: admission.VersionV1}),
			},
			client: ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(initial...).Build(),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}
	}

	BeforeEach(func() {
		ctx = context.Background()
		scheme = runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
		Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(appsv1.AddToScheme(scheme)).NotTo(HaveOccurred())
		componentHandler = newFakeComponentHandler()
		installation = &operator.Installation{
			ObjectMeta: metav1.ObjectMeta{Name: "default"},
			Spec:       operator.InstallationSpec{Variant: operator.Calico},
		}
	})

	// Only an AWS VPC CNI install needs aws-node let through. There, a missing aws-node DaemonSet
	// may be one renamed along with its account, so it leaves the annotation unprotected too.
	DescribeTable("should leave the annotation unprotected only when the AWS VPC CNI can't be let through",
		func(cni *operator.CNISpec, ds *appsv1.DaemonSet, wantUnprotected string) {
			var initial []client.Object
			if ds != nil {
				initial = append(initial, ds)
			}
			r := reconcilerWith(initial...)
			got, err := awsVPCAnnotationsUnprotected(ctx, r.client, cni)
			Expect(err).NotTo(HaveOccurred())
			if wantUnprotected == "" {
				Expect(got).To(BeEmpty())
			} else {
				Expect(got).To(ContainSubstring(wantUnprotected))
			}
		},
		Entry("Calico CNI, no aws-node DaemonSet", &operator.CNISpec{Type: operator.PluginCalico}, nil, ""),
		Entry("Calico CNI, aws-node as another account", &operator.CNISpec{Type: operator.PluginCalico}, awsNode("custom-cni"), ""),
		Entry("no CNI set", nil, nil, ""),
		Entry("AWS VPC CNI, aws-node", &operator.CNISpec{Type: operator.PluginAmazonVPC}, awsNode("aws-node"), ""),
		Entry("AWS VPC CNI, no aws-node DaemonSet (renamed)", &operator.CNISpec{Type: operator.PluginAmazonVPC}, nil, "no kube-system/aws-node DaemonSet"),
		Entry("AWS VPC CNI, another account", &operator.CNISpec{Type: operator.PluginAmazonVPC}, awsNode("custom-cni"), `service account "custom-cni"`),
		Entry("AWS VPC CNI, no account named, so default", &operator.CNISpec{Type: operator.PluginAmazonVPC}, awsNode(""), `service account "default"`),
	)

	It("should install the policy in its own set", func() {
		r := reconcilerWith()
		Expect(r.updateValidatingAdmissionPolicies(ctx, installation, logr.Discard(), admission.PolicySetAWSVPCAnnotations)).NotTo(HaveOccurred())

		var created []string
		for _, obj := range componentHandler.objectsToCreate {
			created = append(created, obj.GetName())
			Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.PolicySetLabel, string(admission.PolicySetAWSVPCAnnotations)))
		}
		Expect(created).To(ConsistOf(vapName, vapName))
		Expect(componentHandler.objectsToDelete).To(BeEmpty())
	})

	It("should remove the policy and leave the Calico CNI's alone", func() {
		labels := func(set admission.PolicySet) map[string]string {
			return map[string]string{admission.ManagedVAPLabel: admission.ManagedVAPLabelValue, admission.PolicySetLabel: string(set)}
		}
		r := reconcilerWith(
			&admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: vapName, Labels: labels(admission.PolicySetAWSVPCAnnotations)}},
			&admissionregistrationv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: vapName, Labels: labels(admission.PolicySetAWSVPCAnnotations)}},
			&admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "protect-cni-annotations.projectcalico.org", Labels: labels(admission.PolicySetCNIAnnotations)}},
		)
		Expect(r.removeValidatingAdmissionPolicies(ctx, installation, logr.Discard(), admission.PolicySetAWSVPCAnnotations)).NotTo(HaveOccurred())

		var deleted []string
		for _, obj := range componentHandler.objectsToDelete {
			deleted = append(deleted, obj.GetName())
		}
		Expect(deleted).To(ConsistOf(vapName, vapName))
		Expect(componentHandler.objectsToCreate).To(BeEmpty())
	})
})

var _ = Describe("network-ready taint admission policy", func() {
	const (
		policyName  = "networkreadytaint.projectcalico.org"
		bindingName = "networkreadytaint-binding"
	)

	var (
		ctx              context.Context
		scheme           *runtime.Scheme
		componentHandler *fakeComponentHandler
	)

	reconcilerWith := func(initial ...client.Object) ReconcileInstallation {
		mockStatus := &status.MockStatus{}
		mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return()
		return ReconcileInstallation{
			ext: coreExtensions.Installation(),
			opts: options.ControllerOptions{
				APIDiscovery: discovery.NewStaticAPIDiscovery(map[schema.GroupKind]string{admission.PolicyGroupKind: admission.VersionV1}),
			},
			client: ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(initial...).Build(),
			scheme: scheme,
			status: mockStatus,
			newComponentHandler: func(logr.Logger, client.Client, *runtime.Scheme, metav1.Object, ...utils.ComponentHandlerOption) utils.ComponentHandler {
				return componentHandler
			},
		}
	}

	installationWith := func(taint *operator.NetworkReadyTaint) *operator.Installation {
		return &operator.Installation{
			ObjectMeta: metav1.ObjectMeta{Name: "default"},
			Spec:       operator.InstallationSpec{Variant: operator.Calico, NetworkReadyTaint: taint},
		}
	}

	// createdPolicy returns the MutatingAdmissionPolicy the reconcile asked to create.
	createdPolicy := func() *admissionregistrationv1.MutatingAdmissionPolicy {
		GinkgoHelper()
		for _, obj := range componentHandler.objectsToCreate {
			if p, ok := obj.(*admissionregistrationv1.MutatingAdmissionPolicy); ok {
				return p
			}
		}
		Fail("no MutatingAdmissionPolicy was created")
		return nil
	}

	BeforeEach(func() {
		ctx = context.Background()
		scheme = runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).NotTo(HaveOccurred())
		Expect(operator.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		Expect(admissionregistrationv1.SchemeBuilder.AddToScheme(scheme)).NotTo(HaveOccurred())
		componentHandler = newFakeComponentHandler()
	})

	It("installs the policy in its own set, failing closed, when enabled", func() {
		r := reconcilerWith()
		taint := &operator.NetworkReadyTaint{State: ptr.To(operator.NetworkReadyTaintEnabled)}
		Expect(r.reconcileNetworkReadyTaintPolicy(ctx, installationWith(taint), logr.Discard())).NotTo(HaveOccurred())

		var created []string
		for _, obj := range componentHandler.objectsToCreate {
			created = append(created, obj.GetName())
			Expect(obj.GetLabels()).To(HaveKeyWithValue(admission.PolicySetLabel, string(admission.PolicySetNetworkReadyTaint)))
		}
		Expect(created).To(ConsistOf(policyName, bindingName))
		Expect(createdPolicy().Spec.FailurePolicy).To(Equal(ptr.To(admissionregistrationv1.Fail)))
	})

	It("uses the failure policy the Installation sets", func() {
		r := reconcilerWith()
		taint := &operator.NetworkReadyTaint{
			State:         ptr.To(operator.NetworkReadyTaintEnabled),
			FailurePolicy: ptr.To(operator.NetworkReadyTaintFailurePolicyIgnore),
		}
		Expect(r.reconcileNetworkReadyTaintPolicy(ctx, installationWith(taint), logr.Discard())).NotTo(HaveOccurred())

		Expect(createdPolicy().Spec.FailurePolicy).To(Equal(ptr.To(admissionregistrationv1.Ignore)))
	})

	DescribeTable("removes the policy and leaves other sets alone when not enabled",
		func(taint *operator.NetworkReadyTaint) {
			meta := func(name string, set admission.PolicySet) metav1.ObjectMeta {
				return metav1.ObjectMeta{
					Name: name,
					Labels: map[string]string{
						admission.ManagedMAPLabel: admission.ManagedMAPLabelValue,
						admission.PolicySetLabel:  string(set),
					},
				}
			}
			r := reconcilerWith(
				&admissionregistrationv1.MutatingAdmissionPolicy{ObjectMeta: meta(policyName, admission.PolicySetNetworkReadyTaint)},
				&admissionregistrationv1.MutatingAdmissionPolicyBinding{ObjectMeta: meta(bindingName, admission.PolicySetNetworkReadyTaint)},
				&admissionregistrationv1.MutatingAdmissionPolicy{ObjectMeta: meta("strip-cni-annotations.projectcalico.org", admission.PolicySetCNIAnnotations)},
			)
			Expect(r.reconcileNetworkReadyTaintPolicy(ctx, installationWith(taint), logr.Discard())).NotTo(HaveOccurred())

			var deleted []string
			for _, obj := range componentHandler.objectsToDelete {
				deleted = append(deleted, obj.GetName())
			}
			Expect(deleted).To(ConsistOf(policyName, bindingName))
			Expect(componentHandler.objectsToCreate).To(BeEmpty())
		},
		Entry("unset", nil),
		Entry("Disabled", &operator.NetworkReadyTaint{State: ptr.To(operator.NetworkReadyTaintDisabled)}),
	)
})

// rejectingInstallation rejects the configuration, so the controller's degrade path
// runs without a variant extension in the tree.
type rejectingInstallation struct {
	extensions.InstallationExtension
}

func (rejectingInstallation) ExtendInputs(_ context.Context, ci controller.Inputs) (controller.Inputs, []certificatemanagement.KeyPairInterface, error) {
	return ci, nil, extensions.Degradedf(operator.InvalidConfigurationError, "the extension rejected the configuration")
}

func fixedReplicaCounter(replicas int) typhaautoscaler.ReplicaCounter {
	return func(context.Context, client.Client) (int, error) {
		return replicas, nil
	}
}
