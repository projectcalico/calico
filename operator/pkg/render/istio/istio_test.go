// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package istio_test

import (
	"crypto/x509"
	"encoding/json"
	"slices"
	"strings"
	"time"

	netattachv1 "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/apis/k8s.cni.cncf.io/v1"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	admregv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextv1 "k8s.io/apiextensions-api/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/components"
	rmeta "github.com/projectcalico/calico/operator/pkg/render/common/meta"
	"github.com/projectcalico/calico/operator/pkg/render/common/networkpolicy"
	rtest "github.com/projectcalico/calico/operator/pkg/render/common/test"
	"github.com/projectcalico/calico/operator/pkg/render/istio"
	"github.com/projectcalico/calico/operator/pkg/tls/certificatemanagement"
)

const testClusterID = "0123456789abcdef0123456789abcdef"

// getCalicoTestImageSet returns a standard imageSet for testing with Calico variant
func getCalicoTestImageSet() *operatorv1.ImageSet {
	return &operatorv1.ImageSet{
		Spec: operatorv1.ImageSetSpec{
			Images: []operatorv1.Image{
				{Image: "calico/istio-pilot", Digest: "sha256:test-pilot-digest"},
				{Image: "calico/istio-install-cni", Digest: "sha256:test-cni-digest"},
				{Image: "calico/istio-ztunnel", Digest: "sha256:test-ztunnel-digest"},
				{Image: "calico/istio-proxyv2", Digest: "sha256:test-proxyv2-digest"},
			},
		},
	}
}

// getCommonExpectedResources returns the list of resources expected for standard platforms
func getCommonExpectedResources() []client.Object {
	return []client.Object{
		// NetworkPolicies
		&v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: istio.IstioIstiodPolicyName, Namespace: istio.IstioNamespace}},
		&v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: istio.IstioCNIPolicyName, Namespace: istio.IstioNamespace}},
		&v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: istio.IstioZTunnelPolicyName, Namespace: istio.IstioNamespace}},
		// Workloads
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: istio.IstioCNIDaemonSetName, Namespace: istio.IstioNamespace}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: istio.IstioZTunnelDaemonSetName, Namespace: istio.IstioNamespace}},
		// ServiceAccounts
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "istio-reader-service-account", Namespace: istio.IstioNamespace}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "istiod", Namespace: istio.IstioNamespace}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni", Namespace: istio.IstioNamespace}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "ztunnel", Namespace: istio.IstioNamespace}},
		// ClusterRoles
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "istiod-clusterrole-calico-system"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "istiod-gateway-controller-calico-system"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "istio-reader-clusterrole-calico-system"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni-repair-role"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni-ambient"}},
		// ClusterRoleBindings
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "istiod-clusterrole-calico-system"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "istiod-gateway-controller-calico-system"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "istio-reader-clusterrole-calico-system"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni-repair-rolebinding"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni-ambient"}},
		// ConfigMaps
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "values", Namespace: istio.IstioNamespace}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "istio", Namespace: istio.IstioNamespace}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "istio-sidecar-injector", Namespace: istio.IstioNamespace}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni-config", Namespace: istio.IstioNamespace}},
		// Service
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "istiod", Namespace: istio.IstioNamespace}},
		// Role & RoleBinding
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "istiod", Namespace: istio.IstioNamespace}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "istiod", Namespace: istio.IstioNamespace}},
		// ValidatingWebhookConfigurations
		&admregv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "istiod-default-validator"}},
		&admregv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "istio-validator-calico-system"}},
		// HorizontalPodAutoscaler
		&autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: metav1.ObjectMeta{Name: "istiod", Namespace: istio.IstioNamespace}},
	}
}

// getCommonExpectedResources returns the list of resources to delete expected for standard platforms
func getCommonExpectedDeleteResources() []client.Object {
	return []client.Object{
		&v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "allow-tigera.istiod", Namespace: istio.IstioNamespace}},
		&v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "allow-tigera.istio-cni-node", Namespace: istio.IstioNamespace}},
		&v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "allow-tigera.ztunnel", Namespace: istio.IstioNamespace}},
	}
}

var _ = Describe("Istio Component Rendering", func() {
	var (
		testScheme *runtime.Scheme
		cfg        *istio.Configuration
	)

	BeforeEach(func() {
		testScheme = runtime.NewScheme()
		Expect(scheme.AddToScheme(testScheme)).ShouldNot(HaveOccurred())
		Expect(operatorv1.AddToScheme(testScheme)).ShouldNot(HaveOccurred())
		Expect(v3.AddToScheme(testScheme)).ShouldNot(HaveOccurred())
		Expect(apiextv1.AddToScheme(testScheme)).ShouldNot(HaveOccurred())
		Expect(netattachv1.AddToScheme(testScheme)).ShouldNot(HaveOccurred())

		cfg = &istio.Configuration{
			Installation: &operatorv1.InstallationSpec{
				KubernetesProvider: operatorv1.ProviderNone,
				Registry:           "test-registry",
				ImagePath:          "test-path",
				ImagePrefix:        "test-prefix",
			},
			Istio: &operatorv1.Istio{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
				Spec: operatorv1.IstioSpec{
					DSCPMark: func() *numorstring.DSCP { d := numorstring.DSCPFromInt(11); return &d }(),
				},
			},
			IstioNamespace: istio.IstioNamespace,
			Scheme:         testScheme,
			ClusterID:      testClusterID,
		}
	})

	Describe("Cluster ID", func() {
		It("should refuse to render without a cluster ID", func() {
			cfg.ClusterID = ""

			_, _, err := istio.Istio(cfg)
			Expect(err).To(MatchError(ContainSubstring("cluster ID")))
		})

		It("should set CLUSTER_ID on istiod from the cluster ID", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(deployment.Spec.Template.Spec.Containers[0].Env).To(ContainElement(corev1.EnvVar{
				Name:  "CLUSTER_ID",
				Value: testClusterID,
			}))
		})

		It("should alias the chart default cluster ID to the cluster ID on istiod", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(deployment.Spec.Template.Spec.Containers[0].Args).To(ContainElement("--clusterAliases=Kubernetes=" + testClusterID))
		})

		It("should set ISTIO_META_CLUSTER_ID on ztunnel from the cluster ID", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(daemonset.Spec.Template.Spec.Containers[0].Env).To(ContainElement(corev1.EnvVar{
				Name:  "ISTIO_META_CLUSTER_ID",
				Value: testClusterID,
			}))
		})

		It("should publish the cluster ID in the istiod values so injected proxies carry it", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			injectorConfigMap, err := rtest.GetResourceOfType[*corev1.ConfigMap](objsToCreate, istio.IstioSidecarInjectorConfigMapName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			var values struct {
				Global struct {
					MultiCluster struct {
						ClusterName string `json:"clusterName"`
					} `json:"multiCluster"`
				} `json:"global"`
			}
			Expect(json.Unmarshal([]byte(injectorConfigMap.Data["values"]), &values)).To(Succeed())
			Expect(values.Global.MultiCluster.ClusterName).To(Equal(testClusterID))
		})
	})

	Describe("ResolveImages", func() {
		It("should fail when required images are missing", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			imageSet := &operatorv1.ImageSet{
				Spec: operatorv1.ImageSetSpec{
					Images: []operatorv1.Image{},
				},
			}

			err = component.ResolveImages(imageSet)
			Expect(err).Should(HaveOccurred())
		})
	})

	Describe("Objects", func() {
		It("should return CRDs", func() {
			crds, _, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, objsToDelete := crds.Objects()
			Expect(objsToDelete).To(BeEmpty())

			// Verify we have exactly 15 Istio CRDs
			Expect(objsToCreate).To(HaveLen(15))

			// Check that all returned objects are actually CRDs
			for _, obj := range objsToCreate {
				_, ok := obj.(*apiextv1.CustomResourceDefinition)
				Expect(ok).To(BeTrue(), "Expected all objects to be CRDs")
			}

			// Verify all key Istio CRDs are present
			crdNames := make([]string, 0, len(objsToCreate))
			for _, obj := range objsToCreate {
				if crd, ok := obj.(*apiextv1.CustomResourceDefinition); ok {
					crdNames = append(crdNames, crd.Name)
				}
			}

			// Verify all expected Istio CRDs
			Expect(crdNames).To(ConsistOf(
				"wasmplugins.extensions.istio.io",
				"trafficextensions.extensions.istio.io",
				"destinationrules.networking.istio.io",
				"envoyfilters.networking.istio.io",
				"gateways.networking.istio.io",
				"proxyconfigs.networking.istio.io",
				"serviceentries.networking.istio.io",
				"sidecars.networking.istio.io",
				"virtualservices.networking.istio.io",
				"workloadentries.networking.istio.io",
				"workloadgroups.networking.istio.io",
				"authorizationpolicies.security.istio.io",
				"peerauthentications.security.istio.io",
				"requestauthentications.security.istio.io",
				"telemetries.telemetry.istio.io",
			))
		})

		It("should return objects to create", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, objsToDelete := component.Objects()

			Expect(objsToCreate).To(HaveLen(32))
			Expect(objsToDelete).To(HaveLen(3))

			expectedResources := getCommonExpectedResources()
			expectedDeleteResources := getCommonExpectedDeleteResources()

			rtest.ExpectResources(objsToCreate, expectedResources)
			rtest.ExpectResources(objsToDelete, expectedDeleteResources)
		})

		It("should render network policies with correct tier, selector, and ingress/egress rules", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			// Verify istiod policy
			istiodPolicy, err := rtest.GetResourceOfType[*v3.NetworkPolicy](objsToCreate, istio.IstioIstiodPolicyName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(istiodPolicy.Spec.Tier).To(Equal(networkpolicy.CalicoTierName))
			Expect(istiodPolicy.Spec.Selector).To(Equal(networkpolicy.KubernetesAppSelector(istio.IstioIstiodDeploymentName)))
			Expect(istiodPolicy.Spec.Ingress).To(HaveLen(1))
			Expect(istiodPolicy.Spec.Ingress[0].Destination.Ports).To(ContainElements(
				numorstring.SinglePort(15012),
				numorstring.SinglePort(15017),
			))
			Expect(istiodPolicy.Spec.Egress).To(HaveLen(1))
			Expect(istiodPolicy.Spec.Egress[0].Action).To(Equal(v3.Allow))

			// Verify istio-cni policy
			cniPolicy, err := rtest.GetResourceOfType[*v3.NetworkPolicy](objsToCreate, istio.IstioCNIPolicyName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cniPolicy.Spec.Tier).To(Equal(networkpolicy.CalicoTierName))
			Expect(cniPolicy.Spec.Selector).To(Equal(networkpolicy.KubernetesAppSelector(istio.IstioCNIDaemonSetName)))
			Expect(cniPolicy.Spec.Egress).To(HaveLen(1))
			Expect(cniPolicy.Spec.Egress[0].Action).To(Equal(v3.Allow))

			// Verify ztunnel policy
			ztunnelPolicy, err := rtest.GetResourceOfType[*v3.NetworkPolicy](objsToCreate, istio.IstioZTunnelPolicyName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(ztunnelPolicy.Spec.Tier).To(Equal(networkpolicy.CalicoTierName))
			Expect(ztunnelPolicy.Spec.Selector).To(Equal(networkpolicy.KubernetesAppSelector(istio.IstioZTunnelDaemonSetName)))
			Expect(ztunnelPolicy.Spec.Egress).NotTo(BeEmpty())
			foundIstiodRule := false
			for _, rule := range ztunnelPolicy.Spec.Egress {
				if rule.Destination.Selector != "" {
					foundIstiodRule = true
					break
				}
			}
			Expect(foundIstiodRule).To(BeTrue(), "Expected egress rule for istiod service")
		})

		It("should set TRANSPARENT_NETWORK_POLICIES env var on ztunnel", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(daemonset.Spec.Template.Spec.Containers[0].Env).To(ContainElements(corev1.EnvVar{
				Name:  "TRANSPARENT_NETWORK_POLICIES",
				Value: "true",
			}))
		})

		It("should set MAGIC_DSCP_MARK env var on CNI", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(daemonset.Spec.Template.Spec.Containers[0].Env).To(ContainElements(corev1.EnvVar{
				Name:  "MAGIC_DSCP_MARK",
				Value: "11",
			}))
		})

		It("should use the default CNI bin directory when no platform is set", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundCNIBinVolume := false
			for _, vol := range daemonset.Spec.Template.Spec.Volumes {
				if vol.Name == "cni-bin-dir" && vol.HostPath != nil {
					Expect(vol.HostPath.Path).To(Equal("/opt/cni/bin"))
					foundCNIBinVolume = true
				}
			}
			Expect(foundCNIBinVolume).To(BeTrue(), "Expected cni-bin-dir volume with default path /opt/cni/bin")
		})

		It("should use the configured CNI bin directory", func() {
			cfg.Installation.CNI = &operatorv1.CNISpec{BinDir: ptr.To("/custom/cni/bin")}

			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()
			Expect(cniBinDirHostPath(objsToCreate)).To(Equal("/custom/cni/bin"))
		})
	})

	Describe("Certificate authority and trust anchors", func() {
		var ca *istio.CA

		BeforeEach(func() {
			var err error
			ca, err = istio.GenerateCA("cluster.local")
			Expect(err).NotTo(HaveOccurred())
			cfg.LocalCA = ca
			cfg.CASource = istio.CASourceOperatorManaged
		})

		renderObjects := func() []client.Object {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			objs, _ := component.Objects()
			return objs
		}

		cacertsOf := func(objs []client.Object) *corev1.Secret {
			s, err := rtest.GetResourceOfType[*corev1.Secret](objs, istio.CACertsSecretName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			return s
		}

		It("renders a complete cacerts from the local CA, labelled with its source", func() {
			cacerts := cacertsOf(renderObjects())
			Expect(cacerts.Type).To(Equal(corev1.SecretTypeOpaque))
			Expect(cacerts.Labels).To(HaveKeyWithValue(istio.CACertsLabel, "operatorManaged"))
			Expect(cacerts.Data).To(HaveLen(4))
			Expect(cacerts.Data[istio.CACertKey]).To(Equal(ca.CertPEM))
			Expect(cacerts.Data[istio.CAKeyKey]).To(Equal(ca.KeyPEM))
			Expect(cacerts.Data[istio.CertChainKey]).To(Equal(istio.EncodeCertificates(ca.Chain...)))
			Expect(cacerts.Data[istio.RootCertKey]).To(Equal(istio.ComposeRootBundle(ca.Roots)))

			cfg.CASource = istio.CASourceSecret
			Expect(cacertsOf(renderObjects()).Labels).To(HaveKeyWithValue(istio.CACertsLabel, "secret"))
		})

		It("appends additional roots and extra roots to root-cert.pem, deduplicated and sorted", func() {
			a, b := newTestCert("a", nil, true), newTestCert("b", nil, true)
			ca.ExtraRoots = []*x509.Certificate{b.cert}
			cfg.AdditionalRoots = []*x509.Certificate{b.cert, a.cert, ca.Roots[0]}

			bundle := cacertsOf(renderObjects()).Data[istio.RootCertKey]
			Expect(pemBlockCount(bundle)).To(Equal(3))
			Expect(bundle).To(Equal(istio.ComposeRootBundle(ca.Roots, []*x509.Certificate{a.cert, b.cert})))
		})

		It("labels cacerts with the signing certificate's issuer and expiry, alongside the transition record", func() {
			signer, err := certificatemanagement.ParseCertificate(ca.CertPEM)
			Expect(err).NotTo(HaveOccurred())
			cfg.Transition = &istio.SignerTransition{Phase: istio.TransitionDistributeRoot}

			cacerts := cacertsOf(renderObjects())
			Expect(cacerts.Labels).To(HaveKey(certificatemanagement.SignerLabel))
			Expect(cacerts.Labels).To(HaveKeyWithValue(istio.CACertsLabel, "operatorManaged"))
			Expect(cacerts.Annotations).To(HaveKeyWithValue(certificatemanagement.IssuerAnnotation, signer.Issuer.CommonName))
			Expect(cacerts.Annotations).To(HaveKeyWithValue(certificatemanagement.ExpiryAnnotation, signer.NotAfter.UTC().Format(certificatemanagement.ExpiryFormat)))
			Expect(cacerts.Annotations).To(HaveKey(istio.TransitionPhaseAnnotation))
		})

		It("labels cacerts with the earliest expiry on the chain when an issuer expires before the signer", func() {
			rootExpiry := time.Now().Add(2 * time.Hour).Truncate(time.Second)
			root := reissueWith(newTestCert("root", nil, true), nil, func(c *x509.Certificate) { c.NotAfter = rootExpiry })
			intermediate := newTestCert("intermediate", root, true)
			Expect(intermediate.cert.NotAfter.After(rootExpiry)).To(BeTrue())
			cfg.LocalCA = &istio.CA{
				CertPEM: intermediate.certPEM,
				KeyPEM:  intermediate.keyPEM,
				Chain:   []*x509.Certificate{intermediate.cert, root.cert},
				Roots:   []*x509.Certificate{root.cert},
			}
			cfg.CASource = istio.CASourceSecret

			cacerts := cacertsOf(renderObjects())
			Expect(cacerts.Annotations).To(HaveKeyWithValue(certificatemanagement.ExpiryAnnotation, rootExpiry.UTC().Format(certificatemanagement.ExpiryFormat)))
			Expect(cacerts.Annotations).To(HaveKeyWithValue(certificatemanagement.IssuerAnnotation, "root"))
		})

		istiodHashOf := func(objs []client.Object) string {
			d, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			return d.Spec.Template.Annotations[istio.CACertsHashAnnotation]
		}

		It("publishes only its own root and the trust domain", func() {
			a := newTestCert("a", nil, true)
			ca.ExtraRoots = []*x509.Certificate{a.cert}
			cfg.AdditionalRoots = []*x509.Certificate{newTestCert("b", nil, true).cert}
			cfg.OwnRoots = []*x509.Certificate{newTestCert("ignored", nil, true).cert}

			cm, err := rtest.GetResourceOfType[*corev1.ConfigMap](renderObjects(), istio.TrustExportConfigMapName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			Expect(cm.Data).To(HaveLen(2))
			Expect(cm.Data[istio.RootCertKey]).To(Equal(string(ca.CertPEM)))
			Expect(cm.Data[istio.TrustDomainKey]).To(Equal("cluster.local"))
		})

		It("renders the trust domain to istiod, ztunnel and the published ConfigMap", func() {
			cfg.Istio.Spec.TrustDomain = ptr.To("mesh.example")
			objs := renderObjects()

			meshCM, err := rtest.GetResourceOfType[*corev1.ConfigMap](objs, "istio", istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			Expect(meshCM.Data["mesh"]).To(ContainSubstring("trustDomain: mesh.example"))

			ztunnel, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objs, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			rtest.ExpectEnv(ztunnel.Spec.Template.Spec.Containers[0].Env, "TRUST_DOMAIN", "mesh.example")

			cm, err := rtest.GetResourceOfType[*corev1.ConfigMap](objs, istio.TrustExportConfigMapName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			Expect(cm.Data[istio.TrustDomainKey]).To(Equal("mesh.example"))
		})

		It("defaults the trust domain to cluster.local", func() {
			objs := renderObjects()
			meshCM, err := rtest.GetResourceOfType[*corev1.ConfigMap](objs, "istio", istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			Expect(meshCM.Data["mesh"]).To(ContainSubstring("trustDomain: cluster.local"))
			ztunnel, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objs, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			rtest.ExpectEnv(ztunnel.Spec.Template.Spec.Containers[0].Env, "TRUST_DOMAIN", "cluster.local")
		})

		It("renders the workload certificate TTL on ztunnel in whole seconds", func() {
			cfg.Istio.Spec.WorkloadCertificateTTL = &metav1.Duration{Duration: 90 * time.Minute}
			ztunnel, err := rtest.GetResourceOfType[*appsv1.DaemonSet](renderObjects(), istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			rtest.ExpectEnv(ztunnel.Spec.Template.Spec.Containers[0].Env, "SECRET_TTL", "5400s")
		})

		It("leaves ztunnel on its default workload certificate TTL", func() {
			ztunnel, err := rtest.GetResourceOfType[*appsv1.DaemonSet](renderObjects(), istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			for _, env := range ztunnel.Spec.Template.Spec.Containers[0].Env {
				Expect(env.Name).NotTo(Equal("SECRET_TTL"))
			}
		})

		It("runs istiod as a multi-root mesh", func() {
			d, err := rtest.GetResourceOfType[*appsv1.Deployment](renderObjects(), istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			rtest.ExpectEnv(rtest.GetContainer(d.Spec.Template.Spec.Containers, "discovery").Env, "ISTIO_MULTIROOT_MESH", "true")
		})

		It("rolls istiod when the bundle changes and not otherwise", func() {
			objs := renderObjects()
			hash := istiodHashOf(objs)
			Expect(hash).To(Equal(rmeta.SecretsAnnotationHash(cacertsOf(objs))))
			Expect(istiodHashOf(renderObjects())).To(Equal(hash))

			cfg.AdditionalRoots = []*x509.Certificate{newTestCert("a", nil, true).cert}
			Expect(istiodHashOf(renderObjects())).NotTo(Equal(hash))
		})

		It("renders no cacerts without a local CA and keeps the hash of the current one", func() {
			current := cacertsOf(renderObjects())
			cfg.LocalCA = nil
			cfg.CurrentCACerts = current

			objs := renderObjects()
			_, err := rtest.GetResourceOfType[*corev1.Secret](objs, istio.CACertsSecretName, istio.IstioNamespace)
			Expect(err).To(HaveOccurred())
			Expect(istiodHashOf(objs)).To(Equal(rmeta.SecretsAnnotationHash(current)))
			_, err = rtest.GetResourceOfType[*corev1.ConfigMap](objs, istio.TrustExportConfigMapName, istio.IstioNamespace)
			Expect(err).To(HaveOccurred())

			cfg.OwnRoots = ca.Roots
			cm, err := rtest.GetResourceOfType[*corev1.ConfigMap](renderObjects(), istio.TrustExportConfigMapName, istio.IstioNamespace)
			Expect(err).NotTo(HaveOccurred())
			Expect(cm.Data[istio.RootCertKey]).To(Equal(string(ca.CertPEM)))
		})

		It("refuses a cacerts that would not fit in a Secret", func() {
			for size := 0; size <= corev1.MaxSecretSize; {
				root := newTestCert("anchor", nil, true)
				cfg.AdditionalRoots = append(cfg.AdditionalRoots, root.cert)
				size += len(root.certPEM)
			}
			_, _, err := istio.Istio(cfg)
			Expect(err).To(MatchError(ContainSubstring("Secret calico-system/cacerts would hold")))

			cfg.AdditionalRoots = cfg.AdditionalRoots[:1]
			_, _, err = istio.Istio(cfg)
			Expect(err).NotTo(HaveOccurred())
		})

		It("renders no hash annotation without any cacerts", func() {
			cfg.LocalCA = nil
			Expect(istiodHashOf(renderObjects())).To(BeEmpty())
		})

		Context("ztunnel trust roll", func() {
			ztunnelOf := func(objs []client.Object) *appsv1.DaemonSet {
				ds, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objs, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				return ds
			}
			ztunnelHash := func() string {
				return ztunnelOf(renderObjects()).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
			}

			trustHold := func() string {
				_, component, err := istio.Istio(cfg)
				Expect(err).ShouldNot(HaveOccurred())
				return component.TrustRollHold()
			}

			It("leaves ztunnel alone while it trusts only the signer", func() {
				Expect(ztunnelHash()).To(BeEmpty())
				Expect(trustHold()).To(BeEmpty())
			})

			It("rolls ztunnel when the roots beside the signer's change, and not for their order", func() {
				a, b := newTestCert("a", nil, true), newTestCert("b", nil, true)
				cfg.AdditionalRoots = []*x509.Certificate{a.cert}
				hash := ztunnelHash()
				Expect(hash).NotTo(BeEmpty())

				cfg.AdditionalRoots = []*x509.Certificate{a.cert, b.cert}
				withB := ztunnelHash()
				Expect(withB).NotTo(Equal(hash))
				cfg.AdditionalRoots = []*x509.Certificate{b.cert, a.cert}
				Expect(ztunnelHash()).To(Equal(withB))

				cfg.AdditionalRoots = []*x509.Certificate{a.cert}
				ca.ExtraRoots = []*x509.Certificate{b.cert}
				Expect(ztunnelHash()).To(Equal(withB))
			})

			It("does not roll ztunnel for a trust anchor that is a signer's root", func() {
				cfg.AdditionalRoots = slices.Clone(ca.Roots)
				Expect(ztunnelHash()).To(BeEmpty())

				a := newTestCert("a", nil, true)
				cfg.AdditionalRoots = []*x509.Certificate{a.cert}
				hash := ztunnelHash()
				cfg.AdditionalRoots = append([]*x509.Certificate{a.cert}, ca.Roots...)
				Expect(ztunnelHash()).To(Equal(hash))

				next, err := istio.GenerateCA("cluster.local")
				Expect(err).NotTo(HaveOccurred())
				cfg.Transition = &istio.SignerTransition{
					Phase:    istio.TransitionSwitchSigner,
					Retiring: ca.Roots,
					Incoming: next.Roots,
				}
				cfg.LocalCA = next
				Expect(ztunnelHash()).To(Equal(hash))
			})

			It("does not roll ztunnel for a signer change", func() {
				cfg.AdditionalRoots = []*x509.Certificate{newTestCert("a", nil, true).cert}
				hash := ztunnelHash()

				next, err := istio.GenerateCA("cluster.local")
				Expect(err).NotTo(HaveOccurred())
				cfg.Transition = &istio.SignerTransition{
					Phase:    istio.TransitionSwitchSigner,
					Retiring: ca.Roots,
					Incoming: next.Roots,
				}
				cfg.LocalCA = next
				Expect(ztunnelHash()).To(Equal(hash))
			})

			It("moves the hash only once istiod serves the bundle", func() {
				cfg.AdditionalRoots = []*x509.Certificate{newTestCert("a", nil, true).cert}
				objs := renderObjects()
				cfg.CurrentCACerts = cacertsOf(objs)
				want := ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				ztunnel := ztunnelOf(objs).DeepCopy()
				ztunnel.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation] = "running"
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnel}

				Expect(ztunnelHash()).To(Equal("running"))
				Expect(trustHold()).To(ContainSubstring("to serve them: 0 of 1 replicas updated"))

				replicas := ptr.Deref(istiod.Spec.Replicas, 1)
				istiod.Status = appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				Expect(ztunnelHash()).To(Equal(want))
				Expect(trustHold()).To(BeEmpty())
			})

			It("holds the hash while an istiod the operator ignores does not serve the bundle", func() {
				cfg.AdditionalRoots = []*x509.Certificate{newTestCert("a", nil, true).cert}
				objs := renderObjects()
				cfg.CurrentCACerts = cacertsOf(objs)
				want := ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				ignored := istiod.DeepCopy()
				ignored.Spec.Template.Annotations[istio.CACertsHashAnnotation] = "old"
				ztunnel := ztunnelOf(objs).DeepCopy()
				ztunnel.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation] = "running"
				cfg.Live = &istio.LiveWorkloads{Istiod: ignored, ZTunnel: ztunnel, IstiodIgnored: true}

				Expect(ztunnelHash()).To(Equal("running"))
				Expect(trustHold()).To(ContainSubstring("the operator is told to ignore that Deployment"))

				replicas := ptr.Deref(istiod.Spec.Replicas, 1)
				istiod.Status = appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnel}
				Expect(ztunnelHash()).To(Equal(want))
			})

			It("rolls ztunnel for a root that was added and withdrawn again while istiod rolled", func() {
				b := newTestCert("b", nil, true)
				objs := renderObjects()
				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				replicas := ptr.Deref(istiod.Spec.Replicas, 1)
				settled := appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				istiod.Status = settled
				ztunnel := ztunnelOf(objs)
				before := ztunnel.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnel}
				cfg.CurrentCACerts = cacertsOf(objs)
				render := func() {
					objs = renderObjects()
					cfg.CurrentCACerts = cacertsOf(objs)
				}

				cfg.AdditionalRoots = []*x509.Certificate{b.cert}
				render()
				Expect(ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]).To(Equal(before))
				Expect(cfg.CurrentCACerts.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollPendingAnnotation, "true"))

				cfg.AdditionalRoots = nil
				istiod.Status = appsv1.DeploymentStatus{}
				render()
				Expect(ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]).To(Equal(before))
				Expect(cfg.CurrentCACerts.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollPendingAnnotation, "true"))
				Expect(trustHold()).NotTo(BeEmpty())

				istiod.Status = settled
				render()
				rolled := ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
				Expect(rolled).NotTo(Equal(before))
				Expect(cfg.CurrentCACerts.Annotations).NotTo(HaveKey(istio.ZTunnelTrustRollPendingAnnotation))
				Expect(cfg.CurrentCACerts.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollCountAnnotation, "1"))

				cfg.Live.ZTunnel = ztunnelOf(objs)
				render()
				Expect(ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]).To(Equal(rolled), "a settled roll does not repeat")
				Expect(trustHold()).To(BeEmpty())

				By("losing the count with a cacerts that was deleted, then repeating the change")
				delete(cfg.CurrentCACerts.Annotations, istio.ZTunnelTrustRollCountAnnotation)
				cfg.AdditionalRoots = []*x509.Certificate{b.cert}
				render()
				cfg.AdditionalRoots = nil
				istiod.Status = appsv1.DeploymentStatus{}
				render()
				istiod.Status = settled
				render()
				Expect(ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]).NotTo(Equal(rolled))
				Expect(cfg.CurrentCACerts.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollCountAnnotation, "2"))
			})

			It("does not roll ztunnel again when it reads a cacerts from before the roll settled", func() {
				objs := renderObjects()
				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				replicas := ptr.Deref(istiod.Spec.Replicas, 1)
				istiod.Status = appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnelOf(objs)}
				cfg.CurrentCACerts = nil
				pending := cacertsOf(renderObjects())
				Expect(pending.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollPendingAnnotation, "true"))

				cfg.CurrentCACerts = pending
				objs = renderObjects()
				rolled := ztunnelOf(objs)
				Expect(rolled.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollCountAnnotation, "1"))
				settled := cacertsOf(objs)

				cfg.Live.ZTunnel = rolled
				objs = renderObjects()
				Expect(ztunnelOf(objs).Spec.Template.Annotations).To(Equal(rolled.Spec.Template.Annotations))
				Expect(cacertsOf(objs).Annotations).To(Equal(settled.Annotations))

				By("losing cacerts after the roll, which is a change that may be in flight")
				cfg.CurrentCACerts = nil
				recreated := cacertsOf(renderObjects())
				Expect(recreated.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollCountAnnotation, "1"))
				cfg.CurrentCACerts = recreated
				objs = renderObjects()
				Expect(ztunnelOf(objs).Spec.Template.Annotations).NotTo(Equal(rolled.Spec.Template.Annotations))
				Expect(ztunnelOf(objs).Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollCountAnnotation, "2"))
			})

			settledIstiodAndZTunnel := func() (*appsv1.Deployment, *appsv1.DaemonSet, []client.Object) {
				objs := renderObjects()
				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				replicas := ptr.Deref(istiod.Spec.Replicas, 1)
				istiod.Status = appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				return istiod, ztunnelOf(objs), objs
			}

			It("holds the hash while an ignored cacerts in the cluster does not hold the rendered bundle", func() {
				_, ztunnel, before := settledIstiodAndZTunnel()
				stale := cacertsOf(before)
				running := ztunnel.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]

				cfg.AdditionalRoots = []*x509.Certificate{newTestCert("a", nil, true).cert}
				istiod, _, _ := settledIstiodAndZTunnel()
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnel}
				cfg.CurrentCACerts = stale
				cfg.CACertsIgnored = true
				Expect(ztunnelHash()).To(Equal(running), "istiod's template has the hash, the Secret was never written")
				Expect(trustHold()).To(ContainSubstring("waits for Secret"))

				cfg.CACertsIgnored = false
				cfg.CurrentCACerts = cacertsOf(renderObjects())
				cfg.Live.ZTunnel = ztunnel
				Expect(ztunnelHash()).NotTo(Equal(running))
			})

			It("rolls ztunnel after a cacerts that was deleted is rendered again", func() {
				istiod, ztunnel, _ := settledIstiodAndZTunnel()
				running := ztunnel.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnel}

				cfg.CurrentCACerts = nil
				objs := renderObjects()
				Expect(ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]).To(Equal(running))
				Expect(cacertsOf(objs).Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollPendingAnnotation, "true"))

				cfg.CurrentCACerts = cacertsOf(objs)
				objs = renderObjects()
				Expect(ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]).NotTo(Equal(running))
				Expect(cacertsOf(objs).Annotations).NotTo(HaveKey(istio.ZTunnelTrustRollPendingAnnotation))
			})

			It("holds a pending roll while the operator is told to ignore cacerts", func() {
				istiod, ztunnel, _ := settledIstiodAndZTunnel()
				running := ztunnel.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnel}
				cfg.CurrentCACerts = nil
				pending := cacertsOf(renderObjects())
				Expect(pending.Annotations).To(HaveKeyWithValue(istio.ZTunnelTrustRollPendingAnnotation, "true"))

				cfg.CurrentCACerts = pending
				cfg.CACertsIgnored = true
				for range 5 {
					applied := ztunnelOf(renderObjects())
					Expect(applied.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]).To(Equal(running))
					cfg.Live.ZTunnel = applied
				}
				Expect(trustHold()).To(ContainSubstring("cannot record the restart"))

				cfg.CACertsIgnored = false
				Expect(ztunnelHash()).NotTo(Equal(running))
				Expect(trustHold()).To(BeEmpty())
			})

			It("reports a ztunnel the operator ignores that runs without the served roots", func() {
				cfg.AdditionalRoots = []*x509.Certificate{newTestCert("a", nil, true).cert}
				objs := renderObjects()
				cfg.CurrentCACerts = cacertsOf(objs)
				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				replicas := ptr.Deref(istiod.Spec.Replicas, 1)
				istiod.Status = appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				stale := ztunnelOf(objs).DeepCopy()
				stale.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation] = "running"

				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: stale, ZTunnelIgnored: true}
				Expect(trustHold()).To(ContainSubstring("ztunnel does not restart to apply changed Istio trust anchors"))

				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: stale}
				Expect(trustHold()).To(BeEmpty(), "the operator rolls a ztunnel it manages")

				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: ztunnelOf(objs), ZTunnelIgnored: true}
				Expect(trustHold()).To(BeEmpty(), "an ignored ztunnel that has the roots needs nothing")
			})

			It("gives a ztunnel created while istiod rolls out a hash that rolls it again once istiod serves the bundle", func() {
				a := newTestCert("a", nil, true)
				cfg.AdditionalRoots = []*x509.Certificate{a.cert}
				objs := renderObjects()
				cfg.CurrentCACerts = cacertsOf(objs)
				want := ztunnelOf(objs).Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod}

				pending := ztunnelHash()
				Expect(pending).NotTo(BeEmpty())
				Expect(pending).NotTo(Equal(want))
				Expect(trustHold()).NotTo(BeEmpty())
				cfg.AdditionalRoots = nil
				Expect(ztunnelHash()).To(Equal(pending), "removing the last root still needs a roll")

				cfg.AdditionalRoots = []*x509.Certificate{a.cert}
				replicas := ptr.Deref(istiod.Spec.Replicas, 1)
				istiod.Status = appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				Expect(ztunnelHash()).To(Equal(want))

				cfg.Live = &istio.LiveWorkloads{}
				Expect(ztunnelHash()).To(Equal(want), "a new istiod starts on the new bundle")
			})

			It("rolls a ztunnel created beside a new istiod that started on an ignored cacerts without the new roots", func() {
				cfg.CurrentCACerts = cacertsOf(renderObjects())
				cfg.AdditionalRoots = []*x509.Certificate{newTestCert("a", nil, true).cert}
				cfg.CACertsIgnored = true
				cfg.Live = &istio.LiveWorkloads{}

				objs := renderObjects()
				created := ztunnelOf(objs)
				Expect(trustHold()).To(ContainSubstring("the operator does not write a Secret it is told to ignore"))
				Expect(istiodHashOf(objs)).To(Equal(rmeta.SecretsAnnotationHash(cfg.CurrentCACerts)), "istiod starts on the Secret in the cluster")

				By("writing the Secret once it is released, which istiod reloads too late for a ztunnel that restarts at once")
				started, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				replicas := ptr.Deref(started.Spec.Replicas, 1)
				rolledOut := appsv1.DeploymentStatus{ObservedGeneration: started.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
				started.Status = rolledOut
				cfg.CACertsIgnored = false
				cfg.CurrentCACerts = cacertsOf(objs)
				cfg.Live = &istio.LiveWorkloads{Istiod: started, ZTunnel: created}
				objs = renderObjects()
				Expect(istiodHashOf(objs)).To(Equal(rmeta.SecretsAnnotationHash(cfg.CurrentCACerts)))
				Expect(istiodHashOf(objs)).NotTo(Equal(started.Spec.Template.Annotations[istio.CACertsHashAnnotation]), "istiod restarts onto the written Secret")
				Expect(ztunnelOf(objs).Spec.Template.Annotations).To(Equal(created.Spec.Template.Annotations))
				Expect(trustHold()).To(ContainSubstring("waits for Deployment"))

				istiod, err := rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				istiod.Status = rolledOut
				cfg.CurrentCACerts = cacertsOf(objs)
				cfg.Live = &istio.LiveWorkloads{Istiod: istiod, ZTunnel: created}
				Expect(ztunnelHash()).NotTo(Equal(created.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]))
				Expect(trustHold()).To(BeEmpty())
			})

			It("keeps the running hash without a local CA", func() {
				ztunnel := ztunnelOf(renderObjects()).DeepCopy()
				if ztunnel.Spec.Template.Annotations == nil {
					ztunnel.Spec.Template.Annotations = map[string]string{}
				}
				ztunnel.Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation] = "running"
				cfg.LocalCA = nil
				Expect(ztunnelHash()).To(BeEmpty())

				cfg.Live = &istio.LiveWorkloads{ZTunnel: ztunnel}
				Expect(ztunnelHash()).To(Equal("running"))
				Expect(trustHold()).To(BeEmpty())
			})
		})

		Describe("IstiodRolledOut", func() {
			var (
				cacerts *corev1.Secret
				istiod  *appsv1.Deployment
			)

			BeforeEach(func() {
				objs := renderObjects()
				cacerts = cacertsOf(objs)
				var err error
				istiod, err = rtest.GetResourceOfType[*appsv1.Deployment](objs, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				replicas := int32(1)
				if istiod.Spec.Replicas != nil {
					replicas = *istiod.Spec.Replicas
				}
				istiod.Status = appsv1.DeploymentStatus{ObservedGeneration: istiod.Generation, Replicas: replicas, UpdatedReplicas: replicas, AvailableReplicas: replicas}
			})

			It("is true once every replica serves the cacerts", func() {
				Expect(istio.IstiodRolledOut(istiod, cacerts)).To(BeTrue())
			})

			It("is false without a Deployment or cacerts", func() {
				Expect(istio.IstiodRolledOut(nil, cacerts)).To(BeFalse())
				Expect(istio.IstiodRolledOut(istiod, nil)).To(BeFalse())
			})

			It("is false while the template, the controller or the replicas lag", func() {
				stale := istiod.DeepCopy()
				stale.Spec.Template.Annotations[istio.CACertsHashAnnotation] = "other"
				Expect(istio.IstiodRolledOut(stale, cacerts)).To(BeFalse())

				unobserved := istiod.DeepCopy()
				unobserved.Generation = unobserved.Status.ObservedGeneration + 1
				Expect(istio.IstiodRolledOut(unobserved, cacerts)).To(BeFalse())

				rolling := istiod.DeepCopy()
				rolling.Status.Replicas++
				Expect(istio.IstiodRolledOut(rolling, cacerts)).To(BeFalse())

				unavailable := istiod.DeepCopy()
				unavailable.Status.AvailableReplicas = 0
				Expect(istio.IstiodRolledOut(unavailable, cacerts)).To(BeFalse())
			})
		})

		Context("during a signer transition", func() {
			var retiring, incoming, extra *testCert

			BeforeEach(func() {
				retiring, incoming = newTestCert("retiring", nil, true), newTestCert("incoming", nil, true)
				extra = newTestCert("extra", nil, true)
				cfg.AdditionalRoots = []*x509.Certificate{extra.cert}
				cfg.Transition = &istio.SignerTransition{
					Phase:    istio.TransitionAwaitDistribution,
					Deadline: time.Date(2026, 10, 31, 12, 0, 0, 500, time.FixedZone("PCT", -7*60*60)),
					Retiring: []*x509.Certificate{retiring.cert},
					Incoming: []*x509.Certificate{incoming.cert},
				}
			})

			It("records the phase, the deadline in UTC and both signers' roots on cacerts", func() {
				cacerts := cacertsOf(renderObjects())
				Expect(transitionRecord(cacerts)).To(Equal(map[string]string{
					istio.TransitionPhaseAnnotation:    "2",
					istio.TransitionDeadlineAnnotation: "2026-10-31T19:00:00Z",
					istio.TransitionFromAnnotation:     istio.Fingerprint(retiring.cert),
					istio.TransitionToAnnotation:       istio.Fingerprint(incoming.cert),
				}))
				Expect(cacerts.Annotations).To(HaveKeyWithValue(istio.SignerRootsAnnotation, istio.Fingerprints(cfg.LocalCA.Roots)))

				state := istio.ReadTransition(cacerts)
				Expect(state.Phase).To(Equal(istio.TransitionAwaitDistribution))
				Expect(state.Deadline.Equal(time.Date(2026, 10, 31, 19, 0, 0, 0, time.UTC))).To(BeTrue())
				Expect(state.Retiring).To(HaveLen(1))
				Expect(state.Retiring[0].Raw).To(Equal(retiring.cert.Raw))
				Expect(state.Incoming).To(HaveLen(1))
				Expect(state.Incoming[0].Raw).To(Equal(incoming.cert.Raw))
			})

			It("keeps both signers' roots in root-cert.pem beside the anchors, and publishes both and only both", func() {
				objs := renderObjects()
				bundle := cacertsOf(objs).Data[istio.RootCertKey]
				Expect(pemBlockCount(bundle)).To(Equal(4))
				Expect(bundle).To(Equal(istio.ComposeRootBundle(ca.Roots, []*x509.Certificate{retiring.cert, incoming.cert, extra.cert})))

				cm, err := rtest.GetResourceOfType[*corev1.ConfigMap](objs, istio.TrustExportConfigMapName, istio.IstioNamespace)
				Expect(err).NotTo(HaveOccurred())
				Expect(cm.Data[istio.RootCertKey]).To(Equal(string(istio.ComposeRootBundle(ca.Roots, []*x509.Certificate{retiring.cert, incoming.cert}))))
			})

			It("leaves the deadline off until the clock starts, and starting it does not roll istiod", func() {
				cfg.Transition.Deadline = time.Time{}
				objs := renderObjects()
				Expect(cacertsOf(objs).Annotations).NotTo(HaveKey(istio.TransitionDeadlineAnnotation))
				hash := istiodHashOf(objs)

				cfg.Transition.Deadline = time.Now()
				Expect(istiodHashOf(renderObjects())).To(Equal(hash))

				cfg.Transition = nil
				Expect(istiodHashOf(renderObjects())).NotTo(Equal(hash))
				Expect(transitionRecord(cacertsOf(renderObjects()))).To(BeEmpty())
				Expect(cacertsOf(renderObjects()).Annotations).To(HaveKeyWithValue(istio.SignerRootsAnnotation, istio.Fingerprints(cfg.LocalCA.Roots)))
			})
		})
	})

	Describe("Pull Secrets", func() {
		It("should append pull secrets to all workloads", func() {
			pullSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-pull-secret",
					Namespace: istio.IstioNamespace,
				},
			}
			cfg.PullSecrets = []*corev1.Secret{pullSecret}

			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			// Check istiod deployment
			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(deployment.Spec.Template.Spec.ImagePullSecrets).To(ContainElement(corev1.LocalObjectReference{Name: "test-pull-secret"}))

			// Check CNI daemonset
			cniDS, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(cniDS.Spec.Template.Spec.ImagePullSecrets).To(ContainElement(corev1.LocalObjectReference{Name: "test-pull-secret"}))

			// Check ztunnel daemonset
			ztunnelDS, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(ztunnelDS.Spec.Template.Spec.ImagePullSecrets).To(ContainElement(corev1.LocalObjectReference{Name: "test-pull-secret"}))
		})

		It("should include imagePullSecrets in istiod Helm values", func() {
			pullSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "my-pull-secret",
					Namespace: istio.IstioNamespace,
				},
			}
			cfg.PullSecrets = []*corev1.Secret{pullSecret}

			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			// The "values" ConfigMap contains the serialized Helm values for istiod.
			// Verify that imagePullSecrets appears in its data.
			valuesConfigMap, err := rtest.GetResourceOfType[*corev1.ConfigMap](objsToCreate, "values", istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			// The values ConfigMap should contain the imagePullSecrets key with the secret name
			found := false
			for _, v := range valuesConfigMap.Data {
				if strings.Contains(v, "imagePullSecrets") && strings.Contains(v, "my-pull-secret") {
					found = true
					break
				}
			}
			Expect(found).To(BeTrue(), "Expected imagePullSecrets with 'my-pull-secret' in istiod values ConfigMap")
		})

		It("should not include secret names in imagePullSecrets Helm values when no pull secrets configured", func() {
			cfg.PullSecrets = nil

			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			valuesConfigMap, err := rtest.GetResourceOfType[*corev1.ConfigMap](objsToCreate, "values", istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			// When no pull secrets are configured, imagePullSecrets should be
			// an empty array (the Helm chart default), not populated with names.
			for _, v := range valuesConfigMap.Data {
				Expect(v).NotTo(ContainSubstring("my-pull-secret"), "Expected no secret names in imagePullSecrets when none configured")
			}
		})

		It("should set gateways.seccompProfile so waypoints run in PSA-restricted namespaces", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			injectorConfigMap, err := rtest.GetResourceOfType[*corev1.ConfigMap](objsToCreate, istio.IstioSidecarInjectorConfigMapName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			var values struct {
				Gateways struct {
					SeccompProfile corev1.SeccompProfile `json:"seccompProfile"`
				} `json:"gateways"`
			}
			Expect(json.Unmarshal([]byte(injectorConfigMap.Data["values"]), &values)).To(Succeed())
			Expect(values.Gateways.SeccompProfile.Type).To(Equal(corev1.SeccompProfileTypeRuntimeDefault),
				"waypoint istio-proxy containers only get a seccompProfile when gateways.seccompProfile is set in the istiod values")
		})
	})

	Describe("Deployment Overrides", func() {
		DescribeTable("Istiod Deployment Overrides", func(overrides *operatorv1.IstiodDeployment, verify func(*appsv1.Deployment)) {
			cfg.Istio.Spec.IstiodDeployment = overrides
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()
			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			verify(deployment)
		},
			Entry("should apply affinity override",
				&operatorv1.IstiodDeployment{
					Spec: &operatorv1.IstiodDeploymentSpec{
						Template: &operatorv1.IstiodDeploymentSpecTemplate{
							Spec: &operatorv1.IstiodDeploymentPodSpec{
								Affinity: &corev1.Affinity{
									NodeAffinity: &corev1.NodeAffinity{
										RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
											NodeSelectorTerms: []corev1.NodeSelectorTerm{
												{
													MatchExpressions: []corev1.NodeSelectorRequirement{
														{
															Key:      "custom-affinity-key",
															Operator: corev1.NodeSelectorOpExists,
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
				func(deployment *appsv1.Deployment) {
					Expect(deployment.Spec.Template.Spec.Affinity).NotTo(BeNil())
					Expect(deployment.Spec.Template.Spec.Affinity.NodeAffinity).NotTo(BeNil())
					Expect(deployment.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchExpressions[0].Key).To(Equal("custom-affinity-key"))
				},
			),
			Entry("should apply node selector override",
				&operatorv1.IstiodDeployment{
					Spec: &operatorv1.IstiodDeploymentSpec{
						Template: &operatorv1.IstiodDeploymentSpecTemplate{
							Spec: &operatorv1.IstiodDeploymentPodSpec{
								NodeSelector: map[string]string{
									"custom-node-selector": "test-value",
								},
							},
						},
					},
				},
				func(deployment *appsv1.Deployment) {
					Expect(deployment.Spec.Template.Spec.NodeSelector).To(HaveKeyWithValue("custom-node-selector", "test-value"))
				},
			),
			Entry("should apply tolerations override",
				&operatorv1.IstiodDeployment{
					Spec: &operatorv1.IstiodDeploymentSpec{
						Template: &operatorv1.IstiodDeploymentSpecTemplate{
							Spec: &operatorv1.IstiodDeploymentPodSpec{
								Tolerations: []corev1.Toleration{
									{
										Key:      "custom-toleration",
										Operator: corev1.TolerationOpEqual,
										Value:    "test-value",
									},
								},
							},
						},
					},
				},
				func(deployment *appsv1.Deployment) {
					Expect(deployment.Spec.Template.Spec.Tolerations).To(ContainElement(corev1.Toleration{
						Key:      "custom-toleration",
						Operator: corev1.TolerationOpEqual,
						Value:    "test-value",
					}))
				},
			),
			Entry("should apply resources override",
				&operatorv1.IstiodDeployment{
					Spec: &operatorv1.IstiodDeploymentSpec{
						Template: &operatorv1.IstiodDeploymentSpecTemplate{
							Spec: &operatorv1.IstiodDeploymentPodSpec{
								Resources: &corev1.ResourceRequirements{
									Limits: corev1.ResourceList{
										"memory": resource.MustParse("2Gi"),
									},
									Requests: corev1.ResourceList{
										"memory": resource.MustParse("1Gi"),
									},
								},
							},
						},
					},
				},
				func(deployment *appsv1.Deployment) {
					Expect(deployment.Spec.Template.Spec.Containers).To(ContainElement(SatisfyAll(
						HaveField("Name", "discovery"),
						HaveField("Resources", corev1.ResourceRequirements{
							Limits:   corev1.ResourceList{"memory": resource.MustParse("2Gi")},
							Requests: corev1.ResourceList{"memory": resource.MustParse("1Gi")},
						}),
					)))
				},
			),
		)

		It("should keep the chart's default resources when no override is set", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()
			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			Expect(deployment.Spec.Template.Spec.Containers).To(ContainElement(SatisfyAll(HaveField("Name", "discovery"), HaveField("Resources.Requests", Not(BeEmpty())))))
		})
	})

	Describe("DaemonSet Overrides", func() {
		DescribeTable("CNI DaemonSet Overrides", func(overrides *operatorv1.IstioCNIDaemonset, verify func(*appsv1.DaemonSet)) {
			cfg.Istio.Spec.IstioCNIDaemonset = overrides
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()
			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			verify(daemonset)
		},
			Entry("should apply node selector override",
				&operatorv1.IstioCNIDaemonset{
					Spec: &operatorv1.IstioCNIDaemonsetSpec{
						Template: &operatorv1.IstioCNIDaemonsetSpecTemplate{
							Spec: &operatorv1.IstioCNIDaemonsetPodSpec{
								NodeSelector: map[string]string{
									"cni-node-selector": "test-value",
								},
							},
						},
					},
				},
				func(daemonset *appsv1.DaemonSet) {
					Expect(daemonset.Spec.Template.Spec.NodeSelector).To(HaveKeyWithValue("cni-node-selector", "test-value"))
				},
			),
			Entry("should apply tolerations override",
				&operatorv1.IstioCNIDaemonset{
					Spec: &operatorv1.IstioCNIDaemonsetSpec{
						Template: &operatorv1.IstioCNIDaemonsetSpecTemplate{
							Spec: &operatorv1.IstioCNIDaemonsetPodSpec{
								Tolerations: []corev1.Toleration{
									{
										Key:      "cni-toleration",
										Operator: corev1.TolerationOpEqual,
										Value:    "cni-value",
									},
								},
							},
						},
					},
				},
				func(daemonset *appsv1.DaemonSet) {
					Expect(daemonset.Spec.Template.Spec.Tolerations).To(ContainElement(corev1.Toleration{
						Key:      "cni-toleration",
						Operator: corev1.TolerationOpEqual,
						Value:    "cni-value",
					}))
				},
			),
		)

		DescribeTable("ZTunnel DaemonSet Overrides", func(overrides *operatorv1.ZTunnelDaemonset, verify func(*appsv1.DaemonSet)) {
			cfg.Istio.Spec.ZTunnelDaemonset = overrides
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()
			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			verify(daemonset)
		},
			Entry("should apply node selector override",
				&operatorv1.ZTunnelDaemonset{
					Spec: &operatorv1.ZTunnelDaemonsetSpec{
						Template: &operatorv1.ZTunnelDaemonsetSpecTemplate{
							Spec: &operatorv1.ZTunnelDaemonsetPodSpec{
								NodeSelector: map[string]string{
									"ztunnel-node-selector": "test-value",
								},
							},
						},
					},
				},
				func(daemonset *appsv1.DaemonSet) {
					Expect(daemonset.Spec.Template.Spec.NodeSelector).To(HaveKeyWithValue("ztunnel-node-selector", "test-value"))
				},
			),
			Entry("should apply affinity override",
				&operatorv1.ZTunnelDaemonset{
					Spec: &operatorv1.ZTunnelDaemonsetSpec{
						Template: &operatorv1.ZTunnelDaemonsetSpecTemplate{
							Spec: &operatorv1.ZTunnelDaemonsetPodSpec{
								Affinity: &corev1.Affinity{
									NodeAffinity: &corev1.NodeAffinity{
										RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
											NodeSelectorTerms: []corev1.NodeSelectorTerm{
												{
													MatchExpressions: []corev1.NodeSelectorRequirement{
														{
															Key:      "ztunnel-affinity-key",
															Operator: corev1.NodeSelectorOpExists,
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
				func(daemonset *appsv1.DaemonSet) {
					Expect(daemonset.Spec.Template.Spec.Affinity).NotTo(BeNil())
					Expect(daemonset.Spec.Template.Spec.Affinity.NodeAffinity).NotTo(BeNil())
					Expect(daemonset.Spec.Template.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchExpressions[0].Key).To(Equal("ztunnel-affinity-key"))
				},
			),
		)
	})

	Describe("DSCP Mark Configuration", func() {
		It("should set DSCP mark value correctly", func() {
			dscpMark := numorstring.DSCPFromInt(10)
			cfg.Istio.Spec.DSCPMark = &dscpMark

			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundEnvVar := false
			for _, container := range daemonset.Spec.Template.Spec.Containers {
				if container.Name == "install-cni" {
					for _, env := range container.Env {
						if env.Name == "MAGIC_DSCP_MARK" {
							Expect(env.Value).To(Equal("10"))
							foundEnvVar = true
							break
						}
					}
				}
			}
			Expect(foundEnvVar).To(BeTrue(), "MAGIC_DSCP_MARK env var not found")
		})
	})

	Describe("Component Metadata", func() {
		It("should return Ready as true", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(component.Ready()).To(BeTrue())
		})

		It("should return Linux as supported OS type", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(component.SupportedOSType()).To(Equal(rmeta.OSTypeLinux))
		})
	})

	Describe("CRDs Component", func() {
		It("should return Ready as true", func() {
			crds, _, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(crds.Ready()).To(BeTrue())
		})

		It("should return Linux as supported OS type", func() {
			crds, _, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(crds.SupportedOSType()).To(Equal(rmeta.OSTypeLinux))
		})

		It("should not require image resolution", func() {
			crds, _, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			imageSet := &operatorv1.ImageSet{
				Spec: operatorv1.ImageSetSpec{
					Images: []operatorv1.Image{},
				},
			}

			err = crds.ResolveImages(imageSet)
			Expect(err).ShouldNot(HaveOccurred())
		})
	})

	Describe("Image Patching", func() {
		It("should patch all required images", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			imageSet := getCalicoTestImageSet()
			err = component.ResolveImages(imageSet)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			// Verify istiod deployment image
			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundDiscoveryContainer := false
			for _, container := range deployment.Spec.Template.Spec.Containers {
				if container.Name == "discovery" {
					foundDiscoveryContainer = true
					expectedImage, _ := components.GetReference(components.ComponentCalicoIstioPilot, cfg.Installation.Registry, cfg.Installation.ImagePath, cfg.Installation.ImagePrefix, imageSet)
					Expect(container.Image).To(Equal(expectedImage))
					break
				}
			}
			Expect(foundDiscoveryContainer).To(BeTrue(), "discovery container not found in istiod deployment")

			// Verify CNI daemonset image
			cniDS, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundInstallCNIContainer := false
			for _, container := range cniDS.Spec.Template.Spec.Containers {
				if container.Name == "install-cni" {
					foundInstallCNIContainer = true
					expectedImage, _ := components.GetReference(components.ComponentCalicoIstioInstallCNI, cfg.Installation.Registry, cfg.Installation.ImagePath, cfg.Installation.ImagePrefix, imageSet)
					Expect(container.Image).To(Equal(expectedImage))
					break
				}
			}
			Expect(foundInstallCNIContainer).To(BeTrue(), "install-cni container not found in CNI daemonset")

			// Verify ztunnel daemonset image
			ztunnelDS, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundIstioProxyContainer := false
			for _, container := range ztunnelDS.Spec.Template.Spec.Containers {
				if container.Name == "istio-proxy" {
					foundIstioProxyContainer = true
					expectedImage, _ := components.GetReference(components.ComponentCalicoIstioZTunnel, cfg.Installation.Registry, cfg.Installation.ImagePath, cfg.Installation.ImagePrefix, imageSet)
					Expect(container.Image).To(Equal(expectedImage))
					break
				}
			}
			Expect(foundIstioProxyContainer).To(BeTrue(), "istio-proxy container not found in ztunnel daemonset")
		})

		It("should patch ConfigMap with proxyv2 image", func() {
			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			err = component.ResolveImages(getCalicoTestImageSet())
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()

			// Find the istio-sidecar-injector ConfigMap
			configMap, err := rtest.GetResourceOfType[*corev1.ConfigMap](objsToCreate, "istio-sidecar-injector", istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			// Verify that the fake image has been replaced
			for _, data := range configMap.Data {
				Expect(data).NotTo(ContainSubstring("fake.io/fakeimg/proxyv2:faketag"))
			}
		})

	})

	Describe("GKE Platform Configuration", func() {
		var component *istio.IstioComponent

		BeforeEach(func() {
			cfg.Installation.KubernetesProvider = operatorv1.ProviderGKE

			_, comp, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			component = comp
		})

		It("should render all workloads successfully on GKE", func() {
			objsToCreate, objsToDelete := component.Objects()

			// GKE adds: istio-cni ResourceQuota + ztunnel ResourceQuota
			Expect(objsToCreate).To(HaveLen(34))
			Expect(objsToDelete).To(HaveLen(3))

			// Start with common resources and append GKE-specific ones
			expectedResources := getCommonExpectedResources()
			expectedResources = append(expectedResources,
				// ResourceQuotas (GKE specific)
				&corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "istio-cni-resource-quota", Namespace: istio.IstioNamespace}},
				&corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "ztunnel", Namespace: istio.IstioNamespace}},
			)
			expectedDeleteResources := getCommonExpectedDeleteResources()

			rtest.ExpectResources(objsToCreate, expectedResources)
			rtest.ExpectResources(objsToDelete, expectedDeleteResources)
		})

		It("should set PLATFORM env var on istiod", func() {
			objsToCreate, _ := component.Objects()
			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundPlatformEnv := false
			for _, container := range deployment.Spec.Template.Spec.Containers {
				if container.Name == "discovery" {
					for _, env := range container.Env {
						if env.Name == "PLATFORM" {
							Expect(env.Value).To(Equal("gke"))
							foundPlatformEnv = true
						}
					}
				}
			}
			Expect(foundPlatformEnv).To(BeTrue(), "Expected PLATFORM=gke env var on istiod")
		})

		It("should use GKE CNI bin directory", func() {
			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			// /opt/cni/bin is read-only on GKE nodes; the writable CNI bin dir is /home/kubernetes/bin.
			foundCNIBinVolume := false
			for _, vol := range daemonset.Spec.Template.Spec.Volumes {
				if vol.Name == "cni-bin-dir" && vol.HostPath != nil {
					Expect(vol.HostPath.Path).To(Equal("/home/kubernetes/bin"))
					foundCNIBinVolume = true
				}
			}
			Expect(foundCNIBinVolume).To(BeTrue(), "Expected cni-bin-dir volume with GKE path /home/kubernetes/bin")
		})

		It("should prefer the configured CNI bin directory over the GKE default", func() {
			cfg.Installation.CNI = &operatorv1.CNISpec{BinDir: ptr.To("/custom/cni/bin")}

			_, component, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())

			objsToCreate, _ := component.Objects()
			Expect(cniBinDirHostPath(objsToCreate)).To(Equal("/custom/cni/bin"))
		})
	})

	Describe("OpenShift Platform Configuration", func() {
		var component *istio.IstioComponent

		BeforeEach(func() {
			cfg.Installation.KubernetesProvider = operatorv1.ProviderOpenShift

			_, comp, err := istio.Istio(cfg)
			Expect(err).ShouldNot(HaveOccurred())
			component = comp
		})

		It("should render all workloads successfully on OpenShift", func() {
			objsToCreate, objsToDelete := component.Objects()

			// OpenShift adds: NetworkAttachmentDefinition (CNI/Multus) +
			// ztunnel ClusterRole + ztunnel ClusterRoleBinding (SCC)
			Expect(objsToCreate).To(HaveLen(35))
			Expect(objsToDelete).To(HaveLen(3))
		})

		It("should include SCC use rule in istio-cni ClusterRole", func() {
			objsToCreate, _ := component.Objects()

			clusterRole, err := rtest.GetResourceOfType[*rbacv1.ClusterRole](objsToCreate, "istio-cni", "")
			Expect(err).ShouldNot(HaveOccurred())

			// Verify the OpenShift SCC rule is present
			foundSCCRule := false
			for _, rule := range clusterRole.Rules {
				for _, apiGroup := range rule.APIGroups {
					if apiGroup == "security.openshift.io" {
						Expect(rule.Resources).To(ContainElement("securitycontextconstraints"))
						Expect(rule.Verbs).To(ContainElement("use"))
						Expect(rule.ResourceNames).To(ContainElement("privileged"))
						foundSCCRule = true
					}
				}
			}
			Expect(foundSCCRule).To(BeTrue(), "Expected SCC 'use' rule in istio-cni ClusterRole for OpenShift")
		})

		It("should include SCC use rule in ztunnel ClusterRole", func() {
			objsToCreate, _ := component.Objects()

			clusterRole, err := rtest.GetResourceOfType[*rbacv1.ClusterRole](objsToCreate, "ztunnel", "")
			Expect(err).ShouldNot(HaveOccurred())

			foundSCCRule := false
			for _, rule := range clusterRole.Rules {
				for _, apiGroup := range rule.APIGroups {
					if apiGroup == "security.openshift.io" {
						Expect(rule.Resources).To(ContainElement("securitycontextconstraints"))
						Expect(rule.Verbs).To(ContainElement("use"))
						Expect(rule.ResourceNames).To(ContainElement("privileged"))
						foundSCCRule = true
					}
				}
			}
			Expect(foundSCCRule).To(BeTrue(), "Expected SCC 'use' rule in ztunnel ClusterRole for OpenShift")
		})

		It("should use OpenShift CNI bin directory", func() {
			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			// Verify the hostPath volume uses /var/lib/cni/bin (OpenShift path)
			foundCNIBinVolume := false
			for _, vol := range daemonset.Spec.Template.Spec.Volumes {
				if vol.Name == "cni-bin-dir" && vol.HostPath != nil {
					Expect(vol.HostPath.Path).To(Equal("/var/lib/cni/bin"))
					foundCNIBinVolume = true
				}
			}
			Expect(foundCNIBinVolume).To(BeTrue(), "Expected cni-bin-dir volume with OpenShift path /var/lib/cni/bin")
		})

		It("should use Multus CNI config directory", func() {
			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			// Verify the hostPath volume uses /etc/cni/multus/net.d (Multus config dir)
			foundCNINetVolume := false
			for _, vol := range daemonset.Spec.Template.Spec.Volumes {
				if vol.Name == "cni-net-dir" && vol.HostPath != nil {
					Expect(vol.HostPath.Path).To(Equal("/etc/cni/multus/net.d"))
					foundCNINetVolume = true
				}
			}
			Expect(foundCNINetVolume).To(BeTrue(), "Expected cni-net-dir volume with Multus path /etc/cni/multus/net.d")
		})

		It("should set PLATFORM env var on istiod", func() {
			objsToCreate, _ := component.Objects()

			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundPlatformEnv := false
			for _, container := range deployment.Spec.Template.Spec.Containers {
				if container.Name == "discovery" {
					for _, env := range container.Env {
						if env.Name == "PLATFORM" {
							Expect(env.Value).To(Equal("openshift"))
							foundPlatformEnv = true
						}
					}
				}
			}
			Expect(foundPlatformEnv).To(BeTrue(), "Expected PLATFORM=openshift env var on istiod")
		})

		It("should set trusted ztunnel namespace to calico-system on istiod", func() {
			objsToCreate, _ := component.Objects()

			deployment, err := rtest.GetResourceOfType[*appsv1.Deployment](objsToCreate, istio.IstioIstiodDeploymentName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundTrustedAccounts := false
			for _, container := range deployment.Spec.Template.Spec.Containers {
				if container.Name == "discovery" {
					for _, env := range container.Env {
						if env.Name == "CA_TRUSTED_NODE_ACCOUNTS" {
							Expect(env.Value).To(Equal("calico-system/ztunnel"))
							foundTrustedAccounts = true
						}
					}
				}
			}
			Expect(foundTrustedAccounts).To(BeTrue(), "Expected CA_TRUSTED_NODE_ACCOUNTS=calico-system/ztunnel on istiod")
		})

		It("should set SELinux context on ztunnel", func() {
			objsToCreate, _ := component.Objects()

			daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objsToCreate, istio.IstioZTunnelDaemonSetName, istio.IstioNamespace)
			Expect(err).ShouldNot(HaveOccurred())

			foundSELinux := false
			for _, container := range daemonset.Spec.Template.Spec.Containers {
				if container.Name == "istio-proxy" {
					Expect(container.SecurityContext).NotTo(BeNil())
					Expect(container.SecurityContext.SELinuxOptions).NotTo(BeNil())
					Expect(container.SecurityContext.SELinuxOptions.Type).To(Equal("spc_t"))
					foundSELinux = true
				}
			}
			Expect(foundSELinux).To(BeTrue(), "Expected SELinux type spc_t on ztunnel container")
		})
	})
})

// cniBinDirHostPath returns the hostPath of the istio-cni-node cni-bin-dir volume.
func cniBinDirHostPath(objs []client.Object) string {
	daemonset, err := rtest.GetResourceOfType[*appsv1.DaemonSet](objs, istio.IstioCNIDaemonSetName, istio.IstioNamespace)
	Expect(err).ShouldNot(HaveOccurred())
	for _, vol := range daemonset.Spec.Template.Spec.Volumes {
		if vol.Name == "cni-bin-dir" && vol.HostPath != nil {
			return vol.HostPath.Path
		}
	}
	Fail("istio-cni-node has no cni-bin-dir hostPath volume")
	return ""
}

// transitionRecord is the part of a cacerts' annotations that records a signer
// transition, without the certificate metadata that sits beside it.
func transitionRecord(s *corev1.Secret) map[string]string {
	out := map[string]string{}
	for k, v := range s.Annotations {
		if strings.HasPrefix(k, "operator.tigera.io/istio-ca-transition-") {
			out[k] = v
		}
	}
	return out
}
