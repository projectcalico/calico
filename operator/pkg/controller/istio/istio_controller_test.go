// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.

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

package istio

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	"github.com/stretchr/testify/mock"
	admregv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-api/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/apis"
	"github.com/projectcalico/calico/operator/pkg/common"
	"github.com/projectcalico/calico/operator/pkg/components"
	"github.com/projectcalico/calico/operator/pkg/controller"
	"github.com/projectcalico/calico/operator/pkg/controller/certificatemanager"
	"github.com/projectcalico/calico/operator/pkg/controller/status"
	"github.com/projectcalico/calico/operator/pkg/controller/utils"
	"github.com/projectcalico/calico/operator/pkg/ctrlruntime"
	ctrlrfake "github.com/projectcalico/calico/operator/pkg/ctrlruntime/client/fake"
	"github.com/projectcalico/calico/operator/pkg/extensions"
	"github.com/projectcalico/calico/operator/pkg/render"
	"github.com/projectcalico/calico/operator/pkg/render/istio"
	"github.com/projectcalico/calico/operator/test"
)

const testClusterGUID = "0123456789abcdef0123456789abcdef"

var _ = Describe("Istio controller tests", func() {
	var (
		cli                 client.Client
		scheme              *runtime.Scheme
		ctx                 context.Context
		mockStatus          *status.MockStatus
		installation        *operatorv1.Installation
		istioCR             *operatorv1.Istio
		clusterInfo         *v3.ClusterInformation
		objTrackerWithCalls test.ObjectTrackerWithCalls
		replicas            int32
	)

	BeforeEach(func() {
		// Set up the scheme
		scheme = runtime.NewScheme()
		Expect(apis.AddToScheme(scheme, false)).ShouldNot(HaveOccurred())
		Expect(appsv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
		Expect(rbacv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
		Expect(admregv1.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
		Expect(autoscalingv2.SchemeBuilder.AddToScheme(scheme)).ShouldNot(HaveOccurred())
		// EnvoyFilter is registered via apis.AddToScheme above.

		ctx = context.Background()
		objTrackerWithCalls = test.NewObjectTrackerWithCalls(scheme)
		cli = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjectTracker(&objTrackerWithCalls).Build()

		// Set up a mock status
		mockStatus = &status.MockStatus{}
		mockStatus.On("SetWarning", mock.Anything, mock.Anything).Return().Maybe()
		mockStatus.On("ClearWarning", mock.Anything).Return().Maybe()
		mockStatus.On("AddDaemonsets", mock.Anything).Maybe().Return()
		mockStatus.On("AddDeployments", mock.Anything).Maybe().Return()
		mockStatus.On("AddStatefulSets", mock.Anything).Maybe().Return()
		mockStatus.On("AddCronJobs", mock.Anything).Maybe()
		mockStatus.On("IsAvailable").Maybe().Return(true)
		mockStatus.On("OnCRFound").Maybe().Return()
		mockStatus.On("ClearDegraded").Maybe()
		mockStatus.On("SetDegraded", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Maybe().Return()
		mockStatus.On("ReadyToMonitor").Maybe()
		mockStatus.On("OnCRNotFound").Maybe().Return()
		mockStatus.On("SetMetaData", mock.Anything).Maybe().Return()

		// Apply prerequisites for the basic reconcile to succeed.
		certificateManager, err := certificatemanager.Create(cli, nil, "cluster.local", common.OperatorNamespace(), certificatemanager.AllowCACreation())
		Expect(err).NotTo(HaveOccurred())
		Expect(cli.Create(context.Background(), certificateManager.KeyPair().Secret(common.OperatorNamespace()))).NotTo(HaveOccurred())

		installation = &operatorv1.Installation{
			ObjectMeta: metav1.ObjectMeta{
				Name: "default",
			},
			Spec: operatorv1.InstallationSpec{
				ControlPlaneReplicas: &replicas,
				Variant:              operatorv1.Calico,
			},
			Status: operatorv1.InstallationStatus{
				Variant: operatorv1.Calico,
				Conditions: []metav1.Condition{
					{Type: string(operatorv1.ComponentAvailable), Status: metav1.ConditionTrue},
				},
			},
		}
		installation.Status.Computed = &installation.Spec

		istioCR = &operatorv1.Istio{
			ObjectMeta: metav1.ObjectMeta{
				Name: "default",
			},
		}

		clusterInfo = &v3.ClusterInformation{
			ObjectMeta: metav1.ObjectMeta{
				Name: "default",
			},
			Spec: v3.ClusterInformationSpec{
				ClusterGUID: testClusterGUID,
			},
		}

		replicas = 2
	})

	createResources := func() {
		// Clear any existing resourceVersion to avoid creation conflicts
		Expect(cli.Create(ctx, installation)).NotTo(HaveOccurred())
		Expect(cli.Create(ctx, istioCR)).NotTo(HaveOccurred())
		Expect(cli.Create(ctx, clusterInfo)).NotTo(HaveOccurred())
	}

	Context("Reconcile tests", func() {
		It("should handle basic Istio reconciliation", func() {
			createResources()

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			// The controller should successfully handle the reconciliation
			Expect(err).ShouldNot(HaveOccurred())

			// Verify the status methods were called appropriately
			mockStatus.AssertCalled(GinkgoT(), "OnCRFound")
			mockStatus.AssertCalled(GinkgoT(), "SetMetaData", mock.Anything)
		})

		It("should handle missing Installation resource", func() {
			Expect(cli.Create(ctx, istioCR)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())
			// Verify OnCRFound was called since we have an Istio resource
			mockStatus.AssertCalled(GinkgoT(), "OnCRFound")
		})

		It("should handle missing Istio resource", func() {
			Expect(cli.Create(ctx, installation)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())
			// Verify OnCRNotFound was called since we don't have an Istio resource
			mockStatus.AssertCalled(GinkgoT(), "OnCRNotFound")
		})

		Context("Istio configuration tests", func() {
			BeforeEach(func() {
				createResources()
			})

			It("should handle basic Istio spec configuration", func() {
				r := &ReconcileIstio{
					Client:   cli,
					scheme:   scheme,
					provider: operatorv1.ProviderNone,
					status:   mockStatus,
				}

				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				// The controller should successfully handle the basic configuration
				Expect(err).ShouldNot(HaveOccurred())

				// Verify that we got to the point where we found both CRs
				mockStatus.AssertCalled(GinkgoT(), "OnCRFound")
				mockStatus.AssertCalled(GinkgoT(), "SetMetaData", mock.Anything)
			})

			It("should handle Istiod deployment customization", func() {
				istioCR.Spec.IstiodDeployment = &operatorv1.IstiodDeployment{
					Spec: &operatorv1.IstiodDeploymentSpec{
						Template: &operatorv1.IstiodDeploymentSpecTemplate{
							Spec: &operatorv1.IstiodDeploymentPodSpec{
								NodeSelector: map[string]string{
									"kubernetes.io/os": "linux",
								},
							},
						},
					},
				}
				Expect(cli.Update(ctx, istioCR)).NotTo(HaveOccurred())

				r := &ReconcileIstio{
					Client:   cli,
					scheme:   scheme,
					provider: operatorv1.ProviderNone,
					status:   mockStatus,
				}

				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				// The controller should successfully handle the Istiod deployment customization
				Expect(err).ShouldNot(HaveOccurred())
			})

			It("should handle Istio CNI daemonset customization", func() {
				istioCR.Spec.IstioCNIDaemonset = &operatorv1.IstioCNIDaemonset{
					Spec: &operatorv1.IstioCNIDaemonsetSpec{
						Template: &operatorv1.IstioCNIDaemonsetSpecTemplate{
							Spec: &operatorv1.IstioCNIDaemonsetPodSpec{
								NodeSelector: map[string]string{
									"kubernetes.io/os": "linux",
								},
							},
						},
					},
				}
				Expect(cli.Update(ctx, istioCR)).NotTo(HaveOccurred())

				r := &ReconcileIstio{
					Client:   cli,
					scheme:   scheme,
					provider: operatorv1.ProviderNone,
					status:   mockStatus,
				}

				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				// The controller should successfully handle the Istio CNI daemonset customization
				Expect(err).ShouldNot(HaveOccurred())
			})
		})
	})

	Context("Istio CRD tests", func() {
		It("updates an Istio CRD left by an earlier release to the bundled version", func() {
			createResources()
			Expect(cli.Create(ctx, &apiextensionsv1.CustomResourceDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "sidecars.networking.istio.io"},
				Spec: apiextensionsv1.CustomResourceDefinitionSpec{
					Group: "networking.istio.io",
					Names: apiextensionsv1.CustomResourceDefinitionNames{Plural: "sidecars", Kind: "Sidecar"},
					Scope: apiextensionsv1.NamespaceScoped,
					Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
						{Name: "v1alpha3", Served: true, Storage: true},
					},
				},
			})).NotTo(HaveOccurred())

			r := &ReconcileIstio{Client: cli, scheme: scheme, provider: operatorv1.ProviderNone, status: mockStatus}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			crd := &apiextensionsv1.CustomResourceDefinition{}
			Expect(cli.Get(ctx, client.ObjectKey{Name: "sidecars.networking.istio.io"}, crd)).NotTo(HaveOccurred())
			var versions []string
			for _, v := range crd.Spec.Versions {
				versions = append(versions, v.Name)
				Expect(v.Schema).NotTo(BeNil(), "version %s has no schema", v.Name)
			}
			Expect(versions).To(ConsistOf("v1", "v1alpha3", "v1beta1"))
		})
	})

	Context("Gateway API CRD version tests", func() {
		var r *ReconcileIstio

		gatewayAPICRD := func(name string, annotations map[string]string) *apiextensionsv1.CustomResourceDefinition {
			return &apiextensionsv1.CustomResourceDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annotations},
			}
		}
		bundle := func(v string) map[string]string {
			return map[string]string{"gateway.networking.k8s.io/bundle-version": v}
		}
		warning := func() string {
			for _, call := range mockStatus.Calls {
				if call.Method == "SetWarning" && call.Arguments.String(0) == gatewayAPIWarningKey {
					return call.Arguments.String(1)
				}
			}
			return ""
		}

		BeforeEach(func() {
			createResources()
			r = &ReconcileIstio{Client: cli, scheme: scheme, provider: operatorv1.ProviderNone, status: mockStatus}
		})

		reconcileIstio := func() {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())
		}

		It("clears the warning when the operator creates the bundled CRDs", func() {
			reconcileIstio()
			Expect(warning()).To(BeEmpty())
			mockStatus.AssertCalled(GinkgoT(), "ClearWarning", gatewayAPIWarningKey)
		})

		It("warns about each CRD below the version Istio needs, and not about the others", func() {
			Expect(cli.Create(ctx, gatewayAPICRD("tlsroutes.gateway.networking.k8s.io", bundle("v1.4.1")))).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, gatewayAPICRD("tcproutes.gateway.networking.k8s.io", bundle("v1.5.1")))).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, gatewayAPICRD("grpcroutes.gateway.networking.k8s.io", bundle("v1.3.0")))).NotTo(HaveOccurred())
			reconcileIstio()

			msg := warning()
			Expect(msg).To(ContainSubstring("tlsroutes.gateway.networking.k8s.io is at Gateway API v1.4.1, Istio needs v1.5.0 or newer"))
			Expect(msg).To(ContainSubstring("tcproutes.gateway.networking.k8s.io is at Gateway API v1.5.1, Istio needs v1.6.0 or newer"))
			Expect(msg).NotTo(ContainSubstring("grpcroutes"))
			Expect(msg).To(ContainSubstring("crdManagement to Reconcile"))
		})

		It("accepts a pre-release of the minimum version, as Istio does", func() {
			Expect(cli.Create(ctx, gatewayAPICRD("tcproutes.gateway.networking.k8s.io", bundle("v1.6.0-rc.1")))).NotTo(HaveOccurred())
			reconcileIstio()
			Expect(warning()).To(BeEmpty())
		})

		It("warns about a CRD without a usable bundle version", func() {
			Expect(cli.Create(ctx, gatewayAPICRD("tlsroutes.gateway.networking.k8s.io", nil))).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, gatewayAPICRD("tcproutes.gateway.networking.k8s.io", bundle("latest")))).NotTo(HaveOccurred())
			reconcileIstio()

			msg := warning()
			Expect(msg).To(ContainSubstring("tlsroutes.gateway.networking.k8s.io has no gateway.networking.k8s.io/bundle-version annotation"))
			Expect(msg).To(ContainSubstring(`tcproutes.gateway.networking.k8s.io has bundle version "latest"`))
		})
	})

	Context("Status tests", func() {
		BeforeEach(func() {
			createResources()
		})

		It("should update status when reconciliation is successful", func() {
			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			mockStatus.AssertCalled(GinkgoT(), "OnCRFound")
			mockStatus.AssertCalled(GinkgoT(), "ReadyToMonitor")
		})

		It("should handle reconciliation without errors", func() {
			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			// The reconciliation should be successful
			Expect(err).ShouldNot(HaveOccurred())
		})
	})

	Context("Upgrade order", func() {
		const oldImage = "registry.example/old:1"

		var r *ReconcileIstio

		reconcileOnce := func() {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).NotTo(HaveOccurred())
		}
		key := func(name string) types.NamespacedName {
			return types.NamespacedName{Name: name, Namespace: istio.IstioNamespace}
		}
		getIstiod := func() *appsv1.Deployment {
			d := &appsv1.Deployment{}
			Expect(cli.Get(ctx, key(istio.IstioIstiodDeploymentName), d)).To(Succeed())
			return d
		}
		getZTunnel := func() *appsv1.DaemonSet {
			ds := &appsv1.DaemonSet{}
			Expect(cli.Get(ctx, key(istio.IstioZTunnelDaemonSetName), ds)).To(Succeed())
			return ds
		}
		markRolledOut := func() {
			d := getIstiod()
			n := ptr.Deref(d.Spec.Replicas, 1)
			d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: n, UpdatedReplicas: n, AvailableReplicas: n}
			Expect(cli.Status().Update(ctx, d)).To(Succeed())
		}
		// downgradeTo makes the cluster look like an install of an older Istio
		// that has finished rolling out.
		downgradeTo := func(image string, annotations map[string]string) {
			d := getIstiod()
			d.Spec.Template.Spec.Containers[0].Image = image
			d.Annotations = map[string]string{istio.RenderedImageAnnotation: image}
			for k, v := range annotations {
				d.Annotations[k] = v
			}
			Expect(cli.Update(ctx, d)).To(Succeed())
			markRolledOut()
			ds := getZTunnel()
			ds.Spec.Template.Spec.Containers[0].Image = image
			ds.Annotations[istio.RenderedImageAnnotation] = image
			Expect(cli.Update(ctx, ds)).To(Succeed())
		}

		BeforeEach(func() {
			createResources()
			r = &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}
			reconcileOnce()
		})

		It("upgrades ztunnel only after istiod has rolled out the new image", func() {
			newZTunnel := getZTunnel().Spec.Template.Spec.Containers[0].Image
			downgradeTo(oldImage, nil)

			reconcileOnce()
			Expect(getIstiod().Spec.Template.Spec.Containers[0].Image).NotTo(Equal(oldImage))
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).To(Equal(oldImage))

			markRolledOut()
			reconcileOnce()
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).To(Equal(newZTunnel))
		})

		holdWarning := func() string {
			msg := ""
			for _, call := range mockStatus.Calls {
				switch {
				case call.Method == "SetWarning" && call.Arguments.String(0) == dataPlaneHoldWarningKey:
					msg = call.Arguments.String(1)
				case call.Method == "ClearWarning" && call.Arguments.String(0) == dataPlaneHoldWarningKey:
					msg = ""
				}
			}
			return msg
		}

		It("warns while istiod holds the data plane, and clears the warning once it has rolled out", func() {
			downgradeTo(oldImage, nil)
			// The surge pod of the new ReplicaSet cannot schedule, so the old pod
			// stays available and nothing reports as unavailable.
			reconcileOnce()
			d := getIstiod()
			d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 2, UpdatedReplicas: 1, AvailableReplicas: 1}
			Expect(cli.Status().Update(ctx, d)).To(Succeed())

			reconcileOnce()
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).To(Equal(oldImage))
			Expect(holdWarning()).To(And(ContainSubstring(istio.IstioZTunnelDaemonSetName), ContainSubstring("1 of 1 replicas updated, 1 available, 2 running in total")))

			markRolledOut()
			reconcileOnce()
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).NotTo(Equal(oldImage))
			Expect(holdWarning()).To(BeEmpty())
		})

		It("does not hold the data plane when a webhook rewrites the live istiod image", func() {
			downgradeTo(oldImage, nil)
			reconcileOnce()
			d := getIstiod()
			d.Spec.Template.Spec.Containers[0].Image = "registry.example/pilot@sha256:0123"
			Expect(cli.Update(ctx, d)).To(Succeed())
			markRolledOut()

			reconcileOnce()
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).NotTo(Equal(oldImage))
			Expect(holdWarning()).To(BeEmpty())
		})

		It("does not wait for an istiod the operator ignores", func() {
			newZTunnel := getZTunnel().Spec.Template.Spec.Containers[0].Image
			downgradeTo(oldImage, map[string]string{"unsupported.operator.tigera.io/ignore": "true"})

			reconcileOnce()
			Expect(getIstiod().Spec.Template.Spec.Containers[0].Image).To(Equal(oldImage))
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).To(Equal(newZTunnel))
		})

		It("holds the ztunnel trust roll while istiod is ignored, until istiod serves the new roots", func() {
			markRolledOut()
			reconcileOnce()
			trustHash := func() string {
				return getZTunnel().Spec.Template.Annotations[istio.ZTunnelTrustHashAnnotation]
			}
			before := trustHash()
			trustHold := func() string {
				msg := ""
				for _, call := range mockStatus.Calls {
					switch {
					case call.Method == "SetWarning" && call.Arguments.String(0) == trustRollHoldWarningKey:
						msg = call.Arguments.String(1)
					case call.Method == "ClearWarning" && call.Arguments.String(0) == trustRollHoldWarningKey:
						msg = ""
					}
				}
				return msg
			}
			Expect(trustHold()).To(BeEmpty())

			d := getIstiod()
			d.Annotations["unsupported.operator.tigera.io/ignore"] = "true"
			Expect(cli.Update(ctx, d)).To(Succeed())
			current := &operatorv1.Istio{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, current)).To(Succeed())
			current.Spec.TrustAnchors = &operatorv1.IstioTrustAnchors{Additional: []operatorv1.IstioTrustAnchor{{PEM: string(newTestCert("extra", nil, true).certPEM)}}}
			Expect(cli.Update(ctx, current)).To(Succeed())
			reconcileOnce()
			Expect(trustHash()).To(Equal(before))
			Expect(trustHold()).To(ContainSubstring("the operator is told to ignore that Deployment"))

			d = getIstiod()
			delete(d.Annotations, "unsupported.operator.tigera.io/ignore")
			Expect(cli.Update(ctx, d)).To(Succeed())
			reconcileOnce()
			Expect(trustHash()).To(Equal(before))
			Expect(trustHold()).To(ContainSubstring("replicas updated"))

			markRolledOut()
			reconcileOnce()
			Expect(trustHash()).NotTo(Equal(before))
			Expect(trustHold()).To(BeEmpty())
		})

		It("holds ztunnel while a deleted istiod is created again", func() {
			newZTunnel := getZTunnel().Spec.Template.Spec.Containers[0].Image
			downgradeTo(oldImage, nil)
			Expect(cli.Delete(ctx, getIstiod())).To(Succeed())

			reconcileOnce()
			Expect(getIstiod().Spec.Template.Spec.Containers[0].Image).NotTo(Equal(oldImage))
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).To(Equal(oldImage))

			markRolledOut()
			reconcileOnce()
			Expect(getZTunnel().Spec.Template.Spec.Containers[0].Image).To(Equal(newZTunnel))
		})

		It("reconciles on an istiod status update that keeps the generation", func() {
			pred := istiodRolloutPredicate()
			deployment := func(name, rv string, available int32) *appsv1.Deployment {
				return &appsv1.Deployment{
					ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: istio.IstioNamespace, Generation: 2, ResourceVersion: rv},
					Status:     appsv1.DeploymentStatus{ObservedGeneration: 2, AvailableReplicas: available},
				}
			}
			name := istio.IstioIstiodDeploymentName
			Expect(pred.Update(event.UpdateEvent{ObjectOld: deployment(name, "1", 0), ObjectNew: deployment(name, "2", 1)})).To(BeTrue())
			Expect(pred.Update(event.UpdateEvent{ObjectOld: deployment(name, "2", 1), ObjectNew: deployment(name, "2", 1)})).To(BeFalse())
			Expect(pred.Update(event.UpdateEvent{ObjectOld: deployment("other", "1", 0), ObjectNew: deployment("other", "2", 1)})).To(BeFalse())
		})

		It("reconciles when ztunnel is deleted or its spec or annotations change, and not on its status", func() {
			pred := ztunnelPredicate()
			daemonSet := func(name string, generation int64, ignore string, ready int32) *appsv1.DaemonSet {
				ds := &appsv1.DaemonSet{
					ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: istio.IstioNamespace, Generation: generation},
					Status:     appsv1.DaemonSetStatus{NumberReady: ready},
				}
				if ignore != "" {
					ds.Annotations = map[string]string{"unsupported.operator.tigera.io/ignore": ignore}
				}
				return ds
			}
			name := istio.IstioZTunnelDaemonSetName
			Expect(pred.Update(event.UpdateEvent{ObjectOld: daemonSet(name, 1, "true", 1), ObjectNew: daemonSet(name, 1, "", 1)})).To(BeTrue())
			Expect(pred.Update(event.UpdateEvent{ObjectOld: daemonSet(name, 1, "", 1), ObjectNew: daemonSet(name, 2, "", 1)})).To(BeTrue())
			Expect(pred.Delete(event.DeleteEvent{Object: daemonSet(name, 1, "", 1)})).To(BeTrue())
			Expect(pred.Update(event.UpdateEvent{ObjectOld: daemonSet(name, 1, "", 0), ObjectNew: daemonSet(name, 1, "", 1)})).To(BeFalse())
			Expect(pred.Update(event.UpdateEvent{ObjectOld: daemonSet("other", 1, "", 1), ObjectNew: daemonSet("other", 2, "", 1)})).To(BeFalse())
		})
	})

	Context("Provider-specific tests", func() {
		DescribeTable("should handle different providers correctly",
			func(provider operatorv1.Provider) {
				createResources()

				r := &ReconcileIstio{
					Client:   cli,
					scheme:   scheme,
					provider: provider,
					status:   mockStatus,
				}

				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				// The controller should handle all providers successfully
				Expect(err).ShouldNot(HaveOccurred())
			},
			Entry("None provider", operatorv1.ProviderNone),
			Entry("GKE provider", operatorv1.ProviderGKE),
			Entry("AKS provider", operatorv1.ProviderAKS),
			Entry("EKS provider", operatorv1.ProviderEKS),
			Entry("OpenShift provider", operatorv1.ProviderOpenShift),
		)
	})

	Context("Finalizer management tests", func() {
		BeforeEach(func() {
			createResources()
		})

		It("should handle deletion and remove finalizer", func() {
			// Create FelixConfiguration for cleanup test
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
			}
			Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			// First reconcile to add finalizer
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Get the Istio CR and verify finalizer was added
			updatedIstio := &operatorv1.Istio{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, updatedIstio)).NotTo(HaveOccurred())
			Expect(updatedIstio.Finalizers).To(ContainElement(istio.IstioFinalizer))

			// Delete the Istio CR - this will set DeletionTimestamp
			Expect(cli.Delete(ctx, updatedIstio)).NotTo(HaveOccurred())

			// Reconcile again to handle deletion - this should remove the finalizer
			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify the object still exists
			Eventually(func() bool {
				finalIstio := &operatorv1.Istio{}
				err = cli.Get(ctx, types.NamespacedName{Name: "default"}, finalIstio)
				return errors.IsNotFound(err)
			}).Should(BeTrue())
		})

		// After an operator restart the first reconcile can already see a deleting
		// CR, and a dormant status manager would not report how its cleanup goes.
		It("enables the status while the CR is deleting", func() {
			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).NotTo(HaveOccurred())
			current := &operatorv1.Istio{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, current)).NotTo(HaveOccurred())
			Expect(cli.Delete(ctx, current)).NotTo(HaveOccurred())
			mockStatus.Calls = nil

			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).NotTo(HaveOccurred())

			mockStatus.AssertCalled(GinkgoT(), "OnCRFound")
		})
	})

	Context("Default value tests", func() {
		It("should set default DSCPMark to 23", func() {
			// Create Istio without DSCPMark
			istioNoDSCP := &operatorv1.Istio{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
			}
			Expect(cli.Create(ctx, installation)).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, istioNoDSCP)).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, clusterInfo)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// The default reaches FelixConfiguration. The spec is defaulted by the CRD
			// schema, which the fake client does not apply.
			updatedFC := &v3.FelixConfiguration{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, updatedFC)).NotTo(HaveOccurred())
			Expect(updatedFC.Spec.IstioAmbientMode).NotTo(BeNil())
			Expect(*updatedFC.Spec.IstioAmbientMode).To(Equal(v3.IstioAmbientModeEnabled))
			Expect(updatedFC.Annotations).To(HaveKey(istio.IstioOperatorAnnotationMode))
			Expect(updatedFC.Annotations[istio.IstioOperatorAnnotationMode]).To(Equal("Enabled"))
			Expect(updatedFC.Spec.IstioDSCPMark).NotTo(BeNil())
			Expect(updatedFC.Spec.IstioDSCPMark.ToUint8()).To(Equal(uint8(23)))
			Expect(updatedFC.Annotations).To(HaveKey(istio.IstioOperatorAnnotationDSCP))
			Expect(updatedFC.Annotations[istio.IstioOperatorAnnotationDSCP]).To(Equal("23"))
		})

		It("should preserve existing DSCPMark value", func() {
			// Create Istio with custom DSCPMark
			customDSCP := numorstring.DSCPFromInt(10)
			istioCustomDSCP := &operatorv1.Istio{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
				Spec: operatorv1.IstioSpec{
					DSCPMark: &customDSCP,
				},
			}
			Expect(cli.Create(ctx, installation)).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, istioCustomDSCP)).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, clusterInfo)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify DSCPMark was preserved
			updatedIstio := &operatorv1.Istio{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, updatedIstio)).NotTo(HaveOccurred())
			Expect(updatedIstio.Spec.DSCPMark).NotTo(BeNil())
			Expect(updatedIstio.Spec.DSCPMark.ToUint8()).To(Equal(uint8(10)))

			// Verify FelixConfiguration was patched
			updatedFC := &v3.FelixConfiguration{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, updatedFC)).NotTo(HaveOccurred())
			Expect(updatedFC.Spec.IstioAmbientMode).NotTo(BeNil())
			Expect(*updatedFC.Spec.IstioAmbientMode).To(Equal(v3.IstioAmbientModeEnabled))
			Expect(updatedFC.Annotations).To(HaveKey(istio.IstioOperatorAnnotationMode))
			Expect(updatedFC.Annotations[istio.IstioOperatorAnnotationMode]).To(Equal("Enabled"))
			Expect(updatedFC.Spec.IstioDSCPMark).NotTo(BeNil())
			Expect(updatedFC.Spec.IstioDSCPMark.ToUint8()).To(Equal(uint8(10)))
			Expect(updatedFC.Annotations).To(HaveKey(istio.IstioOperatorAnnotationDSCP))
			Expect(updatedFC.Annotations[istio.IstioOperatorAnnotationDSCP]).To(Equal("10"))
		})
	})

	Context("FelixConfiguration patching tests", func() {
		BeforeEach(func() {
			createResources()
		})

		It("should detect user modification of IstioAmbientMode in FelixConfiguration", func() {
			// Create FelixConfiguration with mismatched annotation and spec
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
					Annotations: map[string]string{
						istio.IstioOperatorAnnotationMode: "Enabled",
					},
				},
				Spec: v3.FelixConfigurationSpec{
					IstioAmbientMode: ptr.To(v3.IstioAmbientMode("Disabled")),
				},
			}
			Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("felixconfig IstioAmbientMode modified by user"))
		})

		It("initializes nil Annotations when writing the DSCP mark (no nil-map panic)", func() {
			// configureIstioAmbientMode only initializes fc.Annotations when it
			// writes the mode annotation and can return without doing so, so
			// configureIstioDSCPMark must guard the nil map itself before
			// writing the DSCP annotation.
			dscp := numorstring.DSCPFromInt(23)
			instance := &operatorv1.Istio{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       operatorv1.IstioSpec{DSCPMark: &dscp},
			}
			// FelixConfiguration with nil Annotations (zero value).
			fc := &v3.FelixConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "default"}}

			r := &ReconcileIstio{}
			changed, err := r.configureIstioDSCPMark(instance, fc, false)
			Expect(err).NotTo(HaveOccurred())
			Expect(changed).To(BeTrue())
			Expect(fc.Annotations).To(HaveKeyWithValue(istio.IstioOperatorAnnotationDSCP, "23"))
			Expect(fc.Spec.IstioDSCPMark).NotTo(BeNil())
			Expect(fc.Spec.IstioDSCPMark.ToUint8()).To(Equal(uint8(23)))
		})

		DescribeTable("rejects an invalid DSCPMark without writing it to FelixConfiguration",
			func(mark numorstring.DSCP) {
				current := &operatorv1.Istio{}
				Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, current)).NotTo(HaveOccurred())
				current.Spec.DSCPMark = &mark
				Expect(cli.Update(ctx, current)).NotTo(HaveOccurred())

				r := &ReconcileIstio{
					Client:   cli,
					scheme:   scheme,
					provider: operatorv1.ProviderNone,
					status:   mockStatus,
				}
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				Expect(err).NotTo(HaveOccurred())

				mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceValidationError, "Invalid Istio resource",
					mock.MatchedBy(func(err string) bool { return strings.Contains(err, "spec.dscpMark") }), mock.Anything)

				fc := &v3.FelixConfiguration{}
				err = cli.Get(ctx, types.NamespacedName{Name: "default"}, fc)
				if err == nil {
					Expect(fc.Spec.IstioDSCPMark).To(BeNil())
					Expect(fc.Annotations).NotTo(HaveKey(istio.IstioOperatorAnnotationDSCP))
				} else {
					Expect(errors.IsNotFound(err)).To(BeTrue())
				}
			},
			Entry("a number above 63", numorstring.DSCPFromInt(64)),
			Entry("an unknown name", numorstring.DSCPFromString("XX")),
			Entry("zero", numorstring.DSCPFromInt(0)),
			Entry("a name for zero", numorstring.DSCPFromString("CS0")),
		)

		It("replaces an out-of-range mark that an earlier operator wrote", func() {
			stored := numorstring.DSCPFromInt(64)
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "default",
					Annotations: map[string]string{istio.IstioOperatorAnnotationDSCP: "64"},
				},
				Spec: v3.FelixConfigurationSpec{IstioDSCPMark: &stored},
			}
			desired := numorstring.DSCPFromInt(46)
			instance := &operatorv1.Istio{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       operatorv1.IstioSpec{DSCPMark: &desired},
			}

			r := &ReconcileIstio{}
			changed, err := r.configureIstioDSCPMark(instance, fc, false)
			Expect(err).NotTo(HaveOccurred())
			Expect(changed).To(BeTrue())
			Expect(fc.Annotations).To(HaveKeyWithValue(istio.IstioOperatorAnnotationDSCP, "46"))
			Expect(fc.Spec.IstioDSCPMark.ToUint8()).To(Equal(uint8(46)))
		})

		It("accepts a DSCP name", func() {
			desired := numorstring.DSCPFromString("EF")
			instance := &operatorv1.Istio{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       operatorv1.IstioSpec{DSCPMark: &desired},
			}
			Expect(validateIstio(instance)).To(Succeed())

			fc := &v3.FelixConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
			r := &ReconcileIstio{}
			changed, err := r.configureIstioDSCPMark(instance, fc, false)
			Expect(err).NotTo(HaveOccurred())
			Expect(changed).To(BeTrue())
			Expect(fc.Annotations).To(HaveKeyWithValue(istio.IstioOperatorAnnotationDSCP, "46"))
			Expect(fc.Spec.IstioDSCPMark.ToUint8()).To(Equal(uint8(46)))

			changed, err = r.configureIstioDSCPMark(instance, fc, false)
			Expect(err).NotTo(HaveOccurred())
			Expect(changed).To(BeFalse())
		})

		It("should detect user modification of IstioDSCPMark in FelixConfiguration", func() {
			// Create FelixConfiguration with mismatched annotation and spec
			userModifiedDSCP := numorstring.DSCPFromInt(50)
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
					Annotations: map[string]string{
						istio.IstioOperatorAnnotationDSCP: "23",
					},
				},
				Spec: v3.FelixConfigurationSpec{
					IstioDSCPMark: &userModifiedDSCP,
				},
			}
			Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("felixconfig IstioDSCPMark modified by user"))
		})

		Context("policySyncPathPrefix coordination", func() {
			// The core needs no policy-sync socket itself, so these tests give the
			// reconciler an extension whose feature needs it while an Istio CR is applied.
			var stub *policySyncStub
			var claimingExt extensions.Extensions

			BeforeEach(func() {
				stub = &policySyncStub{IstioExtension: extensions.Extensions{}.Istio()}
				claimingExt = extensions.New(extensions.Set{Istio: stub})
			})

			It("sets policySyncPathPrefix to the operator default when the extension needs it", func() {
				fc := &v3.FelixConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
				Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

				r := &ReconcileIstio{Client: cli, scheme: scheme, provider: operatorv1.ProviderNone, status: mockStatus, ext: claimingExt}
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				Expect(err).ShouldNot(HaveOccurred())

				patched := &v3.FelixConfiguration{}
				Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, patched)).NotTo(HaveOccurred())
				Expect(patched.Spec.PolicySyncPathPrefix).To(Equal("/var/run/nodeagent"))
			})

			It("leaves policySyncPathPrefix empty when no extension needs it", func() {
				fc := &v3.FelixConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
				Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

				r := &ReconcileIstio{Client: cli, scheme: scheme, provider: operatorv1.ProviderNone, status: mockStatus}
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				Expect(err).ShouldNot(HaveOccurred())

				patched := &v3.FelixConfiguration{}
				Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, patched)).NotTo(HaveOccurred())
				Expect(patched.Spec.PolicySyncPathPrefix).To(BeEmpty())
			})

			It("does not stomp a customer override on policySyncPathPrefix", func() {
				fc := &v3.FelixConfiguration{
					ObjectMeta: metav1.ObjectMeta{Name: "default"},
					Spec:       v3.FelixConfigurationSpec{PolicySyncPathPrefix: "/var/run/customer"},
				}
				Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

				r := &ReconcileIstio{Client: cli, scheme: scheme, provider: operatorv1.ProviderNone, status: mockStatus, ext: claimingExt}
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				Expect(err).ShouldNot(HaveOccurred())

				patched := &v3.FelixConfiguration{}
				Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, patched)).NotTo(HaveOccurred())
				Expect(patched.Spec.PolicySyncPathPrefix).To(Equal("/var/run/customer"))
			})

			It("hands the extension no Istio CR while it is removed, and keeps policySyncPathPrefix set", func() {
				fc := &v3.FelixConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
				Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

				r := &ReconcileIstio{Client: cli, scheme: scheme, provider: operatorv1.ProviderNone, status: mockStatus, ext: claimingExt}
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				Expect(err).ShouldNot(HaveOccurred())
				Expect(stub.seen).NotTo(BeEmpty())
				Expect(stub.seen[len(stub.seen)-1]).NotTo(BeNil())

				updated := &operatorv1.Istio{}
				Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, updated)).NotTo(HaveOccurred())
				Expect(cli.Delete(ctx, updated)).NotTo(HaveOccurred())
				_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				Expect(err).ShouldNot(HaveOccurred())
				Expect(stub.seen[len(stub.seen)-1]).To(BeNil())

				cleaned := &v3.FelixConfiguration{}
				Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, cleaned)).NotTo(HaveOccurred())
				// Never clear a value we may not own: egressgateway and Gateway
				// API share this default and never clear it, so Istio deletion
				// preserves it rather than wiping it out from under them.
				Expect(cleaned.Spec.PolicySyncPathPrefix).To(Equal("/var/run/nodeagent"))
			})
		})

		It("should clear FelixConfiguration on deletion", func() {
			// Create empty FelixConfiguration
			fc := &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
			}
			Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			// First reconcile to add finalizer and set FelixConfiguration values
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify FelixConfiguration was patched with Istio settings
			patchedFC := &v3.FelixConfiguration{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, patchedFC)).NotTo(HaveOccurred())
			Expect(patchedFC.Spec.IstioAmbientMode).NotTo(BeNil())
			Expect(*patchedFC.Spec.IstioAmbientMode).To(Equal(v3.IstioAmbientModeEnabled))
			Expect(patchedFC.Spec.IstioDSCPMark).NotTo(BeNil())
			Expect(patchedFC.Spec.IstioDSCPMark.ToUint8()).To(Equal(uint8(23)))
			Expect(patchedFC.Annotations).To(HaveKey(istio.IstioOperatorAnnotationMode))
			Expect(patchedFC.Annotations[istio.IstioOperatorAnnotationMode]).To(Equal("Enabled"))
			Expect(patchedFC.Annotations).To(HaveKey(istio.IstioOperatorAnnotationDSCP))
			Expect(patchedFC.Annotations[istio.IstioOperatorAnnotationDSCP]).To(Equal("23"))

			// Get the Istio CR and delete it
			updatedIstio := &operatorv1.Istio{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, updatedIstio)).NotTo(HaveOccurred())

			// Delete the Istio CR - this will set DeletionTimestamp
			Expect(cli.Delete(ctx, updatedIstio)).NotTo(HaveOccurred())

			// Reconcile again to handle deletion and clear FelixConfiguration
			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify FelixConfiguration was cleared
			clearedFC := &v3.FelixConfiguration{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, clearedFC)).NotTo(HaveOccurred())
			Expect(clearedFC.Spec.IstioAmbientMode).To(BeNil())
			Expect(clearedFC.Spec.IstioDSCPMark).To(BeNil())
			Expect(clearedFC.Annotations).NotTo(HaveKey(istio.IstioOperatorAnnotationMode))
			Expect(clearedFC.Annotations).NotTo(HaveKey(istio.IstioOperatorAnnotationDSCP))
		})
	})

	Context("Error handling tests", func() {
		It("should handle TigeraStatus update in reconciliation", func() {
			createResources()

			// Create TigeraStatus
			ts := &operatorv1.TigeraStatus{
				ObjectMeta: metav1.ObjectMeta{
					Name: IstioName,
				},
				Status: operatorv1.TigeraStatusStatus{
					Conditions: []operatorv1.TigeraStatusCondition{
						{
							Type:   operatorv1.ComponentAvailable,
							Status: operatorv1.ConditionTrue,
						},
					},
				},
			}
			Expect(cli.Create(ctx, ts)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: IstioName}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify Istio status conditions were updated
			updatedIstio := &operatorv1.Istio{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, updatedIstio)).NotTo(HaveOccurred())
			Expect(updatedIstio.Status.Conditions).NotTo(BeEmpty())
		})
	})

	Context("Pull secrets tests", func() {
		It("should handle pull secrets correctly", func() {
			// Create pull secret
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "tigera-pull-secret",
					Namespace: common.OperatorNamespace(),
				},
				Data: map[string][]byte{
					".dockerconfigjson": []byte(`{"auths":{"registry.example.com":{"auth":"dGVzdDp0ZXN0"}}}`),
				},
				Type: corev1.SecretTypeDockerConfigJson,
			}
			Expect(cli.Create(ctx, secret)).NotTo(HaveOccurred())

			installation.Spec.ImagePullSecrets = []corev1.LocalObjectReference{
				{Name: "tigera-pull-secret"},
			}
			Expect(cli.Create(ctx, installation)).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, istioCR)).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, clusterInfo)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify Istiod Deployment references the pull secret
			istiodDeploy := &appsv1.Deployment{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, istiodDeploy)).NotTo(HaveOccurred())
			Expect(istiodDeploy.Spec.Template.Spec.ImagePullSecrets).To(ContainElement(corev1.LocalObjectReference{Name: "tigera-pull-secret"}))

			// Verify Istio CNI DaemonSet references the pull secret
			cniDaemonSet := &appsv1.DaemonSet{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioCNIDaemonSetName, Namespace: istio.IstioNamespace}, cniDaemonSet)).NotTo(HaveOccurred())
			Expect(cniDaemonSet.Spec.Template.Spec.ImagePullSecrets).To(ContainElement(corev1.LocalObjectReference{Name: "tigera-pull-secret"}))

			// Verify Istio Ztunnel DaemonSet references the pull secret
			ztunnelDaemonSet := &appsv1.DaemonSet{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioZTunnelDaemonSetName, Namespace: istio.IstioNamespace}, ztunnelDaemonSet)).NotTo(HaveOccurred())
			Expect(ztunnelDaemonSet.Spec.Template.Spec.ImagePullSecrets).To(ContainElement(corev1.LocalObjectReference{Name: "tigera-pull-secret"}))
		})
	})

	Context("Resource creation tests", func() {
		BeforeEach(func() {
			createResources()
		})

		It("should create expected Istio resources", func() {
			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify Istiod Deployment was created
			istiodDeploy := &appsv1.Deployment{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, istiodDeploy)).NotTo(HaveOccurred())

			// Verify Istio CNI DaemonSet was created
			cniDaemonSet := &appsv1.DaemonSet{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioCNIDaemonSetName, Namespace: istio.IstioNamespace}, cniDaemonSet)).NotTo(HaveOccurred())

			// Verify Istio Ztunnel DaemonSet was created
			ztunnelDaemonSet := &appsv1.DaemonSet{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioZTunnelDaemonSetName, Namespace: istio.IstioNamespace}, ztunnelDaemonSet)).NotTo(HaveOccurred())

			// Verify status was marked ready
			mockStatus.AssertCalled(GinkgoT(), "ClearDegraded")
		})

		It("should handle ImageSet application", func() {
			// Create ImageSet with all required Istio images
			imageSet := &operatorv1.ImageSet{
				ObjectMeta: metav1.ObjectMeta{
					Name: "calico-" + components.CalicoRelease,
				},
				Spec: operatorv1.ImageSetSpec{
					Images: []operatorv1.Image{
						{Image: "calico/istio-pilot", Digest: "sha256:pilot123"},
						{Image: "calico/istio-install-cni", Digest: "sha256:cni123"},
						{Image: "calico/istio-ztunnel", Digest: "sha256:ztunnel123"},
						{Image: "calico/istio-proxyv2", Digest: "sha256:proxyv2123"},
					},
				},
			}
			Expect(cli.Create(ctx, imageSet)).NotTo(HaveOccurred())

			r := &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			// Verify Istiod Deployment uses ImageSet digest
			istiodDeploy := &appsv1.Deployment{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, istiodDeploy)).NotTo(HaveOccurred())
			Expect(istiodDeploy.Spec.Template.Spec.Containers).NotTo(BeEmpty())
			// Verify the pilot container image uses the digest from ImageSet
			Expect(istiodDeploy.Spec.Template.Spec.Containers[0].Image).To(ContainSubstring("@sha256:pilot123"))

			// Verify CNI DaemonSet uses ImageSet digest
			cniDaemonSet := &appsv1.DaemonSet{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioCNIDaemonSetName, Namespace: istio.IstioNamespace}, cniDaemonSet)).NotTo(HaveOccurred())
			Expect(cniDaemonSet.Spec.Template.Spec.Containers).NotTo(BeEmpty())
			// Verify the install-cni container image uses the digest from ImageSet
			Expect(cniDaemonSet.Spec.Template.Spec.Containers[0].Image).To(ContainSubstring("@sha256:cni123"))

			// Verify Ztunnel DaemonSet uses ImageSet digest
			ztunnelDaemonSet := &appsv1.DaemonSet{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioZTunnelDaemonSetName, Namespace: istio.IstioNamespace}, ztunnelDaemonSet)).NotTo(HaveOccurred())
			Expect(ztunnelDaemonSet.Spec.Template.Spec.Containers).NotTo(BeEmpty())
			// Verify the ztunnel container image uses the digest from ImageSet
			Expect(ztunnelDaemonSet.Spec.Template.Spec.Containers[0].Image).To(ContainSubstring("@sha256:ztunnel123"))
		})

	})

	Context("Cluster ID tests", func() {
		var r *ReconcileIstio

		BeforeEach(func() {
			Expect(cli.Create(ctx, installation)).NotTo(HaveOccurred())
			Expect(cli.Create(ctx, istioCR)).NotTo(HaveOccurred())
			r = &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
			}
		})

		It("should render the clusterGUID as the istiod cluster ID", func() {
			Expect(cli.Create(ctx, clusterInfo)).NotTo(HaveOccurred())

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())

			istiodDeploy := &appsv1.Deployment{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, istiodDeploy)).NotTo(HaveOccurred())
			Expect(istiodDeploy.Spec.Template.Spec.Containers[0].Env).To(ContainElement(corev1.EnvVar{
				Name:  "CLUSTER_ID",
				Value: testClusterGUID,
			}))
			mockStatus.AssertCalled(GinkgoT(), "ClearDegraded")
		})

		It("should degrade and requeue when ClusterInformation is missing", func() {
			result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
			Expect(err).ShouldNot(HaveOccurred())
			Expect(result.RequeueAfter).NotTo(BeZero())

			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceNotFound,
				mock.MatchedBy(func(msg string) bool { return strings.Contains(msg, "ClusterInformation") }),
				mock.Anything, mock.Anything)
			mockStatus.AssertNotCalled(GinkgoT(), "ClearDegraded")

			istiodDeploy := &appsv1.Deployment{}
			Expect(errors.IsNotFound(cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, istiodDeploy))).To(BeTrue())
		})

		DescribeTable("should degrade without rendering when the clusterGUID is invalid",
			func(guid string, problem string) {
				clusterInfo.Spec.ClusterGUID = guid
				Expect(cli.Create(ctx, clusterInfo)).NotTo(HaveOccurred())

				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}})
				Expect(err).ShouldNot(HaveOccurred())

				mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceValidationError,
					mock.MatchedBy(func(msg string) bool { return strings.Contains(msg, problem) }),
					mock.Anything, mock.Anything)
				mockStatus.AssertNotCalled(GinkgoT(), "ClearDegraded")

				istiodDeploy := &appsv1.Deployment{}
				Expect(errors.IsNotFound(cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, istiodDeploy))).To(BeTrue())
			},
			Entry("empty", "", "clusterGUID is empty"),
			Entry("too long", strings.Repeat("a", 234), "234 characters long, the maximum is 233"),
			Entry("uppercase", "Kubernetes", "must match"),
			Entry("leading hyphen", "-abc", "must match"),
			Entry("trailing dot", "abc.", "must match"),
			Entry("underscore", "a_b", "must match"),
		)
	})

	Context("Extension hooks", func() {
		var (
			ext *fakeIstioExtension
			r   *ReconcileIstio
			fc  *v3.FelixConfiguration
			req = reconcile.Request{NamespacedName: types.NamespacedName{Name: "default"}}
		)

		BeforeEach(func() {
			createResources()
			fc = &v3.FelixConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
			Expect(cli.Create(ctx, fc)).NotTo(HaveOccurred())

			ext = &fakeIstioExtension{}
			r = &ReconcileIstio{
				Client:   cli,
				scheme:   scheme,
				provider: operatorv1.ProviderNone,
				status:   mockStatus,
				ext:      extensions.New(extensions.Set{Istio: ext}),
			}
		})

		getFelixConfiguration := func() *v3.FelixConfiguration {
			got := &v3.FelixConfiguration{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: "default"}, got)).NotTo(HaveOccurred())
			return got
		}

		It("hands the extension the controller to register its watches on", func() {
			c := acceptingController{}
			Expect(addWatches(c, r)).NotTo(HaveOccurred())
			Expect(ext.watched).To(Equal(ctrlruntime.Controller(c)))
		})

		It("fails to register when the extension's watches fail", func() {
			ext.watchesErr = errors.NewBadRequest("watch refused")
			err := addWatches(acceptingController{}, r)
			Expect(err).To(MatchError(ContainSubstring("watch refused")))
		})

		It("hands ExtendInputs the status and its payload to Modify", func() {
			_, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(ext.extendInputs.Status).To(BeIdenticalTo(mockStatus))
			Expect(cli.Get(ctx, types.NamespacedName{Name: extensionConfigMapName, Namespace: istio.IstioNamespace}, &corev1.ConfigMap{})).To(Succeed())
			mockStatus.AssertCalled(GinkgoT(), "ClearDegraded")
		})

		It("renders everything after a partial ExtendInputs, then degrades with its reason", func() {
			ext.extendErr = extensions.Partialf(operatorv1.ResourceValidationError, "peer left out")

			result, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, &appsv1.Deployment{})).To(Succeed())
			Expect(cli.Get(ctx, types.NamespacedName{Name: extensionConfigMapName, Namespace: istio.IstioNamespace}, &corev1.ConfigMap{})).To(Succeed())
			Expect(getFelixConfiguration().Spec.IstioAmbientMode).NotTo(BeNil())
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceValidationError, "peer left out", nil, mock.Anything)
			mockStatus.AssertNotCalled(GinkgoT(), "ClearDegraded")
			Expect(result.RequeueAfter).To(BeZero(), "invalid input waits for a watch")
		})

		It("retries a partial ExtendInputs that could not read an input", func() {
			ext.extendErr = extensions.Partialf(operatorv1.ResourceReadError, "peer unreadable")

			result, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(result.RequeueAfter).To(Equal(utils.StandardRetry))
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceReadError, "peer unreadable", nil, mock.Anything)
		})

		It("reports a CA problem and a partial ExtendInputs in one Degraded message", func() {
			current := &operatorv1.Istio{}
			Expect(cli.Get(ctx, utils.DefaultInstanceKey, current)).NotTo(HaveOccurred())
			current.Spec.CertificateAuthority = &operatorv1.IstioCertificateAuthority{Secret: &operatorv1.IstioCASecret{Name: "absent-ca"}}
			Expect(cli.Update(ctx, current)).NotTo(HaveOccurred())
			ext.extendErr = extensions.Partialf(operatorv1.ResourceReadError, "peer left out")

			_, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceValidationError,
				mock.MatchedBy(func(msg string) bool {
					return strings.Contains(msg, "absent-ca") && strings.Contains(msg, "peer left out")
				}), nil, mock.Anything)
			mockStatus.AssertNotCalled(GinkgoT(), "ClearDegraded")
		})

		It("renders nothing after a fatal ExtendInputs", func() {
			ext.extendErr = extensions.Degradedf(operatorv1.ResourceReadError, "cannot read")

			_, err := r.Reconcile(ctx, req)
			Expect(err).To(MatchError("cannot read"))

			err = cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, &appsv1.Deployment{})
			Expect(errors.IsNotFound(err)).To(BeTrue())
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceReadError, "cannot read", nil, mock.Anything)
		})

		bundle := func() string {
			cacerts := &corev1.Secret{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.CACertsSecretName, Namespace: istio.IstioNamespace}, cacerts)).To(Succeed())
			return string(cacerts.Data[istio.RootCertKey])
		}
		published := func() string {
			cm := &corev1.ConfigMap{}
			Expect(cli.Get(ctx, types.NamespacedName{Name: istio.TrustExportConfigMapName, Namespace: istio.IstioNamespace}, cm)).To(Succeed())
			return cm.Data[istio.RootCertKey]
		}

		It("trusts the extension's roots without publishing them", func() {
			peer := newTestCert("peer-root", nil, true)
			ext.trustRoots = []*x509.Certificate{peer.cert}

			_, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(ext.trustInputs.Status).To(BeIdenticalTo(mockStatus))
			Expect(ext.trustInputs.RenderInputs.Extension).To(Equal(extensionConfigMapName), "TrustRoots runs after ExtendInputs")
			Expect(istio.TrustDomain(ext.trustInstance)).To(Equal(istio.DefaultTrustDomain))
			Expect(bundle()).To(ContainSubstring(string(peer.certPEM)))
			Expect(published()).NotTo(BeEmpty())
			Expect(published()).NotTo(ContainSubstring(string(peer.certPEM)))
			mockStatus.AssertCalled(GinkgoT(), "ClearDegraded")
		})

		It("trusts the roots of a partial TrustRoots and reports it after a partial ExtendInputs", func() {
			peer := newTestCert("peer-root", nil, true)
			ext.trustRoots = []*x509.Certificate{peer.cert}
			ext.trustErr = extensions.Partialf(operatorv1.ResourceReadError, "peer roots left out")
			ext.extendErr = extensions.Partialf(operatorv1.ResourceValidationError, "peer left out")

			result, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(utils.StandardRetry), "the unreadable roots are retried")

			Expect(bundle()).To(ContainSubstring(string(peer.certPEM)))
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceValidationError, "peer left out; peer roots left out", nil, mock.Anything)
			mockStatus.AssertNotCalled(GinkgoT(), "ClearDegraded")
		})

		It("warns that the extension's roots do not apply while istiod signs with a cacerts the operator did not create", func() {
			root := newTestCert("hand-made-root", nil, true)
			handMade := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: istio.CACertsSecretName, Namespace: istio.IstioNamespace},
				Data: map[string][]byte{
					istio.CACertKey:    root.certPEM,
					istio.CAKeyKey:     root.keyPEM,
					istio.CertChainKey: root.certPEM,
					istio.RootCertKey:  root.certPEM,
				},
			}
			Expect(cli.Create(ctx, handMade)).To(Succeed())
			peer := newTestCert("peer-root", nil, true)
			ext.trustRoots = []*x509.Certificate{peer.cert}

			_, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(bundle()).NotTo(ContainSubstring(string(peer.certPEM)))
			mockStatus.AssertCalled(GinkgoT(), "SetWarning", extensionRootsWarningKey, mock.MatchedBy(func(msg string) bool {
				return strings.Contains(msg, "the trust roots the extension adds do not apply")
			}))
		})

		It("withdraws an extension root while the desired CA is unusable", func() {
			peer := newTestCert("peer-root", nil, true)
			ext.trustRoots = []*x509.Certificate{peer.cert}
			_, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())
			Expect(bundle()).To(ContainSubstring(string(peer.certPEM)))

			current := &operatorv1.Istio{}
			Expect(cli.Get(ctx, utils.DefaultInstanceKey, current)).NotTo(HaveOccurred())
			current.Spec.CertificateAuthority = &operatorv1.IstioCertificateAuthority{Secret: &operatorv1.IstioCASecret{Name: "absent-ca"}}
			Expect(cli.Update(ctx, current)).NotTo(HaveOccurred())
			ext.trustRoots = nil
			_, err = r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(bundle()).NotTo(BeEmpty())
			Expect(bundle()).NotTo(ContainSubstring(string(peer.certPEM)))
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceValidationError,
				mock.MatchedBy(func(msg string) bool { return strings.Contains(msg, "absent-ca") }), nil, mock.Anything)
		})

		It("leaves out an extension root that is not a CA and degrades", func() {
			peer := newTestCert("peer-root", nil, true)
			leaf := newTestCert("peer-leaf", peer, false)
			ext.trustRoots = []*x509.Certificate{leaf.cert, nil, peer.cert}

			result, err := r.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(bundle()).To(ContainSubstring(string(peer.certPEM)))
			Expect(bundle()).NotTo(ContainSubstring(string(leaf.certPEM)))
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceValidationError,
				"the Istio extension returned 2 trust roots that are not CA certificates; they are not trusted", nil, mock.Anything)
			mockStatus.AssertNotCalled(GinkgoT(), "ClearDegraded")
			Expect(result.RequeueAfter).To(BeZero())
		})

		It("keeps the CA notice when the extension fails", func() {
			current := &operatorv1.Istio{}
			Expect(cli.Get(ctx, utils.DefaultInstanceKey, current)).NotTo(HaveOccurred())
			current.Spec.CertificateAuthority = &operatorv1.IstioCertificateAuthority{Secret: &operatorv1.IstioCASecret{Name: "some-ca"}}
			Expect(cli.Update(ctx, current)).NotTo(HaveOccurred())
			root := newTestCert("hand-made-root", nil, true)
			Expect(cli.Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: istio.CACertsSecretName, Namespace: istio.IstioNamespace},
				Data: map[string][]byte{
					istio.CACertKey:    root.certPEM,
					istio.CAKeyKey:     root.keyPEM,
					istio.CertChainKey: root.certPEM,
					istio.RootCertKey:  root.certPEM,
				},
			})).To(Succeed())
			ext.trustErr = fmt.Errorf("cannot read")

			_, err := r.Reconcile(ctx, req)
			Expect(err).To(MatchError("cannot read"))

			mockStatus.AssertCalled(GinkgoT(), "SetWarning", caWarningKey, mock.MatchedBy(func(msg string) bool {
				return strings.Contains(msg, "spec.certificateAuthority and spec.trustAnchors do not apply")
			}))
		})

		It("renders nothing after a fatal TrustRoots", func() {
			ext.trustErr = fmt.Errorf("cannot read")

			_, err := r.Reconcile(ctx, req)
			Expect(err).To(MatchError("cannot read"))

			err = cli.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, &appsv1.Deployment{})
			Expect(errors.IsNotFound(err)).To(BeTrue())
			mockStatus.AssertCalled(GinkgoT(), "SetDegraded", operatorv1.ResourceReadError, "Error reading the Istio extension's trust roots", "cannot read", mock.Anything)
		})
	})
})

var _ = DescribeTable("validateClusterGUID",
	func(guid string, valid bool) {
		err := validateClusterGUID(guid)
		if valid {
			Expect(err).NotTo(HaveOccurred())
		} else {
			Expect(err).To(HaveOccurred())
		}
	},
	Entry("libcalico-go hex GUID", testClusterGUID, true),
	Entry("single character", "a", true),
	Entry("digits only", "42", true),
	Entry("hyphens and dots inside", "us-west.cluster-1", true),
	Entry("maximum length", strings.Repeat("a", 233), true),
	Entry("empty", "", false),
	Entry("one over the maximum length", strings.Repeat("a", 234), false),
	Entry("uppercase", "Kubernetes", false),
	Entry("leading hyphen", "-a", false),
	Entry("trailing hyphen", "a-", false),
	Entry("leading dot", ".a", false),
	Entry("trailing dot", "a.", false),
	Entry("underscore", "a_b", false),
	Entry("space", "a b", false),
	Entry("slash", "a/b", false),
)

// policySyncStub is an Istio extension whose feature needs the policy-sync socket while
// an Istio CR is applied. It records the Istio CR each call was handed.
type policySyncStub struct {
	extensions.IstioExtension
	seen []*operatorv1.Istio
}

// PolicySyncRequired claims the socket whenever the controller hands it an Istio CR.
func (s *policySyncStub) PolicySyncRequired(_ context.Context, _ client.Client, istio *operatorv1.Istio) (bool, error) {
	s.seen = append(s.seen, istio)
	return istio != nil, nil
}

// extensionConfigMapName is the object the fake extension's modifier adds, named
// from the payload ExtendInputs produced.
const extensionConfigMapName = "istio-extension-payload"

// fakeIstioExtension records what the controller hands each hook.
type fakeIstioExtension struct {
	trustRoots []*x509.Certificate
	trustErr   error
	extendErr  error
	watchesErr error

	trustInputs   controller.Inputs
	trustInstance *operatorv1.Istio
	extendInputs  controller.Inputs
	watched       ctrlruntime.Controller
}

func (*fakeIstioExtension) PolicySyncRequired(context.Context, client.Client, *operatorv1.Istio) (bool, error) {
	return false, nil
}

func (f *fakeIstioExtension) Watches(c ctrlruntime.Controller) error {
	f.watched = c
	return f.watchesErr
}

// acceptingController accepts every watch without a manager behind it.
type acceptingController struct {
	ctrlruntime.Controller
}

func (acceptingController) WatchObject(client.Object, handler.EventHandler, ...predicate.Predicate) error {
	return nil
}

func (acceptingController) Watch(source.Source) error {
	return nil
}

func (f *fakeIstioExtension) TrustRoots(_ context.Context, ci controller.Inputs, instance *operatorv1.Istio) ([]*x509.Certificate, error) {
	f.trustInputs = ci
	f.trustInstance = instance
	return f.trustRoots, f.trustErr
}

func (f *fakeIstioExtension) ExtendInputs(_ context.Context, ci controller.Inputs) (controller.Inputs, error) {
	f.extendInputs = ci
	ci.RenderInputs.Extension = extensionConfigMapName
	return ci, f.extendErr
}

func (*fakeIstioExtension) Modify(c render.Component, ri render.Inputs) render.Component {
	if _, ok := c.(istio.ConfiguredComponent); !ok {
		return c
	}
	name := render.ExtractExtensionData[string](ri)
	return withObject{Component: c, obj: &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: istio.IstioNamespace}}}
}

// withObject adds one object to what a component creates.
type withObject struct {
	render.Component
	obj client.Object
}

func (w withObject) Objects() ([]client.Object, []client.Object) {
	create, del := w.Component.Objects()
	return append(create, w.obj), del
}
