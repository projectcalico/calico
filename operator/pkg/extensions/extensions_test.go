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

package extensions_test

import (
	"context"
	"errors"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/components"
	"github.com/projectcalico/calico/operator/pkg/controller"
	"github.com/projectcalico/calico/operator/pkg/extensions"
	"github.com/projectcalico/calico/operator/pkg/extensions/extensionstest"
	"github.com/projectcalico/calico/operator/pkg/render"
)

// extendedVariant is a variant an extension serves, standing in for any variant but Calico.
const extendedVariant operatorv1.ProductVariant = "Extended"

// extendedAlias is a second spelling of the extended variant's product.
const extendedAlias operatorv1.ProductVariant = "ExtendedAlias"

func configMap(name string) client.Object {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func baseComponent() render.Component {
	return extensionstest.StubComponent{Create: []client.Object{configMap("base")}}
}

func inputsFor(variant operatorv1.ProductVariant) render.Inputs {
	return render.Inputs{Installation: &operatorv1.InstallationSpec{Variant: variant}}
}

func addConfigMap(create, del []client.Object) ([]client.Object, []client.Object) {
	return append(create, configMap("added")), del
}

var _ = Describe("Decorate", func() {
	It("runs the modifier over what the component rendered", func() {
		c := extensions.Decorate(baseComponent(), inputsFor(extendedVariant), extensions.Is(extendedVariant), addConfigMap)

		create, _ := c.Objects()
		Expect(create).To(HaveLen(2))
		_, ok := extensions.FindObject[*corev1.ConfigMap](create, "added")
		Expect(ok).To(BeTrue())
	})

	It("leaves the component alone when the Installation asks for another variant", func() {
		c := extensions.Decorate(baseComponent(), inputsFor(operatorv1.Calico), extensions.Is(extendedVariant), addConfigMap)

		create, _ := c.Objects()
		Expect(create).To(HaveLen(1))
	})

	// An extension whose product has two spellings keeps decorating when the Installation
	// is respelled, which is what keeps a respelling from rendering the base alone.
	It("runs the modifier for every variant the matcher accepts", func() {
		eitherSpelling := func(v operatorv1.ProductVariant) bool { return v == extendedVariant || v == extendedAlias }
		for _, v := range []operatorv1.ProductVariant{extendedVariant, extendedAlias} {
			create, _ := extensions.Decorate(baseComponent(), inputsFor(v), eitherSpelling, addConfigMap).Objects()
			Expect(create).To(HaveLen(2), "variant %s", v)
		}

		// Is accepts only the one value, so the other spelling gets the base alone.
		create, _ := extensions.Decorate(baseComponent(), inputsFor(extendedAlias), extensions.Is(extendedVariant), addConfigMap).Objects()
		Expect(create).To(HaveLen(1))
	})

	It("leaves the component alone when there is no Installation", func() {
		c := extensions.Decorate(baseComponent(), render.Inputs{}, extensions.Is(extendedVariant), addConfigMap)

		create, _ := c.Objects()
		Expect(create).To(HaveLen(1))
	})
})

var _ = Describe("the zero value Extensions", func() {
	It("runs the base behavior for every controller", func() {
		var e extensions.Extensions

		Expect(e.Installation().ProductVersion(&operatorv1.InstallationSpec{})).NotTo(BeEmpty())
		Expect(e.Installation().KubeControllersImage()).To(BeNil())
		Expect(e.Windows().Watches(nil)).NotTo(HaveOccurred())

		ci, keyPairs, err := e.ClusterConnection().ExtendInputs(context.Background(), controller.Inputs{})
		Expect(err).NotTo(HaveOccurred())
		Expect(keyPairs).To(BeEmpty())
		Expect(ci.RenderInputs.Extension).To(BeNil())

		create, _ := e.APIServer().Modify(baseComponent(), render.Inputs{}).Objects()
		Expect(create).To(HaveLen(1))
	})

	It("registers no Istio watches", func() {
		var e extensions.Extensions

		Expect(e.Istio().Watches(nil)).To(Succeed())
	})

	It("adds no Istio trust roots", func() {
		var e extensions.Extensions

		roots, err := e.Istio().TrustRoots(context.Background(), controller.Inputs{}, &operatorv1.Istio{})
		Expect(err).NotTo(HaveOccurred())
		Expect(roots).To(BeEmpty())
	})

	It("passes the operator's startup checks", func() {
		var e extensions.Extensions

		Expect(e.Startup().VerifyAPIsExist(nil)).To(Succeed())
		Expect(e.Startup().VerifyClusterState(context.Background(), nil, nil)).To(Succeed())
		Expect(e.Startup().ProtectedNamespaces()).To(BeEmpty())
	})

	It("contributes no controllers", func() {
		var e extensions.Extensions

		Expect(e.Startup().Controllers()).To(BeEmpty())
	})

	It("treats only identical variant values as the same product", func() {
		var e extensions.Extensions

		Expect(e.Startup().SameVariant(extendedVariant, extendedVariant)).To(BeTrue())
		Expect(e.Startup().SameVariant(extendedVariant, extendedAlias)).To(BeFalse())
	})

	// Registering an empty build leaves ImageFor on the images this build ships, which
	// is what an operator running no variant has to resolve.
	It("supplies no images of its own, leaving the build's own", func() {
		var e extensions.Extensions

		Expect(e.Startup().Images()).To(Equal(components.Build{}))

		DeferCleanup(components.UseBuild(e.Startup().Images()))
		Expect(components.ImageFor(components.ImageKeyNode)).To(Equal(components.ComponentCalicoNode))
	})
})

var _ = Describe("the base Whisker validation", func() {
	var e extensions.Extensions

	It("keeps spec.ingressGateway, which Calico's whisker serves itself", func() {
		cr := &operatorv1.Whisker{
			Spec: operatorv1.WhiskerSpec{
				IngressGateway: &operatorv1.IngressGatewaySpec{Hostname: "whisker.test.local"},
			},
		}
		Expect(e.Whisker().ValidateAndDefault(cr, nil)).NotTo(HaveOccurred())
		Expect(cr.Spec.IngressGateway).NotTo(BeNil())
	})
})

var _ = Describe("the base ManagementClusterConnection validation", func() {
	var e extensions.Extensions

	It("accepts a connection that uses none of the fields only an extension honors", func() {
		cr := &operatorv1.ManagementClusterConnection{}
		Expect(e.ClusterConnection().ValidateAndDefault(cr)).NotTo(HaveOccurred())
		Expect(cr.Spec.Impersonation).To(BeNil())
	})

	It("rejects impersonation, which only an extension honors", func() {
		cr := &operatorv1.ManagementClusterConnection{
			Spec: operatorv1.ManagementClusterConnectionSpec{Impersonation: &operatorv1.Impersonation{}},
		}
		Expect(e.ClusterConnection().ValidateAndDefault(cr)).To(MatchError(ContainSubstring("Impersonation must be unset")))
	})

	It("rejects a public CA, which only an extension trusts", func() {
		cr := &operatorv1.ManagementClusterConnection{
			Spec: operatorv1.ManagementClusterConnectionSpec{
				TLS: &operatorv1.ManagementClusterTLS{CA: operatorv1.CATypePublic},
			},
		}
		Expect(e.ClusterConnection().ValidateAndDefault(cr)).To(MatchError(ContainSubstring("cannot be public")))
	})

	It("accepts the Tigera CA", func() {
		cr := &operatorv1.ManagementClusterConnection{
			Spec: operatorv1.ManagementClusterConnectionSpec{
				TLS: &operatorv1.ManagementClusterTLS{CA: operatorv1.CATypeTigera},
			},
		}
		Expect(e.ClusterConnection().ValidateAndDefault(cr)).NotTo(HaveOccurred())
	})
})

var _ = Describe("MustFindObject", func() {
	objs := []client.Object{configMap("present")}

	It("should return the named object", func() {
		Expect(extensions.MustFindObject[*corev1.ConfigMap](objs, "present").Name).To(Equal("present"))
	})

	It("should panic when the object is absent", func() {
		Expect(func() {
			extensions.MustFindObject[*corev1.ConfigMap](objs, "missing")
		}).To(PanicWith(ContainSubstring(`BUG: no object named "missing"`)))
	})

	It("should panic when the object has a different type", func() {
		Expect(func() {
			extensions.MustFindObject[*corev1.Secret](objs, "present")
		}).To(PanicWith(ContainSubstring(`BUG: no object named "present"`)))
	})
})

var _ = Describe("Partialf", func() {
	It("carries its reason like Degradedf and is told apart from it", func() {
		err := extensions.Partialf(operatorv1.ResourceValidationError, "peer %s left out", "a")

		Expect(err).To(MatchError("peer a left out"))
		Expect(extensions.IsPartial(err)).To(BeTrue())
		reason, ok := extensions.DegradedReason(err)
		Expect(ok).To(BeTrue())
		Expect(reason).To(Equal(operatorv1.ResourceValidationError))
	})

	It("survives wrapping", func() {
		err := fmt.Errorf("resolving peers: %w", extensions.Partialf(operatorv1.ResourceValidationError, "left out"))

		Expect(extensions.IsPartial(err)).To(BeTrue())
	})

	It("is not reported for the other extension errors", func() {
		Expect(extensions.IsPartial(extensions.Degradedf(operatorv1.ResourceReadError, "x"))).To(BeFalse())
		Expect(extensions.IsPartial(extensions.InvalidConfigf("x"))).To(BeFalse())
		Expect(extensions.IsPartial(errors.New("x"))).To(BeFalse())
		Expect(extensions.IsPartial(nil)).To(BeFalse())
	})
})
