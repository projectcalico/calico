// Copyright (c) 2021-2026 Tigera, Inc. All rights reserved.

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

package imageset

import (
	"context"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	//"k8s.io/client-go/kubernetes/fake"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	operator "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/apis"
	"github.com/projectcalico/calico/operator/pkg/components"
)

var _ = Describe("imageset tests", func() {
	// otherBuild stands in for a variant that registers its own images and ImageSet prefix.
	otherBuild := components.Build{Release: "v1.2.3", ImageSetPrefix: "other"}
	otherBuildSetName := "other-v1.2.3"
	defaultSetName := fmt.Sprintf("calico-%s", components.CalicoRelease)

	BeforeEach(func() {
		Expect(apis.AddToScheme(kscheme.Scheme, false)).NotTo(HaveOccurred())
	})

	Context("no imageset is fine", func() {
		var cli client.Client
		BeforeEach(func() {
			cli = fake.NewClientBuilder().WithScheme(kscheme.Scheme).Build()
		})
		It("should not error", func() {
			e := ApplyImageSet(context.Background(), cli)
			Expect(e).To(BeNil())
		})
	})

	Context("Test imageset validation", func() {
		DescribeTable(
			"",
			func(b components.Build, nm string) {
				DeferCleanup(components.UseBuild(b))
				cli := fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects(
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: nm,
						},
						Spec: operator.ImageSetSpec{
							Images: []operator.Image{
								{Image: "calico/node", Digest: "sha256:xxxxxxxxx"},
								{Image: "calico/calico", Digest: "sha256:xxxxxxxxx"},
							},
						},
					},
				).Build()
				Expect(ApplyImageSet(context.Background(), cli)).To(BeNil())
				cli = fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects(
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: nm,
						},
						Spec: operator.ImageSetSpec{
							Images: []operator.Image{
								{Image: "calico/node", Digest: "sha256:xxxxxxxxx"},
								{Image: "calico/calico", Digest: "sha256:xxxxxxxxx"},
								{Image: "tigera/unknown", Digest: "sha256:xxxxxxxxx"},
							},
						},
					},
				).Build()
				err := ApplyImageSet(context.Background(), cli)
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(ContainSubstring("unexpected images"))
				cli = fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects(
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: nm,
						},
						Spec: operator.ImageSetSpec{
							Images: []operator.Image{
								{Image: "calico/node", Digest: "xxxxxxxxx"},
							},
						},
					},
				).Build()
				err = ApplyImageSet(context.Background(), cli)
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(ContainSubstring("bad digest images"))
			},
			Entry("the images this build ships", components.Build{}, defaultSetName),
			Entry("a variant's registered images", otherBuild, otherBuildSetName),
		)
	})

	Context("Test imageset variant handling", func() {
		DescribeTable(
			"",
			func(b components.Build, isName, nonVariantISName, isNameWrongVer string) {
				DeferCleanup(components.UseBuild(b))
				isSpec := operator.ImageSetSpec{
					Images: []operator.Image{
						{Image: "calico/node", Digest: "sha256:xxxxxxxxx"},
						{Image: "calico/calico", Digest: "sha256:xxxxxxxxx"},
					},
				}
				cli := fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects(
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: isNameWrongVer,
						},
						Spec: isSpec,
					},
				).Build()

				// Expect this to error because the ImageSet doesn't have the correct
				// version
				Expect(ApplyImageSet(context.Background(), cli)).ToNot(BeNil())

				// With only a variant ImageSet check this returns false
				otherExists, err := DoesNonVariantImageSetExist(context.Background(), cli)
				Expect(err).To(BeNil())
				Expect(otherExists).To(BeFalse())

				cli = fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects().Build()

				// With no ImageSet check this returns false
				otherExists, err = DoesNonVariantImageSetExist(context.Background(), cli)
				Expect(err).To(BeNil())
				Expect(otherExists).To(BeFalse())

				cli = fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects(
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: nonVariantISName,
						},
						Spec: isSpec,
					},
				).Build()

				// Having an ImageSet for the other variant should not produce
				// an error
				Expect(ApplyImageSet(context.Background(), cli)).To(BeNil())

				// With a non-variant ImageSet check this returns true
				otherExists, err = DoesNonVariantImageSetExist(context.Background(), cli)
				Expect(err).To(BeNil())
				Expect(otherExists).To(BeTrue())

				cli = fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects(
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: nonVariantISName,
						},
						Spec: isSpec,
					},
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: isNameWrongVer,
						},
						Spec: isSpec,
					},
				).Build()

				// Expect this to error because the ImageSet doesn't have the correct
				// version
				Expect(ApplyImageSet(context.Background(), cli)).ToNot(BeNil())

				cli = fake.NewClientBuilder().WithScheme(kscheme.Scheme).WithObjects(
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: isName,
						},
						Spec: isSpec,
					},
					&operator.ImageSet{
						ObjectMeta: metav1.ObjectMeta{
							Name: isNameWrongVer,
						},
						Spec: isSpec,
					},
				).Build()

				// Expect no error because a correct ImageSet exists
				Expect(ApplyImageSet(context.Background(), cli)).To(BeNil())
			},
			Entry("the images this build ships", components.Build{}, defaultSetName, otherBuildSetName, "calico-wrong"),
			Entry("a variant's registered images", otherBuild, otherBuildSetName, defaultSetName, "other-wrong"),
		)
	})
})
