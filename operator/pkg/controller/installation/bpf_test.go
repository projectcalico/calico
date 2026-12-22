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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/projectcalico/calico/operator/pkg/common"
	"github.com/projectcalico/calico/operator/pkg/render"
)

var _ = Describe("BPF functional tests", func() {
	Context("Daemonset rollout completion tests", func() {
		var ds *appsv1.DaemonSet
		var bpfBootstrap corev1.Container
		BeforeEach(func() {
			ds = &appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace},
				Spec: appsv1.DaemonSetSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: render.CalicoNodeObjectName, Image: render.CalicoNodeObjectName}},
							Volumes: []corev1.Volume{
								{Name: "other-volume", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/other/volume"}}},
							},
						},
					},
				},
			}

			bpfBootstrap = corev1.Container{Name: render.BPFBootstrapContainerName}
		})

		It("should return false if the eBPF bootstrap container is not found", func() {
			completed := isBPFRolloutComplete(ds)
			Expect(completed).To(BeFalse())
		})

		It("should return false if the status describes an older generation", func() {
			ds.Spec.Template.Spec.InitContainers = []corev1.Container{bpfBootstrap}
			ds.Generation = 2
			ds.Status.ObservedGeneration = 1
			Expect(isBPFRolloutComplete(ds)).To(BeFalse())
		})

		It("should return false if a node has no calico-node pod", func() {
			ds.Spec.Template.Spec.InitContainers = []corev1.Container{bpfBootstrap}

			// Kubernetes leaves such a node out of every count except the desired one.
			ds.Status.DesiredNumberScheduled = 4
			ds.Status.CurrentNumberScheduled = 3
			ds.Status.UpdatedNumberScheduled = 3
			ds.Status.NumberAvailable = 3
			Expect(isBPFRolloutComplete(ds)).To(BeFalse())
		})

		It("should return false if the only node is between its old and new pods", func() {
			ds.Spec.Template.Spec.InitContainers = []corev1.Container{bpfBootstrap}

			ds.Status.DesiredNumberScheduled = 1
			Expect(isBPFRolloutComplete(ds)).To(BeFalse())
		})

		It("should return false if some pods run the old template", func() {
			ds.Spec.Template.Spec.InitContainers = []corev1.Container{bpfBootstrap}

			ds.Status.DesiredNumberScheduled = 4
			ds.Status.CurrentNumberScheduled = 4
			ds.Status.UpdatedNumberScheduled = 2
			ds.Status.NumberAvailable = 4
			completed := isBPFRolloutComplete(ds)
			Expect(completed).To(BeFalse())
		})

		It("should return false if some pods are not available", func() {
			ds.Spec.Template.Spec.InitContainers = []corev1.Container{bpfBootstrap}

			ds.Status.DesiredNumberScheduled = 4
			ds.Status.CurrentNumberScheduled = 4
			ds.Status.UpdatedNumberScheduled = 4
			ds.Status.NumberAvailable = 2
			completed := isBPFRolloutComplete(ds)
			Expect(completed).To(BeFalse())
		})

		It("should return true if every node has an updated and available pod", func() {
			ds.Spec.Template.Spec.InitContainers = []corev1.Container{bpfBootstrap}

			ds.Status.DesiredNumberScheduled = 4
			ds.Status.CurrentNumberScheduled = 4
			ds.Status.UpdatedNumberScheduled = 4
			ds.Status.NumberAvailable = 4
			completed := isBPFRolloutComplete(ds)
			Expect(completed).To(BeTrue())
		})
	})

	Context("BPFEnabled on daemonset variable tests", func() {
		var ds *appsv1.DaemonSet

		BeforeEach(func() {
			ds = &appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{Name: common.NodeDaemonSetName, Namespace: common.CalicoNamespace},
				Spec: appsv1.DaemonSetSpec{
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: render.CalicoNodeObjectName, Image: render.CalicoNodeObjectName}},
							Volumes: []corev1.Volume{
								{Name: "other-volume", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/other/volume"}}},
							},
						},
					},
				},
			}
		})

		It("should return false if BPFEnabled ENV is nil", func() {
			result, err := bpfEnabledOnDaemonsetWithEnvVar(ds)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(result).To(BeFalse())
		})

		It("should return true if BPFEnabled ENV is set to true", func() {
			ds.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{
				{Name: "FELIX_BPFENABLED", Value: "true", ValueFrom: nil},
			}
			result, err := bpfEnabledOnDaemonsetWithEnvVar(ds)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(result).To(BeTrue())
		})

		It("should return false if BPFEnabled ENV is set to false", func() {
			ds.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{
				{Name: "FELIX_BPFENABLED", Value: "false", ValueFrom: nil},
			}
			result, err := bpfEnabledOnDaemonsetWithEnvVar(ds)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(result).To(BeFalse())
		})

		It("should return error if BPFEnabled ENV is set to an invalid string", func() {
			ds.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{
				{Name: "FELIX_BPFENABLED", Value: "invalid", ValueFrom: nil},
			}
			_, err := bpfEnabledOnDaemonsetWithEnvVar(ds)
			Expect(err).Should(HaveOccurred())
		})
	})

	Context("BPFEnabled on FelixConfiguration tests", func() {
		var fc *v3.FelixConfiguration
		var enabled, notEnabled bool

		enabled = true
		notEnabled = false

		BeforeEach(func() {
			fc = &v3.FelixConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name: "default",
				},
				Spec: v3.FelixConfigurationSpec{},
			}
		})

		It("should return false if BPFEnabled field is nil", func() {
			result := bpfEnabledOnFelixConfig(fc)
			Expect(result).To(BeFalse())
		})

		It("should return false if BPFEnabled field is false", func() {
			fc.Spec.BPFEnabled = &notEnabled
			result := bpfEnabledOnFelixConfig(fc)
			Expect(result).To(BeFalse())
		})

		It("should return false if BPFEnabled field is true", func() {
			fc.Spec.BPFEnabled = &enabled
			result := bpfEnabledOnFelixConfig(fc)
			Expect(result).To(BeTrue())
		})
	})

})
