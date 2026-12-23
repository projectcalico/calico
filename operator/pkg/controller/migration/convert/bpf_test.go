// Copyright (c) 2022-2026 Tigera, Inc. All rights reserved.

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

package convert

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/apis"
	"github.com/projectcalico/calico/operator/pkg/common"
	ctrlrfake "github.com/projectcalico/calico/operator/pkg/ctrlruntime/client/fake"
	"github.com/projectcalico/calico/operator/pkg/render"
)

var (
	cmName = render.K8sSvcEndpointConfigMapName
	cmData = map[string]string{
		"KUBERNETES_SERVICE_HOST": "1.1.1.1",
		"KUBERNETES_SERVICE_PORT": "1234",
	}
	endPointCM = &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cmName,
			Namespace: "kube-system",
		},
		Data: cmData,
	}
)

func getEndPointCM(c *components, ns string) (map[string]string, error) {
	cm := &corev1.ConfigMap{}
	cmNamespacedName := types.NamespacedName{
		Name:      cmName,
		Namespace: ns,
	}
	err := c.client.Get(ctx, cmNamespacedName, cm)
	if err != nil {
		return nil, err
	}
	return cm.Data, nil
}

var _ = Describe("convert bpf config", func() {
	var (
		comps  = emptyComponents()
		i      = &operatorv1.Installation{}
		f      = &v3.FelixConfiguration{}
		scheme = kscheme.Scheme
	)

	BeforeEach(func() {
		comps = emptyComponents()
		i = &operatorv1.Installation{}
		f = emptyFelixConfig()
		Expect(apis.AddToScheme(scheme, false)).ToNot(HaveOccurred())
	})

	It("converts bpfenabled felixconfig set to true", func() {
		bpfEnabled := true
		f.Spec.BPFEnabled = &bpfEnabled
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM, f).Build()
		err := handleBPF(&comps, i)
		Expect(err).ToNot(HaveOccurred())
		Expect(*i.Spec.CalicoNetwork.LinuxDataplane).To(BeEquivalentTo(operatorv1.LinuxDataplaneBPF))
		Expect(i.Spec.CalicoNetwork.HostPorts).To(BeNil())
		data, err := getEndPointCM(&comps, common.OperatorNamespace())
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
	})

	It("converts bpfenabled felixconfig set to false", func() {
		bpfEnabled := false
		f.Spec.BPFEnabled = &bpfEnabled
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM, f).Build()
		err := handleBPF(&comps, i)
		Expect(err).ToNot(HaveOccurred())
		Expect(i.Spec.CalicoNetwork).To(BeNil())
		data, err := getEndPointCM(&comps, "kube-system")
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
		data, err = getEndPointCM(&comps, common.OperatorNamespace())
		Expect(err).To(HaveOccurred())
		Expect(data).To(BeNil())
	})

	It("check with no felixconfig", func() {
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM).Build()
		err := handleBPF(&comps, i)
		Expect(err).To(HaveOccurred())
		data, err := getEndPointCM(&comps, "kube-system")
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
	})

	It("converts dataplane to BPF given bpfenabled env var set to true", func() {
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM, f).Build()
		comps.node.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{
			Name:  "FELIX_BPFENABLED",
			Value: "true",
		}}
		err := handleBPF(&comps, i)
		Expect(err).ToNot(HaveOccurred())
		Expect(*i.Spec.CalicoNetwork.LinuxDataplane).To(BeEquivalentTo(operatorv1.LinuxDataplaneBPF))
		Expect(i.Spec.CalicoNetwork.HostPorts).To(BeNil())
		data, err := getEndPointCM(&comps, common.OperatorNamespace())
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
	})

	It("converts dataplane to empty given bpfenabled env var set to false", func() {
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM, f).Build()
		comps.node.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{
			Name:  "FELIX_BPFENABLED",
			Value: "false",
		}}
		err := handleBPF(&comps, i)
		Expect(err).ToNot(HaveOccurred())
		Expect(i.Spec.CalicoNetwork).To(BeNil())
		data, err := getEndPointCM(&comps, "kube-system")
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
		data, err = getEndPointCM(&comps, common.OperatorNamespace())
		Expect(err).To(HaveOccurred())
		Expect(data).To(BeNil())
	})

	It("converts dataplane to empty given bpfenabled env var set not set", func() {
		comps.client = fake.NewClientBuilder().WithScheme(scheme).WithObjects(endPointCM, f).Build()
		comps.node.Spec.Template.Spec.Containers[0].Env = nil
		err := handleBPF(&comps, i)
		Expect(err).ToNot(HaveOccurred())
		Expect(i.Spec.CalicoNetwork).To(BeNil())
		data, err := getEndPointCM(&comps, "kube-system")
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
		data, err = getEndPointCM(&comps, common.OperatorNamespace())
		Expect(err).To(HaveOccurred())
		Expect(data).To(BeNil())
	})

	// The migration reruns on every reconcile until it completes, so a later pass finds the copy in place.
	It("succeeds on a later pass once the copy exists", func() {
		bpfEnabled := true
		f.Spec.BPFEnabled = &bpfEnabled
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM, f).Build()
		Expect(handleBPF(&comps, &operatorv1.Installation{})).To(Succeed())

		Expect(handleBPF(&comps, i)).To(Succeed())
		Expect(*i.Spec.CalicoNetwork.LinuxDataplane).To(BeEquivalentTo(operatorv1.LinuxDataplaneBPF))
		data, err := getEndPointCM(&comps, common.OperatorNamespace())
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
	})

	It("updates a copy whose values no longer match kube-system", func() {
		bpfEnabled := true
		f.Spec.BPFEnabled = &bpfEnabled
		staleCopy := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: cmName, Namespace: common.OperatorNamespace()},
			Data: map[string]string{
				"KUBERNETES_SERVICE_HOST": "9.9.9.9",
				"KUBERNETES_SERVICE_PORT": "9999",
			},
		}
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM, staleCopy, f).Build()

		Expect(handleBPF(&comps, i)).To(Succeed())
		data, err := getEndPointCM(&comps, common.OperatorNamespace())
		Expect(err).ToNot(HaveOccurred())
		Expect(data).To(Equal(cmData))
	})

	// A conflict found after the copy, here nftables against BPF, must surface on every pass rather than
	// only the first one.
	It("reports a later handler's dataplane conflict on every pass", func() {
		bpfEnabled := true
		nftables := v3.NFTablesModeEnabled
		f.Spec.BPFEnabled = &bpfEnabled
		f.Spec.NFTablesMode = &nftables
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(endPointCM, f).Build()

		for pass := 1; pass <= 2; pass++ {
			install := &operatorv1.Installation{}
			Expect(handleBPF(&comps, install)).To(Succeed(), "pass %d", pass)
			Expect(handleNftables(&comps, install)).To(MatchError(ContainSubstring("cannot enable nftables")), "pass %d", pass)
		}
	})

	It("returns error when configmap is not present", func() {
		bpfEnabled := true
		f.Spec.BPFEnabled = &bpfEnabled
		comps.client = ctrlrfake.DefaultFakeClientBuilder(scheme).WithObjects(f).Build()
		err := handleBPF(&comps, i)
		Expect(err).To(HaveOccurred())
		Expect(i.Spec.CalicoNetwork).To(BeNil())
	})
})
