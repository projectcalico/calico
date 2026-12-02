// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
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

package utils

import (
	"context"
	"testing"
	"time"

	"github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/meta/testrestmapper"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/projectcalico/calico/e2e/pkg/utils/client"
	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
)

func testPool(name, cidr string, mutate ...func(*v3.IPPoolSpec)) v3.IPPool {
	p := v3.IPPool{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v3.IPPoolSpec{CIDR: cidr}}
	for _, m := range mutate {
		m(&p.Spec)
	}
	return p
}

type poolFamiliesTestCase struct {
	name    string
	pools   []v3.IPPool
	want    []IPFamily
	wantErr string
}

func TestPoolFamilies(t *testing.T) {
	disabled := func(s *v3.IPPoolSpec) { s.Disabled = true }
	tunnelOnly := func(s *v3.IPPoolSpec) { s.AllowedUses = []v3.IPPoolAllowedUse{v3.IPPoolAllowedUseTunnel} }
	workloadAndTunnel := func(s *v3.IPPoolSpec) {
		s.AllowedUses = []v3.IPPoolAllowedUse{v3.IPPoolAllowedUseWorkload, v3.IPPoolAllowedUseTunnel}
	}
	manual := func(s *v3.IPPoolSpec) { m := v3.Manual; s.AssignmentMode = &m }
	automatic := func(s *v3.IPPoolSpec) { a := v3.Automatic; s.AssignmentMode = &a }

	for _, tc := range []poolFamiliesTestCase{
		{
			name:  "IPv4-only",
			pools: []v3.IPPool{testPool("v4", "192.168.0.0/16")},
			want:  []IPFamily{IPv4},
		},
		{
			name:  "IPv6-only",
			pools: []v3.IPPool{testPool("v6", "fd00:10::/64")},
			want:  []IPFamily{IPv6},
		},
		{
			name:  "dual-stack lists IPv4 first whatever the pool order",
			pools: []v3.IPPool{testPool("v6", "fd00:10::/64"), testPool("v4", "192.168.0.0/16"), testPool("v4b", "10.10.0.0/16")},
			want:  []IPFamily{IPv4, IPv6},
		},
		{
			name:  "disabled pool doesn't count",
			pools: []v3.IPPool{testPool("v4", "192.168.0.0/16"), testPool("v6", "fd00:10::/64", disabled)},
			want:  []IPFamily{IPv4},
		},
		{
			name:  "tunnel-only pool doesn't count",
			pools: []v3.IPPool{testPool("v4", "192.168.0.0/16"), testPool("v6", "fd00:10::/64", tunnelOnly)},
			want:  []IPFamily{IPv4},
		},
		{
			name:  "workload and tunnel pool counts",
			pools: []v3.IPPool{testPool("v6", "fd00:10::/64", workloadAndTunnel)},
			want:  []IPFamily{IPv6},
		},
		{
			name:  "manual-assignment pool doesn't count, explicit automatic does",
			pools: []v3.IPPool{testPool("v4", "192.168.0.0/16", automatic), testPool("v6", "fd00:10::/64", manual)},
			want:  []IPFamily{IPv4},
		},
		{
			name:    "unparseable CIDR",
			pools:   []v3.IPPool{testPool("bad", "not-a-cidr")},
			wantErr: `IPPool bad has unparseable CIDR "not-a-cidr"`,
		},
		{
			name:    "no counted pools names each and why",
			pools:   []v3.IPPool{testPool("off", "192.168.0.0/16", disabled), testPool("tun", "fd00:10::/64", tunnelOnly)},
			wantErr: "no IPPool assigns pod addresses automatically: off (disabled), tun (allowedUses [Tunnel])",
		},
		{
			name:    "no pools",
			wantErr: "no IPPools found",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gomega.NewWithT(t)
			got, err := poolFamilies(tc.pools)
			if tc.wantErr != "" {
				g.Expect(err).To(gomega.MatchError(gomega.ContainSubstring(tc.wantErr)))
				return
			}
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(got).To(gomega.Equal(tc.want))
		})
	}
}

func testPod(name string, phase corev1.PodPhase, hostNetwork bool, ips ...string) corev1.Pod {
	p := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       corev1.PodSpec{HostNetwork: hostNetwork},
		Status:     corev1.PodStatus{Phase: phase},
	}
	for _, ip := range ips {
		p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: ip})
	}
	return p
}

type podFamiliesTestCase struct {
	name    string
	pods    []corev1.Pod
	want    []IPFamily
	wantErr string
}

func TestPodFamilies(t *testing.T) {
	for _, tc := range []podFamiliesTestCase{
		{
			name: "IPv4 pod network",
			pods: []corev1.Pod{testPod("coredns", corev1.PodRunning, false, "10.244.1.5")},
			want: []IPFamily{IPv4},
		},
		{
			name: "dual-stack lists IPv4 first",
			pods: []corev1.Pod{testPod("coredns", corev1.PodRunning, false, "fd00:10::5", "10.244.1.5")},
			want: []IPFamily{IPv4, IPv6},
		},
		{
			name: "host-networked pod on a dual-stack host doesn't add IPv6",
			pods: []corev1.Pod{
				testPod("kube-proxy", corev1.PodRunning, true, "10.0.0.4", "fd00:1::4"),
				testPod("coredns", corev1.PodRunning, false, "10.244.1.5"),
			},
			want: []IPFamily{IPv4},
		},
		{
			name: "pending and finished pods don't count",
			pods: []corev1.Pod{
				testPod("pending", corev1.PodPending, false, "fd00:10::6"),
				testPod("done", corev1.PodSucceeded, false, "fd00:10::7"),
				testPod("coredns", corev1.PodRunning, false, "10.244.1.5"),
			},
			want: []IPFamily{IPv4},
		},
		{
			name:    "no pod-network pods",
			pods:    []corev1.Pod{testPod("kube-proxy", corev1.PodRunning, true, "10.0.0.4")},
			wantErr: "no IPPools found, and no running pod-network pod has an IP",
		},
		{
			name:    "no pods",
			wantErr: "no IPPools found, and no running pod-network pod has an IP",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gomega.NewWithT(t)
			got, err := podFamilies(tc.pods)
			if tc.wantErr != "" {
				g.Expect(err).To(gomega.MatchError(gomega.ContainSubstring(tc.wantErr)))
				return
			}
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(got).To(gomega.Equal(tc.want))
		})
	}
}

type readPodNetworkTestCase struct {
	name    string
	objs    []ctrlclient.Object
	want    []IPFamily
	wantErr string
}

func ipamTestScheme(t *testing.T) *runtime.Scheme {
	g := gomega.NewWithT(t)
	scheme := runtime.NewScheme()
	g.Expect(v3.AddToScheme(scheme)).To(gomega.Succeed())
	g.Expect(corev1.AddToScheme(scheme)).To(gomega.Succeed())
	g.Expect(operatorv1.AddToScheme(scheme)).To(gomega.Succeed())
	return scheme
}

// The fake client's default REST mapper is empty, which would read as a cluster serving no
// operator kinds.
func ipamTestClient(t *testing.T, objs ...ctrlclient.Object) ctrlclient.Client {
	scheme := ipamTestScheme(t)
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithRESTMapper(testrestmapper.TestOnlyStaticRESTMapper(scheme)).
		WithObjects(objs...).
		Build()
}

func computedInstallation(ipam operatorv1.IPAMPluginType) *operatorv1.Installation {
	return &operatorv1.Installation{
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Status: operatorv1.InstallationStatus{Computed: &operatorv1.InstallationSpec{
			CNI: &operatorv1.CNISpec{IPAM: &operatorv1.IPAMSpec{Type: ipam}},
		}},
	}
}

func calicoConfig(cniConfig string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "calico-config"},
		Data:       map[string]string{"cni_network_config": cniConfig},
	}
}

// Trimmed from manifests/calico.yaml and manifests/calico-policy-only.yaml; the
// unquoted __CNI_MTU__ placeholder is why the config isn't parsed as JSON.
const (
	manifestCalicoIPAM = `{
  "name": "k8s-pod-network",
  "plugins": [
    {
      "type": "calico",
      "mtu": __CNI_MTU__,
      "ipam": {
          "type": "calico-ipam"
      },
      "policy": {
          "type": "k8s"
      }
    }
  ]
}`
	manifestHostLocal = `{
  "name": "k8s-pod-network",
  "plugins": [
    {
      "type": "calico",
      "mtu": 1500,
      "ipam": {
          "type": "host-local",
          "subnet": "usePodCidr"
      }
    }
  ]
}`
)

type calicoIPAMTestCase struct {
	name       string
	objs       []ctrlclient.Object
	wantCalico bool
	wantKnown  bool
	wantSource string
}

func TestCalicoIPAM(t *testing.T) {
	for _, tc := range []calicoIPAMTestCase{
		{
			name:       "operator install with Calico IPAM",
			objs:       []ctrlclient.Object{computedInstallation(operatorv1.IPAMPluginCalico)},
			wantCalico: true, wantKnown: true,
			wantSource: "the Installation's IPAM plugin is Calico",
		},
		{
			name:       "operator install with AWS VPC IPAM",
			objs:       []ctrlclient.Object{computedInstallation(operatorv1.IPAMPluginAmazonVPC)},
			wantKnown:  true,
			wantSource: "the Installation's IPAM plugin is AmazonVPC",
		},
		{
			name:       "the Installation outranks a stray calico-config",
			objs:       []ctrlclient.Object{computedInstallation(operatorv1.IPAMPluginHostLocal), calicoConfig(manifestCalicoIPAM)},
			wantKnown:  true,
			wantSource: "IPAM plugin is HostLocal",
		},
		{
			name:       "manifest install with Calico IPAM",
			objs:       []ctrlclient.Object{calicoConfig(manifestCalicoIPAM)},
			wantCalico: true, wantKnown: true,
			wantSource: "CNI IPAM type is calico-ipam",
		},
		{
			name:       "manifest install with host-local IPAM",
			objs:       []ctrlclient.Object{calicoConfig(manifestHostLocal)},
			wantKnown:  true,
			wantSource: "CNI IPAM type is host-local",
		},
		{
			name: "a computed Installation without an IPAM type falls through to calico-config",
			objs: []ctrlclient.Object{
				&operatorv1.Installation{
					ObjectMeta: metav1.ObjectMeta{Name: "default"},
					Status:     operatorv1.InstallationStatus{Computed: &operatorv1.InstallationSpec{}},
				},
				calicoConfig(manifestHostLocal),
			},
			wantKnown:  true,
			wantSource: "kube-system/calico-config's CNI IPAM type is host-local",
		},
		{
			name: "a calico-config outside kube-system says nothing",
			objs: []ctrlclient.Object{func() ctrlclient.Object {
				cm := calicoConfig(manifestCalicoIPAM)
				cm.Namespace = "calico-system"
				return cm
			}()},
			wantSource: "neither a computed Installation nor kube-system/calico-config",
		},
		{
			name:       "an Installation the operator hasn't computed yet says nothing",
			objs:       []ctrlclient.Object{&operatorv1.Installation{ObjectMeta: metav1.ObjectMeta{Name: "default"}}},
			wantSource: "neither a computed Installation nor kube-system/calico-config",
		},
		{
			name:       "a calico-config without an IPAM entry says nothing",
			objs:       []ctrlclient.Object{calicoConfig(`{"type": "calico"}`)},
			wantSource: "neither a computed Installation nor kube-system/calico-config",
		},
		{
			name:       "nothing records the IPAM plugin",
			wantSource: "neither a computed Installation nor kube-system/calico-config",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gomega.NewWithT(t)
			cli := ipamTestClient(t, tc.objs...)
			calico, known, source, err := CalicoIPAM(context.Background(), cli)
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(calico).To(gomega.Equal(tc.wantCalico))
			g.Expect(known).To(gomega.Equal(tc.wantKnown))
			g.Expect(source).To(gomega.ContainSubstring(tc.wantSource))
			g.Expect(UsesCalicoIPAM(cli)).To(gomega.Equal(tc.wantCalico || !tc.wantKnown))
		})
	}
}

// noOperatorCRDs answers like a manifest install, where the operator's kinds aren't served.
type noOperatorCRDs struct {
	ctrlclient.Client
	mapper meta.RESTMapper
}

func (c noOperatorCRDs) Get(ctx context.Context, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
	if _, ok := obj.(*operatorv1.Installation); ok {
		return &meta.NoKindMatchError{GroupKind: operatorv1.GroupVersion.WithKind("Installation").GroupKind(), SearchedVersions: []string{"v1"}}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c noOperatorCRDs) RESTMapper() meta.RESTMapper {
	return c.mapper
}

// The e2e client retries NoKindMatch for minutes, so a missing Installation kind has to be
// spotted before the Get, not by waiting the retries out.
func TestCalicoIPAMWithoutOperatorCRDsAnswersPromptly(t *testing.T) {
	g := gomega.NewWithT(t)
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(corev1.SchemeGroupVersion.WithKind("ConfigMap"), meta.RESTScopeNamespace)
	base := fake.NewClientBuilder().WithScheme(ipamTestScheme(t)).WithObjects(calicoConfig(manifestHostLocal)).Build()
	cli := client.WithRetry(noOperatorCRDs{Client: base, mapper: mapper})

	start := time.Now()
	calico, known, source, err := CalicoIPAM(context.Background(), cli)
	g.Expect(time.Since(start)).To(gomega.BeNumerically("<", 5*time.Second))
	g.Expect(err).NotTo(gomega.HaveOccurred())
	g.Expect(calico).To(gomega.BeFalse())
	g.Expect(known).To(gomega.BeTrue())
	g.Expect(source).To(gomega.ContainSubstring("CNI IPAM type is host-local"))
}

// forbiddenInstallation answers like an operator install whose Installation can't be read.
type forbiddenInstallation struct {
	ctrlclient.Client
}

func (c forbiddenInstallation) Get(ctx context.Context, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
	if _, ok := obj.(*operatorv1.Installation); ok {
		return apierrors.NewForbidden(operatorv1.GroupVersion.WithResource("installations").GroupResource(), key.Name, nil)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// A manifest-to-operator migration leaves calico-config behind, so it mustn't stand in for an
// Installation that exists but couldn't be read.
func TestCalicoIPAMReturnsInstallationErrors(t *testing.T) {
	g := gomega.NewWithT(t)
	cli := forbiddenInstallation{ipamTestClient(t, calicoConfig(manifestHostLocal), testPodPtr("coredns", "10.244.1.5"))}

	_, _, _, err := CalicoIPAM(context.Background(), cli)
	g.Expect(apierrors.IsForbidden(err)).To(gomega.BeTrue(), "got %v", err)

	_, err = ReadPodNetwork(cli)
	g.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("checking which IPAM is in use failed")))

	g.Expect(UsesCalicoIPAM(cli)).To(gomega.BeTrue())
}

func testPodPtr(name string, ips ...string) *corev1.Pod {
	p := testPod(name, corev1.PodRunning, false, ips...)
	p.Namespace = "kube-system"
	return &p
}

func TestReadPodNetwork(t *testing.T) {
	pod := func(name string, ips ...string) *corev1.Pod {
		p := testPod(name, corev1.PodRunning, false, ips...)
		p.Namespace = "kube-system"
		return &p
	}
	pool := func(name, cidr string, mutate ...func(*v3.IPPoolSpec)) *v3.IPPool {
		p := testPool(name, cidr, mutate...)
		return &p
	}
	disabled := func(s *v3.IPPoolSpec) { s.Disabled = true }
	vpc := computedInstallation(operatorv1.IPAMPluginAmazonVPC)

	for _, tc := range []readPodNetworkTestCase{
		{
			name: "no pools under another IPAM falls back to pod IPs",
			objs: []ctrlclient.Object{vpc, pod("coredns", "10.244.1.5", "fd00:10::5")},
			want: []IPFamily{IPv4, IPv6},
		},
		{
			name: "no pools under manifest host-local IPAM falls back to pod IPs",
			objs: []ctrlclient.Object{calicoConfig(manifestHostLocal), pod("coredns", "10.244.1.5")},
			want: []IPFamily{IPv4},
		},
		{
			name:    "no pools under Calico IPAM is an error",
			objs:    []ctrlclient.Object{computedInstallation(operatorv1.IPAMPluginCalico), pod("coredns", "10.244.1.5")},
			wantErr: "no IPPools found, but Calico IPAM is in use: the Installation's IPAM plugin is Calico",
		},
		{
			name:    "no pools and no record of the IPAM is an error",
			objs:    []ctrlclient.Object{pod("coredns", "10.244.1.5")},
			wantErr: "no IPPools found, and can't tell whether Calico IPAM is in use",
		},
		{
			name: "pools win over pod IPs",
			objs: []ctrlclient.Object{pool("v4", "192.168.0.0/16"), pod("coredns", "fd00:10::5")},
			want: []IPFamily{IPv4},
		},
		{
			name:    "pools that are all skipped don't fall back to pods",
			objs:    []ctrlclient.Object{vpc, pool("off", "192.168.0.0/16", disabled), pod("coredns", "10.244.1.5")},
			wantErr: "no IPPool assigns pod addresses automatically",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gomega.NewWithT(t)
			cli := ipamTestClient(t, tc.objs...)
			got, err := ReadPodNetwork(cli)
			if tc.wantErr != "" {
				g.Expect(err).To(gomega.MatchError(gomega.ContainSubstring(tc.wantErr)))
				return
			}
			g.Expect(err).NotTo(gomega.HaveOccurred())
			g.Expect(got.Families).To(gomega.Equal(tc.want))
			g.Expect(got.EncapDevices).NotTo(gomega.BeNil())
		})
	}
}

type encapTestCase struct {
	name  string
	pools []v3.IPPool
	want  map[IPFamily]string
}

func TestEncapDevices(t *testing.T) {
	ipip := func(s *v3.IPPoolSpec) { s.IPIPMode = v3.IPIPModeAlways }
	vxlan := func(s *v3.IPPoolSpec) { s.VXLANMode = v3.VXLANModeAlways }
	vxlanCrossSubnet := func(s *v3.IPPoolSpec) { s.VXLANMode = v3.VXLANModeCrossSubnet }
	disabled := func(s *v3.IPPoolSpec) { s.Disabled = true }

	for _, tc := range []encapTestCase{
		{
			name:  "dual-stack VXLAN uses a device per family",
			pools: []v3.IPPool{testPool("v4", "192.168.0.0/16", vxlan), testPool("v6", "fd00:10:244::/64", vxlan)},
			want: map[IPFamily]string{
				IPv4: "vxlan.calico",
				IPv6: "vxlan-v6.calico",
			},
		},
		{
			name:  "IPv6-only VXLAN",
			pools: []v3.IPPool{testPool("v6", "fd00:10:244::/64", vxlanCrossSubnet)},
			want:  map[IPFamily]string{IPv6: "vxlan-v6.calico"},
		},
		{
			name:  "IPIP on IPv4, unencapsulated IPv6",
			pools: []v3.IPPool{testPool("v4", "192.168.0.0/16", ipip), testPool("v6", "fd00:10:244::/64")},
			want:  map[IPFamily]string{IPv4: "tunl0"},
		},
		{
			name:  "no encapsulation",
			pools: []v3.IPPool{testPool("v4", "192.168.0.0/16")},
			want:  map[IPFamily]string{},
		},
		{
			name:  "a disabled pool listed first doesn't pick the device",
			pools: []v3.IPPool{testPool("old", "10.0.0.0/16", ipip, disabled), testPool("v4", "192.168.0.0/16", vxlan)},
			want:  map[IPFamily]string{IPv4: "vxlan.calico"},
		},
		{
			name:  "mixed encapsulation keeps the first pool's device",
			pools: []v3.IPPool{testPool("a", "192.168.0.0/16", ipip), testPool("b", "10.10.0.0/16", vxlan)},
			want:  map[IPFamily]string{IPv4: "tunl0"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gomega.NewWithT(t)
			g.Expect(encapDevices(tc.pools)).To(gomega.Equal(tc.want))
		})
	}
}
