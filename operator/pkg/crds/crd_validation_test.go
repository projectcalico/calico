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

package crds

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	opv1 "github.com/projectcalico/calico/operator/api/v1"
)

var _ = Describe("CRD schema validation", Ordered, func() {
	var (
		testEnv *envtest.Environment
		c       client.Client
		ctx     context.Context
	)

	BeforeAll(func() {
		ctx = context.Background()

		_, thisFile, _, ok := runtime.Caller(0)
		Expect(ok).To(BeTrue())

		testEnv = &envtest.Environment{
			CRDDirectoryPaths:     []string{filepath.Join(filepath.Dir(thisFile), "operator")},
			ErrorIfCRDPathMissing: true,
		}
		cfg, err := testEnv.Start()
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = testEnv.Stop() })

		Expect(opv1.AddToScheme(scheme.Scheme)).To(Succeed())
		c, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
	})

	AfterEach(func() {
		istio := &opv1.Istio{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
		Expect(client.IgnoreNotFound(c.Delete(ctx, istio))).To(Succeed())
		goldmane := &opv1.Goldmane{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
		Expect(client.IgnoreNotFound(c.Delete(ctx, goldmane))).To(Succeed())
	})

	Describe("Istio", func() {
		create := func(spec opv1.IstioSpec) error {
			return c.Create(ctx, &opv1.Istio{ObjectMeta: metav1.ObjectMeta{Name: "default"}, Spec: spec})
		}
		expectValid := func(err error, valid bool) {
			if valid {
				ExpectWithOffset(1, err).NotTo(HaveOccurred())
			} else {
				ExpectWithOffset(1, apierrors.IsInvalid(err)).To(BeTrue(), "expected an Invalid error, got %v", err)
			}
		}

		DescribeTable("certificateAuthority is a union",
			func(ca *opv1.IstioCertificateAuthority, valid bool) {
				expectValid(create(opv1.IstioSpec{CertificateAuthority: ca}), valid)
			},
			Entry("accepts an empty union", &opv1.IstioCertificateAuthority{}, true),
			Entry("accepts operatorManaged",
				&opv1.IstioCertificateAuthority{OperatorManaged: &opv1.IstioOperatorManagedCA{}}, true),
			Entry("accepts secret",
				&opv1.IstioCertificateAuthority{Secret: &opv1.IstioCASecret{Name: "istio-mesh-ca"}}, true),
			Entry("rejects both members",
				&opv1.IstioCertificateAuthority{
					OperatorManaged: &opv1.IstioOperatorManagedCA{},
					Secret:          &opv1.IstioCASecret{Name: "istio-mesh-ca"},
				}, false),
			Entry("rejects an empty secret name",
				&opv1.IstioCertificateAuthority{Secret: &opv1.IstioCASecret{}}, false),
		)

		DescribeTable("trustAnchors.additional entries are a union",
			func(anchor opv1.IstioTrustAnchor, valid bool) {
				expectValid(create(opv1.IstioSpec{
					TrustAnchors: &opv1.IstioTrustAnchors{Additional: []opv1.IstioTrustAnchor{anchor}},
				}), valid)
			},
			Entry("accepts secret", opv1.IstioTrustAnchor{Secret: &opv1.IstioCASecret{Name: "partner-root"}}, true),
			Entry("accepts pem", opv1.IstioTrustAnchor{PEM: "-----BEGIN CERTIFICATE-----"}, true),
			Entry("rejects pem over 16384 bytes", opv1.IstioTrustAnchor{PEM: strings.Repeat("A", 16385)}, false),
			Entry("rejects an empty entry", opv1.IstioTrustAnchor{}, false),
			Entry("rejects both members",
				opv1.IstioTrustAnchor{
					Secret: &opv1.IstioCASecret{Name: "partner-root"},
					PEM:    "-----BEGIN CERTIFICATE-----",
				}, false),
		)

		DescribeTable("trustDomain is one or more DNS-1123 labels",
			func(domain string, valid bool) {
				expectValid(create(opv1.IstioSpec{TrustDomain: ptr.To(domain)}), valid)
			},
			Entry("accepts the Istio default", "cluster.local", true),
			Entry("accepts a single label", "mesh", true),
			Entry("accepts a fully qualified name", "mesh.example.com.", true),
			Entry("accepts mixed case", "Mesh.Example", true),
			Entry("accepts a 63 character label", strings.Repeat("a", 63)+".local", true),
			Entry("rejects an empty value", "", false),
			Entry("rejects an empty label", "mesh..local", false),
			Entry("rejects a leading dot", ".mesh.local", false),
			Entry("rejects a leading hyphen", "-mesh.local", false),
			Entry("rejects a trailing hyphen", "mesh-.local", false),
			Entry("rejects an underscore", "mesh_a.local", false),
			Entry("rejects a 64 character label", strings.Repeat("a", 64)+".local", false),
			Entry("rejects a value over 253 characters", strings.Repeat("a.", 127)+"a", false),
		)

		DescribeTable("trustDomain cannot change after creation",
			func(from, to *string, valid bool) {
				Expect(create(opv1.IstioSpec{TrustDomain: from})).To(Succeed())
				istio := &opv1.Istio{}
				Expect(c.Get(ctx, client.ObjectKey{Name: "default"}, istio)).To(Succeed())
				istio.Spec.TrustDomain = to
				expectValid(c.Update(ctx, istio), valid)
			},
			Entry("accepts the same value", ptr.To("mesh.example"), ptr.To("mesh.example"), true),
			Entry("accepts setting the default explicitly", nil, ptr.To("cluster.local"), true),
			Entry("accepts removing an explicit default", ptr.To("cluster.local"), nil, true),
			Entry("rejects a change", ptr.To("mesh.example"), ptr.To("other.example"), false),
			Entry("rejects setting a non-default value", nil, ptr.To("mesh.example"), false),
			Entry("rejects removing a non-default value", ptr.To("mesh.example"), nil, false),
		)

		It("accepts other spec changes when trustDomain is set", func() {
			Expect(create(opv1.IstioSpec{TrustDomain: ptr.To("mesh.example")})).To(Succeed())
			istio := &opv1.Istio{}
			Expect(c.Get(ctx, client.ObjectKey{Name: "default"}, istio)).To(Succeed())
			istio.Spec.WorkloadCertificateTTL = &metav1.Duration{Duration: time.Hour}
			Expect(c.Update(ctx, istio)).To(Succeed())
		})

		DescribeTable("workloadCertificateTTL is between 10m and 24h",
			func(ttl time.Duration, valid bool) {
				expectValid(create(opv1.IstioSpec{WorkloadCertificateTTL: &metav1.Duration{Duration: ttl}}), valid)
			},
			Entry("accepts the minimum", 10*time.Minute, true),
			Entry("accepts the maximum", 24*time.Hour, true),
			Entry("rejects less than the minimum", 10*time.Minute-time.Second, false),
			Entry("rejects more than the maximum", 24*time.Hour+time.Second, false),
		)
	})

	Describe("Goldmane", func() {
		DescribeTable("metricsPort is a TCP port or zero",
			func(port int32, valid bool) {
				err := c.Create(ctx, &opv1.Goldmane{
					ObjectMeta: metav1.ObjectMeta{Name: "default"},
					Spec:       opv1.GoldmaneSpec{MetricsPort: &port},
				})
				if valid {
					Expect(err).NotTo(HaveOccurred())
				} else {
					Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected an Invalid error, got %v", err)
				}
			},
			Entry("accepts zero, which disables metrics", int32(0), true),
			Entry("accepts the highest port", int32(65535), true),
			Entry("rejects a negative port", int32(-1), false),
			Entry("rejects a port above 65535", int32(70000), false),
		)
	})
})
