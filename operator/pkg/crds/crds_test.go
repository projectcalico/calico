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

package crds

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"

	opv1 "github.com/projectcalico/calico/operator/api/v1"
)

// extendedVariant is a variant an extension serves, standing in for any variant but Calico.
const extendedVariant opv1.ProductVariant = "Extended"

// The real test here is simply calling these functions will result in a panic if any of the CRDs cannot be parsed

var _ = Describe("test crds pkg", func() {
	for _, v3 := range []bool{true, false} {
		It(fmt.Sprintf("can parse Calico CRDs (v3=%t)", v3), func() {
			Expect(func() { Expect(getCalicoCRDSource(v3)).ToNot(BeEmpty()) }).ToNot(Panic())
		})

		It(fmt.Sprintf("can get all CRDS used with Calico (v3=%t)", v3), func() {
			Expect(func() { Expect(GetCRDs(opv1.Calico, v3)).ToNot(BeEmpty()) }).ToNot(Panic())
		})

		It(fmt.Sprintf("includes K8s policy CRDs for Calico (v3=%t)", v3), func() {
			clear(crdCache)
			crds := GetCRDs(opv1.Calico, v3)
			crdNames := map[string]bool{}
			for _, crd := range crds {
				crdNames[crd.Name] = true
			}
			Expect(crdNames).To(HaveKey("clusternetworkpolicies.policy.networking.k8s.io"))
		})

		It(fmt.Sprintf("includes the CRDs a variant registers (v3=%t)", v3), func() {
			RegisterVariantCRDs(extendedVariant, func(bool) map[string][]byte {
				return map[string][]byte{"waf_0": []byte(wafPolicyCRD)}
			})
			DeferCleanup(func() {
				variantCRDs = map[opv1.ProductVariant][]CRDSource{}
				clear(crdCache)
			})

			crdNames := map[string]bool{}
			for _, crd := range GetCRDs(extendedVariant, v3) {
				crdNames[crd.Name] = true
			}
			Expect(crdNames).To(HaveKey("wafpolicies.applicationlayer.projectcalico.org"))
		})
	}

	It("installs the DatastoreMigration CRD for a v1 Calico install", func() {
		clear(crdCache)
		Expect(crdNamesFor(opv1.Calico, false)).To(HaveKey(datastoreMigrationCRDName))
	})

	It("leaves the DatastoreMigration CRD out once a v1 result is cached", func() {
		// Ask for v1 first, so a cache keyed only by variant would hand the v1 set to v3.
		clear(crdCache)
		Expect(crdNamesFor(opv1.Calico, false)).To(HaveKey(datastoreMigrationCRDName))
		Expect(crdNamesFor(opv1.Calico, true)).ToNot(HaveKey(datastoreMigrationCRDName))
	})

	It("installs the DatastoreMigration CRD in v1 mode for a variant with no CRDs of its own", func() {
		clear(crdCache)
		DeferCleanup(func() { clear(crdCache) })
		Expect(crdNamesFor(extendedVariant, false)).To(HaveKey(datastoreMigrationCRDName))
		Expect(crdNamesFor(extendedVariant, true)).ToNot(HaveKey(datastoreMigrationCRDName))
	})

	It("can parse the operator's own CRDs", func() {
		Expect(func() { Expect(getOperatorCRDSource(opv1.Calico)).ToNot(BeEmpty()) }).ToNot(Panic())
	})

	// A build serving another variant generates that variant's operator CRDs into
	// the same directory, so a Calico install has to be trimmed back to its own.
	It("gives a Calico install only the operator CRDs it ships", func() {
		files := fstest.MapFS{
			"operator.tigera.io_installations.yaml": {Data: []byte("kind: CustomResourceDefinition")},
			"operator.tigera.io_logstorages.yaml":   {Data: []byte("kind: CustomResourceDefinition")},
		}
		keep := func(name string) bool { return calicoOperatorCRDs[name] }

		docs := readCRDs(files, "test", keep)
		Expect(docs).To(HaveKey("operator.tigera.io_installations.yaml_0"))
		Expect(docs).NotTo(HaveKey("operator.tigera.io_logstorages.yaml_0"))
	})

	It("gives another variant every operator CRD its build generated", func() {
		files := fstest.MapFS{
			"operator.tigera.io_installations.yaml": {Data: []byte("kind: CustomResourceDefinition")},
			"operator.tigera.io_logstorages.yaml":   {Data: []byte("kind: CustomResourceDefinition")},
		}

		docs := readCRDs(files, "test", func(string) bool { return true })
		Expect(docs).To(HaveLen(2))
	})

	It("installs GatewayAPI CRD with Calico OSS", func() {
		Expect(getOperatorCRDSource(opv1.Calico)).To(HaveKey(ContainSubstring("gatewayapis")))
	})

	// manifests/generate.sh reads calico_operator_crds.txt and copies each file it
	// names, so a listed file that is not on disk breaks manifest generation.
	It("has every operator CRD calico_operator_crds.txt lists", func() {
		entries, err := os.ReadDir("operator")
		Expect(err).NotTo(HaveOccurred())
		onDisk := map[string]bool{}
		for _, e := range entries {
			onDisk[e.Name()] = true
		}

		for name := range calicoOperatorCRDs {
			Expect(onDisk).To(HaveKey(name))
		}
	})

	// A Helm install takes the operator CRDs from the CRD charts, which link them in
	// from this package.
	for _, chart := range []string{"crd.projectcalico.org.v1", "projectcalico.org.v3"} {
		It(fmt.Sprintf("ships every listed operator CRD in the %s chart", chart), func() {
			for name := range calicoOperatorCRDs {
				_, err := os.Stat(filepath.Join("../../../charts", chart, "templates", name))
				Expect(err).NotTo(HaveOccurred())
			}
		})
	}

	// A v1-mode cluster whose CRDs come from this chart, rather than the operator, can only
	// move to v3 CRDs if the chart installs the CRD the migration runs through.
	It("ships the DatastoreMigration CRD in the crd.projectcalico.org.v1 chart", func() {
		const file = "migration.projectcalico.org_datastoremigrations.yaml"
		want, err := os.ReadFile(filepath.Join("../../../kube-controllers/pkg/apis/migration/v1/crd", file))
		Expect(err).NotTo(HaveOccurred())

		chart, err := os.ReadFile(filepath.Join("../../../charts/crd.projectcalico.org.v1/templates", file))
		Expect(err).NotTo(HaveOccurred())
		Expect(chart).To(Equal(want))
	})

	// The operator updates each CRD it installs on every reconcile, and its ClusterRole
	// grants update by name, so a CRD missing from that list degrades the install.
	for _, v3 := range []bool{true, false} {
		It(fmt.Sprintf("lets the operator update every CRD it installs (v3=%t)", v3), func() {
			updatable := operatorUpdatableCRDs("../../../manifests/tigera-operator.yaml")

			clear(crdCache)
			for _, crd := range GetCRDs(opv1.Calico, v3) {
				Expect(updatable).To(HaveKey(crd.Name))
			}
		})
	}

	It("installs exactly those on Calico, whatever else the build generated", func() {
		installed := map[string]bool{}
		for key := range getOperatorCRDSource(opv1.Calico) {
			// readCRDs keys each YAML document as "<file>_<index>".
			installed[key[:strings.LastIndex(key, "_")]] = true
		}
		Expect(installed).To(Equal(calicoOperatorCRDs))
	})
})

// operatorUpdatableCRDs returns the CRD names the tigera-operator ClusterRole in the
// given manifest lets the operator update.
func operatorUpdatableCRDs(manifest string) map[string]bool {
	raw, err := os.ReadFile(manifest)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())

	names := map[string]bool{}
	for _, doc := range strings.Split(string(raw), "\n---") {
		// Only the operator's own ClusterRole matters; skip every other document.
		var role rbacv1.ClusterRole
		if err := yaml.Unmarshal([]byte(doc), &role); err != nil || role.Kind != "ClusterRole" || role.Name != "tigera-operator" {
			continue
		}
		for _, rule := range role.Rules {
			if slices.Contains(rule.APIGroups, "apiextensions.k8s.io") &&
				slices.Contains(rule.Resources, "customresourcedefinitions") &&
				slices.Contains(rule.Verbs, "update") {
				for _, n := range rule.ResourceNames {
					names[n] = true
				}
			}
		}
	}
	ExpectWithOffset(1, names).NotTo(BeEmpty(), "no CRD update rules found in %s", manifest)
	return names
}

const wafPolicyCRD = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: wafpolicies.applicationlayer.projectcalico.org
spec:
  group: applicationlayer.projectcalico.org
  names:
    kind: WAFPolicy
    listKind: WAFPolicyList
    plural: wafpolicies
    singular: wafpolicy
  scope: Namespaced
  versions:
    - name: v3
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
`

// datastoreMigrationCRDName is the CRD a v1-mode operator installs so it can migrate to v3.
const datastoreMigrationCRDName = "datastoremigrations.migration.projectcalico.org"

// crdNamesFor returns the names of the CRDs GetCRDs gives the variant in the given mode.
func crdNamesFor(variant opv1.ProductVariant, v3 bool) map[string]bool {
	names := map[string]bool{}
	for _, crd := range GetCRDs(variant, v3) {
		names[crd.Name] = true
	}
	return names
}
