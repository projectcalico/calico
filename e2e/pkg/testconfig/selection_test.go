// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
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

package testconfig

import (
	"strings"
	"testing"

	"github.com/onsi/ginkgo/v2/types"
)

var (
	// networkPolicySuite is the suite the selection tests run, two include
	// expressions OR'd together.
	networkPolicySuite = configFile{path: "suite/policy.yaml", content: `
kind: suite
include:
  - sig-calico && (Covers:NetworkPolicy || Covers:TieredRBAC)
  - Conformance && sig-network
`}

	// slowPolicy is the CI-wide exclusion of Slow specs.
	slowPolicy = configFile{path: "ci-base.yaml", content: `
kind: policy
exclude:
  labels:
    - label: Slow
      reason: "too slow for CI"
`}

	// calicoCNICluster declares the capabilities of a Calico CNI cluster.
	calicoCNICluster = configFile{path: "cluster/cni/calico.yaml", content: `
kind: cluster
provides:
  - CalicoCNI
  - CalicoIPAM
`}

	// bgpCluster adds BGP on top of a cluster that has the Calico CNI.
	bgpCluster = configFile{path: "cluster/routing/bgp.yaml", content: `
kind: cluster
needs:
  - cni/calico.yaml
provides:
  - BGP
`}

	// noCapabilitiesCluster declares a cluster with no capabilities at all.
	noCapabilitiesCluster = configFile{path: "cluster/cni/none.yaml", content: `
kind: cluster
provides: []
`}

	// eksCluster is an EKS platform: it provides AWS and skips specs EKS cannot run.
	eksCluster = configFile{path: "cluster/platform/eks.yaml", content: `
kind: cluster
provides:
  - AWS
upstream:
  - group: "EKS control plane cannot reach the pod network"
    patterns:
      - 'DNS.for.services'
`}

	// hostEndpointQuarantine drops a spec under a ticket and a date.
	hostEndpointQuarantine = configFile{path: "quarantine/core-13670.yaml", content: `
kind: quarantine
exclude:
  namePatterns:
    - group: "Pods never reach Running on the host-endpoint lane"
      ticket: https://tigera.atlassian.net/browse/CORE-13670
      quarantined: 2026-09-18
      patterns:
        - 'should.allow.traffic.to.a.host.endpoint'
`}
)

// selectionCase is a spec's labels and whether the lane should run it.
type selectionCase struct {
	labels []string
	runs   bool
}

// A spec runs only when the lane provides every capability it requires,
// whichever fragment provides each one.
func TestProvidesSelectsBySubset(t *testing.T) {
	cfg := mustLoadFiles(t, networkPolicySuite, slowPolicy, calicoCNICluster, bgpCluster)

	checkSelection(t, cfg, []selectionCase{
		{labels: []string{"sig-calico", "Covers:NetworkPolicy"}, runs: true},
		{labels: []string{"sig-calico", "Covers:NetworkPolicy", "Requires:BGP"}, runs: true},
		{labels: []string{"sig-calico", "Covers:TieredRBAC", "Requires:BGP", "Requires:CalicoIPAM"}, runs: true},
		{labels: []string{"Conformance", "sig-network"}, runs: true},
		{labels: []string{"sig-calico", "Covers:NetworkPolicy", "Requires:Operator"}, runs: false},
		{labels: []string{"sig-calico", "Covers:NetworkPolicy", "Requires:BGP", "Requires:Operator"}, runs: false},
		{labels: []string{"sig-calico", "Covers:NetworkPolicy", "Slow"}, runs: false},
		{labels: []string{"sig-calico", "Covers:Wireguard"}, runs: false},
	})
}

// Without provides anywhere, Requires: labels play no part in selection, so a
// lane that declares no cluster fragments selects every spec its suite reaches.
func TestNoProvidesIgnoresRequires(t *testing.T) {
	cfg := mustLoadFiles(t, networkPolicySuite, slowPolicy)
	if cfg.Provides != nil {
		t.Fatalf("Provides = %v, want nil when no config declares it", cfg.Provides)
	}

	checkSelection(t, cfg, []selectionCase{
		{labels: []string{"sig-calico", "Covers:NetworkPolicy", "Requires:Operator"}, runs: true},
	})
}

// An empty provides is a lane with no capabilities, not one that never said.
func TestEmptyProvidesDropsEverySpecWithRequirements(t *testing.T) {
	cfg := mustLoadFiles(t, networkPolicySuite, slowPolicy, noCapabilitiesCluster)

	checkSelection(t, cfg, []selectionCase{
		{labels: []string{"sig-calico", "Covers:NetworkPolicy"}, runs: true},
		{labels: []string{"sig-calico", "Covers:NetworkPolicy", "Requires:BGP"}, runs: false},
	})
}

// Upstream gaps are skipped by name, alongside the exclude name patterns, and
// needs is carried through the merge for the lane checks.
func TestUpstreamAndNeedsMerge(t *testing.T) {
	cfg := mustLoadFiles(t, eksCluster, bgpCluster, hostEndpointQuarantine)

	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}
	skip := flags.SkipString()
	for _, want := range []string{"DNS.for.services", "should.allow.traffic.to.a.host.endpoint"} {
		if !strings.Contains(skip, want) {
			t.Errorf("skip %q is missing %q", skip, want)
		}
	}
	if len(cfg.Needs) != 1 || cfg.Needs[0] != "cni/calico.yaml" {
		t.Errorf("Needs = %v, want [cni/calico.yaml]", cfg.Needs)
	}
	if got := cfg.Exclude.NamePatterns[0]; got.Ticket == "" || got.Quarantined != "2026-09-18" {
		t.Errorf("quarantine entry ticket=%q quarantined=%q, want both set", got.Ticket, got.Quarantined)
	}
}

// Each selection field rejects its bad value with an error naming the field,
// so a file failing for some other reason doesn't pass the test.
func TestSelectionFieldsRejectBadValues(t *testing.T) {
	checkKindCases(t, []kindCase{
		{
			path:    "cluster/cni/bad.yaml",
			content: "kind: cluster\nprovides:\n  - Calico-CNI\n",
			wantErr: "must be a capability name",
		},
		{
			path:    "cluster/cni/good.yaml",
			content: "kind: cluster\nprovides:\n  - CalicoCNI\n",
		},
		{
			path:    "quarantine/bad.yaml",
			content: "kind: quarantine\nexclude:\n  namePatterns:\n    - pattern: \"x\"\n      reason: \"broken\"\n      quarantined: 18/09/2026\n",
			wantErr: "is not YYYY-MM-DD",
		},
		{
			path:    "quarantine/good.yaml",
			content: "kind: quarantine\nexclude:\n  namePatterns:\n    - pattern: \"x\"\n      reason: \"broken\"\n      quarantined: 2026-09-18\n",
		},
		{
			path:    "cluster/platform/bad.yaml",
			content: "kind: cluster\nupstream:\n  - pattern: \"(\"\n    reason: \"bad regex\"\n",
			wantErr: "upstream[0]: invalid regex",
		},
		{
			path:    "cluster/routing/bad.yaml",
			content: "kind: cluster\nneeds:\n  - \"\"\n",
			wantErr: "needs[0] is empty",
		},
	})
}

// checkSelection parses the config's label filter with Ginkgo's own parser
// and checks which label sets it keeps.
func checkSelection(t *testing.T, cfg *Config, cases []selectionCase) {
	t.Helper()
	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}
	filter, err := types.ParseLabelFilter(flags.LabelFilter)
	if err != nil {
		t.Fatalf("Ginkgo rejected label filter %q: %v", flags.LabelFilter, err)
	}
	for _, c := range cases {
		if got := filter(c.labels); got != c.runs {
			t.Errorf("filter %q on %v = %v, want %v", flags.LabelFilter, c.labels, got, c.runs)
		}
	}
}
