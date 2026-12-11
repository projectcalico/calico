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

package cilanes

import (
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/e2e/pkg/testconfig"
)

// The specs the fixture repo defines: one Calico spec its lane runs, and one
// upstream spec its platform skips.
const (
	bgpSpec      = "[sig-calico] BGP peers should peer"
	upstreamSpec = "[sig-network] DNS for services should resolve"
	fixtureSet   = "cron/a/one"
)

// fixtureConfigs is the config tree of a repo whose one lane passes every
// check. Each test breaks one thing in it.
var fixtureConfigs = map[string]string{
	"suite/bgp.yaml":           "kind: suite\ninclude:\n  - Covers:BGPPeer\n",
	"cluster/cni/calico.yaml":  "kind: cluster\nprovides:\n  - CalicoCNI\n",
	"cluster/routing/bgp.yaml": "kind: cluster\nneeds:\n  - cni/calico.yaml\nprovides:\n  - BGP\n",
	"cluster/platform/eks.yaml": "kind: cluster\nprovides: []\nupstream:\n" +
		"  - group: EKS control plane cannot reach the pod network\n    patterns:\n      - 'DNS.for.services'\n",
}

// fixtureLaneConfig is the E2E_TEST_CONFIG of the fixture lane.
const fixtureLaneConfig = "suite/bgp.yaml cluster/cni/calico.yaml cluster/routing/bgp.yaml cluster/platform/eks.yaml"

// passingInputs writes the fixture config tree under a fresh repo root, and
// returns check inputs for its one lane that pass every check.
func passingInputs(t *testing.T) CheckInputs {
	root := t.TempDir()
	for rel, body := range fixtureConfigs {
		writeConfig(t, root, rel, body)
	}
	return CheckInputs{
		RepoRoot: root,
		Sets:     map[string]Lane{fixtureSet: {Source: ".argoci/cron/a.yaml", Name: "one", Config: fixtureLaneConfig, TestType: "k8s-e2e"}},
		Audits:   map[string]Audit{fixtureSet: {Runs: []string{bgpSpec}}},
		Specs: []DefinedSpec{
			calicoSpec(bgpSpec),
			{Spec: testconfig.Spec{Suite: "Kubernetes e2e suite", Text: upstreamSpec}, File: "/go/k8s.io/kubernetes/test/e2e/network/dns.go"},
		},
	}
}

// writeConfig writes one config file under the repo root's e2e/config.
func writeConfig(t *testing.T, root, rel, body string) {
	path := filepath.Join(root, configPrefix, rel)
	Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
	Expect(os.WriteFile(path, []byte(body), 0o644)).To(Succeed())
}

// calicoSpec is a spec written under e2e/pkg/tests, carrying the given labels.
func calicoSpec(text string, labels ...string) DefinedSpec {
	return DefinedSpec{
		Spec: testconfig.Spec{Suite: "Kubernetes e2e suite", Text: text, Labels: labels},
		File: "/go/src/github.com/projectcalico/calico/e2e/pkg/tests/bgp/peers.go",
	}
}

// checkProblems runs the checks and returns the problems they found.
func checkProblems(in CheckInputs) []Problem {
	problems, err := CheckLanes(in)
	Expect(err).NotTo(HaveOccurred())
	return problems
}

func TestCheckLanesPassesAConsistentRepo(t *testing.T) {
	RegisterTestingT(t)

	// Every other test breaks one thing in this repo, so this is the control
	// showing that what they break is what fails.
	Expect(checkProblems(passingInputs(t))).To(BeEmpty())
}

func TestCheckLanesFindsAMissingConfig(t *testing.T) {
	RegisterTestingT(t)

	inputs := passingInputs(t)
	lane := inputs.Sets[fixtureSet]
	lane.Config += " cluster/dataplane/bpf.yaml"
	inputs.Sets[fixtureSet] = lane

	Expect(checkProblems(inputs)).To(ConsistOf(Problem{
		Check:  rulePaths,
		Detail: "e2e/config/cluster/dataplane/bpf.yaml does not exist",
		Lanes:  []string{fixtureSet},
	}))
}

func TestCheckLanesFindsAKindTheDirectoryForbids(t *testing.T) {
	RegisterTestingT(t)

	// A suite file under cluster/ fails to load. The file walk and the lane
	// find the same error, reported once naming the lane, and not again as an
	// unmet need of routing/bgp.yaml.
	inputs := passingInputs(t)
	writeConfig(t, inputs.RepoRoot, "cluster/cni/calico.yaml", "kind: suite\ninclude:\n  - Covers:BGPPeer\n")

	problems := checkProblems(inputs)
	Expect(problems).To(HaveLen(1))
	Expect(problems[0].Check).To(Equal(rulePaths))
	Expect(problems[0].Detail).To(HavePrefix("e2e/config/cluster/cni/calico.yaml"))
	Expect(problems[0].Lanes).To(Equal([]string{fixtureSet}))
}

func TestCheckLanesFindsAnUnmetNeed(t *testing.T) {
	RegisterTestingT(t)

	inputs := passingInputs(t)
	lane := inputs.Sets[fixtureSet]
	lane.Config = "suite/bgp.yaml cluster/routing/bgp.yaml cluster/platform/eks.yaml"
	inputs.Sets[fixtureSet] = lane

	Expect(checkProblems(inputs)).To(ConsistOf(Problem{
		Check:  ruleNeeds,
		Detail: "e2e/config/cluster/routing/bgp.yaml needs cluster/cni/calico.yaml, which the lane does not name",
		Lanes:  []string{fixtureSet},
	}))
}

func TestCheckLanesFindsAnUndefinedCapability(t *testing.T) {
	RegisterTestingT(t)

	// The fragment is checked although no lane names it.
	inputs := passingInputs(t)
	writeConfig(t, inputs.RepoRoot, "cluster/routing/bgp-mesh.yaml", "kind: cluster\nprovides:\n  - BGPMeshh\n")

	Expect(checkProblems(inputs)).To(ConsistOf(Problem{
		Check:  ruleProvides,
		Detail: `e2e/config/cluster/routing/bgp-mesh.yaml provides "BGPMeshh", which e2e/pkg/capability does not define`,
	}))
}

func TestCheckLanesFindsAnUpstreamPatternHidingACalicoSpec(t *testing.T) {
	RegisterTestingT(t)

	// The fixture's pattern matches only the upstream spec; this one also
	// matches the Calico spec.
	inputs := passingInputs(t)
	writeConfig(t, inputs.RepoRoot, "cluster/platform/eks.yaml", "kind: cluster\nprovides: []\nupstream:\n"+
		"  - group: too broad\n    patterns:\n      - 'should'\n")

	Expect(checkProblems(inputs)).To(ConsistOf(Problem{
		Check:  ruleUpstream,
		Detail: `e2e/config/cluster/platform/eks.yaml: pattern "should" matches Calico spec "` + bgpSpec + `"; give the spec a Requires: label instead`,
	}))
}

func TestCheckLanesFindsALaneRunningNothing(t *testing.T) {
	RegisterTestingT(t)

	// The lane's suite still selects the spec, so the drop list explains it,
	// and the quarantine accounts for the spec itself.
	inputs := passingInputs(t)
	writeConfig(t, inputs.RepoRoot, "quarantine/core-1-bgp-peers.yaml", "kind: quarantine\nexclude:\n  namePatterns:\n"+
		"    - pattern: 'BGP.peers.should.peer'\n      reason: fails on every lane\n")
	inputs.Audits[fixtureSet] = Audit{Drops: []Drop{{Spec: bgpSpec, Reason: "quarantine: CORE-1"}}}

	Expect(checkProblems(inputs)).To(ConsistOf(Problem{
		Check:  ruleEmptyLane,
		Detail: "the lane runs no spec; cilanes explain names what it drops",
		Lanes:  []string{fixtureSet},
	}))
}

func TestCheckLanesFindsASpecNoLaneRuns(t *testing.T) {
	RegisterTestingT(t)

	inputs := passingInputs(t)
	inputs.Specs = append(inputs.Specs, calicoSpec("[sig-calico] BGP route reflectors should reflect"))
	inputs.Audits[fixtureSet] = Audit{
		Runs:  []string{bgpSpec},
		Drops: []Drop{{Spec: "[sig-calico] BGP route reflectors should reflect", Reason: "Requires:ExternalNode not provided"}},
	}

	Expect(checkProblems(inputs)).To(ConsistOf(Problem{
		Check: ruleUnselected,
		Detail: `"[sig-calico] BGP route reflectors should reflect" runs on no lane, since lanes drop it for: ` +
			`Requires:ExternalNode not provided. Provide what it requires on a lane, or quarantine it`,
	}))
}

func TestCheckLanesFindsASpecNoSuiteSelects(t *testing.T) {
	RegisterTestingT(t)

	inputs := passingInputs(t)
	inputs.Specs = append(inputs.Specs, calicoSpec("[sig-calico] IPAM should allocate"))

	Expect(checkProblems(inputs)).To(ConsistOf(Problem{
		Check:  ruleUnselected,
		Detail: `"[sig-calico] IPAM should allocate" runs on no lane, since no suite selects it. Provide what it requires on a lane, or quarantine it`,
	}))
}

func TestCheckLanesAcceptsASpecOffEveryLaneForAReason(t *testing.T) {
	RegisterTestingT(t)

	// Each of these specs runs on no lane, which the two tests above show is a
	// problem for a spec with no reason to be off them.
	inputs := passingInputs(t)
	inputs.Specs = append(inputs.Specs,
		calicoSpec("[sig-calico] quarantined spec"),
		calicoSpec("[sig-calico] disruptive spec", "Disruptive"),
		calicoSpec("[sig-calico] slow spec", "Slow"),
		calicoSpec("[sig-calico] upgrade seed spec", testconfig.UpgradeSeedLabel),
		DefinedSpec{Spec: testconfig.Spec{Text: "[sig-storage] upstream spec"}, File: "/go/k8s.io/kubernetes/test/e2e/storage/a.go"},
	)

	// The quarantine counts although no lane names its file, and although the
	// spec is also missing a capability, which a drop list reports first.
	writeConfig(t, inputs.RepoRoot, "quarantine/core-1-quarantined.yaml", "kind: quarantine\nexclude:\n  namePatterns:\n"+
		"    - pattern: 'quarantined.spec'\n      reason: fails on every lane\n")
	inputs.Audits[fixtureSet] = Audit{
		Runs:  []string{bgpSpec},
		Drops: []Drop{{Spec: "[sig-calico] quarantined spec", Reason: "Requires:ExternalNode not provided"}},
	}

	Expect(checkProblems(inputs)).To(BeEmpty())
}

func TestCheckLanesNeedsTheQuarantineToMatchTheSpec(t *testing.T) {
	RegisterTestingT(t)

	// A quarantine for some other spec leaves this one unaccounted for.
	inputs := passingInputs(t)
	inputs.Specs = append(inputs.Specs, calicoSpec("[sig-calico] quarantined spec"))
	writeConfig(t, inputs.RepoRoot, "quarantine/core-1-other.yaml", "kind: quarantine\nexclude:\n  namePatterns:\n"+
		"    - pattern: 'some.other.spec'\n      reason: fails on every lane\n")

	problems := checkProblems(inputs)
	Expect(problems).To(HaveLen(1))
	Expect(problems[0].Check).To(Equal(ruleUnselected))
}

func TestProblemStringShortensALongLaneList(t *testing.T) {
	RegisterTestingT(t)

	few := Problem{Check: "needs", Detail: "x", Lanes: []string{"a", "b"}}
	Expect(few.String()).To(Equal("needs: x (lanes: a, b)"))

	many := Problem{Check: "needs", Detail: "x", Lanes: []string{"a", "b", "c", "d", "e"}}
	Expect(many.String()).To(Equal("needs: x (lanes: a, b, c and 2 more)"))
}

func TestReadAuditsReadsWhatWriteRecorded(t *testing.T) {
	RegisterTestingT(t)

	lane := Lane{Source: ".argoci/cron/a.yaml", Name: "one", Config: "e2e/config/suite/bgp.yaml", TestType: "k8s-e2e"}
	written := map[string]Audit{fixtureSet: {
		Runs:  []string{"spec one", "spec three"},
		Drops: []Drop{{Spec: "spec two", Reason: "quarantine: CORE-1"}},
	}}
	dir := t.TempDir()
	Expect(Write(dir, []Lane{lane}, written)).To(Succeed())

	read, err := ReadAudits(dir, map[string]Lane{fixtureSet: lane})
	Expect(err).NotTo(HaveOccurred())
	Expect(read).To(Equal(written))

	// A set with no committed files hasn't been generated yet.
	_, err = ReadAudits(dir, map[string]Lane{"cron/a/two": lane})
	Expect(err).To(MatchError(ContainSubstring("make -C e2e gen-test-set")))
}
