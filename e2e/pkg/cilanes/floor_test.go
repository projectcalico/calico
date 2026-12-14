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
	"errors"
	"os"
	"testing"

	. "github.com/onsi/gomega"
)

// otherSpec is a second spec the fixture lane can run, so losing one leaves
// the lane non-empty.
const otherSpec = "[sig-calico] BGP route reflectors should reflect"

// twoSpecInputs is passingInputs for a lane running two specs with a floor of
// two.
func twoSpecInputs(t *testing.T) CheckInputs {
	inputs := passingInputs(t)
	inputs.Audits[fixtureSet] = Audit{Runs: []string{bgpSpec, otherSpec}}
	inputs.Floors = map[string]int{fixtureSet: 2}
	return inputs
}

func TestPreQuarantineCountAddsOnlyQuarantinedDrops(t *testing.T) {
	RegisterTestingT(t)

	// A quarantined spec counts, since lifting the quarantine would run it.
	// Specs dropped for anything else, such as a missing capability, do not.
	a := Audit{
		Runs: []string{bgpSpec},
		Drops: []Drop{
			{Spec: otherSpec, Reason: "quarantine: CORE-1"},
			{Spec: "[sig-calico] needs BGP", Reason: "Requires:BGP not provided"},
			{Spec: "[sig-calico] upstream gap", Reason: "upstream: EKS"},
		},
	}
	Expect(PreQuarantineCount(a)).To(Equal(2))
}

func TestRaiseFloors(t *testing.T) {
	RegisterTestingT(t)

	audits := map[string]Audit{
		"grew":        {Runs: []string{"a", "b", "c"}},
		"shrank":      {Runs: []string{"a"}},
		"quarantined": {Runs: []string{"a"}, Drops: []Drop{{Spec: "b", Reason: "quarantine: CORE-1"}}},
		"new":         {Runs: []string{"a", "b"}},
	}
	committedFloors := map[string]int{
		"grew":        2,
		"shrank":      4,
		"quarantined": 2,
		"removed":     9,
	}

	// A floor rises with its lane, and never falls with it. A new lane starts
	// at its count, and a lane that is gone leaves the file.
	Expect(RaiseFloors(committedFloors, audits)).To(Equal(map[string]int{
		"grew":        3,
		"shrank":      4,
		"quarantined": 2,
		"new":         2,
	}))
}

func TestRaiseFloorsKeepsAFloorLoweredByHand(t *testing.T) {
	RegisterTestingT(t)

	// The lane shrank from 4 to 2 and a reviewer-visible edit lowered its floor
	// to 2. Regenerating leaves that alone rather than restoring 4.
	audits := map[string]Audit{"lane": {Runs: []string{"a", "b"}}}
	Expect(RaiseFloors(map[string]int{"lane": 2}, audits)).To(Equal(map[string]int{"lane": 2}))
}

func TestFloorsRoundTripAndAreDeterministic(t *testing.T) {
	RegisterTestingT(t)

	dir := t.TempDir()
	written := map[string]int{
		"cron/b/two": 2,
		"cron/a/one": 7,
	}
	Expect(WriteFloors(dir, written)).To(Succeed())
	first, err := os.ReadFile(dir + "/" + floorsFile)
	Expect(err).NotTo(HaveOccurred())

	// Reading back what was written gives the same floors, and writing them
	// again gives the same bytes, so check-test-set sees no drift.
	read, err := ReadFloors(dir)
	Expect(err).NotTo(HaveOccurred())
	Expect(read).To(Equal(written))
	Expect(WriteFloors(dir, read)).To(Succeed())
	second, err := os.ReadFile(dir + "/" + floorsFile)
	Expect(err).NotTo(HaveOccurred())
	Expect(second).To(Equal(first))
}

func TestReadFloorsReportsAMissingFileAndABadLine(t *testing.T) {
	RegisterTestingT(t)

	dir := t.TempDir()
	_, err := ReadFloors(dir)
	Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())

	Expect(os.WriteFile(dir+"/"+floorsFile, []byte("cron/a/one | many\n"), 0o644)).To(Succeed())
	_, err = ReadFloors(dir)
	Expect(err).To(MatchError(ContainSubstring("no valid floor")))
}

func TestCheckLanesPassesAtTheFloor(t *testing.T) {
	RegisterTestingT(t)

	// The control for the tests below: the lane's count equals its floor.
	Expect(checkProblems(twoSpecInputs(t))).To(BeEmpty())
}

func TestCheckLanesFailsBelowTheFloorUntilItIsLowered(t *testing.T) {
	RegisterTestingT(t)

	// Removing a provides: entry drops a spec for a missing capability, so
	// the lane runs one spec where its floor says two.
	inputs := twoSpecInputs(t)
	inputs.Audits[fixtureSet] = Audit{
		Runs:  []string{bgpSpec},
		Drops: []Drop{{Spec: otherSpec, Reason: "Requires:BGP not provided"}},
	}
	problems := checkProblems(inputs)
	Expect(problems).To(HaveLen(1))
	Expect(problems[0].Check).To(Equal(ruleFloor))
	Expect(problems[0].Lanes).To(Equal([]string{fixtureSet}))
	Expect(problems[0].Detail).To(ContainSubstring("would run 1 specs"))
	Expect(problems[0].Detail).To(ContainSubstring("floor of 2"))

	// Lowering the floor by hand accepts the smaller lane.
	inputs.Floors[fixtureSet] = 1
	Expect(checkProblems(inputs)).To(BeEmpty())
}

func TestCheckLanesIgnoresAQuarantineAddedWithoutTouchingTheFloor(t *testing.T) {
	RegisterTestingT(t)

	// The spec moves from the run list to a quarantine drop, so the lane runs
	// one spec but would run two without the quarantine. The floor of two
	// holds with no edit.
	inputs := twoSpecInputs(t)
	writeConfig(t, inputs.RepoRoot, "quarantine/core-1-reflect.yaml", "kind: quarantine\nexclude:\n  namePatterns:\n"+
		"    - pattern: 'route.reflectors'\n      reason: flaky\n")
	inputs.Audits[fixtureSet] = Audit{
		Runs:  []string{bgpSpec},
		Drops: []Drop{{Spec: otherSpec, Reason: "quarantine: CORE-1"}},
	}
	Expect(checkProblems(inputs)).To(BeEmpty())
}
