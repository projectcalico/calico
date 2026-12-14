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
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// floorsFile is the committed file, beside index.txt, holding each lane's
// count floor.
const floorsFile = "floors.txt"

// floorSeparator splits a set name from its floor on a floors.txt line.
const floorSeparator = " | "

// ruleFloor names the count floor rule, which starts each problem it reports.
const ruleFloor = "count floor"

// PreQuarantineCount is the number of specs the lane would run with no
// quarantine: the specs it runs plus those dropped only for a quarantine. A
// spec missing a capability reports that reason before any quarantine, so
// quarantined drops never overlap a capability gap.
func PreQuarantineCount(a Audit) int {
	return len(a.Runs) + a.QuarantineCount()
}

// ReadFloors reads the committed floors, keyed by set name. A missing file
// wraps os.ErrNotExist so gen-test-set can start one from nothing.
func ReadFloors(dir string) (map[string]int, error) {
	lines, err := readLines(filepath.Join(dir, floorsFile))
	if err != nil {
		return nil, fmt.Errorf("floors: %w; run 'make -C e2e gen-test-set'", err)
	}

	floorBySet := make(map[string]int, len(lines))
	for _, line := range lines {
		// Skip the header comments.
		if strings.HasPrefix(line, "#") {
			continue
		}
		name, num, ok := strings.Cut(line, floorSeparator)
		if !ok {
			return nil, fmt.Errorf("floors: line %q is not 'set | floor'", line)
		}
		floor, err := strconv.Atoi(strings.TrimSpace(num))
		if err != nil || floor < 0 {
			return nil, fmt.Errorf("floors: line %q has no valid floor", line)
		}
		floorBySet[name] = floor
	}
	return floorBySet, nil
}

// RaiseFloors returns the floors for the current sets. Each is the larger of
// the lane's committed floor and its pre-quarantine count, so a floor only
// goes up here; lowering one is a hand edit. A lane with no committed floor
// starts at its count, and a lane that is gone drops out.
func RaiseFloors(committed map[string]int, audits map[string]Audit) map[string]int {
	raised := make(map[string]int, len(audits))
	for name, a := range audits {
		raised[name] = max(committed[name], PreQuarantineCount(a))
	}
	return raised
}

// WriteFloors writes the floors file, sorted by set name so generation is
// deterministic.
func WriteFloors(dir string, floors map[string]int) error {
	var b strings.Builder
	b.WriteString("# Each lane's minimum spec count, taken before quarantine. `make gen-test-set` raises a floor\n")
	b.WriteString("# when the lane grows and never lowers one. Lower a floor by hand, in a PR that shrinks the lane.\n")
	b.WriteString("# set" + floorSeparator + "floor\n")
	for _, name := range slices.Sorted(maps.Keys(floors)) {
		fmt.Fprintf(&b, "%s%s%d\n", name, floorSeparator, floors[name])
	}
	return os.WriteFile(filepath.Join(dir, floorsFile), []byte(b.String()), 0o644)
}

// checkFloors reports every lane whose pre-quarantine count has fallen below
// its committed floor. A lane with no floor is skipped, since check-test-set
// already fails until gen-test-set records one.
func checkFloors(audits map[string]Audit, floors map[string]int, found problemSet) {
	for name, a := range audits {
		// A lane missing from the floors file has nothing to check against yet.
		floor, ok := floors[name]
		if !ok {
			continue
		}

		// Below the floor means the lane lost specs for a reason other than a
		// quarantine, such as a deleted provides: entry.
		if count := PreQuarantineCount(a); count < floor {
			found.add(ruleFloor, fmt.Sprintf("the lane would run %d specs before quarantine, below its floor of %d; restore what it lost, or lower the floor in e2e/testsets/%s if the lane shrank on purpose", count, floor, floorsFile), name)
		}
	}
}
