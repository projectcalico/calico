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
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/projectcalico/calico/e2e/pkg/testconfig"
)

// The names of the lane rules, which start each problem CheckLanes reports.
const (
	ruleUpstream   = "upstream"
	ruleEmptyLane  = "empty lane"
	ruleUnselected = "unselected spec"
)

// policyLabels are the labels that may keep a Calico spec off every lane.
// ci-base.yaml excludes Slow and Disruptive specs as CI policy, and only the
// upgrade phase selects the upgrade scenario specs.
var policyLabels = []string{"Slow", "Disruptive", testconfig.UpgradeSeedLabel, testconfig.UpgradeVerifyLabel}

// Problem is one way the lane files disagree with the specs the binary
// defines.
type Problem struct {
	// Check names the rule broken, such as "unselected spec".
	Check string

	// Detail says what is wrong, naming the file or spec to fix.
	Detail string

	// Lanes names the sets of every lane the problem affects. It is empty when
	// the problem is in a file or spec no matter which lanes use it.
	Lanes []string
}

// String renders the problem as check-lanes prints it, with at most a few of
// the lanes it affects.
func (p Problem) String() string {
	s := p.Check + ": " + p.Detail
	if len(p.Lanes) == 0 {
		return s
	}
	const shown = 3
	if len(p.Lanes) <= shown {
		return s + " (lanes: " + strings.Join(p.Lanes, ", ") + ")"
	}
	return fmt.Sprintf("%s (lanes: %s and %d more)", s, strings.Join(p.Lanes[:shown], ", "), len(p.Lanes)-shown)
}

// CheckInputs is everything the lane checks read.
type CheckInputs struct {
	// RepoRoot is the repository root the configs sit under.
	RepoRoot string

	// Audits holds each set's committed run and drop lists, keyed by set name,
	// as ReadAudits returns.
	Audits map[string]Audit

	// Floors holds each set's committed count floor, as ReadFloors returns.
	Floors map[string]int

	// Specs is every spec the binary defines, as ListSpecs returns.
	Specs []DefinedSpec
}

// CheckLanes runs the lane checks that need the binary's spec list, and
// returns the problems found sorted by check then detail. The checks that
// read config files alone are unit tests in e2e/pkg/testconfig.
func CheckLanes(in CheckInputs) ([]Problem, error) {
	tree, err := loadConfigTree(in.RepoRoot)
	if err != nil {
		return nil, err
	}

	found := problemSet{}
	checkUpstreamPatterns(tree, in.Specs, found)
	checkLanesRunSpecs(in.Audits, found)
	checkFloors(in.Audits, in.Floors, found)
	checkSpecsRun(in.Specs, in.Audits, quarantinePatterns(tree), found)
	checkBareLabels(in.Specs, found)
	return found.sorted(), nil
}

// loadedConfig is one config file under e2e/config, as loaded.
type loadedConfig struct {
	// path is the config's repo-relative path.
	path string

	cfg *testconfig.Config
}

// loadConfigTree loads every config under e2e/config, named by a lane or not.
// A file that fails to load is an error; the repo config unit tests say why.
func loadConfigTree(repoRoot string) ([]loadedConfig, error) {
	var tree []loadedConfig
	err := filepath.WalkDir(filepath.Join(repoRoot, configPrefix), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Only config files matter; skip directories and anything else.
		if d.IsDir() || filepath.Ext(path) != ".yaml" {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		cfg, err := testconfig.Load(path)
		if err != nil {
			return err
		}
		tree = append(tree, loadedConfig{path: rel, cfg: cfg})
		return nil
	})
	return tree, err
}

// checkUpstreamPatterns checks that no upstream pattern matches a Calico spec.
// A Calico spec that can't run on a platform declares a Requires: label
// instead, which keeps it visible in every lane's drop list.
func checkUpstreamPatterns(tree []loadedConfig, specs []DefinedSpec, found problemSet) {
	for _, c := range tree {
		for _, entry := range c.cfg.Upstream {
			for _, pattern := range entry.AllPatterns() {
				// The loader already rejected a pattern that doesn't compile.
				re := regexp.MustCompile(pattern)
				for _, s := range specs {
					// Only Calico specs are protected from these patterns.
					if s.Calico() && re.MatchString(s.SkipText()) {
						found.add(ruleUpstream, fmt.Sprintf("%s: pattern %q matches Calico spec %q; give the spec a Requires: label instead", c.path, pattern, s.Text), "")
					}
				}
			}
		}
	}
}

// quarantinePatterns returns the patterns of every entry in the tree's
// quarantine files. A spec matching one is accounted for whichever lanes name
// the file, since a lane drops a spec for a missing capability before it ever
// reports the quarantine. Whether each entry names a ticket is a separate lint.
func quarantinePatterns(tree []loadedConfig) []*regexp.Regexp {
	var res []*regexp.Regexp
	for _, c := range tree {
		// Only quarantine files hold quarantine entries.
		if c.cfg.Kind != testconfig.KindQuarantine {
			continue
		}
		for _, entry := range c.cfg.Exclude.NamePatterns {
			for _, pattern := range entry.AllPatterns() {
				res = append(res, regexp.MustCompile(pattern))
			}
		}
	}
	return res
}

// checkLanesRunSpecs checks that every lane runs at least one spec. An empty
// lane spends a cluster on nothing, usually because it names a suite whose
// specs all need something the lane doesn't provide.
func checkLanesRunSpecs(audits map[string]Audit, found problemSet) {
	for name, a := range audits {
		// A lane with no specs in its run list does nothing.
		if len(a.Runs) == 0 {
			found.add(ruleEmptyLane, "the lane runs no spec; cilanes explain names what it drops", name)
		}
	}
}

// checkSpecsRun checks that every Calico spec runs on at least one lane, or is
// quarantined, or is kept off every lane by CI policy. Anything else is a spec
// CI never runs, such as one requiring a capability no lane provides.
func checkSpecsRun(specs []DefinedSpec, audits map[string]Audit, quarantines []*regexp.Regexp, found problemSet) {
	// Collect what every lane runs, and every reason any lane gives for
	// dropping each spec.
	runs := map[string]bool{}
	reasons := map[string]map[string]bool{}
	for _, a := range audits {
		for _, r := range a.Runs {
			runs[r] = true
		}
		for _, d := range a.Drops {
			// Start the reason set the first time a lane drops this spec.
			if reasons[d.Spec] == nil {
				reasons[d.Spec] = map[string]bool{}
			}
			reasons[d.Spec][d.Reason] = true
		}
	}

	for _, s := range specs {
		// Skip specs that need no attention: upstream ones, ones some lane runs,
		// and ones CI policy or quarantine keeps off every lane on purpose.
		if !s.Calico() || runs[s.Text] || keptOffByPolicy(s) || quarantined(s, quarantines) {
			continue
		}

		// Say why each lane that could have run it didn't, or that none tried.
		why := "no suite selects it"
		if len(reasons[s.Text]) > 0 {
			why = "lanes drop it for: " + strings.Join(slices.Sorted(maps.Keys(reasons[s.Text])), "; ")
		}
		found.add(ruleUnselected, fmt.Sprintf("%q runs on no lane, since %s. Provide what it requires on a lane, or quarantine it", s.Text, why), "")
	}
}

// keptOffByPolicy reports whether the spec carries a label CI policy may keep
// off every lane.
func keptOffByPolicy(s DefinedSpec) bool {
	return slices.ContainsFunc(policyLabels, func(l string) bool { return slices.Contains(s.Labels, l) })
}

// quarantined reports whether a quarantine entry matches the spec, the way
// --ginkgo.skip would.
func quarantined(s DefinedSpec, quarantines []*regexp.Regexp) bool {
	return slices.ContainsFunc(quarantines, func(re *regexp.Regexp) bool { return re.MatchString(s.SkipText()) })
}

// problemSet collects problems keyed by check and detail, merging repeats of
// one problem on different lanes into a single entry naming them all.
type problemSet map[string]*Problem

// add records one problem. A non-empty lane adds that lane to a problem
// already recorded with the same check and detail.
func (s problemSet) add(check, detail, lane string) {
	key := check + "\x00" + detail

	// The first time we see this problem, record it.
	p, ok := s[key]
	if !ok {
		p = &Problem{Check: check, Detail: detail}
		s[key] = p
	}

	// Add the lane unless it's already listed or the problem has no lane.
	if lane != "" && !slices.Contains(p.Lanes, lane) {
		p.Lanes = append(p.Lanes, lane)
	}
}

// sorted returns every problem, ordered by check then detail, with each one's
// lanes in order.
func (s problemSet) sorted() []Problem {
	var out []Problem
	for _, p := range s {
		sort.Strings(p.Lanes)
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		// Order by check first, then by detail within a check.
		if out[i].Check != out[j].Check {
			return out[i].Check < out[j].Check
		}
		return out[i].Detail < out[j].Detail
	})
	return out
}
