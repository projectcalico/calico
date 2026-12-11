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
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/testconfig"
)

// The names of the lane rules, which start each problem CheckLanes reports.
const (
	rulePaths      = "paths"
	ruleNeeds      = "needs"
	ruleProvides   = "provides"
	ruleUpstream   = "upstream"
	ruleEmptyLane  = "empty lane"
	ruleUnselected = "unselected spec"
)

// policyLabels are the labels that may keep a Calico spec off every lane.
// ci-base.yaml excludes Slow and Disruptive specs as CI policy, and only the
// upgrade phase selects the upgrade scenario specs.
var policyLabels = []string{"Slow", "Disruptive", testconfig.UpgradeSeedLabel, testconfig.UpgradeVerifyLabel}

// Problem is one way the lane files disagree with each other or with the specs
// the binary defines.
type Problem struct {
	// Check names the rule broken, such as "needs".
	Check string

	// Detail says what is wrong, naming the file or spec to fix.
	Detail string

	// Lanes names the sets of every lane the problem affects. It is empty when
	// the problem is in a file or spec no matter which lanes use it.
	Lanes []string
}

// String renders the problem as check-lanes prints it, with at most a few of
// the lanes it affects, since a broken fragment can affect dozens.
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
	// RepoRoot is the repository root the lane sources and configs sit under.
	RepoRoot string

	// Sets maps each set name to the lane it belongs to, as ResolveSets returns.
	Sets map[string]Lane

	// Audits holds each set's committed run and drop lists, keyed by set name,
	// as ReadAudits returns.
	Audits map[string]Audit

	// Specs is every spec the binary defines, as ListSpecs returns.
	Specs []DefinedSpec
}

// CheckLanes runs every lane check and returns the problems found, sorted by
// check then detail. Each check reads files only, so it runs at PR time: a
// lane that names a missing fragment, or a spec that runs on no lane, fails
// review rather than the next nightly.
func CheckLanes(in CheckInputs) ([]Problem, error) {
	root, err := filepath.Abs(in.RepoRoot)
	if err != nil {
		return nil, err
	}
	found := newProblemSet(root)
	tree, err := loadConfigTree(root, found)
	if err != nil {
		return nil, err
	}

	checkLaneConfigs(root, in.Sets, found)
	checkCapabilitiesDefined(tree, found)
	checkUpstreamPatterns(tree, in.Specs, found)
	checkLanesRunSpecs(in.Audits, found)
	checkSpecsRun(in.Specs, in.Audits, quarantinePatterns(tree), found)
	return found.sorted(), nil
}

// checkLaneConfigs checks that every config a lane names exists and loads, a
// kind its directory allows included, and that each one's needs are named in
// the same lane.
func checkLaneConfigs(root string, sets map[string]Lane, found *problemSet) {
	for name, lane := range sets {
		// The paths the lane names, relative to e2e/config as needs entries
		// are, and each config that loaded.
		named := map[string]bool{}
		var loaded []loadedConfig
		for _, entry := range lane.Configs() {
			// The entry must resolve to a path under e2e/config.
			rel, err := configPath(entry)
			if err != nil {
				found.add(rulePaths, err.Error(), name)
				continue
			}
			abs := filepath.Join(root, rel)

			// A file the lane names but the repo lacks is a broken reference.
			if _, err := os.Stat(abs); err != nil {
				found.add(rulePaths, rel+" does not exist", name)
				continue
			}

			// A file that exists counts as named even if it fails to load, so
			// its load error isn't reported a second time as an unmet need.
			named[strings.TrimPrefix(rel, configPrefix)] = true

			// A config that fails validation can't be checked further.
			cfg, err := testconfig.Load(abs)
			if err != nil {
				found.add(rulePaths, err.Error(), name)
				continue
			}
			loaded = append(loaded, loadedConfig{path: rel, cfg: cfg})
		}

		// A needs entry is relative to cluster/, the only directory that can
		// declare one.
		for _, c := range loaded {
			for _, need := range c.cfg.Needs {
				// The lane must name the fragment this config needs.
				if !named["cluster/"+need] {
					found.add(ruleNeeds, fmt.Sprintf("%s needs cluster/%s, which the lane does not name", c.path, need), name)
				}
			}
		}
	}
}

// loadedConfig is one config file under e2e/config, as loaded.
type loadedConfig struct {
	// path is the config's repo-relative path.
	path string

	cfg *testconfig.Config
}

// loadConfigTree loads every config under e2e/config, named by a lane or not,
// so a fragment no lane uses yet is still checked. A file that fails to load
// is a problem, and is left out of the result.
func loadConfigTree(root string, found *problemSet) ([]loadedConfig, error) {
	var tree []loadedConfig
	err := filepath.WalkDir(filepath.Join(root, configPrefix), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Only config files matter; skip directories and anything else.
		if d.IsDir() || filepath.Ext(path) != ".yaml" {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		// A file that fails to load is reported once, with no lane.
		cfg, err := testconfig.Load(path)
		if err != nil {
			found.add(rulePaths, err.Error(), "")
			return nil
		}
		tree = append(tree, loadedConfig{path: rel, cfg: cfg})
		return nil
	})
	return tree, err
}

// checkCapabilitiesDefined checks that every provides entry is a capability
// e2e/pkg/capability defines. A typo or a renamed capability otherwise makes
// the lane drop every spec requiring it, with no failure anywhere.
func checkCapabilitiesDefined(tree []loadedConfig, found *problemSet) {
	defined := map[string]bool{}
	for _, c := range capability.All {
		defined[string(c)] = true
	}
	for _, c := range tree {
		for _, p := range c.cfg.Provides {
			// A provided name that isn't a defined capability matches nothing.
			if !defined[p] {
				found.add(ruleProvides, fmt.Sprintf("%s provides %q, which e2e/pkg/capability does not define", c.path, p), "")
			}
		}
	}
}

// checkUpstreamPatterns checks that no upstream pattern matches a Calico spec. A
// Calico spec that can't run on a platform declares a Requires: label
// instead, which keeps it visible in every lane's drop list.
func checkUpstreamPatterns(tree []loadedConfig, specs []DefinedSpec, found *problemSet) {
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
func checkLanesRunSpecs(audits map[string]Audit, found *problemSet) {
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
func checkSpecsRun(specs []DefinedSpec, audits map[string]Audit, quarantines []*regexp.Regexp, found *problemSet) {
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

		// If any lane dropped the spec, give its reasons instead.
		if len(reasons[s.Text]) > 0 {
			why = "lanes drop it for: " + strings.Join(sortedKeys(reasons[s.Text]), "; ")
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

// problemSet collects problems, merging repeats of one problem on different
// lanes into a single entry naming them all.
type problemSet struct {
	// root is the absolute repository root, trimmed from loader errors so a
	// detail names a repo-relative path wherever check-lanes runs.
	root string

	byKey map[string]*Problem
}

// newProblemSet returns an empty set for problems under the repository root.
func newProblemSet(root string) *problemSet {
	return &problemSet{root: root, byKey: map[string]*Problem{}}
}

// add records one problem. A non-empty lane adds that lane to a problem
// already recorded with the same check and detail.
func (s *problemSet) add(check, detail, lane string) {
	detail = strings.ReplaceAll(detail, s.root+string(filepath.Separator), "")
	key := check + "\x00" + detail

	// The first time we see this problem, record it.
	p, ok := s.byKey[key]
	if !ok {
		p = &Problem{Check: check, Detail: detail}
		s.byKey[key] = p
	}

	// Add the lane unless it's already listed or the problem has no lane.
	if lane != "" && !slices.Contains(p.Lanes, lane) {
		p.Lanes = append(p.Lanes, lane)
	}
}

// sorted returns every problem, ordered by check then detail, with each one's
// lanes in order.
func (s *problemSet) sorted() []Problem {
	var out []Problem
	for _, p := range s.byKey {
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

// sortedKeys returns the keys of a set in order.
func sortedKeys(set map[string]bool) []string {
	return slices.Sorted(maps.Keys(set))
}
