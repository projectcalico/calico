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
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Load reads and validates one config file on its own. A file never pulls in
// another; a lane composes its selection by naming every file it needs, which
// LoadAll merges.
func Load(path string) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolving path %q: %w", path, err)
	}

	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("reading config %q: %w", absPath, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config %q: %w", absPath, err)
	}

	if err := validate(&cfg, absPath); err != nil {
		return nil, err
	}
	if err := validateKind(&cfg, data, absPath); err != nil {
		return nil, err
	}
	if err := validateResolved(&cfg, absPath); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadAll loads each config and merges them left to right, which is the only
// way configs combine. The merged result is validated again, because a rule
// such as "include sets both labels and name patterns" can be broken by two
// files that each pass alone.
func LoadAll(paths []string) (*Config, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no config paths given")
	}

	merged := &Config{}
	for _, p := range paths {
		cfg, err := Load(p)
		if err != nil {
			return nil, err
		}
		merged = merge(merged, cfg)
	}

	if err := validateResolved(merged, strings.Join(paths, " ")); err != nil {
		return nil, err
	}
	return merged, nil
}

// validateResolved checks a config, or several merged into one, for rules
// that span the include and exclude sections.
func validateResolved(cfg *Config, path string) error {
	// Ginkgo intersects the label filter with the focus regex, so a config
	// carrying both selects only specs matching both, never their union.
	if len(cfg.Include.Labels) > 0 && len(cfg.Include.NamePatterns) > 0 {
		return fmt.Errorf("%s: include sets both labels (%q) and namePatterns (%q): ginkgo ANDs the two, "+
			"selecting only specs matching both. Split them into separate configs",
			path, cfg.Include.Labels[0].Label, strings.Join(cfg.Include.NamePatterns[0].AllPatterns(), "|"))
	}
	return nil
}

// excludesLabel reports whether cfg excludes the label exactly.
func excludesLabel(cfg *Config, label string) bool {
	for _, e := range cfg.Exclude.Labels {
		if e.Label == label {
			return true
		}
	}
	return false
}

// merge appends child's includes, excludes and declarations to parent's,
// dropping repeats. A shared exclusion easily arrives from two files, and
// `!Slow && !Slow` in the generated label filter is the string an engineer reads
// when a lane selects the wrong specs. First occurrence wins, so the earliest
// reason is the one kept.
func merge(parent, child *Config) *Config {
	merged := &Config{
		Include: IncludeList{
			Labels:       make([]IncludeEntry, 0, len(parent.Include.Labels)+len(child.Include.Labels)),
			NamePatterns: make([]NamePatternEntry, 0, len(parent.Include.NamePatterns)+len(child.Include.NamePatterns)),
		},
		Exclude: Exclude{
			Labels:       make([]ExcludeLabel, 0, len(parent.Exclude.Labels)+len(child.Exclude.Labels)),
			NamePatterns: make([]NamePatternEntry, 0, len(parent.Exclude.NamePatterns)+len(child.Exclude.NamePatterns)),
		},
	}

	seenInclude := map[string]bool{}
	for _, src := range [][]IncludeEntry{parent.Include.Labels, child.Include.Labels} {
		for _, e := range src {
			if seenInclude[e.Label] {
				continue
			}
			seenInclude[e.Label] = true
			merged.Include.Labels = append(merged.Include.Labels, e)
		}
	}

	seenFocus := map[string]bool{}
	for _, src := range [][]NamePatternEntry{parent.Include.NamePatterns, child.Include.NamePatterns} {
		for _, e := range src {
			key := patternKey(e)
			if seenFocus[key] {
				continue
			}
			seenFocus[key] = true
			merged.Include.NamePatterns = append(merged.Include.NamePatterns, e)
		}
	}

	seenLabel := map[string]bool{}
	for _, src := range [][]ExcludeLabel{parent.Exclude.Labels, child.Exclude.Labels} {
		for _, e := range src {
			if seenLabel[e.Label] {
				continue
			}
			seenLabel[e.Label] = true
			merged.Exclude.Labels = append(merged.Exclude.Labels, e)
		}
	}

	seenPattern := map[string]bool{}
	for _, src := range [][]NamePatternEntry{parent.Exclude.NamePatterns, child.Exclude.NamePatterns} {
		for _, e := range src {
			key := patternKey(e)
			if seenPattern[key] {
				continue
			}
			seenPattern[key] = true
			merged.Exclude.NamePatterns = append(merged.Exclude.NamePatterns, e)
		}
	}

	seenUpstream := map[string]bool{}
	for _, src := range [][]NamePatternEntry{parent.Upstream, child.Upstream} {
		for _, e := range src {
			key := patternKey(e)
			if seenUpstream[key] {
				continue
			}
			seenUpstream[key] = true
			merged.Upstream = append(merged.Upstream, e)
		}
	}

	merged.Provides = union(parent.Provides, child.Provides)
	merged.Needs = union(parent.Needs, child.Needs)
	return merged
}

// union appends b's entries to a's, dropping repeats. It returns nil only when
// both are nil, so a list declared empty stays declared: an empty provides
// means the lane has no capabilities, not that it never said.
func union(a, b []string) []string {
	if a == nil && b == nil {
		return nil
	}
	out := make([]string, 0, len(a)+len(b))
	seen := map[string]bool{}
	for _, v := range append(append([]string(nil), a...), b...) {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func patternKey(e NamePatternEntry) string {
	return e.Group + "\x00" + e.Pattern + "\x00" + strings.Join(e.AllPatterns(), "\x00")
}

// validate checks the structural validity of a config file.
func validate(cfg *Config, path string) error {
	for i, entry := range cfg.Include.Labels {
		if entry.Label == "" {
			return fmt.Errorf("%s: include.labels[%d] must have a non-empty label expression", path, i)
		}
	}

	if err := validatePatterns(cfg.Include.NamePatterns, path, "include.namePatterns"); err != nil {
		return err
	}

	for i, entry := range cfg.Exclude.Labels {
		if entry.Label == "" {
			return fmt.Errorf("%s: exclude.labels[%d] must have a 'label' field", path, i)
		}
		if entry.Reason == "" {
			return fmt.Errorf("%s: exclude.labels[%d] (%q) must have a 'reason'", path, i, entry.Label)
		}
	}

	if err := validatePatterns(cfg.Exclude.NamePatterns, path, "exclude.namePatterns"); err != nil {
		return err
	}

	for i, c := range cfg.Provides {
		if !capabilityName.MatchString(c) {
			return fmt.Errorf("%s: provides[%d] (%q) must be a capability name of letters and digits only", path, i, c)
		}
	}

	for i, n := range cfg.Needs {
		if n == "" {
			return fmt.Errorf("%s: needs[%d] is empty", path, i)
		}
	}

	return validatePatterns(cfg.Upstream, path, "upstream")
}

// capabilityName is what a provides entry may be. It is compared with the
// Requires: labels specs carry, and Ginkgo rejects a label set value holding
// any of its operator characters.
var capabilityName = regexp.MustCompile(`^[A-Za-z0-9]+$`)

func validatePatterns(entries []NamePatternEntry, path, field string) error {
	for i, entry := range entries {
		if err := entry.Validate(); err != nil {
			return fmt.Errorf("%s: %s[%d]: %w", path, field, i, err)
		}
		for _, p := range entry.AllPatterns() {
			if _, err := regexp.Compile(p); err != nil {
				return fmt.Errorf("%s: %s[%d]: invalid regex %q: %w", path, field, i, p, err)
			}
		}
	}
	return nil
}
