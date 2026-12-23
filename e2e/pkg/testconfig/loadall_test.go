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
	"path/filepath"
	"strings"
	"testing"
)

var (
	// networkingSuite selects the Calico specs.
	networkingSuite = configFile{path: "suite/networking.yaml", content: `
kind: suite
include:
  - sig-calico
`}

	// conformanceSuite selects the networking conformance specs.
	conformanceSuite = configFile{path: "suite/conformance.yaml", content: `
kind: suite
include:
  - Conformance && sig-network
`}

	// smokeSuite selects specs by name, which cannot share a lane with a suite
	// that selects by label.
	smokeSuite = configFile{path: "suite/smoke.yaml", content: `
kind: suite
include:
  namePatterns:
    - pattern: "should serve a basic endpoint from pods"
      reason: "smoke check"
`}

	// basePolicy is the CI-wide exclusion of Slow specs.
	basePolicy = configFile{path: "ci-base.yaml", content: `
kind: policy
exclude:
  labels:
    - label: Slow
      reason: "from the base policy"
`}

	// extraPolicy repeats the Slow exclusion and adds one of its own.
	extraPolicy = configFile{path: "policy-extra.yaml", content: `
kind: policy
exclude:
  labels:
    - label: Slow
      reason: "restated by a second file"
    - label: RequiresBGP
      reason: "no BGP"
`}

	// externalNodePolicy is a lane's own exclusion, named after the others.
	externalNodePolicy = configFile{path: "policy-lane.yaml", content: `
kind: policy
exclude:
  labels:
    - label: ExternalNode
      reason: "no external node"
`}

	// datapathQuarantine drops one spec by name.
	datapathQuarantine = configFile{path: "quarantine/datapath.yaml", content: `
kind: quarantine
exclude:
  namePatterns:
    - pattern: "DataPath"
      reason: "not a label"
`}

	// dnsQuarantine drops a group of specs by name.
	dnsQuarantine = configFile{path: "quarantine/eks-gaps.yaml", content: `
kind: quarantine
exclude:
  namePatterns:
    - group: "EKS gaps"
      patterns:
        - 'DNS.for.services'
`}
)

// orderCase is the files a lane names in one order and the label filter they
// must produce.
type orderCase struct {
	name  string
	files []configFile
	want  string
}

// repeatCase is the files a lane names in one order and the reason the repeated
// Slow exclusion must keep.
type repeatCase struct {
	name       string
	files      []configFile
	wantReason string
}

// Naming several configs selects the union of what each selects and excludes,
// and dropping any one of them changes the result.
func TestLoadAllMergesEveryConfig(t *testing.T) {
	all := mustLoadFiles(t, networkingSuite, conformanceSuite, basePolicy, extraPolicy, datapathQuarantine)
	flags, err := ToFlags(all)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}
	if want := "((sig-calico) || (Conformance && sig-network)) && !Slow && !RequiresBGP"; flags.LabelFilter != want {
		t.Errorf("label filter = %q, want %q", flags.LabelFilter, want)
	}
	if want := "(DataPath)"; flags.SkipString() != want {
		t.Errorf("skip = %q, want %q", flags.SkipString(), want)
	}

	// With the second suite, the extra exclusion and the quarantine left out, the
	// filter shrinks, so a loader that kept only some of the files would fail above.
	fewer := mustLoadFiles(t, networkingSuite, basePolicy)
	fewerFlags, err := ToFlags(fewer)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}
	if fewerFlags.LabelFilter == flags.LabelFilter || fewerFlags.SkipString() != "" {
		t.Errorf("two configs produced filter %q and skip %q, want a narrower result", fewerFlags.LabelFilter, fewerFlags.SkipString())
	}
}

// Files fold left to right, so the order they are named in is the order their
// entries appear in the label filter and skip string. Naming the policy files
// the other way round reverses their exclusions, so the order is not ignored.
func TestLoadAllFoldsInOrder(t *testing.T) {
	cases := []orderCase{
		{
			name:  "base policy first",
			files: []configFile{basePolicy, networkingSuite, dnsQuarantine, externalNodePolicy},
			want:  "(sig-calico) && !Slow && !ExternalNode",
		},
		{
			name:  "lane policy first",
			files: []configFile{externalNodePolicy, networkingSuite, dnsQuarantine, basePolicy},
			want:  "(sig-calico) && !ExternalNode && !Slow",
		},
	}
	for _, c := range cases {
		flags, err := ToFlags(mustLoadFiles(t, c.files...))
		if err != nil {
			t.Fatalf("%s: ToFlags: %v", c.name, err)
		}
		if flags.LabelFilter != c.want {
			t.Errorf("%s: label filter = %q, want %q", c.name, flags.LabelFilter, c.want)
		}
		if want := "(DNS.for.services)"; flags.SkipString() != want {
			t.Errorf("%s: skip = %q, want %q", c.name, flags.SkipString(), want)
		}
	}
}

// A shared exclusion arriving from two files must appear once, with the reason
// from the file named first: `!Slow && !Slow` is the string someone reads while
// working out why a lane ran the wrong specs.
func TestLoadAllDropsRepeatedEntries(t *testing.T) {
	cases := []repeatCase{
		{
			name:       "base first",
			files:      []configFile{basePolicy, networkingSuite, networkingSuite, extraPolicy},
			wantReason: "from the base policy",
		},
		{
			name:       "extra first",
			files:      []configFile{extraPolicy, networkingSuite, networkingSuite, basePolicy},
			wantReason: "restated by a second file",
		},
	}
	for _, c := range cases {
		cfg := mustLoadFiles(t, c.files...)
		slow := 0
		for _, e := range cfg.Exclude.Labels {
			if e.Label != "Slow" {
				continue
			}
			slow++
			if e.Reason != c.wantReason {
				t.Errorf("%s: Slow reason = %q, want the first occurrence (%q)", c.name, e.Reason, c.wantReason)
			}
		}
		if slow != 1 {
			t.Errorf("%s: got %d Slow exclusions, want 1: %+v", c.name, slow, cfg.Exclude.Labels)
		}
		if got := len(cfg.Include.Labels); got != 1 {
			t.Errorf("%s: got %d includes, want 1: %+v", c.name, got, cfg.Include.Labels)
		}
		flags, err := ToFlags(cfg)
		if err != nil {
			t.Fatalf("%s: ToFlags: %v", c.name, err)
		}
		if strings.Count(flags.LabelFilter, "!Slow") != 1 {
			t.Errorf("%s: label filter repeats an exclusion: %q", c.name, flags.LabelFilter)
		}
	}
}

// Ginkgo ANDs the label filter with the focus regex, so include labels in one
// config and include name patterns in another would select their intersection.
func TestLoadAllRejectsLabelsAndNamePatternsAcrossConfigs(t *testing.T) {
	for _, f := range []configFile{networkingSuite, smokeSuite} {
		if _, err := loadFiles(t, f); err != nil {
			t.Fatalf("LoadAll(%s) alone: %v", f.path, err)
		}
	}

	_, err := loadFiles(t, networkingSuite, smokeSuite)
	if err == nil || !strings.Contains(err.Error(), "include sets both labels") {
		t.Fatalf("LoadAll(labels, patterns) err = %v, want the labels and namePatterns clash", err)
	}
}

func TestLoadAllRequiresAPath(t *testing.T) {
	if _, err := LoadAll(nil); err == nil {
		t.Fatal("LoadAll(nil) succeeded, want an error")
	}
}

// A config path that does not exist fails with the path in the error, and the
// same path loads once the file is there.
func TestLoadAllNamesAMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "suite", "nope.yaml")

	_, err := LoadAll([]string{path})
	if err == nil || !strings.Contains(err.Error(), "nope.yaml") {
		t.Fatalf("LoadAll(missing) err = %v, want one naming nope.yaml", err)
	}

	writeFile(t, dir, "suite/nope.yaml", networkingSuite.content)
	if _, err := LoadAll([]string{path}); err != nil {
		t.Fatalf("LoadAll(present): %v", err)
	}
}
