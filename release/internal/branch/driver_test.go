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

package branch

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/command"
)

const (
	testPrefix = "release"
	testSuffix = "0.dev"

	testDerived  = testPrefix + "-v3.33"
	testNext     = "v3.34.0"
	testDevTag   = testNext + "-" + testSuffix
	testPRBranch = "bump-master-" + testNext
)

func readFile(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCutNodes(t *testing.T) {
	edits := func(string) ([]string, error) { return nil, nil }
	pr := func(string, string) PullRequest { return nil }
	cut := func(edit func(*Cut)) Cut {
		c := Cut{
			Source:         "master",
			Derived:        testDerived,
			PrepareDerived: edits,
			Bump:           &Bump{Base: "master", Version: testNext, DevTag: testDevTag, SetVersion: edits},
		}
		edit(&c)
		return c
	}
	unchanged := func(*Cut) {}

	for _, tc := range []struct {
		name string
		edit func(*Cut)
		want string
	}{
		{"no source", func(c *Cut) { c.Source = "" }, "no source to cut from"},
		{"no derived", func(c *Cut) { c.Derived = "" }, "no branch to cut"},
		{"source is the derived branch", func(c *Cut) { c.Source = testDerived }, "cannot be the same as derived"},
		{"no edits", func(c *Cut) { c.PrepareDerived = nil }, "no edits for the " + testDerived + " branch"},
		{"tag source with a main advance", func(c *Cut) { c.Source = TagSource("v3.33.1") }, "a cut from v3.33.1 cannot advance master"},
		{"no next version", func(c *Cut) { c.Bump.Version = "" }, "no next version for master"},
		{"no next dev tag", func(c *Cut) { c.Bump.DevTag = "" }, "no next dev tag for master"},
		{"a bump of another branch", func(c *Cut) { c.Bump.Base = "release-v3.32" }, "can only advance master"},
		{"no way to set the version", func(c *Cut) { c.Bump.SetVersion = nil }, "no way to set the version of master"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &command.Recorder{}
			d := &Driver{RepoRoot: t.TempDir(), Runner: rec, Remote: "origin", MainBranch: "master", PR: pr}
			_, err := d.CutNodes(cut(tc.edit))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one containing %q", err, tc.want)
			}
			if calls := rec.Calls(); len(calls) != 0 {
				t.Errorf("ran %v for a cut that is not valid", calls)
			}
		})
	}

	t.Run("a driver with no remote is rejected", func(t *testing.T) {
		d := &Driver{RepoRoot: t.TempDir(), Runner: &command.Recorder{}, MainBranch: "master"}
		if _, err := d.CutNodes(cut(unchanged)); err == nil || !strings.Contains(err.Error(), "no remote repository") {
			t.Errorf("error = %v, want one about the remote", err)
		}
	})

	t.Run("a driver with no way to open a PR cannot bump", func(t *testing.T) {
		rec := &command.Recorder{}
		d := &Driver{RepoRoot: t.TempDir(), Runner: rec, Remote: "origin", MainBranch: "master"}
		if _, err := d.CutNodes(cut(unchanged)); err == nil || !strings.Contains(err.Error(), "no way to open a PR for master") {
			t.Errorf("error = %v, want one about opening a PR", err)
		}
		if calls := rec.Calls(); len(calls) != 0 {
			t.Errorf("ran %v with no way to open a PR", calls)
		}
	})

	newBranch := []string{checkSourceStep, createDerivedStep, updateDerivedStep, PushDerivedStep}
	for _, tc := range []struct {
		name     string
		edit     func(*Cut)
		noPush   bool
		onRemote []string
		want     []string
	}{
		{
			name: "a first run cuts the branch, then tags and proposes the next version",
			edit: unchanged,
			want: append(slices.Clone(newBranch), bumpVersionStep, tagBumpStep, pushBumpStep, openBumpPRStep),
		},
		{
			name:     "a pushed branch is not cut again",
			edit:     unchanged,
			onRemote: []string{testDerived},
			want:     []string{checkSourceStep, bumpVersionStep, tagBumpStep, pushBumpStep, openBumpPRStep},
		},
		{
			name:     "with both branches pushed only the PR is left",
			edit:     unchanged,
			onRemote: []string{testDerived, testPRBranch},
			want:     []string{checkSourceStep, openBumpPRStep},
		},
		{
			name:   "without publish nothing leaves the clone",
			edit:   unchanged,
			noPush: true,
			want:   []string{checkSourceStep, createDerivedStep, updateDerivedStep, bumpVersionStep, tagBumpStep},
		},
		{
			name: "a dev tag on the new branch",
			edit: func(c *Cut) { c.DerivedTag, c.Bump = "v3.33.0-1-0.dev", nil },
			want: []string{checkSourceStep, createDerivedStep, updateDerivedStep, tagDerivedStep, PushDerivedStep},
		},
		{
			name: "no main advance",
			edit: func(c *Cut) { c.Bump = nil },
			want: newBranch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &command.Recorder{Reply: func(c command.Call) (string, error) {
				ref := c.Args[len(c.Args)-1]
				if c.Args[0] == "ls-remote" && slices.Contains(tc.onRemote, strings.TrimPrefix(ref, "refs/heads/")) {
					return localSHA + "\t" + ref, nil
				}
				return "", nil
			}}
			d := &Driver{RepoRoot: t.TempDir(), Runner: rec, Remote: "origin", MainBranch: "master", Publish: !tc.noPush, PR: pr}
			nodes, err := d.CutNodes(cut(tc.edit))
			if err != nil {
				t.Fatal(err)
			}
			var names, on []string
			for _, n := range nodes {
				names = append(names, n.Name)
				if n.When == nil || n.When() {
					on = append(on, n.Name)
				}
			}
			skippable := slices.DeleteFunc(StepNames(), func(s string) bool { return !slices.Contains(names, s) })
			if diff := cmp.Diff(skippable, names); diff != "" {
				t.Errorf("node names (-StepNames +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.want, on); diff != "" {
				t.Errorf("nodes that run (-want +got):\n%s", diff)
			}
		})
	}
}
