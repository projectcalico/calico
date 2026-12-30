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

//go:build fv

package branch

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/plan"
	"github.com/projectcalico/calico/release/internal/version"
)

func realGit(root string) command.GitRunner {
	return command.Git(command.RealRunner).In(root)
}

func branchExists(t *testing.T, g command.GitRunner, name string) bool {
	t.Helper()
	exists, err := localBranchExists(g, name)
	if err != nil {
		t.Fatal(err)
	}
	return exists
}

// initGitRepo makes a temp repo with one commit on "master" and returns its root.
func initGitRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	run := func(args ...string) { runGit(t, root, args...) }
	run("init", "-q", "-b", "master")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "test")
	run("config", "commit.gpgsign", "false")
	run("config", "tag.gpgsign", "false")
	writeFile(t, root, "metadata.mk", "MANAGER_BRANCH ?= master\n")
	writeFile(t, root, "VERSION", "v3.33.0\n")
	run("add", ".")
	run("commit", "-q", "-m", "initial")
	return root
}

// runGit runs git in dir, failing the test if git does.
func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := realGit(dir).Run(args...)
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(out)
}

func gitHeadSubject(t *testing.T, root, ref string) string {
	t.Helper()
	return runGit(t, root, "log", "-1", "--format=%s", ref)
}

// initGitRemote makes a bare repo to serve as root's "origin", pushes master to
// it, and returns the remote path.
func initGitRemote(t *testing.T, root string) string {
	t.Helper()
	remote := t.TempDir()
	runGit(t, remote, "init", "-q", "--bare", "-b", "master")
	runGit(t, remote, "config", "tag.gpgsign", "false")
	runGit(t, root, "remote", "add", "origin", remote)
	runGit(t, root, "push", "-q", "-u", "origin", "master")
	return remote
}

// cutFixture is a clone of a remote whose main branch holds v3.33.0.
type cutFixture struct {
	root, remote string
	driver       *Driver
	cut          Cut
	openPRs      []string
	openErr      error
}

type fakePR struct {
	f    *cutFixture
	name string
}

func (p fakePR) Open() error {
	if p.f.openErr != nil {
		return p.f.openErr
	}
	p.f.openPRs = append(p.f.openPRs, p.name)
	return nil
}

func (p fakePR) Opened() error {
	if !slices.Contains(p.f.openPRs, p.name) {
		return errors.New("the PR is not open")
	}
	return nil
}

func newCutFixture(t *testing.T) *cutFixture {
	t.Helper()
	root := initGitRepo(t)
	f := &cutFixture{root: root, remote: initGitRemote(t, root)}
	f.driver = &Driver{
		RepoRoot: root, Remote: "origin", MainBranch: "master",
		Validate: true, Publish: true,
		PR: func(base, head string) PullRequest { return fakePR{f, base + "<-" + head} },
	}
	f.cut = Cut{
		Source:  "master",
		Derived: testDerived,
		PrepareDerived: func(derived string) ([]string, error) {
			writeFile(t, root, "metadata.mk", "MANAGER_BRANCH ?= "+derived+"\n")
			return []string{"metadata.mk"}, nil
		},
		Bump: &Bump{
			Base:    "master",
			Version: testNext,
			DevTag:  testDevTag,
			SetVersion: func(ver string) ([]string, error) {
				writeFile(t, root, "VERSION", ver+"\n")
				return []string{"VERSION"}, nil
			},
		},
	}
	return f
}

func (f *cutFixture) run() error {
	nodes, err := f.driver.CutNodes(f.cut)
	if err != nil {
		return err
	}
	return f.driver.RunCut(nodes...)
}

func (f *cutFixture) mustRun(t *testing.T) {
	t.Helper()
	if err := f.run(); err != nil {
		t.Fatal(err)
	}
}

// testRetag is the dev tag for main when testDevTag is taken.
const testRetag = testNext + "-1.dev"

// squash lands the PR branch on the remote's main as a new commit, without its tag.
func (f *cutFixture) squash(t *testing.T) {
	t.Helper()
	runGit(t, f.root, "checkout", "-q", "master")
	runGit(t, f.root, "merge", "-q", "--squash", testPRBranch)
	runGit(t, f.root, "commit", "-q", "-m", "squash the bump")
	runGit(t, f.root, "push", "-q", "origin", "master")
}

// runMain cuts from what main's files and tags say.
func (f *cutFixture) runMain(t *testing.T) error {
	t.Helper()
	nodes, err := f.driver.MainNodes(MainOptions{
		BranchPrefix: testPrefix, DevTagSuffix: testSuffix,
		Version: func() (version.Version, error) {
			return mustVersion(t, strings.TrimSpace(readFile(t, f.root, "VERSION"))), nil
		},
		SetVersion: f.cut.Bump.SetVersion,
	})
	if err != nil {
		return err
	}
	return f.driver.RunCut(nodes...)
}

func refs(t *testing.T, dir string) []string {
	t.Helper()
	return strings.Fields(runGit(t, dir, "for-each-ref", "--format=%(refname:short)", "refs/heads", "refs/tags"))
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want one containing %q", err, want)
	}
}

func TestCutNodesFlow(t *testing.T) {
	t.Run("cuts the branch, then tags and proposes the next version", func(t *testing.T) {
		f := newCutFixture(t)
		f.mustRun(t)

		if diff := cmp.Diff([]string{testPRBranch, "master", testDerived, testDevTag}, refs(t, f.remote)); diff != "" {
			t.Fatalf("refs on the remote (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"master<-" + testPRBranch}, f.openPRs); diff != "" {
			t.Errorf("opened PRs (-want +got):\n%s", diff)
		}
		if got := runGit(t, f.root, "branch", "--show-current"); got != "master" {
			t.Errorf("the run ended on %q, want the branch it started on", got)
		}
		for ref, want := range map[string]string{
			testDerived:  "Updates for " + testDerived + " release branch",
			testPRBranch: "Begin development for " + testNext,
			testDevTag:   "Begin development for " + testNext,
			"master":     "initial",
		} {
			if got := gitHeadSubject(t, f.remote, ref); got != want {
				t.Errorf("%s head = %q, want %q", ref, got, want)
			}
		}
		if got := runGit(t, f.remote, "show", testDerived+":VERSION"); got != "v3.33.0" {
			t.Errorf("%s version = %q, want the one main had", testDerived, got)
		}
		if got := runGit(t, f.remote, "show", testPRBranch+":metadata.mk"); got != "MANAGER_BRANCH ?= master" {
			t.Errorf("%s carries the new branch's edits: %q", testPRBranch, got)
		}
	})

	t.Run("a merge commit brings the dev tag to main", func(t *testing.T) {
		f := newCutFixture(t)
		runGit(t, f.root, "tag", "v3.33.0-"+testSuffix)
		f.mustRun(t)
		runGit(t, f.root, "checkout", "-q", "master")
		runGit(t, f.root, "commit", "-q", "--allow-empty", "-m", "work since the cut")
		runGit(t, f.root, "merge", "-q", "--no-ff", "-m", "merge the bump", testPRBranch)
		got, err := realGit(f.root).LatestTag("master")
		if err != nil {
			t.Fatal(err)
		}
		if got != testDevTag {
			t.Errorf("newest tag on master = %s, want %s", got, testDevTag)
		}
	})

	t.Run("a rerun after the PR failed opens only the PR", func(t *testing.T) {
		f := newCutFixture(t)
		f.openErr = errors.New("no token")
		wantErr(t, f.run(), "no token")
		if got := runGit(t, f.root, "branch", "--show-current"); got != "master" {
			t.Fatalf("the failed run ended on %q, want the branch it started on", got)
		}
		before := runGit(t, f.remote, "for-each-ref")

		f.openErr = nil
		f.mustRun(t)
		if diff := cmp.Diff(before, runGit(t, f.remote, "for-each-ref")); diff != "" {
			t.Errorf("the rerun moved refs (-want +got):\n%s", diff)
		}
		if len(f.openPRs) != 1 {
			t.Errorf("opened %v, want one PR", f.openPRs)
		}
	})

	t.Run("a cut that failed mid-edit keeps the edits", func(t *testing.T) {
		f := newCutFixture(t)
		f.cut.PrepareDerived = func(string) ([]string, error) {
			writeFile(t, f.root, "metadata.mk", "half done\n")
			return nil, errors.New("generation failed")
		}
		wantErr(t, f.run(), "generation failed")
		if got := runGit(t, f.root, "branch", "--show-current"); got != testDerived {
			t.Errorf("the failed run ended on %q, want %s", got, testDerived)
		}
		if got := runGit(t, f.root, "diff", "--name-only"); got != "metadata.mk" {
			t.Errorf("edited files = %q, want metadata.mk", got)
		}
	})

	t.Run("an unpushed cut is redone from the current source", func(t *testing.T) {
		f := newCutFixture(t)
		f.driver.Publish = false
		f.mustRun(t)
		runGit(t, f.root, "checkout", "-q", "master")
		writeFile(t, f.root, "late.txt", "late\n")
		runGit(t, f.root, "add", ".")
		runGit(t, f.root, "commit", "-q", "-m", "late")
		runGit(t, f.root, "push", "-q", "origin", "master")

		f.driver.Publish = true
		f.mustRun(t)
		runGit(t, f.remote, "show", testDerived+":late.txt")
		runGit(t, f.remote, "show", testPRBranch+":late.txt")
	})

	t.Run("a dry run leaves the remote alone", func(t *testing.T) {
		f := newCutFixture(t)
		f.driver.Plan = plan.Options{Local: true}
		f.mustRun(t)
		if diff := cmp.Diff([]string{"master"}, refs(t, f.remote)); diff != "" {
			t.Errorf("refs on the remote (-want +got):\n%s", diff)
		}
		if len(f.openPRs) != 0 {
			t.Errorf("opened %v", f.openPRs)
		}
	})

	t.Run("a preview changes nothing", func(t *testing.T) {
		f := newCutFixture(t)
		f.driver.Plan = plan.Options{Preview: true}
		f.mustRun(t)
		if diff := cmp.Diff([]string{"master"}, refs(t, f.root)); diff != "" {
			t.Errorf("refs in the clone (-want +got):\n%s", diff)
		}
	})

	t.Run("edits that change nothing fail the cut", func(t *testing.T) {
		f := newCutFixture(t)
		f.cut.PrepareDerived = func(string) ([]string, error) { return []string{"metadata.mk"}, nil }
		wantErr(t, f.run(), "nothing changed on "+testDerived)
		if diff := cmp.Diff([]string{"master"}, refs(t, f.remote)); diff != "" {
			t.Errorf("refs on the remote (-want +got):\n%s", diff)
		}
	})

	t.Run("a branch off another release branch carries its own dev tag", func(t *testing.T) {
		f := newCutFixture(t)
		runGit(t, f.root, "push", "-q", "origin", "master:release-v3.32")
		runGit(t, f.root, "branch", "release-v3.32", "master")
		const tag = "v3.33.0-1-0.dev"
		f.cut.Source, f.cut.DerivedTag, f.cut.Bump = "release-v3.32", tag, nil
		f.mustRun(t)
		if diff := cmp.Diff(runGit(t, f.remote, "rev-parse", testDerived), runGit(t, f.remote, "rev-parse", tag+"^{commit}")); diff != "" {
			t.Errorf("dev tag is off the branch head (-want +got):\n%s", diff)
		}
	})

	t.Run("a branch off a released tag leaves main alone", func(t *testing.T) {
		f := newCutFixture(t)
		released := tagReleased(t, f.root, "v3.33.1", true)
		f.cut.Source, f.cut.Derived, f.cut.Bump = TagSource("v3.33.1"), "release-v3.33.1-hotfix", nil
		f.mustRun(t)
		if got := runGit(t, f.remote, "rev-parse", "release-v3.33.1-hotfix^"); got != released {
			t.Errorf("the branch starts at %s, want the tag at %s", got, released)
		}
		if diff := cmp.Diff([]string{"master", "release-v3.33.1-hotfix", "v3.33.1"}, refs(t, f.remote)); diff != "" {
			t.Errorf("refs on the remote (-want +got):\n%s", diff)
		}
	})
}

func TestBumpNodes(t *testing.T) {
	t.Run("a bump with no dev tag proposes the version for a release branch", func(t *testing.T) {
		f := newCutFixture(t)
		runGit(t, f.root, "checkout", "-q", "-b", testDerived)
		bump := *f.cut.Bump
		bump.Base, bump.Version, bump.DevTag = testDerived, "v3.33.1", ""
		nodes, err := f.driver.BumpNodes(bump)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.driver.RunCut(nodes...); err != nil {
			t.Fatal(err)
		}
		head := "bump-" + testDerived + "-v3.33.1"
		if diff := cmp.Diff([]string{head, "master"}, refs(t, f.remote)); diff != "" {
			t.Errorf("refs on the remote (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{testDerived + "<-" + head}, f.openPRs); diff != "" {
			t.Errorf("opened PRs (-want +got):\n%s", diff)
		}
	})
}

func TestTagNodes(t *testing.T) {
	// squashed is a clone whose main has the next version but not its dev tag.
	squashed := func(t *testing.T) *cutFixture {
		f := newCutFixture(t)
		const first = "v3.33.0-" + testSuffix
		runGit(t, f.root, "tag", first)
		runGit(t, f.root, "push", "-q", "origin", first)
		f.mustRun(t)
		f.squash(t)
		return f
	}

	t.Run("a squashed bump is tagged on main and nothing else moves", func(t *testing.T) {
		f := squashed(t)
		before := refs(t, f.remote)
		if err := f.runMain(t); err != nil {
			t.Fatal(err)
		}
		if got, want := runGit(t, f.remote, "rev-parse", testRetag+"^{commit}"), runGit(t, f.remote, "rev-parse", "master"); got != want {
			t.Errorf("%s is at %s, want master's head %s", testRetag, got, want)
		}
		if diff := cmp.Diff(append(before, testRetag), refs(t, f.remote)); diff != "" {
			t.Errorf("refs on the remote (-want +got):\n%s", diff)
		}
		if len(f.openPRs) != 1 {
			t.Errorf("opened %v, want one PR", f.openPRs)
		}
	})

	t.Run("a dry run leaves no tag to stop the real one", func(t *testing.T) {
		f := squashed(t)
		before := refs(t, f.remote)
		f.driver.Plan = plan.Options{Local: true}
		if err := f.runMain(t); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(before, refs(t, f.remote)); diff != "" {
			t.Errorf("refs on the remote (-want +got):\n%s", diff)
		}
		f.driver.Plan = plan.Options{}
		if err := f.runMain(t); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(refs(t, f.remote), testRetag) {
			t.Errorf("%s is not on the remote", testRetag)
		}
	})

	t.Run("main is tagged from another branch", func(t *testing.T) {
		f := squashed(t)
		runGit(t, f.root, "checkout", "-q", testDerived)
		nodes, err := f.driver.tagNodes("master", testRetag)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.driver.RunCut(nodes...); err != nil {
			t.Fatal(err)
		}
		if got, want := runGit(t, f.remote, "rev-parse", testRetag+"^{commit}"), runGit(t, f.remote, "rev-parse", "master"); got != want {
			t.Errorf("%s is at %s, want master's head %s", testRetag, got, want)
		}
	})

	t.Run("a tag that fails to push is put back as it was", func(t *testing.T) {
		for _, had := range []bool{false, true} {
			f := squashed(t)
			if had {
				runGit(t, f.root, "tag", testRetag, testDerived)
			}
			before := runGit(t, f.root, "for-each-ref", "refs/tags")
			writeFile(t, f.remote, "hooks/pre-receive", "#!/bin/sh\nexit 1\n")
			if err := os.Chmod(filepath.Join(f.remote, "hooks/pre-receive"), 0o755); err != nil {
				t.Fatal(err)
			}
			wantErr(t, f.runMain(t), pushBumpStep)
			if diff := cmp.Diff(before, runGit(t, f.root, "for-each-ref", "refs/tags")); diff != "" {
				t.Errorf("tags in the clone, had one before = %v (-want +got):\n%s", had, diff)
			}
		}
	})
}

func TestCheckFresh(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *cutFixture)
		want  string
	}{
		{name: "a clean, current clone passes", setup: func(*testing.T, *cutFixture) {}},
		{
			name:  "a dirty tree fails",
			setup: func(t *testing.T, f *cutFixture) { writeFile(t, f.root, "metadata.mk", "dirty\n") },
			want:  "uncommitted changes",
		},
		{
			name: "a dirty tree passes with validation off",
			setup: func(t *testing.T, f *cutFixture) {
				f.driver.Validate = false
				writeFile(t, f.root, "metadata.mk", "dirty\n")
			},
		},
		{
			name: "main off its upstream fails",
			setup: func(t *testing.T, f *cutFixture) {
				runGit(t, f.root, "commit", "-q", "--allow-empty", "-m", "unpushed")
			},
			want: "git checkout master && git pull",
		},
		{
			name: "a source off its remote fails",
			setup: func(t *testing.T, f *cutFixture) {
				runGit(t, f.root, "branch", "release-v3.32")
				f.cut.Source = "release-v3.32"
			},
			want: "release-v3.32 is not in sync with origin/release-v3.32",
		},
		{
			name: "a source tag the remote lacks fails",
			setup: func(t *testing.T, f *cutFixture) {
				tagReleased(t, f.root, "v3.33.1", false)
				f.cut.Source = TagSource("v3.33.1")
			},
			want: "v3.33.1 is not on origin",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCutFixture(t)
			tc.setup(t, f)
			err := f.driver.checkFresh(realGit(f.root), f.cut.Source)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantErr(t, err, tc.want)
		})
	}
}
