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

package branch

import (
	"fmt"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/plan"
	"github.com/projectcalico/calico/release/internal/version"
)

// generatedPaths are the trees code generation rewrites on a new branch.
var generatedPaths = []string{"charts", "manifests", ".semaphore", "test-tools"}

// MainOptions is what a cut from main takes from the product.
type MainOptions struct {
	BranchPrefix string
	DevTagSuffix string

	// Version returns the version main's files name.
	Version func() (version.Version, error)

	// SetVersion is as in Bump.
	SetVersion func(ver string) ([]string, error)
}

// MainNodes returns the steps to cut main's release branch and propose its next
// version, or only to tag main when the last bump lost its tag in the merge.
func (d *Driver) MainNodes(o MainOptions) ([]plan.Node, error) {
	m, err := d.readMain(o)
	if err != nil {
		return nil, err
	}
	if m.tagOnly {
		return d.tagNodes(d.MainBranch, m.devTag)
	}
	return d.CutNodes(Cut{
		Source:  d.MainBranch,
		Derived: ReleaseBranch(o.BranchPrefix, m.stream),
		PrepareDerived: func(derived string) ([]string, error) {
			return d.PrepareReleaseBranch(derived, ReleaseBranchEdits(derived, m.stream.Stream()))
		},
		Bump: &Bump{Base: d.MainBranch, Version: m.next.String(), DevTag: m.devTag, SetVersion: o.SetVersion},
	})
}

// mainState is the stream main is ready to cut, and what it moves to.
type mainState struct {
	stream, next version.Version
	devTag       string

	// tagOnly is set when main is already at next and only lacks devTag.
	tagOnly bool
}

func (d *Driver) readMain(o MainOptions) (mainState, error) {
	g := command.Git(command.Runner(d.Runner)).In(d.RepoRoot)
	if err := d.requireOnMain(g); err != nil {
		return mainState{}, err
	}
	ver, tagged, tag, err := d.mainVersions(g, o)
	if err != nil {
		return mainState{}, err
	}
	m, err := d.moveMain(ver, tagged, tag, tagged.NextBranchVersion(), d.requirePriorBranch(g, o.BranchPrefix, ver))
	if err != nil {
		return mainState{}, err
	}
	m.devTag, err = nextDevTag(g, d.Remote, m.next, o.DevTagSuffix)
	return m, err
}

// moveMain returns the move from tagged, the version main's dev tag names, to
// next. noPrior is why the release before main's has no branch, if it lacks one.
func (d *Driver) moveMain(ver, tagged version.Version, tag string, next version.Version, noPrior error) (mainState, error) {
	m := mainState{stream: tagged, next: next, tagOnly: tagged.String() != ver.String()}
	if m.tagOnly && next.String() != ver.String() {
		return mainState{}, fmt.Errorf("%s is at %s, but its newest dev tag is %s", d.MainBranch, ver, tag)
	}
	if noPrior != nil {
		if d.ValidateBranch {
			return mainState{}, noPrior
		}
		logrus.WithError(noPrior).Warn("Cutting without the previous release branch")
	}
	return m, nil
}

// mainVersions fetches, then returns the version main's files name, and its
// newest dev tag with the version that stands for.
func (d *Driver) mainVersions(g command.GitRunner, o MainOptions) (ver, tagged version.Version, tag string, err error) {
	if _, err = g.Run("fetch", d.Remote); err != nil {
		return ver, tagged, tag, fmt.Errorf("fetching %s: %w", d.Remote, err)
	}
	if ver, err = o.Version(); err != nil {
		return ver, tagged, tag, err
	}
	if tagged, tag, err = newestDevTag(g, d.MainBranch, d.MainBranch, o.DevTagSuffix); err != nil {
		return ver, tagged, tag, err
	}
	// An unpushed dev tag would start the next cut before this one is finished.
	if err = CheckTagPushed(g, tag, d.Remote); err != nil {
		return ver, tagged, tag, fmt.Errorf("%w; push it with `git push %s %s`, or drop it with `git tag -d %s`", err, d.Remote, tag, tag)
	}
	return ver, tagged, tag, nil
}

// requirePriorBranch stops main from moving past a stream that has no release
// branch. A new major has no previous minor to check.
func (d *Driver) requirePriorBranch(g command.GitRunner, branchPrefix string, ver version.Version) error {
	sv := ver.Semver()
	if sv.Minor() == 0 {
		return nil
	}
	prior, err := version.New(fmt.Sprintf("v%d.%d.0", sv.Major(), sv.Minor()-1))
	if err != nil {
		return err
	}
	if err := requireRemoteBranch(g, d.Remote, ReleaseBranch(branchPrefix, prior)); err != nil {
		return fmt.Errorf("%s is at %s, but the release before it is not cut: %w", d.MainBranch, ver, err)
	}
	return nil
}

// requireOnMain holds even with validation off: the version to cut comes from
// the checkout.
func (d *Driver) requireOnMain(g command.GitRunner) error {
	cur, err := g.Branch()
	if err != nil {
		return fmt.Errorf("determining current branch: %w", err)
	}
	if cur != d.MainBranch {
		return fmt.Errorf("branch cut must run on %s, but the current branch is %s", d.MainBranch, cur)
	}
	return nil
}

// PrepareReleaseBranch applies edits and regenerates code for the new branch,
// returning the changed paths.
func (d *Driver) PrepareReleaseBranch(derived string, edits []Edit) ([]string, error) {
	written, _, err := ApplyEdits(d.RepoRoot, edits)
	if err != nil {
		return nil, err
	}
	logrus.Debug("Running code generation")
	env := command.WithEnv("DEFAULT_BRANCH_OVERRIDE=" + derived)
	if _, err := command.Make(command.Runner(d.Runner), d.RepoRoot).Run([]string{"generate"}, env); err != nil {
		return nil, fmt.Errorf("failed to run code generation: %w", err)
	}
	return append(written, generatedPaths...), nil
}

// ReleaseBranchEdits point the files that name main's branch or stream at the
// new branch.
func ReleaseBranchEdits(derived, stream string) []Edit {
	return []Edit{
		{File: "test-tools/mocknode/mock-node.yaml", Pattern: `([a-zA-Z .]+)([a-zA-Z.]+/mock-node:)[^[:space:]]+`, Replacement: fmt.Sprintf(`${1}${2}%s`, derived)},
		{File: "process/testing/aso/export-env.sh", Pattern: `export RELEASE_STREAM="\$\{RELEASE_STREAM:=[a-zA-Z0-9.-]+\}"`, Replacement: fmt.Sprintf(`export RELEASE_STREAM="$${RELEASE_STREAM:=%s}"`, stream)},
		{File: "process/testing/aso/install-calico.sh", Pattern: `: \$\{RELEASE_STREAM:="[a-zA-Z0-9.-]+"\} # Default to [a-zA-Z0-9.-]+`, Replacement: fmt.Sprintf(`: $${RELEASE_STREAM:="%s"} # Default to %s`, stream, stream)},
	}
}

// RunCut runs a cut's nodes, then returns to the branch it started on.
func (d *Driver) RunCut(nodes ...plan.Node) error {
	p, err := plan.New(d.Plan, nodes...)
	if err != nil {
		return err
	}
	g := command.Git(command.Runner(d.Runner)).In(d.RepoRoot)
	start, err := g.Branch()
	if err != nil {
		return fmt.Errorf("determining current branch: %w", err)
	}
	if err := p.Run(); err != nil {
		if cur, curErr := g.Branch(); curErr == nil && cur != start && !leaveClean(g, start) {
			logrus.Warnf("The cut stopped on %s. Fix the problem, then run `git switch -f %s` before cutting again", cur, start)
		}
		return err
	}
	if d.Plan.Preview {
		return nil
	}
	if _, err := g.Run("switch", start); err != nil {
		logrus.WithError(err).Warnf("The cut is done, but %s could not be checked out", start)
	}
	return nil
}

// leaveClean switches to start when that loses no work, so that a rerun never
// cuts from the branch this run made.
func leaveClean(g command.GitRunner, start string) bool {
	if dirty, err := g.Dirty(); err != nil || dirty {
		return false
	}
	_, err := g.Run("switch", start)
	return err == nil
}
