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
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/plan"
)

const (
	checkSourceStep   = "check-source"
	createDerivedStep = "create-derived"
	updateDerivedStep = "update-derived"
	tagDerivedStep    = "tag-derived"
	PushDerivedStep   = "push-derived"
)

var stepNames = []string{
	checkSourceStep,
	createDerivedStep,
	updateDerivedStep,
	tagDerivedStep,
	PushDerivedStep,
	bumpVersionStep,
	tagBumpStep,
	pushBumpStep,
	openBumpPRStep,
}

// StepNames returns the ordered step names a cut has, for --skip validation.
func StepNames() []string {
	return slices.Clone(stepNames)
}

// Driver is where and how a branch cut runs.
type Driver struct {
	RepoRoot string

	// Runner defaults to running real commands.
	Runner command.CommandRunner

	Remote     string
	MainBranch string

	// Validate rejects a dirty tree.
	Validate bool

	// ValidateBranch rejects a cut when the previous release has no branch.
	ValidateBranch bool

	// Publish pushes the branch changes to the remote.
	Publish bool

	// PR returns the PR that merges head into base.
	PR func(base, head string) PullRequest

	// Plan is how the steps run. Local also pushes with --dry-run.
	Plan plan.Options
}

func (d *Driver) validate() error {
	var errs []error
	if d.RepoRoot == "" {
		errs = append(errs, fmt.Errorf("no repository root specified"))
	}
	if d.Remote == "" {
		errs = append(errs, fmt.Errorf("no remote repository source specified"))
	}
	if d.MainBranch == "" {
		errs = append(errs, fmt.Errorf("no main branch specified"))
	}
	return errors.Join(errs...)
}

// Cut is one release branch to create.
type Cut struct {
	// Source is the branch, or the TagSource, that Derived starts from.
	Source  string
	Derived string

	// DerivedTag is the dev tag for the new branch. Empty leaves it on the
	// newest tag its source has.
	DerivedTag string

	// PrepareDerived edits the new branch, returning the paths to commit.
	PrepareDerived func(derived string) ([]string, error)

	// Bump moves the main branch on; nil leaves it alone.
	Bump *Bump
}

func (c Cut) validate(d *Driver) error {
	var errs []error
	if c.Source == "" {
		errs = append(errs, fmt.Errorf("no source to cut from"))
	}
	if c.Derived == "" {
		errs = append(errs, fmt.Errorf("no branch to cut"))
	}
	if c.Source == c.Derived {
		errs = append(errs, fmt.Errorf("source %q cannot be the same as derived %q branch", c.Source, c.Derived))
	}
	if c.PrepareDerived == nil {
		errs = append(errs, fmt.Errorf("no edits for the %s branch", c.Derived))
	}
	if c.Bump == nil {
		return errors.Join(errs...)
	}
	// Nothing checks main against its remote when the source is a tag.
	if tagName, ok := strings.CutPrefix(c.Source, tagRefPrefix); ok {
		errs = append(errs, fmt.Errorf("a cut from %s cannot advance %s", tagName, d.MainBranch))
	}
	if c.Bump.Base != d.MainBranch {
		errs = append(errs, fmt.Errorf("a cut can only advance %s, not %q", d.MainBranch, c.Bump.Base))
	}
	if c.Bump.DevTag == "" {
		errs = append(errs, fmt.Errorf("no next dev tag for %s", d.MainBranch))
	}
	return errors.Join(append(errs, c.Bump.validate(d))...)
}

// CutNodes returns the steps left to do for c. What the remote already has is
// off, so a rerun picks up where the last one stopped.
func (d *Driver) CutNodes(c Cut) ([]plan.Node, error) {
	if err := errors.Join(d.validate(), c.validate(d)); err != nil {
		return nil, err
	}
	g := command.Git(command.Runner(d.Runner)).In(d.RepoRoot)

	pushed, err := remoteBranchExists(g, d.Remote, c.Derived)
	if err != nil {
		return nil, err
	}
	newBranch := !pushed

	derivedRefs, pushDerivedNeeds := []string{"refs/heads/" + c.Derived}, []string{updateDerivedStep}
	if c.DerivedTag != "" {
		derivedRefs = append(derivedRefs, tagRefPrefix+c.DerivedTag)
		pushDerivedNeeds = append(pushDerivedNeeds, tagDerivedStep)
	}

	nodes := []plan.Node{
		{
			Name:      checkSourceStep,
			Preflight: func() error { return d.checkFresh(g, c.Source) },
		},
		{
			Name:   createDerivedStep,
			When:   when(newBranch),
			Do:     func() error { return resetBranch(g, c.Derived, c.Source) },
			Verify: func() error { return requireLocalBranch(g, c.Derived) },
		},
		{
			Name:     updateDerivedStep,
			When:     when(newBranch),
			Requires: []string{createDerivedStep},
			Do: func() error {
				return commitEdits(g, c.Derived, fmt.Sprintf("Updates for %s release branch", c.Derived), func() ([]string, error) {
					return c.PrepareDerived(c.Derived)
				})
			},
			Verify: func() error { return requireAhead(g, c.Derived, c.Source) },
		},
		{
			Name:     tagDerivedStep,
			When:     when(newBranch && c.DerivedTag != ""),
			Requires: []string{updateDerivedStep},
			// The branch is not on the remote, so a tag met here never left this clone.
			Do:     func() error { return CreateTag(g, c.DerivedTag, TagCommit(c.Derived), moveTag()) },
			Verify: func() error { return requireTagAt(g, c.DerivedTag, c.Derived) },
		},
		{
			Name:     PushDerivedStep,
			When:     when(newBranch && d.Publish),
			Requires: pushDerivedNeeds,
			Do:       func() error { return pushRefs(g, d.Remote, d.Plan.Local, derivedRefs...) },
			Verify:   func() error { return requireRemoteBranch(g, d.Remote, c.Derived) },
		},
	}
	if c.Bump == nil {
		return nodes, nil
	}
	bump, err := d.BumpNodes(*c.Bump, PushDerivedStep)
	if err != nil {
		return nil, err
	}
	return append(nodes, bump...), nil
}

// checkFresh requires a clean tree, and every base at its remote's commit.
func (d *Driver) checkFresh(g command.GitRunner, source string) error {
	var errs []error
	if !d.Validate {
		logrus.Info("Skipping the uncommitted changes check (validation off)")
	} else if dirty, err := g.Dirty(); err != nil {
		errs = append(errs, err)
	} else if dirty {
		errs = append(errs, fmt.Errorf("there are uncommitted changes in the repository, please commit or stash them before creating a new release branch"))
	}
	return errors.Join(append(errs, d.checkBases(g, source))...)
}

func (d *Driver) checkBases(g command.GitRunner, source string) error {
	// A cut from a tag never touches main; the tag has to be the one the remote
	// released.
	if tagName, ok := strings.CutPrefix(source, tagRefPrefix); ok {
		return CheckTagPushed(g, tagName, d.Remote)
	}
	mainFix := fmt.Sprintf("run `git checkout %s && git pull` before cutting", d.MainBranch)
	if err := checkBranchCurrent(g, d.MainBranch, "", mainFix); err != nil {
		return fmt.Errorf("check %s is current: %w", d.MainBranch, err)
	}
	if source != d.MainBranch {
		if err := checkBranchCurrent(g, source, d.Remote, "sync it before cutting"); err != nil {
			return fmt.Errorf("check %s is current: %w", source, err)
		}
	}
	return nil
}

// commitEdits commits what prepare changes on branch. Changing nothing is an
// error: the edits have stopped matching the tree.
func commitEdits(g command.GitRunner, branch, msg string, prepare func() ([]string, error)) error {
	if err := checkoutBranch(g, branch); err != nil {
		return err
	}
	changed, err := prepare()
	if err != nil {
		return fmt.Errorf("prepare %s: %w", branch, err)
	}
	slices.Sort(changed)
	committed, err := stageAndCommit(g, msg, slices.Compact(changed))
	if err != nil {
		return fmt.Errorf("commit to %s: %w", branch, err)
	}
	if !committed {
		return fmt.Errorf("nothing changed on %s", branch)
	}
	return nil
}
