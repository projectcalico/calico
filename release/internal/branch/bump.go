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

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/plan"
)

const (
	bumpVersionStep = "bump-version"
	tagBumpStep     = "tag-bump"
	pushBumpStep    = "push-bump"
	openBumpPRStep  = "open-bump-pr"
)

type PullRequest interface {
	// Open succeeds when the PR is already open.
	Open() error
	// Opened fails unless the PR is open.
	Opened() error
}

// Bump moves a branch to its next version through a PR.
type Bump struct {
	Base    string
	Version string

	// DevTag goes on the PR's commit, so a merge commit brings it to Base.
	// Empty makes no tag.
	DevTag string

	// SetVersion writes Version to the tree, returning the paths to commit.
	SetVersion func(ver string) ([]string, error)
}

func (b Bump) validate(d *Driver) error {
	var errs []error
	if b.Base == "" {
		errs = append(errs, fmt.Errorf("no branch to bump"))
	}
	if b.Version == "" {
		errs = append(errs, fmt.Errorf("no next version for %s", b.Base))
	}
	if b.SetVersion == nil {
		errs = append(errs, fmt.Errorf("no way to set the version of %s", b.Base))
	}
	if d.PR == nil {
		errs = append(errs, fmt.Errorf("no way to open a PR for %s", b.Base))
	}
	return errors.Join(errs...)
}

func (b Bump) head() string {
	return "bump-" + b.Base + "-" + b.Version
}

// BumpNodes returns the steps left to do for b. Nothing is pushed before the
// nodes in requires are done.
func (d *Driver) BumpNodes(b Bump, requires ...string) ([]plan.Node, error) {
	if err := errors.Join(d.validate(), b.validate(d)); err != nil {
		return nil, err
	}
	g := command.Git(command.Runner(d.Runner)).In(d.RepoRoot)
	head := b.head()
	pushed, err := remoteBranchExists(g, d.Remote, head)
	if err != nil {
		return nil, err
	}

	refs, pushNeeds := []string{"refs/heads/" + head}, append([]string{bumpVersionStep}, requires...)
	if b.DevTag != "" {
		// The tag travels with the PR branch, so an open PR always has its tag.
		refs = append(refs, tagRefPrefix+b.DevTag)
		pushNeeds = append(pushNeeds, tagBumpStep)
	}
	return []plan.Node{
		{
			Name: bumpVersionStep,
			When: when(!pushed),
			Do: func() error {
				if err := resetBranch(g, head, b.Base); err != nil {
					return err
				}
				return commitEdits(g, head, "Begin development for "+b.Version, func() ([]string, error) {
					return b.SetVersion(b.Version)
				})
			},
			Verify: func() error { return requireAhead(g, head, b.Base) },
		},
		{
			Name:     tagBumpStep,
			When:     when(!pushed && b.DevTag != ""),
			Requires: []string{bumpVersionStep},
			// The remote does not have this tag, so one met here never left this clone.
			Do:     func() error { return CreateTag(g, b.DevTag, TagCommit(head), moveTag()) },
			Verify: func() error { return requireTagAt(g, b.DevTag, head) },
		},
		{
			Name:     pushBumpStep,
			When:     when(!pushed && d.Publish),
			Requires: pushNeeds,
			Do:       func() error { return pushRefs(g, d.Remote, d.Plan.Local, refs...) },
			Verify:   func() error { return requireRemoteBranch(g, d.Remote, head) },
		},
		{
			Name:     openBumpPRStep,
			When:     when(d.Publish),
			Requires: []string{pushBumpStep},
			Do: func() error {
				if d.Plan.Local {
					logrus.WithFields(logrus.Fields{"base": b.Base, "head": head}).Info("Dry run, not opening the PR")
					return nil
				}
				if err := d.PR(b.Base, head).Open(); err != nil {
					return err
				}
				if b.DevTag != "" {
					logrus.Infof("Merge the PR for %s with a merge commit. If it is merged any other way, run `git checkout %s && git pull`, then cut again to tag %s", b.Version, b.Base, b.Base)
				}
				return nil
			},
			Verify: func() error { return d.PR(b.Base, head).Opened() },
		},
	}, nil
}

// tagNodes returns the steps that tag base when its version arrived without the
// tagged commit, as after a squash merge.
func (d *Driver) tagNodes(base, devTag string) ([]plan.Node, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	g := command.Git(command.Runner(d.Runner)).In(d.RepoRoot)
	ref := tagRefPrefix + devTag
	var before string
	// The newest dev tag decides what the next cut does, so none may stay behind
	// unpushed.
	restore := func() error {
		if before == "" {
			return DeleteTag(g, devTag)
		}
		if _, err := g.Run("update-ref", ref, before); err != nil {
			return fmt.Errorf("restore tag %s: %w", devTag, err)
		}
		return nil
	}
	return []plan.Node{
		{
			Name:      checkSourceStep,
			Preflight: func() error { return d.checkFresh(g, base) },
		},
		{
			Name: tagBumpStep,
			Do: func() error {
				var err error
				if before, err = g.Resolve(ref); err != nil && !errors.Is(err, command.ErrGitRefNotFound) {
					return err
				}
				// The remote does not have this tag, so one met here never left this clone.
				return CreateTag(g, devTag, TagCommit(base), moveTag())
			},
			Verify:   func() error { return requireTagAt(g, devTag, base) },
			Rollback: restore,
		},
		{
			Name:     pushBumpStep,
			When:     when(d.Publish),
			Requires: []string{tagBumpStep},
			Do: func() error {
				if err := pushRefs(g, d.Remote, d.Plan.Local, ref); err != nil {
					return err
				}
				if d.Plan.Local {
					return restore()
				}
				return nil
			},
			Verify: func() error { return CheckTagPushed(g, devTag, d.Remote) },
		},
	}, nil
}

func when(on bool) func() bool { return func() bool { return on } }
