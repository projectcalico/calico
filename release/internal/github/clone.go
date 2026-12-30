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

package github

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/projectcalico/calico/release/internal/command"
)

var ErrNotCloned = errors.New("not cloned")

// LocalRepo is a clone of a repository outside this one.
type LocalRepo struct {
	Repo

	tmpDir string
	runner command.CommandRunner
	reuse  bool
	err    error

	once     sync.Once
	cloneErr error
}

type CheckoutOption func(*LocalRepo) error

func WithRepo(r Repo) CheckoutOption {
	return func(c *LocalRepo) error {
		c.Repo = r
		return nil
	}
}

func WithRunner(r command.CommandRunner) CheckoutOption {
	return func(c *LocalRepo) error {
		c.runner = r
		return nil
	}
}

// ReuseClone keeps a clone already in Dir, so a step after a build sees the
// commit the build did. A clone on another branch moves to the remote's
// Branch.
var ReuseClone CheckoutOption = func(c *LocalRepo) error {
	c.reuse = true
	return nil
}

// Checkout never fails: an option's error comes back from Clone.
func Checkout(tmpDir string, opts ...CheckoutOption) *LocalRepo {
	c := &LocalRepo{tmpDir: tmpDir}
	for _, o := range opts {
		if err := o(c); err != nil {
			c.err = errors.Join(c.err, err)
		}
	}
	return c
}

// Dir is where the clone is, or will be.
func (c *LocalRepo) Dir() string {
	if c == nil || c.tmpDir == "" {
		return ""
	}
	return filepath.Join(c.tmpDir, c.Name)
}

// Validate returns ErrNotCloned when the settings are valid but Dir does not
// exist yet.
func (c *LocalRepo) Validate() error {
	errs := []error{c.Repo.Validate()}
	if c.tmpDir == "" {
		errs = append(errs, fmt.Errorf("no tmp dir specified"))
	}
	if c.Name != "" && (c.Name == "." || c.Name == ".." || strings.ContainsRune(c.Name, filepath.Separator)) {
		errs = append(errs, fmt.Errorf("repository name %q is not one path element", c.Name))
	}
	if c.Branch == "" {
		errs = append(errs, fmt.Errorf("no %s branch specified", c.Name))
	}
	if c.Remote == "" {
		errs = append(errs, fmt.Errorf("no %s remote specified", c.Name))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if _, err := os.Stat(c.Dir()); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", c.Dir(), ErrNotCloned)
	} else if err != nil {
		return err
	}
	return nil
}

// Clone clones once per LocalRepo.
func (c *LocalRepo) Clone() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() { c.cloneErr = c.clone() })
	return c.cloneErr
}

// A fresh clone replaces any earlier one, which can hold a dry run's tags.
// Blobs load on demand, but history is kept for describe.
func (c *LocalRepo) clone() error {
	if c.err != nil {
		return c.err
	}
	err := c.Validate()
	if err == nil && c.reuse {
		return c.switchBranch()
	}
	if err != nil && !errors.Is(err, ErrNotCloned) {
		return err
	}
	if err := os.RemoveAll(c.Dir()); err != nil {
		return fmt.Errorf("remove %s: %w", c.Dir(), err)
	}
	if err := os.MkdirAll(c.tmpDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", c.tmpDir, err)
	}
	if _, err := command.Git(command.Runner(c.runner)).In(c.tmpDir).Run(
		"clone", "--filter=blob:none", "--origin", c.Remote, "--branch", c.Branch, c.CloneURL(), c.Name,
	); err != nil {
		return fmt.Errorf("clone %s %s: %w", c.FullName(), c.Branch, err)
	}
	return nil
}

func (c *LocalRepo) switchBranch() error {
	git := command.Git(command.Runner(c.runner)).In(c.Dir())
	head, err := git.Branch()
	if err != nil {
		return fmt.Errorf("%s branch: %w", c.Dir(), err)
	}
	if strings.TrimSpace(head) == c.Branch {
		return nil
	}
	if _, err := git.Run("fetch", c.Remote, c.Branch); err != nil {
		return fmt.Errorf("fetch %s %s: %w", c.Remote, c.Branch, err)
	}
	if _, err := git.Run("switch", "--force-create", c.Branch, "FETCH_HEAD"); err != nil {
		return fmt.Errorf("switch %s to %s: %w", c.Dir(), c.Branch, err)
	}
	return nil
}
