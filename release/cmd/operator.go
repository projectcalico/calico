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

package main

import (
	"cmp"
	"fmt"

	cli "github.com/urfave/cli/v3"

	"github.com/projectcalico/calico/release/internal/github"
	"github.com/projectcalico/calico/release/internal/manifests"
	"github.com/projectcalico/calico/release/internal/operator"
	"github.com/projectcalico/calico/release/internal/pinnedversion"
	"github.com/projectcalico/calico/release/internal/registry"
)

var operatorBuildOptions = func(c *cli.Command, logsDir string) []operator.BuildOption {
	return []operator.BuildOption{
		operator.WithRunner(commandRunner),
		operator.WithLogsDir(logsDir),
		operator.WithArches(c.StringSlice(archFlag.Name)...),
		operator.WithValidation(c.Bool(validationFlag.Name)),
	}
}

var operatorPublishOptions = func(c *cli.Command, logsDir string) []operator.PublishOption {
	return []operator.PublishOption{
		operator.WithRunner(commandRunner),
		operator.WithLogsDir(logsDir),
		operator.WithArches(c.StringSlice(archFlag.Name)...),
		operator.WithDryRun(c.Bool(localFlag.Name)),
		operator.WithResolver(registryDigestResolver),
		operator.WithForce(c.Bool(forceFlag.Name)),
	}
}

func operatorBuildDriver(c *cli.Command, o operator.Operator, variants []operator.Variant, hashrelease bool, logsDir string) operator.Driver {
	d := operator.Driver{Operator: o, Skip: !c.Bool(operatorFlagName)}
	if d.Skip {
		return d
	}
	d.Do = func() error {
		return operator.Build(o, variants, hashrelease, operatorBuildOptions(c, logsDir)...)
	}
	d.Verify = func() error {
		return operator.Built(o, variants, operatorBuildOptions(c, logsDir)...)
	}
	return d
}

func operatorPublishDriver(c *cli.Command, o operator.Operator, variants []operator.Variant, hashrelease bool, recordsDir, logsDir string) operator.Driver {
	d := operator.Driver{Operator: o, Skip: !c.Bool(operatorFlagName)}
	if d.Skip {
		return d
	}
	if c.Bool(validationFlag.Name) {
		d.Preflight = func() error {
			return operator.CanPublish(o,
				operator.WithRunner(commandRunner),
				operator.WithArches(c.StringSlice(archFlag.Name)...))
		}
	}
	d.Do = func() error {
		return operator.Publish(o, variants, recordsDir, hashrelease, operatorPublishOptions(c, logsDir)...)
	}
	d.Verify = func() error {
		return operator.Published(o, variants, recordsDir,
			operator.WithArches(c.StringSlice(archFlag.Name)...),
			operator.WithResolver(registryDigestResolver))
	}
	return d
}

var operatorRegistry = func(c *cli.Command) string {
	return cmp.Or(c.String(operatorRegistryFlag.Name), registry.DefaultOperatorRegistry)
}

var operatorImage = func(c *cli.Command) string {
	return cmp.Or(c.String(operatorImageFlag.Name), operator.Image)
}

var operatorVariants = func(_ *cli.Command) []operator.Variant {
	return operator.Variants()
}

// The repo is nil unless the command includes the operator.
var releaseOperator = func(cfg *Config, c *cli.Command) (*operator.Operator, *github.LocalRepo, error) {
	ver, operatorVer, err := manifests.Versions(commandRunner, cfg.RepoRootDir)
	if err != nil {
		return nil, nil, err
	}
	// The operator's release tool only releases a checkout of its version tag,
	// so the tag must exist before a release builds.
	repo := operatorRepo(cfg, c)
	if repo != nil {
		repo.Branch = operatorVer.String()
	}
	return &operator.Operator{
		Dir:      repo.Dir(),
		Version:  operatorVer.String(),
		Image:    operatorImage(c),
		Registry: operatorRegistry(c),
		Product: operator.Product{
			RepoRoot: cfg.RepoRootDir,
			Version:  ver.String(),
			Registry: productRegistry(c),
		},
	}, repo, nil
}

var pinnedOperator = func(cfg *Config, c *cli.Command, pinned registry.Component, productVersion string) operator.Operator {
	return operator.Operator{
		Dir:      operatorRepo(cfg, c).Dir(),
		Version:  pinned.Version,
		Image:    cmp.Or(c.String(operatorImageFlag.Name), pinned.Image, operator.Image),
		Registry: cmp.Or(c.String(operatorRegistryFlag.Name), pinned.Registry, registry.DefaultOperatorRegistry),
		Product: operator.Product{
			RepoRoot: cfg.RepoRootDir,
			Version:  productVersion,
			Registry: productRegistry(c),
		},
	}
}

// operatorRepo is nil unless the command includes the operator.
func operatorRepo(cfg *Config, c *cli.Command, opts ...github.CheckoutOption) *github.LocalRepo {
	if !c.Bool(operatorFlagName) && !c.Bool(hashreleaseFlag.Name) {
		return nil
	}
	return github.Checkout(cfg.TmpDir, append([]github.CheckoutOption{
		github.WithRepo(github.Repo{
			Owner:  c.String(operatorOrgFlag.Name),
			Name:   c.String(operatorRepoFlag.Name),
			Branch: c.String(operatorBranchFlag.Name),
			Remote: c.String(operatorRemoteFlag.Name),
		}),
		github.WithRunner(commandRunner),
	}, opts...)...)
}

func operatorPinRepo(repo *github.LocalRepo) pinnedversion.Repo {
	return pinnedversion.Repo{
		Component: operator.ComponentName,
		Dir:       repo.Dir(),
		Branch:    repo.Branch,
		Clone:     repo.Clone,
	}
}

func operatorCheckout(cfg *Config, c *cli.Command, opts ...github.CheckoutOption) (*github.LocalRepo, error) {
	repo := operatorRepo(cfg, c, opts...)
	if repo == nil {
		return nil, fmt.Errorf("the operator is not included: --%s is off", operatorFlagName)
	}
	if err := repo.Clone(); err != nil {
		return nil, fmt.Errorf("clone operator repo: %w", err)
	}
	return repo, nil
}
