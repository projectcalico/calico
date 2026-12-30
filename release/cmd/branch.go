// Copyright (c) 2024-2026 Tigera, Inc. All rights reserved.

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
	"context"
	"fmt"
	"slices"

	cli "github.com/urfave/cli/v3"

	"github.com/projectcalico/calico/release/internal/branch"
	"github.com/projectcalico/calico/release/internal/plan"
	"github.com/projectcalico/calico/release/pkg/manager/calico"
)

// The branch command suite is used to manage branches.
func branchCommand(cfg *Config) *cli.Command {
	return &cli.Command{
		Name:     "branch",
		Aliases:  []string{"br"},
		Usage:    "Manage branches.",
		Commands: branchSubCommands(cfg),
	}
}

var branchSubCommands = func(cfg *Config) []*cli.Command {
	return []*cli.Command{
		branchCutCommand(cfg),
	}
}

var branchCutFlags = []cli.Flag{
	orgFlag, repoFlag, repoRemoteFlag,
	mainBranchFlag, releaseBranchPrefixFlag, devTagSuffixFlag,
	localFlag, validationFlag, branchCheckFlag, planFlag,
}

func branchCutCommand(cfg *Config) *cli.Command {
	return &cli.Command{
		Name:  "cut",
		Usage: "Cut a new release branch",
		Flags: append(slices.Clone(branchCutFlags), skipFlag(branch.StepNames())),
		Action: func(_ context.Context, c *cli.Command) error {
			configureLogging("branch-cut.log")
			return cutBranch(cfg, c, branchCutOptions(cfg, c))
		},
	}
}

var cutBranch = func(_ *Config, _ *cli.Command, opts []calico.Option) error {
	m, err := calico.NewManager(opts...)
	if err != nil {
		return fmt.Errorf("calico manager: %w", err)
	}
	return m.CutBranch()
}

func branchCutOptions(cfg *Config, c *cli.Command) []calico.Option {
	return []calico.Option{
		calico.WithRepo(c.String(orgFlag.Name), c.String(repoFlag.Name), c.String(repoRemoteFlag.Name)),
		calico.WithRepoRoot(cfg.RepoRootDir),
		calico.WithReleaseBranchPrefix(c.String(releaseBranchPrefixFlag.Name)),
		calico.WithMainBranch(c.String(mainBranchFlag.Name)),
		calico.WithDevTagIdentifier(c.String(devTagSuffixFlag.Name)),
		calico.WithValidation(c.Bool(validationFlag.Name)),
		calico.WithReleaseBranchValidation(c.Bool(branchCheckFlag.Name)),
		calico.WithPlanOptions(plan.Options{
			Preview: c.Bool(planFlag.Name),
			Local:   c.Bool(localFlag.Name),
			Skip:    skipSet(c.StringSlice(skipFlagName)),
		}),
	}
}

func skipSet(ss []string) map[string]bool {
	out := make(map[string]bool, len(ss))
	for _, s := range ss {
		out[s] = true
	}
	return out
}
