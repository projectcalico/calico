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
	"context"
	"fmt"
	"strings"

	"github.com/google/go-github/v53/github"
	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
)

const releaseTeam = "release-team"

const SkipMergeBotLabel = "skip-bot-cherry-pick"

var (
	InternalPRLabels = []string{"release-note-not-required", "docs-not-required"}
	MergePRLabels    = []string{"merge-when-ready", "delete-branch"}
)

// PullRequest is a pull request within one repository. Its title and body come
// from the head branch's newest commit.
type PullRequest struct {
	Repo   Repo
	Base   string
	Head   string
	Labels []string

	RepoRoot string
	Runner   command.CommandRunner

	api *github.Client
}

func (p PullRequest) client() *github.Client {
	if p.api != nil {
		return p.api
	}
	return Client(p.Runner)
}

// Open opens the pull request, or leaves one that is already open alone.
func (p PullRequest) Open() error {
	if err := p.Repo.Validate(); err != nil {
		return fmt.Errorf("open PR from %s: %w", p.Head, err)
	}
	ctx, client := context.Background(), p.client()
	existing, err := p.find(ctx, client)
	if err != nil {
		return err
	}
	if existing != nil {
		logrus.WithField("PR", existing.GetHTMLURL()).Warn("PR already exists, skipping creation")
		return nil
	}
	g := command.Git(command.Runner(p.Runner)).In(p.RepoRoot)
	if _, err := g.Run("fetch", p.Repo.Remote, "refs/heads/"+p.Head); err != nil {
		return fmt.Errorf("fetch %s: %w", p.Head, err)
	}
	msg, err := g.Run("log", "-1", "--format=%B", "FETCH_HEAD")
	if err != nil {
		return fmt.Errorf("read the newest commit on %s: %w", p.Head, err)
	}
	title, body, _ := strings.Cut(strings.TrimSpace(msg), "\n")
	pr, _, err := client.PullRequests.Create(ctx, p.Repo.Owner, p.Repo.Name, &github.NewPullRequest{
		Title: github.String(title),
		Body:  github.String(strings.TrimSpace(body)),
		Base:  github.String(p.Base),
		Head:  github.String(p.Head),
	})
	if err != nil {
		return fmt.Errorf("create PR from %s to %s: %w", p.Head, p.Base, err)
	}
	logrus.WithField("PR", pr.GetHTMLURL()).Info("Opened PR")

	// A fork has neither the team nor the labels.
	if !p.Repo.Is(DefaultRepo()) {
		return nil
	}
	if len(p.Labels) > 0 {
		if _, _, err := client.Issues.AddLabelsToIssue(ctx, p.Repo.Owner, p.Repo.Name, pr.GetNumber(), p.Labels); err != nil {
			return fmt.Errorf("%s is open without its labels, add %s by hand: %w", pr.GetHTMLURL(), strings.Join(p.Labels, ", "), err)
		}
	}
	reviewers := github.ReviewersRequest{TeamReviewers: []string{releaseTeam}}
	if _, _, err := client.PullRequests.RequestReviewers(ctx, p.Repo.Owner, p.Repo.Name, pr.GetNumber(), reviewers); err != nil {
		return fmt.Errorf("%s is open without a reviewer, request %s by hand: %w", pr.GetHTMLURL(), releaseTeam, err)
	}
	return nil
}

// Opened fails unless the pull request is open.
func (p PullRequest) Opened() error {
	pr, err := p.find(context.Background(), p.client())
	if err != nil {
		return err
	}
	if pr == nil {
		return fmt.Errorf("no open PR from %s to %s", p.Head, p.Base)
	}
	return nil
}

// find returns nil when no such pull request is open.
func (p PullRequest) find(ctx context.Context, client *github.Client) (*github.PullRequest, error) {
	prs, _, err := client.PullRequests.List(ctx, p.Repo.Owner, p.Repo.Name, &github.PullRequestListOptions{
		State: "open",
		Base:  p.Base,
		// GitHub ignores a head filter that names no owner.
		Head: p.Repo.Owner + ":" + p.Head,
	})
	if err != nil {
		return nil, fmt.Errorf("list open PRs from %s: %w", p.Head, err)
	}
	if len(prs) == 0 {
		return nil, nil
	}
	return prs[0], nil
}
