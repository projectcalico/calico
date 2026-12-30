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
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/google/go-github/v53/github"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/version"
)

// Indicates that GitHub did receive the whole file.
const assetStateUploaded = "uploaded"

func NewAsset(path string) (Asset, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Asset{}, fmt.Errorf("sizing %s: %w", path, err)
	}
	return Asset{Path: path, Size: info.Size()}, nil
}

type Asset struct {
	Path string
	Size int64
}

func (a Asset) Name() string { return filepath.Base(a.Path) }

// Releases reads and writes a repository's GitHub releases.
type Releases struct {
	repo Repo
	svc  ReleaseService
}

// ReleaseService is the part of the GitHub releases API a release uses.
type ReleaseService interface {
	GetReleaseByTag(ctx context.Context, owner, repo, tag string) (*github.RepositoryRelease, *github.Response, error)
	CreateRelease(ctx context.Context, owner, repo string, release *github.RepositoryRelease) (*github.RepositoryRelease, *github.Response, error)
	EditRelease(ctx context.Context, owner, repo string, id int64, release *github.RepositoryRelease) (*github.RepositoryRelease, *github.Response, error)
	ListReleases(ctx context.Context, owner, repo string, opts *github.ListOptions) ([]*github.RepositoryRelease, *github.Response, error)
	GetLatestRelease(ctx context.Context, owner, repo string) (*github.RepositoryRelease, *github.Response, error)
	ListReleaseAssets(ctx context.Context, owner, repo string, id int64, opts *github.ListOptions) ([]*github.ReleaseAsset, *github.Response, error)
	DeleteReleaseAsset(ctx context.Context, owner, repo string, id int64) (*github.Response, error)
	UploadReleaseAsset(ctx context.Context, owner, repo string, id int64, opts *github.UploadOptions, file *os.File) (*github.ReleaseAsset, *github.Response, error)
}

func NewReleases(repo Repo, svc ReleaseService) (*Releases, error) {
	if err := repo.Validate(); err != nil {
		return nil, fmt.Errorf("new releases: %w", err)
	}
	return &Releases{repo: repo, svc: svc}, nil
}

func Client(r command.CommandRunner) *github.Client {
	return github.NewClient(&http.Client{Transport: &authTransport{runner: r}})
}

// Get returns the release for a tag. exists is false with a nil error when no
// release carries the tag.
func (r *Releases) Get(ctx context.Context, tag string) (*github.RepositoryRelease, bool, error) {
	rel, resp, err := r.svc.GetReleaseByTag(ctx, r.repo.Owner, r.repo.Name, tag)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("reading %s release %s: %w", r.repo, tag, err)
	}
	return rel, true, nil
}

type CreateOptions struct {
	Tag        string
	Name       string
	Body       string
	Draft      bool
	Prerelease bool
}

// Create creates a release for a tag, returning the existing one if a draft
// already carries it. A published release is an error: a release
// nobody can unpublish must not be modified.
func (r *Releases) Create(ctx context.Context, o CreateOptions) (*github.RepositoryRelease, error) {
	switch existing, found, err := r.forTag(ctx, o.Tag); {
	case err != nil:
		return nil, err
	case found && !existing.GetDraft():
		return nil, fmt.Errorf("%s release %s is already published; refusing to modify it", r.repo, o.Tag)
	case found && existing.GetPrerelease() != o.Prerelease:
		edit := &github.RepositoryRelease{Prerelease: github.Bool(o.Prerelease)}
		if _, _, err := r.svc.EditRelease(ctx, r.repo.Owner, r.repo.Name, existing.GetID(), edit); err != nil {
			return nil, fmt.Errorf("updating %s draft %s: %w", r.repo, o.Tag, err)
		}
		existing.Prerelease = edit.Prerelease
		return existing, nil
	case found:
		return existing, nil
	}

	rel, _, err := r.svc.CreateRelease(ctx, r.repo.Owner, r.repo.Name, &github.RepositoryRelease{
		TagName:    github.String(o.Tag),
		Name:       github.String(o.Name),
		Body:       github.String(o.Body),
		Draft:      github.Bool(o.Draft),
		Prerelease: github.Bool(o.Prerelease),
	})
	if err != nil {
		return nil, fmt.Errorf("creating %s release %s: %w", r.repo, o.Tag, err)
	}
	return rel, nil
}

func (r *Releases) AssetState(ctx context.Context, releaseID int64, a Asset) (complete bool, err error) {
	attached, err := r.assets(ctx, releaseID)
	if err != nil {
		return false, err
	}
	return r.reconcile(ctx, attached, a)
}

// SyncAssets ensures that the desired assets are attached to a release,
// returning those still needing an upload.
func (r *Releases) SyncAssets(ctx context.Context, releaseID int64, want []Asset) ([]Asset, error) {
	if len(want) == 0 {
		return nil, nil
	}
	attached, err := r.assets(ctx, releaseID)
	if err != nil {
		return nil, err
	}
	var missing []Asset
	for _, a := range want {
		complete, err := r.reconcile(ctx, attached, a)
		if err != nil {
			return nil, err
		}
		if !complete {
			missing = append(missing, a)
		}
	}
	return missing, nil
}

// reconcile checks if the given asset is attached and complete, removing any incomplete uploads.
func (r *Releases) reconcile(ctx context.Context, attached []*github.ReleaseAsset, a Asset) (bool, error) {
	got, complete := findAsset(attached, a)
	if complete || got == nil {
		return complete, nil
	}
	if _, err := r.svc.DeleteReleaseAsset(ctx, r.repo.Owner, r.repo.Name, got.GetID()); err != nil {
		return false, fmt.Errorf("removing incomplete asset %s: %w", a.Name(), err)
	}
	return false, nil
}

func findAsset(attached []*github.ReleaseAsset, a Asset) (*github.ReleaseAsset, bool) {
	for _, got := range attached {
		if got.GetName() != a.Name() {
			continue
		}
		// Check the size to ensure an upload is not a truncated upload
		return got, got.GetState() == assetStateUploaded && int64(got.GetSize()) == a.Size
	}
	return nil, false
}

// UploadAsset attaches one file. GitHub rejects a name the release already
// holds, so the caller removes an existing asset first.
func (r *Releases) UploadAsset(ctx context.Context, releaseID int64, path string) error {
	name := filepath.Base(path)
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	if _, _, err := r.svc.UploadReleaseAsset(ctx, r.repo.Owner, r.repo.Name, releaseID,
		&github.UploadOptions{Name: name}, f); err != nil {
		return fmt.Errorf("uploading %s: %w", name, err)
	}
	return nil
}

func (r *Releases) assets(ctx context.Context, releaseID int64) ([]*github.ReleaseAsset, error) {
	var out []*github.ReleaseAsset
	opts := &github.ListOptions{PerPage: pageSize}
	for {
		page, resp, err := r.svc.ListReleaseAssets(ctx, r.repo.Owner, r.repo.Name, releaseID, opts)
		if err != nil {
			return nil, fmt.Errorf("listing assets of %s release %d: %w", r.repo, releaseID, err)
		}
		out = append(out, page...)
		if resp == nil || resp.NextPage == 0 {
			return out, nil
		}
		opts.Page = resp.NextPage
	}
}

// find either a draft or a published release for the given tag
func (r *Releases) forTag(ctx context.Context, tag string) (*github.RepositoryRelease, bool, error) {
	if rel, found, err := r.Get(ctx, tag); err != nil || found {
		return rel, found, err
	}
	opts := &github.ListOptions{PerPage: pageSize}
	for {
		page, resp, err := r.svc.ListReleases(ctx, r.repo.Owner, r.repo.Name, opts)
		if err != nil {
			return nil, false, fmt.Errorf("listing %s releases: %w", r.repo, err)
		}
		for _, rel := range page {
			if rel.GetTagName() == tag {
				return rel, true, nil
			}
		}
		if resp == nil || resp.NextPage == 0 {
			return nil, false, nil
		}
		opts.Page = resp.NextPage
	}
}

// Publish takes a draft live. It marks the release latest only when its
// version is the newest published one, which the caller decides.
func (r *Releases) Publish(ctx context.Context, tag string, latest bool) error {
	rel, found, err := r.forTag(ctx, tag)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("no %s release %s to publish", r.repo, tag)
	}
	edit := &github.RepositoryRelease{Draft: github.Bool(false), MakeLatest: github.String(strconv.FormatBool(latest))}
	if _, _, err := r.svc.EditRelease(ctx, r.repo.Owner, r.repo.Name, rel.GetID(), edit); err != nil {
		return fmt.Errorf("publishing %s release %s: %w", r.repo, tag, err)
	}
	return nil
}

// LatestTag is the tag GitHub serves as the latest release
func (r *Releases) LatestTag(ctx context.Context) (string, error) {
	rel, resp, err := r.svc.GetLatestRelease(ctx, r.repo.Owner, r.repo.Name)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return "", nil
		}
		return "", fmt.Errorf("%s latest release: %w", r.repo, err)
	}
	return rel.GetTagName(), nil
}

const pageSize = 100

// MilestoneService lists a repository's milestones.
type MilestoneService interface {
	ListMilestones(ctx context.Context, owner, repo string, opts *github.MilestoneListOptions) ([]*github.Milestone, *github.Response, error)
}

type MilestoneState string

const (
	MilestoneOpen   MilestoneState = "open"
	MilestoneClosed MilestoneState = "closed"
	MilestoneAll    MilestoneState = "all"
)

type Milestone struct {
	Title string
	State MilestoneState
}

// GetMilestone returns ver's milestone, open or closed.
func GetMilestone(ctx context.Context, svc MilestoneService, repo Repo, ver version.Version) (Milestone, error) {
	title := ver.Milestone(defaults.ProductName)
	opts := &github.MilestoneListOptions{State: string(MilestoneAll)}
	opts.PerPage = pageSize
	for {
		page, resp, err := svc.ListMilestones(ctx, repo.Owner, repo.Name, opts)
		if err != nil {
			return Milestone{}, fmt.Errorf("list milestones in %s: %w", repo, err)
		}
		for _, m := range page {
			if m.GetTitle() == title {
				return Milestone{Title: title, State: MilestoneState(m.GetState())}, nil
			}
		}
		if resp.NextPage == 0 {
			return Milestone{}, fmt.Errorf("%s has no milestone %q", repo, title)
		}
		opts.Page = resp.NextPage
	}
}
