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

package pinnedversion

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectcalico/calico/release/internal/branch"
	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/hashreleaseserver"
	"github.com/projectcalico/calico/release/internal/operator"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/version"
)

const pinnedVersionFileName = "pinned_versions.yml"

const (
	apiComponentName              = "api"
	calicoComponentName           = "calico"
	FlannelComponentName          = "flannel"
	networkingCalicoComponentName = "networking-calico"
)

var FlannelComponent = registry.Component{
	Registry: "quay.io",
	Image:    "coreos/flannel",
	Version:  "v0.12.0",
}

// noImageComponents are pinned components that do not produce an image.
var noImageComponents = []string{
	apiComponentName,
	calicoComponentName,
	networkingCalicoComponentName,
}

// PinnedVersion is an entry in the pinned version file.
type PinnedVersion struct {
	Title          string                        `yaml:"title"`
	HelmRelease    string                        `yaml:"helmRelease,omitempty"`
	ManifestURL    string                        `yaml:"manifest_url,omitempty"`
	ReleaseName    string                        `yaml:"release_name,omitempty"`
	Note           string                        `yaml:"note,omitempty"`
	Branch         string                        `yaml:"branch,omitempty"`
	Hash           string                        `yaml:"full_hash,omitempty"`
	TigeraOperator registry.Component            `yaml:"tigera-operator"`
	Registry       string                        `yaml:"registry,omitempty"`
	Components     map[string]registry.Component `yaml:"components"`
}

// pin converts a file entry to the in-memory pin.
func (p *PinnedVersion) pin() *Pin {
	branch := p.Branch
	if branch == "" {
		branch = branchFromNote(p.Note)
	}
	return &Pin{
		ReleaseName:     p.ReleaseName,
		Hash:            p.Hash,
		Note:            p.Note,
		ProductVersion:  p.Title,
		ChartVersion:    p.HelmRelease,
		Operator:        p.TigeraOperator,
		ProductRegistry: cmp.Or(p.Registry, registry.DefaultProductRegistry),
		Components:      p.Components,
		branch:          branch,
	}
}

// noteBranchRe recovers the branch from a note written before the branch had a
// field of its own.
var noteBranchRe = regexp.MustCompile(`using (\S+) release branch`)

// branchFromNote is the fallback for a pin file with no branch field. The
// branch decides the publish stream, so losing it sends a release to the wrong
// one.
func branchFromNote(note string) string {
	m := noteBranchRe.FindStringSubmatch(note)
	if m == nil {
		return ""
	}
	return m[1]
}

// pinnedFrom projects a pin onto its file entry.
func pinnedFrom(p *Pin) PinnedVersion {
	return PinnedVersion{
		Title:       p.ProductVersion,
		HelmRelease: p.ChartVersion,
		Branch:      p.branch,
		ManifestURL: hashreleaseserver.HashreleaseURL(p.ReleaseName),
		ReleaseName: p.ReleaseName,
		Note:        p.Note,
		Hash:        p.Hash,
		TigeraOperator: registry.Component{
			Image:    p.Operator.Image,
			Registry: p.Operator.Registry,
			Version:  p.Operator.Version,
		},
		Registry:   p.ProductRegistry,
		Components: p.Components,
	}
}

// operatorComponent is the operator this build ships. An operator commit
// builds a different image for each product version, so a pinned operator
// repo's version carries the product version.
var operatorComponent = func(cfg Config, productVer string) (registry.Component, error) {
	c := registry.Component{
		Image:    cmp.Or(cfg.Operator.Image, operator.Image),
		Registry: cmp.Or(cfg.Operator.Registry, registry.DefaultOperatorRegistry),
		Version:  productVer,
	}
	i := slices.IndexFunc(cfg.Repos, func(r Repo) bool { return r.Component == operator.ComponentName })
	if i < 0 {
		return c, nil
	}
	v, err := cfg.Repos[i].GitVersion(cfg.runner())
	if err != nil {
		return registry.Component{}, fmt.Errorf("operator git version: %w", err)
	}
	c.Version = v + "-" + productVer
	return c, nil
}

// componentImage maps a component name to its image name.
var componentImage = func(component string) string { return component }

// productComponents contributes the product's own pinned components. A build
// with more of them replaces this.
var productComponents = calicoComponents

func calicoComponents(cfg Config, branchName, productVer string) (map[string]registry.Component, error) {
	// Only a generated pin derives a branch; a reused one never gets here.
	if cfg.ReleaseBranchPrefix == "" {
		return nil, fmt.Errorf("release branch prefix is required to generate a pin")
	}
	networkingCalico := branchName
	if branch.IsBuildBranch(branchName) {
		v, err := version.New(productVer)
		if err != nil {
			return nil, fmt.Errorf("product version: %w", err)
		}
		networkingCalico = branch.ReleaseBranch(cfg.ReleaseBranchPrefix, v)
	}
	components := map[string]registry.Component{
		apiComponentName:              {Version: productVer},
		calicoComponentName:           {Version: productVer},
		networkingCalicoComponentName: {Version: networkingCalico},
		FlannelComponentName:          FlannelComponent,
	}
	if cfg.ReleaseImages == nil {
		return nil, fmt.Errorf("release images are required to generate a pin")
	}
	imgs, err := cfg.ReleaseImages()
	if err != nil {
		return nil, fmt.Errorf("release images: %w", err)
	}
	for _, img := range imgs {
		components[img] = registry.Component{Version: productVer}
	}
	return components, nil
}

// productVersion returns the git-describe version of the product repository.
var productVersion = func(r command.CommandRunner, rootDir string) (string, error) {
	v, err := command.Git(r).In(rootDir).Version(true)
	if err != nil {
		return "", fmt.Errorf("git version: %w", err)
	}
	return v, nil
}

// repoComponents returns the components for the extra repos, and their versions for the hash.
var repoComponents = func(cr command.CommandRunner, repos []Repo) (map[string]registry.Component, error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	c := make(map[string]registry.Component, len(repos))
	for _, r := range repos {
		wg.Add(1)
		go func(r Repo) {
			defer wg.Done()
			if err := r.Validate(); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s validate: %w", r.Component, err))
				mu.Unlock()
				return
			}
			v, err := r.GitVersion(cr)
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s git version: %w", r.Component, err))
				mu.Unlock()
				return
			}
			mu.Lock()
			c[r.Component] = registry.Component{Version: v}
			mu.Unlock()
		}(r)
	}
	wg.Wait()
	if len(errs) > 0 {
		return c, fmt.Errorf("repo components: %w", errors.Join(errs...))
	}
	return c, nil
}

// hash identifies the build using product version and the versions of the extra repos.
var hash = func(productVer string, repoComponents map[string]registry.Component) string {
	names := slices.Collect(maps.Keys(repoComponents))
	slices.Sort(names)

	h := productVer
	for _, name := range names {
		h = fmt.Sprintf("%s-%s", h, repoComponents[name].Version)
	}
	return h
}

var releaseName = func(branchName, productVer string) (string, error) {
	v, err := version.New(productVer)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%s-%s", time.Now().Format("2006-01-02"), branch.PublishStream(branchName, v), RandomWord())
	return strings.ReplaceAll(name, ".", "-"), nil
}

var hashreleaseNote = func(releaseName, branch string, repos []Repo) string {
	n := fmt.Sprintf("%s - generated at %s using %s release branch",
		releaseName, time.Now().Format(time.RFC1123), branch)
	for _, r := range repos {
		if r.Branch != "" {
			n = fmt.Sprintf("%s and %s %s branch", n, r.Component, r.Branch)
		}
	}
	return n
}
