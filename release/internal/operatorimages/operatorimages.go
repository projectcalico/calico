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

// Package operatorimages checks the images this repo builds against the ones the operator deploys.
package operatorimages

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/projectcalico/calico/operator/pkg/components"
	"github.com/projectcalico/calico/release/internal/registry"
)

// notDeployed maps an image this repo publishes to the reason the operator does not deploy it.
var notDeployed = map[string]string{}

// componentImages is the operator's component list for the product this repo builds.
var componentImages = components.CalicoImages

// Check fails when an image this repo builds is absent from the operator's component list. The
// reverse is not checked: the operator also names images built outside this repo.
func Check(built []string) error {
	undeployed := missing(built, deployed())
	if len(undeployed) == 0 {
		return nil
	}
	return fmt.Errorf("the operator does not deploy images built here: %s; add each to the operator's component list, or to notDeployed with its reason",
		strings.Join(undeployed, ", "))
}

// deployed returns the image names the operator's component list carries, plus the operator's
// own image, which the list leaves out because the operator does not deploy itself.
func deployed() []string {
	comps := append(slices.Clone(componentImages), components.ComponentOperatorInit)
	out := make([]string, 0, len(comps))
	for _, c := range comps {
		out = append(out, c.Image)
	}
	return out
}

// missing returns the built images no component names, less the exceptions.
func missing(built, deployed []string) []string {
	var out []string
	for _, img := range built {
		if _, ok := notDeployed[img]; ok {
			continue
		}
		if slices.Contains(deployed, img) || slices.Contains(out, img) {
			continue
		}
		out = append(out, img)
	}
	slices.Sort(out)
	return out
}

// AllowedPaths are image paths, besides the release registries, that the operator may print.
// Each is a registry plus image path, since a release registry can share a host with them.
var AllowedPaths []string

// CheckPrinted fails when an image the operator prints, other than its own, is from neither a
// release registry nor AllowedPaths, or is from a release registry but not in published. It also
// fails when no printed image is from a release registry: an operator built for another registry
// would otherwise pass.
func CheckPrinted(printed string, registries, published []string) error {
	var unlisted, unpublished []string
	matched := 0
	for line := range strings.SplitSeq(printed, "\n") {
		ref := strings.TrimSpace(line)
		if ref == "" {
			continue
		}
		repo, _, _ := strings.Cut(ref, "@")
		if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
			repo = repo[:i]
		}
		if repo[strings.LastIndex(repo, "/")+1:] == registry.OperatorImage {
			continue
		}
		if name, ok := underAny(repo, registries); ok {
			matched++
			if !slices.Contains(published, name) {
				unpublished = append(unpublished, ref)
			}
			continue
		}
		if _, ok := underAny(repo, AllowedPaths); !ok {
			unlisted = append(unlisted, ref)
		}
	}
	var errs []error
	if len(unlisted) > 0 {
		errs = append(errs, fmt.Errorf("the operator prints images from outside the release registries %v: %s", registries, strings.Join(unlisted, ", ")))
	}
	if len(unpublished) > 0 {
		errs = append(errs, fmt.Errorf("the operator prints images the release did not publish: %s", strings.Join(unpublished, ", ")))
	}
	if matched == 0 {
		errs = append(errs, fmt.Errorf("the operator prints no image from the release registries %v", registries))
	}
	return errors.Join(errs...)
}

// underAny returns the part of repo after the first prefix it sits under. Each prefix ends at a
// path boundary, so quay.io/calico does not take in quay.io/calico-foo.
func underAny(repo string, prefixes []string) (string, bool) {
	for _, p := range prefixes {
		if rest, ok := strings.CutPrefix(repo, strings.TrimSuffix(p, "/")+"/"); ok {
			return rest, true
		}
	}
	return "", false
}
