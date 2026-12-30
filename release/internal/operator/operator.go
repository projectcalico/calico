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

// Package operator builds and publishes the operator image.
package operator

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/plan"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/steps"
	"github.com/projectcalico/calico/release/internal/version"
)

const (
	Repo         = "operator"
	DevTagSuffix = "0.dev"

	// Image is the operator's image path within its registry.
	Image = defaults.TigeraOrg + "/" + registry.OperatorImage

	// ComponentName names the operator's repo when it is pinned.
	ComponentName = "operator"

	Step        = "operator"
	buildStep   = Step + "-build"
	PublishStep = Step + "-publish"
	ResolveStep = Step + "-resolve"
)

// Both run the operator branch's own release tool. Its release-build target
// only builds a tagged checkout, so it cannot build a hashrelease.
const (
	buildTarget   = "release"
	publishTarget = "release-publish"
)

const standardVariant = "standard"

var Variants = func() []Variant {
	return []Variant{{Name: standardVariant}}
}

type Variant struct {
	Name string

	Image string

	Env []string
}

// Driver is a run's operator, and its step when the run includes it.
type Driver struct {
	Operator

	// Skip leaves the operator out of the release. A step on the plan's skip
	// list is still in it, published by an earlier run.
	Skip bool

	Preflight, Do, Verify func() error
}

func (d Driver) Node() plan.Node {
	return plan.Node{
		Name:      Step,
		When:      func() bool { return !d.Skip },
		Preflight: d.Preflight,
		// A plan rejects a node with a nil Do, even one that is off.
		Do:     func() error { return d.Do() },
		Verify: d.Verify,
	}
}

type Product struct {
	RepoRoot string
	Registry string
	Version  string
}

type Operator struct {
	Dir      string
	Version  string
	Image    string
	Registry string

	Product Product
}

func Component(o Operator, v Variant) registry.Component {
	return registry.Component{
		Registry: o.Registry,
		Image:    image(o, v),
		Version:  o.Version,
	}
}

func image(o Operator, v Variant) string {
	if v.Image != "" {
		return v.Image
	}
	return o.Image
}

func validate(o Operator) error {
	var errs []error
	if o.Dir == "" {
		errs = append(errs, fmt.Errorf("no operator checkout specified"))
	} else if _, err := os.Stat(o.Dir); err != nil {
		errs = append(errs, fmt.Errorf("operator checkout: %w", err))
	}
	if o.Version == "" {
		errs = append(errs, fmt.Errorf("no version specified"))
	}
	return errors.Join(errs...)
}

// The operator bakes in the tags of the images it deploys, so a build that
// guessed them would name images that were never published.
func validateBuild(hashrelease bool) func(Operator) error {
	return func(o Operator) error {
		errs := []error{validate(o), validateImage(o)}
		// The operator's release tool takes the image's first segment as the
		// path the built operator pulls its own init image from.
		if path, name, _ := strings.Cut(o.Image, "/"); o.Image != "" && (path == "" || name == "" || strings.Contains(name, "/")) {
			errs = append(errs, fmt.Errorf("operator image %q must be one path segment and a name, as in %s", o.Image, Image))
		}
		if o.Product.Registry == "" {
			errs = append(errs, fmt.Errorf("no product registry specified"))
		}
		if hashrelease && o.Product.Version == "" {
			errs = append(errs, fmt.Errorf("hashrelease requires the product version to be specified"))
		}
		return errors.Join(errs...)
	}
}

// A resolve only looks the image up, so it needs no tree.
var validateResolve = func(o Operator) error {
	errs := []error{validateImage(o)}
	if o.Version == "" {
		errs = append(errs, fmt.Errorf("no version specified"))
	}
	return errors.Join(errs...)
}

var validatePublish = func(o Operator) error {
	errs := []error{validate(o)}
	errs = append(errs, validateImage(o))
	return errors.Join(errs...)
}

func validateImage(o Operator) error {
	var errs []error
	if o.Image == "" {
		errs = append(errs, fmt.Errorf("no operator image specified"))
	}
	if o.Registry == "" {
		errs = append(errs, fmt.Errorf("no operator registry specified"))
	}
	return errors.Join(errs...)
}

// Both parts keep the trailing slash the make targets join on.
func registryParts(fullRegistry string) (reg string, imagePath string, err error) {
	var parts []string
	for _, part := range strings.Split(fullRegistry, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) < 2 {
		return "", "", fmt.Errorf("failed to parse registry %q: it needs a path, as in quay.io/calico", fullRegistry)
	}
	return strings.Join(parts[:len(parts)-1], "/") + "/", parts[len(parts)-1] + "/", nil
}

type settings struct {
	Operator

	dryRun bool

	validate bool

	arches []string

	refs steps.RefRecorder

	resolve registry.DigestResolver

	// recordedRefs is what an earlier run published, which a resume skips.
	recordedRefs []string

	force bool

	steps.Step
}

type (
	BuildOption   interface{ applyBuild(*settings) error }
	PublishOption interface{ applyPublish(*settings) error }
	ResolveOption interface{ applyResolve(*settings) error }

	LookupOption interface {
		PublishOption
		ResolveOption
	}

	Option interface {
		BuildOption
		PublishOption
		ResolveOption
	}
)

var (
	_ Option        = setting(nil)
	_ BuildOption   = buildSetting(nil)
	_ PublishOption = publishSetting(nil)
	_ LookupOption  = lookupSetting(nil)
)

type setting func(*settings) error

func (f setting) applyBuild(s *settings) error   { return f(s) }
func (f setting) applyPublish(s *settings) error { return f(s) }
func (f setting) applyResolve(s *settings) error { return f(s) }

type buildSetting func(*settings) error

func (f buildSetting) applyBuild(s *settings) error { return f(s) }

type publishSetting func(*settings) error

func (f publishSetting) applyPublish(s *settings) error { return f(s) }

type lookupSetting func(*settings) error

func (f lookupSetting) applyPublish(s *settings) error { return f(s) }
func (f lookupSetting) applyResolve(s *settings) error { return f(s) }

func WithRunner(r command.CommandRunner) Option {
	return setting(func(s *settings) error {
		s.Apply([]steps.Option{steps.WithRunner(r)})
		return nil
	})
}

func WithLogsDir(dir string) Option {
	return setting(func(s *settings) error {
		s.Apply([]steps.Option{steps.WithLogsDir(dir)})
		return nil
	})
}

func WithArches(arches ...string) Option {
	return setting(func(s *settings) error {
		s.arches = arches
		return nil
	})
}

// Gates the pre-build checks only; the verbs always validate their config.
func WithValidation(validate bool) BuildOption {
	return buildSetting(func(s *settings) error {
		s.validate = validate
		return nil
	})
}

func WithDryRun(dryRun bool) PublishOption {
	return publishSetting(func(s *settings) error {
		s.dryRun = dryRun
		return nil
	})
}

func WithResolver(resolve registry.DigestResolver) LookupOption {
	return lookupSetting(func(s *settings) error {
		if resolve == nil {
			return fmt.Errorf("no resolver given")
		}
		s.resolve = resolve
		return nil
	})
}

// WithForce republishes a variant whose published digest is not one the record
// holds; without it that difference is an error.
func WithForce(force bool) PublishOption {
	return publishSetting(func(s *settings) error {
		s.force = force
		return nil
	})
}

func DigestSource(recordsDir string) (registry.DigestSource, error) {
	return outputs.DigestSourceFor(recordsDir, PublishStep, ResolveStep)
}

// Metadata is the operator's section of the release metadata.
func Metadata(recordsDir string, c registry.Component, d outputs.Digests) (outputs.Component, error) {
	src, err := DigestSource(recordsDir)
	if err != nil {
		return outputs.Component{}, err
	}
	ref := c.String()
	digest, err := d.Of(src, ref)
	if err != nil {
		return outputs.Component{}, err
	}
	return outputs.Component{Version: c.Version, Image: ref, Digest: digest}, nil
}

// DetermineVersion is the operator's next release, from the describe of its checkout in dir.
func DetermineVersion(runner command.CommandRunner, dir, devTagSuffix string) (version.Version, error) {
	describe, err := command.Git(runner).In(dir).Version(true)
	if err != nil {
		return version.Version{}, fmt.Errorf("operator git version: %w", err)
	}
	v, err := version.New(describe)
	if err != nil {
		return version.Version{}, fmt.Errorf("parse operator git version: %w", err)
	}
	return version.DetermineReleaseVersion(v, devTagSuffix)
}
