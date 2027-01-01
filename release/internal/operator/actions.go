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

package operator

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/images"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/steps"
)

func Build(o Operator, variants []Variant, hashrelease bool, opts ...BuildOption) error {
	s, err := newSettings(buildStep, o, validateBuild(hashrelease), opts)
	if err != nil {
		return err
	}
	if err := s.preBuildValidation(); err != nil {
		return err
	}
	return eachVariant(variants, func(v Variant) error {
		return s.run(buildTarget, v, hashrelease, nil)
	})
}

func Built(o Operator, variants []Variant, opts ...BuildOption) error {
	s, err := newSettings(buildStep, o, validateBuild(false), opts)
	if err != nil {
		return err
	}
	var missing []string
	for _, v := range variants {
		tags, err := s.builtTags(v)
		if err != nil {
			return err
		}
		for _, t := range tags {
			if _, err := s.Runner().Run("docker", []string{"image", "inspect", "--format", "{{.Id}}", t.ref()}); err != nil {
				missing = append(missing, t.ref())
			}
		}
	}
	if len(missing) > 0 {
		return s.Errorf("not built: %s", strings.Join(missing, ", "))
	}
	return nil
}

func Publish(o Operator, variants []Variant, recordsDir string, hashrelease bool, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, o, validatePublish, opts)
	if err != nil {
		return err
	}
	if s.resolve == nil {
		s.resolve = registry.ResolveDigest
	}
	// A dry run pushes nothing, so there is nothing to record.
	writeStep := PublishStep
	if s.dryRun {
		writeStep = ""
	}
	if err := s.useRecordsDir(recordsDir, writeStep); err != nil {
		return err
	}
	vars := []string{s.latch()}

	recorded := registry.DigestsByRepo(s.recordedRefs)
	return eachVariant(variants, func(v Variant) error {
		done, err := s.published(v, recorded)
		if err != nil {
			return err
		}
		if done {
			s.Logger().WithField("variant", v.Name).Info("Already published, skipping")
			return nil
		}
		if s.dryRun {
			s.Logger().WithField("variant", v.Name).Info("Dry run, not publishing operator images")
		}
		// Recorded even when the push failed, so a resume knows what landed.
		return errors.Join(s.run(publishTarget, v, hashrelease, vars), s.record(v))
	})
}

// Published fails unless every variant is in the registry at a digest recorded
// under recordsDir.
func Published(o Operator, variants []Variant, recordsDir string, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, o, validatePublish, opts)
	if err != nil {
		return err
	}
	if s.resolve == nil {
		s.resolve = registry.ResolveDigest
	}
	if err := s.useRecordsDir(recordsDir, ""); err != nil {
		return err
	}
	recorded := registry.DigestsByRepo(s.recordedRefs)
	var missing []string
	err = eachVariant(variants, func(v Variant) error {
		done, err := s.published(v, recorded)
		if err == nil && !done {
			missing = append(missing, v.Name)
		}
		return err
	})
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return s.Errorf("not published: %s", strings.Join(missing, ", "))
	}
	return nil
}

// CanPublish checks the version label of the images a publish pushes: a tag
// can name an image built for another version.
func CanPublish(o Operator, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, o, validatePublish, opts)
	if err != nil {
		return err
	}
	tags, err := s.builtTags(Variant{})
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range tags {
		out, err := s.Runner().Run("docker", []string{"inspect", `--format='{{ index .Config.Labels "org.opencontainers.image.version" }}'`, t.ref()})
		if err != nil {
			errs = append(errs, s.Errorf("get version from operator image %s: %w", t.ref(), err))
			continue
		}
		if !strings.Contains(out, o.Version) {
			errs = append(errs, s.Errorf("version does not match for image %s", t.ref()))
		}
	}
	return errors.Join(errs...)
}

// useRecordsDir reads the publish record, and writes one under writeStep when
// that is set.
func (s *settings) useRecordsDir(recordsDir, writeStep string) error {
	if recordsDir == "" {
		return nil
	}
	var err error
	if s.recordedRefs, err = outputs.ReadRefs(recordsDir, PublishStep); err != nil {
		return s.Errorf("read published operator refs: %w", err)
	}
	if writeStep == "" {
		return nil
	}
	if s.refs, err = outputs.NewRefsWriter(recordsDir, writeStep); err != nil {
		return s.Errorf("%w", err)
	}
	return nil
}

// Resolve records an operator an earlier run published. Only the first
// registry must hold each variant's release tag.
func Resolve(o Operator, variants []Variant, recordsDir string, opts ...ResolveOption) error {
	s, err := newSettings(ResolveStep, o, validateResolve, opts)
	if err != nil {
		return err
	}
	if s.resolve == nil {
		s.resolve = registry.ResolveDigest
	}
	// A resolve reaches the registry, so it records what it finds.
	if err := s.useRecordsDir(recordsDir, ResolveStep); err != nil {
		return err
	}
	var refs, missing []string
	var errs []error
	for _, v := range variants {
		found, absent, err := s.lookup(v)
		refs = append(refs, found...)
		errs = append(errs, err)
		if release := s.releaseRef(v); slices.Contains(absent, release) {
			missing = append(missing, release)
		}
	}
	if s.refs != nil {
		if err := s.refs.Add(refs...); err != nil {
			errs = append(errs, s.Errorf("recording operator images: %w", err))
		}
	}
	if len(missing) > 0 {
		errs = append(errs, s.Errorf("%w", &images.MissingError{Images: missing}))
	}
	return errors.Join(errs...)
}

func PublishBranchTag(o Operator, variants []Variant, branch string, opts ...PublishOption) error {
	s, err := newSettings(branchStep, o, validateBranch, opts)
	if err != nil {
		return err
	}
	if branch == "" {
		return s.Errorf("no branch specified")
	}
	// No manifest refers to another variant under a branch tag.
	variants = Narrow(variants, []string{standardVariant})
	vars := []string{s.latch(), env.Var(env.ImageTag, branch)}

	return eachVariant(variants, func(v Variant) error {
		return s.run(branchTagTarget, v, false, vars)
	})
}

// Variants share the operator's tree, so they run one at a time. One failing
// does not stop the rest.
func eachVariant(variants []Variant, fn func(Variant) error) error {
	var errs []error
	for _, v := range variants {
		errs = append(errs, fn(v))
	}
	return errors.Join(errs...)
}

func (s settings) latch() string {
	if s.dryRun {
		return env.True(env.DryRun)
	}
	return env.True(env.Confirm)
}

// The variant's env goes last so an inherited value cannot pick the variant.
func (s settings) run(target string, v Variant, hashrelease bool, vars []string) error {
	full, err := s.variantEnv(v, hashrelease, vars)
	if err != nil {
		return err
	}
	arches, err := images.Arches(s.Runner(), Dir(s.Operator), s.arches, full)
	if err != nil {
		return s.Errorf("%s: %w", v.Name, err)
	}

	logFields := logrus.Fields{
		"variant":    v.Name,
		"image":      image(s.Operator, v),
		"registries": s.Registries,
		"version":    s.Version,
		"arches":     arches,
	}
	s.Logger().WithFields(logFields).Infof("Running %s", target)
	if _, err := s.Make().Run(strings.Fields(target), command.WithEnv(full...), command.WithLogFile(s.LogPath(v.Name+"-"+logSlug(target)))); err != nil {
		return s.Errorf("%s for %s: %w", target, v.Name, err)
	}
	return nil
}

// The variant's env goes last so an inherited value cannot pick the variant.
func (s settings) variantEnv(v Variant, hashrelease bool, vars []string) ([]string, error) {
	product, err := productEnv(s.Operator)
	if err != nil {
		return nil, s.Errorf("%w", err)
	}
	full := s.env(hashrelease)
	full = append(full, product...)
	full = append(full, vars...)
	return append(full, v.Env...), nil
}

func logSlug(target string) string {
	return strings.ReplaceAll(target, " ", "-")
}

// A replacement, not an append hook: a product can drop or rewrite a variable.
var productEnv = func(o Operator) ([]string, error) {
	var vars []string
	if o.ProductRegistry != "" {
		reg, imagePath, err := registryParts(o.ProductRegistry)
		if err != nil {
			return nil, err
		}
		vars = append(
			vars,
			env.Var(env.CalicoRegistry, reg),
			env.Var(env.CalicoImagePath, imagePath),
		)
	}
	if o.ProductVersion != "" {
		vars = append(vars, env.Var(env.CalicoVersion, o.ProductVersion))
	}
	if opReg, opPath, err := registryParts(Registry(o)); err == nil {
		vars = append(
			vars,
			env.Var(env.OperatorImageRegistry, opReg),
			env.Var(env.OperatorImagePath, opPath),
		)
	}
	return vars, nil
}

func (s settings) env(hashrelease bool) []string {
	vars := []string{
		env.Var(env.Registry, Registry(s.Operator)),
		env.Var(env.Version, s.Version),
		env.Var(env.DevRegistries, strings.Join(s.Registries, " ")),
	}
	if !hashrelease {
		vars = append(vars, env.True(env.Release))
	}
	if len(s.arches) > 0 {
		vars = append(vars, env.Var(env.Arches, strings.Join(s.arches, " ")))
	}
	if logrus.IsLevelEnabled(logrus.DebugLevel) {
		vars = append(vars, env.True(env.Debug))
	}
	return vars
}

func (s settings) record(v Variant) error {
	if s.refs == nil {
		return nil
	}
	refs, _, err := s.lookup(v)
	if addErr := s.refs.Add(refs...); addErr != nil {
		err = errors.Join(err, s.Errorf("recording %s: %w", v.Name, addErr))
	}
	return err
}

func (s settings) lookup(v Variant) (refs, absent []string, err error) {
	tags, err := s.tags(v)
	if err != nil {
		return nil, nil, err
	}
	var errs []error
	for _, t := range tags {
		digest, exists, err := s.resolve(t.ref())
		if err != nil {
			errs = append(errs, s.Errorf("resolving %s: %w", t.ref(), err))
			continue
		}
		if !exists {
			s.Logger().WithField("image", t.ref()).Debug("Tag absent, not recording")
			absent = append(absent, t.ref())
			continue
		}
		refs = append(refs, registry.PublishedRef(t.ref(), digest))
	}
	return refs, absent, errors.Join(errs...)
}

func (s settings) published(v Variant, recorded registry.RecordedDigests) (bool, error) {
	if recorded.Empty() {
		return false, nil
	}
	tags, err := s.tags(v)
	if err != nil {
		return false, err
	}
	for _, t := range tags {
		digests := recorded.Digests(t.repo)
		if len(digests) == 0 {
			return false, nil
		}
		got, exists, err := s.resolve(t.ref())
		if err != nil {
			return false, s.Errorf("resolving %s: %w", t.ref(), err)
		}
		if !exists {
			return false, nil
		}
		if _, known := digests[got]; known {
			continue
		}
		if s.force {
			return false, nil
		}
		return false, s.Errorf(
			"%s is published at %s; this release recorded %s. Pass --force to publish anyway",
			t.ref(), got, strings.Join(slices.Sorted(maps.Keys(digests)), ", "),
		)
	}
	return true, nil
}

type tag struct {
	repo string
	tag  string
}

func (t tag) ref() string {
	return t.repo + ":" + t.tag
}

func (s settings) tags(v Variant) ([]tag, error) {
	// Arches do not depend on whether the build is a hashrelease.
	vars, err := s.variantEnv(v, true, nil)
	if err != nil {
		return nil, err
	}
	arches, err := images.Arches(s.Runner(), Dir(s.Operator), s.arches, vars)
	if err != nil {
		return nil, s.Errorf("%s: %w", v.Name, err)
	}
	var out []tag
	for _, reg := range s.Registries {
		repo := reg + "/" + image(s.Operator, v)
		out = append(out, tag{repo: repo, tag: s.Version})
		for _, arch := range arches {
			out = append(out, tag{repo: repo, tag: s.Version + "-" + arch})
		}
	}
	return out, nil
}

// builtTags is the tags a build leaves behind: only an amd64 build gets the
// bare version tag.
func (s settings) builtTags(v Variant) ([]tag, error) {
	tags, err := s.tags(v)
	if err != nil {
		return nil, err
	}
	if len(s.arches) == 0 || slices.ContainsFunc(tags, func(t tag) bool { return t.tag == s.Version+"-amd64" }) {
		return tags, nil
	}
	return slices.DeleteFunc(tags, func(t tag) bool { return t.tag == s.Version }), nil
}

func (s settings) releaseRef(v Variant) string {
	return tag{repo: s.Registries[0] + "/" + image(s.Operator, v), tag: s.Version}.ref()
}

func (s settings) preBuildValidation() error {
	if !s.validate {
		s.Logger().Warn("Skipping pre-build validation")
		return nil
	}
	dirty, err := command.Git(s.Runner()).In(Dir(s.Operator)).Dirty()
	if err != nil {
		return s.Errorf("checking if git is dirty: %w", err)
	}
	if dirty {
		return s.Errorf("there are uncommitted changes in the repository, please commit or stash them")
	}
	return nil
}

func newSettings[O any](step string, o Operator, validate func(Operator) error, opts []O) (settings, error) {
	s := settings{Operator: o, validate: true}
	s.Apply([]steps.Option{steps.WithName(step), steps.WithDir(Dir(o))})
	if err := validate(o); err != nil {
		return s, s.Errorf("%w", err)
	}
	for _, opt := range opts {
		if err := applyTo(opt, &s); err != nil {
			return s, s.Errorf("%w", err)
		}
	}
	return s, nil
}

func applyTo(opt any, s *settings) error {
	switch o := opt.(type) {
	case BuildOption:
		return o.applyBuild(s)
	case PublishOption:
		return o.applyPublish(s)
	case ResolveOption:
		return o.applyResolve(s)
	default:
		return fmt.Errorf("unknown option type %T", opt)
	}
}
