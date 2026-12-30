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

package images

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/archives"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/fsutil"
	"github.com/projectcalico/calico/release/internal/imagescanner"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/steps"
)

func Build(repoRoot, version string, variants []Variant, opts ...BuildOption) error {
	s, err := newSettings(buildStep, repoRoot, version, variants, opts)
	if err != nil {
		return err
	}

	units := s.units(s.env())
	s.Logger().WithFields(logrus.Fields{"images": len(units), "arches": s.Arches}).Info("Building container images")
	if _, err := s.runUnits(units); err != nil {
		return err
	}
	s.Logger().Info("Finished building container images")
	if s.pruneCache {
		if _, err := s.docker([]string{"builder", "prune", "--all", "--force"}); err != nil {
			s.Logger().WithError(err).Warn("Failed to prune the build cache")
		}
	}
	return nil
}

// Built skips Windows images: their tars are named by git describe, which a
// later tag changes.
func Built(repoRoot, version string, variants []Variant, opts ...BuildOption) error {
	s, err := newSettings(buildStep, repoRoot, version, StandardVariants(variants), opts)
	if err != nil {
		return err
	}
	_, err = steps.Go(s.units(s.env()), s.unitBuilt)
	return err
}

func (s settings) unitBuilt(u unit) (bool, error) {
	refs, err := s.builtRefs(u)
	if err != nil {
		return false, err
	}
	var missing []string
	for _, ref := range refs {
		if _, err := s.docker([]string{"image", "inspect", "--format", "{{.Id}}", ref}); err != nil {
			missing = append(missing, ref)
		}
	}
	if len(missing) > 0 {
		return false, s.Errorf("%w", &MissingError{Images: missing})
	}
	return true, nil
}

// builtRefs is the images a build of u leaves in the local store.
func (s settings) builtRefs(u unit) ([]string, error) {
	names, err := s.imageNames(u)
	if err != nil {
		return nil, err
	}
	tags, err := s.unitTags(u)
	if err != nil {
		return nil, err
	}
	if len(s.Arches) > 0 && !slices.Contains(tags, tags[0]+"-amd64") {
		// Only an amd64 build gets the bare version tag, which unitTags lists first.
		tags = tags[1:]
	}
	var refs []string
	for _, reg := range s.Registries {
		for _, name := range names {
			for _, tag := range tags {
				refs = append(refs, fmt.Sprintf("%s/%s:%s", reg, name, tag))
			}
		}
	}
	return refs, nil
}

// CanPublish checks the version label of the images a publish pushes: a tag
// can name an image built for another version.
func CanPublish(repoRoot, version string, variants []Variant, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, repoRoot, version, StandardVariants(variants), opts)
	if err != nil {
		return err
	}
	_, err = steps.Go(s.units(s.env()), s.unitVersion)
	return err
}

func (s settings) unitVersion(u unit) (bool, error) {
	refs, err := s.builtRefs(u)
	if err != nil {
		return false, err
	}
	var errs []error
	for _, ref := range refs {
		out, err := s.docker([]string{"image", "inspect", "--format", `{{ index .Config.Labels "org.opencontainers.image.version" }}`, ref})
		if err != nil {
			errs = append(errs, s.Errorf("get version from image %s: %w", ref, err))
			continue
		}
		if !strings.Contains(out, s.Version) {
			errs = append(errs, s.Errorf("version does not match for image %s", ref))
		}
	}
	return len(errs) == 0, errors.Join(errs...)
}

// Archive returns a contributor per image directory, so the release archive
// can drop one directory's tars before saving the next. It validates when
// called, so a bad version fails before any build rather than at staging.
func Archive(repoRoot, version string, imageDirs []string, opts ...ArchiveOption) ([]archives.Contributor, error) {
	s, err := newSettings(archiveStep, repoRoot, version, NarrowVariants(StandardVariants(PublishVariants), imageDirs), opts)
	if err != nil {
		return nil, err
	}
	if len(s.Registries) == 0 {
		return nil, s.Errorf("no registry to archive images from")
	}
	units := s.units(s.env())
	out := make([]archives.Contributor, 0, len(units))
	for _, u := range units {
		out = append(out, archiver{s: s, u: u})
	}
	return out, nil
}

var _ archives.Contributor = archiver{}

type archiver struct {
	s settings
	u unit
}

func (a archiver) Name() string {
	return filepath.Join("images", a.u.dir)
}

func (a archiver) Contribute(dir string) error {
	s := a.s
	if dir == "" {
		return s.Errorf("no directory to write images to")
	}
	dest := filepath.Join(dir, "images")
	if err := os.MkdirAll(dest, fsutil.DirPerms); err != nil {
		return fmt.Errorf("creating images dir %s: %w", dest, err)
	}
	// Images come from the first registry: an archive holds one copy, whichever
	// registry it is pulled from.
	return saveUnit(s, a.u, s.Registries[0], dest)
}

func saveUnit(s settings, u unit, reg, dest string) error {
	names, err := s.imageNames(u)
	if err != nil {
		return s.Errorf("%w", err)
	}
	for _, name := range names {
		image := fmt.Sprintf("%s/%s:%s", reg, name, s.Version)
		if err := save(s, image, filepath.Join(dest, name+".tar")); err != nil {
			return s.Errorf("%w", err)
		}
	}
	return nil
}

var publishEnv = func(s settings) []string {
	vars := append(s.env(),
		env.True(env.Release),
		env.Var(env.ReleaseTag, s.Version),
	)
	if s.confirm {
		vars = append(vars, env.True(env.Confirm))
	} else {
		vars = append(vars, env.True(env.DryRun))
	}
	if s.retag != nil {
		// Retagging inverts DEV_REGISTRIES: it becomes the source, so the
		// destination has to be named separately.
		vars = append(vars,
			env.True(env.ImageOnly),
			env.Var(env.DevTag, s.retag.tag),
			env.Var(env.DevRegistries, s.retag.registry),
			env.Var(env.ReleaseRegistries, strings.Join(s.Registries, " ")),
		)
		if s.retag.skipDev {
			vars = append(vars, env.True(env.SkipDevImageRetag))
		}
	}
	return vars
}

// confirm latches the push: without it the make targets run as a dry run, so it
// is an argument rather than an option a caller can forget.
func Publish(repoRoot, version string, variants []Variant, recordsDir string, confirm bool, resolve registry.DigestResolver, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, repoRoot, version, variants, opts)
	if err != nil {
		return err
	}
	if len(s.Registries) == 0 {
		return s.Errorf("no registries to publish to")
	}
	if resolve == nil {
		return s.Errorf("no digest resolver given")
	}
	s.resolve = resolve
	s.confirm = confirm
	// A dry run reaches no registry, so anything it recorded would claim images
	// exist when they do not.
	if !confirm {
		s.refs = nil
	} else if err := s.useRecordsDir(recordsDir, PublishStep); err != nil {
		return err
	}
	// An earlier run of this release records what it published, so a resume
	// skips the units already done.
	if recordsDir != "" {
		if s.recordedRefs, err = outputs.ReadRefs(recordsDir, PublishStep); err != nil {
			return s.Errorf("read published image refs: %w", err)
		}
	}

	unscanned, depErr := s.runDependencies()
	units, err := pending(s, s.units(publishEnv(s)))
	if err != nil {
		return errors.Join(depErr, err)
	}
	if s.retag != nil {
		checkRetag(s, units)
	}
	if len(units) == 0 {
		s.Logger().Info("Every image is already published")
		if depErr != nil {
			return depErr
		}
		sendImagesToISS(s, unscanned)
		return nil
	}
	s.Logger().WithFields(logrus.Fields{"images": len(units), "arches": s.Arches}).Info("Publishing container images")
	finished, publishErr := s.runUnits(units)

	// Record before reporting a failure: a partial publish is exactly the run
	// whose record decides what a resume still has to do.
	if err := record(s, finished); err != nil {
		return errors.Join(depErr, publishErr, err)
	}
	if err := errors.Join(depErr, publishErr); err != nil {
		return err
	}
	s.Logger().Info("Finished publishing container images")

	sendImagesToISS(s, unscanned)
	return nil
}

// Published is read-only: it checks the registries against what Publish
// recorded, so a tag pushed by another run does not count.
func Published(repoRoot, version string, variants []Variant, recordsDir string, resolve registry.DigestResolver, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, repoRoot, version, variants, opts)
	if err != nil {
		return err
	}
	return s.recorded(PublishStep, recordsDir, resolve, s.units(publishEnv(s)))
}

func (s settings) recorded(step, recordsDir string, resolve registry.DigestResolver, units []unit) error {
	if len(s.Registries) == 0 {
		return s.Errorf("no registries to check")
	}
	if resolve == nil {
		return s.Errorf("no digest resolver given")
	}
	s.resolve = resolve
	var err error
	if s.recordedRefs, err = outputs.ReadRefs(recordsDir, step); err != nil {
		return s.Errorf("read recorded image refs: %w", err)
	}
	done, err := steps.Go(units, s.unitStateAgainst(registry.DigestsByRepo(s.recordedRefs)))
	if err != nil {
		return s.Errorf("%w", err)
	}
	var missing []string
	for i, u := range units {
		if !done[i] {
			missing = append(missing, u.variant+"/"+u.dir)
		}
	}
	if len(missing) > 0 {
		return s.Errorf("not recorded: %s", strings.Join(missing, ", "))
	}
	return nil
}

// A wrapping step's own recorder wins: it records under that step's name.
func (s *settings) useRecordsDir(recordsDir, step string) error {
	if s.refs != nil || recordsDir == "" {
		return nil
	}
	refs, err := outputs.NewRefsWriter(recordsDir, step)
	if err != nil {
		return s.Errorf("%w", err)
	}
	s.refs = refs
	return nil
}

// Resolve records already published images a release uses.
// A missing image fails only once the rest are recorded.
func Resolve(repoRoot, version string, variants []Variant, recordsDir string, resolve registry.DigestResolver, opts ...ResolveOption) error {
	s, err := newSettings(ResolveStep, repoRoot, version, variants, opts)
	if err != nil {
		return err
	}
	if len(s.Registries) == 0 {
		return s.Errorf("no registries to resolve images in")
	}
	if resolve == nil {
		return s.Errorf("no digest resolver given")
	}

	s.resolve = resolve
	// A resolve reaches the registry, so it records what it finds.
	if err := s.useRecordsDir(recordsDir, ResolveStep); err != nil {
		return err
	}

	unscanned, depErr := s.runDependencies()
	units := s.units(s.env())
	s.Logger().WithFields(logrus.Fields{"images": len(units), "arches": s.Arches}).Info("Resolving container images")
	got, lookupErr := steps.GoLimit(units, lookupLimit, s.lookup)

	errs := []error{depErr}
	if lookupErr != nil {
		errs = append(errs, s.Errorf("%w", lookupErr))
	}
	if err := s.addRefs(got); err != nil {
		errs = append(errs, s.Errorf("%w", err))
	}
	var missing []string
	for _, r := range got {
		missing = append(missing, r.missing...)
	}
	if len(missing) > 0 {
		errs = append(errs, s.Errorf("%w", &MissingError{Images: missing}))
	}
	if err := errors.Join(errs...); err != nil {
		// A dry run's own images are never published, yet it still reports its scan.
		if s.scan != nil && s.scan.DryRun {
			sendImagesToISS(s, unscanned)
		}
		return err
	}
	s.Logger().Info("Finished resolving container images")

	sendImagesToISS(s, unscanned)
	return nil
}

// Resolved is read-only. Like Resolve, it needs only the first registry's
// release tag.
func Resolved(repoRoot, version string, variants []Variant, recordsDir string, resolve registry.DigestResolver, opts ...ResolveOption) error {
	s, err := newSettings(ResolveStep, repoRoot, version, variants, opts)
	if err != nil {
		return err
	}
	units := s.units(s.env())
	if len(s.Registries) > 0 {
		s.Registries = s.Registries[:1]
	}
	s.Arches = nil
	return s.recorded(ResolveStep, recordsDir, resolve, units)
}

func (s settings) runDependencies() (unscanned []string, err error) {
	var errs []error
	for _, dep := range s.deps {
		refs, err := dep()
		unscanned = append(unscanned, refs...)
		errs = append(errs, err)
	}
	return unscanned, errors.Join(errs...)
}

// A scan failure must not fail the release: the images are already published.
func sendImagesToISS(s settings, unscanned []string) {
	if s.scan == nil {
		return
	}
	scan := *s.scan
	scan.Images = slices.DeleteFunc(slices.Clone(scan.Images), func(image string) bool {
		return slices.Contains(unscanned, image)
	})
	s.scan = &scan
	if s.scan.DryRun {
		s.Logger().WithFields(logrus.Fields{
			"images":  s.scan.Images,
			"stream":  s.scan.Stream,
			"release": s.scan.Release,
		}).Info("Dry run, not sending images to ISS")
		return
	}
	s.Logger().Info("Sending images to ISS")
	scanner := imagescanner.New(s.scan.Config)
	if err := scanner.Scan(s.scan.ProductCode, s.scan.Images, s.scan.Stream, s.scan.Release, s.scan.OutputDir); err != nil {
		s.Logger().WithError(err).Error("Failed to scan images")
	}
}

// newSettings is generic so each step accepts only its own option type.
func newSettings[O any](step, repoRoot, version string, variants []Variant, opts []O) (settings, error) {
	var s settings
	s.RepoRoot, s.Version, s.Variants = repoRoot, version, variants
	s.Apply([]steps.Option{steps.WithName(step)})
	errs := []error{s.validate()}
	if step != ResolveStep {
		for _, v := range variants {
			if len(v.Images) > 0 {
				errs = append(errs, fmt.Errorf("variant %q declares its images, which only a resolve accepts", v.Name))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return s, s.Errorf("%w", err)
	}
	for _, opt := range opts {
		if err := applyTo(opt, &s); err != nil {
			return s, s.Errorf("%w", err)
		}
	}
	return s.defaults(), nil
}

func applyTo(opt any, s *settings) error {
	switch o := opt.(type) {
	case BuildOption:
		return o.applyBuild(s)
	case ArchiveOption:
		return o.applyArchive(s)
	case PublishOption:
		return o.applyPublish(s)
	case ResolveOption:
		return o.applyResolve(s)
	default:
		return fmt.Errorf("unknown option type %T", opt)
	}
}

// unitStateAgainst binds one record, so every unit is judged against the same.
func (s settings) unitStateAgainst(recorded registry.RecordedDigests) func(unit) (bool, error) {
	return func(u unit) (bool, error) { return unitState(s, u, recorded) }
}

// pending drops the units an earlier run already published, so a release
// interrupted partway resumes on what is left.
func pending(s settings, units []unit) ([]unit, error) {
	if len(s.recordedRefs) == 0 {
		return units, nil
	}
	recorded := registry.DigestsByRepo(s.recordedRefs)
	done, err := steps.Go(units, s.unitStateAgainst(recorded))
	if err != nil {
		return nil, err
	}

	var out []unit
	for i, u := range units {
		if done[i] {
			s.Logger().WithFields(logrus.Fields{"variant": u.variant, "component": u.dir}).
				Info("Already published, skipping")
			continue
		}
		out = append(out, u)
	}
	return out, nil
}
