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

// Package images builds and publishes the product's container images.
package images

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/imagescanner"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/steps"
)

const (
	Step        = "images"
	buildStep   = Step + "-build"
	PublishStep = Step + "-publish"
	archiveStep = Step + "-archive"
	ResolveStep = Step + "-resolve"
)

// Caps units and each unit's lookups alike, so a registry sees at most its
// square at once.
const lookupLimit = 8

const (
	StandardVariant = "standard"

	// WindowsVariant is named apart from the rest and published without
	// per-architecture tags.
	WindowsVariant = "windows"
)

var (
	// StandardReleaseDirs are the component directories whose Makefiles
	// publish images via release-build/release-publish.
	StandardReleaseDirs = []string{
		"apiserver",
		"app-policy",
		"calicoctl",
		"cni-plugin",
		"goldmane",
		"guardian",
		"istio",
		"key-cert-provisioner",
		"kube-controllers",
		"node",
		"pod2daemon",
		"third_party/envoy-gateway",
		"third_party/envoy-proxy",
		"third_party/envoy-ratelimit",
		"typha",
		"webhooks",
		"whisker",
		"whisker-backend",
	}

	// WindowsReleaseDirs are the component directories that ship a Windows
	// image as well as a standard one.
	WindowsReleaseDirs = []string{
		"cni-plugin",
		"node",
	}

	// archived maps each image in the release archive to its tar, by directory.
	archived = map[string]map[string]string{
		"app-policy": {"dikastes": "calico-dikastes.tar"},
		"cni-plugin": {"cni": "calico-cni.tar"},
		"kube-controllers": {
			"kube-controllers":             "calico-kube-controllers.tar",
			"flannel-migration-controller": "calico-flannel-migration-controller.tar",
		},
		"node":       {"node": "calico-node.tar"},
		"pod2daemon": {"pod2daemon-flexvol": "calico-pod2daemon.tar"},
		"typha":      {"typha": "calico-typha.tar"},
	}

	BuildVariants = []Variant{
		{
			Name:        StandardVariant,
			Target:      "release-build",
			ReleaseDirs: slices.Clone(StandardReleaseDirs),
		},
		{
			Name:        WindowsVariant,
			Target:      "image-windows",
			ReleaseDirs: slices.Clone(WindowsReleaseDirs),
		},
	}
	PublishVariants = []Variant{
		{
			Name:        StandardVariant,
			Target:      "release-publish",
			ReleaseDirs: slices.Clone(StandardReleaseDirs),
		},
		{
			Name:        WindowsVariant,
			Target:      "release-windows",
			ReleaseDirs: slices.Clone(WindowsReleaseDirs),
		},
	}
)

// ReleaseDirs returns every directory that publishes an image, whatever the
// variant.
func ReleaseDirs() []string {
	return VariantDirs(PublishVariants)
}

// ReleaseImages returns every image the release publishes
func ReleaseImages(r command.CommandRunner, rootDir string) ([]string, error) {
	dirs := ReleaseDirs()
	imgs, err := BuildImages(r, rootDir, dirs...)
	if err != nil {
		return nil, fmt.Errorf("building release images list for release dirs[%s]: %w", strings.Join(dirs, ","), err)
	}
	return imgs, nil
}

// BuildImages returns every image built in dirs, whatever the variant.
func BuildImages(r command.CommandRunner, rootDir string, dirs ...string) ([]string, error) {
	var all []string
	for _, d := range dirs {
		imgs, err := buildImages(r, filepath.Join(rootDir, d), nil)
		if err != nil {
			return nil, err
		}
		all = append(all, imgs...)
	}
	return all, nil
}

func buildImages(r command.CommandRunner, dir string, vars []string) ([]string, error) {
	// RELEASE selects the released image names, set here so they cannot
	// depend on the caller's environment.
	vars = append(slices.Clone(vars), env.True(env.Release))
	out, err := command.Make(r, dir).Print("build-images", command.WithEnv(vars...))
	if err != nil {
		return nil, fmt.Errorf("reading images in %s: %w", dir, err)
	}
	return strings.Fields(out), nil
}

// Arches returns the arches in want that the Makefile in dir builds. A Makefile
// that sets ARCHES itself overrides the ones a release asks for, but only when
// vars pass ARCHES as env.
func Arches(r command.CommandRunner, dir string, want, vars []string) ([]string, error) {
	if len(want) == 0 {
		return nil, nil
	}
	out, err := command.Make(r, dir).Print("valid-arches", command.WithEnv(vars...))
	if err != nil {
		return nil, fmt.Errorf("reading arches in %s: %w", dir, err)
	}
	built := strings.Fields(out)
	var got []string
	for _, arch := range want {
		if slices.Contains(built, arch) {
			got = append(got, arch)
		}
	}
	return got, nil
}

// Variant is one kind of image and the directories that ship it.
type Variant struct {
	Name        string
	Target      string
	Env         []string
	ReleaseDirs []string
	Images      []string // set only when the names are not read from make
}

type ScanRequest struct {
	imagescanner.Config

	ProductCode string

	// Images are supplied, not derived: image identity has two sources here,
	// the component Makefiles and the pinned-versions file, and only the caller
	// knows which applies.
	Images []string

	Stream string

	Release bool

	OutputDir string

	DryRun bool
}

// Dependency resolves an image the scan sends that this package does not own.
type Dependency func() (unscanned []string, err error)

func VariantDirs(variants []Variant) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, v := range variants {
		for _, dir := range v.ReleaseDirs {
			if _, ok := seen[dir]; ok {
				continue
			}
			seen[dir] = struct{}{}
			out = append(out, dir)
		}
	}
	return out
}

// StandardVariants drops the Windows and any other kind.
func StandardVariants(variants []Variant) []Variant {
	var out []Variant
	for _, v := range variants {
		if v.Name == StandardVariant {
			out = append(out, v)
		}
	}
	return out
}

// NarrowVariants scopes variants to a subset of release directories. An empty
// subset leaves them untouched.
func NarrowVariants(variants []Variant, dirs []string) []Variant {
	if len(dirs) == 0 {
		return variants
	}
	out := make([]Variant, 0, len(variants))
	for _, v := range variants {
		v.ReleaseDirs = filterDirs(dirs, v.ReleaseDirs)
		if len(v.ReleaseDirs) == 0 {
			continue
		}
		out = append(out, v)
	}
	return out
}

// filterDirs keeps the entries of want that appear in have, in their original
// order.
func filterDirs(have, want []string) []string {
	var out []string
	for _, w := range want {
		if slices.Contains(have, w) {
			out = append(out, w)
		}
	}
	return out
}

// Image is what every step needs to name the images a release ships.
type Image struct {
	RepoRoot   string
	Version    string
	Registries []string
	Arches     []string
	Variants   []Variant

	steps.Step
}

// settings is what the options write into. Nothing outside the package builds
// one: a caller names the required values as arguments and adjusts the rest
// through options.
type settings struct {
	Image

	// confirm latches the push. Without it the make targets run as a dry run.
	confirm bool

	// pull fetches an image that is not already local, which a release that
	// did not build its own images needs.
	pull bool

	pruneCache bool

	retag *retag
	scan  *ScanRequest
	deps  []Dependency
	refs  steps.RefRecorder

	// hashrelease is the one a retag copies; only checkRetag reads it.
	hashrelease string

	// resolve reports a published tag's digest. Defaults to the registry.
	resolve registry.DigestResolver

	// recordedRefs is what an earlier run published, which a resume skips.
	recordedRefs []string

	force bool
}

// A step's options. Option reaches every step; the per-step interfaces let a
// setting reach only the steps that use it, so passing a publish-only option to
// a build does not compile.
//
// An option validates its own input, so a setting that cannot be honoured is
// reported where it is set rather than being silently ignored.
type (
	BuildOption   interface{ applyBuild(*settings) error }
	ArchiveOption interface{ applyArchive(*settings) error }
	PublishOption interface{ applyPublish(*settings) error }
	ResolveOption interface{ applyResolve(*settings) error }

	PublishResolveOption interface {
		PublishOption
		ResolveOption
	}

	Option interface {
		applyBuild(*settings) error
		applyArchive(*settings) error
		applyPublish(*settings) error
		applyResolve(*settings) error
	}
)

// Each adapter must satisfy the interfaces its options are returned as, so a
// missing apply method fails here rather than at a call site.
var (
	_ Option               = setting(nil)
	_ BuildOption          = buildSetting(nil)
	_ ArchiveOption        = archiveSetting(nil)
	_ PublishOption        = publishSetting(nil)
	_ PublishResolveOption = publishResolveSetting(nil)
)

type setting func(*settings) error

func (f setting) applyBuild(s *settings) error   { return f(s) }
func (f setting) applyArchive(s *settings) error { return f(s) }
func (f setting) applyPublish(s *settings) error { return f(s) }
func (f setting) applyResolve(s *settings) error { return f(s) }

type buildSetting func(*settings) error

func (f buildSetting) applyBuild(s *settings) error { return f(s) }

type archiveSetting func(*settings) error

func (f archiveSetting) applyArchive(s *settings) error { return f(s) }

type publishSetting func(*settings) error

func (f publishSetting) applyPublish(s *settings) error { return f(s) }

type publishResolveSetting func(*settings) error

func (f publishResolveSetting) applyPublish(s *settings) error { return f(s) }
func (f publishResolveSetting) applyResolve(s *settings) error { return f(s) }

func WithRunner(r command.CommandRunner) Option {
	return setting(func(s *settings) error {
		s.Apply([]steps.Option{steps.WithRunner(r)})
		return nil
	})
}

func WithRegistries(registries ...string) Option {
	return setting(func(s *settings) error {
		s.Registries = registries
		return nil
	})
}

// WithArches limits a step to these architectures. An empty list leaves the
// make targets to their own default, which is what a caller that named none
// means.
func WithArches(arches ...string) Option {
	return setting(func(s *settings) error {
		s.Arches = arches
		return nil
	})
}

// WithLogsDir gives each unit its own log file under dir. An empty dir leaves
// the output captured in memory.
func WithLogsDir(dir string) Option {
	return setting(func(s *settings) error {
		s.Apply([]steps.Option{steps.WithLogsDir(dir)})
		return nil
	})
}

// WithStepName overrides the step name, use when default is not sufficient.
func WithStepName(name string) Option {
	return setting(func(s *settings) error {
		if name == "" {
			return fmt.Errorf("no step name given")
		}
		s.Apply([]steps.Option{steps.WithName(name)})
		return nil
	})
}

// WithPruneCache drops the build cache after the build; the built images stay.
func WithPruneCache(prune bool) BuildOption {
	return buildSetting(func(s *settings) error {
		s.pruneCache = prune
		return nil
	})
}

// WithPull sets whether an archive may fetch an image that is not already
// local, which a release that did not build its own images needs.
func WithPull(pull bool) ArchiveOption {
	return archiveSetting(func(s *settings) error {
		s.pull = pull
		return nil
	})
}

// WithRetag publishes by moving the images already at registry/<component>:tag
// rather than pushing a locally built one. skipDev leaves the dev tag in place.
func WithRetag(registry, tag string, skipDev bool) PublishOption {
	return publishSetting(func(s *settings) error {
		if registry == "" || tag == "" {
			return fmt.Errorf("retag needs both a registry and a tag, got %q and %q", registry, tag)
		}
		s.retag = &retag{registry: registry, tag: tag, skipDev: skipDev}
		return nil
	})
}

// FromHashrelease names the hashrelease a retag copies. It must follow WithRetag.
func FromHashrelease(name string) PublishOption {
	return publishSetting(func(s *settings) error {
		if s.retag == nil {
			return fmt.Errorf("a hashrelease is only copied by a retag; set WithRetag first")
		}
		s.hashrelease = name
		return nil
	})
}

func WithScan(req *ScanRequest) PublishResolveOption {
	return publishResolveSetting(func(s *settings) error {
		if req == nil {
			return fmt.Errorf("no scan request given")
		}
		s.scan = req
		return nil
	})
}

// The dependencies run first. Their failure fails the step after the images
// are recorded, and holds the scan.
func WithDependencies(deps ...Dependency) PublishResolveOption {
	return publishResolveSetting(func(s *settings) error {
		s.deps = deps
		return nil
	})
}

func WithRecord(rec steps.RefRecorder) PublishResolveOption {
	return publishResolveSetting(func(s *settings) error {
		if rec == nil {
			return fmt.Errorf("no recorder given")
		}
		s.refs = rec
		return nil
	})
}

// WithResume supplies a wrapping step's own record, which it reads under
// its own step name.
func WithResume(published []string) PublishOption {
	return publishSetting(func(s *settings) error {
		s.recordedRefs = published
		return nil
	})
}

// WithForce republishes a unit whose published digest is not one the record
// holds; without it that difference is an error.
func WithForce(force bool) PublishOption {
	return publishSetting(func(s *settings) error {
		s.force = force
		return nil
	})
}

// checkRetag sees the units a retag is about to copy. A product that records
// what its hashreleases tested swaps it in; it must not fail the publish.
var checkRetag = func(settings, []unit) {}

type retag struct {
	registry string
	tag      string
	skipDev  bool
}

func (s settings) defaults() settings {
	return s
}

func (c Image) validate() error {
	var errs []error
	if c.RepoRoot == "" {
		errs = append(errs, fmt.Errorf("no repository root specified"))
	}
	if c.Version == "" {
		errs = append(errs, fmt.Errorf("no version specified"))
	}
	if len(c.Variants) == 0 {
		errs = append(errs, fmt.Errorf("no image variants specified"))
	}
	for _, v := range c.Variants {
		if v.Name == "" {
			errs = append(errs, fmt.Errorf("variant with no name"))
		}
		if v.Target == "" {
			errs = append(errs, fmt.Errorf("variant %q has no make target", v.Name))
		}
		if len(v.ReleaseDirs) == 0 {
			errs = append(errs, fmt.Errorf("variant %q has no release directories", v.Name))
		}
	}
	if errs != nil {
		return fmt.Errorf("validate: %w", errors.Join(errs...))
	}
	return nil
}

func (c Image) env() []string {
	vars := []string{
		env.Var(env.Version, c.Version),
		env.Var(env.ImageTag, c.Version),
	}
	if len(c.Registries) > 0 {
		vars = append(vars, env.Var(env.DevRegistries, strings.Join(c.Registries, " ")))
	}
	if len(c.Arches) > 0 {
		vars = append(vars, env.Var(env.Arches, strings.Join(c.Arches, " ")))
	}
	return vars
}

// runUnits returns the units that finished. A failed unit can leave some of
// its tags pushed, so only a finished one may count as published.
func (s settings) runUnits(units []unit) ([]unit, error) {
	// One directory's Linux and Windows builds share source checkouts, so they
	// take turns.
	busy := map[string]*sync.Mutex{}
	for _, u := range units {
		busy[u.dir] = &sync.Mutex{}
	}
	ok, err := steps.Go(units, func(u unit) (bool, error) {
		busy[u.dir].Lock()
		defer busy[u.dir].Unlock()
		if err := s.runUnit(u); err != nil {
			return false, err
		}
		return true, nil
	})
	var finished []unit
	for i, u := range units {
		if ok[i] {
			finished = append(finished, u)
		}
	}
	return finished, err
}

func (s settings) runUnit(u unit) error {
	log := s.Logger().WithFields(logrus.Fields{"variant": u.variant, "component": u.dir, "target": u.target})
	dir := filepath.Join(s.RepoRoot, u.dir)

	for attempt := 0; ; attempt++ {
		out, err := command.Make(s.Runner(), dir).Run(strings.Fields(u.target), command.WithEnv(u.env...), command.WithLogFile(s.logPath(u)), command.WithTiming(log))
		if err == nil {
			log.Debug(out)
			return nil
		}
		if attempt < steps.MaxRetries {
			log.WithError(err).WithField("attempt", attempt).Warn("Image step failed, retrying")
			continue
		}
		return s.Errorf("%s images in %s: %w", u.variant, u.dir, err)
	}
}

// logPath namespaces the logs under the image step, with the variant in the
// file name so a component shipping several image kinds keeps a log per kind.
func (s settings) logPath(u unit) string {
	slug := strings.ReplaceAll(filepath.Clean(u.dir), string(filepath.Separator), "-")
	if u.variant != StandardVariant {
		slug += "-" + u.variant
	}
	return s.LogPath(slug)
}

// unit is one make invocation: a variant's target in one component directory.
type unit struct {
	variant string
	dir     string
	target  string
	env     []string
	images  []string
}

// A directory shipping more than one kind of image appears once per variant.
func (c Image) units(baseEnv []string) []unit {
	var out []unit
	for _, v := range c.Variants {
		for _, dir := range v.ReleaseDirs {
			vars := make([]string, 0, len(baseEnv)+len(v.Env))
			vars = append(vars, baseEnv...)
			vars = append(vars, v.Env...)
			out = append(out, unit{
				variant: v.Name, dir: dir, target: v.Target, env: vars,
				images: v.Images,
			})
		}
	}
	return out
}

// windowsImageSuffix separates the Windows images from the rest: build-images
// reports every image a directory ships, whatever the variant.
const windowsImageSuffix = "-windows"

func (c Image) imageNames(u unit) ([]string, error) {
	if len(u.images) > 0 {
		return u.images, nil
	}
	all, err := buildImages(c.Runner(), filepath.Join(c.RepoRoot, u.dir), u.env)
	if err != nil {
		return nil, err
	}

	wantWindows := u.variant == WindowsVariant
	var names []string
	for _, name := range all {
		if strings.HasSuffix(name, windowsImageSuffix) == wantWindows {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no %s images found in %s", u.variant, u.dir)
	}
	return names, nil
}

// tagPrefix returns the prefix a unit's published tags carry. The component
// Makefile derives it from the variant's own environment, so it is read rather
// than declared here.
func (c Image) tagPrefix(u unit) (string, error) {
	dir := filepath.Join(c.RepoRoot, u.dir)
	out, err := command.Make(c.Runner(), dir).Print("image-tag-prefix", command.WithEnv(u.env...))
	if err != nil {
		return "", fmt.Errorf("reading tag prefix in %s: %w", u.dir, err)
	}
	return strings.TrimSpace(out), nil
}

// unitState reads the record rather than the registry: the record already names
// what landed, and a local read costs nothing. done is true when every ref the
// unit publishes is recorded at the digest the registry currently serves.
func unitState(s settings, u unit, recorded registry.RecordedDigests) (done bool, err error) {
	if len(s.recordedRefs) == 0 {
		return false, nil
	}
	names, err := s.imageNames(u)
	if err != nil {
		return false, err
	}
	tags, err := s.unitTags(u)
	if err != nil {
		return false, err
	}

	for _, reg := range s.Registries {
		for _, name := range names {
			repo := fmt.Sprintf("%s/%s", reg, name)
			digests := recorded.Digests(repo)
			if len(digests) == 0 {
				return false, nil
			}
			for _, tag := range tags {
				image := fmt.Sprintf("%s:%s", repo, tag)
				got, exists, err := s.resolve(image)
				if err != nil {
					// A failed lookup says nothing about what is published.
					s.Logger().WithError(err).WithField("image", image).
						Warn("Could not resolve digest, will publish")
					return false, nil
				}
				if !exists {
					return false, nil
				}
				if _, known := digests[got]; !known {
					if !s.force {
						return false, fmt.Errorf(
							"%s is published at %s; this release recorded %s. "+
								"Pass --force to republish over it",
							image, got, strings.Join(slices.Sorted(maps.Keys(digests)), ", "))
					}
					return false, nil
				}
			}
		}
	}
	return true, nil
}

type MissingError struct {
	Images []string
}

func (e *MissingError) Error() string {
	return "images not found: " + strings.Join(e.Images, ", ")
}

// OnlyMissing reports whether err holds nothing but missing images, so letting
// those pass never hides a failed lookup.
func OnlyMissing(err error) ([]string, bool) {
	switch e := err.(type) {
	case *MissingError:
		return e.Images, true
	case interface{ Unwrap() []error }:
		var out []string
		for _, child := range e.Unwrap() {
			images, ok := OnlyMissing(child)
			if !ok {
				return nil, false
			}
			out = append(out, images...)
		}
		return out, len(out) > 0
	case interface{ Unwrap() error }:
		return OnlyMissing(e.Unwrap())
	}
	return nil, false
}

type resolved struct {
	refs    []string
	missing []string
}

type lookup struct{ reg, name, tag string }

func (l lookup) ref() string {
	return l.reg + "/" + l.name + ":" + l.tag
}

func (c Image) resolveUnit(u unit, resolve registry.DigestResolver) (resolved, error) {
	names, err := c.imageNames(u)
	if err != nil {
		return resolved{}, err
	}
	tags, err := c.unitTags(u)
	if err != nil {
		return resolved{}, err
	}

	type found struct {
		digest string
		exists bool
	}
	var lookups []lookup
	for _, reg := range c.Registries {
		for _, name := range names {
			for _, tag := range tags {
				lookups = append(lookups, lookup{reg, name, tag})
			}
		}
	}
	results, lookupErr := steps.GoLimit(lookups, lookupLimit, func(l lookup) (*found, error) {
		digest, exists, err := resolve(l.ref())
		if err != nil {
			return nil, fmt.Errorf("resolving %s: %w", l.ref(), err)
		}
		return &found{digest: digest, exists: exists}, nil
	})

	var out resolved
	for i, l := range lookups {
		switch f := results[i]; {
		case f == nil:
		case f.exists:
			out.refs = append(out.refs, registry.PublishedRef(l.ref(), f.digest))
		// Charts and manifests name only the first registry, so only its
		// release tag must exist.
		case l.reg == c.Registries[0] && l.tag == tags[0]:
			out.missing = append(out.missing, l.ref())
		default:
			logrus.WithField("image", l.ref()).Debug("Published tag absent, not recording")
		}
	}
	return out, lookupErr
}

// unitTags returns the tags a unit publishes. The Windows variant copies only
// its manifest list to the release tag, so it has no per-architecture tags.
func (c Image) unitTags(u unit) ([]string, error) {
	prefix, err := c.tagPrefix(u)
	if err != nil {
		return nil, err
	}
	if prefix != "" {
		prefix += "-"
	}
	if u.variant == WindowsVariant {
		return []string{prefix + c.Version}, nil
	}
	arches, err := Arches(c.Runner(), filepath.Join(c.RepoRoot, u.dir), c.Arches, u.env)
	if err != nil {
		return nil, err
	}
	tags := []string{prefix + c.Version}
	for _, arch := range arches {
		tags = append(tags, fmt.Sprintf("%s%s-%s", prefix, c.Version, arch))
	}
	return tags, nil
}

// A dry run records nothing, so there is no recorder to write to.
func record(s settings, units []unit) error {
	if s.refs == nil {
		return nil
	}
	got, lookupErr := steps.GoLimit(units, lookupLimit, s.lookup)
	// Written even when a lookup failed: a partial publish is exactly the run
	// whose record decides what a resume still owes.
	return errors.Join(lookupErr, s.addRefs(got))
}

// lookup names the unit in any failure: the lookups run together, so the error
// has to say which one it came from.
func (s settings) lookup(u unit) (resolved, error) {
	got, err := s.resolveUnit(u, s.resolve)
	if err != nil {
		label := u.dir
		if len(u.images) > 0 {
			// A declared image only borrows its dir for the tag prefix.
			label = strings.Join(u.images, ", ")
		}
		return got, fmt.Errorf("resolving images for %s: %w", label, err)
	}
	return got, nil
}

// Writing after the lookups keeps the record in the units' order.
func (s settings) addRefs(got []resolved) error {
	if s.refs == nil {
		return nil
	}
	for _, r := range got {
		if err := s.refs.Add(r.refs...); err != nil {
			return fmt.Errorf("recording images: %w", err)
		}
	}
	return nil
}

func (s settings) docker(args []string, opts ...command.Option) (string, error) {
	return s.Runner().Run("docker", args, opts...)
}

// save fetches the image first when it is not already local.
func save(s settings, image, out string) error {
	log := s.Logger().WithField("image", image)
	if s.pull {
		if _, err := s.docker([]string{"image", "inspect", image}); err != nil {
			log.Info("Image not found locally, pulling")
			if _, err := s.docker([]string{"pull", image}, command.WithTiming(log.WithField("action", "pull"))); err != nil {
				return fmt.Errorf("pulling %s: %w", image, err)
			}
		}
	}
	if _, err := s.docker([]string{"save", "--output", out, image}, command.WithTiming(log.WithField("action", "save"))); err != nil {
		return s.Errorf("%w", err)
	}
	return nil
}

func DigestSource(recordsDir string) (registry.DigestSource, error) {
	return outputs.DigestSourceFor(recordsDir, PublishStep, ResolveStep)
}

// Metadata is the images' section of the release metadata.
func Metadata(recordsDir string, components map[string]registry.Component, d outputs.Digests) (map[string]outputs.Component, error) {
	src, err := DigestSource(recordsDir)
	if err != nil {
		return nil, err
	}
	return outputs.DescribeComponents(src, components, d)
}
