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

package binaries

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/projectcalico/calico/release/internal/archives"
	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/fsutil"
	"github.com/projectcalico/calico/release/internal/steps"
)

func Build(repoRoot, version string, builders []Builder, opts ...BuildOption) error {
	// A constructor returns nil when a product ships none of that kind, so
	// callers can append unconditionally.
	builders = slices.DeleteFunc(slices.Clone(builders), func(b Builder) bool { return b == nil })
	if len(builders) == 0 {
		return nil
	}
	s, err := newSettings(buildStep, repoRoot, version, opts)
	if err != nil {
		return err
	}

	s.Logger().WithField("builders", len(builders)).Info("Building binaries")
	var done []prereq
	for _, b := range builders {
		p, ok := sharedPrereqs()[b.Component()]
		if !ok || slices.Contains(done, p) {
			continue
		}
		done = append(done, p)
		if err := s.run(p.component, p.target, nil, p.component+"-"+p.target); err != nil {
			return err
		}
	}
	if _, err := steps.Go(builders, func(b Builder) (unitDone, error) {
		return unitDone{}, s.run(b.Component(), b.Target(), b.Arches(), b.Component())
	}); err != nil {
		return err
	}
	for _, b := range builders {
		if err := s.collect(b); err != nil {
			return err
		}
	}
	s.Logger().Info("Finished building binaries")
	return nil
}

// No arches leaves the make default, the host arch.
func (s settings) run(component, target string, arches []string, logName string) error {
	log := s.Logger().WithFields(map[string]any{"component": component, "target": target, "arches": arches})
	dir := filepath.Join(s.RepoRoot, component)
	vars := s.env()
	if len(arches) > 0 {
		vars = append(vars, env.Var(env.Arches, strings.Join(arches, " ")))
	}

	log.Info("Building")
	for attempt := 0; ; attempt++ {
		out, err := command.Make(s.Runner(), dir).Run([]string{target}, command.WithEnv(vars...), command.WithLogFile(s.LogPath(logName)), command.WithTiming(log))
		if err == nil {
			log.Debug(out)
			return nil
		}
		if attempt < steps.MaxRetries {
			log.WithError(err).WithField("attempt", attempt).Warn("Binary build failed, retrying")
			continue
		}
		return s.Errorf("building %s %s: %w", component, target, err)
	}
}

func (s settings) collect(b Builder) error {
	dest, filters := b.Output()
	if dest == "" {
		return nil
	}
	n, err := s.linkFrom(b.SourceDir(s.RepoRoot), dest, filters)
	if err != nil {
		return s.Errorf("collecting %s binaries: %w", b.Component(), err)
	}
	s.Logger().WithFields(map[string]any{"component": b.Component(), "binaries": n}).
		Info("Collected binaries")
	return nil
}

// BuildE2E ships the config archive beside the binaries; scheduled lanes fetch
// the pair.
func BuildE2E(repoRoot, version string, arches []string, outputDir string, opts ...BuildOption) error {
	if err := Build(repoRoot, version, []Builder{E2E(arches, E2EDir(outputDir))}, opts...); err != nil {
		return err
	}
	if err := PackageE2EConfig(repoRoot, outputDir); err != nil {
		return fmt.Errorf("package e2e config: %w", err)
	}
	return nil
}

func (s settings) linkFrom(src, dest string, filters []fsutil.FileFilter) (int, error) {
	found, err := fsutil.ListFiles(src, filters...)
	if err != nil {
		return 0, fmt.Errorf("reading %s: %w", src, err)
	}
	if len(found) == 0 {
		return 0, fmt.Errorf("no binaries found in %s", src)
	}
	if err := os.MkdirAll(dest, fsutil.DirPerms); err != nil {
		return 0, fmt.Errorf("creating %s: %w", dest, err)
	}
	return len(found), fsutil.LinkOrCopyFiles(src, dest, found)
}

// Built fails unless every binary the archive takes is on disk. With no
// arches it cannot tell which per-arch binaries to expect, so checks none.
func Built(repoRoot string, arches []string) error {
	var errs []error
	for _, src := range builtSources(repoRoot) {
		if err := src.Present(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", src.Name(), err))
		}
	}
	for _, arch := range arches {
		for _, path := range archBinaries(repoRoot, arch) {
			errs = append(errs, fsutil.FilePresent(path))
		}
	}
	return errors.Join(errs...)
}

// E2EBuilt passes when no requested arch has e2e support, since E2E then
// builds nothing.
func E2EBuilt(arches []string, outputDir string) error {
	if len(e2eArchitectures(arches)) == 0 {
		return nil
	}
	return archives.DirSource{Label: E2EComponent, From: E2EDir(outputDir), Filter: e2eShipped}.Present()
}

// E2EShipped pairs the binaries with the config archive, which BuildE2E writes
// and the scheduled lanes fetch alongside them.
func E2EShipped(arches []string, outputDir string) error {
	if err := E2EBuilt(arches, outputDir); err != nil {
		return err
	}
	if len(e2eArchitectures(arches)) == 0 {
		return nil
	}
	return fsutil.FilePresent(E2EConfigPath(outputDir))
}

func Archive(repoRoot string) []archives.Contributor {
	sources := archived(repoRoot)
	out := make([]archives.Contributor, 0, len(sources))
	for _, src := range sources {
		out = append(out, src)
	}
	return out
}

func newSettings[O any](step, repoRoot, version string, opts []O) (settings, error) {
	s := settings{RepoRoot: repoRoot, Version: version}
	s.Apply([]steps.Option{steps.WithName(step), steps.WithDir(repoRoot)})
	if repoRoot == "" {
		return s, s.Errorf("no repository root specified")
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
	default:
		return fmt.Errorf("unknown option type %T", opt)
	}
}

func (s settings) env() []string {
	return append(s.extraEnv, env.Var(env.Version, s.Version))
}

type unitDone struct{}
