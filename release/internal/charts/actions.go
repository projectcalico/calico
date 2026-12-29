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

package charts

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/fsutil"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/steps"
	"github.com/projectcalico/calico/release/internal/yamledit"
)

// Build packages every chart the release ships.
func Build(chart Chart, opts ...BuildOption) error {
	s, err := newSettings(buildStep, chart, opts)
	if err != nil {
		return err
	}

	// The edits land in the working tree, so restore it however the build ends.
	if s.modifyValues != nil {
		defer s.resetTree()
		if err := s.modifyValues(); err != nil {
			return s.Errorf("modifying chart values: %w", err)
		}
	}

	s.Logger().WithField("charts", len(s.Names)).Info("Building helm charts")
	if err := s.build(); err != nil {
		return err
	}
	if err := s.present(); err != nil {
		return err
	}
	s.Logger().Info("Finished building helm charts")

	if s.index == nil {
		return nil
	}
	s.chartURL, s.indexDir = s.index.chartURL, s.index.dir
	s.Logger().Info("Building helm index")
	if err := s.buildIndex(); err != nil {
		return err
	}
	s.Logger().Info("Finished building helm index")

	return nil
}

// Publish pushes every built chart to every registry. confirm latches the push.
func Publish(chart Chart, registries []string, recordsDir string, confirm bool, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, chart, opts)
	if err != nil {
		return err
	}
	if len(registries) == 0 {
		return s.Errorf("no registries to publish to")
	}
	s.registries, s.confirm = registries, confirm
	if s.recordedRefs, err = outputs.ReadRefs(recordsDir, PublishStep); err != nil {
		return s.Errorf("read published chart refs: %w", err)
	}
	// A dry run pushes nothing, so a record would name unpublished charts.
	if confirm {
		if s.refs, err = outputs.NewRefsWriter(recordsDir, PublishStep); err != nil {
			return s.Errorf("%w", err)
		}
	}

	// Fail before pushing, rather than leaving a registry half updated.
	if err := s.present(); err != nil {
		return err
	}
	units, done, err := s.pending()
	if err != nil {
		return err
	}
	for _, u := range done {
		s.Logger().WithFields(logrus.Fields{"chart": u.chart, "registry": u.registry}).
			Info("Already published, skipping")
	}
	if len(units) == 0 {
		s.Logger().Info("Every chart is already published")
		return nil
	}
	if !confirm {
		s.Logger().WithField("charts", len(units)).Info("Dry run, not publishing helm charts")
		return nil
	}

	s.Logger().WithField("charts", len(units)).Info("Publishing helm charts")
	pushErr := s.push(units)

	// Record before reporting a failure: a partial publish is the run whose
	// record decides what a resume still owes.
	if err := s.record(units); err != nil {
		return errors.Join(pushErr, err)
	}
	if pushErr != nil {
		return pushErr
	}
	s.Logger().Info("Finished publishing helm charts")
	return nil
}

// Built fails unless every chart is on disk.
func Built(chart Chart, opts ...BuildOption) error {
	s, err := newSettings(buildStep, chart, opts)
	if err != nil {
		return err
	}
	return s.present()
}

// Pushed fails unless every chart is in every registry at a digest recorded
// under recordsDir.
func Pushed(chart Chart, registries []string, recordsDir string, opts ...PublishOption) error {
	s, err := newSettings(PublishStep, chart, opts)
	if err != nil {
		return err
	}
	if len(registries) == 0 {
		return s.Errorf("no registries to check")
	}
	s.registries = registries
	if s.recordedRefs, err = outputs.ReadRefs(recordsDir, PublishStep); err != nil {
		return s.Errorf("read published chart refs: %w", err)
	}
	todo, _, err := s.pending()
	if err != nil {
		return err
	}
	var missing []string
	for _, u := range todo {
		missing = append(missing, u.repo())
	}
	if len(missing) > 0 {
		return s.Errorf("not published: %s", strings.Join(missing, ", "))
	}
	return nil
}

func newSettings[O any](step string, chart Chart, opts []O) (settings, error) {
	s := settings{Chart: chart}
	s.Apply([]steps.Option{steps.WithName(step), steps.WithDir(chart.RepoRoot)})
	if err := s.validate(); err != nil {
		return s, s.Errorf("%w", err)
	}
	for _, opt := range opts {
		if err := applyTo(opt, &s); err != nil {
			return s, s.Errorf("%w", err)
		}
	}
	if s.resolve == nil {
		s.resolve = registry.ResolveDigest
	}
	return s, nil
}

func applyTo(opt any, s *settings) error {
	switch o := opt.(type) {
	case BuildOption:
		return o.applyBuild(s)
	case PublishOption:
		return o.applyPublish(s)
	default:
		return fmt.Errorf("unknown option type %T", opt)
	}
}

func (s settings) build() error {
	if err := os.MkdirAll(s.BaseDir, fsutil.DirPerms); err != nil {
		return s.Errorf("creating chart dir: %w", err)
	}
	vars := []string{
		env.Var(env.GitVersion, s.ProductVersion),
		env.Var(env.ChartDestination, s.BaseDir),
	}
	vars = append(vars, s.env...)

	_, err := s.Make().Run([]string{chartTarget}, command.WithEnv(vars...), command.WithLogFile(s.LogPath("charts")))
	if err != nil {
		return s.Errorf("building helm charts: %w", err)
	}
	if s.Version() == s.ProductVersion {
		return nil
	}
	for _, chart := range s.Names {
		built := filepath.Join(s.BaseDir, FileName(chart, s.ProductVersion))
		if err := os.Rename(built, s.path(chart)); err != nil {
			return s.Errorf("naming chart %s with its chart version: %w", chart, err)
		}
	}
	return nil
}

func (s settings) resetTree() {
	if _, err := command.Git(s.Runner()).In(s.RepoRoot).Run("checkout", DirName); err != nil {
		s.Logger().WithError(err).Error("Failed to reset changes to charts")
	}
}

// The index directory holds only this release's charts, so the entries it adds
// are what was just built.
func (s settings) buildIndex() error {
	merged, err := s.downloadIndex()
	if err != nil {
		return err
	}
	// helm indexes a whole directory, so the staging dir must hold this
	// release's charts and nothing else.
	staging, err := versionedDir(s.tmpDir, s.Version())
	if err != nil {
		return s.Errorf("creating versioned staging dir: %w", err)
	}
	if err := os.RemoveAll(staging); err != nil {
		return s.Errorf("clearing helm index staging dir: %w", err)
	}
	if err := os.MkdirAll(staging, fsutil.DirPerms); err != nil {
		return s.Errorf("creating helm index staging dir: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(staging); err != nil {
			s.Logger().WithError(err).Warnf("failed to remove helm index staging dir %s", staging)
		}
	}()
	// The charts are linked in rather than copied.
	indexed := Indexed()
	for _, chart := range s.Names {
		if !slices.Contains(indexed, chart) {
			continue
		}
		if err := os.Link(s.path(chart), filepath.Join(staging, s.fileName(chart))); err != nil {
			return s.Errorf("linking %s chart for building helm index: %w", chart, err)
		}
	}

	args := []string{
		"repo", "index", staging,
		"--url", s.chartURL,
		"--merge", merged,
	}
	// helm stamps entries with the current time; UTC keeps the index stable.
	vars := []string{env.Var(env.TZ, "UTC")}
	if _, err := s.Helm(args, vars, s.LogPath("index")); err != nil {
		return s.Errorf("building helm index: %w", err)
	}

	if err := os.MkdirAll(s.indexDir, fsutil.DirPerms); err != nil {
		return s.Errorf("creating helm index dir: %w", err)
	}
	if err := fsutil.CopyFile(IndexFilePath(staging), IndexFilePath(s.indexDir)); err != nil {
		return s.Errorf("writing the helm index: %w", err)
	}
	return nil
}

func (s settings) downloadIndex() (string, error) {
	indexURL, err := url.JoinPath(s.Repo(), IndexFileName)
	if err != nil {
		return "", s.Errorf("constructing helm index url: %w", err)
	}
	dest := IndexFilePath(s.tmpDir)
	if err := os.MkdirAll(filepath.Dir(dest), fsutil.DirPerms); err != nil {
		return "", s.Errorf("creating dir for downloaded helm index: %w", err)
	}
	for attempt := 0; ; attempt++ {
		err := download(indexURL, dest)
		if err == nil {
			return dest, nil
		}
		if attempt < steps.MaxRetries {
			s.Logger().WithError(err).WithField("attempt", attempt).Warn("Helm index download failed, retrying")
			continue
		}
		return "", s.Errorf("downloading previous helm index from %s: %w", indexURL, err)
	}
}

func download(src, dest string) error {
	resp, err := http.Get(src)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func (s settings) present() error {
	var errs []error
	for _, chart := range s.Names {
		if _, err := os.Stat(s.path(chart)); err != nil {
			errs = append(errs, fmt.Errorf("chart %s not built: %w", chart, err))
		}
	}
	return errors.Join(errs...)
}

// pending splits the charts into those still to publish and those the resume
// record and the registry both show as published.
func (s settings) pending() (todo, done []unit, err error) {
	units := s.units()
	if len(s.recordedRefs) == 0 {
		return units, nil, nil
	}

	recorded := registry.DigestsByRepo(s.recordedRefs)

	published, err := steps.Go(units, func(u unit) (bool, error) {
		return s.published(u, recorded)
	})
	if err != nil {
		return nil, nil, err
	}
	for i, u := range units {
		if published[i] {
			done = append(done, u)
		} else {
			todo = append(todo, u)
		}
	}
	return todo, done, nil
}

func (s settings) published(u unit, recorded registry.RecordedDigests) (bool, error) {
	digests := recorded.Digests(u.repo())
	if len(digests) == 0 {
		return false, nil
	}
	ref := s.Ref(u.registry, u.chart)
	got, exists, err := s.resolve(ref)
	if err != nil {
		return false, s.Errorf("resolving %s: %w", ref, err)
	}
	if !exists {
		return false, nil
	}
	if _, known := digests[got]; known {
		semver := s.semverRef(u.registry, u.chart)
		tagged, _, err := s.resolve(semver)
		if err != nil {
			return false, s.Errorf("resolving %s: %w", semver, err)
		}
		return tagged == got, nil
	}
	if s.force {
		return false, nil
	}
	return false, s.Errorf(
		"%s is published at %s; this release recorded %s. Pass --force to republish over it",
		ref, got, strings.Join(slices.Sorted(maps.Keys(digests)), ", "),
	)
}

// Failures are collected, not stopped at: one chart failing must not hide the
// rest.
func (s settings) push(units []unit) error {
	_, err := steps.Go(units, func(u unit) (struct{}, error) {
		return struct{}{}, s.pushUnit(u)
	})
	return err
}

func (s settings) pushUnit(u unit) error {
	log := s.Logger().WithFields(map[string]any{"chart": u.chart, "registry": u.registry})
	args := []string{"push", s.path(u.chart), "oci://" + u.registry}
	if s.Logger().Logger.IsLevelEnabled(logrus.DebugLevel) {
		args = append(args, "--debug")
	}

	if err := s.runWithRetry(log, u.slug(), helmBinary, args); err != nil {
		return s.Errorf("publishing %s to %s: %w", u.chart, u.registry, err)
	}
	src, dst := s.Ref(u.registry, u.chart), s.semverRef(u.registry, u.chart)
	if src != dst {
		if err := s.runWithRetry(log, u.slug()+"-semver", craneBinary, []string{"copy", src, dst}); err != nil {
			return s.Errorf("tagging %s as %s: %w", src, dst, err)
		}
	}
	log.Info("Published helm chart")
	return nil
}

func (s settings) runWithRetry(log *logrus.Entry, logName, name string, args []string) error {
	for attempt := 0; ; attempt++ {
		_, err := s.Run(name, args, command.WithLogFile(s.LogPath(logName)), command.WithTiming(log))
		if err == nil || attempt >= steps.MaxRetries {
			return err
		}
		log.WithError(err).WithField("attempt", attempt).Warn("Publish failed, retrying")
	}
}

// record writes the digest refs the publish produced.
func (s settings) record(units []unit) error {
	if s.refs == nil {
		return nil
	}
	refs, lookupErr := steps.Go(units, func(u unit) (string, error) {
		ref := s.Ref(u.registry, u.chart)
		digest, exists, err := s.resolve(ref)
		if err != nil {
			return "", s.Errorf("recording published chart %s: %w", u.chart, err)
		}
		if !exists {
			s.Logger().WithField("chart", ref).Debug("Published chart absent, not recording")
			return "", nil
		}
		return registry.PublishedRef(ref, digest), nil
	})

	errs := []error{lookupErr}
	for i, ref := range refs {
		if ref == "" {
			continue
		}
		if err := s.refs.Add(ref); err != nil {
			errs = append(errs, s.Errorf("recording published chart %s: %w", units[i].chart, err))
			break
		}
	}
	return errors.Join(errs...)
}

func (s settings) fileName(chart string) string {
	return FileName(chart, s.Version())
}

func (s settings) path(chart string) string {
	return filepath.Join(s.BaseDir, s.fileName(chart))
}

type unit struct {
	chart    string
	registry string
}

func (s settings) units() []unit {
	out := make([]unit, 0, len(s.Names)*len(s.registries))
	for _, chart := range s.Names {
		for _, reg := range s.registries {
			out = append(out, unit{chart: chart, registry: reg})
		}
	}
	return out
}

func (u unit) repo() string {
	return u.registry + "/" + u.chart
}

// A chart goes to several registries, so the registry is in the name.
func (u unit) slug() string {
	return u.chart + "-" + strings.NewReplacer("/", "-", ":", "-").Replace(u.registry)
}

type ValueEdit struct {
	Chart string
	yamledit.Edit
}

// Edits are supplied by the caller: products stamp different charts.
type Values struct {
	RepoRoot string
	Edits    []ValueEdit
}

// ModifyValues points the charts at the versions being released. It edits the
// working tree, so a caller that is not committing calls ResetValues after.
func ModifyValues(v Values, opts ...Option) error {
	if v.RepoRoot == "" {
		return fmt.Errorf("no repository root specified")
	}
	if len(v.Edits) == 0 {
		return fmt.Errorf("no chart values to modify")
	}
	s, err := valuesStep(v.RepoRoot, opts)
	if err != nil {
		return err
	}
	byChart := map[string][]yamledit.Edit{}
	var order []string
	for _, e := range v.Edits {
		if e.Chart == "" {
			return s.Errorf("chart value edit with no chart: %+v", e)
		}
		if _, seen := byChart[e.Chart]; !seen {
			order = append(order, e.Chart)
		}
		byChart[e.Chart] = append(byChart[e.Chart], e.Edit)
	}
	for _, chart := range order {
		path := filepath.Join(v.RepoRoot, DirName, chart, valuesFileName)
		if err := yamledit.ApplyToFile(path, byChart[chart]...); err != nil {
			return s.Errorf("%w", err)
		}
	}
	return nil
}

// Takes no chart set: rewriting the values predates packaging them.
func valuesStep(repoRoot string, opts []Option) (settings, error) {
	var s settings
	s.Apply([]steps.Option{steps.WithName(valuesStepName), steps.WithDir(repoRoot)})
	for _, opt := range opts {
		// Option reaches every step, so its build side is just one way in.
		if err := opt.applyBuild(&s); err != nil {
			return s, s.Errorf("%w", err)
		}
	}
	return s, nil
}

const valuesStepName = "charts-values"
