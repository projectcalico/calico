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

// Package charts packages the product's Helm charts, builds the repository
// index over them, and pushes the charts to their registries.
package charts

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/distribution"
	"github.com/projectcalico/calico/release/internal/docs"
	"github.com/projectcalico/calico/release/internal/github"
	"github.com/projectcalico/calico/release/internal/images"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/steps"
	"github.com/projectcalico/calico/release/internal/yamledit"
)

const (
	Step        = "charts"
	buildStep   = Step + "-build"
	PublishStep = Step + "-publish"
	IndexStep   = "helm-index"
)

const (
	DirName        = "charts"
	IndexFileName  = "index.yaml"
	valuesFileName = "values.yaml"

	// Make target for building the chart.
	chartTarget = "chart"

	// The repository's own helm, so every run uses the same version.
	helmBinary = "./bin/helm"
)

// The charts a release ships, and where the product serves them from.
const (
	TigeraOperatorChart      = "tigera-operator"
	CalicoChart              = "calico"
	ProjectCalicoV1CRDsChart = "crd.projectcalico.org.v1"
	ProjectCalicoV3CRDsChart = "projectcalico.org.v3"
)

var DefaultRepoURL = docs.URL(DirName)

var ChartsURL = func(c Chart) string {
	return github.DefaultRepo().DownloadURL(c.ProductVersion)
}

// All is the set a release ships. It is a var so a product shipping a
// different set can replace it.
var All = func() []string {
	return []string{
		TigeraOperatorChart,
		ProjectCalicoV1CRDsChart,
		ProjectCalicoV3CRDsChart,
	}
}

// Indexed are the charts listed in the Helm repo index.
var Indexed = func() []string {
	return All()
}

func IndexFilePath(baseDir string) string {
	return filepath.Join(baseDir, IndexFileName)
}

// Version qualifies the product version when the charts rev separately from
// it. An empty suffix means the charts share the product version.
func Version(productVersion, suffix string) string {
	if suffix == "" {
		return productVersion
	}
	return productVersion + "-" + suffix
}

// Chart identifies the charts a release ships. One argument rather than
// several: the fields are same-typed strings a caller could silently swap.
type Chart struct {
	RepoRoot string

	ProductVersion string

	ChartVersion string

	Names []string

	BaseDir string

	// Empty means DefaultRepoURL.
	RepoURL string
}

func (c Chart) validate() error {
	var errs []error
	if c.RepoRoot == "" {
		errs = append(errs, fmt.Errorf("no repository root specified"))
	}
	if c.ProductVersion == "" {
		errs = append(errs, fmt.Errorf("no version specified"))
	}
	if len(c.Names) == 0 {
		errs = append(errs, fmt.Errorf("no charts specified"))
	}
	if slices.Contains(c.Names, "") {
		errs = append(errs, fmt.Errorf("chart with no name"))
	}
	if c.BaseDir == "" {
		errs = append(errs, fmt.Errorf("no chart directory specified"))
	}
	return errors.Join(errs...)
}

func (c Chart) Repo() string {
	return cmp.Or(c.RepoURL, DefaultRepoURL)
}

func (c Chart) Version() string {
	return Version(c.ProductVersion, c.ChartVersion)
}

// Ref names the chart as pushed to one registry. helm push tags it with the
// Chart.yaml version, which is the product version.
func (c Chart) Ref(reg, name string) string {
	return unit{chart: name, registry: reg}.repo() + ":" + c.ProductVersion
}

// FileName is the file one chart is packaged into.
func FileName(chart, chartVersion string) string {
	name := chart
	if chartVersion != "" {
		name = fmt.Sprintf("%s-%s", chart, chartVersion)
	}
	return fmt.Sprintf("%s.tgz", name)
}

// Dir returns the output dir with the charts directory appended.
var Dir = func(outputDir string) string {
	return filepath.Join(outputDir, DirName)
}

// OutputDir is where a release's charts are built under outputDir.
var OutputDir = func(outputDir string) string {
	return outputDir
}

// SiteURL is where a site that serves outputDir at siteURL serves its charts.
func SiteURL(siteURL, outputDir string) (string, error) {
	rel, err := filepath.Rel(outputDir, OutputDir(outputDir))
	if err != nil {
		return "", fmt.Errorf("charts under %s: %w", outputDir, err)
	}
	if rel == "." {
		return siteURL, nil
	}
	return url.JoinPath(siteURL, filepath.ToSlash(rel))
}

// IndexDir is where a chart index sit under outputDir.
var IndexDir = func(outputDir string) string {
	return Dir(outputDir)
}

type IndexOptions struct {
	OutputDir string
	Handler   distribution.S3
	Skip      bool
}

// IndexUpload waits for the GitHub release the index links to, and the
// images its charts pull.
func IndexUpload(o IndexOptions) distribution.Upload {
	h := o.Handler.At(DirName, "") // empty element to ensure trailing slash
	h.CachePolicy = distribution.MutableCachePolicy
	src := IndexFilePath(IndexDir(o.OutputDir))
	return distribution.Upload{
		Name:     IndexStep,
		Source:   src,
		Skip:     o.Skip,
		Requires: []string{images.Step, github.ReleaseStep},
		Handler:  h,
		Verify:   func() error { return h.Uploaded(context.Background(), src) },
	}
}

// versionedDir keeps one release's charts apart from another's, for a directory
// shared between releases rather than nested under one.
func versionedDir(outputDir, version string) (string, error) {
	if version == "" {
		return "", fmt.Errorf("no version specified")
	}
	return fmt.Sprintf("%s-%s", Dir(outputDir), version), nil
}

// settings is what a verb runs with. A field belongs here only when a verb
// needs it.
type settings struct {
	Chart

	// env is extra environment for products whose charts need more than the
	// version and destination.
	env []string

	// modifyValues rewrites chart values to the versions being released. The
	// tree is restored afterwards.
	modifyValues func() error

	// index builds the repository index over the charts once they are packaged.
	index *index

	// chartURL is where the index tells clients to download charts from.
	chartURL string

	// indexDir is where the built index lands.
	indexDir string

	tmpDir string

	registries []string

	confirm bool

	refs steps.RefRecorder

	resolve registry.DigestResolver

	// recordedRefs is what an earlier run published, which a resume skips.
	recordedRefs []string

	force bool

	steps.Step
}

func (s *settings) Helm(args []string, env []string, logPath string) (string, error) {
	return s.Run(helmBinary, args, command.WithEnv(env...), command.WithLogFile(logPath))
}

// index is where a build writes its repository index.
type index struct {
	chartURL string
	dir      string
}

// A step's options. Option reaches every step; the per-step interfaces let a
// setting that belongs to one verb be rejected at compile time by the others.
type (
	BuildOption   interface{ applyBuild(*settings) error }
	PublishOption interface{ applyPublish(*settings) error }

	Option interface {
		applyBuild(*settings) error
		applyPublish(*settings) error
	}
)

// Each adapter must satisfy the interfaces its options are returned as, so a
// missing apply method fails here rather than at a call site.
var (
	_ Option        = setting(nil)
	_ BuildOption   = buildSetting(nil)
	_ PublishOption = publishSetting(nil)
)

type setting func(*settings) error

func (f setting) applyBuild(s *settings) error   { return f(s) }
func (f setting) applyPublish(s *settings) error { return f(s) }

type buildSetting func(*settings) error

func (f buildSetting) applyBuild(s *settings) error { return f(s) }

type publishSetting func(*settings) error

func (f publishSetting) applyPublish(s *settings) error { return f(s) }

func WithRunner(r command.CommandRunner) Option {
	return setting(func(s *settings) error {
		s.Apply([]steps.Option{steps.WithRunner(r)})
		return nil
	})
}

// WithLogsDir gives each invocation its own log file. Concurrent pushes
// otherwise interleave into one stream.
func WithLogsDir(dir string) Option {
	return setting(func(s *settings) error {
		s.Apply([]steps.Option{steps.WithLogsDir(dir)})
		return nil
	})
}

// WithEnv adds environment to the chart target, for a product whose charts
// need more than the version and destination.
func WithEnv(env ...string) BuildOption {
	return buildSetting(func(s *settings) error {
		s.env = append(s.env, env...)
		return nil
	})
}

// WithIndex builds the repository index after packaging and leaves it in dir.
// It merges with the index the chart's repo serves; chartURL is where it
// sends clients.
//
// helm indexes a whole directory, so the charts are staged under tmpDir to
// index this release alone, and only the finished index reaches dir.
func WithIndex(chartURL, dir, tmpDir string) BuildOption {
	return buildSetting(func(s *settings) error {
		if chartURL == "" || dir == "" || tmpDir == "" {
			return fmt.Errorf("an index needs a chart url, a directory and a temp dir")
		}
		s.index = &index{chartURL: chartURL, dir: dir}
		s.tmpDir = tmpDir
		return nil
	})
}

// WithModifiedValues rewrites the chart values before packaging, restoring the
// tree afterwards.
func WithModifiedValues(edits []ValueEdit) BuildOption {
	return buildSetting(func(s *settings) error {
		if len(edits) == 0 {
			return fmt.Errorf("no chart values to modify")
		}
		s.modifyValues = func() error {
			return ModifyValues(Values{RepoRoot: s.RepoRoot, Edits: edits}, WithRunner(s.Runner()))
		}
		return nil
	})
}

func WithResolver(resolve registry.DigestResolver) PublishOption {
	return publishSetting(func(s *settings) error {
		if resolve == nil {
			return fmt.Errorf("no resolver to read published digests")
		}
		s.resolve = resolve
		return nil
	})
}

// WithForce accepts a digest that disagrees with the record, which otherwise
// fails the publish: the tag moved under us.
func WithForce(force bool) PublishOption {
	return publishSetting(func(s *settings) error {
		s.force = force
		return nil
	})
}

func operatorChartEdits(productVersion, productRegistry, operatorImage, operatorVersion, operatorRegistry string) []ValueEdit {
	return []ValueEdit{
		{Chart: TigeraOperatorChart, Edit: yamledit.Edit{Key: "tigeraOperator.image", To: operatorImage}},
		{Chart: TigeraOperatorChart, Edit: yamledit.Edit{Key: "tigeraOperator.version", To: operatorVersion}},
		{Chart: TigeraOperatorChart, Edit: yamledit.Edit{Key: "tigeraOperator.registry", To: operatorRegistry}},
		{Chart: TigeraOperatorChart, Edit: yamledit.Edit{Key: "calicoctl.image", To: fmt.Sprintf("%s/calico", productRegistry)}},
		{Chart: TigeraOperatorChart, Edit: yamledit.Edit{Key: "calicoctl.tag", To: productVersion}},
	}
}

func calicoChartEdits(productVersion, productRegistry string) []ValueEdit {
	return []ValueEdit{
		{Chart: CalicoChart, Edit: yamledit.Edit{Key: "version", To: productVersion}},
		{Chart: CalicoChart, Edit: yamledit.Edit{Key: "calico.registry", To: productRegistry}},
		{Chart: CalicoChart, Edit: yamledit.Edit{Key: "cniPlugins.registry", To: productRegistry}},
		{Chart: CalicoChart, Edit: yamledit.Edit{Key: "node.registry", To: productRegistry}},
		{Chart: CalicoChart, Edit: yamledit.Edit{Key: "flannelMigration.registry", To: productRegistry}},
	}
}

// ValueEditsFor points the operator and product charts at the versions a
// release pins.
var ValueEditsFor = func(productVersion, productRegistry, operatorImage, operatorVersion, operatorRegistry string) []ValueEdit {
	return append(
		slices.Clone(calicoChartEdits(productVersion, productRegistry)),
		operatorChartEdits(productVersion, productRegistry, operatorImage, operatorVersion, operatorRegistry)...,
	)
}

// VersionSourceDirs returns the chart directories that name the versions of a release.
func VersionSourceDirs(repoRoot string) (calico, operator string) {
	return filepath.Join(repoRoot, DirName, CalicoChart), filepath.Join(repoRoot, DirName, TigeraOperatorChart)
}

func DigestSource(recordsDir string) (registry.DigestSource, error) {
	return outputs.DigestSourceFor(recordsDir, PublishStep)
}

// Published is where a release's charts went. Index is empty when no index
// was published.
type Published struct {
	Registry    string
	DownloadURL string
	Index       string
}

// Metadata is the charts' section of the release metadata. Each chart is
// recorded at the registry in at.
func Metadata(recordsDir string, c Chart, at Published, d outputs.Digests) (*outputs.Charts, error) {
	src, err := DigestSource(recordsDir)
	if err != nil {
		return nil, err
	}
	out := &outputs.Charts{Version: c.Version(), Index: at.Index, Entries: map[string]outputs.Chart{}}
	var errs []error
	for _, name := range c.Names {
		u, err := url.JoinPath(at.DownloadURL, FileName(name, c.Version()))
		if err != nil {
			errs = append(errs, fmt.Errorf("chart %s URL: %w", name, err))
			continue
		}
		ref := c.Ref(at.Registry, name)
		digest, err := d.Of(src, ref)
		if err != nil {
			errs = append(errs, fmt.Errorf("chart %s: %w", name, err))
			continue
		}
		out.Entries[name] = outputs.Chart{Image: ref, Digest: digest, URL: u}
	}
	return out, errors.Join(errs...)
}
