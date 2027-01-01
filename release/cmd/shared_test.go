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

package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	cli "github.com/urfave/cli/v3"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/env"
	"github.com/projectcalico/calico/release/internal/operator"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/pinnedversion"
	"github.com/projectcalico/calico/release/internal/registry"
)

// fakeRunner runs nothing and records what it was asked to run.
type fakeRunner struct {
	*command.Recorder
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{&command.Recorder{Reply: func(c command.Call) (string, error) {
		// Stand in for helm: `repo index <dir>` writes the index into that dir.
		if len(c.Args) > 2 && c.Args[0] == "repo" && c.Args[1] == "index" {
			_ = os.WriteFile(filepath.Join(c.Args[2], "index.yaml"), []byte("entries:"), 0o644)
		}
		if arches, ok := replyArches(c); ok {
			return arches, nil
		}
		if slices.Contains(c.Args, "build-images") {
			// The publish asks each directory for its image names.
			return "calico calico-windows", nil
		}
		return "", nil
	}}}
}

// replyArches answers make valid-arches as lib.Makefile does for a Makefile
// that keeps the ARCHES it is given.
func replyArches(c command.Call) (string, bool) {
	if c.Name != "make" || !slices.Contains(c.Args, "valid-arches") {
		return "", false
	}
	arches := ""
	for _, kv := range c.Env {
		if v, ok := strings.CutPrefix(kv, env.Arches+"="); ok {
			arches = v
		}
	}
	return arches, true
}

// dirAndArgs lets a match name the dir a command ran in as if it were an arg.
func (r *fakeRunner) dirAndArgs() [][]string {
	var out [][]string
	for _, c := range r.Calls() {
		out = append(out, append([]string{c.Dir}, c.Args...))
	}
	return out
}

func (r *fakeRunner) args() [][]string {
	var out [][]string
	for _, c := range r.Calls() {
		out = append(out, c.Args)
	}
	return out
}

func (r *fakeRunner) envs() [][]string {
	var out [][]string
	for _, c := range r.Calls() {
		out = append(out, c.Env)
	}
	return out
}

// logPaths skips calls that write no log, such as make reading a value.
func (r *fakeRunner) logPaths() []string {
	var out []string
	for _, c := range r.Calls() {
		if c.LogFile != "" {
			out = append(out, c.LogFile)
		}
	}
	return out
}

// envFor returns the environment of the first recorded call whose dir or args
// contain every one of want.
func (r *fakeRunner) envFor(want ...string) []string {
	for _, c := range r.Calls() {
		if containsAll(append([]string{c.Dir}, c.Args...), want) {
			return c.Env
		}
	}
	return nil
}

// ranExactly is ran for callers that pass whole arguments: a target name is a
// prefix of a longer one, so a substring match cannot tell them apart.
func (r *fakeRunner) ranExactly(want ...string) bool {
	return slices.ContainsFunc(r.dirAndArgs(), func(args []string) bool {
		for _, w := range want {
			if !slices.Contains(args, w) {
				return false
			}
		}
		return true
	})
}

// ran reports whether any recorded call's dir or args contain every one of want.
func (r *fakeRunner) ran(want ...string) bool {
	return slices.ContainsFunc(r.dirAndArgs(), func(args []string) bool {
		return containsAll(args, want)
	})
}

// cli flags are package-level and remember whether they were set, so a test
// sharing them sees what an earlier one parsed.
func freshFlags(flags []cli.Flag) []cli.Flag {
	out := make([]cli.Flag, 0, len(flags))
	for _, f := range flags {
		switch v := f.(type) {
		case *cli.StringFlag:
			out = append(out, freshFlag(v))
		case *cli.StringSliceFlag:
			out = append(out, freshFlag(v))
		case *cli.BoolFlag:
			out = append(out, freshFlag(v))
		case *cli.BoolWithInverseFlag:
			out = append(out, &cli.BoolWithInverseFlag{
				Name: v.Name, Category: v.Category, Usage: v.Usage, Sources: v.Sources,
				Value: v.Value, Aliases: v.Aliases, Action: v.Action,
			})
		default:
			out = append(out, f)
		}
	}
	return out
}

// A struct copy would keep that a flag was set but not its value, so the copy
// would read neither its environment variable nor metadata.mk.
func freshFlag[T any, C any, V cli.ValueCreator[T, C]](f *cli.FlagBase[T, C, V]) *cli.FlagBase[T, C, V] {
	return &cli.FlagBase[T, C, V]{
		Name: f.Name, Category: f.Category, DefaultText: f.DefaultText, Usage: f.Usage, HideDefault: f.HideDefault,
		Sources: f.Sources, Required: f.Required, Hidden: f.Hidden, Local: f.Local,
		Value: f.Value, Destination: f.Destination, Aliases: f.Aliases, TakesFile: f.TakesFile,
		Action: f.Action, Config: f.Config, OnlyOnce: f.OnlyOnce,
		Validator: f.Validator, ValidateDefaults: f.ValidateDefaults,
	}
}

func containsAll(args, want []string) bool {
	for _, w := range want {
		if !slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, w) }) {
			return false
		}
	}
	return true
}

// fakeRepo writes the manifests a version is resolved from, so the step
// commands run without a checkout. It is a var because a product reads a
// different image name, and may read more than these two files.
var fakeRepo = func(t *testing.T, version string) string {
	t.Helper()
	root := t.TempDir()
	manifests := filepath.Join(root, "manifests", "ocp")
	if err := os.MkdirAll(manifests, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	write := func(path, content string) {
		if err := os.WriteFile(filepath.Join(root, "manifests", path), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	write(filepath.Join("ocp", "02-tigera-operator.yaml"), "          image: quay.io/calico/calico:"+version+"\n")
	write("tigera-operator.yaml", "          image: quay.io/tigera/operator:"+version+"\n")
	writeChartValues(t, root)
	return root
}

// The values a release rewrites before packaging. Each chart carries the keys
// its edits target, so a fixture missing one fails the way the real tree would.
var fakeChartValues = map[string]string{
	"tigera-operator": `tigeraOperator:
  image: tigera/operator
  version: master
  registry: quay.io
calicoctl:
  image: quay.io/calico/ctl
  tag: master
`,
	"calico": `version: master
node:
  registry: quay.io/calico
calicoctl:
  registry: quay.io/calico
typha:
  registry: quay.io/calico
cni:
  registry: quay.io/calico
kubeControllers:
  registry: quay.io/calico
flannelMigration:
  registry: quay.io/calico
dikastes:
  registry: quay.io/calico
csi-driver:
  registry: quay.io/calico
webhooks:
  registry: quay.io/calico
`,
}

func writeChartValues(t *testing.T, root string) {
	t.Helper()
	for chart, values := range fakeChartValues {
		dir := filepath.Join(root, "charts", chart)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "values.yaml"), []byte(values), 0o644); err != nil {
			t.Fatalf("write values: %v", err)
		}
	}
}

func TestHashreleaseBuilds(t *testing.T) {
	// A hashrelease build may generate its pin, which needs the branch prefix.
	t.Run("can generate the pin", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			flags []cli.Flag
		}{
			{name: "manifests", flags: manifestsBuildFlags},
			{name: "charts", flags: chartsBuildFlags},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var got pinnedversion.Config
				cmd := &cli.Command{
					Flags: freshFlags(tc.flags),
					Action: func(_ context.Context, c *cli.Command) error {
						got = pinConfig(&Config{RepoRootDir: "/repo", TmpDir: t.TempDir()}, c)
						return nil
					},
				}
				if err := cmd.Run(context.Background(), []string{"build", "--hashrelease"}); err != nil {
					t.Fatalf("run: %v", err)
				}
				if got.ReleaseBranchPrefix != releaseBranchPrefixFlag.Value {
					t.Errorf("ReleaseBranchPrefix = %q, want %q", got.ReleaseBranchPrefix, releaseBranchPrefixFlag.Value)
				}
			})
		}
	})
}

func TestConfigReleaseImages(t *testing.T) {
	t.Run("sweeps once however often it is asked", func(t *testing.T) {
		r := newFakeRunner()
		prev := commandRunner
		commandRunner = r
		t.Cleanup(func() { commandRunner = prev })

		cfg := &Config{RepoRootDir: "/repo"}
		first, err := cfg.ReleaseImages()
		if err != nil {
			t.Fatalf("first: %v", err)
		}
		sweep := len(r.Calls())
		second, err := cfg.ReleaseImages()
		if err != nil {
			t.Fatalf("second: %v", err)
		}
		if diff := cmp.Diff(first, second); diff != "" {
			t.Errorf("lists differ (-first +second):\n%s", diff)
		}
		if got := len(r.Calls()); got != sweep {
			t.Errorf("second call ran %d more commands, want 0", got-sweep)
		}
	})
}

func TestRecordsDir(t *testing.T) {
	cfg := &Config{OutputDir: t.TempDir()}
	parse := func(t *testing.T, args ...string) *cli.Command {
		t.Helper()
		c := &cli.Command{
			Name:   "publish",
			Flags:  []cli.Flag{hashreleaseFlag},
			Action: func(context.Context, *cli.Command) error { return nil },
		}
		if err := c.Run(context.Background(), append([]string{"publish"}, args...)); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		return c
	}
	pinWithHash := func(hash string) pinned {
		return func(*Config, *cli.Command) (*pinnedversion.Pin, error) {
			return &pinnedversion.Pin{Hash: hash, Operator: registry.Component{Version: "v1.38.0"}}, nil
		}
	}
	noPin := func(*Config, *cli.Command) (*pinnedversion.Pin, error) {
		t.Fatal("a release must not need a pin")
		return nil, nil
	}

	t.Run("a release records where the manager does", func(t *testing.T) {
		got, err := recordsDir(cfg, parse(t), noPin, "v3.30.0")
		if err != nil {
			t.Fatalf("recordsDir: %v", err)
		}
		if want := outputs.RecordsDir(cfg.OutputDir, "v3.30.0"); got != want {
			t.Errorf("records dir = %q, want %q", got, want)
		}
	})

	t.Run("a hashrelease records where the manager does", func(t *testing.T) {
		got, err := recordsDir(cfg, parse(t, "--hashrelease"), pinWithHash("abc"), "v1.38.0")
		if err != nil {
			t.Fatalf("recordsDir: %v", err)
		}
		if want := outputs.RecordsDir(cfg.OutputDir, "abc"); got != want {
			t.Errorf("records dir = %q, want %q", got, want)
		}
	})

	t.Run("hashreleases with the same operator version keep records apart", func(t *testing.T) {
		c := parse(t, "--hashrelease")
		a, err := recordsDir(cfg, c, pinWithHash("abc"), "v1.38.0")
		if err != nil {
			t.Fatalf("recordsDir: %v", err)
		}
		b, err := recordsDir(cfg, c, pinWithHash("def"), "v1.38.0")
		if err != nil {
			t.Fatalf("recordsDir: %v", err)
		}
		if a == b {
			t.Errorf("both hashreleases record into %q", a)
		}
	})
}

func TestPinForRelease(t *testing.T) {
	root := fakeRepo(t, "v3.30.0")
	operatorManifest := filepath.Join(root, "manifests", "tigera-operator.yaml")
	if err := os.WriteFile(operatorManifest, []byte("          image: quay.io/tigera/operator:v1.38.0\n"), 0o644); err != nil {
		t.Fatalf("write operator manifest: %v", err)
	}
	prev := generatePin
	t.Cleanup(func() { generatePin = prev })

	t.Run("takes the operator version from the manifests", func(t *testing.T) {
		generatePin = func(pinnedversion.Config, *cli.Command) (*pinnedversion.Pin, error) {
			return &pinnedversion.Pin{
				ProductVersion: "v3.30.0",
				Operator:       registry.Component{Image: registry.OperatorImage, Version: "v3.30.0"},
			}, nil
		}
		pin, err := pinForRelease(&Config{RepoRootDir: root}, &cli.Command{})
		if err != nil {
			t.Fatalf("pinForRelease: %v", err)
		}
		if pin.Operator.Version != "v1.38.0" {
			t.Errorf("operator version = %q, want the manifests' v1.38.0", pin.Operator.Version)
		}
	})

	t.Run("takes the product version from the manifests", func(t *testing.T) {
		const described = "v3.30.0-0-g0123456789ab"
		generatePin = func(pinnedversion.Config, *cli.Command) (*pinnedversion.Pin, error) {
			return &pinnedversion.Pin{
				ProductVersion: described,
				Components: map[string]registry.Component{
					"node":    {Version: described},
					"flannel": {Image: "coreos/flannel", Registry: "quay.io", Version: "v0.12.0"},
				},
			}, nil
		}
		pin, err := pinForRelease(&Config{RepoRootDir: root}, &cli.Command{})
		if err != nil {
			t.Fatalf("pinForRelease: %v", err)
		}
		if pin.ProductVersion != "v3.30.0" {
			t.Errorf("product version = %q, want the manifests' v3.30.0", pin.ProductVersion)
		}
		want := map[string]registry.Component{
			"node":    {Version: "v3.30.0"},
			"flannel": {Image: "coreos/flannel", Registry: "quay.io", Version: "v0.12.0"},
		}
		if diff := cmp.Diff(want, pin.Components); diff != "" {
			t.Errorf("components (-want +got):\n%s", diff)
		}
	})

	t.Run("fails when the manifests name no operator", func(t *testing.T) {
		generatePin = func(pinnedversion.Config, *cli.Command) (*pinnedversion.Pin, error) { return &pinnedversion.Pin{}, nil }
		if _, err := pinForRelease(&Config{RepoRootDir: t.TempDir()}, &cli.Command{}); err == nil {
			t.Error("pinForRelease succeeded without manifests")
		}
	})

	t.Run("leaves the operator checkout at its tag", func(t *testing.T) {
		var got pinnedversion.Config
		generatePin = func(pc pinnedversion.Config, _ *cli.Command) (*pinnedversion.Pin, error) {
			got = pc
			return &pinnedversion.Pin{}, nil
		}
		cmd := &cli.Command{
			Flags: freshFlags(releasePublishFlags()),
			Action: func(_ context.Context, c *cli.Command) error {
				_, err := pinForRelease(&Config{RepoRootDir: root}, c)
				return err
			},
		}
		if err := cmd.Run(context.Background(), []string{"publish", "--operator"}); err != nil {
			t.Fatalf("pinForRelease: %v", err)
		}
		if len(got.Repos) != 0 {
			t.Errorf("pin clones %+v, want nothing", got.Repos)
		}
	})
}

func TestPostreleaseChecksArgs(t *testing.T) {
	base := postreleaseChecks{
		Action:           "release",
		RepoRoot:         "/repo",
		HelmRelease:      "1",
		OperatorVersion:  "v1.38.0",
		Images:           []string{"node", "cni"},
		Registries:       []string{"quay.io/calico", "docker.io/calico"},
		OperatorRegistry: "quay.io",
		OperatorImage:    "tigera/operator",
		HelmRegistries:   []string{"quay.io/calico/charts"},
	}
	t.Run("runs only the checks' own package", func(t *testing.T) {
		args, err := base.args()
		if err != nil {
			t.Fatalf("args: %v", err)
		}
		if slices.Contains(args, "./...") || !slices.Contains(args, ".") {
			t.Errorf("args %v: want package . and not ./...", args)
		}
	})
	t.Run("passes each skip", func(t *testing.T) {
		p := base
		p.SkipImages, p.SkipOperator, p.SkipCharts, p.SkipGitHubRelease = true, true, true, true
		args, err := p.args()
		if err != nil {
			t.Fatalf("args: %v", err)
		}
		for _, want := range []string{"-skip-images=true", "-skip-operator=true", "-skip-charts=true", "-skip-github-release=true"} {
			if !slices.Contains(args, want) {
				t.Errorf("args %v: missing %s", args, want)
			}
		}
	})
	t.Run("passes the action and each run registry", func(t *testing.T) {
		p := base
		p.Registries = []string{"example.com/custom"}
		args, err := p.args()
		if err != nil {
			t.Fatalf("args: %v", err)
		}
		for _, want := range []string{"-action=release", "-repo-root=/repo", "-helm-release=1", "-images=node,cni", "-registry=example.com/custom", "-operator-version=v1.38.0", "-operator-registry=quay.io", "-operator-image=tigera/operator", "-helm-registry=quay.io/calico/charts"} {
			if !slices.Contains(args, want) {
				t.Errorf("args %v: missing %s", args, want)
			}
		}
		if slices.Contains(args, "-registry=quay.io/calico") {
			t.Errorf("args %v: carry a registry the run did not use", args)
		}
	})
	t.Run("rejects the operator in the image list", func(t *testing.T) {
		p := base
		p.Images = []string{"node", registry.OperatorImage}
		if _, err := p.args(); err == nil {
			t.Error("args: want an error for the operator image")
		}
	})
	t.Run("rejects an empty image list", func(t *testing.T) {
		p := base
		p.Images = nil
		if _, err := p.args(); err == nil {
			t.Error("args: want an error for no images")
		}
	})
}

func TestImagesToCheck(t *testing.T) {
	const productVer = "v3.31.0-1-gabc"
	op := operator.Operator{Version: "v1.40.0-1-gdef", Image: registry.OperatorImage, Registry: "quay.io/calico"}
	orig := operator.Variants
	t.Cleanup(func() { operator.Variants = orig })
	operator.Variants = func() []operator.Variant { return []operator.Variant{{Name: "standard"}} }

	t.Run("names images by version and skips those with their own check", func(t *testing.T) {
		imgs := map[string]registry.Component{
			"node":                 {Image: "node", Version: productVer},
			"addon":                {Image: "addon", Version: "v1.2.3-4-g567"},
			"flannel":              pinnedversion.FlannelComponent,
			registry.OperatorImage: {Image: registry.OperatorImage, Version: op.Version, Registry: "quay.io/calico"},
		}
		want := []string{"addon:v1.2.3-4-g567", "node"}
		if diff := cmp.Diff(want, imagesToCheck(imgs, productVer, op)); diff != "" {
			t.Errorf("imagesToCheck (-want +got):\n%s", diff)
		}
	})

	t.Run("lists an image two components share once", func(t *testing.T) {
		imgs := map[string]registry.Component{
			"cni-windows":   {Image: "cni-windows", Version: productVer},
			"cni-windows-2": {Image: "cni-windows", Version: productVer},
		}
		if diff := cmp.Diff([]string{"cni-windows"}, imagesToCheck(imgs, productVer, op)); diff != "" {
			t.Errorf("imagesToCheck (-want +got):\n%s", diff)
		}
	})

	t.Run("adds each operator variant with an image of its own", func(t *testing.T) {
		operator.Variants = func() []operator.Variant {
			return []operator.Variant{{Name: "standard"}, {Name: "other", Image: "operator-other"}}
		}
		got := imagesToCheck(map[string]registry.Component{}, productVer, op)
		if diff := cmp.Diff([]string{"operator-other:" + op.Version}, got); diff != "" {
			t.Errorf("imagesToCheck (-want +got):\n%s", diff)
		}
	})
}
