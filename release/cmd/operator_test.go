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
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/sirupsen/logrus"
	cli "github.com/urfave/cli/v3"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/github"
	"github.com/projectcalico/calico/release/internal/operator"
	"github.com/projectcalico/calico/release/internal/pinnedversion"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/version"
)

func TestPinnedOperator(t *testing.T) {
	pinned := registry.Component{
		Registry: "quay.io/pinned",
		Image:    "operator",
		Version:  "v1.44.0",
	}
	for _, tc := range []struct {
		name         string
		args         []string
		env          map[string]string
		wantRegistry string
		wantImage    string
	}{
		{
			name:         "empty env vars leave the pin",
			args:         []string{"publish"},
			env:          map[string]string{"OPERATOR_REGISTRY": "", "OPERATOR_IMAGE": ""},
			wantRegistry: "quay.io/pinned",
			wantImage:    "operator",
		},
		{name: "unset flags leave the pin", args: []string{"publish"}, wantRegistry: "quay.io/pinned", wantImage: "operator"},
		{
			name:         "registry flag overrides the pin",
			args:         []string{"publish", "--operator-registry", "gcr.io/flagged"},
			wantRegistry: "gcr.io/flagged",
			wantImage:    "operator",
		},
		{
			name:         "image flag overrides the pin",
			args:         []string{"publish", "--operator-image", "flagged/operator"},
			wantRegistry: "quay.io/pinned",
			wantImage:    "flagged/operator",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg := &Config{RepoRootDir: "/repo", TmpDir: "/tmp/release"}
			var got operator.Operator
			cmd := &cli.Command{
				Flags: freshFlags(hashreleasePublishFlags()),
				Action: func(_ context.Context, c *cli.Command) error {
					got = pinnedOperator(cfg, c, pinned, "v3.34.0")
					return nil
				},
			}
			if err := cmd.Run(context.Background(), append(tc.args, "--operator-branch", "release-v1.44")); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got.Registry != tc.wantRegistry {
				t.Errorf("Registry = %q, want %q", got.Registry, tc.wantRegistry)
			}
			if got.Image != tc.wantImage {
				t.Errorf("Image = %q, want %q", got.Image, tc.wantImage)
			}
			if got.Version != pinned.Version {
				t.Errorf("Version = %q, want %q", got.Version, pinned.Version)
			}
			if got.Product.Version != "v3.34.0" {
				t.Errorf("Product.Version = %q, want v3.34.0", got.Product.Version)
			}
			if got.Dir != "/tmp/release/operator" {
				t.Errorf("Dir = %q, want /tmp/release/operator", got.Dir)
			}
		})
	}
}

func TestOperatorFlags(t *testing.T) {
	t.Run("custom product registry", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			args    []string
			wantErr bool
		}{
			{name: "neither set", args: []string{"build"}},
			{
				name:    "product registry alone",
				args:    []string{"build", "--registry", "gcr.io/mine"},
				wantErr: true,
			},
			{
				name: "both set",
				args: []string{"build", "--registry", "gcr.io/mine", "--operator-registry", "gcr.io/mine"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var got error
				cmd := &cli.Command{
					Flags: freshFlags([]cli.Flag{registryFlag, operatorRegistryFlag, ocpBundleFlag, manifestsFlag}),
					Action: func(_ context.Context, c *cli.Command) error {
						got = validateHashreleaseBuildFlags(c)
						return nil
					},
				}
				if err := cmd.Run(context.Background(), tc.args); err != nil {
					t.Fatalf("run: %v", err)
				}
				if tc.wantErr && got == nil {
					t.Fatal("expected an error, got nil")
				}
				if !tc.wantErr && got != nil {
					t.Fatalf("unexpected error: %v", got)
				}
			})
		}
	})

	// The publish commands build the operator from flags rather than a pin, so
	// one that does not register them publishes an unnamed image to nowhere.
	t.Run("publish flags", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			flags []cli.Flag
		}{
			{name: "release", flags: releasePublishFlags()},
			{name: "hashrelease", flags: hashreleasePublishFlags()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &Config{RepoRootDir: fakeRepo(t, "v3.34.0")}
				var got *operator.Operator
				cmd := &cli.Command{
					Flags: freshFlags(tc.flags),
					Action: func(_ context.Context, c *cli.Command) error {
						var err error
						got, _, err = releaseOperator(cfg, c)
						return err
					},
				}
				if err := cmd.Run(context.Background(), []string{"publish"}); err != nil {
					t.Fatalf("run: %v", err)
				}
				if got.Image != operator.Image {
					t.Errorf("Image = %q, want %q", got.Image, operator.Image)
				}
				if got.Registry != registry.DefaultOperatorRegistry {
					t.Errorf("Registry = %q, want %q", got.Registry, registry.DefaultOperatorRegistry)
				}
			})
		}
	})

	t.Run("a publish checks the images of the arches it is given", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			flags []cli.Flag
		}{
			{name: "release", flags: releasePublishFlags()},
			{name: "hashrelease", flags: hashreleasePublishFlags()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				o := operator.Operator{Dir: t.TempDir(), Version: "v1.44.0", Image: operator.Image, Registry: registry.DefaultOperatorRegistry}
				r := &command.Recorder{Reply: func(command.Call) (string, error) { return "'" + o.Version + "'", nil }}
				prev := commandRunner
				commandRunner = r
				t.Cleanup(func() { commandRunner = prev })

				cmd := &cli.Command{
					Flags: freshFlags(tc.flags),
					Action: func(_ context.Context, c *cli.Command) error {
						return operatorPublishDriver(c, o, operatorVariants(c), false, t.TempDir(), t.TempDir()).Preflight()
					},
				}
				args := []string{"publish", "--operator", "--architecture", "amd64", "--architecture", "arm64"}
				if err := cmd.Run(context.Background(), args); err != nil {
					t.Fatalf("run: %v", err)
				}
				var got []string
				for _, c := range r.Calls() {
					got = append(got, c.Args[len(c.Args)-1])
				}
				ref := o.Registry + "/" + o.Image + ":" + o.Version
				if want := []string{ref + "-amd64", ref + "-arm64"}; !slices.Equal(got, want) {
					t.Errorf("inspected %q, want %q", got, want)
				}
			})
		}
	})

	t.Run("the image flag names the operator image", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			flags []cli.Flag
			image func(*Config, *cli.Command) (string, error)
		}{
			{name: "hashrelease build pin", flags: hashreleaseBuildFlags(), image: func(cfg *Config, c *cli.Command) (string, error) {
				return pinConfig(cfg, c).Operator.Image, nil
			}},
			{name: "release build", flags: releaseBuildFlags(), image: func(cfg *Config, c *cli.Command) (string, error) {
				o, _, err := releaseOperator(cfg, c)
				if err != nil {
					return "", err
				}
				return o.Image, nil
			}},
			{name: "release publish", flags: releasePublishFlags(), image: func(cfg *Config, c *cli.Command) (string, error) {
				o, _, err := releaseOperator(cfg, c)
				if err != nil {
					return "", err
				}
				return o.Image, nil
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &Config{RepoRootDir: fakeRepo(t, "v3.34.0"), TmpDir: t.TempDir()}
				var got string
				cmd := &cli.Command{
					Flags: freshFlags(tc.flags),
					Action: func(_ context.Context, c *cli.Command) error {
						var err error
						got, err = tc.image(cfg, c)
						return err
					},
				}
				if err := cmd.Run(context.Background(), []string{"build", "--operator-image", "mirror/operator"}); err != nil {
					t.Fatalf("run: %v", err)
				}
				if got != "mirror/operator" {
					t.Errorf("Image = %q, want mirror/operator", got)
				}
			})
		}
	})

	t.Run("a release checks out the operator's version tag", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			flags    []cli.Flag
			args     []string
			wantRepo bool
		}{
			{name: "build", flags: releaseBuildFlags(), args: []string{"--operator"}, wantRepo: true},
			{name: "publish", flags: releasePublishFlags(), args: []string{"--operator"}, wantRepo: true},
			{name: "not in a build by default", flags: releaseBuildFlags()},
			{name: "not in a publish by default", flags: releasePublishFlags()},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &Config{RepoRootDir: fakeRepo(t, "v3.34.0"), TmpDir: "/tmp/release"}
				var got *operator.Operator
				var repo *github.LocalRepo
				cmd := &cli.Command{
					Flags: freshFlags(tc.flags),
					Action: func(_ context.Context, c *cli.Command) error {
						var err error
						got, repo, err = releaseOperator(cfg, c)
						return err
					},
				}
				if err := cmd.Run(context.Background(), append([]string{"release", "--operator-branch", "release-v1.44"}, tc.args...)); err != nil {
					t.Fatalf("run: %v", err)
				}
				if !tc.wantRepo {
					if repo != nil || got.Dir != "" {
						t.Errorf("repo = %+v, Dir = %q, want neither", repo, got.Dir)
					}
					return
				}
				if repo == nil {
					t.Fatal("repo = nil, want the operator checkout")
				}
				if repo.Branch != got.Version {
					t.Errorf("Branch = %q, want the operator version %q", repo.Branch, got.Version)
				}
				if got.Dir != "/tmp/release/operator" {
					t.Errorf("Dir = %q, want /tmp/release/operator", got.Dir)
				}
			})
		}
	})

	t.Run("follows the product registry", func(t *testing.T) {
		prev := productRegistry
		productRegistry = func(*cli.Command) string { return "gcr.io/chosen/path" }
		t.Cleanup(func() { productRegistry = prev })

		var got operator.Operator
		cmd := &cli.Command{
			Flags: freshFlags(hashreleaseBuildFlags()),
			Action: func(_ context.Context, c *cli.Command) error {
				got = pinnedOperator(&Config{RepoRootDir: "/repo"}, c, registry.Component{Version: "v1.44.0"}, "v3.34.0")
				return nil
			},
		}
		if err := cmd.Run(context.Background(), []string{"build"}); err != nil {
			t.Fatalf("run: %v", err)
		}
		if got.Product.Registry != "gcr.io/chosen/path" {
			t.Errorf("ProductRegistry = %q, want gcr.io/chosen/path", got.Product.Registry)
		}
	})
}

func TestOperatorRepo(t *testing.T) {
	repo := func(t *testing.T, flags []cli.Flag, args ...string) *github.LocalRepo {
		t.Helper()
		var got *github.LocalRepo
		cmd := &cli.Command{
			Flags: freshFlags(flags),
			Action: func(_ context.Context, c *cli.Command) error {
				got = operatorRepo(&Config{TmpDir: "/tmp/release"}, c)
				return nil
			},
		}
		if err := cmd.Run(context.Background(), append([]string{"build"}, args...)); err != nil {
			t.Fatalf("run: %v", err)
		}
		return got
	}
	withOperator := append(slices.Clone(operatorGitFlags), operatorFlag(true))

	t.Run("follows the flags", func(t *testing.T) {
		got := repo(t, withOperator, "--operator-org", "example", "--operator-repo", "op", "--operator-branch", "release-v1.44", "--operator-remote", "up")
		want := github.Repo{Owner: "example", Name: "op", Branch: "release-v1.44", Remote: "up"}
		if got == nil || got.Repo != want {
			t.Fatalf("repo = %+v, want %+v", got, want)
		}
		if got.Dir() != "/tmp/release/op" {
			t.Errorf("Dir() = %q, want /tmp/release/op", got.Dir())
		}
	})

	t.Run("included", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			flags []cli.Flag
			args  []string
			want  bool
		}{
			{"by the operator flag", withOperator, nil, true},
			{"not when the operator is off", withOperator, []string{"--operator=false"}, false},
			{"by a hashrelease", standaloneHashreleaseFlags, []string{"--hashrelease"}, true},
			{"not by a build that is not a hashrelease", standaloneHashreleaseFlags, nil, false},
			{"not by a command without either flag", operatorGitFlags, nil, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := repo(t, tc.flags, tc.args...); (got != nil) != tc.want {
					t.Errorf("repo = %+v, want included %v", got, tc.want)
				}
			})
		}
	})

	// Every step that can generate the pin must pin the operator alike, or a
	// step after the build regenerates it with a different hash.
	t.Run("pins the operator repo", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			flags []cli.Flag
		}{
			{name: "hashrelease", flags: hashreleaseBuildFlags()},
			{name: "manifests", flags: manifestsBuildFlags},
			{name: "charts", flags: chartsBuildFlags},
			{name: "binaries", flags: binariesBuildFlags},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				var got pinnedversion.Config
				cmd := &cli.Command{
					Flags: freshFlags(tc.flags),
					Action: func(_ context.Context, c *cli.Command) error {
						got = pinConfig(&Config{RepoRootDir: "/repo", TmpDir: tmp}, c)
						return nil
					},
				}
				args := []string{"build", "--operator-branch", "release-v1.44"}
				if slices.Contains(tc.flags, cli.Flag(hashreleaseFlag)) {
					args = append(args, "--hashrelease")
				}
				if err := cmd.Run(context.Background(), args); err != nil {
					t.Fatalf("run: %v", err)
				}
				want := []pinnedversion.Repo{{Component: operator.ComponentName, Dir: filepath.Join(tmp, "operator"), Branch: "release-v1.44"}}
				if diff := cmp.Diff(want, got.Repos, cmpopts.IgnoreFields(pinnedversion.Repo{}, "Clone")); diff != "" {
					t.Errorf("Repos (-want +got):\n%s", diff)
				}
			})
		}
	})

	// A hashrelease build clones the operator fresh. A step run after it reuses
	// that clone, so it pins the commit the build did.
	t.Run("clones the operator", func(t *testing.T) {
		t.Chdir(t.TempDir())
		hooks := logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))
		t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(hooks) })
		prevVersion := releaseVersion
		releaseVersion = func(*Config, *cli.Command) (*version.Version, error) {
			v, err := version.New("v3.33.0")
			return &v, err
		}
		t.Cleanup(func() { releaseVersion = prevVersion })
		for _, tc := range []struct {
			name      string
			action    func(*Config) func(context.Context, *cli.Command) error
			flags     []cli.Flag
			cloned    bool
			wantClone bool
			args      []string
		}{
			{"hashrelease, nothing cloned", hashreleaseBuildAction, hashreleaseBuildFlags(), false, true, nil},
			{"hashrelease, already cloned", hashreleaseBuildAction, hashreleaseBuildFlags(), true, true, nil},
			{"hashrelease, operator off", hashreleaseBuildAction, hashreleaseBuildFlags(), false, false, []string{"--operator=false"}},
			{"manifests, not a hashrelease", manifestsBuildAction, manifestsBuildFlags, false, false, []string{"--hashrelease=false"}},
			{"manifests, nothing cloned", manifestsBuildAction, manifestsBuildFlags, false, true, nil},
			{"manifests, already cloned", manifestsBuildAction, manifestsBuildFlags, true, false, nil},
			{"charts, nothing cloned", chartsBuildAction, chartsBuildFlags, false, true, nil},
			{"charts, already cloned", chartsBuildAction, chartsBuildFlags, true, false, nil},
			{"binaries, nothing cloned", binariesBuildAction, binariesBuildFlags, false, true, nil},
			{"binaries, already cloned", binariesBuildAction, binariesBuildFlags, true, false, nil},
			{"publish plan, nothing built", hashreleasePublishAction, hashreleasePublishFlags(), false, true, []string{"--plan", "--no-publish-to-hashrelease-server"}},
			{"publish, nothing built", hashreleasePublishAction, hashreleasePublishFlags(), false, false, []string{"--no-publish-to-hashrelease-server"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := &command.Recorder{}
				prev := commandRunner
				commandRunner = r
				t.Cleanup(func() { commandRunner = prev })
				tmp := t.TempDir()
				if tc.cloned {
					if err := os.MkdirAll(filepath.Join(tmp, "operator"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				cfg := &Config{RepoRootDir: "/repo", TmpDir: tmp}
				cmd := &cli.Command{Flags: freshFlags(tc.flags), Action: tc.action(cfg)}
				args := []string{"build", "--operator-branch", "release-v1.44"}
				if slices.Contains(tc.flags, cli.Flag(hashreleaseFlag)) {
					args = append(args, "--hashrelease")
				}
				args = append(args, tc.args...)
				// Nothing answers for git, so each action stops at its pin.
				_ = cmd.Run(context.Background(), args)
				got := slices.ContainsFunc(r.Calls(), func(c command.Call) bool {
					return c.Name == "git" && len(c.Args) > 0 && c.Args[0] == "clone" && c.Args[len(c.Args)-1] == "operator"
				})
				if got != tc.wantClone {
					t.Errorf("cloned = %v, want %v; calls = %+v", got, tc.wantClone, r.Calls())
				}
			})
		}
	})
}

func TestOperatorCheckout(t *testing.T) {
	run := func(t *testing.T, r *command.Recorder, tmp string, args ...string) (*github.LocalRepo, error) {
		t.Helper()
		prev := commandRunner
		commandRunner = r
		t.Cleanup(func() { commandRunner = prev })
		var got *github.LocalRepo
		var err error
		cmd := &cli.Command{
			Flags: freshFlags(append(slices.Clone(operatorGitFlags), operatorFlag(true))),
			Action: func(_ context.Context, c *cli.Command) error {
				got, err = operatorCheckout(&Config{TmpDir: tmp}, c)
				return nil
			},
		}
		if runErr := cmd.Run(context.Background(), append([]string{"prep", "--operator-branch", "release-v1.44"}, args...)); runErr != nil {
			t.Fatalf("run: %v", runErr)
		}
		return got, err
	}

	t.Run("clones the operator", func(t *testing.T) {
		tmp := t.TempDir()
		r := &command.Recorder{}
		got, err := run(t, r, tmp)
		if err != nil {
			t.Fatalf("operatorCheckout: %v", err)
		}
		if got == nil || got.Dir() != filepath.Join(tmp, "operator") {
			t.Errorf("repo = %+v, want one in %s", got, filepath.Join(tmp, "operator"))
		}
		if calls := r.Calls(); len(calls) != 1 || calls[0].Args[0] != "clone" {
			t.Errorf("calls = %+v, want one clone", calls)
		}
	})

	t.Run("fails when the operator is off", func(t *testing.T) {
		r := &command.Recorder{}
		_, err := run(t, r, t.TempDir(), "--operator=false")
		if err == nil || !strings.Contains(err.Error(), "--operator") {
			t.Errorf("err = %v, want one naming --operator", err)
		}
		if len(r.Calls()) != 0 {
			t.Errorf("calls = %+v, want none", r.Calls())
		}
	})
}

func TestOperatorDrivers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      []string
		wantOn    bool
		wantCheck bool
	}{
		{name: "the operator on gives its steps and its checks", wantOn: true, wantCheck: true},
		{name: "the operator off gives none of them", args: []string{"--no-operator"}},
		{name: "validation off drops the publish check", args: []string{"--no-validation"}, wantOn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := operator.Operator{Image: operator.Image, Version: "v1.44.0"}
			var build, publish operator.Driver
			c := &cli.Command{
				Name:  "build",
				Flags: append([]cli.Flag{operatorFlag(true)}, freshFlags([]cli.Flag{validationFlag})...),
				Action: func(_ context.Context, c *cli.Command) error {
					build = operatorBuildDriver(c, o, operatorVariants(c), false, t.TempDir())
					publish = operatorPublishDriver(c, o, operatorVariants(c), false, t.TempDir(), t.TempDir())
					return nil
				},
			}
			if err := c.Run(context.Background(), append([]string{"build"}, tc.args...)); err != nil {
				t.Fatalf("run: %v", err)
			}
			for name, d := range map[string]operator.Driver{"build": build, "publish": publish} {
				if d.Operator != o {
					t.Errorf("%s operator = %+v, want %+v", name, d.Operator, o)
				}
				if d.Skip == tc.wantOn {
					t.Errorf("%s skip = %v, want %v", name, d.Skip, !tc.wantOn)
				}
				if (d.Do != nil) != tc.wantOn {
					t.Errorf("%s step on = %v, want %v", name, d.Do != nil, tc.wantOn)
				}
				if (d.Verify != nil) != tc.wantOn {
					t.Errorf("%s done check on = %v, want %v", name, d.Verify != nil, tc.wantOn)
				}
			}
			if (publish.Preflight != nil) != tc.wantCheck {
				t.Errorf("publish check on = %v, want %v", publish.Preflight != nil, tc.wantCheck)
			}
		})
	}
}
