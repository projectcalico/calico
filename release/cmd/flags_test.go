// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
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
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cli "github.com/urfave/cli/v3"

	"github.com/projectcalico/calico/release/internal/cliext"
	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/github"
)

// runFlags builds a *cli.Command with the given flags and runs it with args.
// The Action is a no-op so any error returned comes from a flag-level Action
// (cross-flag invariants enforced via flag.Action callbacks).
func runFlags(t *testing.T, flags []cli.Flag, args ...string) error {
	t.Helper()
	cmd := &cli.Command{
		Name:  "test",
		Flags: flags,
		Action: func(_ context.Context, _ *cli.Command) error {
			return nil
		},
	}
	return cmd.Run(context.Background(), append([]string{"test"}, args...))
}

// assertRun runs cmd with args and checks the resulting error against wantErr.
// Empty wantErr means "expect no error". Non-empty wantErr is a substring match.
func assertRun(t *testing.T, flags []cli.Flag, args []string, wantErr string) {
	t.Helper()
	err := runFlags(t, flags, args...)
	if wantErr == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", wantErr)
	}
	if !strings.Contains(err.Error(), wantErr) {
		t.Fatalf("expected error containing %q, got %q", wantErr, err.Error())
	}
}

func TestValidationFlagAction(t *testing.T) {
	names := []string{validationFlagName, branchCheckFlagName, imageScanFlagName}
	scanner := []string{"--image-scanner-api", "https://scan.test", "--image-scanner-token", "t", "--image-scanner-select", "s"}
	for _, tc := range []struct {
		name    string
		env     string
		args    []string
		wantOn  []string
		wantErr string
	}{
		{name: "every check is on by default", wantOn: names},
		{name: "turns off the branch check and image scan", args: []string{"--no-validation"}},
		{name: "does the same from the environment", env: "false"},
		{name: "accepts them already off", args: []string{"--no-validation", "--no-branch-check", "--no-image-scan"}},
		{name: "rejects a branch check", args: []string{"--no-validation", "--branch-check"}, wantErr: "--branch-check cannot be used with --no-validation"},
		{name: "rejects an image scan", args: append([]string{"--no-validation", "--image-scan"}, scanner...), wantErr: "--image-scan cannot be used with --no-validation"},
		{name: "leaves the rest on without the branch check", args: []string{"--no-branch-check"}, wantOn: []string{validationFlagName, imageScanFlagName}},
		{name: "leaves the rest on without the image scan", args: []string{"--no-image-scan"}, wantOn: []string{validationFlagName, branchCheckFlagName}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"VALIDATION", "RELEASE_VALIDATION", "BRANCH_CHECK", "RELEASE_BRANCH_CHECK", "RELEASE_IMAGE_SCAN"} {
				t.Setenv(k, "")
				if err := os.Unsetenv(k); err != nil {
					t.Fatal(err)
				}
			}
			if tc.env != "" {
				t.Setenv("VALIDATION", tc.env)
			}
			var on []string
			cmd := &cli.Command{
				Flags: freshFlags(append([]cli.Flag{validationFlag, branchCheckFlag, localFlag}, imageScanFlags...)),
				Action: func(_ context.Context, c *cli.Command) error {
					for _, name := range names {
						if c.Bool(name) {
							on = append(on, name)
						}
					}
					return nil
				},
			}
			err := cmd.Run(context.Background(), append([]string{"test"}, tc.args...))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("run = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if !slices.Equal(on, tc.wantOn) {
				t.Errorf("checks on = %v, want %v", on, tc.wantOn)
			}
		})
	}

	t.Run("allows a command with no image scan", func(t *testing.T) {
		assertRun(t, freshFlags([]cli.Flag{validationFlag, branchCheckFlag}), []string{"--no-validation"}, "")
	})
}

func TestHelmChartsFlagAction(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"defaults pass", nil, ""},
		{"--no-helm-charts alone errors (default helm-index=true)", []string{"--no-helm-charts"}, "--no-helm-index must be set"},
		{"--no-helm-charts --no-helm-index passes", []string{"--no-helm-charts", "--no-helm-index"}, ""},
		{"--no-helm-index alone passes (dependent disabled)", []string{"--no-helm-index"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flags := []cli.Flag{
				helmChartsFlag("TEST_BUILD_CHARTS"),
				helmIndexFlag("TEST_BUILD_HELM_INDEX"),
			}
			assertRun(t, flags, tc.args, tc.wantErr)
		})
	}
}

func TestImagesArchiveImagesFlagAction(t *testing.T) {
	// Default-true (release-style) defaults: images=true, archive=true.
	t.Run("release defaults", func(t *testing.T) {
		cases := []struct {
			name    string
			args    []string
			wantErr string
		}{
			{"defaults pass", nil, ""},
			{"--no-images alone errors (default archive=true)", []string{"--no-images"}, "cannot archive images without building them"},
			{"--no-images --no-archive-images passes", []string{"--no-images", "--no-archive-images"}, ""},
			{"--no-archive-images alone passes (warning only)", []string{"--no-archive-images"}, ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				flags := []cli.Flag{
					imagesFlag(true, "TEST_BUILD_IMAGES_R"),
					archiveImagesFlag(true, "TEST_BUILD_ARCHIVE_IMAGES_R"),
				}
				assertRun(t, flags, tc.args, tc.wantErr)
			})
		}
	})

	// Default-false (hashrelease-style) defaults: images=false, archive=false.
	t.Run("hashrelease defaults", func(t *testing.T) {
		cases := []struct {
			name    string
			args    []string
			wantErr string
		}{
			{"defaults pass", nil, ""},
			{"--archive-images alone errors (default images=false)", []string{"--archive-images"}, "cannot archive images without building them"},
			{"--images --archive-images passes", []string{"--images", "--archive-images"}, ""},
			{"--images alone passes (warning only)", []string{"--images"}, ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				flags := []cli.Flag{
					imagesFlag(false, "TEST_BUILD_IMAGES_H"),
					archiveImagesFlag(false, "TEST_BUILD_ARCHIVE_IMAGES_H"),
				}
				assertRun(t, flags, tc.args, tc.wantErr)
			})
		}
	})

	// On publish commands archive-images is not registered. images.Action
	// must skip the archive dependency check rather than misfire.
	t.Run("publish (no archive-images registered)", func(t *testing.T) {
		flags := []cli.Flag{imagesFlag(true, "TEST_PUBLISH_IMAGES")}
		assertRun(t, flags, []string{"--no-images"}, "")
		assertRun(t, flags, nil, "")
	})
}

// Non-hashrelease builds tolerate --no-manifests --ocp-bundle (uses checked-in
// manifests). Hashrelease enforcement lives in validateHashreleaseBuildFlags.
func TestManifestsOCPBundleNoFlagAction(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"defaults pass", nil},
		{"--no-manifests alone passes (no flag-level Action)", []string{"--no-manifests"}},
		{"--no-manifests --no-ocp-bundle passes", []string{"--no-manifests", "--no-ocp-bundle"}},
		{"--no-ocp-bundle alone passes", []string{"--no-ocp-bundle"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertRun(t, []cli.Flag{manifestsFlag, ocpBundleFlag}, tc.args, "")
		})
	}
}

func TestValidateHashreleaseBuildFlagsOCPManifests(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"defaults pass", nil, ""},
		{"--no-manifests alone errors (ocp-bundle still default true)", []string{"--no-manifests"}, "--ocp-bundle requires --manifests"},
		{"--no-manifests --no-ocp-bundle passes", []string{"--no-manifests", "--no-ocp-bundle"}, ""},
		{"--no-ocp-bundle alone passes", []string{"--no-ocp-bundle"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cli.Command{
				Name:  "test",
				Flags: hashreleaseBuildFlags(),
				Action: func(_ context.Context, c *cli.Command) error {
					return validateHashreleaseBuildFlags(c)
				},
			}
			err := cmd.Run(context.Background(), append([]string{"test"}, tc.args...))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

// TestEnvVarPrecedence pins down the legacy-alias-wins behaviour. The first
// env var listed in cli.EnvVars(...) takes precedence; legacy aliases like
// ARCHIVE_IMAGES, UPDATE_HELM_INDEX, and PUBLISH_GIT_TAG must be listed first
// in their respective Sources slices so existing CI configs keep winning over
// the new BUILD_*/PUBLISH_*/RELEASE_* names.
func TestEnvVarPrecedence(t *testing.T) {
	cases := []struct {
		name        string
		legacyKey   string
		legacyValue string
		newKey      string
		newValue    string
		flagFn      func() cli.Flag
		flagName    string
		want        bool
	}{
		{
			name:        "ARCHIVE_IMAGES wins over BUILD_IMAGES_ARCHIVE",
			legacyKey:   "ARCHIVE_IMAGES",
			legacyValue: "false",
			newKey:      "BUILD_IMAGES_ARCHIVE",
			newValue:    "true",
			flagFn: func() cli.Flag {
				return archiveImagesFlag(true, "ARCHIVE_IMAGES", "BUILD_IMAGES_ARCHIVE")
			},
			flagName: archiveImagesFlagName,
			want:     false,
		},
		{
			name:        "UPDATE_HELM_INDEX wins over BUILD_HELM_INDEX",
			legacyKey:   "UPDATE_HELM_INDEX",
			legacyValue: "false",
			newKey:      "BUILD_HELM_INDEX",
			newValue:    "true",
			flagFn: func() cli.Flag {
				return helmIndexFlag("UPDATE_HELM_INDEX", "BUILD_HELM_INDEX")
			},
			flagName: helmIndexFlagName,
			want:     false,
		},
		{
			name:        "PUBLISH_GIT_TAG wins over PUBLISH_GIT_REF",
			legacyKey:   "PUBLISH_GIT_TAG",
			legacyValue: "false",
			newKey:      "PUBLISH_GIT_REF",
			newValue:    "true",
			flagFn: func() cli.Flag {
				return &cli.BoolWithInverseFlag{
					Name:    "git-ref",
					Sources: cli.EnvVars("PUBLISH_GIT_TAG", "PUBLISH_GIT_REF"),
					Value:   true,
				}
			},
			flagName: "git-ref",
			want:     false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.legacyKey, tc.legacyValue)
			t.Setenv(tc.newKey, tc.newValue)
			var got bool
			cmd := &cli.Command{
				Name:  "test",
				Flags: []cli.Flag{tc.flagFn()},
				Action: func(_ context.Context, c *cli.Command) error {
					got = c.Bool(tc.flagName)
					return nil
				},
			}
			if err := cmd.Run(context.Background(), []string{"test"}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("env precedence broken: %s=%s vs %s=%s, got %v want %v", tc.legacyKey, tc.legacyValue, tc.newKey, tc.newValue, got, tc.want)
			}
		})
	}
}

func TestPublishGithubReleaseFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  string
		args []string
		want bool
	}{
		{name: "publishes by default", want: true},
		{name: "env keeps a draft", env: "false", want: false},
		{name: "inverse flag keeps a draft", args: []string{"--no-publish-github-release"}, want: false},
		{name: "flag publishes over the env", env: "false", args: []string{"--publish-github-release"}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, env := range []string{envPublishGithubRelease, envReleaseGithubPublish} {
				t.Setenv(env, "")
				if err := os.Unsetenv(env); err != nil {
					t.Fatal(err)
				}
			}
			if tc.env != "" {
				t.Setenv(envPublishGithubRelease, tc.env)
			}
			var got bool
			// A flag keeps its state after one run.
			fresh := *publishGithubReleaseFlag
			cmd := &cli.Command{
				Name:  "test",
				Flags: []cli.Flag{&fresh},
				Action: func(_ context.Context, c *cli.Command) error {
					got = c.Bool(publishGithubReleaseFlag.Name)
					return nil
				},
			}
			if err := cmd.Run(context.Background(), append([]string{"test"}, tc.args...)); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got != tc.want {
				t.Errorf("publish = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestInverseFlagName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"validation", "no-validation"},
		{"helm-index", "no-helm-index"},
		{"", "no-"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got := inverseFlagName(tc.in)
			if got != tc.want {
				t.Errorf("inverseFlagName(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// A subcommand that reads no CI metadata must still run under --ci without it.
func TestCIWithoutJobIdentityIsNotAnError(t *testing.T) {
	assertRun(t, ciFlags, []string{"--ci"}, "")
}

func TestCIJobURL(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{
			name: "dropped without a URL",
			args: []string{"--ci", "--ci-job-id", "42"},
		},
		{
			name: "dropped outside CI",
			args: []string{"--ci-url", "https://ci.example", "--ci-job-id", "42"},
		},
		{
			name: "job appended to the base URL",
			args: []string{"--ci", "--ci-url", "https://ci.example", "--ci-job-id", "42"},
			want: "https://ci.example/jobs/42",
		},
		{
			name: "URL as is without a job",
			args: []string{"--ci", "--ci-url", "https://ci.example/workflows/abc"},
			want: "https://ci.example/workflows/abc",
		},
		{
			name: "Semaphore",
			env: map[string]string{
				"CI":                         "true",
				"SEMAPHORE_ORGANIZATION_URL": "https://org.semaphoreci.com",
				"SEMAPHORE_JOB_ID":           "42",
			},
			want: "https://org.semaphoreci.com/jobs/42",
		},
		{
			name: "ArgoCI",
			env: map[string]string{
				"CI":              "true",
				"CI_WORKFLOW_URL": "https://argoci.example/workflows/abc",
			},
			want: "https://argoci.example/workflows/abc",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"CI", "SEMAPHORE_ORGANIZATION_URL", "SEMAPHORE_JOB_ID", "CI_WORKFLOW_URL"} {
				// Setenv restores the variable after the test; an empty one would still be read.
				t.Setenv(k, tc.env[k])
				if _, ok := tc.env[k]; !ok {
					if err := os.Unsetenv(k); err != nil {
						t.Fatal(err)
					}
				}
			}
			var got string
			cmd := &cli.Command{
				Name: "test",
				// A flag keeps its value between runs, so each case needs its own.
				Flags: []cli.Flag{
					&cli.BoolFlag{Name: ciFlag.Name, Sources: ciFlag.Sources},
					&cliext.URLFlag{Name: ciBaseURLFlag.Name, Sources: ciBaseURLFlag.Sources},
					&cli.StringFlag{Name: ciJobIDFlag.Name, Sources: ciJobIDFlag.Sources},
				},
				Action: func(_ context.Context, c *cli.Command) error {
					got = ciJobURL(c)
					return nil
				},
			}
			if err := cmd.Run(context.Background(), append([]string{"test"}, tc.args...)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("ciJobURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGitFlags(t *testing.T) {
	for _, tc := range []struct {
		flag *cli.StringFlag
		env  string
		key  string
	}{
		{orgFlag, "ORGANIZATION", defaults.KeyOrganization},
		{repoFlag, "GIT_REPO", defaults.KeyGitRepo},
		{repoRemoteFlag, "GIT_REMOTE", defaults.KeyGitRemote},
		{releaseBranchPrefixFlag, "RELEASE_BRANCH_PREFIX", defaults.KeyReleaseBranchPrefix},
		{devTagSuffixFlag, "DEV_TAG_SUFFIX", defaults.KeyDevTagSuffix},
	} {
		t.Run(tc.flag.Name, func(t *testing.T) {
			for _, c := range []struct {
				name string
				env  string
				mk   string
				want string
			}{
				{name: "the environment wins", env: "from-env", mk: "from-mk", want: "from-env"},
				{name: "then metadata.mk", mk: "from-mk", want: "from-mk"},
				{name: "then the fallback", want: defaults.Builtin(tc.key)},
			} {
				t.Run(c.name, func(t *testing.T) {
					t.Setenv(tc.env, c.env)
					if c.env == "" {
						if err := os.Unsetenv(tc.env); err != nil {
							t.Fatal(err)
						}
					}
					useMetadata(t, tc.key, c.mk)

					var got string
					// A flag keeps its state after one run.
					fresh := &cli.StringFlag{Name: tc.flag.Name, Sources: tc.flag.Sources, Value: tc.flag.Value}
					cmd := &cli.Command{
						Name:  "test",
						Flags: []cli.Flag{fresh},
						Action: func(_ context.Context, cmd *cli.Command) error {
							got = cmd.String(tc.flag.Name)
							return nil
						},
					}
					if err := cmd.Run(context.Background(), []string{"test"}); err != nil {
						t.Fatalf("run: %v", err)
					}
					if got != c.want {
						t.Errorf("--%s = %q, want %q", tc.flag.Name, got, c.want)
					}
				})
			}
		})
	}
}

func useMetadata(t *testing.T, key, value string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, defaults.MetadataFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defaults.UseRunner(&command.Recorder{Reply: func(c command.Call) (string, error) {
		switch {
		case c.Name == "git":
			return root, nil
		case value != "":
			return key + " = " + value, nil
		}
		return "", nil
	}})
	t.Cleanup(func() { defaults.UseRunner(nil) })
}

func TestReleaseNotesFlag(t *testing.T) {
	flags := []cli.Flag{releaseNotesFlag, orgFlag, repoFlag, validationFlag, branchCheckFlag}
	calico := func(rest ...string) []string {
		return append(rest, "--org", defaults.ProjectCalicoOrg, "--repo", defaults.CalicoRepoName)
	}
	for _, tc := range []struct {
		name    string
		args    []string
		token   string
		wantErr string
	}{
		{
			name:    "notes wanted with no credential",
			args:    calico("--release-notes"),
			wantErr: "release notes need GitHub authentication",
		},
		{
			name:  "notes wanted with a credential",
			args:  calico("--release-notes"),
			token: "t",
		},
		{
			name:    "another repository cannot generate notes",
			args:    []string{"--release-notes", "--org", "example", "--repo", "fork"},
			token:   "t",
			wantErr: "release notes can only be generated from",
		},
		{
			name: "no validation skips both checks",
			args: []string{"--release-notes", "--no-validation", "--no-branch-check", "--org", "example", "--repo", "fork"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := commandRunner
			commandRunner = &command.Recorder{Reply: func(command.Call) (string, error) {
				return "", errors.New("not logged in")
			}}
			t.Cleanup(func() { commandRunner = prev })
			for _, key := range github.TokenEnvVars {
				t.Setenv(key, "")
			}
			if tc.token != "" {
				t.Setenv(github.TokenEnvVars[0], tc.token)
			}
			assertRun(t, flags, tc.args, tc.wantErr)
		})
	}
}

func TestCheckImageScanning(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "scanning off", args: []string{"--no-image-scan"}},
		{name: "local run", args: []string{"--local"}},
		{name: "valid config", args: []string{"--image-scanner-api", "https://iss.example.com", "--image-scanner-token", "token"}},
		{name: "invalid config", wantErr: "image scanning: invalid config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"IMAGE_SCANNER_API", "IMAGE_SCANNING_TOKEN", "RELEASE_IMAGE_SCAN", "LOCAL"} {
				t.Setenv(k, "")
				if err := os.Unsetenv(k); err != nil {
					t.Fatal(err)
				}
			}
			var gotErr error
			cmd := &cli.Command{
				Name: "test",
				// A flag keeps its value between runs, so each case needs its own.
				Flags: []cli.Flag{
					&cli.BoolWithInverseFlag{Name: imageScanFlagName, Value: true},
					&cliext.URLFlag{Name: imageScannerAPIFlag.Name},
					&cli.StringFlag{Name: imageScannerTokenFlag.Name, Config: imageScannerTokenFlag.Config},
					&cli.StringFlag{Name: imageScannerSelectFlag.Name, Value: imageScannerSelectFlag.Value},
					&cli.BoolFlag{Name: localFlag.Name},
				},
				Action: func(_ context.Context, c *cli.Command) error {
					gotErr = checkImageScanning(c)
					return nil
				},
			}
			if err := cmd.Run(context.Background(), append([]string{"test"}, tc.args...)); err != nil {
				t.Fatalf("run: %v", err)
			}
			if tc.wantErr == "" {
				if gotErr != nil {
					t.Fatalf("unexpected error: %v", gotErr)
				}
				return
			}
			if gotErr == nil || !strings.Contains(gotErr.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want one containing %q", gotErr, tc.wantErr)
			}
		})
	}
}
