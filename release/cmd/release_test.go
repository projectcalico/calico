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
	"slices"
	"testing"

	cli "github.com/urfave/cli/v3"

	"github.com/projectcalico/calico/release/internal/command"
)

func TestBuildStepFlags(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hashrelease bool
	}{
		{name: "a release does not offer release notes", hashrelease: false},
		{name: "a hashrelease offers release notes", hashrelease: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := slices.Contains(buildStepFlags(tc.hashrelease), cli.Flag(releaseNotesFlag))
			if got != tc.hashrelease {
				t.Errorf("--%s offered = %v, want %v", releaseNotesFlag.Name, got, tc.hashrelease)
			}
		})
	}
}

func TestReleaseNotesVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		want    string
		wantErr bool
	}{
		{name: "the next release from git", want: "v3.30.1"},
		{name: "the version it is given", args: []string{"--version", "v3.29.4"}, want: "v3.29.4"},
		{name: "a given version without the v", args: []string{"--version", "3.29.4"}, want: "v3.29.4"},
		{name: "not a version", args: []string{"--version", "latest"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := commandRunner
			commandRunner = &command.Recorder{Reply: func(command.Call) (string, error) {
				return "v3.30.1-0.dev-12-gabcdef123456", nil
			}}
			t.Cleanup(func() { commandRunner = prev })

			var got string
			var err error
			cmd := &cli.Command{
				Flags: freshFlags([]cli.Flag{devTagSuffixFlag, versionFlag}),
				Action: func(_ context.Context, c *cli.Command) error {
					v, verErr := releaseNotesVersion(c)
					got, err = v.String(), verErr
					return nil
				},
			}
			if runErr := cmd.Run(context.Background(), append([]string{"notes", "--dev-tag-suffix", "0.dev"}, tc.args...)); runErr != nil {
				t.Fatal(runErr)
			}
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Errorf("releaseNotesVersion() = %q, %v, want %q, error %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestReleaseValidate(t *testing.T) {
	root := fakeRepo(t, "v3.30.0")
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "checks the default operator image",
			want: []string{"-operator-registry=quay.io", "-operator-image=tigera/operator"},
		},
		{
			name: "checks the operator image it is given",
			args: []string{"--operator-registry", "example.com", "--operator-image", "mine/operator"},
			want: []string{"-operator-registry=example.com", "-operator-image=mine/operator"},
		},
		{
			name: "checks everything by default",
			want: []string{"-skip-operator=false", "-skip-github-release=false"},
		},
		{
			name: "skips an operator that is not released yet",
			args: []string{"--no-operator"},
			want: []string{"-skip-operator=true", "-skip-github-release=false"},
		},
		{
			name: "skips a draft GitHub release",
			args: []string{"--no-github-release"},
			want: []string{"-skip-operator=false", "-skip-github-release=true"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeRunner()
			prev := commandRunner
			commandRunner = r
			t.Cleanup(func() { commandRunner = prev })

			cmd := releaseValidationSubCommand(&Config{RepoRootDir: root})
			cmd.Flags = freshFlags(cmd.Flags)
			if err := cmd.Run(context.Background(), append([]string{"validate"}, tc.args...)); err != nil {
				t.Fatalf("validate: %v", err)
			}
			if !r.ranExactly(tc.want...) {
				t.Errorf("want %v, ran: %v", tc.want, r.args())
			}
		})
	}
}
