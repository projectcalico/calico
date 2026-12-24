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

package branch

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/version"
)

func TestReadMain(t *testing.T) {
	const (
		onBranch  = "git rev-parse --abbrev-ref HEAD"
		branchRef = "git ls-remote origin refs/heads/release-"
	)
	lsRemote := func(tag string) string {
		return "git ls-remote origin refs/tags/" + tag + " refs/tags/" + tag + "^{}"
	}
	// onMain is a checked-out main whose newest dev tag is tag, pushed, with no
	// later dev tag on the remote. The releases before it are cut.
	onMain := func(tag string) map[string]string {
		return map[string]string{
			onBranch:            "master",
			"git fetch origin":  "",
			branchRef + "v3.32": remoteSHA + "\trefs/heads/release-v3.32",
			branchRef + "v3.33": remoteSHA + "\trefs/heads/release-v3.33",
			"git describe --tags --match v[0-9]*.[0-9]*.[0-9]* --abbrev=0 master": tag,
			"git rev-parse --verify --quiet refs/tags/" + tag + "^{commit}":       localSHA,
			lsRemote("v3.34.0-0.dev"): "",
			lsRemote("v3.34.0-1.dev"): "",
			lsRemote(tag):             localSHA + "\trefs/tags/" + tag,
		}
	}

	for _, tc := range []struct {
		name    string
		version string
		tag     string
		replies map[string]string
		noCheck bool
		want    mainState
		wantErr string
	}{
		{
			name:    "main tagged for its version starts a cut",
			version: "v3.33.0", tag: "v3.33.0-0.dev",
			want: mainState{stream: mustVersion(t, "v3.33.0"), next: mustVersion(t, "v3.34.0"), devTag: "v3.34.0-0.dev"},
		},
		{
			name:    "a version ahead of the tag only needs its tag",
			version: "v3.34.0", tag: "v3.33.0-0.dev",
			replies: map[string]string{lsRemote("v3.34.0-0.dev"): remoteSHA + "\trefs/tags/v3.34.0-0.dev"},
			want:    mainState{stream: mustVersion(t, "v3.33.0"), next: mustVersion(t, "v3.34.0"), devTag: "v3.34.0-1.dev", tagOnly: true},
		},
		{
			name:    "a new major has no previous minor to check",
			version: "v4.0.0", tag: "v4.0.0-0.dev",
			replies: map[string]string{lsRemote("v4.1.0-0.dev"): ""},
			want:    mainState{stream: mustVersion(t, "v4.0.0"), next: mustVersion(t, "v4.1.0"), devTag: "v4.1.0-0.dev"},
		},
		{
			name:    "a cut before the last release has its branch is an error",
			version: "v3.33.0", tag: "v3.33.0-0.dev",
			replies: map[string]string{branchRef + "v3.32": ""},
			wantErr: "branch release-v3.32 is not on origin",
		},
		{
			name:    "a missing previous branch is allowed with the check off",
			version: "v3.33.0", tag: "v3.33.0-0.dev",
			replies: map[string]string{branchRef + "v3.32": ""},
			noCheck: true,
			want:    mainState{stream: mustVersion(t, "v3.33.0"), next: mustVersion(t, "v3.34.0"), devTag: "v3.34.0-0.dev"},
		},
		{
			name:    "main is not tagged before the last release has its branch",
			version: "v3.34.0", tag: "v3.33.0-0.dev",
			replies: map[string]string{branchRef + "v3.33": ""},
			wantErr: "branch release-v3.33 is not on origin",
		},
		{
			name:    "a version two ahead of the tag is an error",
			version: "v3.35.0", tag: "v3.33.0-0.dev",
			wantErr: "master is at v3.35.0, but its newest dev tag is v3.33.0-0.dev",
		},
		{
			name:    "a release tag on main is an error",
			version: "v3.33.0", tag: "v3.33.0",
			wantErr: "is not a 0.dev dev tag",
		},
		{
			name:    "an unpushed dev tag is an error",
			version: "v3.33.0", tag: "v3.33.0-0.dev",
			replies: map[string]string{lsRemote("v3.33.0-0.dev"): ""},
			wantErr: "git push origin v3.33.0-0.dev",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := onMain(tc.tag)
			maps.Copy(replies, tc.replies)
			d := &Driver{RepoRoot: t.TempDir(), Runner: replyRunner(replies), Remote: "origin", MainBranch: "master", ValidateBranch: !tc.noCheck}
			got, err := d.readMain(MainOptions{
				BranchPrefix: testPrefix, DevTagSuffix: testSuffix,
				Version: func() (version.Version, error) { return mustVersion(t, tc.version), nil },
			})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("readMain() = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.stream.String() != tc.want.stream.String() || got.next.String() != tc.want.next.String() || got.devTag != tc.want.devTag || got.tagOnly != tc.want.tagOnly {
				t.Errorf("readMain() = %+v, want %+v", got, tc.want)
			}
		})
	}

	t.Run("another branch is rejected before its version is read", func(t *testing.T) {
		rec := replyRunner(map[string]string{onBranch: "release-v3.33"})
		d := &Driver{RepoRoot: t.TempDir(), Runner: rec, Remote: "origin", MainBranch: "master"}
		_, err := d.readMain(MainOptions{Version: func() (version.Version, error) {
			t.Error("read the version")
			return mustVersion(t, "v3.33.0"), nil
		}})
		if err == nil || !strings.Contains(err.Error(), "must run on master") {
			t.Errorf("readMain() = %v, want an error about the branch", err)
		}
	})
}

func TestPrepareReleaseBranch(t *testing.T) {
	const (
		mockNode   = "test-tools/mocknode/mock-node.yaml"
		exportEnv  = "process/testing/aso/export-env.sh"
		installASO = "process/testing/aso/install-calico.sh"
	)
	root := t.TempDir()
	writeFile(t, root, mockNode, "        image: example.com/org/mock-node:master\n")
	writeFile(t, root, exportEnv, "export RELEASE_STREAM=\"${RELEASE_STREAM:=master}\"\n")
	writeFile(t, root, installASO, ": ${RELEASE_STREAM:=\"master\"} # Default to master\n")
	rec := &command.Recorder{}
	d := &Driver{RepoRoot: root, Runner: rec}

	changed, err := d.PrepareReleaseBranch(testDerived, ReleaseBranchEdits(testDerived, "v3.33"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{mockNode, exportEnv, installASO, "charts", "manifests", ".semaphore", "test-tools"}, changed); diff != "" {
		t.Errorf("changed paths (-want +got):\n%s", diff)
	}
	for file, want := range map[string]string{
		mockNode:   "        image: example.com/org/mock-node:release-v3.33\n",
		exportEnv:  "export RELEASE_STREAM=\"${RELEASE_STREAM:=v3.33}\"\n",
		installASO: ": ${RELEASE_STREAM:=\"v3.33\"} # Default to v3.33\n",
	} {
		if diff := cmp.Diff(want, readFile(t, root, file)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", file, diff)
		}
	}
	calls := rec.Calls()
	if len(calls) != 1 || !slices.Contains(calls[0].Args, "generate") || !slices.Contains(calls[0].Env, "DEFAULT_BRANCH_OVERRIDE="+testDerived) {
		t.Errorf("calls = %+v, want one `make generate` for %s", calls, testDerived)
	}
}
