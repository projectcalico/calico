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

package branch

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/version"
)

var errFake = fmt.Errorf("fake")

// errNoRef is git's exit status for a ref that names nothing.
var errNoRef = &command.Error{Err: errFake, ExitCode: 1}

// fakeRunner answers each git call from out and errs by key(args). An
// unscripted call returns "" with no error.
func fakeRunner(key func([]string) string, out map[string]string, errs map[string]error) *command.Recorder {
	return &command.Recorder{Reply: func(c command.Call) (string, error) {
		k := key(c.Args)
		return out[k], errs[k]
	}}
}

// firstTwo keys a call by its first two args, so one reply covers every ref.
func firstTwo(args []string) string { return strings.Join(args[:min(2, len(args))], " ") }

func allArgs(args []string) string { return strings.Join(args, " ") }

func gitArgs(r *command.Recorder) [][]string {
	var got [][]string
	for _, c := range r.Calls() {
		got = append(got, c.Args)
	}
	return got
}

func ran(r *command.Recorder, prefix string) bool {
	for _, args := range gitArgs(r) {
		if strings.HasPrefix(strings.Join(args, " "), prefix) {
			return true
		}
	}
	return false
}

func TestRecordedReleaseBranch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		out     string
		err     error
		want    string
		wantErr bool
	}{
		{name: "reads the trailer", out: "release-v3.33\n", want: "release-v3.33"},
		{name: "takes the first of several values", out: "release-v3.33\nrelease-v3.32\n", want: "release-v3.33"},
		{name: "no trailer records none", out: "\n"},
		{name: "a git failure is an error", err: &command.Error{Err: errFake, ExitCode: 128}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := fakeRunner(firstTwo, map[string]string{"log -1": tc.out}, map[string]error{"log -1": tc.err})
			got, err := RecordedReleaseBranch(command.Git(g))
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want error %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLocalBranchExists(t *testing.T) {
	for _, tc := range []struct {
		name    string
		out     string
		err     error
		want    bool
		wantErr bool
	}{
		{name: "a resolved branch exists", out: "abc", want: true},
		{name: "a missing branch does not", err: errNoRef},
		{name: "a git failure is an error", err: &command.Error{Err: errFake, ExitCode: 128}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := fakeRunner(firstTwo, map[string]string{"rev-parse --verify": tc.out}, map[string]error{"rev-parse --verify": tc.err})
			got, err := localBranchExists(command.Git(g), "release-v3.33")
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want error %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStageAndCommit(t *testing.T) {
	const diff = "diff --cached --quiet -- a.txt"
	for _, tc := range []struct {
		name    string
		diffErr error
		want    bool
		wantErr bool
	}{
		{name: "unchanged paths skip the commit"},
		{name: "changed paths commit", diffErr: &command.Error{Err: errFake, ExitCode: 1}, want: true},
		{name: "a failed diff is an error", diffErr: &command.Error{Err: errFake, ExitCode: 128}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := fakeRunner(allArgs, nil, map[string]error{diff: tc.diffErr})
			got, err := stageAndCommit(command.Git(g), "msg", []string{"a.txt"})
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want error %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if committed := ran(g, "commit"); committed != tc.want {
				t.Errorf("ran commit = %v, want %v", committed, tc.want)
			}
		})
	}
}

func TestPushRefs(t *testing.T) {
	branch, tag := testPrefix+"-v3.33-2", "v3.33.0-2.0-"+testSuffix
	for _, tc := range []struct {
		name   string
		dryRun bool
		want   []string
	}{
		{name: "pushes the refs", want: []string{"push", "--atomic", "origin", branch, tag}},
		{name: "dry run", dryRun: true, want: []string{"push", "--atomic", "origin", "--dry-run", branch, tag}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &command.Recorder{}
			if err := pushRefs(command.Git(g), "origin", tc.dryRun, branch, tag); err != nil {
				t.Fatalf("pushRefs() unexpected error: %v", err)
			}
			if diff := cmp.Diff([][]string{tc.want}, gitArgs(g)); diff != "" {
				t.Errorf("git calls (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCheckBranchCurrent(t *testing.T) {
	const (
		src      = testPrefix + "-v3.33-1"
		local    = "rev-parse --verify --quiet "
		upstream = "rev-parse --abbrev-ref --symbolic-full-name master@{upstream}"
		fix      = "sync it first"
	)
	for _, tc := range []struct {
		name         string
		branch       string
		remote       string
		out          map[string]string
		errs         map[string]error
		want         []string
		wantNotFetch bool
	}{
		{
			name:   "level with the remote",
			branch: src, remote: "origin",
			out: map[string]string{local + src: localSHA, local + "origin/" + src: localSHA},
		},
		{
			name:   "out of sync names the fix",
			branch: src, remote: "origin",
			out:  map[string]string{local + src: localSHA, local + "origin/" + src: remoteSHA},
			want: []string{"not in sync with origin/" + src, fix},
		},
		{
			name:   "not on the remote",
			branch: src, remote: "origin",
			out:  map[string]string{local + src: localSHA},
			errs: map[string]error{local + "origin/" + src: errNoRef},
			want: []string{"not in sync"},
		},
		{
			name:   "no remote reads the configured upstream",
			branch: "master",
			out: map[string]string{
				upstream:                  "upstream/master",
				local + "master":          localSHA,
				local + "upstream/master": localSHA,
			},
		},
		{
			name:         "no remote and no upstream fails before fetching",
			branch:       "master",
			errs:         map[string]error{upstream: errFake},
			want:         []string{"no valid upstream"},
			wantNotFetch: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := fakeRunner(allArgs, tc.out, tc.errs)
			err := checkBranchCurrent(command.Git(g), tc.branch, tc.remote, fix)
			if (err != nil) != (len(tc.want) > 0) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want one containing %q", err, want)
				}
			}
			if ran(g, "fetch") == tc.wantNotFetch {
				t.Errorf("fetched = %v, want %v", !tc.wantNotFetch, tc.wantNotFetch)
			}
		})
	}
}

func TestReleaseBranch(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "release-v3.29"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "release-v3.29"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := ReleaseBranch("release", mustVersion(t, tc.version)); got != tc.want {
				t.Errorf("ReleaseBranch() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseReleaseBranch(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		branch string
		want   string
	}{
		{"release", "release-v3.29", "v3.29"},
		{"release", "release-v3.29-2", "v3.29-2"},
		{"release", "release-v3.29.2", "v3.29.2"},
		{"release", "release-v3.29-hotfix.1", "v3.29-hotfix.1"},
		{"release-x", "release-x-v3.29", "v3.29"},
	} {
		t.Run(tc.branch, func(t *testing.T) {
			stream, ok := ParseReleaseBranch(tc.prefix, tc.branch)
			if !ok {
				t.Fatalf("ParseReleaseBranch(%q, %q) is not a release branch", tc.prefix, tc.branch)
			}
			if stream != tc.want {
				t.Errorf("ParseReleaseBranch(%q, %q) = %q, want %q", tc.prefix, tc.branch, stream, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		prefix string
		branch string
	}{
		{"release", "master"},
		{"release", "release-v3"},
		{"release", "release-foo"},
		{"release", "build-v3.29.0"},
		{"release", "release-x-v3.29"},
		{"", "v3.29"},
	} {
		t.Run(tc.branch+" is not a release branch", func(t *testing.T) {
			if _, ok := ParseReleaseBranch(tc.prefix, tc.branch); ok {
				t.Errorf("ParseReleaseBranch(%q, %q) is a release branch", tc.prefix, tc.branch)
			}
		})
	}
}

func TestPublishStream(t *testing.T) {
	for _, tc := range []struct {
		name    string
		branch  string
		version string
		want    string
	}{
		{"release branch", "release-v3.29", "v3.29.0", "v3.29"},
		{"default branch", "master", "v3.29.0-0.dev-424-gfd40f1838223", "master"},
		{"prefix with a dash", "release-x-v3.29", "v3.29.0", "v3.29"},
		{"custom tail", "release-x-v3.29-hotfix.1", "v3.29.1", "v3.29"},
		{"patch branch", "release-x-v3.29.2", "v3.29.2", "v3.29"},
		{"not a release branch", "build-v3.29.0", "v3.29.0", "v3.29"},
		{"hotfix tail", "release-v3.33-hotfix.1", "v3.33.2", "v3.33"},
		{"PR", "pr-14445", "v3.29.0-0.dev-3-gabcdef012345", "pr-14445"},
		{"hotfix branch", "hotfix-ev1234", "v3.29.1-3-gabcdef012345", "hotfix-ev1234"},
		{"unsafe characters", "bm/Fix_Thing", "v3.29.0-0.dev-3-gabcdef012345", "bm-fix-thing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PublishStream(tc.branch, mustVersion(t, tc.version)); got != tc.want {
				t.Errorf("PublishStream(%q, %q) = %q, want %q", tc.branch, tc.version, got, tc.want)
			}
		})
	}
}

// A name that reads as master's or a release stream gets no stream of its own.
func TestHasOwnStream(t *testing.T) {
	for branch, want := range map[string]bool{
		"master":        false,
		"MASTER":        false,
		"v3.23":         false,
		"v3.23.1":       false,
		"release-v3.23": false,
		"build-v3.29.0": false,
		"pr-14445":      true,
		"hotfix-ev1234": true,
		"bm/Fix_Thing":  true,
		"HEAD":          true,
	} {
		t.Run(branch, func(t *testing.T) {
			if got := HasOwnStream(branch); got != want {
				t.Errorf("HasOwnStream(%q) = %v, want %v", branch, got, want)
			}
		})
	}
}

func TestIsBuildBranch(t *testing.T) {
	for branch, want := range map[string]bool{
		"build-v3.29.0":  true,
		"build-v3.29":    false,
		"build-v3.29.0x": false,
		"release-v3.29":  false,
	} {
		t.Run(branch, func(t *testing.T) {
			if got := IsBuildBranch(branch); got != want {
				t.Errorf("IsBuildBranch(%q) = %v, want %v", branch, got, want)
			}
		})
	}
}

func mustVersion(t *testing.T, s string) version.Version {
	t.Helper()
	v, err := version.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
