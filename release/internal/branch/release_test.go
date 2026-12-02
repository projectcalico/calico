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
	"testing"

	"github.com/projectcalico/calico/release/internal/version"
)

func TestReleaseBranch(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "release-v3.29"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "release-v3.29"},
		{"v3.28.0-1.0", "release-v3.28-1"},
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
			b, ok := ParseReleaseBranch(tc.prefix, tc.branch)
			if !ok {
				t.Fatalf("ParseReleaseBranch(%q, %q) is not a release branch", tc.prefix, tc.branch)
			}
			if b.Stream != tc.want {
				t.Errorf("Stream = %q, want %q", b.Stream, tc.want)
			}
			if b.String() != tc.branch {
				t.Errorf("String() = %q, want %q", b.String(), tc.branch)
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

func TestEPLine(t *testing.T) {
	for _, tc := range []struct {
		stream string
		want   int
	}{
		{"v3.29", 0},
		{"v3.29-1", 1},
		{"v3.29-2", 2},
		{"v3.29.2", 0},
		{"v3.29.2-2", 0},
		{"v3.29-hotfix.1", 0},
	} {
		t.Run(tc.stream, func(t *testing.T) {
			if got := (releaseBranch{prefix: "release", Stream: tc.stream}).EPLine(); got != tc.want {
				t.Errorf("EPLine() = %d, want %d", got, tc.want)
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
		{"EP1 version on a plain branch", "release-x-v3.29", "v3.29.0-1.0", "v3.29-1"},
		{"EP2 version on an EP2 line", "release-x-v3.29-2", "v3.29.0-2.0", "v3.29-2"},
		{"dev build on an EP2 line", "release-x-v3.29-2", "v3.29.0-2.0-0.dev-4-gfd40f1838223", "v3.29-2"},
		{"custom tail", "release-x-v3.29-hotfix.1", "v3.29.1", "v3.29"},
		{"patch branch", "release-x-v3.29.2", "v3.29.2", "v3.29"},
		{"not a release branch", "build-v3.29.0", "v3.29.0", "v3.29"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PublishStream(tc.branch, mustVersion(t, tc.version)); got != tc.want {
				t.Errorf("PublishStream(%q, %q) = %q, want %q", tc.branch, tc.version, got, tc.want)
			}
		})
	}

	t.Run("branch override", func(t *testing.T) {
		orig := branchStream
		t.Cleanup(func() { branchStream = orig })
		branchStream = func(branch string) (string, bool) {
			if branch == "hotfix-foo" {
				return "hotfix-foo", true
			}
			return "", false
		}

		if got := PublishStream("hotfix-foo", mustVersion(t, "v3.29.0")); got != "hotfix-foo" {
			t.Errorf("PublishStream(hotfix-foo) = %q, want the override's stream", got)
		}
		if got := PublishStream("release-v3.29", mustVersion(t, "v3.29.0")); got != "v3.29" {
			t.Errorf("PublishStream(release-v3.29) = %q, want v3.29", got)
		}
		if got := PublishStream("master", mustVersion(t, "v3.29.0-0.dev-4-gfd40f1838223")); got != "master" {
			t.Errorf("PublishStream(master) = %q, want master", got)
		}
	})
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
