// Copyright (c) 2024-2026 Tigera, Inc. All rights reserved.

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

package version

import (
	"testing"
)

func TestNew(t *testing.T) {
	t.Run("adds a missing v", func(t *testing.T) {
		if got := mustNew(t, "3.29.0").String(); got != "v3.29.0" {
			t.Errorf("String() = %q, want %q", got, "v3.29.0")
		}
	})

	t.Run("zero value prints empty", func(t *testing.T) {
		if got := (Version{}).String(); got != "" {
			t.Errorf("String() = %q, want empty", got)
		}
	})

	t.Run("rejects a non-semver version", func(t *testing.T) {
		if _, err := New("release-v3.29"); err == nil {
			t.Error("want an error")
		}
	})
}

func TestStream(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "v3.29"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "v3.29"},
		{"v3.28.0-1.0", "v3.28-1"},
		{"v3.28.0-1.0-0.dev-424-gfd40f1838223", "v3.28-1"},
		{"v3.27.0-2.0", "v3.27"},
		{"v3.27.0-2.0-0.dev-424-gfd40f1838223", "v3.27"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := mustNew(t, tc.version).Stream(); got != tc.want {
				t.Errorf("Stream() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNextBranchVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "v3.30.0"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "v3.30.0"},
		{"v3.28.0-1.0", "v3.28.0-2.0"},
		{"v3.27.0-2.0", "v3.28.0-1.0"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := mustNew(t, tc.version).NextBranchVersion().String(); got != tc.want {
				t.Errorf("NextBranchVersion() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNextReleaseVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "v3.29.1"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "v3.29.0"},
		{"v3.28.0-1.0", "v3.28.0-1.1"},
		{"v3.28.0-1.0-0.dev-424-gfd40f1838223", "v3.28.0-1.1"},
		{"v3.27.0-2.0", "v3.27.1"},
		{"v3.27.0-2.0-0.dev-424-gfd40f1838223", "v3.27.1"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			got, err := mustNew(t, tc.version).NextReleaseVersion()
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != tc.want {
				t.Errorf("NextReleaseVersion() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDetermineReleaseVersion(t *testing.T) {
	for current, want := range map[string]string{
		"v3.20.0":  "v3.20.1",
		"v3.20.1":  "v3.20.2",
		"v3.22.0":  "v3.22.1",
		"v3.22.10": "v3.22.11",
		"v3.0.0":   "v3.0.1",

		"v3.29.0-0.dev-424-gfd40f1838223": "v3.29.0",

		"v3.15.0-12-gfd40f1838223": "v3.15.1",
		"v3.15.1-15-gfd40f1838223": "v3.15.2",
	} {
		t.Run(current, func(t *testing.T) {
			got, err := DetermineReleaseVersion(mustNew(t, current), "0.dev")
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != want {
				t.Errorf("DetermineReleaseVersion() = %q, want %q", got.String(), want)
			}
		})
	}
}

func TestNewReleaseBranch(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "release-v3.29"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "release-v3.29"},
		{"v3.28.0-1.0", "release-v3.28-1"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := NewReleaseBranch("release", mustNew(t, tc.version)).String(); got != tc.want {
				t.Errorf("NewReleaseBranch().String() = %q, want %q", got, tc.want)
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
			if got := (ReleaseBranch{prefix: "release", Stream: tc.stream}).EPLine(); got != tc.want {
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
		{"hotfix tail", "release-v3.33-hotfix.1", "v3.33.2", "v3.33"},
		{"PR", "pr-14445", "v3.29.0-0.dev-3-gabcdef012345", "pr-14445"},
		{"hotfix branch", "hotfix-ev1234", "v3.29.1-3-gabcdef012345", "hotfix-ev1234"},
		{"unsafe characters", "bm/Fix_Thing", "v3.29.0-0.dev-3-gabcdef012345", "bm-fix-thing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PublishStream(tc.branch, mustNew(t, tc.version)); got != tc.want {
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

func mustNew(t *testing.T, s string) Version {
	t.Helper()
	v, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
