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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Masterminds/semver/v3"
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
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := mustNew(t, tc.version).Stream(); got != tc.want {
				t.Errorf("Stream() = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("early preview", func(t *testing.T) {
		withEarlyPreview(t)
		for _, tc := range []struct {
			version string
			want    string
		}{
			{"v3.28.0-1.0", "v3.28-1"},
			{"v3.28.0-1.0-0.dev-424-gfd40f1838223", "v3.28-1"},
			{"v3.27.0-2.0", "v3.27"},
			{"v3.27.0-2.0-0.dev-424-gfd40f1838223", "v3.27"},
		} {
			if got := mustNew(t, tc.version).Stream(); got != tc.want {
				t.Errorf("%s: Stream() = %q, want %q", tc.version, got, tc.want)
			}
		}
	})
}

func TestNextBranchVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "v3.30.0"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "v3.30.0"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			if got := mustNew(t, tc.version).NextBranchVersion().String(); got != tc.want {
				t.Errorf("NextBranchVersion() = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("early preview", func(t *testing.T) {
		withEarlyPreview(t)
		for _, tc := range []struct {
			version string
			want    string
		}{
			{"v3.28.0-1.0", "v3.28.0-2.0"},
			{"v3.27.0-2.0", "v3.28.0-1.0"},
		} {
			if got := mustNew(t, tc.version).NextBranchVersion().String(); got != tc.want {
				t.Errorf("%s: NextBranchVersion() = %q, want %q", tc.version, got, tc.want)
			}
		}
	})
}

func TestNextReleaseVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{"v3.29.0", "v3.29.1"},
		{"v3.29.0-0.dev-424-gfd40f1838223", "v3.29.0"},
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

	t.Run("early preview", func(t *testing.T) {
		withEarlyPreview(t)
		for _, tc := range []struct {
			version string
			want    string
		}{
			{"v3.28.0-1.0", "v3.28.0-1.1"},
			{"v3.28.0-1.0-0.dev-424-gfd40f1838223", "v3.28.0-1.1"},
			{"v3.27.0-2.0", "v3.27.1"},
			{"v3.27.0-2.0-0.dev-424-gfd40f1838223", "v3.27.1"},
		} {
			got, err := mustNew(t, tc.version).NextReleaseVersion()
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != tc.want {
				t.Errorf("%s: NextReleaseVersion() = %q, want %q", tc.version, got, tc.want)
			}
		}
	})
}

func TestIsRelease(t *testing.T) {
	for ver, want := range map[string]bool{
		"v3.29.0":                         true,
		"v3.29.0-0.dev-424-gfd40f1838223": false,
		"v3.29.0-12-gfd40f1838223":        false,
	} {
		t.Run(ver, func(t *testing.T) {
			if got := mustNew(t, ver).IsRelease(); got != want {
				t.Errorf("IsRelease() = %v, want %v", got, want)
			}
		})
	}
	t.Run("zero value", func(t *testing.T) {
		if (Version{}).IsRelease() {
			t.Error("IsRelease() = true for the zero value")
		}
	})
}

func TestIsOperatorRelease(t *testing.T) {
	for ver, want := range map[string]bool{
		"v1.40.0":                    true,
		"v1.40.0-0.dev-12-gabcdef12": false,
		"master":                     false,
		"":                           false,
	} {
		t.Run(ver, func(t *testing.T) {
			if got := IsOperatorRelease(ver); got != want {
				t.Errorf("IsOperatorRelease(%q) = %v, want %v", ver, got, want)
			}
		})
	}
}

func TestHasDevTag(t *testing.T) {
	for _, tc := range []struct {
		version string
		suffix  string
		want    bool
	}{
		{"v3.15.0-0.dev-1-g1a2b3c4d5e67", "0.dev", true},
		{"v3.15.0-0.dev-1-g1a2b3c4d5e67", "-0.dev", true},
		{"v3.15.0-0xdev-1-g1a2b3c4d5e67", "0.dev", false},
		{"v3.15.0-0.dev-1-g1a2b3c4d5e67", "(", false},
	} {
		t.Run(tc.version+" "+tc.suffix, func(t *testing.T) {
			got, err := HasDevTag(mustNew(t, tc.version), tc.suffix)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("HasDevTag(%q, %q) = %v, want %v", tc.version, tc.suffix, got, tc.want)
			}
		})
	}
}

// writeCharts writes a calico and an operator chart with the given values, and
// returns their directories. A chart with no values is left out.
func writeCharts(t testing.TB, root, calico, operator string) (calicoDir, operatorDir string) {
	t.Helper()
	calicoDir, operatorDir = filepath.Join(root, "charts", "calico"), filepath.Join(root, "charts", "operator")
	for dir, values := range map[string]string{calicoDir: calico, operatorDir: operator} {
		if values == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "values.yaml"), []byte(values), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return calicoDir, operatorDir
}

func operatorValues(product, operator string) string {
	return "tigeraOperator:\n  version: " + operator + "\ncalicoctl:\n  tag: " + product + "\n"
}

func TestDetermineVersion(t *testing.T) {
	for _, tc := range []struct {
		name             string
		calico, operator string
		wantErr          string
	}{
		{name: "both charts", calico: "version: v3.30.1\n", operator: operatorValues("v3.30.1", "v1.38.2")},
		{name: "no calico chart", operator: operatorValues("v3.30.1", "v1.38.2")},
		{name: "no operator chart", calico: "version: v3.30.1\n", wantErr: "reading"},
		{name: "charts that disagree", calico: "version: v3.30.2\n", operator: operatorValues("v3.30.1", "v1.38.2"), wantErr: "the charts name two versions"},
		{name: "a branch name", operator: operatorValues("release-v3.30", "v1.38.2"), wantErr: "calicoctl.tag"},
		{name: "a missing key", operator: "calicoctl:\n  tag: v3.30.1\n", wantErr: "tigeraOperator.version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			product, operator, err := DetermineVersion(writeCharts(t, t.TempDir(), tc.calico, tc.operator))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("DetermineVersion() error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if product.String() != "v3.30.1" || operator.String() != "v1.38.2" {
				t.Errorf("DetermineVersion() = %s, %s, want v3.30.1, v1.38.2", product, operator)
			}
		})
	}
}

func TestDevTagVersion(t *testing.T) {
	for _, tc := range []struct {
		name, tag, suffix string
		want              string
	}{
		{name: "a dev tag", tag: "v3.35.0-0.dev", suffix: "0.dev", want: "v3.35.0"},
		{name: "a suffix with its hyphen", tag: "v3.35.0-0.dev", suffix: "-0.dev", want: "v3.35.0"},
		{name: "a moved suffix number", tag: "v3.35.0-12.dev", suffix: "0.dev", want: "v3.35.0"},
		{name: "a version with a pre-release", tag: "v3.35.0-1.0-0.dev", suffix: "0.dev", want: "v3.35.0-1.0"},
		{name: "a release tag", tag: "v3.35.0", suffix: "0.dev"},
		{name: "a describe of a later commit", tag: "v3.35.0-0.dev-3-g1a2b3c4d5e67", suffix: "0.dev"},
		{name: "another suffix", tag: "v3.35.0-0xdev", suffix: "0.dev"},
		{name: "no version", tag: "tools-0.dev", suffix: "0.dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DevTagVersion(tc.tag, tc.suffix)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("DevTagVersion(%q) = %s, want an error", tc.tag, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != tc.want {
				t.Errorf("DevTagVersion(%q) = %s, want %s", tc.tag, got, tc.want)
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

func mustNew(t *testing.T, s string) Version {
	t.Helper()
	v, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// withEarlyPreview treats a "1.x" or "2.x" prerelease as early-preview line 1 or 2.
func withEarlyPreview(t *testing.T) {
	t.Helper()
	orig := epIsEarlyPreview
	t.Cleanup(func() { epIsEarlyPreview = orig })
	epIsEarlyPreview = func(v *semver.Version) (bool, int) {
		switch {
		case strings.HasPrefix(v.Prerelease(), "1."):
			return true, 1
		case strings.HasPrefix(v.Prerelease(), "2."):
			return true, 2
		}
		return false, -1
	}
}
