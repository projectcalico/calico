// Copyright (c) 2025 Tigera, Inc. All rights reserved.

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

package outputs

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	approvals "github.com/approvals/go-approval-tests"
	"github.com/google/go-github/v53/github"

	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/version"
)

func TestOutputReleaseNotes(t *testing.T) {
	outputFilePath := filepath.Join(t.TempDir(), "release-notes.md")
	if err := outputReleaseNotes([]*ReleaseNoteIssueData{
		{
			ID:   123,
			Note: "This is a test release note.",
			Repo: "calico",
			URL:  "https://github.com/projectcalico/calico/pull/123",
		},
		{
			ID:    456,
			Note:  "A test bug fix release note.",
			Repo:  "calico",
			URL:   "https://github.com/projectcalico/calico/pull/456",
			IsBug: true,
		},
		{
			ID:   789,
			Note: "Another test release note.",
			Repo: "calico",
			URL:  "https://github.com/projectcalico/calico/pull/789",
		},
	}, outputFilePath); err != nil {
		t.Fatalf("Failed to output release notes: %v", err)
	}
	relNotes, err := os.ReadFile(outputFilePath)
	if err != nil {
		t.Fatalf("Failed to read output file: %v", err)
	}
	dateRegex := regexp.MustCompile(`\b\d{2} [A-Za-z]{3} \d{4}\b`)
	approvals.VerifyString(t, string(relNotes),
		approvals.Options().AddScrubber(approvals.CreateRegexScrubber(dateRegex, "[Date]")))
}

func TestOutputReleaseNotesLeavesOutEmptySections(t *testing.T) {
	for _, tc := range []struct {
		name  string
		isBug bool
		want  string
		empty string
	}{
		{"no bug fixes", false, "#### Other changes", "#### Bug fixes"},
		{"only bug fixes", true, "#### Bug fixes", "#### Other changes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "release-notes.md")
			if err := outputReleaseNotes([]*ReleaseNoteIssueData{{ID: 1, Note: "A note.", Repo: "calico", IsBug: tc.isBug}}, path); err != nil {
				t.Fatalf("outputReleaseNotes: %v", err)
			}
			notes, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(notes), tc.want) {
				t.Errorf("notes lack %q:\n%s", tc.want, notes)
			}
			if strings.Contains(string(notes), tc.empty) {
				t.Errorf("notes keep the empty section %q:\n%s", tc.empty, notes)
			}
		})
	}
}

func TestExtractReleaseNoteFromIssue(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{
			name: "single line",
			body: "```release-note\nFixed a thing.\n```",
			want: []string{"Fixed a thing."},
		},
		{
			name: "word-wrapped note is joined",
			body: "```release-note\nFixed a thing that\nwraps onto two lines.\n```",
			want: []string{"Fixed a thing that wraps onto two lines."},
		},
		{
			name: "bulleted notes with CRLF are split",
			body: "```release-note\r\n* First fix.\r\n* Second fix.\r\n- Third fix.\r\n+ Fourth fix.\r\n```\r\n",
			want: []string{"First fix.", "Second fix.", "Third fix.", "Fourth fix."},
		},
		{
			name: "wrapped bullet continuation is joined",
			body: "```release-note\n- First fix that\n  wraps.\n\n- Second fix.\n```",
			want: []string{"First fix that wraps.", "Second fix."},
		},
		{
			name: "a hyphen inside a line is not a bullet",
			body: "```release-note\n-1 is now valid - really.\n```",
			want: []string{"-1 is now valid - really."},
		},
		{
			name: "multiple blocks",
			body: "```release-note\nOne.\n```\ntext\n```release-note\nTwo.\n```",
			want: []string{"One.", "Two."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractReleaseNoteFromIssue(&github.Issue{Body: &tc.body})
			if err != nil {
				t.Fatalf("extractReleaseNoteFromIssue: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The first repo's milestone is on a later page, and the second repo's is not.
func TestReleaseNotesForAShippedRelease(t *testing.T) {
	milestone := fmt.Sprintf(`[{"number": 7, "title": "%s v3.30.1", "state": "closed"}]`, defaults.ProductName)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("GET /repos/{owner}/{repo}/milestones", func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		onPage := page == "" || page == "1"
		if r.PathValue("repo") == repos[0] {
			if onPage {
				w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=2>; rel="next"`, srv.URL, r.URL.Path))
			}
			onPage = page == "2"
		}
		if !onPage || r.URL.Query().Get("state") != "all" {
			_, _ = io.WriteString(w, "[]")
			return
		}
		_, _ = io.WriteString(w, milestone)
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/issues", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]*github.Issue{
			{
				Number:           github.Int(1),
				State:            github.String("closed"),
				Body:             github.String("```release-note\nFixed " + r.PathValue("repo") + ".\n```"),
				Labels:           []*github.Label{{Name: github.String(releaseNoteRequiredLabel)}, {Name: github.String(bugLabel)}},
				PullRequestLinks: &github.PullRequestLinks{},
			},
		})
	})
	client := github.NewClient(srv.Client())
	base, err := url.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	client.BaseURL = base
	ver, err := version.New("v3.30.1")
	if err != nil {
		t.Fatal(err)
	}

	path, err := ReleaseNotes(client, defaults.ProjectCalicoOrg, "", t.TempDir(), ver)
	if err != nil {
		t.Fatalf("ReleaseNotes: %v", err)
	}
	notes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bugs, _, _ := strings.Cut(string(notes), "#### Other changes")
	for _, repo := range repos {
		if want := "- Fixed " + repo + "."; !strings.Contains(bugs, want) {
			t.Errorf("bug fixes do not list %q:\n%s", want, notes)
		}
	}
}

func TestCheckReleaseNotes(t *testing.T) {
	dir := t.TempDir()
	write := func(t *testing.T, name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name    string
		path    string
		wantErr bool
	}{
		{name: "present", path: write(t, "notes.md", "notes")},
		{name: "missing", path: filepath.Join(dir, "missing.md"), wantErr: true},
		{name: "empty", path: write(t, "empty.md", ""), wantErr: true},
		{name: "a directory", path: dir, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckReleaseNotes(tc.path); (err != nil) != tc.wantErr {
				t.Errorf("CheckReleaseNotes(%s) = %v, want error %v", tc.path, err, tc.wantErr)
			}
		})
	}
}
