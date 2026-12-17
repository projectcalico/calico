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
	"context"
	"os"
	"path/filepath"
	"regexp"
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
			ID:   456,
			Note: "Another test release note.",
			Repo: "calico",
			URL:  "https://github.com/projectcalico/calico/pull/456",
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

type fakeMilestones map[string]string

func (f fakeMilestones) ListMilestones(_ context.Context, _, _ string, opts *github.MilestoneListOptions) ([]*github.Milestone, *github.Response, error) {
	var out []*github.Milestone
	for title, state := range f {
		if state == opts.State {
			out = append(out, &github.Milestone{Title: github.String(title), Number: github.Int(1)})
		}
	}
	return out, &github.Response{}, nil
}

func TestCheckMilestones(t *testing.T) {
	ver, err := version.New("v3.30.1")
	if err != nil {
		t.Fatal(err)
	}
	this, next := ver.Milestone(defaults.ProductName), defaults.ProductName+" v3.30.2"
	for _, tc := range []struct {
		name       string
		milestones fakeMilestones
		wantErr    string
	}{
		{name: "this one closed and the next open", milestones: fakeMilestones{this: "closed", next: "open"}},
		{name: "this one still open", milestones: fakeMilestones{this: "open", next: "open"}, wantErr: "closed milestone"},
		{name: "no next milestone", milestones: fakeMilestones{this: "closed"}, wantErr: "open milestone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckMilestones(tc.milestones, "projectcalico", "calico", ver)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("CheckMilestones() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("CheckMilestones() = %v, want an error naming the %s", err, tc.wantErr)
			}
		})
	}
}
