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

package github

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-github/v53/github"

	"github.com/projectcalico/calico/release/internal/command"
)

const openPR = `{"number":42,"html_url":"https://github.com/someorg/somerepo/pull/42"}`

// fakeAPI answers "METHOD path" with replies, or a 502 when it has none, and
// records each call with its query and body.
type fakeAPI struct {
	replies map[string]string
	calls   []string
}

func (f *fakeAPI) client(t testing.TB) *github.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read the request: %v", err)
		}
		query, err := url.QueryUnescape(r.URL.RawQuery)
		if err != nil {
			t.Errorf("read the query: %v", err)
		}
		key := r.Method + " " + r.URL.Path
		f.calls = append(f.calls, strings.TrimSpace(key+" "+query+strings.TrimSpace(string(body))))
		reply, ok := f.replies[key]
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if _, err := io.WriteString(w, reply); err != nil {
			t.Errorf("write the reply: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	client := github.NewClient(srv.Client())
	client.BaseURL = base
	return client
}

func TestPullRequestOpen(t *testing.T) {
	fork := Repo{Owner: "someorg", Name: "somerepo"}
	const (
		create = `{"title":"Begin v1.1.0","head":"bump","base":"master","body":"Why.\n\nKey: value"}`
		labels = `["one","two"]`
		team   = `{"team_reviewers":["release-team"]}`
	)
	path := func(repo Repo, rest string) string { return "/repos/" + repo.FullName() + rest }
	list := func(repo Repo) string {
		return "GET " + path(repo, "/pulls") + " base=master&head=" + repo.Owner + ":bump&state=open"
	}
	for _, tc := range []struct {
		name    string
		repo    Repo
		replies map[string]string
		want    []string
		wantErr string
	}{
		{
			name: "the main repo gets labels and a reviewer",
			repo: DefaultRepo(),
			replies: map[string]string{
				"GET " + path(DefaultRepo(), "/pulls"):                         "[]",
				"POST " + path(DefaultRepo(), "/pulls"):                        openPR,
				"POST " + path(DefaultRepo(), "/issues/42/labels"):             "[]",
				"POST " + path(DefaultRepo(), "/pulls/42/requested_reviewers"): openPR,
			},
			want: []string{
				list(DefaultRepo()),
				"POST " + path(DefaultRepo(), "/pulls") + " " + create,
				"POST " + path(DefaultRepo(), "/issues/42/labels") + " " + labels,
				"POST " + path(DefaultRepo(), "/pulls/42/requested_reviewers") + " " + team,
			},
		},
		{
			name:    "a fork gets neither",
			repo:    fork,
			replies: map[string]string{"GET " + path(fork, "/pulls"): "[]", "POST " + path(fork, "/pulls"): openPR},
			want:    []string{list(fork), "POST " + path(fork, "/pulls") + " " + create},
		},
		{
			name:    "an open PR is left alone",
			repo:    DefaultRepo(),
			replies: map[string]string{"GET " + path(DefaultRepo(), "/pulls"): "[" + openPR + "]"},
			want:    []string{list(DefaultRepo())},
		},
		{
			name:    "a failed query opens nothing",
			repo:    fork,
			want:    []string{list(fork)},
			wantErr: "list open PRs from bump",
		},
		{
			name:    "a failed create is returned",
			repo:    fork,
			replies: map[string]string{"GET " + path(fork, "/pulls"): "[]"},
			want:    []string{list(fork), "POST " + path(fork, "/pulls") + " " + create},
			wantErr: "create PR from bump to master",
		},
		{
			name: "a PR left without labels is named",
			repo: DefaultRepo(),
			replies: map[string]string{
				"GET " + path(DefaultRepo(), "/pulls"):  "[]",
				"POST " + path(DefaultRepo(), "/pulls"): openPR,
			},
			want: []string{
				list(DefaultRepo()),
				"POST " + path(DefaultRepo(), "/pulls") + " " + create,
				"POST " + path(DefaultRepo(), "/issues/42/labels") + " " + labels,
			},
			wantErr: "pull/42 is open without its labels, add one, two by hand",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{replies: tc.replies}
			// This clone has no local bump branch.
			git := &command.Recorder{Reply: func(c command.Call) (string, error) {
				switch strings.Join(c.Args, " ") {
				case "fetch origin refs/heads/bump":
					return "", nil
				case "log -1 --format=%B FETCH_HEAD":
					return "Begin v1.1.0\n\nWhy.\n\nKey: value\n", nil
				}
				return "", fmt.Errorf("unexpected git %v", c.Args)
			}}
			tc.repo.Remote = "origin"
			err := PullRequest{Repo: tc.repo, Base: "master", Head: "bump", Labels: []string{"one", "two"}, Runner: git, api: api.client(t)}.Open()
			if tc.wantErr == "" && err != nil {
				t.Fatalf("Open() = %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("Open() = %v, want an error containing %q", err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, api.calls); diff != "" {
				t.Errorf("API calls (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPullRequestOpened(t *testing.T) {
	const list = "GET /repos/someorg/somerepo/pulls"
	for _, tc := range []struct {
		name    string
		replies map[string]string
		wantErr string
	}{
		{name: "open", replies: map[string]string{list: "[" + openPR + "]"}},
		{name: "not open", replies: map[string]string{list: "[]"}, wantErr: "no open PR from bump to master"},
		{name: "a failed query", wantErr: "list open PRs from bump"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{replies: tc.replies}
			err := PullRequest{Repo: Repo{Owner: "someorg", Name: "somerepo"}, Base: "master", Head: "bump", api: api.client(t)}.Opened()
			if tc.wantErr == "" && err != nil {
				t.Fatalf("Opened() = %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("Opened() = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}
