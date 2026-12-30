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

package hashreleaseserver

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/storage"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/api/option"
)

func TestRecordWritesUncachedFiles(t *testing.T) {
	var mu sync.Mutex
	cacheControl := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.NotFound(w, r)
			return
		}
		name, cc, err := uploadedObject(r)
		if err != nil {
			t.Errorf("parse upload: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		cacheControl[name] = cc
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"bucket": "test-bucket", "name": name})
	}))
	t.Cleanup(srv.Close)

	client, err := storage.NewClient(context.Background(),
		option.WithEndpoint(srv.URL+"/storage/v1/"),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("storage client: %v", err)
	}
	cfg := &Config{BucketName: "test-bucket", gcsClient: client}

	rel := &Hashrelease{Name: "2026-12-11-master-test", Hash: "v1.0.0-test", Stream: "master", Latest: true}
	if err := Record(rel, cfg); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := setLatest(context.Background(), "calico", rel, cfg); err != nil {
		t.Fatalf("setLatest: %v", err)
	}

	for _, name := range []string{releaseLibFileName, "latest-calico/master.txt"} {
		got, ok := cacheControl[name]
		if !ok {
			t.Errorf("%s was not written; wrote %v", name, cacheControl)
			continue
		}
		if got != "no-cache" {
			t.Errorf("%s Cache-Control = %q, want %q", name, got, "no-cache")
		}
	}
}

// uploadedObject reads the object name and Cache-Control from a GCS
// multipart upload, whose first part is the object's JSON metadata.
func uploadedObject(r *http.Request) (string, string, error) {
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return "", "", err
	}
	part, err := multipart.NewReader(r.Body, params["boundary"]).NextPart()
	if err != nil {
		return "", "", err
	}
	body, err := io.ReadAll(part)
	if err != nil {
		return "", "", err
	}
	var attrs struct {
		Name         string `json:"name"`
		CacheControl string `json:"cacheControl"`
	}
	if err := json.NewDecoder(strings.NewReader(string(body))).Decode(&attrs); err != nil {
		return "", "", err
	}
	return attrs.Name, attrs.CacheControl, nil
}

type reply struct {
	status int
	body   string
}

// fakeAPI gives every request the same answer, and returns the requests it got.
func fakeAPI(t testing.TB, answer reply) (*Config, *[]string) {
	t.Helper()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
		}
		got = append(got, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+string(body)))
		w.Header().Set("Location", "/login")
		w.WriteHeader(answer.status)
		_, _ = io.WriteString(w, answer.body)
	}))
	t.Cleanup(srv.Close)
	return &Config{BucketName: "builds/os", APIURL: srv.URL + "/v1/"}, &got
}

func checkErr(t testing.TB, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Errorf("error = %v, want none", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestHasHashrelease(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reply   reply
		want    bool
		wantErr string
	}{
		{name: "a build of the hash", reply: reply{http.StatusOK, `{"items":[{"hash":"v1 v3"}]}`}, want: true},
		{name: "no build", reply: reply{http.StatusOK, `{"items":[]}`}},
		{name: "a server that ignores the filter", reply: reply{http.StatusOK, `{"items":[{"hash":"other"}]}`}},
		{name: "a failed lookup", reply: reply{http.StatusInternalServerError, "down"}, wantErr: "500 Internal Server Error: down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, got := fakeAPI(t, tc.reply)
			ok, err := HasHashrelease("v1 v3", cfg)
			checkErr(t, err, tc.wantErr)
			if ok != tc.want {
				t.Errorf("HasHashrelease() = %v, want %v", ok, tc.want)
			}
			if diff := cmp.Diff([]string{"GET /v1/hashreleases?hash=v1+v3&limit=1&status=published"}, *got); diff != "" {
				t.Errorf("requests (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSetLatest(t *testing.T) {
	const put = `PUT /v1/latest {"hashrelease":"hr"}`
	for _, tc := range []struct {
		name    string
		reply   reply
		wantErr string
	}{
		{name: "sets the build", reply: reply{http.StatusOK, "{}"}},
		{name: "a write that came in between fails, for the step to retry", reply: reply{http.StatusConflict, `{"type":"urn:hashrelease:problem:conflict"}`}, wantErr: "latest changed while setting hr, try again"},
		{name: "a newer latest is not a failure", reply: reply{http.StatusConflict, `{"type":"urn:hashrelease:problem:latest-not-descendant"}`}},
		{name: "a refused build fails", reply: reply{http.StatusUnprocessableEntity, "branch does not match"}, wantErr: "branch does not match"},
		{name: "a redirect to a login page fails", reply: reply{http.StatusFound, ""}, wantErr: "302 Found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, got := fakeAPI(t, tc.reply)
			checkErr(t, setLatest(context.Background(), "calico", &Hashrelease{Name: "hr"}, cfg), tc.wantErr)
			if diff := cmp.Diff([]string{put}, *got); diff != "" {
				t.Errorf("requests (-want +got):\n%s", diff)
			}
		})
	}
}

func TestHashreleaseURL(t *testing.T) {
	orig := buildDomain
	t.Cleanup(func() { buildDomain = orig })
	buildDomain = "builds.test"

	for _, tc := range []struct {
		name string
		elem []string
		want string
	}{
		{name: "bare", want: "https://hr.builds.test"},
		{name: "one path", elem: []string{"charts"}, want: "https://hr.builds.test/charts"},
		{name: "nested paths", elem: []string{"files", "release.tgz"}, want: "https://hr.builds.test/files/release.tgz"},
		{name: "a trailing slash stays", elem: []string{"charts/"}, want: "https://hr.builds.test/charts/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := HashreleaseURL("hr", tc.elem...); got != tc.want {
				t.Errorf("HashreleaseURL = %q, want %q", got, tc.want)
			}
			h := Hashrelease{Name: "hr"}
			if got := h.URL(tc.elem...); got != tc.want {
				t.Errorf("Hashrelease.URL = %q, want %q", got, tc.want)
			}
		})
	}
}
