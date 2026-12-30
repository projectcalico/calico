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
	if err := Record("calico", rel, cfg); err != nil {
		t.Fatalf("Record: %v", err)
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
