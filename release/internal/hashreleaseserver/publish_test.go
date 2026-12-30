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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/distribution"
	"github.com/projectcalico/calico/release/internal/github"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/registry"
)

func TestUpload(t *testing.T) {
	opts := func(bucket string) UploadOptions {
		return UploadOptions{
			Source:      "/out",
			Release:     &Hashrelease{Name: "hr", Hash: "abc"},
			Config:      &Config{BucketName: bucket},
			ProductCode: "calico",
		}
	}

	t.Run("mirrors the tree to the hashrelease's folder", func(t *testing.T) {
		u := Upload(opts("hashreleases"), "checksums")
		if u.Name != PublishStep || u.Source != "/out" || u.Skip {
			t.Errorf("upload = %q from %q, skip %v", u.Name, u.Source, u.Skip)
		}
		if diff := cmp.Diff([]string{"checksums", "metadata"}, u.Requires); diff != "" {
			t.Errorf("Requires (-want +got):\n%s", diff)
		}
		s, ok := u.Handler.(Server)
		if !ok {
			t.Fatalf("handler is %T, want Server", u.Handler)
		}
		if got, want := s.URL.String(), "gs://hashreleases/hr/"; got != want {
			t.Errorf("bucket URL = %q, want %q", got, want)
		}
		if !s.Sync {
			t.Error("the upload does not mirror the tree")
		}
		if got, want := s.Name(), "hr hashrelease"; got != want {
			t.Errorf("Name = %q, want %q", got, want)
		}
		if u.Verify == nil {
			t.Error("the upload has no Verify")
		}
	})

	t.Run("adds to the build's own folder when there is an API", func(t *testing.T) {
		o := opts("builds/os")
		o.Config.APIURL = "https://api.test"
		s := Upload(o).Handler.(Server)
		if got, want := s.URL.String(), "gs://builds/os/hr/artifacts/"; got != want {
			t.Errorf("bucket URL = %q, want %q", got, want)
		}
		if s.Sync || !s.CreateOnly {
			t.Errorf("Sync = %v, CreateOnly = %v, want an upload that never lists or deletes", s.Sync, s.CreateOnly)
		}
	})

	t.Run("always requires the metadata", func(t *testing.T) {
		if diff := cmp.Diff([]string{outputs.MetadataStep}, Upload(opts("hashreleases")).Requires); diff != "" {
			t.Errorf("Requires (-want +got):\n%s", diff)
		}
	})

	t.Run("leaves the caller's requires alone", func(t *testing.T) {
		requires := make([]string, 1, 4)
		requires[0] = "checksums"
		u := Upload(opts("hashreleases"), requires...)
		_ = append(requires, "images")
		if diff := cmp.Diff([]string{"checksums", "metadata"}, u.Requires); diff != "" {
			t.Errorf("Requires (-want +got):\n%s", diff)
		}
	})

	t.Run("skips", func(t *testing.T) {
		o := opts("hashreleases")
		o.Skip = true
		if u := Upload(o); !u.Skip {
			t.Error("the upload does not skip")
		}
	})

	t.Run("passes dry run to the bucket", func(t *testing.T) {
		o := opts("hashreleases")
		o.DryRun = true
		if s := Upload(o).Handler.(Server); !s.DryRun {
			t.Error("the bucket is not a dry run")
		}
	})
}

func TestServerPublish(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "metadata.yaml"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		reply   reply
		wantErr string
	}{
		{name: "records the build with the commit its version names", reply: reply{http.StatusCreated, "{}"}},
		{name: "a refused record fails", reply: reply{http.StatusForbidden, "not a publisher"}, wantErr: "403 Forbidden: not a publisher"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }))
			defer objects.Close()
			t.Setenv("STORAGE_EMULATOR_HOST", objects.URL)

			cfg, got := fakeAPI(t, tc.reply)
			git := &command.Recorder{Reply: func(c command.Call) (string, error) {
				if ref := c.Args[len(c.Args)-1]; ref != "v1^{commit}" || c.Dir != "/repo" {
					t.Errorf("resolved %s in %s, want the version's commit in /repo", ref, c.Dir)
				}
				return commit, nil
			}}
			s := Upload(UploadOptions{
				Source: src,
				Config: cfg,
				Repo:   github.Repo{Owner: "org", Name: "repo"},
				Git:    command.Git(git).In("/repo"),
				Release: &Hashrelease{
					Name: "hr", Hash: "v1-v3", Stream: "v3.31", Branch: "release-v3.31", ProductVersion: "v1", Operator: registry.Component{Version: "v2"},
				},
			}).Handler
			checkErr(t, s.Publish(context.Background(), src), tc.wantErr)
			want := []string{`PUT /v1/hashreleases/hr {"stream":"v3.31","variant":"v3.31","branch":"release-v3.31","repository":"org/repo",` +
				`"status":"published","product_version":"v1","operator_version":"v2","commit":"` + commit + `","hash":"v1-v3"}`}
			if diff := cmp.Diff(want, *got); diff != "" {
				t.Errorf("requests (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLatest(t *testing.T) {
	for _, tc := range []struct {
		name     string
		opts     UploadOptions
		latest   bool
		wantSkip bool
		want     []string
	}{
		{name: "sets the uploaded build", latest: true, want: []string{`PUT /v1/latest {"hashrelease":"hr"}`}},
		{name: "off for a build that is not latest", wantSkip: true},
		{name: "off when nothing is published", latest: true, opts: UploadOptions{Skip: true}, wantSkip: true},
		{name: "a dry run sets nothing", latest: true, opts: UploadOptions{DryRun: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got *[]string
			tc.opts.Config, got = fakeAPI(t, reply{http.StatusOK, "{}"})
			tc.opts.Release = &Hashrelease{Name: "hr", Latest: tc.latest}
			u := Latest(tc.opts)
			if u.Skip != tc.wantSkip {
				t.Fatalf("Skip = %v, want %v", u.Skip, tc.wantSkip)
			}
			if u.Skip {
				return
			}
			checkErr(t, u.Handler.Publish(context.Background(), ""), "")
			if diff := cmp.Diff(tc.want, *got); diff != "" {
				t.Errorf("requests (-want +got):\n%s", diff)
			}
		})
	}
}

func TestServerValidate(t *testing.T) {
	const missing = "missing hashrelease server configuration"
	for _, tc := range []struct {
		name    string
		bucket  string
		source  string
		release string
		wantErr string
	}{
		{name: "a bucket and a source", bucket: "hashreleases", source: "/out", release: "hr"},
		{name: "no bucket", source: "/out", release: "hr", wantErr: missing},
		{name: "no source", bucket: "hashreleases", release: "hr", wantErr: "has no source"},
		{name: "no hashrelease name", bucket: "hashreleases", source: "/out", wantErr: "no hashrelease name"},
		{name: "name is .", bucket: "hashreleases", source: "/out", release: ".", wantErr: "must not be"},
		{name: "name is ..", bucket: "hashreleases", source: "/out", release: "..", wantErr: "must not be"},
		{name: "name is /", bucket: "hashreleases", source: "/out", release: "/", wantErr: "must not be"},
		{name: "name climbs back to the root", bucket: "hashreleases", source: "/out", release: "a/..", wantErr: "must not be"},
		{name: "name climbs into another folder", bucket: "hashreleases", source: "/out", release: "../x", wantErr: "must not be"},
		{name: "name with dots inside", bucket: "hashreleases", source: "/out", release: "v3..30"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := Upload(UploadOptions{
				Source:  tc.source,
				Release: &Hashrelease{Name: tc.release},
				Config:  &Config{BucketName: tc.bucket},
			})
			err := u.Handler.(distribution.Validator).Validate(u)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("Validate() = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
