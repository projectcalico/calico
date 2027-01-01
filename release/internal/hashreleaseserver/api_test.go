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
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestAuthTransport(t *testing.T) {
	const (
		buildURL = "https://name.builds.test/metadata.yaml"
		minted   = "Bearer minted for " + AuthAudience
	)
	serviceAccount := &google.Credentials{JSON: []byte(`{"type":"service_account"}`)}
	person := func(extra map[string]any) *google.Credentials {
		token := (&oauth2.Token{AccessToken: "access", Expiry: time.Now().Add(time.Hour)}).WithExtra(extra)
		return &google.Credentials{JSON: []byte(`{"type":"authorized_user"}`), TokenSource: oauth2.StaticTokenSource(token)}
	}
	for _, tc := range []struct {
		name, url, redirect string
		creds               *google.Credentials
		credsErr            error
		wantAuth            []string
		wantErr             string
	}{
		{name: "a service account's token for the server's audience", url: buildURL, creds: serviceAccount, wantAuth: []string{minted}},
		{name: "a token on the metadata server's account", url: buildURL, creds: &google.Credentials{}, wantAuth: []string{minted}},
		{name: "a person's ID token, not their access token", url: buildURL, creds: person(map[string]any{"id_token": "id"}), wantAuth: []string{"Bearer id"}},
		{name: "a person's login with no ID token fails", url: buildURL, creds: person(nil), wantErr: "run gcloud auth application-default login"},
		{name: "no default credentials fails", url: buildURL, credsErr: errors.New("no credentials"), wantErr: "no credentials"},
		{name: "a redirect off the domain drops the token", url: buildURL, creds: serviceAccount, redirect: "https://storage.test/signed", wantAuth: []string{minted, ""}},
		{name: "another host gets no token", url: "https://storage.test/metadata.yaml", credsErr: errors.New("no credentials"), wantAuth: []string{""}},
		{name: "a host that only ends in the domain gets no token", url: "https://name.evilbuilds.test/", credsErr: errors.New("no credentials"), wantAuth: []string{""}},
		{name: "plain http gets no token", url: "http://name.builds.test/", credsErr: errors.New("no credentials"), wantAuth: []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotAuth []string
			base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				gotAuth = append(gotAuth, req.Header.Get("Authorization"))
				if tc.redirect != "" && len(gotAuth) == 1 {
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {tc.redirect}}, Body: http.NoBody, Request: req}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
			})
			client := &http.Client{Transport: &AuthTransport{
				Base:   base,
				Domain: "builds.test",
				findCredentials: func(context.Context, ...string) (*google.Credentials, error) {
					return tc.creds, tc.credsErr
				},
				newTokens: func(_ context.Context, audience string, _ ...idtoken.ClientOption) (oauth2.TokenSource, error) {
					return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "minted for " + audience}), nil
				},
			}}
			resp, err := client.Get(tc.url)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if diff := cmp.Diff(tc.wantAuth, gotAuth); diff != "" {
				t.Errorf("Authorization headers (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("a failed login is tried again, with a timeout", func(t *testing.T) {
		logins := 0
		client := &http.Client{Transport: &AuthTransport{
			Base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
			}),
			Domain: "builds.test",
			findCredentials: func(ctx context.Context, _ ...string) (*google.Credentials, error) {
				if login, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); !ok || login.Timeout == 0 {
					t.Error("the login has no timeout")
				}
				switch logins++; logins {
				case 1:
					return nil, errors.New("token server unavailable")
				case 2:
					return person(nil), nil
				}
				return person(map[string]any{"id_token": "id"}), nil
			},
		}}
		for _, login := range []string{"missing", "expired"} {
			if _, err := client.Get(buildURL); err == nil {
				t.Fatalf("the request succeeded with a login that is %s", login)
			}
		}
		resp, err := client.Get(buildURL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	})
}
