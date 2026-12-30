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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
)

const (
	statusPublished = "published"
	maxErrorSize    = 4 << 10

	problemLatestChanged       = "urn:hashrelease:problem:conflict"
	problemLatestNotDescendant = "urn:hashrelease:problem:latest-not-descendant"
)

var apiClient = &http.Client{
	Transport: &AuthTransport{Base: http.DefaultTransport, Domain: baseDomain},
	Timeout:   time.Minute,
	// A refused login redirects to a page that answers 200.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type apiError struct {
	Type   string `json:"type"`
	status int
	body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%d %s: %s", e.status, http.StatusText(e.status), e.body)
}

type hashrelease struct {
	Stream          string `json:"stream"`
	Variant         string `json:"variant"`
	Branch          string `json:"branch"`
	Repository      string `json:"repository"`
	Status          string `json:"status"`
	ProductVersion  string `json:"product_version"`
	OperatorVersion string `json:"operator_version"`
	Commit          string `json:"commit"`
	Hash            string `json:"hash"`
}

func (s *Config) callAPI(ctx context.Context, method, path string, in, out any) error {
	var body bytes.Buffer
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(s.APIURL, "/")+path, &body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := apiClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusMultipleChoices {
		reason, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorSize))
		refused := &apiError{status: resp.StatusCode, body: string(reason)}
		// The gateway's own refusals aren't JSON, and have no type.
		_ = json.Unmarshal(reason, refused)
		return fmt.Errorf("%s %s: %w", method, path, refused)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("%s %s: decoding the reply: %w", method, path, err)
	}
	return nil
}

func (s *Config) recordBuild(ctx context.Context, h *Hashrelease, repository, commit string) error {
	return s.callAPI(ctx, http.MethodPut, "/hashreleases/"+url.PathEscape(h.Name), hashrelease{
		Stream:          h.Stream,
		Variant:         h.Stream,
		Branch:          h.Branch,
		Repository:      repository,
		Status:          statusPublished,
		ProductVersion:  h.ProductVersion,
		OperatorVersion: h.Operator.Version,
		Commit:          commit,
		Hash:            h.Hash,
	}, nil)
}

func (s *Config) hasBuild(ctx context.Context, hash string) (bool, error) {
	var list struct {
		Items []hashrelease `json:"items"`
	}
	q := url.Values{"hash": {hash}, "status": {statusPublished}, "limit": {"1"}}
	if err := s.callAPI(ctx, http.MethodGet, "/hashreleases?"+q.Encode(), nil, &list); err != nil {
		return false, err
	}
	// A server that doesn't know the hash filter ignores it and lists every build.
	return len(list.Items) > 0 && list.Items[0].Hash == hash, nil
}

// AuthAudience is the audience a service account mints its ID token for.
const AuthAudience = "https://" + baseDomain

// AuthTransport sends a Google ID token only to https hosts under Domain,
// never to the signed URLs they redirect to.
type AuthTransport struct {
	Base   http.RoundTripper
	Domain string

	findCredentials func(ctx context.Context, scopes ...string) (*google.Credentials, error)
	newTokens       func(ctx context.Context, audience string, opts ...idtoken.ClientOption) (oauth2.TokenSource, error)
	once            sync.Once
	tokens          oauth2.TokenSource
	err             error
}

func (a *AuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.HasSuffix(req.URL.Hostname(), "."+a.Domain) {
		return a.Base.RoundTrip(req)
	}
	a.once.Do(func() { a.tokens, a.err = a.tokenSource(context.Background()) })
	if a.err != nil {
		return nil, fmt.Errorf("ID token source for %s: %w", AuthAudience, a.err)
	}
	token, err := a.tokens.Token()
	if err != nil {
		return nil, fmt.Errorf("ID token for %s: %w", AuthAudience, err)
	}
	req = req.Clone(req.Context())
	token.SetAuthHeader(req)
	return a.Base.RoundTrip(req)
}

func (a *AuthTransport) tokenSource(ctx context.Context) (oauth2.TokenSource, error) {
	find, newTokens := a.findCredentials, a.newTokens
	if find == nil {
		find = google.FindDefaultCredentials
	}
	if newTokens == nil {
		newTokens = idtoken.NewTokenSource
	}
	creds, err := find(ctx, "openid", "https://www.googleapis.com/auth/userinfo.email")
	if err != nil {
		return nil, err
	}
	var file struct {
		Type google.CredentialsType `json:"type"`
	}
	if len(creds.JSON) > 0 {
		if err := json.Unmarshal(creds.JSON, &file); err != nil {
			return nil, fmt.Errorf("reading the default credentials: %w", err)
		}
	}
	// idtoken cannot mint for a person's login, whose ID token rides along with
	// its access token.
	if file.Type == google.AuthorizedUser {
		return userIDTokens{creds.TokenSource}, nil
	}
	return newTokens(ctx, AuthAudience)
}

type userIDTokens struct {
	access oauth2.TokenSource
}

func (u userIDTokens) Token() (*oauth2.Token, error) {
	t, err := u.access.Token()
	if err != nil {
		return nil, err
	}
	id, _ := t.Extra("id_token").(string)
	if id == "" {
		return nil, fmt.Errorf("the default credentials carry no ID token; run gcloud auth application-default login")
	}
	return &oauth2.Token{AccessToken: id, TokenType: "Bearer", Expiry: t.Expiry}, nil
}
