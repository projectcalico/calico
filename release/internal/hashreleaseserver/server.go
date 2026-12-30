// Copyright (c) 2024 Tigera, Inc. All rights reserved.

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
	"fmt"
	"net/http"
	"net/url"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/registry"
)

const baseDomain = "hashrelease.tools.tigera.net"

// buildDomain is the domain each hashrelease gets a host under.
var buildDomain = defaults.ProductCode + "." + baseDomain

type Hashrelease struct {
	// Name is the name of the hashrelease.
	// When publishing a hashrelease, this is the name of the folder in the server.
	// When getting a hashrelease, this is the full path of the hashrelease folder.
	Name string `yaml:"name"`

	// Hash is the hash of the hashrelease
	Hash string `yaml:"hash"`

	// Note is the info about the hashrelease
	Note string `yaml:"note,omitempty"`

	// Stream is the version the hashrelease is for (e.g master, v3.19)
	Stream string `yaml:"stream"`

	// Branch is the branch the hashrelease was built from
	Branch string `yaml:"branch,omitempty"`

	// ProductVersion is the product version in the hashrelease
	ProductVersion string `yaml:"version"`

	// ChartVersion qualifies the chart version when the charts rev with the product version.
	ChartVersion string `yaml:"chartVersion,omitempty"`

	// Operator is the operator for the hashrelease
	Operator registry.Component `yaml:"operator"`

	// Components are the hashrelease's components, keyed by name.
	Components map[string]registry.Component `yaml:"components,omitempty"`

	// Source is the source of hashrelease content on the local filesystem
	Source string `yaml:"source,omitempty"`

	// Latest is if the hashrelease is the latest for the stream
	Latest bool `yaml:"latest,omitempty"`

	// ImageScanResultURL is the URL to the image scan result for this hashrelease
	ImageScanResultURL string `yaml:"iss_url,omitempty"`
}

func (h *Hashrelease) URL(elem ...string) string {
	return HashreleaseURL(h.Name, elem...)
}

func HashreleaseURL(name string, elem ...string) string {
	u := &url.URL{Scheme: "https", Host: name + "." + buildDomain}
	// JoinPath with no elements still adds a "/".
	if len(elem) > 0 {
		u = u.JoinPath(elem...)
	}
	return u.String()
}

func HasHashrelease(hash string, cfg *Config) (bool, error) {
	logrus.WithField("hash", hash).Debug("Checking if hashrelease exists")
	var list struct {
		Items []hashrelease `json:"items"`
	}
	q := url.Values{"hash": {hash}, "status": {statusPublished}, "limit": {"1"}}
	if err := cfg.callAPI(context.Background(), http.MethodGet, "/hashreleases?"+q.Encode(), nil, &list); err != nil {
		return false, err
	}
	return len(list.Items) > 0, nil
}

func setLatest(ctx context.Context, h *Hashrelease, cfg *Config) error {
	err := cfg.callAPI(ctx, http.MethodPut, "/latest", map[string]string{"hashrelease": h.Name}, nil)
	refused, ok := errors.AsType[*apiError](err)
	if !ok {
		return err
	}
	switch refused.Type {
	case problemLatestNotDescendant:
		logrus.WithError(err).WithField("hashrelease", h.Name).Warn("Not setting as latest hashrelease: older than the current latest")
		return nil
	case problemLatestChanged:
		return fmt.Errorf("latest changed while setting %s, try again: %w", h.Name, err)
	default:
		return err
	}
}
