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
	"fmt"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/distribution"
	"github.com/projectcalico/calico/release/internal/github"
	"github.com/projectcalico/calico/release/internal/outputs"
)

const (
	PublishStep = "hashrelease"
	LatestStep  = "hashrelease-latest"
)

var (
	_ distribution.Handler   = Server{}
	_ distribution.Validator = Server{}
)

type UploadOptions struct {
	// Source is the whole output tree; the server mirrors it.
	Source string

	Release *Hashrelease

	Config *Config

	ProductCode string

	// Repo and Git are where the hashrelease was built from.
	Repo github.Repo
	Git  command.GitRunner

	Skip bool

	DryRun bool
}

// Upload mirrors the output tree to the hashrelease's folder. requires names
// the steps that write into Source; metadata always does.
func Upload(o UploadOptions, requires ...string) distribution.Upload {
	folder := []string{o.Release.Name}
	if o.Config.APIURL != "" {
		folder = append(folder, "artifacts")
	}
	bucket := distribution.GCSHandler(o.Config.BucketName, o.DryRun, folder...)
	bucket.Sync = o.Config.APIURL == ""
	bucket.CreateOnly = !bucket.Sync
	requires = slices.Clone(requires)
	return distribution.Upload{
		Name:     PublishStep,
		Source:   o.Source,
		Skip:     o.Skip,
		Requires: append(requires, outputs.MetadataStep),
		Handler: Server{
			GCS:     bucket,
			Release: o.Release,
			Config:  o.Config,
			Repo:    o.Repo,
			Git:     o.Git,
		},
		Verify: func() error {
			ok, err := HasHashrelease(o.Release.Hash, o.Config)
			if err == nil && !ok {
				err = fmt.Errorf("hashrelease %s is not on the server", o.Release.Hash)
			}
			return err
		},
	}
}

// Latest makes the uploaded hashrelease the latest of its stream.
func Latest(o UploadOptions) distribution.Upload {
	return distribution.Upload{
		Skip:     o.Skip || !o.Release.Latest,
		Requires: []string{PublishStep},
		Handler: distribution.Publisher{Kind: LatestStep, Action: func() error {
			if o.DryRun {
				logrus.WithField("hashrelease", o.Release.Name).Info("Dry run, not setting hashrelease as latest")
				return nil
			}
			return setLatest(context.Background(), o.ProductCode, o.Release, o.Config)
		}},
	}
}

// Server uploads the whole output tree, then records the hashrelease in the
// server's library.
type Server struct {
	distribution.GCS

	Release *Hashrelease

	Config *Config

	Repo github.Repo
	Git  command.GitRunner
}

func (s Server) Name() string { return fmt.Sprintf("%s hashrelease", s.Release.Name) }

func (s Server) Publish(ctx context.Context, src string) error {
	if err := s.GCS.Publish(ctx, src); err != nil {
		return err
	}
	if s.DryRun {
		logrus.WithField("hashrelease", s.Release.Name).Info("Dry run, not recording hashrelease")
		return nil
	}
	if s.Config.APIURL == "" {
		return Record(s.Release, s.Config)
	}
	// The version names the commit that was built, where HEAD can have moved since.
	commit, err := s.Git.Resolve(s.Release.ProductVersion + "^{commit}")
	if err != nil {
		return err
	}
	return s.Config.recordBuild(ctx, s.Release, s.Repo.FullName(), commit)
}

func (s Server) Validate(u distribution.Upload) error {
	var errs []error
	// The name is the bucket prefix, and the sync deletes whatever else is
	// under it: a name that resolves to the root or another folder wipes it.
	switch n := s.Release.Name; {
	case n == "":
		errs = append(errs, fmt.Errorf("no hashrelease name"))
	case n == "." || n == ".." || strings.Contains(n, "/"):
		errs = append(errs, fmt.Errorf("hashrelease name %q must not be . or .. or contain /", n))
	}
	if !s.Config.Valid() {
		errs = append(errs, fmt.Errorf("missing hashrelease server configuration"))
	}
	return errors.Join(append(errs, s.GCS.Validate(u))...)
}
