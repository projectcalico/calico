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

package distribution

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"cloud.google.com/go/storage"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/hashreleaseserver"
)

const MutableCachePolicy = "max-age=60, s-maxage=300, stale-while-revalidate=60"

const (
	s3Scheme  = "s3"
	gcsScheme = "gs"
)

var (
	_ Handler = S3{}
	_ Handler = GCS{}
	_ Handler = HashreleaseServer{}
	_ Handler = Preparer{}
	_ Handler = Publisher{}

	_ Validator = S3{}
	_ Validator = GCS{}
	_ Validator = HashreleaseServer{}
	_ Validator = Preparer{}
)

type bucket struct {
	URL         url.URL
	Sync        bool // Sync mirrors the source, deleting objects it no longer has.
	DryRun      bool
	CachePolicy string // CachePolicy sets the caching behaviour for the uploaded objects.
	store       objectStore
}

// S3Handler points at elem under bucket. The bucket may carry a key prefix,
// as in "bucket/prefix".
func S3Handler(profile, bucket string, dryRun bool, elem ...string) S3 {
	return S3{URL: bucketURL(s3Scheme, bucket, elem...), Profile: profile, DryRun: dryRun}
}

type S3 struct {
	bucket

	Profile string

	// Credentials, when set, are used alone: no env var or shared config is read.
	Credentials aws.CredentialsProvider

	Private bool

	Exclude []string // Pattern matching for files or objects to exclude
	Include []string // Pattern matching for files or objects to include.
}

func (d S3) Name() string { return d.URL.String() }

func (d S3) At(elem ...string) S3 {
	d.URL = joinPrefix(d.URL, elem...)
	return d
}

func (d S3) Publish(ctx context.Context, src string) error {
	// A dry-run copy reads nothing remote, so it needs no client or credentials.
	t, key, err := d.transfer(ctx, d.DryRun && !d.Sync)
	if err != nil {
		return err
	}
	if err := t.upload(ctx, src, key); err != nil {
		return fmt.Errorf("copying to %s: %w", d.Name(), err)
	}
	return nil
}

// Fetch copies the tree under URL, or the one object it names, to dest.
func (d S3) Fetch(ctx context.Context, dest string) error {
	t, key, err := d.transfer(ctx, false)
	if err != nil {
		return err
	}
	if err := t.fetch(ctx, key, dest); err != nil {
		return fmt.Errorf("copying from %s: %w", d.Name(), err)
	}
	return nil
}

// Uploaded fails while a sync of src would still copy something, so a
// rebuilt file counts as not uploaded.
func (d S3) Uploaded(ctx context.Context, src string) error {
	info, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("reading %s: %w", src, err)
	}
	t, key, err := d.transfer(ctx, false)
	if err != nil {
		return err
	}
	prefix, root := dirKey(key), src
	var local map[string]object
	if info.IsDir() {
		if local, err = localTree(src); err != nil {
			return err
		}
	} else {
		name := filepath.Base(src)
		if key != "" && !strings.HasSuffix(key, "/") {
			prefix, name = path.Dir(key)+"/", path.Base(key)
		}
		root = filepath.Dir(src)
		local = map[string]object{name: {size: info.Size(), modTime: info.ModTime()}}
	}
	local = t.filtered(local)
	remote, err := t.remoteTree(ctx, prefix)
	if err != nil {
		return err
	}
	srcPath := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }
	left, err := changed(slices.Sorted(maps.Keys(local)), local, remote, srcPath, t.differs)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("%s: not uploaded: %s", d.Name(), strings.Join(left, ", "))
	}
	return nil
}

func (d S3) transfer(ctx context.Context, offline bool) (transfer, string, error) {
	bucket, key, err := bucketKey(d.URL, s3Scheme)
	if err != nil {
		return transfer{}, "", err
	}
	rules, err := filterRules(d.Exclude, d.Include)
	if err != nil {
		return transfer{}, "", err
	}
	store := d.store
	if store == nil && !offline {
		if store, err = newS3Store(ctx, bucket, d); err != nil {
			return transfer{}, "", fmt.Errorf("%s: %w", d.Name(), err)
		}
	}
	return transfer{store: store, sync: d.Sync, dryRun: d.DryRun, rules: rules, differs: newerOrResized}, key, nil
}

func (d S3) Validate(u Upload) error {
	_, _, err := bucketKey(d.URL, s3Scheme)
	return errors.Join(validSource(u), err)
}

func bucketURL(scheme, bucket string, elem ...string) url.URL {
	host, prefix, _ := strings.Cut(bucket, "/")
	return joinPrefix(url.URL{Scheme: scheme, Host: host, Path: "/" + prefix}, elem...)
}

// joinPrefix ends in a slash so a file upload lands inside the prefix rather
// than replace it.
func joinPrefix(u url.URL, elem ...string) url.URL {
	u = *u.JoinPath(elem...)
	u.Path = addTrailingSlash(u.Path)
	return u
}

func addTrailingSlash(s string) string {
	if !strings.HasSuffix(s, "/") {
		return s + "/"
	}
	return s
}

// GCSHandler points at elem under bucket. The bucket may carry a key prefix,
// as in "bucket/prefix".
func GCSHandler(bucket string, dryRun bool, elem ...string) GCS {
	return GCS{URL: bucketURL(gcsScheme, bucket, elem...), DryRun: dryRun}
}

type GCS bucket

func (d GCS) Name() string { return d.URL.String() }

func (d GCS) Publish(ctx context.Context, src string) error {
	t, key, done, err := d.transfer(ctx, d.DryRun && !d.Sync)
	if err != nil {
		return err
	}
	defer done()
	if err := t.upload(ctx, src, key); err != nil {
		return fmt.Errorf("copying to %s: %w", d.Name(), err)
	}
	return nil
}

// Fetch copies the tree under URL, or the one object it names, to dest.
func (d GCS) Fetch(ctx context.Context, dest string) error {
	t, key, done, err := d.transfer(ctx, false)
	if err != nil {
		return err
	}
	defer done()
	if err := t.fetch(ctx, key, dest); err != nil {
		return fmt.Errorf("copying from %s: %w", d.Name(), err)
	}
	return nil
}

func (d GCS) transfer(ctx context.Context, offline bool) (transfer, string, func(), error) {
	bucket, key, err := bucketKey(d.URL, gcsScheme)
	if err != nil {
		return transfer{}, "", nil, err
	}
	store, done := d.store, func() {}
	if store == nil && !offline {
		client, err := storage.NewClient(ctx)
		if err != nil {
			return transfer{}, "", nil, fmt.Errorf("%s: storage client: %w", d.Name(), err)
		}
		store, done = gcsStore{bucket: client.Bucket(bucket), cacheControl: d.CachePolicy}, func() { _ = client.Close() }
	}
	return transfer{store: store, sync: d.Sync, mirror: d.Sync, dryRun: d.DryRun, differs: contentDiffers}, key, done, nil
}

func (d GCS) Validate(u Upload) error {
	_, _, err := bucketKey(d.URL, gcsScheme)
	return errors.Join(validSource(u), err)
}

// Hashrelease uploads the whole output tree, then records the hashrelease in
// the server's library.
type HashreleaseServer struct {
	Release *hashreleaseserver.Hashrelease

	Config *hashreleaseserver.Config

	ProductCode string

	DryRun bool
}

func (d HashreleaseServer) Name() string { return fmt.Sprintf("%s hashrelease", d.Release.Name) }

func (d HashreleaseServer) Publish(ctx context.Context, src string) error {
	bucket := GCSHandler(d.Config.BucketName, d.DryRun, d.Release.Name)
	bucket.Sync = true
	if err := bucket.Publish(ctx, src); err != nil {
		return err
	}
	if d.DryRun {
		logrus.WithField("hashrelease", d.Release.Name).Info("Dry run, not recording hashrelease")
		return nil
	}
	return hashreleaseserver.Record(d.ProductCode, d.Release, d.Config)
}

func (d HashreleaseServer) Validate(u Upload) error {
	return validSource(u)
}

// Publisher adapts a group's own publish to the Handler interface,
type Publisher = Preparer

type Preparer struct {
	Kind string

	Action func() error
	Check  func() error
}

func (d Preparer) Name() string { return d.Kind }

func (d Preparer) Validate(Upload) error {
	if d.Check == nil {
		return nil
	}
	return d.Check()
}

func (d Preparer) Publish(context.Context, string) error { return d.Action() }

func validSource(u Upload) error {
	if u.Source == "" {
		return fmt.Errorf("upload to %s has no source", u.Handler.Name())
	}
	return nil
}
