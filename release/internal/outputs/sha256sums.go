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

package outputs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/release/internal/distribution"
	"github.com/projectcalico/calico/release/internal/fsutil"
)

const (
	SumsFileName = "SHA256SUMS"

	ChecksumStep = "checksums"
)

var sumsNameEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`)

// ChecksumUpload requires the metadata step, so the sums cover the metadata.
func ChecksumUpload(dir string, filters ...fsutil.FileFilter) distribution.Upload {
	return distribution.Upload{
		Handler:  distribution.Preparer{Kind: ChecksumStep, Action: func() error { return SHA256Sums(dir, filters...) }},
		Requires: []string{MetadataStep},
		Verify:   func() error { return fsutil.FilePresent(filepath.Join(dir, SumsFileName)) },
	}
}

// SHA256Sums replaces dir's sums file, covering the files the filters pick.
// Names stay relative to dir, so it verifies wherever the assets land:
// sha256sum -c --ignore-missing SHA256SUMS
func SHA256Sums(dir string, filters ...fsutil.FileFilter) error {
	path := filepath.Join(dir, SumsFileName)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", path, err)
	}
	files, err := fsutil.ListFiles(dir, append(slices.Clone(filters), fsutil.Exclude(SumsFileName))...)
	if err != nil {
		return fmt.Errorf("listing files to checksum: %w", err)
	}
	if len(files) == 0 {
		return fmt.Errorf("no files to checksum in %s", dir)
	}
	var sums strings.Builder
	for _, file := range files {
		sum, _, err := fileSHA256(file)
		if err != nil {
			return fmt.Errorf("checksumming %s: %w", file, err)
		}
		// sha256sum marks a line whose name it had to escape with a leading backslash.
		name := filepath.Base(file)
		if escaped := sumsNameEscaper.Replace(name); escaped != name {
			sum, name = `\`+sum, escaped
		}
		fmt.Fprintf(&sums, "%s  %s\n", sum, name)
	}
	if err := os.WriteFile(path, []byte(sums.String()), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	logrus.WithField("files", len(files)).Info("Wrote checksums")
	return nil
}

func fileSHA256(path string) (sum string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if size, err = io.Copy(h, f); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}
