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
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/projectcalico/calico/release/internal/distribution"
	"github.com/projectcalico/calico/release/internal/fsutil"
)

func TestChecksumUpload(t *testing.T) {
	t.Run("requires the metadata the sums cover", func(t *testing.T) {
		u := ChecksumUpload(t.TempDir())
		if diff := cmp.Diff([]string{MetadataStep}, u.Requires); diff != "" {
			t.Errorf("requires (-want +got):\n%s", diff)
		}
	})

	t.Run("is done once its action writes the sums", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.tgz"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		u := ChecksumUpload(dir, fsutil.DirFiles)
		if err := u.Verify(); err == nil {
			t.Fatal("done before the sums were written")
		}
		if err := u.Handler.(distribution.Preparer).Action(); err != nil {
			t.Fatalf("action: %v", err)
		}
		if err := u.Verify(); err != nil {
			t.Errorf("not done after the action: %v", err)
		}
	})
}

func TestSHA256Sums(t *testing.T) {
	write := func(t *testing.T, dir string, names ...string) {
		t.Helper()
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	line := func(name string) string {
		return fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(name)), name)
	}

	// Absolute paths would verify only on the machine that wrote them.
	t.Run("writes sha256sum lines with names relative to dir", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "a.tgz", MetadataFileName)
		if err := os.Mkdir(filepath.Join(dir, "charts"), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, dir, filepath.Join("charts", "index.yaml"))
		if err := SHA256Sums(dir, fsutil.DirFiles); err != nil {
			t.Fatalf("SHA256Sums: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dir, SumsFileName))
		if err != nil {
			t.Fatalf("reading sums: %v", err)
		}
		if diff := cmp.Diff(line("a.tgz")+line(MetadataFileName), string(got)); diff != "" {
			t.Errorf("sums (-want +got):\n%s", diff)
		}
	})

	t.Run("escapes names the way sha256sum does", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, `a\b`, "c\rd")
		if err := SHA256Sums(dir, fsutil.DirFiles); err != nil {
			t.Fatalf("SHA256Sums: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dir, SumsFileName))
		if err != nil {
			t.Fatalf("reading sums: %v", err)
		}
		want := fmt.Sprintf("\\%x  a\\\\b\n\\%x  c\\rd\n", sha256.Sum256([]byte(`a\b`)), sha256.Sum256([]byte("c\rd")))
		if diff := cmp.Diff(want, string(got)); diff != "" {
			t.Errorf("sums (-want +got):\n%s", diff)
		}
	})

	t.Run("replaces an earlier sums file without checksumming it", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "a.tgz")
		path := filepath.Join(dir, SumsFileName)
		if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := SHA256Sums(dir, fsutil.DirFiles); err != nil {
			t.Fatalf("SHA256Sums: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading sums: %v", err)
		}
		if diff := cmp.Diff(line("a.tgz"), string(got)); diff != "" {
			t.Errorf("sums (-want +got):\n%s", diff)
		}
	})

	t.Run("fails with no files and leaves no sums file", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, SumsFileName)
		if err := SHA256Sums(dir, fsutil.DirFiles); err == nil {
			t.Fatal("SHA256Sums with no files succeeded")
		}
		if _, err := os.Stat(filepath.Join(dir, SumsFileName)); !os.IsNotExist(err) {
			t.Errorf("stat sums file: %v, want it removed", err)
		}
	})
}
