// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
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

package intdataplane

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteRoutePriorityFiles(t *testing.T) {
	// Nonexistent subdirectory, to check that it gets created.
	dir := filepath.Join(t.TempDir(), "calico")
	if err := writeRoutePriorityFiles(dir, 1500, 1600); err != nil {
		t.Fatalf("writeRoutePriorityFiles: %v", err)
	}
	checkRoutePriorityFiles(t, dir, "1500", "1600")

	// Rewriting, as on a Felix restart with new config, replaces the old values.
	if err := writeRoutePriorityFiles(dir, 200, 300); err != nil {
		t.Fatalf("writeRoutePriorityFiles (rewrite): %v", err)
	}
	checkRoutePriorityFiles(t, dir, "200", "300")
}

func checkRoutePriorityFiles(t *testing.T, dir, wantV4, wantV6 string) {
	t.Helper()
	want := map[string]string{
		"ipv4-normal-route-priority": wantV4,
		"ipv6-normal-route-priority": wantV6,
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != len(want) {
		t.Errorf("dir has %d entries, want %d (leftover temp files?)", len(entries), len(want))
	}
	for name, wantContent := range want {
		filename := filepath.Join(dir, name)
		got, err := os.ReadFile(filename)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(got) != wantContent {
			t.Errorf("%s = %q, want %q", name, got, wantContent)
		}
		info, err := os.Stat(filename)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %v, want 0644", name, info.Mode().Perm())
		}
	}
}
