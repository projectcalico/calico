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
	for name, want := range map[string]string{
		"ipv4-normal-route-priority": "1500",
		"ipv6-normal-route-priority": "1600",
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}
