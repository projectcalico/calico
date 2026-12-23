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

package jobfile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestUnsafeJobIDsAreRefused(t *testing.T) {
	for _, id := range []string{"bpf ut", "a/../x", ".hidden", "x;rm"} {
		if err := Validate([]Job{{ID: id, Command: []string{"x"}, TimeoutMinutes: 1}}); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
	if err := Validate([]Job{{ID: "ut-1.b_2", Command: []string{"x"}, TimeoutMinutes: 1}}); err != nil {
		t.Error(err)
	}
}

func TestJobIDsSharingALogNameAreRefused(t *testing.T) {
	jobs := []Job{{ID: "7", Command: []string{"x"}, TimeoutMinutes: 1}, {ID: "007", Command: []string{"x"}, TimeoutMinutes: 1}}
	if err := Validate(jobs); err == nil {
		t.Error("ids 7 and 007 accepted")
	}
}

func TestWriteThenLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "jobs.json")
	want := []Job{{ID: "a", Command: []string{"make", "FOCUS=^Test[AB]", "it's"}, TimeoutMinutes: 3, Outputs: []string{"o"}}}
	if err := Write(p, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("loaded %+v, %v; want %+v", got, err, want)
	}
	if err := Write(p, []Job{{ID: "a"}}); err == nil {
		t.Error("an invalid job was written")
	}
}

func TestLoadRefusesUnknownFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "jobs.json")
	if err := os.WriteFile(p, []byte(`[{"id": "a", "command": ["x"], "timeoutMinute": 3}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "timeoutMinute") {
		t.Errorf("got %v, want an error naming timeoutMinute", err)
	}
}

func TestLoadRefusesTrailingData(t *testing.T) {
	p := filepath.Join(t.TempDir(), "jobs.json")
	if err := os.WriteFile(p, []byte(`[{"id": "a", "command": ["x"], "timeoutMinutes": 3}] []`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Error("trailing data accepted")
	}
}
