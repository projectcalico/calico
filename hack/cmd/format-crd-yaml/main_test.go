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

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each testdata/<name>.out.yaml is prettier 3.6.2's output for <name>.in.yaml.
func TestMatchesPrettier(t *testing.T) {
	ins, err := filepath.Glob("testdata/*.in.yaml")
	if err != nil || len(ins) == 0 {
		t.Fatalf("no test inputs: %v", err)
	}
	for _, in := range ins {
		name := strings.TrimSuffix(filepath.Base(in), ".in.yaml")
		t.Run(name, func(t *testing.T) {
			src, err := os.ReadFile(in)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("testdata", name+".out.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := format(src)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			again, err := format(got)
			if err != nil {
				t.Fatal(err)
			}
			if string(again) != string(got) {
				t.Errorf("not idempotent; second pass:\n%s", again)
			}
		})
	}
}

func TestRejects(t *testing.T) {
	for name, src := range map[string]string{
		"comment":          "a: b # why\n",
		"flow mapping":     "a: {b: c}\n",
		"flow sequence":    "a: [b]\n",
		"indent indicator": "a: |2-\n    b\n",
		"not a mapping":    "- a\n",
		"second document":  "a: 1\n---\nb: 2\n",
		"document marker":  "---\na: 1\n",
		"empty mapping":    "{}\n",
		"emoji sequence":   "a: \u2764\ufe0f\n",
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := format([]byte(src)); err == nil {
				t.Errorf("formatted it as:\n%s", out)
			}
		})
	}
}
