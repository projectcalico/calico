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

package testconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("creating %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

// configFile is a config file's path under the config root and its content.
// The path matters: a config's directory has to match the kind it declares.
type configFile struct {
	path    string
	content string
}

// loadFiles writes the files under one fresh config root and loads them
// together, in the order given, the way a lane names its configs.
func loadFiles(t *testing.T, files ...configFile) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	var paths []string
	for _, f := range files {
		paths = append(paths, writeFile(t, dir, f.path, f.content))
	}
	return LoadAll(paths)
}

// mustLoadFiles is loadFiles for fixtures that are meant to load.
func mustLoadFiles(t *testing.T, files ...configFile) *Config {
	t.Helper()
	cfg, err := loadFiles(t, files...)
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	return cfg
}

// A suite, a policy file and a quarantine file each contribute their own keys
// to the merged config, and every field reads back as written.
func TestLoadSimpleConfig(t *testing.T) {
	cfg := mustLoadFiles(t,
		configFile{path: "suite/networking.yaml", content: `
kind: suite
include:
  - sig-calico
  - label: Conformance && sig-network
    reason: "only networking conformance"
`},
		configFile{path: "ci-base.yaml", content: `
kind: policy
exclude:
  labels:
    - label: Slow
      reason: "too slow for CI"
    - label: Disruptive
      reason: "breaks cluster state"
`},
		configFile{path: "quarantine/datapath.yaml", content: `
kind: quarantine
exclude:
  namePatterns:
    - pattern: "DataPath"
      reason: "not a label"
`},
	)

	if len(cfg.Include.Labels) != 2 {
		t.Fatalf("expected 2 includes, got %d", len(cfg.Include.Labels))
	}
	if cfg.Include.Labels[0].Label != "sig-calico" {
		t.Errorf("include[0] = %q, want sig-calico", cfg.Include.Labels[0].Label)
	}
	if cfg.Include.Labels[1].Label != "Conformance && sig-network" {
		t.Errorf("include[1] = %q, want Conformance && sig-network", cfg.Include.Labels[1].Label)
	}
	if cfg.Include.Labels[1].Reason != "only networking conformance" {
		t.Errorf("include[1].reason = %q", cfg.Include.Labels[1].Reason)
	}

	if len(cfg.Exclude.Labels) != 2 {
		t.Fatalf("expected 2 exclude labels, got %d", len(cfg.Exclude.Labels))
	}
	if cfg.Exclude.Labels[0].Label != "Slow" {
		t.Errorf("exclude.labels[0] = %q, want Slow", cfg.Exclude.Labels[0].Label)
	}

	if len(cfg.Exclude.NamePatterns) != 1 {
		t.Fatalf("expected 1 namePattern, got %d", len(cfg.Exclude.NamePatterns))
	}
	if cfg.Exclude.NamePatterns[0].Pattern != "DataPath" {
		t.Errorf("namePattern = %q, want DataPath", cfg.Exclude.NamePatterns[0].Pattern)
	}
}

// Each entry-level mistake fails the file that holds it, with the error naming
// the mistake. The same entries, written correctly, load in the cases below.
func TestLoadRejectsMalformedEntries(t *testing.T) {
	checkKindCases(t, []kindCase{
		{
			path:    "ci-base.yaml",
			content: "kind: policy\nexclude:\n  labels:\n    - label: Slow\n",
			wantErr: "must have a 'reason'",
		},
		{
			path:    "ci-base.yaml",
			content: "kind: policy\nexclude:\n  labels:\n    - label: Slow\n      reason: \"too slow\"\n",
		},
		{
			path:    "quarantine/bad.yaml",
			content: "kind: quarantine\nexclude:\n  namePatterns:\n    - pattern: \"DataPath\"\n",
			wantErr: "must have a 'reason'",
		},
		{
			path:    "quarantine/good.yaml",
			content: "kind: quarantine\nexclude:\n  namePatterns:\n    - pattern: \"DataPath\"\n      reason: \"not a label\"\n",
		},
		{
			path:    "suite/bad.yaml",
			content: "kind: suite\ninclude:\n  - label: \"\"\n    reason: \"empty\"\n",
			wantErr: "include entry must have a 'label' field",
		},
		{
			path:    "quarantine/bad.yaml",
			content: "kind: quarantine\nexclude:\n  namePatterns:\n    - pattern: \"[invalid\"\n      reason: \"bad regex\"\n",
			wantErr: "invalid regex",
		},
		{
			path:    "quarantine/bad.yaml",
			content: "kind: quarantine\nexclude:\n  namePatterns:\n    - group: \"broken patterns\"\n      patterns:\n        - \"valid.*\"\n        - \"(unclosed\"\n",
			wantErr: "invalid regex",
		},
	})
}

// One suite file may not carry include labels and include name patterns,
// because Ginkgo would AND them.
func TestLoadRejectsIncludeLabelsAndNamePatterns(t *testing.T) {
	checkKindCases(t, []kindCase{
		{
			path: "suite/both.yaml",
			content: `
kind: suite
include:
  labels:
    - sig-calico
  namePatterns:
    - pattern: "should serve a basic endpoint from pods"
      reason: "smoke check"
`,
			wantErr: "include sets both labels",
		},
		{
			path: "suite/labels-only.yaml",
			content: `
kind: suite
include:
  labels:
    - sig-calico
`,
		},
	})
}

// A group of name patterns reads back with its group name and every pattern.
func TestLoadGroupNamePattern(t *testing.T) {
	cfg := mustLoadFiles(t, configFile{path: "quarantine/eks.yaml", content: `
kind: quarantine
exclude:
  namePatterns:
    - group: "EKS limitations"
      link: "https://docs.tigera.io/..."
      patterns:
        - "DNS.for.*"
        - "Proxy.version.v1"
`})

	entry := cfg.Exclude.NamePatterns[0]
	if entry.Group != "EKS limitations" {
		t.Errorf("group = %q", entry.Group)
	}
	patterns := entry.AllPatterns()
	if len(patterns) != 2 {
		t.Fatalf("expected 2 patterns, got %d", len(patterns))
	}
	if patterns[0] != "DNS.for.*" {
		t.Errorf("patterns[0] = %q", patterns[0])
	}
}

func TestToFlagsSimple(t *testing.T) {
	cfg := &Config{
		Include: IncludeList{Labels: []IncludeEntry{
			{Label: "sig-calico"},
		}},
		Exclude: Exclude{
			Labels: []ExcludeLabel{
				{Label: "Slow", Reason: "too slow"},
				{Label: "Disruptive", Reason: "breaks things"},
			},
		},
	}

	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}

	expected := "(sig-calico) && !Slow && !Disruptive"
	if flags.LabelFilter != expected {
		t.Errorf("LabelFilter = %q, want %q", flags.LabelFilter, expected)
	}
	if flags.SkipString() != "" {
		t.Errorf("SkipString = %q, want empty", flags.SkipString())
	}
}

func TestToFlagsMultipleIncludes(t *testing.T) {
	cfg := &Config{
		Include: IncludeList{Labels: []IncludeEntry{
			{Label: "sig-calico"},
			{Label: "Conformance && sig-network"},
			{Label: "Dataplane:BPF"},
		}},
		Exclude: Exclude{
			Labels: []ExcludeLabel{
				{Label: "Slow", Reason: "too slow"},
			},
			NamePatterns: []NamePatternEntry{
				{Pattern: "DataPath", Reason: "not a label"},
				{
					Group:    "EKS limitations",
					Patterns: []string{"DNS.for.*", "Proxy.version.v1"},
				},
			},
		},
	}

	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}

	expected := "((sig-calico) || (Conformance && sig-network) || (Dataplane:BPF)) && !Slow"
	if flags.LabelFilter != expected {
		t.Errorf("LabelFilter = %q, want %q", flags.LabelFilter, expected)
	}

	expectedSkip := "(DataPath|DNS.for.*|Proxy.version.v1)"
	if flags.SkipString() != expectedSkip {
		t.Errorf("SkipString = %q, want %q", flags.SkipString(), expectedSkip)
	}
}

func TestToFlagsExcludeOnly(t *testing.T) {
	cfg := &Config{
		Exclude: Exclude{
			Labels: []ExcludeLabel{
				{Label: "Slow", Reason: "too slow"},
			},
		},
	}

	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}

	if flags.LabelFilter != "!Slow" {
		t.Errorf("LabelFilter = %q, want !Slow", flags.LabelFilter)
	}
}

func TestToFlagsEmpty(t *testing.T) {
	cfg := &Config{}

	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}

	if flags.LabelFilter != "" {
		t.Errorf("LabelFilter = %q, want empty", flags.LabelFilter)
	}
	if flags.SkipString() != "" {
		t.Errorf("SkipString = %q, want empty", flags.SkipString())
	}
}

func TestToFlagsSingleIncludeWithOrAndExcludes(t *testing.T) {
	cfg := &Config{
		Include: IncludeList{Labels: []IncludeEntry{
			{Label: "sig-calico || sig-network"},
		}},
		Exclude: Exclude{
			Labels: []ExcludeLabel{
				{Label: "Slow", Reason: "too slow"},
			},
		},
	}

	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}

	expected := "(sig-calico || sig-network) && !Slow"
	if flags.LabelFilter != expected {
		t.Errorf("LabelFilter = %q, want %q", flags.LabelFilter, expected)
	}
}

func TestToFlagsSingleIncludeNoExcludes(t *testing.T) {
	cfg := &Config{
		Include: IncludeList{Labels: []IncludeEntry{
			{Label: "sig-calico"},
		}},
	}

	flags, err := ToFlags(cfg)
	if err != nil {
		t.Fatalf("ToFlags: %v", err)
	}

	expected := "(sig-calico)"
	if flags.LabelFilter != expected {
		t.Errorf("LabelFilter = %q, want %q", flags.LabelFilter, expected)
	}
}

func TestToFlagsRejectsComplexExcludeLabels(t *testing.T) {
	cfg := &Config{
		Exclude: Exclude{
			Labels: []ExcludeLabel{
				{Label: "Slow || Disruptive", Reason: "compound"},
			},
		},
	}

	_, err := ToFlags(cfg)
	if err == nil {
		t.Fatal("expected error for complex exclude label")
	}
}
