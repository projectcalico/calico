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

package scenarios

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// OpenShift admits controller-made pods under restricted-v2, which runs them
// as a random non-root UID with no capabilities, so they can't bind a port
// below 1024. Bare pods made by the test user get anyuid and can.
func TestFixtureControllersUseUnprivilegedPorts(t *testing.T) {
	controllers := map[string]bool{"Deployment": true, "DaemonSet": true, "StatefulSet": true, "ReplicaSet": true, "Job": true}
	err := filepath.WalkDir("testdata", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, doc := range strings.Split(string(data), "\n---") {
			var obj unstructured.Unstructured
			if err := yaml.Unmarshal([]byte(doc), &obj.Object); err != nil || obj.Object == nil || !controllers[obj.GetKind()] {
				continue
			}
			containers, _, _ := unstructured.NestedSlice(obj.Object, "spec", "template", "spec", "containers")
			for _, c := range containers {
				ports, _, _ := unstructured.NestedSlice(c.(map[string]any), "ports")
				for _, p := range ports {
					// JSON decoding gives float64.
					if n, ok := p.(map[string]any)["containerPort"].(float64); ok && n < 1024 {
						t.Errorf("%s: %s %s listens on privileged port %v", path, obj.GetKind(), obj.GetName(), n)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The v1 corpus is written straight to the CRDs, so the from-version stores
// whatever the CRD schema allows. A descending port range or a negative AS
// number then fails the old Typha's whole list of that kind, and no Typha
// restarted before the upgrade ever becomes ready.
func TestV1CorpusHasNothingOldTyphaCannotList(t *testing.T) {
	const path = "testdata/crd-invalid-stored-v1/seeds/corpus.yaml"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range strings.Split(string(data), "\n---") {
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(doc), &obj); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if obj == nil {
			continue
		}
		u := unstructured.Unstructured{Object: obj}
		for _, problem := range unlistable(obj) {
			t.Errorf("%s: %s %s: %s", path, u.GetKind(), u.GetName(), problem)
		}
	}
}

func unlistable(v any) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			if k == "asNumber" {
				if n, ok := child.(float64); ok && n < 0 {
					out = append(out, fmt.Sprintf("negative asNumber %v", n))
				}
			}
			if k == "ports" || k == "notPorts" {
				if ports, ok := child.([]any); ok {
					for _, p := range ports {
						if s, ok := p.(string); ok && descendingRange(s) {
							out = append(out, fmt.Sprintf("descending port range %q", s))
						}
					}
				}
			}
			out = append(out, unlistable(child)...)
		}
	case []any:
		for _, child := range v {
			out = append(out, unlistable(child)...)
		}
	}
	return out
}

func descendingRange(s string) bool {
	lo, hi, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	l, err1 := strconv.Atoi(lo)
	h, err2 := strconv.Atoi(hi)
	return err1 == nil && err2 == nil && l > h
}
