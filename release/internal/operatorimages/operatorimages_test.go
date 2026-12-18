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

package operatorimages

import (
	"slices"
	"strings"
	"testing"
)

func TestCheckAcceptsEveryDeployedImage(t *testing.T) {
	if err := Check(deployed()); err != nil {
		t.Fatalf("Check(deployed()): %v", err)
	}
}

func TestCheckNamesTheUndeployedImages(t *testing.T) {
	err := Check([]string{"node", "new-thing", "another-thing"})
	if err == nil {
		t.Fatal("Check: want an error for images the operator does not deploy")
	}
	for _, img := range []string{"new-thing", "another-thing"} {
		if !strings.Contains(err.Error(), img) {
			t.Errorf("Check error %q does not name %s", err, img)
		}
	}
}

func TestCheckSkipsExceptions(t *testing.T) {
	orig := notDeployed
	notDeployed = map[string]string{"new-thing": "not deployed by the operator"}
	t.Cleanup(func() {
		notDeployed = orig
	})
	if err := Check([]string{"node", "new-thing"}); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestMissingReportsEachImageOnce(t *testing.T) {
	got := missing([]string{"new-thing", "node", "new-thing"}, []string{"node"})
	if !slices.Equal(got, []string{"new-thing"}) {
		t.Errorf("missing = %v, want [new-thing]", got)
	}
}

func TestDeployedIncludesTheOperatorItself(t *testing.T) {
	got := deployed()
	for _, img := range []string{"calico", "node", "operator"} {
		if !slices.Contains(got, img) {
			t.Errorf("deployed() does not name %s", img)
		}
	}
}

func TestCheckPrinted(t *testing.T) {
	registries := []string{"quay.io/calico", "docker.io/calico/"}
	published := []string{"node", "cni"}
	cases := []struct {
		name    string
		printed string
		allowed []string
		wantErr string
	}{
		{name: "release images pass", printed: "quay.io/calico/node:v1\ndocker.io/calico/cni:v1\n"},
		{name: "digest refs pass", printed: "quay.io/calico/node@sha256:abc"},
		{name: "the operator's own image is skipped", printed: "quay.io/calico/node:v1\nquay.io/tigera/operator:v1"},
		{name: "a name that only contains operator is checked", printed: "quay.io/calico/node:v1\nquay.io/calico/other-operator:v1", wantErr: "other-operator"},
		{name: "another registry fails", printed: "quay.io/calico/node:v1\ngcr.io/other/node:v1", wantErr: "outside the release registries"},
		{name: "a prefix stops at a path boundary", printed: "quay.io/calico/node:v1\nquay.io/calico-foo/node:v1", wantErr: "quay.io/calico-foo/node:v1"},
		{name: "an allowed path passes", printed: "quay.io/calico/node:v1\nquay.io/other/thing:v2", allowed: []string{"quay.io/other"}},
		{name: "an unpublished image fails", printed: "quay.io/calico/node:v1\nquay.io/calico/new:v1", wantErr: "did not publish: quay.io/calico/new:v1"},
		{name: "no release image fails", printed: "quay.io/other/thing:v2", allowed: []string{"quay.io/other/"}, wantErr: "no image from the release registries"},
		{name: "empty output fails", printed: "\n", wantErr: "no image from the release registries"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := AllowedPaths
			AllowedPaths = tc.allowed
			t.Cleanup(func() { AllowedPaths = orig })

			err := CheckPrinted(tc.printed, registries, published)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("CheckPrinted: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("CheckPrinted: want an error containing %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("CheckPrinted error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}
