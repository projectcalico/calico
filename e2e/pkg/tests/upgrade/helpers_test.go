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

package upgrade

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestAPIServiceMode(t *testing.T) {
	for name, tc := range map[string]struct {
		spec map[string]any
		want Mode
	}{
		"aggregated": {map[string]any{
			"group":   "projectcalico.org",
			"service": map[string]any{"name": "calico-api", "namespace": "calico-system"},
		}, ModeV1},
		"local, served from CRDs": {map[string]any{"group": "projectcalico.org", "version": "v3"}, ModeV3CRD},
		"explicit null service":   {map[string]any{"group": "projectcalico.org", "service": nil}, ModeV3CRD},
	} {
		svc := &unstructured.Unstructured{Object: map[string]any{"spec": tc.spec}}
		if got := apiServiceMode(svc); got != tc.want {
			t.Errorf("%s: apiServiceMode = %v, want %v", name, got, tc.want)
		}
	}
}
