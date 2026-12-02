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

import "testing"

func TestSameRelease(t *testing.T) {
	const digest = "@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"quay.io/calico/node:v3.33.4", "docker.io/calico/node:v3.33.4", true},
		{"quay.io/calico/node:v3.33.4", "quay.io/calico/node:v3.34.0", false},
		{"localhost:5000/calico/node:v3.33.4", "quay.io/calico/node:v3.33.4", true},
		{"quay.io/calico/node" + digest, "quay.io/calico/node" + digest, true},
		{"quay.io/calico/node" + digest, "docker.io/calico/node" + digest, false},
		{"quay.io/calico/node" + digest, "quay.io/calico/node:v3.33.4", false},
	} {
		if got := sameRelease(c.a, c.b); got != c.want {
			t.Errorf("sameRelease(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
