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

func TestParseMetrics(t *testing.T) {
	text := `ipam_allocations_in_use{ippool="default-ipv4",node="n1"} 3
ipam_allocations_in_use{ippool="default-ipv6"} 2
ipam_allocations_in_use_total 9
other 1`
	got := parseMetrics(text, "ipam_allocations_in_use")
	if len(got) != 2 || got[0].labels["node"] != "n1" || got[0].value != 3 || got[1].labels["ippool"] != "default-ipv6" {
		t.Fatalf("parseMetrics = %+v", got)
	}
}
