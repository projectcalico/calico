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
	"strings"
	"testing"
	"time"

	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

func TestParseMetrics(t *testing.T) {
	text := `typha_connections_streaming{compression="zstd",syncer="felix"} 3
typha_connections_streaming{syncer="bgp"} 2
typha_connections_streaming_total 9
other 1`
	got := parseMetrics(text, streamingMetric)
	if len(got) != 2 || got[0].labels["compression"] != "zstd" || got[0].value != 3 || got[1].labels["syncer"] != "bgp" {
		t.Fatalf("parseMetrics = %+v", got)
	}
}

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// sample gives one Typha's streaming connections by codec at t0+sec.
func sample(sec int, src, image string, byCodec map[string]int) upgrade.Sample {
	var lines []string
	for codec, n := range byCodec {
		lines = append(lines, fmt.Sprintf(`typha_connections_streaming{compression=%q,syncer="felix"} %d`, codec, n))
	}
	return upgrade.Sample{At: t0.Add(time.Duration(sec) * time.Second), Source: src, Image: image, Status: 200, Lines: lines}
}

func TestCheckSkew(t *testing.T) {
	w := upgrade.Window{Start: t0.Add(30 * time.Second), End: t0.Add(150 * time.Second)}
	// Old Typha holds every Felix until it is replaced at 60s; the new one
	// then streams snappy to old Felixes and zstd to new ones.
	var good []upgrade.Sample
	for sec := 0; sec <= 230; sec += 10 {
		if sec < 60 {
			good = append(good, sample(sec, "old", "typha:old", map[string]int{"none": 4}))
			continue
		}
		snappy := max(0, 4-(sec-60)/20)
		good = append(good, sample(sec, "new", "typha:new", map[string]int{"snappy": snappy, "zstd": 4 - snappy}))
	}
	if p := checkSkew(good, w, "typha:old", 4); len(p) != 0 {
		t.Fatalf("healthy skew judged %v", p)
	}

	// The new Typha only ever sees new Felixes: old ones never reconnected.
	var stranded []upgrade.Sample
	for sec := 0; sec <= 230; sec += 10 {
		if sec < 60 {
			stranded = append(stranded, sample(sec, "old", "typha:old", map[string]int{"none": 4}))
			continue
		}
		stranded = append(stranded, sample(sec, "new", "typha:new", map[string]int{"zstd": min(4, (sec-60)/30)}))
	}
	p := checkSkew(stranded, w, "typha:old", 4)
	if len(p) != 2 || !strings.Contains(p[0], "skew not observed") || !strings.Contains(p[1], "stayed disconnected") {
		t.Fatalf("stranded Felixes judged %v", p)
	}

	// Other syncers' connections, snappy ones included, must not stand in
	// for the missing Felixes.
	for i := range stranded {
		stranded[i].Lines = append(stranded[i].Lines,
			`typha_connections_streaming{compression="snappy",syncer="bgp"} 4`,
			`typha_connections_streaming{compression="zstd",syncer="tunnel-ip-allocation"} 4`)
	}
	p = checkSkew(stranded, w, "typha:old", 4)
	if len(p) != 2 || !strings.Contains(p[0], "skew not observed") || !strings.Contains(p[1], "stayed disconnected") {
		t.Fatalf("stranded Felixes beside other syncers judged %v", p)
	}
}

func TestCheckSettledOnZstd(t *testing.T) {
	settled := t0
	if p := checkSettledOnZstd([]upgrade.Sample{sample(10, "a", "i", map[string]int{"zstd": 3, "snappy": 0})}, settled); len(p) != 0 {
		t.Fatalf("all zstd judged %v", p)
	}
	if p := checkSettledOnZstd([]upgrade.Sample{sample(10, "a", "i", map[string]int{"zstd": 3, "snappy": 1})}, settled); len(p) != 1 {
		t.Fatalf("a lingering snappy connection judged %v", p)
	}
	old := upgrade.Sample{At: t0.Add(10 * time.Second), Source: "a", Status: 200, Lines: []string{`typha_connections_streaming{syncer="felix"} 3`}}
	if p := checkSettledOnZstd([]upgrade.Sample{old}, settled); len(p) != 2 {
		t.Fatalf("a pre-upgrade Typha judged %v", p)
	}
}
