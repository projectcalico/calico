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

package createvm

import (
	"strings"
	"testing"
	"time"

	"github.com/projectcalico/calico/toolchain/internal/scratchutils/gce"
)

func TestParseDiskGB(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"200GB", 200},
		{"200G", 200},
		{"200", 200},
		{" 200gb ", 200},
		{"1500GB", 1500},
	} {
		got, err := parseDiskGB(tc.in)
		if err != nil {
			t.Errorf("parseDiskGB(%q) errored: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseDiskGB(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestParseDiskGBRejectsGarbage(t *testing.T) {
	// A non-positive size parses fine but reaches the GCE API and fails there,
	// a long way from the env var that caused it.
	for _, in := range []string{"", "GB", "200GBx", "two hundred", "200TB", "0", "0GB", "-10GB", "-1"} {
		if _, err := parseDiskGB(in); err == nil {
			t.Errorf("parseDiskGB(%q) accepted garbage", in)
		}
	}
}

// The error must name the value the operator set, not the parser's leftovers --
// that is what makes a bad env var findable from a CI log.
func TestParseDiskGBErrorQuotesOriginalInput(t *testing.T) {
	_, err := parseDiskGB(" 200GBx ")
	if err == nil {
		t.Fatal("want an error")
	}
	if want := `" 200GBx "`; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not contain the original input %s", err, want)
	}
}

// A non-positive duration parses fine but makes instanceSpec omit Scheduling
// entirely, leaving the VM with no reclaim deadline -- the backstop deletevm
// assumes when it returns 0 on a failed cleanup.
func TestParseMaxRun(t *testing.T) {
	for _, in := range []string{"90m", "1h", "30s", "1h30m"} {
		d, err := parseMaxRun(in)
		if err != nil || d <= 0 {
			t.Errorf("parseMaxRun(%q) = %v, %v", in, d, err)
		}
	}
	for _, in := range []string{"0", "0s", "-5m", "-1h", "", "ninety minutes", "90"} {
		if d, err := parseMaxRun(in); err == nil {
			t.Errorf("parseMaxRun(%q) accepted it, returning %v", in, d)
		}
	}
	if _, err := parseMaxRun("-5m"); err == nil || !strings.Contains(err.Error(), `"-5m"`) {
		t.Errorf("error should quote the input: %v", err)
	}
}

// Families are per toolchain version, so any default goes stale at the next
// release, and a stale family either stops resolving or silently resolves to
// another Go line. Requiring one of the two is what makes that impossible.
func TestRequiresAnImageOrAFamily(t *testing.T) {
	t.Setenv("VM_NAME", "vm-1")
	t.Setenv("GOOGLE_VM_IMAGE", "")
	t.Setenv("GOOGLE_VM_IMAGE_FAMILY", "")

	err := run(t.Context())
	if err == nil {
		t.Fatal("want an error when neither is set")
	}
	for _, want := range []string{"GOOGLE_VM_IMAGE", "GOOGLE_VM_IMAGE_FAMILY"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %s: %v", want, err)
		}
	}
	// It must fail on config, not by reaching for credentials first.
	if strings.Contains(err.Error(), "compute SA") {
		t.Errorf("config should be validated before auth: %v", err)
	}
}

// Each failing zone costs its attempt plus the cleanup after it; budgeting only the
// attempt meant the last of four zones was never tried.
func TestOverallTimeoutLeavesEveryZoneAFullAttempt(t *testing.T) {
	for _, zones := range []int{1, 2, 3, 4, 8} {
		got := overallTimeout(zones)
		if min := time.Duration(zones) * gce.AttemptTimeout; got < min {
			t.Errorf("zones=%d: budget %v is under %v, so the last zone can be skipped", zones, got, min)
		}
	}
	// The default four zones, spelled out: two insert waits and two cleanup calls each.
	if got, want := overallTimeout(4), 4*(2*3*time.Minute+2*2*time.Minute); got < want {
		t.Errorf("four zones: %v < %v", got, want)
	}
}

// Unset is "leave it to GCE", which is the only right answer for a pd disk; a
// zero or garbage value would otherwise reach the API and fail far from its cause.
func TestParseOptionalCount(t *testing.T) {
	const name = "TEST_PROVISIONED"
	for _, tc := range []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"", 0, false},
		{"10000", 10000, false},
		{" 200 ", 200, false},
		{"0", 0, true},
		{"-5", 0, true},
		{"10k", 0, true},
	} {
		t.Setenv(name, tc.in)
		got, err := parseOptionalCount(name)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("parseOptionalCount(%q) = %d, %v; want %d, err=%v", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestParseLabelsLetsTheCallerOverrideDefaults(t *testing.T) {
	got, err := parseLabels("ci-provider=argoci, ci-workflow-id=calico-14503-pr-lqlkf,ci-project=calico,ci-cron=")
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"ci-runner":      "true",
		"ci-provider":    "argoci",
		"ci-workflow-id": "calico-14503-pr-lqlkf",
		"ci-project":     "calico",
		"ci-cron":        "",
	} {
		if v, ok := got[key]; !ok || v != want {
			t.Errorf("label %s = %q (present %v), want %q", key, v, ok, want)
		}
	}
}

func TestParseLabelsRejectsWhatGCEWould(t *testing.T) {
	for _, in := range []string{"noequals", "Ci-step=x", "ci-step=Node", "ci-step=a.b", "=x", "ci-step=" + strings.Repeat("a", 64)} {
		if _, err := parseLabels(in); err == nil {
			t.Errorf("parseLabels(%q) accepted a label GCE would refuse", in)
		}
	}
}

// Provisioned performance on a disk type that takes none would fail every attempt
// in turn at GCE, so it is refused up front.
func TestCheckDiskPerformance(t *testing.T) {
	for _, tc := range []struct {
		disk             string
		iops, throughput int64
		ok               bool
	}{
		{"pd-ssd", 0, 0, true},
		{"hyperdisk-balanced", 6000, 290, true},
		{"pd-extreme", 10000, 0, true},
		{"pd-ssd", 3000, 0, false},
		{"pd-balanced", 0, 200, false},
		{"pd-extreme", 0, 200, false},
	} {
		if err := checkDiskPerformance(tc.disk, tc.iops, tc.throughput); (err == nil) != tc.ok {
			t.Errorf("checkDiskPerformance(%s, %d, %d) = %v, want ok=%v", tc.disk, tc.iops, tc.throughput, err, tc.ok)
		}
	}
}

// The default labels are held to GCE's rules too: CI_WORKFLOW_LABEL is the caller's.
func TestParseLabelsChecksTheDefaults(t *testing.T) {
	t.Setenv("CI_WORKFLOW_LABEL", "Calico.Run")
	if _, err := parseLabels(""); err == nil {
		t.Error("an invalid CI_WORKFLOW_LABEL was accepted")
	}
}

func TestParseProvisioningModel(t *testing.T) {
	for _, tc := range []struct {
		in      string
		spot    bool
		wantErr bool
	}{
		{"SPOT", true, false},
		{"spot", true, false},
		{" STANDARD ", false, false},
		{"standard", false, false},
		{"", false, true},
		{"PREEMPTIBLE", false, true},
	} {
		spot, err := parseProvisioningModel(tc.in)
		if (err != nil) != tc.wantErr || spot != tc.spot {
			t.Errorf("parseProvisioningModel(%q) = %v, %v; want %v, error %v", tc.in, spot, err, tc.spot, tc.wantErr)
		}
	}
}

func TestIsRerun(t *testing.T) {
	for _, tc := range []struct {
		in      string
		rerun   bool
		wantErr bool
	}{
		{"", false, false},
		{"0", false, false},
		{"1", true, false},
		{" 2 ", true, false},
		{"-1", false, true},
		{"{{retries}}", false, true},
	} {
		rerun, err := isRerun(tc.in)
		if (err != nil) != tc.wantErr || rerun != tc.rerun {
			t.Errorf("isRerun(%q) = %v, %v; want %v, error %v", tc.in, rerun, err, tc.rerun, tc.wantErr)
		}
	}
}

// A spot run's rerun is created on demand, and labelled so billing sees it.
func TestSpotForARerun(t *testing.T) {
	labels := map[string]string{}
	if spotFor(true, true, labels) || labels["ci-provisioning"] != "standard" {
		t.Errorf("rerun: spot or unlabelled (labels %v)", labels)
	}
	labels = map[string]string{}
	if !spotFor(true, false, labels) || len(labels) != 0 {
		t.Errorf("first run: not spot, or labelled here (labels %v)", labels)
	}
	if spotFor(false, true, labels) || len(labels) != 0 {
		t.Errorf("on-demand step: spot, or labelled (labels %v)", labels)
	}
}
