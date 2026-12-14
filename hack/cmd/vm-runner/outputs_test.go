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
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

func TestPreemptedJobIsRequeuedAndPasses(t *testing.T) {
	h := newHarness(t, 2)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Job.ID == "1" && run.Attempt == 1 {
			return testfakes.Job{Preempt: true, Log: "partial\n"}
		}
		return testfakes.PassJob()
	}
	recs := byID(h.run(fvJobs(3)))

	r := recs["1"]
	if r.Outcome != job.OutcomePass || len(r.Attempts) != 2 {
		t.Fatalf("job 1: %s after %d attempts, want pass on attempt 2", r.Outcome, len(r.Attempts))
	}
	if a := r.Attempts[0]; a.Outcome != job.OutcomePreempted || a.PreemptedAt == nil {
		t.Errorf("attempt 1: %s, preemptedAt %v; want preempted with a time", a.Outcome, a.PreemptedAt)
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "test-001-PREEMPTED.log")) {
		t.Error("no test-001-PREEMPTED.log")
	}
	lines := preemptLines("run", "lane", h.runRecords(recs))
	if len(lines) != 1 || !strings.Contains(lines[0], "batch=1 ") || !strings.HasSuffix(lines[0], "outcome=retried-pass") {
		t.Errorf("FV-PREEMPT lines %q", lines)
	}
}

// Log mining switches on the outcome values the spot-vms header documents.
func TestPreemptOutcomesAreDocumented(t *testing.T) {
	header, err := os.ReadFile("../../../.semaphore/vms/spot-vms")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(header)
	doc = doc[strings.Index(doc, "outcome=<")+len("outcome=<"):]
	doc = doc[:strings.Index(doc, ">")]
	documented := map[string]bool{}
	for _, v := range strings.Split(doc, "|") {
		documented[strings.Trim(v, " #\n")] = true
	}

	lost := job.Attempt{Outcome: job.OutcomePreempted}
	recs := []job.Record{
		{ID: "all-lost", Outcome: job.OutcomeLost, Attempts: []job.Attempt{lost, lost, lost}},
		{ID: "retried-pass", Outcome: job.OutcomePass, Attempts: []job.Attempt{lost, {Outcome: job.OutcomePass}}},
		{ID: "retried-fail", Outcome: job.OutcomeFail, Attempts: []job.Attempt{lost, {Outcome: job.OutcomeFail}}},
		{ID: "no-capacity", Outcome: job.OutcomeNotRun, Reason: job.ReasonNoCapacity, Attempts: []job.Attempt{lost}},
		{ID: "no-time", Outcome: job.OutcomeNotRun, Reason: "deadline", Attempts: []job.Attempt{lost}},
		{ID: "setup-failed", Outcome: job.OutcomeNotRun, Reason: job.ReasonSetupsFailed + "x", Attempts: []job.Attempt{lost}},
		{ID: "rejected", Outcome: job.OutcomeNotRun, Reason: job.ReasonRejected + "x", Attempts: []job.Attempt{lost}},
	}
	for _, l := range preemptLines("run", "lane", recs) {
		if o := l[strings.LastIndex(l, "outcome=")+len("outcome="):]; !documented[o] {
			t.Errorf("outcome %q isn't in the spot-vms vocabulary: %s", o, l)
		}
	}
}

func (h *harness) runRecords(m map[string]job.Record) []job.Record {
	var out []job.Record
	for _, r := range m {
		out = append(out, r)
	}
	return out
}

func TestOutputsFiles(t *testing.T) {
	h := newHarness(t, 1)
	recs := h.run(fvJobs(2))
	if err := writeOutputs(h.cfg, recs, time.Now(), time.Now(), os.Stdout); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"vm-runner.json", "fv-capacity.json"} {
		if !exists(filepath.Join(h.cfg.Artifacts, f)) {
			t.Errorf("no %s", f)
		}
	}
}

// A broken setup script must not read as a capacity shortage to log mining.
func TestSetupGiveUpIsNotNoCapacity(t *testing.T) {
	if o := notRunOutcome(job.ReasonSetupsFailed + "the first 6 VM setups all failed"); o != "setup-failed" {
		t.Errorf("outcome %q, want setup-failed", o)
	}
}

// Nor must a create GCE refused for a bad image or service account.
func TestRejectedCreateIsNotNoCapacity(t *testing.T) {
	if o := notRunOutcome(job.ReasonRejected + "invalid image"); o != "rejected" {
		t.Errorf("outcome %q, want rejected", o)
	}
}
