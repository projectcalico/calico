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
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

func TestAllPassReusesVMs(t *testing.T) {
	h := newHarness(t, 2)
	recs := h.run(fvJobs(6))

	for _, r := range recs {
		if r.Outcome != job.OutcomePass || len(r.Attempts) != 1 {
			t.Errorf("job %s: %s after %d attempts, want one pass", r.ID, r.Outcome, len(r.Attempts))
		}
	}
	if n := len(h.cloud.CreatedVMs()); n != 2 {
		t.Errorf("created %d VMs for a pool of 2", n)
	}
	if h.hooks.Setups != 2 {
		t.Errorf("ran setup %d times, want once per VM", h.hooks.Setups)
	}
	if got := len(h.memo.Keys()); got != 6 {
		t.Errorf("memoised %d passes, want 6", got)
	}
	for _, id := range []string{"001", "006"} {
		if !exists(filepath.Join(h.cfg.Artifacts, "test-"+id+".log")) {
			t.Errorf("no test-%s.log", id)
		}
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "1", "report", "felix_fv.xml")) {
		t.Error("report not fetched into <artifacts>/1/report")
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "configure-vm-1.log")) {
		t.Error("no configure-vm-1.log")
	}
	if len(h.cloud.Listed) == 0 || h.cloud.Listed[0] != "fv-1" {
		t.Errorf("start-of-run sweep listed %v, want pool fv-1", h.cloud.Listed)
	}
}

func TestStaleVMsFromAnEarlierAttemptAreDeleted(t *testing.T) {
	h := newHarness(t, 1)
	h.cloud.VMs["fv-1-7"] = cloud.VM{Name: "fv-1-7", ID: 99}
	h.cloud.VMs["fv-10-1"] = cloud.VM{Name: "fv-10-1", ID: 98}
	h.cloud.VMs["fv-1-bpf-1"] = cloud.VM{Name: "fv-1-bpf-1", ID: 97}
	h.run(fvJobs(1))
	if h.cloud.Alive("fv-1-7") {
		t.Error("stale VM fv-1-7 not deleted")
	}
	if !h.cloud.Alive("fv-10-1") {
		t.Error("another lane's VM fv-10-1 was deleted")
	}
	if !h.cloud.Alive("fv-1-bpf-1") {
		t.Error("another lane's VM fv-1-bpf-1 was deleted")
	}
}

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

func (h *harness) runRecords(m map[string]job.Record) []job.Record {
	var out []job.Record
	for _, r := range m {
		out = append(out, r)
	}
	return out
}

func TestSecondLossMovesJobToOnDemand(t *testing.T) {
	h := newHarness(t, 2)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Job.ID == "1" && run.Attempt < 3 {
			return testfakes.Job{Preempt: true}
		}
		return testfakes.PassJob()
	}
	recs := byID(h.run(fvJobs(2)))

	r := recs["1"]
	if r.Outcome != job.OutcomePass || len(r.Attempts) != 3 {
		t.Fatalf("job 1: %s after %d attempts, want pass on attempt 3", r.Outcome, len(r.Attempts))
	}
	if m := r.Attempts[2].Model; m != cloud.Standard {
		t.Errorf("attempt 3 ran on %s, want on demand", m)
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "test-001-PREEMPTED-2.log")) {
		t.Error("no test-001-PREEMPTED-2.log")
	}
}

func TestThirdLossEndsLost(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Job.ID == "1" {
			return testfakes.Job{Vanish: true}
		}
		return testfakes.PassJob()
	}
	recs := byID(h.run(fvJobs(2)))

	r := recs["1"]
	if r.Outcome != job.OutcomeLost || len(r.Attempts) != 3 {
		t.Fatalf("job 1: %s after %d attempts, want lost after 3", r.Outcome, len(r.Attempts))
	}
	for i, a := range r.Attempts {
		if a.Outcome != job.OutcomeVMLost {
			t.Errorf("attempt %d: %s, want vm-lost", i+1, a.Outcome)
		}
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "1", "report", "vm-runner_lost_001.xml")) {
		t.Error("no synthetic JUnit for the lost job")
	}
	if recs["2"].Outcome != job.OutcomePass {
		t.Errorf("job 2: %s", recs["2"].Outcome)
	}
}

func TestFailedJobIsNotRetried(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		j := testfakes.PassJob()
		if run.Job.ID == "1" {
			j.RC, j.Log, j.Report = 1, "FAIL! -- 1 Failed\n", false
		}
		return j
	}
	recs := byID(h.run(fvJobs(2)))

	if r := recs["1"]; r.Outcome != job.OutcomeFail || len(r.Attempts) != 1 {
		t.Fatalf("job 1: %s after %d attempts, want one fail", r.Outcome, len(r.Attempts))
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "test-001-FAILED.log")) {
		t.Error("no test-001-FAILED.log")
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "1", "report", "vm-runner_fail_001.xml")) {
		t.Error("no synthetic JUnit for a failure without a report")
	}
	if _, ok := h.memo.Keys()["memo/batch-1"]; ok {
		t.Error("a failure was memoised")
	}
	// The VM survives a test failure.
	if n := len(h.cloud.CreatedVMs()); n != 1 {
		t.Errorf("created %d VMs, want the one reused", n)
	}
}

func TestTimedOutJobIsKilledAndItsVMRetired(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Job.ID == "1" {
			return testfakes.Job{Hang: true}
		}
		return testfakes.PassJob()
	}
	jobs := fvJobs(2)
	jobs[0].TimeoutMinutes = 1
	recs := byID(h.run(jobs))

	if r := recs["1"]; r.Outcome != job.OutcomeTimeout {
		t.Fatalf("job 1: %s, want timeout", r.Outcome)
	}
	if h.results.Kills == 0 {
		t.Error("the hung job was not killed")
	}
	if recs["2"].Outcome != job.OutcomePass {
		t.Errorf("job 2: %s", recs["2"].Outcome)
	}
	if n := len(h.cloud.CreatedVMs()); n != 2 {
		t.Errorf("created %d VMs, want a fresh one after the timeout", n)
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "vm-serial-001-1.log")) {
		t.Error("no serial console captured")
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "vm-snapshot-001-1.log")) {
		t.Error("no VM snapshot taken")
	}
}

func TestJobThatCannotFinishBeforeTheDeadlineIsNotRun(t *testing.T) {
	h := newHarness(t, 1)
	h.cfg.Deadline = virtualDeadline(20 * time.Minute)
	jobs := fvJobs(1)
	jobs = append(jobs, job.Job{ID: "2", Command: []string{"true"}, TimeoutMinutes: 10})
	recs := byID(h.run(jobs))

	if r := recs["1"]; r.Outcome != job.OutcomeNotRun || r.Reason != "lane deadline" {
		t.Errorf("job 1: %s (%s), want not-run (lane deadline)", r.Outcome, r.Reason)
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "1", "report", "vm-runner_not-run_001.xml")) {
		t.Error("no synthetic JUnit for the skipped job")
	}
	if recs["2"].Outcome != job.OutcomePass {
		t.Errorf("job 2 (fits): %s", recs["2"].Outcome)
	}
}

func TestSpotStockoutFallsBackToOnDemand(t *testing.T) {
	h := newHarness(t, 2)
	h.cfg.OnDemandCap = 2
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		if req.Model == cloud.Spot {
			return 0, &cloud.CreateError{Codes: []string{"ZONE_RESOURCE_POOL_EXHAUSTED"}, Capacity: true}
		}
		return len(req.Names), nil
	}
	recs := h.run(fvJobs(4))
	for _, r := range recs {
		if r.Outcome != job.OutcomePass || r.Attempts[0].Model != cloud.Standard {
			t.Errorf("job %s: %s on %s", r.ID, r.Outcome, r.Attempts[0].Model)
		}
	}
}

func TestPartialCreateKeepsWhatItGot(t *testing.T) {
	h := newHarness(t, 4)
	h.cfg.OnDemandCap = 1
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		if req.Model == cloud.Spot {
			return min(3, len(req.Names)), nil
		}
		return len(req.Names), nil
	}
	h.run(fvJobs(4))
	var spot, od int
	for _, vm := range h.cloud.CreatedVMs() {
		if vm.Model == cloud.Spot {
			spot++
		} else {
			od++
		}
	}
	if spot != 3 || od != 1 {
		t.Errorf("created %d spot and %d on-demand VMs, want 3 and 1", spot, od)
	}
	if req := h.cloud.Creates[0]; req.MinCount != 1 || len(req.Names) != 4 {
		t.Errorf("first create %+v, want 4 names with min count 1", req)
	}
}

func TestStandardModelCreatesNoSpot(t *testing.T) {
	h := newHarness(t, 2)
	h.cfg.Profile.Model = cloud.Standard
	h.run(fvJobs(3))
	for _, req := range h.cloud.Creates {
		if req.Model != cloud.Standard {
			t.Errorf("created %s VMs in STANDARD mode", req.Model)
		}
	}
}

func TestJobWithMachineTypesRunsOnThem(t *testing.T) {
	h := newHarness(t, 2)
	jobs := append([]job.Job{{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55, MachineTypes: []string{"c4d-standard-4"}}}, fvJobs(3)...)
	recs := byID(h.run(jobs))

	ut := recs["ut"]
	if ut.Outcome != job.OutcomePass || ut.Attempts[0].MachineType != "c4d-standard-4" {
		t.Errorf("ut: %s on %s, want pass on c4d-standard-4", ut.Outcome, ut.Attempts[0].MachineType)
	}
	for _, id := range []string{"1", "2", "3"} {
		if recs[id].Outcome != job.OutcomePass {
			t.Errorf("job %s: %s", id, recs[id].Outcome)
		}
	}
}

func TestJobWithUncreatableMachineTypesTakesAnyVM(t *testing.T) {
	h := newHarness(t, 1)
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		if req.Type == "c4d-standard-4" {
			return 0, &cloud.CreateError{Codes: []string{"ZONE_RESOURCE_POOL_EXHAUSTED"}, Capacity: true}
		}
		return len(req.Names), nil
	}
	jobs := []job.Job{{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55, MachineTypes: []string{"c4d-standard-4"}}}
	recs := byID(h.run(jobs))
	if ut := recs["ut"]; ut.Outcome != job.OutcomePass || ut.Attempts[0].MachineType == "c4d-standard-4" {
		t.Errorf("ut: %s on %s, want pass on another type", ut.Outcome, ut.Attempts[0].MachineType)
	}
}

func TestWedgedVMAfterPassTakesVerdictFromLog(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		return testfakes.Job{Wedge: true, Log: "ok  \tfelix/bpf\nDONE 812 tests, 3 skipped in 1020.4s\n"}
	}
	jobs := []job.Job{{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55, MemoKey: "memo/batch-ut", MemoLogVerdict: true}}
	recs := byID(h.run(jobs))

	if ut := recs["ut"]; ut.Outcome != job.OutcomePass || !strings.Contains(ut.Reason, "verdict from log") {
		t.Fatalf("ut: %s (%s), want pass from the log", ut.Outcome, ut.Reason)
	}
	paths := h.memo.Keys()["memo/batch-ut"]
	if len(paths) != 3 || !strings.HasSuffix(paths[2], "test-ut.log") {
		t.Errorf("memo payload %v, want report, source and the log", paths)
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "ut", "report", "vm-runner_log-verdict_ut.xml")) {
		t.Error("no log-verdict JUnit")
	}
}

// A kernel reports a hung task only minutes after it blocks, so the first
// capture of a wedged VM can predate the stacks that explain it.
func TestWedgedVMIsCapturedAgainLater(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		return testfakes.Job{Wedge: true, Log: "DONE 812 tests in 1020.4s\n"}
	}
	jobs := []job.Job{{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55}}
	recs := byID(h.run(jobs))

	if ut := recs["ut"]; ut.Outcome != job.OutcomePass {
		t.Fatalf("ut: %s (%s), want pass from the log", ut.Outcome, ut.Reason)
	}
	reads := h.cloud.SerialReads()
	if len(reads) != 2 {
		t.Fatalf("read the serial console %d times, want 2", len(reads))
	}
	// The VM stops answering at least one retry window before the first read.
	gap := reads[1].Sub(reads[0]) * testfakes.TimeScale
	if want := 4*time.Minute - 2*time.Minute; gap < want {
		t.Errorf("second read %v after the first, want at least %v", gap, want)
	}
	for _, f := range []string{"vm-serial-ut-1.log", "vm-serial-ut-1-late.log"} {
		if !exists(filepath.Join(h.cfg.Artifacts, f)) {
			t.Errorf("no %s", f)
		}
	}
}

// A VM that still answers when its job times out has nothing more to say.
func TestAnsweringVMIsCapturedOnce(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job { return testfakes.Job{Hang: true} }
	jobs := fvJobs(1)
	jobs[0].TimeoutMinutes = 1
	h.run(jobs)

	if n := len(h.cloud.SerialReads()); n != 1 {
		t.Errorf("read the serial console %d times, want 1", n)
	}
}

// A VM can wedge seconds after its job prints the summary line, before any
// later poll can read it.
func TestSummaryWrittenAsVMWedgesIsRead(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		return testfakes.Job{Log: "PASS felix/bpf/ut.TestSkipIngressRedirect (0.85s)\n",
			LateTail: "PASS felix/bpf/ut\nDONE 2399 tests, 1 skipped in 364.8s\n"}
	}
	jobs := []job.Job{{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55}}
	recs := byID(h.run(jobs))

	if ut := recs["ut"]; ut.Outcome != job.OutcomePass {
		t.Fatalf("ut: %s (%s), want pass from the log", ut.Outcome, ut.Reason)
	}
	log, _ := os.ReadFile(filepath.Join(h.cfg.Artifacts, "test-ut.log"))
	if !strings.Contains(string(log), "DONE 2399 tests") {
		t.Errorf("log lacks its tail:\n%s", log)
	}
}

// The stream outlives the decision to read the verdict from the log; its
// last output must not land after, or inside, the runner's verdict line.
func TestVerdictLineEndsTheLog(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		return testfakes.Job{Log: "PASS felix/a (0.1s)\n", LateTail: "DONE 2 tests in 1s\nPASS felix/b",
			AfterStop: " (0.2s)\nteardown\n"}
	}
	recs := byID(h.run([]job.Job{{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55}}))
	if ut := recs["ut"]; ut.Outcome != job.OutcomePass {
		t.Fatalf("ut: %s (%s), want pass from the log", ut.Outcome, ut.Reason)
	}
	log, _ := os.ReadFile(filepath.Join(h.cfg.Artifacts, "test-ut.log"))
	lines := strings.Split(strings.TrimSuffix(string(log), "\n"), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "RUNNER: Job ut: verdict pass") {
		t.Errorf("log does not end with the verdict line:\n%s", log)
	}
	if !strings.Contains(string(log), "PASS felix/b (0.2s)\nteardown\n") {
		t.Errorf("log lost the stream's last output:\n%s", log)
	}
}

// The verdict must count output the stream had in flight when it was cut.
func TestVerdictCountsTheStreamsLastOutput(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		return testfakes.Job{Log: "SUCCESS! -- 3 Passed\n", LateTail: "SUCCESS! -- 2 Passed\n", AfterStop: "FAIL! -- 1 Failed\n"}
	}
	recs := byID(h.run([]job.Job{{ID: "1", Command: []string{"make", "fv"}, TimeoutMinutes: 55, LogSummaries: 2}}))
	if r := recs["1"]; r.Outcome != job.OutcomeFail {
		t.Errorf("job 1: %s (%s), want the fail its log ends with", r.Outcome, r.Reason)
	}
}

func TestFailingStreamIsReportedOnceAndPollsCarryOn(t *testing.T) {
	h := newHarness(t, 1)
	var out testfakes.Buffer
	h.cfg.Out = &out
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		j := testfakes.PassJob()
		j.Polls, j.FollowErr = 5, true
		return j
	}
	recs := byID(h.run(fvJobs(1)))
	if recs["1"].Outcome != job.OutcomePass {
		t.Fatalf("job 1: %s (%s)", recs["1"].Outcome, recs["1"].Reason)
	}
	if n := strings.Count(out.String(), "log stream"); n != 1 {
		t.Errorf("stream failure reported %d times, want once:\n%s", n, out.String())
	}
	if h.results.Follows < 2 {
		t.Errorf("stream tried %d times, want a retry per poll", h.results.Follows)
	}
}

// A stream that recovers and later fails the same way is a new outage.
func TestStreamFailingAgainAfterRecoveringIsReported(t *testing.T) {
	h := newHarness(t, 1)
	var out testfakes.Buffer
	h.cfg.Out = &out
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		j := testfakes.PassJob()
		j.Polls, j.FollowErr, j.Recovers = 20, true, true
		return j
	}
	recs := byID(h.run(fvJobs(1)))
	if recs["1"].Outcome != job.OutcomePass {
		t.Fatalf("job 1: %s (%s)", recs["1"].Outcome, recs["1"].Reason)
	}
	if n := strings.Count(out.String(), "log stream"); n < 2 {
		t.Errorf("repeated outage reported %d times, want each one:\n%s", n, out.String())
	}
}

func TestFlappingStreamIsReportedOncePerError(t *testing.T) {
	h := newHarness(t, 1)
	var out testfakes.Buffer
	h.cfg.Out = &out
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		j := testfakes.PassJob()
		j.Polls, j.FollowErr, j.Flap = 20, true, true
		return j
	}
	recs := byID(h.run(fvJobs(1)))
	if recs["1"].Outcome != job.OutcomePass {
		t.Fatalf("job 1: %s (%s)", recs["1"].Outcome, recs["1"].Reason)
	}
	if n := strings.Count(out.String(), "log stream"); n != 2 {
		t.Errorf("two alternating stream errors reported %d times, want once each:\n%s", n, out.String())
	}
}

func TestLogPassWithoutMemoLogVerdictIsNotMemoised(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		return testfakes.Job{Wedge: true, Log: "SUCCESS! -- 3 Passed\n"}
	}
	recs := byID(h.run(fvJobs(1)))
	if recs["1"].Outcome != job.OutcomePass {
		t.Fatalf("job 1: %s", recs["1"].Outcome)
	}
	if len(h.memo.Keys()) != 0 {
		t.Error("an FV batch's log pass was memoised")
	}
}

func TestPreemptedAfterFinishingTakesVerdictFromLog(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		return testfakes.Job{Preempt: true, Log: "SUCCESS! -- 3 Passed | 0 Failed\n"}
	}
	recs := byID(h.run(fvJobs(1)))
	if r := recs["1"]; r.Outcome != job.OutcomePass || len(r.Attempts) != 1 {
		t.Errorf("job 1: %s after %d attempts, want pass from the log", r.Outcome, len(r.Attempts))
	}
}

func TestPreemptedFailingLogIsRequeued(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Attempt == 1 {
			// Preemption interrupts the tests, which then report failures.
			return testfakes.Job{Preempt: true, Log: "FAIL! -- 2 Passed | 1 Failed\n"}
		}
		return testfakes.PassJob()
	}
	recs := byID(h.run(fvJobs(1)))
	if r := recs["1"]; r.Outcome != job.OutcomePass || len(r.Attempts) != 2 {
		t.Errorf("job 1: %s after %d attempts, want a requeue then pass", r.Outcome, len(r.Attempts))
	}
}

func TestProcessGoneWithoutRCFails(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Job.ID == "1" {
			return testfakes.Job{Gone: true}
		}
		return testfakes.PassJob()
	}
	recs := byID(h.run(fvJobs(2)))
	if r := recs["1"]; r.Outcome != job.OutcomeFail || r.Reason != "exited without rc" || len(r.Attempts) != 1 {
		t.Errorf("job 1: %s (%s) after %d attempts", r.Outcome, r.Reason, len(r.Attempts))
	}
	if recs["2"].Outcome != job.OutcomePass {
		t.Errorf("job 2: %s", recs["2"].Outcome)
	}
}

func TestFailedSetupIsReplaced(t *testing.T) {
	h := newHarness(t, 1)
	h.hooks.SetupFail = func(vm cloud.VM) bool { return vm.Name == "fv-1-1" }
	recs := h.run(fvJobs(2))
	for _, r := range recs {
		if r.Outcome != job.OutcomePass {
			t.Errorf("job %s: %s", r.ID, r.Outcome)
		}
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "configure-vm-1.log")) {
		t.Error("failed setup's log missing")
	}
}

func TestFailedCleanRetiresTheVM(t *testing.T) {
	h := newHarness(t, 1)
	h.hooks.CleanFail = func(vm cloud.VM) bool { return vm.Name == "fv-1-1" }
	h.run(fvJobs(2))
	if n := len(h.cloud.CreatedVMs()); n != 2 {
		t.Errorf("created %d VMs, want a fresh one after the failed clean", n)
	}
}

func TestFailedJobsVMIsSnapshotted(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		j := testfakes.PassJob()
		if run.Job.ID == "1" {
			j.RC = 1
		}
		return j
	}
	h.run(fvJobs(2))
	if n := h.hooks.SnapshotCount(); n != 1 {
		t.Errorf("%d snapshots, want one, of the failed job's VM", n)
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "vm-snapshot-001-1.log")) {
		t.Error("no snapshot log for job 1")
	}
}

func TestJobThatDirtiesItsVMIsNotFollowedOnIt(t *testing.T) {
	h := newHarness(t, 1)
	jobs := fvJobs(2)
	jobs[0].DirtiesVM = true
	recs := byID(h.run(jobs))
	if n := len(h.cloud.CreatedVMs()); n != 2 {
		t.Errorf("created %d VMs, want a fresh one for the job after the dirtying one", n)
	}
	if a, b := recs["1"].Attempts[0].VM, recs["2"].Attempts[0].VM; a == b {
		t.Errorf("both jobs ran on %s", a)
	}
}

func TestNoCapacityEndsNotRunAtTheDeadline(t *testing.T) {
	h := newHarness(t, 2)
	h.cfg.Deadline = virtualDeadline(40 * time.Minute)
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		return 0, &cloud.CreateError{Codes: []string{"ZONE_RESOURCE_POOL_EXHAUSTED"}, Capacity: true}
	}
	recs := h.run(fvJobs(2))
	for _, r := range recs {
		if r.Outcome != job.OutcomeNotRun || r.Reason != "no capacity" {
			t.Errorf("job %s: %s (%s), want not-run (no capacity)", r.ID, r.Outcome, r.Reason)
		}
	}
	if len(h.cloud.Creates) < 4 {
		t.Errorf("only %d creates; the pool should keep retrying until the deadline", len(h.cloud.Creates))
	}
}

func TestSimulatePreemptHitsFirstSpotAttemptOnly(t *testing.T) {
	h := newHarness(t, 1)
	h.cfg.SimulatePreempt = []string{"1"}
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		j := testfakes.PassJob()
		j.Polls = 3
		return j
	}
	recs := byID(h.run(fvJobs(1)))
	r := recs["1"]
	if r.Outcome != job.OutcomePass || len(r.Attempts) != 2 || r.Attempts[0].Outcome != job.OutcomePreempted {
		t.Errorf("job 1: %s after %d attempts, want preempted then pass", r.Outcome, len(r.Attempts))
	}
	if len(h.cloud.Simulated) != 1 {
		t.Errorf("simulated %d preemptions, want 1", len(h.cloud.Simulated))
	}
}

func TestCancelEndsQueuedJobsNotRun(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job { return testfakes.Job{Hang: true} }
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	recs := byID(h.runCtx(ctx, fvJobs(3)))
	if r := recs["3"]; r.Outcome != job.OutcomeNotRun {
		t.Errorf("job 3: %s, want not-run", r.Outcome)
	}
	// A cancelled run isn't a test failure.
	if r := recs["1"]; r.Outcome != job.OutcomeNotRun {
		t.Errorf("job 1: %q, want not-run", r.Outcome)
	}
	if h.results.Kills == 0 {
		t.Error("the running job was not killed")
	}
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
