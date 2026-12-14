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

package orchestrator

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/vmmanager"
)

func TestRejectedCreatesFailFast(t *testing.T) {
	h := newHarness(t, 2)
	h.cfg.Deadline = virtualDeadline(180 * time.Minute)
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		return 0, &cloud.CreateError{Codes: []string{"REQUEST_REJECTED"}, Err: errors.New("image family not found")}
	}
	start := time.Now()
	recs := h.run(fvJobs(2))
	for _, r := range recs {
		if r.Outcome != job.OutcomeNotRun || !strings.Contains(r.Reason, "image family not found") {
			t.Errorf("job %s: %s (%s), want not-run with the rejection", r.ID, r.Outcome, r.Reason)
		}
	}
	// The deadline is 180 ms of real time away; a rejection must not wait for it.
	if time.Since(start) > 100*time.Millisecond {
		t.Errorf("took %v: rejected creates were retried", time.Since(start))
	}
}

func TestRejectionInOneStepDoesNotStopTheOthers(t *testing.T) {
	h := newHarness(t, 1)
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		if req.Model == cloud.Spot {
			return 0, &cloud.CreateError{Codes: []string{"REQUEST_REJECTED"}, Err: errors.New("no spot here")}
		}
		return len(req.Names), nil
	}
	for _, r := range h.run(fvJobs(1)) {
		if r.Outcome != job.OutcomePass {
			t.Errorf("job %s: %s", r.ID, r.Outcome)
		}
	}
}

func TestNewNamesSkipAnEarlierAttemptsVMs(t *testing.T) {
	h := newHarness(t, 1)
	h.cloud.VMs["fv-1-12"] = cloud.VM{Name: "fv-1-12", ID: 99}
	h.run(fvJobs(1))
	for _, vm := range h.cloud.CreatedVMs() {
		if vm.Name == "fv-1-1" || vm.Name == "fv-1-12" {
			t.Errorf("created %s, a name the earlier attempt's VMs may still hold", vm.Name)
		}
	}
}

func TestRejectedTypedCreateLeavesThePoolAlone(t *testing.T) {
	h := newHarness(t, 1)
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		if req.Type == "c4d-standard-4" {
			return 0, &cloud.CreateError{Codes: []string{"INVALID_FIELD_VALUE"}, Err: errors.New("bad type")}
		}
		return len(req.Names), nil
	}
	jobs := append([]job.Job{{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55, MachineTypes: []string{"c4d-standard-4"}}}, fvJobs(2)...)
	for _, r := range h.run(jobs) {
		if r.Outcome != job.OutcomePass {
			t.Errorf("job %s: %s (%s)", r.ID, r.Outcome, r.Reason)
		}
	}
}

func TestTimeoutWithPassingPartialReportStillFails(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(cloud.VM, job.Run) testfakes.Job { return testfakes.Job{Hang: true, Report: true} }
	jobs := fvJobs(1)
	jobs[0].TimeoutMinutes = 1
	recs := byID(h.run(jobs))
	if recs["1"].Outcome != job.OutcomeTimeout {
		t.Fatalf("job 1: %s", recs["1"].Outcome)
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "1", "report", "vm-runner_timeout_001.xml")) {
		t.Error("no failing JUnit beside the partial, passing report")
	}
}

func TestVMCreatedForAJobGoesToIt(t *testing.T) {
	h := newHarness(t, 1)
	// Batch 1 is lost twice, so needs on demand, while 2 and 3 are queued.
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Job.ID == "1" && run.Attempt < 3 {
			return testfakes.Job{Vanish: true}
		}
		return testfakes.PassJob()
	}
	recs := byID(h.run(fvJobs(3)))
	if r := recs["1"]; r.Outcome != job.OutcomePass || r.Attempts[2].Model != cloud.Standard {
		t.Errorf("job 1: %s, last on %s", r.Outcome, r.Attempts[len(r.Attempts)-1].Model)
	}
	for _, r := range recs {
		if r.ID != "1" && r.Outcome != job.OutcomePass {
			t.Errorf("job %s: %s", r.ID, r.Outcome)
		}
	}
}

func TestUnfetchedOutputsKeepTheExitCode(t *testing.T) {
	h := newHarness(t, 1)
	var out testfakes.Buffer
	h.cfg.Out = &out
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		j := testfakes.PassJob()
		j.FetchFail = true
		if run.Job.ID == "1" {
			j.RC = 2
		}
		return j
	}
	recs := byID(h.run(fvJobs(2)))
	if r := recs["1"]; r.Outcome != job.OutcomeFail || len(r.Attempts) != 1 {
		t.Errorf("job 1: %s after %d attempts, want one fail from rc", r.Outcome, len(r.Attempts))
	}
	if r := recs["2"]; r.Outcome != job.OutcomePass || len(r.Attempts) != 1 {
		t.Errorf("job 2: %s after %d attempts, want one pass from rc", r.Outcome, len(r.Attempts))
	}
	if !exists(filepath.Join(h.cfg.Artifacts, "2", "report", "vm-runner_unfetched_002.xml")) {
		t.Error("no JUnit for the unfetched pass")
	}
	// A pass's JUnit carries no message, so the step log is the only place
	// the cause shows.
	if !strings.Contains(out.String(), "Job 2 exited 0; its reports could not be fetched: "+testfakes.ErrSSHRefused.Error()) {
		t.Errorf("the fetch error isn't logged:\n%s", out.String())
	}
}

func TestJobKilledByPreemptionShutdownIsRequeued(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Attempt == 1 {
			return testfakes.Job{Shutdown: true, Hang: true}
		}
		return testfakes.PassJob()
	}
	recs := byID(h.run(fvJobs(1)))
	r := recs["1"]
	if r.Outcome != job.OutcomePass || len(r.Attempts) != 2 || r.Attempts[0].Outcome != job.OutcomePreempted {
		t.Errorf("job 1: %s after %d attempts, want preempted then pass", r.Outcome, len(r.Attempts))
	}
}

// A rejection after the pool has had VMs is no proof creates can't work: it
// backs off rather than ending the queued jobs.
func TestLateRejectedCreateIsRetried(t *testing.T) {
	h := newHarness(t, 1)
	var calls atomic.Int32
	h.cloud.Create = func(req cloud.CreateReq) (int, error) {
		// The second order: its spot step, then its on-demand one.
		if n := calls.Add(1); n == 2 || n == 3 {
			return 0, &cloud.CreateError{Codes: []string{"REQUEST_REJECTED"}, Err: errors.New("transient")}
		}
		return len(req.Names), nil
	}
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Job.ID == "1" {
			return testfakes.Job{Hang: true}
		}
		return testfakes.PassJob()
	}
	jobs := fvJobs(2)
	jobs[0].TimeoutMinutes = 1
	jobs[0].ReportPrefix = "felix_fv_"
	recs := byID(h.run(jobs))
	if !exists(filepath.Join(h.cfg.Artifacts, "1", "report", "felix_fv_vm-runner_timeout_001.xml")) {
		t.Error("the timeout's report doesn't carry the job's report prefix")
	}
	if r := recs["2"]; r.Outcome != job.OutcomePass {
		t.Errorf("job 2: %s (%s), want a pass on a VM created after the rejection", r.Outcome, r.Reason)
	}
}

func TestSpecialJobIsNotStarvedAtTheCap(t *testing.T) {
	h := newHarness(t, 2)
	// No headroom over the pool, which would hide the wait.
	h.cfg.TotalCap = 2
	var failed atomic.Bool
	h.hooks.SetupFail = func(vm cloud.VM) bool {
		return vm.Type == "c4d-standard-4" && failed.CompareAndSwap(false, true)
	}
	h.results.Plan = func(cloud.VM, job.Run) testfakes.Job {
		j := testfakes.PassJob()
		j.Polls = 100
		return j
	}
	ut := job.Job{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55, MachineTypes: []string{"c4d-standard-4"}}
	recs := byID(h.run(append([]job.Job{ut}, fvJobs(12)...)))
	utStart := recs["ut"].Attempts[0].Start
	later := 0
	for id, r := range recs {
		if id != "ut" && r.Attempts[0].Start.After(utStart) {
			later++
		}
	}
	if recs["ut"].Outcome != job.OutcomePass || later == 0 {
		t.Errorf("ut %s, started after every FV batch: it waited for the queue to drain", recs["ut"].Outcome)
	}
}

func TestSetupNobodyNeedsDoesNotHoldTheRunOpen(t *testing.T) {
	h := newHarness(t, 2)
	h.hooks.SetupHang = func(vm cloud.VM) bool { return vm.Name != "fv-1-1" }
	start := time.Now()
	for _, r := range h.run(fvJobs(2)) {
		if r.Outcome != job.OutcomePass {
			t.Errorf("job %s: %s", r.ID, r.Outcome)
		}
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v: waited on a setup after the last job", time.Since(start))
	}
}

func TestPreemptionListedLateIsStillAPreemption(t *testing.T) {
	h := newHarness(t, 1)
	h.cloud.PreemptLag = 1
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Attempt == 1 {
			return testfakes.Job{Shutdown: true, Hang: true}
		}
		return testfakes.PassJob()
	}
	r := byID(h.run(fvJobs(1)))["1"]
	if r.Outcome != job.OutcomePass || len(r.Attempts) != 2 || r.Attempts[0].Outcome != job.OutcomePreempted {
		t.Errorf("job 1: %s after %d attempts, want preempted then pass", r.Outcome, len(r.Attempts))
	}
}

func TestSetupThatAlwaysFailsGivesUp(t *testing.T) {
	h := newHarness(t, 2)
	h.cfg.Deadline = virtualDeadline(3 * time.Hour)
	h.hooks.SetupFail = func(cloud.VM) bool { return true }
	start := time.Now()
	for _, r := range h.run(fvJobs(3)) {
		// A broken setup script must not read as a capacity shortage.
		if r.Outcome != job.OutcomeNotRun || !strings.HasPrefix(r.Reason, job.ReasonSetupsFailed) {
			t.Errorf("job %s: %s (%s)", r.ID, r.Outcome, r.Reason)
		}
	}
	if h.hooks.Setups > vmmanager.SetupFailuresToGiveUp+2 {
		t.Errorf("%d setups: kept creating VMs", h.hooks.Setups)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func TestFirstWaveSetupOutageDoesNotGiveUp(t *testing.T) {
	h := newHarness(t, 8)
	var log testfakes.Buffer
	h.cfg.Out = &log
	var mu sync.Mutex
	failed := 0
	h.hooks.SetupFail = func(cloud.VM) bool {
		mu.Lock()
		defer mu.Unlock()
		failed++
		return failed <= 8
	}
	for _, r := range h.run(fvJobs(8)) {
		if r.Outcome != job.OutcomePass {
			t.Errorf("job %s: %s (%s)", r.ID, r.Outcome, r.Reason)
		}
	}
	if strings.Contains(log.String(), "setups all failed") {
		t.Error("one outage across a booting pool stopped all VM creation")
	}
}

func TestUnreachableZoneSkipsNames(t *testing.T) {
	h := newHarness(t, 1)
	h.cloud.ListErr = fmt.Errorf("%w: zones/us-central1-b", cloud.ErrPartialList)
	h.run(fvJobs(1))
	for _, vm := range h.cloud.Created {
		var n int
		if _, err := fmt.Sscanf(strings.TrimPrefix(vm.Name, "fv-1-"), "%d", &n); err != nil || n <= 1_000_000 {
			t.Errorf("created %s; may reuse an unseen VM's name", vm.Name)
		}
	}
}

// A failing exit isn't a signal, so only the lookup error earns the retry
// that finds the preemption.
func TestPreemptionCheckRetriesAPIErrors(t *testing.T) {
	h := newHarness(t, 1)
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		if run.Attempt == 1 {
			h.cloud.Mu.Lock()
			h.cloud.PreemptedAt[vm.ID] = time.Now()
			h.cloud.PreemptErrs = 1
			h.cloud.Mu.Unlock()
			return testfakes.Job{Polls: 2, RC: 1, Report: true}
		}
		return testfakes.PassJob()
	}
	r := byID(h.run(fvJobs(1)))["1"]
	if r.Outcome != job.OutcomePass || len(r.Attempts) != 2 || r.Attempts[0].Outcome != job.OutcomePreempted {
		t.Errorf("job 1: %s after %d attempts, want preempted then pass", r.Outcome, len(r.Attempts))
	}
}

func TestPreemptionCheckOutageIsBounded(t *testing.T) {
	h := newHarness(t, 1)
	var before int
	h.results.Plan = func(vm cloud.VM, run job.Run) testfakes.Job {
		h.cloud.Mu.Lock()
		defer h.cloud.Mu.Unlock()
		if run.Attempt == 1 {
			h.cloud.PreemptErrs = 1 << 20
			before = h.cloud.PreemptCalls
			return testfakes.Job{Shutdown: true, Hang: true}
		}
		h.cloud.PreemptErrs = 0
		return testfakes.PassJob()
	}
	h.run(fvJobs(1))
	// Each lookup waits a check interval, so nested retries stall the job for minutes.
	if n := h.cloud.PreemptCalls - before; n > 3 {
		t.Errorf("%d lookups for one lost VM during an outage; want at most 3", n)
	}
}

// At the cap, every VM a plain batch frees would go to the next plain batch
// unless the job at the head can give it up.
func TestStarvedHeadJobIsNotQueuedBehindPlainJobs(t *testing.T) {
	h := newHarness(t, 2)
	// No headroom over the pool, which would hide the wait.
	h.cfg.TotalCap = 2
	h.results.Plan = func(cloud.VM, job.Run) testfakes.Job {
		j := testfakes.PassJob()
		j.Polls = 100
		return j
	}
	ut := job.Job{ID: "ut", Command: []string{"make", "ut"}, TimeoutMinutes: 55, MachineTypes: []string{"c4d-standard-4"}}
	fv := fvJobs(12)
	jobs := append(append(fv[:2:2], ut), fv[2:]...)
	recs := byID(h.run(jobs))
	ut0 := recs["ut"]
	if ut0.Outcome != job.OutcomePass || len(ut0.Attempts) == 0 {
		t.Fatalf("ut %s after %d attempts, want pass", ut0.Outcome, len(ut0.Attempts))
	}
	later := 0
	for id, r := range recs {
		if id != "ut" && r.Attempts[0].Start.After(ut0.Attempts[0].Start) {
			later++
		}
	}
	if later == 0 {
		t.Error("ut started after every FV batch: it waited for the queue to drain")
	}
}
