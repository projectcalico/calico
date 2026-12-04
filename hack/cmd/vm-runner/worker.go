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
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// worker is one VM's goroutine: setup once, then run jobs until retired.
func (r *Runner) worker(ctx context.Context, vm VM) {
	defer r.workers.Done()
	defer func() { r.events <- evWorkerExit{vm: vm.Name} }()

	setupLog := r.layout.setupLogPath(vm.Name)
	err := r.hooks.Setup(ctx, vm, setupLog)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		r.logf("VM %s (%s %s in %s): setup FAILED: %v; log in %s", vm.Name, vm.Model, vm.Type, vm.Zone, err, filepath.Base(setupLog))
	} else {
		r.logf("VM %s (%s %s in %s): ready.", vm.Name, vm.Model, vm.Type, vm.Zone)
	}
	r.events <- evSetup{vm: vm, ok: err == nil}
	if err != nil {
		return
	}

	for {
		reply := make(chan *assignment, 1)
		r.events <- evReady{vm: vm.Name, reply: reply}
		var a *assignment
		select {
		case a = <-reply:
		case <-ctx.Done():
			// The scheduler may have assigned a job as the context ended; it
			// waits for that job's result, so report it unrun.
			select {
			case a = <-reply:
			default:
			}
			if a != nil {
				r.events <- evJobDone{vm: vm.Name, job: a.job.ID, unrun: true}
			}
			return
		}
		if a == nil {
			return
		}
		ar, retire := r.runAttempt(ctx, vm, a)
		r.events <- evJobDone{vm: vm.Name, job: a.job.ID, attempt: ar.att, retire: retire}
		if retire {
			r.captureLateSerial(ctx, ar)
		}
		if retire || ctx.Err() != nil {
			return
		}
		_ = r.results.Forget(ctx, vm, JobRun{Job: a.job, Attempt: a.attempt})
		if ctx.Err() != nil {
			return
		}
		if err := r.hooks.Clean(ctx, vm, r.layout.cleanLogPath(vm.Name)); err != nil && ctx.Err() == nil {
			r.logf("VM %s: clean FAILED, retiring it: %v", vm.Name, err)
			return
		}
	}
}

// attemptRun carries one attempt's state through runAttempt's helpers.
type attemptRun struct {
	vm      VM
	a       *assignment
	run     JobRun
	att     Attempt
	logPath string
	// logMu guards offset, partial, following and streamErrs: the log
	// stream and the polls both advance them.
	logMu      sync.Mutex
	offset     int64
	following  bool
	streamErrs map[string]bool
	// partial is the unterminated last line of the log pulled so far.
	partial    []byte
	streamCtx  context.Context
	stopStream context.CancelFunc
	streams    sync.WaitGroup
	// fetchBy bounds fetches only once the runner is stopping, as CI kills
	// the step soon after; a finished job otherwise gets the full timeout.
	fetchBy time.Time
	prefix  string
	// lastOK is when the VM last answered a poll.
	lastOK time.Time
	// serialCaptured is set once the serial console has been saved.
	serialCaptured bool
}

// runAttempt runs one attempt and says whether its VM must be retired.
func (r *Runner) runAttempt(ctx context.Context, vm VM, a *assignment) (*attemptRun, bool) {
	ar := &attemptRun{
		vm:      vm,
		a:       a,
		run:     JobRun{Job: a.job, Attempt: a.attempt},
		att:     Attempt{VM: vm.Name, Region: vm.Region, Zone: vm.Zone, Model: vm.Model, MachineType: vm.Type, Start: r.now()},
		logPath: r.layout.logPath(a.job.ID),
		prefix:  fmt.Sprintf("[job=%s]", a.job.ID),
	}
	r.logf("%s attempt %d starting on %s (%s %s in %s).", ar.prefix, a.attempt, vm.Name, vm.Model, vm.Type, vm.Zone)
	_ = appendFile(ar.logPath, fmt.Appendf(nil, "RUNNER: attempt %d of job %s on VM %s (%s %s in %s)\n",
		a.attempt, a.job.ID, vm.Name, vm.Model, vm.Type, vm.Zone))
	// The outputs of a lost attempt are incomplete; only this attempt's count.
	_ = os.RemoveAll(r.layout.jobDir(a.job.ID))

	outcome, reason, retire := r.execute(ctx, ar)
	ar.att.Outcome, ar.att.Reason, ar.att.End = outcome, reason, r.now()
	if outcome.isLoss() {
		_ = os.RemoveAll(r.layout.jobDir(a.job.ID))
		if _, err := os.Stat(ar.logPath); err == nil {
			_ = os.Rename(ar.logPath, r.layout.lostLogPath(a.job.ID, a.losses+1))
		}
	}
	r.logf("%s attempt %d on %s: %s%s", ar.prefix, a.attempt, vm.Name, strings.ToUpper(string(outcome)),
		map[bool]string{true: " (" + reason + ")", false: ""}[reason != ""])
	return ar, retire || a.job.DirtiesVM
}

func (r *Runner) execute(ctx context.Context, ar *attemptRun) (Outcome, string, bool) {
	vm, run := ar.vm, ar.run
	if err := r.retry(ctx, func() error { return r.results.Start(ctx, vm, run) }); err != nil {
		if ctx.Err() != nil {
			return OutcomeNotRun, "runner stopped", true
		}
		if o, reason, decided := r.checkLoss(ctx, ar, false); decided {
			return o, reason, true
		}
		return OutcomeVMLost, "could not start the job: " + err.Error(), true
	}
	ar.streamCtx, ar.stopStream = context.WithCancel(ctx)
	defer ar.endStream()
	r.follow(ar)
	if ar.a.simulate {
		if vm.Model == Spot {
			r.logf("%s asking GCE to preempt spot VM %s.", ar.prefix, vm.Name)
			if err := r.cloud.SimulatePreemption(ctx, vm); err != nil {
				r.logf("%s could not ask GCE to preempt %s: %v", ar.prefix, vm.Name, err)
			}
		} else {
			r.logf("%s WARNING: not simulating a preemption: %s is on demand.", ar.prefix, vm.Name)
		}
	}

	deadline := ar.att.Start.Add(run.Job.Timeout())
	ar.lastOK = r.now()
	lossChecked := time.Time{}
	for {
		if !sleepCtx(ctx, r.cfg.PollInterval) {
			return r.stopped(ctx, ar)
		}
		st, err := r.results.Status(ctx, vm, run)
		if err == nil {
			ar.lastOK = r.now()
			if st.State == Running {
				r.follow(ar)
			}
			_ = r.pullLog(ctx, ar)
			// A spot VM shutting down for preemption kills the job first.
			if (st.State == Done && st.RC != 0) || st.State == Gone {
				signalled := st.State == Gone || st.RC == 143 || st.RC == 137
				if o, why, lost := r.spotLost(ctx, ar, signalled); lost {
					return o, why, true
				}
			}
			switch st.State {
			case Unstarted:
				return OutcomeVMLost, "the job never started", true
			case Done:
				// The poll's pull can miss the tail, which holds the summary.
				for try := 0; try < 3 && r.pullLog(ctx, ar) != nil; try++ {
					sleepCtx(ctx, time.Second)
				}
				return r.collect(ctx, ar, st.RC)
			case Gone:
				r.captureSerial(ctx, ar)
				return OutcomeFail, "exited without rc", true
			}
		} else if r.now().Sub(ar.lastOK) >= r.cfg.PollRetryWindow && r.now().Sub(lossChecked) >= r.cfg.PollRetryWindow {
			lossChecked = r.now()
			if o, reason, decided := r.checkLoss(ctx, ar, true); decided {
				return o, reason, true
			}
		}
		if r.now().After(deadline) {
			r.logf("%s timed out after %v on %s.", ar.prefix, run.Job.Timeout(), vm.Name)
			// Before the kill, while the hang is still there to see.
			r.snapshot(ctx, ar)
			r.stopJob(ctx, ar)
			r.awaitStopped(ctx, ar)
			r.captureSerial(ctx, ar)
			// Whatever reports exist show where it hung.
			_ = r.fetch(ctx, ar)
			return OutcomeTimeout, fmt.Sprintf("no result after %v", run.Job.Timeout()), true
		}
	}
}

// stopped winds an attempt down after the runner was cancelled. CI kills a
// cancelled step soon after, and VMs are deleted only once every worker is
// back, so it is kept short.
func (r *Runner) stopped(ctx context.Context, ar *attemptRun) (Outcome, string, bool) {
	end := stopDeadline(ctx)
	sctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), end)
	defer cancel()
	ar.fetchBy = end
	if st, err := r.results.Status(sctx, ar.vm, ar.run); err == nil && st.State == Done {
		_ = r.pullLog(sctx, ar)
		return r.collect(sctx, ar, st.RC)
	}
	_ = r.results.Kill(sctx, ar.vm, ar.run)
	r.awaitStopped(sctx, ar)
	_ = r.fetch(sctx, ar)
	return OutcomeNotRun, "runner stopped", true
}

// stopBudget fits inside Kubernetes' default 30 s termination grace period,
// leaving the rest for deleting the VMs.
const stopBudget = 15 * time.Second

type stopClockKey struct{}

type stopClock struct {
	root   context.Context
	budget time.Duration
	at     atomic.Pointer[time.Time]
}

// withStopClock makes ctx the runner's: once it is cancelled, the grace
// contexts under it all end budget after that moment, however late each is
// made.
func withStopClock(ctx context.Context, budget time.Duration) context.Context {
	c := &stopClock{root: ctx, budget: budget}
	context.AfterFunc(ctx, func() { c.stoppedAt() })
	return context.WithValue(ctx, stopClockKey{}, c)
}

func (c *stopClock) stoppedAt() time.Time {
	now := time.Now()
	c.at.CompareAndSwap(nil, &now)
	return *c.at.Load()
}

// stopDeadline is when work that outlives ctx's cancellation must end.  A
// worker's own cancellation, with the runner still going, gets a full budget.
func stopDeadline(ctx context.Context) time.Time {
	c, ok := ctx.Value(stopClockKey{}).(*stopClock)
	if !ok {
		return time.Now().Add(stopBudget)
	}
	if c.root.Err() != nil {
		return c.stoppedAt().Add(c.budget)
	}
	return time.Now().Add(c.budget)
}

// graceCtx outlives ctx's cancellation, but only until its stop deadline: VMs
// are deleted only once every worker is back.
func graceCtx(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	gctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(time.Until(stopDeadline(ctx)), cancel) })
	return gctx, func() { stop(); cancel() }
}

func (r *Runner) stopJob(ctx context.Context, ar *attemptRun) {
	kctx, cancel := graceCtx(ctx, 30*time.Second)
	defer cancel()
	_ = r.results.Kill(kctx, ar.vm, ar.run)
}

// awaitStopped gives a killed job's traps time to write its outputs.
func (r *Runner) awaitStopped(ctx context.Context, ar *attemptRun) {
	deadline := r.now().Add(r.cfg.PollRetryWindow)
	for r.now().Before(deadline) {
		st, err := r.results.Status(ctx, ar.vm, ar.run)
		if err == nil && st.State != Running {
			_ = r.pullLog(ctx, ar)
			return
		}
		if !sleepCtx(ctx, r.cfg.PollInterval) {
			return
		}
	}
}

// collect fetches a finished job's outputs and records the result.
func (r *Runner) collect(ctx context.Context, ar *attemptRun, rc int) (Outcome, string, bool) {
	outcome, reason := OutcomePass, ""
	if rc != 0 {
		outcome, reason = OutcomeFail, fmt.Sprintf("exit code %d", rc)
	}
	err := r.fetch(ctx, ar)
	if err != nil {
		err = r.fetch(ctx, ar)
	}
	if err != nil {
		// The rc is the result even when the VM is gone now; rerunning would
		// hide a real failure.
		id := ar.run.Job.ID
		_ = os.RemoveAll(r.layout.jobDir(id))
		msg := fmt.Sprintf("Job %s exited %d; its reports could not be fetched: %v", id, rc, err)
		r.logf("%s WARNING: %s", ar.prefix, msg)
		if werr := writeSyntheticJUnit(r.layout.reportDir(id), ar.run.Job, "unfetched", msg, rc != 0, r.now().Sub(ar.att.Start)); werr != nil {
			r.logf("%s WARNING: %v", ar.prefix, werr)
		}
		return outcome, strings.TrimPrefix(reason+"; outputs not fetched", "; "), true
	}
	if outcome == OutcomePass {
		r.remember(ctx, ar, false)
	} else if ctx.Err() == nil {
		r.snapshot(ctx, ar)
	}
	return outcome, reason, false
}

func (r *Runner) snapshot(ctx context.Context, ar *attemptRun) {
	if err := r.hooks.Snapshot(ctx, ar.vm, r.layout.snapshotLogPath(ar.run.Job.ID, ar.a.attempt)); err != nil {
		r.logf("%s could not snapshot %s: %v", ar.prefix, ar.vm.Name, err)
	}
}

// fetch outlives the runner's cancellation, within the stop budget: a
// finished job's reports are worth the wait.
func (r *Runner) fetch(ctx context.Context, ar *attemptRun) error {
	timeout := r.cfg.FetchTimeout
	if !ar.fetchBy.IsZero() {
		timeout = min(timeout, time.Until(ar.fetchBy))
	}
	fctx, cancel := graceCtx(ctx, timeout)
	defer cancel()
	return r.results.Fetch(fctx, ar.vm, ar.run, r.layout.jobDir(ar.run.Job.ID))
}

// checkLoss runs after the VM stopped answering: was it preempted, is it gone,
// or (with wedgeOK) is it wedged after its tests finished?  decided is false
// for a VM still RUNNING, so the caller carries on.
func (r *Runner) checkLoss(ctx context.Context, ar *attemptRun, wedgeOK bool) (Outcome, string, bool) {
	vm := ar.vm
	lost, why := false, ""
	if vm.Model == Spot {
		// On an API error the VM's state below still decides.
		at, preempted, err := r.preempted(ctx, ar)
		if err == nil && preempted {
			ar.att.PreemptedAt = &at
			lost, why = true, "preempted at "+at.UTC().Format(time.RFC3339)
		}
	}
	if !lost {
		state, err := r.cloud.Get(ctx, vm)
		if err == nil && state != StateRunning {
			lost, why = true, "VM "+strings.ToLower(string(state))
		}
	}
	if !lost && !wedgeOK {
		return "", "", false
	}
	log, _ := os.ReadFile(ar.logPath)
	verdict := logVerdict(log, ar.run.Job.LogSummaries)
	if verdict != "" {
		// Any verdict decides the attempt, so the stream can end; what it
		// had already delivered to the pipe counts.
		ar.endStream()
		log, _ = os.ReadFile(ar.logPath)
		verdict = logVerdict(log, ar.run.Job.LogSummaries)
	}
	// A lost VM's tests may have been interrupted, and an interrupted run
	// prints a failing summary; only a pass is trusted then.
	if verdict == OutcomePass || (verdict != "" && !lost) {
		return r.verdictFromLog(ctx, ar, verdict, lost, why)
	}
	if lost {
		if ar.att.PreemptedAt != nil {
			return OutcomePreempted, why, true
		}
		return OutcomeVMLost, why, true
	}
	return "", "", false
}

// verdictFromLog settles a job whose VM is lost or wedged but whose log shows
// the end-of-run summary.
func (r *Runner) verdictFromLog(ctx context.Context, ar *attemptRun, verdict Outcome, lost bool, why string) (Outcome, string, bool) {
	if !lost {
		why = "VM unreachable after the tests finished"
		r.captureSerial(ctx, ar)
	}
	id := ar.run.Job.ID
	msg := fmt.Sprintf("Job %s: verdict %s read from its log; its reports could not be fetched (%s).", id, verdict, why)
	_ = os.RemoveAll(r.layout.jobDir(id))
	if err := writeSyntheticJUnit(r.layout.reportDir(id), ar.run.Job, "log-verdict", msg, verdict != OutcomePass, r.now().Sub(ar.att.Start)); err != nil {
		r.logf("%s WARNING: %v", ar.prefix, err)
	}
	r.note(ar, "RUNNER: "+msg)
	// A lost VM's pass is used but not memoised: it can't be told from an
	// interrupted run's apart from the summary count.
	if verdict == OutcomePass && ar.run.Job.MemoLogVerdict && !lost {
		r.remember(ctx, ar, true)
	}
	return verdict, "verdict from log: " + why, true
}

// spotLost says whether a spot VM's job ended because the VM is going away.
// A job killed by a signal may be the first sign, before GCE lists the
// preemption, so that case is checked a few times. A failed lookup says
// nothing, so it earns the same few tries; the VM's state decides only
// once the lookups are used up, as a preempted VM is gone too.
func (r *Runner) spotLost(ctx context.Context, ar *attemptRun, signalled bool) (Outcome, string, bool) {
	if ar.vm.Model != Spot {
		return "", "", false
	}
	tries := 1
	if signalled {
		tries = r.cfg.PreemptCheckRetries
	}
	for i := 0; i < tries; i++ {
		if i > 0 && !sleepCtx(ctx, r.cfg.PreemptCheckInterval) {
			break
		}
		at, ok, err := r.cloud.Preempted(ctx, ar.vm, ar.vm.Created)
		if err == nil && ok {
			ar.att.PreemptedAt = &at
			return OutcomePreempted, "preempted at " + at.UTC().Format(time.RFC3339), true
		}
		if err != nil {
			r.logf("%s preemption check for %s failed: %v", ar.prefix, ar.vm.Name, err)
			tries = r.cfg.PreemptCheckRetries
			if i < tries-1 {
				continue
			}
		}
		if state, err := r.cloud.Get(ctx, ar.vm); err == nil && state != StateRunning {
			return OutcomeVMLost, "VM " + strings.ToLower(string(state)), true
		}
	}
	return "", "", false
}

// preempted asks GCE, retrying an API error.
func (r *Runner) preempted(ctx context.Context, ar *attemptRun) (time.Time, bool, error) {
	var err error
	for i := 0; i < r.cfg.PreemptCheckRetries; i++ {
		var at time.Time
		var ok bool
		at, ok, err = r.cloud.Preempted(ctx, ar.vm, ar.vm.Created)
		if err == nil {
			return at, ok, nil
		}
		if i == r.cfg.PreemptCheckRetries-1 || !sleepCtx(ctx, r.cfg.PreemptCheckInterval) {
			break
		}
	}
	r.logf("%s preemption check for %s failed: %v", ar.prefix, ar.vm.Name, err)
	return time.Time{}, false, err
}

func (r *Runner) pullLog(ctx context.Context, ar *attemptRun) error {
	ar.logMu.Lock()
	from := ar.offset
	ar.logMu.Unlock()
	data, err := r.results.Log(ctx, ar.vm, ar.run, from)
	if err != nil {
		return err
	}
	r.ingest(ar, from, data)
	return nil
}

// follow streams the log while the job runs: a VM can wedge seconds after
// its job prints the summary, before the next poll, and only an already-open
// session still delivers it. A poll restarts the stream if it has dropped.
func (r *Runner) follow(ar *attemptRun) {
	ctx := ar.streamCtx
	ar.logMu.Lock()
	if ar.following || ctx.Err() != nil {
		ar.logMu.Unlock()
		return
	}
	ar.following = true
	from := ar.offset
	ar.logMu.Unlock()
	ar.streams.Add(1)
	go func() {
		defer ar.streams.Done()
		err := r.results.Follow(ctx, ar.vm, ar.run, from, &logWriter{r: r, ar: ar, pos: from})
		ar.logMu.Lock()
		ar.following = false
		// Each error once per outage: a poll retries the stream every interval.
		if err == nil {
			ar.streamErrs = nil
		}
		report := err != nil && ctx.Err() == nil && !ar.streamErrs[err.Error()]
		if report {
			if ar.streamErrs == nil {
				ar.streamErrs = map[string]bool{}
			}
			ar.streamErrs[err.Error()] = true
		}
		ar.logMu.Unlock()
		if report {
			r.logf("%s log stream from %s failed, polls carry on: %v", ar.prefix, ar.vm.Name, err)
		}
	}()
}

// endStream returns once nothing more can arrive from the stream.
func (ar *attemptRun) endStream() {
	if ar.stopStream != nil {
		ar.stopStream()
		ar.streams.Wait()
	}
}

// note ends the log with a line of the runner's own; the stream is ended
// first, so it can't split the line or land after it.
func (r *Runner) note(ar *attemptRun, line string) {
	ar.endStream()
	ar.logMu.Lock()
	defer ar.logMu.Unlock()
	if len(ar.partial) > 0 {
		line = "\n" + line
	}
	_ = appendFile(ar.logPath, []byte(line+"\n"))
}

type logWriter struct {
	r   *Runner
	ar  *attemptRun
	pos int64
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.r.ingest(w.ar, w.pos, p)
	w.pos += int64(len(p))
	return len(p), nil
}

// ingest appends the part of data, read from offset from, that lies past
// the log's end: the stream's and the polls' reads overlap.
func (r *Runner) ingest(ar *attemptRun, from int64, data []byte) {
	ar.logMu.Lock()
	defer ar.logMu.Unlock()
	skip := ar.offset - from
	// A read from beyond the end leaves a gap; the next read fills it.
	if skip < 0 || skip >= int64(len(data)) {
		return
	}
	data = data[skip:]
	ar.offset += int64(len(data))
	_ = appendFile(ar.logPath, data)
	lines := bytes.Split(append(ar.partial, data...), []byte("\n"))
	ar.partial = append([]byte(nil), lines[len(lines)-1]...)
	for _, line := range lines[:len(lines)-1] {
		if isMonitored(string(line)) {
			r.logf("%s %s", ar.prefix, line)
		}
	}
}

func (r *Runner) captureSerial(ctx context.Context, ar *attemptRun) {
	sctx, cancel := graceCtx(ctx, time.Minute)
	defer cancel()
	out, err := r.cloud.SerialOutput(sctx, ar.vm)
	if err != nil {
		r.logf("%s could not capture the serial console of %s: %v", ar.prefix, ar.vm.Name, err)
		return
	}
	_ = os.WriteFile(r.layout.serialLogPath(ar.run.Job.ID, ar.a.attempt), out, 0o644)
	ar.serialCaptured = true
}

// captureLateSerial saves a retired VM's console again once the kernel has had
// time to report a hung task, which it does only minutes after the task
// blocks.  The job's verdict is already in; only the VM's delete waits.
func (r *Runner) captureLateSerial(ctx context.Context, ar *attemptRun) {
	if !ar.serialCaptured || r.now().Sub(ar.lastOK) < r.cfg.PollRetryWindow {
		return
	}
	at := ar.lastOK.Add(r.cfg.LateSerialAfter)
	for r.now().Before(at) {
		if !sleepCtx(ctx, r.cfg.PollInterval) {
			return
		}
	}
	sctx, cancel := graceCtx(ctx, time.Minute)
	defer cancel()
	out, err := r.cloud.SerialOutput(sctx, ar.vm)
	if err != nil {
		r.logf("%s could not capture the serial console of %s again: %v", ar.prefix, ar.vm.Name, err)
		return
	}
	_ = os.WriteFile(r.layout.lateSerialLogPath(ar.run.Job.ID, ar.a.attempt), out, 0o644)
}

// remember stores a passed job's reports under its memo key, in the layout
// the batch memo restores.  A failed store is only a warning.
func (r *Runner) remember(ctx context.Context, ar *attemptRun, fromLog bool) {
	job := ar.run.Job
	if job.MemoKey == "" || r.memo == nil || !hasReports(r.layout.reportDir(job.ID)) {
		return
	}
	paths := []string{filepath.Join(job.ID, "report")}
	src := fmt.Sprintf("%s@%s\n", os.Getenv("CI_WORKFLOW_NAME"), os.Getenv("CI_GIT_SHA"))
	if err := os.WriteFile(filepath.Join(r.layout.jobDir(job.ID), "batch-memo-source"), []byte(src), 0o644); err == nil {
		paths = append(paths, filepath.Join(job.ID, "batch-memo-source"))
	}
	if fromLog {
		logCopy := filepath.Join(job.ID, filepath.Base(ar.logPath))
		if data, err := os.ReadFile(ar.logPath); err == nil && os.WriteFile(filepath.Join(r.cfg.Artifacts, logCopy), data, 0o644) == nil {
			paths = append(paths, logCopy)
		}
	}
	if err := r.memo.Store(ctx, job.MemoKey, r.cfg.Artifacts, paths); err != nil {
		r.logf("%s WARNING: could not memoise the pass (not fatal): %v", ar.prefix, err)
	}
}

func (r *Runner) retry(ctx context.Context, f func() error) error {
	start := r.now()
	backoff := r.cfg.PollInterval
	for {
		err := f()
		if err == nil || ctx.Err() != nil || r.now().Sub(start) >= r.cfg.PollRetryWindow {
			return err
		}
		if !sleepCtx(ctx, backoff) {
			return ctx.Err()
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
