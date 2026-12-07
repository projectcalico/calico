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

package worker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/grace"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
)

// Config is how a worker paces and bounds an attempt.
type Config struct {
	PollInterval    time.Duration
	PollRetryWindow time.Duration
	// LateSerialAfter is how long after a VM stops answering its console is
	// saved again; a hung task is reported 2-4 minutes after it blocks.
	LateSerialAfter      time.Duration
	PreemptCheckRetries  int
	PreemptCheckInterval time.Duration
	FetchTimeout         time.Duration
	MemoTimeout          time.Duration
	// Now is the clock; tests run it faster than real time.
	Now func() time.Time
}

// SetDefaults fills in the settings left zero.
func (c *Config) SetDefaults() {
	if c.PollInterval == 0 {
		c.PollInterval = 10 * time.Second
	}
	if c.PollRetryWindow == 0 {
		c.PollRetryWindow = 2 * time.Minute
	}
	if c.LateSerialAfter == 0 {
		c.LateSerialAfter = 4*time.Minute + 30*time.Second
	}
	if c.PreemptCheckRetries == 0 {
		c.PreemptCheckRetries = 3
	}
	if c.PreemptCheckInterval == 0 {
		c.PreemptCheckInterval = 20 * time.Second
	}
	if c.FetchTimeout == 0 {
		c.FetchTimeout = 3 * time.Minute
	}
	if c.MemoTimeout == 0 {
		c.MemoTimeout = 2 * time.Minute
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// ResultSource starts a job attempt and reads its progress and results.
type ResultSource interface {
	Start(ctx context.Context, vm cloud.VM, run job.Run) error
	Status(ctx context.Context, vm cloud.VM, run job.Run) (job.Status, error)
	// Log returns the log from byte offset from onwards.
	Log(ctx context.Context, vm cloud.VM, run job.Run, from int64) ([]byte, error)
	// Follow writes the log from offset from to w as it grows, until ctx ends
	// or the connection drops. An open connection still delivers what a VM
	// wrote just before wedging, which no new connection can reach.
	Follow(ctx context.Context, vm cloud.VM, run job.Run, from int64, w io.Writer) error
	// Fetch copies the job's outputs into dir.
	Fetch(ctx context.Context, vm cloud.VM, run job.Run, dir string) error
	Kill(ctx context.Context, vm cloud.VM, run job.Run) error
	// Forget removes the attempt's files from the VM.
	Forget(ctx context.Context, vm cloud.VM, run job.Run) error
}

// Snapshotter records a VM's state after its job failed or timed out.
type Snapshotter interface {
	Snapshot(ctx context.Context, vm cloud.VM, run job.Run, logPath string) error
}

// Memo stores a passed job's files so a later run can skip it.
type Memo interface {
	// Store saves paths, relative to dir, under key.
	Store(ctx context.Context, key, dir string, paths []string) error
}

// Assignment is one attempt of a job.
type Assignment struct {
	Job     job.Job
	Attempt int
	// Losses is how many earlier attempts lost their VM.
	Losses          int
	SimulatePreempt bool
}

// Result is an attempt's outcome.  Attempt.Outcome carries every outcome, a
// windDownAfterStop one included; Unrun means the attempt was handed back unstarted and
// is no attempt at all.
type Result struct {
	Attempt job.Attempt
	// Retire says the VM is in doubt and must not be reused.
	Retire bool
	Unrun  bool
}

// Worker runs attempts.  Its fields are read-only and per-attempt state lives
// in an attemptRun, so one Worker serves every attempt at once.
type Worker struct {
	cfg     Config
	cloud   cloud.Cloud
	results ResultSource
	snap    Snapshotter
	memo    Memo
	layout  job.Layout
	log     *log.Logger
}

// New makes the Worker that runs every attempt of a lane.
func New(cfg Config, c cloud.Cloud, r ResultSource, s Snapshotter, m Memo, layout job.Layout, log *log.Logger) *Worker {
	cfg.SetDefaults()
	return &Worker{cfg: cfg, cloud: c, results: r, snap: s, memo: m, layout: layout, log: log}
}

// Run is one attempt on vm.  It calls report exactly once, as soon as the
// outcome is known, then either saves diagnostics from a VM in doubt or clears
// the attempt off a VM that will be reused.  vmCtx ends when the VM is
// retired, so a VM that stopped answering after its job isn't kept alive by
// the clearing.
func (w *Worker) Run(ctx, vmCtx context.Context, vm cloud.VM, a Assignment, report func(Result)) {
	if ctx.Err() != nil {
		report(Result{Unrun: true})
		return
	}
	ar, retire := w.runAttempt(ctx, vm, a)
	report(Result{Attempt: ar.att, Retire: retire})
	if retire {
		w.captureLateSerial(ctx, ar)
		return
	}
	if vmCtx.Err() == nil {
		_ = w.results.Forget(vmCtx, vm, ar.run)
	}
}

func (w *Worker) now() time.Time {
	return w.cfg.Now()
}

func (w *Worker) logf(format string, args ...any) {
	w.log.Printf(format, args...)
}

// attemptRun carries one attempt's state through runAttempt's helpers.
type attemptRun struct {
	vm      cloud.VM
	a       Assignment
	run     job.Run
	att     job.Attempt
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
func (w *Worker) runAttempt(ctx context.Context, vm cloud.VM, a Assignment) (*attemptRun, bool) {
	ar := &attemptRun{
		vm:      vm,
		a:       a,
		run:     job.Run{Job: a.Job, Attempt: a.Attempt},
		att:     job.Attempt{VM: vm.Name, Region: vm.Region, Zone: vm.Zone, Model: vm.Model, MachineType: vm.Type, Start: w.now()},
		logPath: w.layout.LogPath(a.Job.ID),
		prefix:  fmt.Sprintf("[job=%s]", a.Job.ID),
	}
	w.logf("%s attempt %d starting on %s (%s %s in %s).", ar.prefix, a.Attempt, vm.Name, vm.Model, vm.Type, vm.Zone)
	_ = job.AppendFile(ar.logPath, fmt.Appendf(nil, "RUNNER: attempt %d of job %s on VM %s (%s %s in %s)\n",
		a.Attempt, a.Job.ID, vm.Name, vm.Model, vm.Type, vm.Zone))
	// The outputs of a lost attempt are incomplete; only this attempt's count.
	_ = os.RemoveAll(w.layout.JobDir(a.Job.ID))

	outcome, reason, retire := w.execute(ctx, ar)
	ar.att.Outcome, ar.att.Reason, ar.att.End = outcome, reason, w.now()
	if outcome.IsLoss() {
		_ = os.RemoveAll(w.layout.JobDir(a.Job.ID))
		if _, err := os.Stat(ar.logPath); err == nil {
			_ = os.Rename(ar.logPath, w.layout.LostLogPath(a.Job.ID, a.Losses+1))
		}
	}
	w.logf("%s attempt %d on %s: %s%s", ar.prefix, a.Attempt, vm.Name, strings.ToUpper(string(outcome)), job.Parenthesised(reason))
	return ar, retire || a.Job.DirtiesVM
}

func (w *Worker) execute(ctx context.Context, ar *attemptRun) (job.Outcome, string, bool) {
	vm, run := ar.vm, ar.run
	if err := w.retry(ctx, func() error { return w.results.Start(ctx, vm, run) }); err != nil {
		if ctx.Err() != nil {
			return job.OutcomeNotRun, "runner stopped", true
		}
		if o, reason, decided := w.checkLoss(ctx, ar, false); decided {
			return o, reason, true
		}
		return job.OutcomeVMLost, "could not start the job: " + err.Error(), true
	}
	ar.streamCtx, ar.stopStream = context.WithCancel(ctx)
	defer ar.endStream()
	w.streamLog(ar)
	if ar.a.SimulatePreempt {
		w.simulatePreempt(ctx, ar)
	}

	deadline := ar.att.Start.Add(run.Job.Timeout())
	ar.lastOK = w.now()
	lossChecked := time.Time{}
	for {
		if !grace.Sleep(ctx, w.cfg.PollInterval) {
			return w.windDownAfterStop(ctx, ar)
		}
		st, err := w.results.Status(ctx, vm, run)
		if err == nil {
			ar.lastOK = w.now()
			if st.State == job.Running {
				w.streamLog(ar)
			}
			_ = w.pullLog(ctx, ar)
			// A spot VM shutting down for preemption kills the job first.
			if (st.State == job.Done && st.RC != 0) || st.State == job.Gone {
				signalled := st.State == job.Gone || st.RC == 143 || st.RC == 137
				if o, why, lost := w.spotLost(ctx, ar, signalled); lost {
					return o, why, true
				}
			}
			switch st.State {
			case job.Unstarted:
				return job.OutcomeVMLost, "the job never started", true
			case job.Done:
				// The poll's pull can miss the tail, which holds the summary.
				for try := 0; try < 3 && w.pullLog(ctx, ar) != nil; try++ {
					grace.Sleep(ctx, time.Second)
				}
				return w.collectFinishedJob(ctx, ar, st.RC)
			case job.Gone:
				w.captureSerial(ctx, ar)
				return job.OutcomeFail, "exited without rc", true
			}
		} else if w.now().Sub(ar.lastOK) >= w.cfg.PollRetryWindow && w.now().Sub(lossChecked) >= w.cfg.PollRetryWindow {
			lossChecked = w.now()
			if o, reason, decided := w.checkLoss(ctx, ar, true); decided {
				return o, reason, true
			}
		}
		if w.now().After(deadline) {
			return w.timedOut(ctx, ar)
		}
	}
}

func (w *Worker) simulatePreempt(ctx context.Context, ar *attemptRun) {
	vm := ar.vm
	if vm.Model != cloud.Spot {
		w.logf("%s WARNING: not simulating a preemption: %s is on demand.", ar.prefix, vm.Name)
		return
	}
	w.logf("%s asking GCE to preempt spot VM %s.", ar.prefix, vm.Name)
	if err := w.cloud.SimulatePreemption(ctx, vm); err != nil {
		w.logf("%s could not ask GCE to preempt %s: %v", ar.prefix, vm.Name, err)
	}
}

func (w *Worker) timedOut(ctx context.Context, ar *attemptRun) (job.Outcome, string, bool) {
	timeout := ar.run.Job.Timeout()
	w.logf("%s timed out after %v on %s.", ar.prefix, timeout, ar.vm.Name)
	// Before the kill, while the hang is still there to see.
	w.snapshot(ctx, ar)
	w.stopJob(ctx, ar)
	w.awaitStopped(ctx, ar)
	w.captureSerial(ctx, ar)
	// Whatever reports exist show where it hung.
	_ = w.fetchOutputs(ctx, ar)
	return job.OutcomeTimeout, fmt.Sprintf("no result after %v", timeout), true
}

// windDownAfterStop winds an attempt down after the runner was cancelled. CI kills a
// cancelled step soon after, and the final sweep waits for every attempt, so
// it is kept short.
func (w *Worker) windDownAfterStop(ctx context.Context, ar *attemptRun) (job.Outcome, string, bool) {
	end := grace.Deadline(ctx)
	sctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), end)
	defer cancel()
	ar.fetchBy = end
	if st, err := w.results.Status(sctx, ar.vm, ar.run); err == nil && st.State == job.Done {
		_ = w.pullLog(sctx, ar)
		return w.collectFinishedJob(sctx, ar, st.RC)
	}
	_ = w.results.Kill(sctx, ar.vm, ar.run)
	w.awaitStopped(sctx, ar)
	_ = w.fetchOutputs(sctx, ar)
	return job.OutcomeNotRun, "runner stopped", true
}

func (w *Worker) stopJob(ctx context.Context, ar *attemptRun) {
	kctx, cancel := grace.Ctx(ctx, 30*time.Second)
	defer cancel()
	_ = w.results.Kill(kctx, ar.vm, ar.run)
}

// awaitStopped gives a killed job's traps time to write its outputs.
func (w *Worker) awaitStopped(ctx context.Context, ar *attemptRun) {
	deadline := w.now().Add(w.cfg.PollRetryWindow)
	for w.now().Before(deadline) {
		st, err := w.results.Status(ctx, ar.vm, ar.run)
		if err == nil && st.State != job.Running {
			_ = w.pullLog(ctx, ar)
			return
		}
		if !grace.Sleep(ctx, w.cfg.PollInterval) {
			return
		}
	}
}

// collectFinishedJob fetches a finished job's outputs and records the result.
func (w *Worker) collectFinishedJob(ctx context.Context, ar *attemptRun, rc int) (job.Outcome, string, bool) {
	outcome, reason := job.OutcomePass, ""
	if rc != 0 {
		outcome, reason = job.OutcomeFail, fmt.Sprintf("exit code %d", rc)
	}
	err := w.fetchOutputs(ctx, ar)
	if err != nil {
		err = w.fetchOutputs(ctx, ar)
	}
	if err != nil {
		// The rc is the result even when the VM is gone now; rerunning would
		// hide a real failure.
		id := ar.run.Job.ID
		_ = os.RemoveAll(w.layout.JobDir(id))
		msg := fmt.Sprintf("Job %s exited %d; its reports could not be fetched: %v", id, rc, err)
		w.logf("%s WARNING: %s", ar.prefix, msg)
		if werr := job.WriteSyntheticJUnit(w.layout.ReportDir(id), ar.run.Job, "unfetched", msg, rc != 0, w.now().Sub(ar.att.Start)); werr != nil {
			w.logf("%s WARNING: %v", ar.prefix, werr)
		}
		return outcome, strings.TrimPrefix(reason+"; outputs not fetched", "; "), true
	}
	if outcome == job.OutcomePass {
		w.remember(ctx, ar, false)
	} else if ctx.Err() == nil {
		w.snapshot(ctx, ar)
	}
	return outcome, reason, false
}

func (w *Worker) snapshot(ctx context.Context, ar *attemptRun) {
	if err := w.snap.Snapshot(ctx, ar.vm, ar.run, w.layout.SnapshotLogPath(ar.run.Job.ID, ar.a.Attempt)); err != nil {
		w.logf("%s could not snapshot %s: %v", ar.prefix, ar.vm.Name, err)
	}
}

// fetchOutputs outlives the runner's cancellation, within the stop budget: a
// finished job's reports are worth the wait.
func (w *Worker) fetchOutputs(ctx context.Context, ar *attemptRun) error {
	timeout := w.cfg.FetchTimeout
	if !ar.fetchBy.IsZero() {
		timeout = min(timeout, time.Until(ar.fetchBy))
	}
	fctx, cancel := grace.Ctx(ctx, timeout)
	defer cancel()
	return w.results.Fetch(fctx, ar.vm, ar.run, w.layout.JobDir(ar.run.Job.ID))
}

// checkLoss runs after the VM stopped answering: was it preempted, is it gone,
// or (with wedgeOK) is it wedged after its tests finished?  decided is false
// for a VM still RUNNING, so the caller carries on.
func (w *Worker) checkLoss(ctx context.Context, ar *attemptRun, wedgeOK bool) (job.Outcome, string, bool) {
	vm := ar.vm
	lost, why := false, ""
	if vm.Model == cloud.Spot {
		// On an API error the VM's state below still decides.
		at, preempted, err := w.preempted(ctx, ar)
		if err == nil && preempted {
			ar.att.PreemptedAt = &at
			lost, why = true, "preempted at "+at.UTC().Format(time.RFC3339)
		}
	}
	if !lost {
		state, err := w.cloud.Get(ctx, vm)
		if err == nil && state != cloud.StateRunning {
			lost, why = true, "VM "+strings.ToLower(string(state))
		}
	}
	if !lost && !wedgeOK {
		return "", "", false
	}
	log, _ := os.ReadFile(ar.logPath)
	verdict := job.LogVerdict(log, ar.run.Job.LogSummaries)
	if verdict != "" {
		// Any verdict decides the attempt, so the stream can end; what it
		// had already delivered to the pipe counts.
		ar.endStream()
		log, _ = os.ReadFile(ar.logPath)
		verdict = job.LogVerdict(log, ar.run.Job.LogSummaries)
	}
	// A lost VM's tests may have been interrupted, and an interrupted run
	// prints a failing summary; only a pass is trusted then.
	if verdict == job.OutcomePass || (verdict != "" && !lost) {
		return w.verdictFromLog(ctx, ar, verdict, lost, why)
	}
	if lost {
		if ar.att.PreemptedAt != nil {
			return job.OutcomePreempted, why, true
		}
		return job.OutcomeVMLost, why, true
	}
	return "", "", false
}

// verdictFromLog settles a job whose VM is lost or wedged but whose log shows
// the end-of-run summary.
func (w *Worker) verdictFromLog(ctx context.Context, ar *attemptRun, verdict job.Outcome, lost bool, why string) (job.Outcome, string, bool) {
	if !lost {
		why = "VM unreachable after the tests finished"
		w.captureSerial(ctx, ar)
	}
	id := ar.run.Job.ID
	msg := fmt.Sprintf("Job %s: verdict %s read from its log; its reports could not be fetched (%s).", id, verdict, why)
	_ = os.RemoveAll(w.layout.JobDir(id))
	if err := job.WriteSyntheticJUnit(w.layout.ReportDir(id), ar.run.Job, "log-verdict", msg, verdict != job.OutcomePass, w.now().Sub(ar.att.Start)); err != nil {
		w.logf("%s WARNING: %v", ar.prefix, err)
	}
	w.endLogWithNote(ar, "RUNNER: "+msg)
	// A lost VM's pass is used but not memoised: it can't be told from an
	// interrupted run's apart from the summary count.
	if verdict == job.OutcomePass && ar.run.Job.MemoLogVerdict && !lost {
		w.remember(ctx, ar, true)
	}
	return verdict, "verdict from log: " + why, true
}

// spotLost says whether a spot VM's job ended because the VM is going away.
// A job killed by a signal may be the first sign, before GCE lists the
// preemption, so that case is checked a few times. A failed lookup says
// nothing, so it earns the same few tries; the VM's state decides only
// once the lookups are used up, as a preempted VM is gone too.
func (w *Worker) spotLost(ctx context.Context, ar *attemptRun, signalled bool) (job.Outcome, string, bool) {
	if ar.vm.Model != cloud.Spot {
		return "", "", false
	}
	tries := 1
	if signalled {
		tries = w.cfg.PreemptCheckRetries
	}
	for i := 0; i < tries; i++ {
		if i > 0 && !grace.Sleep(ctx, w.cfg.PreemptCheckInterval) {
			break
		}
		at, ok, err := w.cloud.Preempted(ctx, ar.vm, ar.vm.Created)
		if err == nil && ok {
			ar.att.PreemptedAt = &at
			return job.OutcomePreempted, "preempted at " + at.UTC().Format(time.RFC3339), true
		}
		if err != nil {
			w.logf("%s preemption check for %s failed: %v", ar.prefix, ar.vm.Name, err)
			tries = w.cfg.PreemptCheckRetries
			if i < tries-1 {
				continue
			}
		}
		if state, err := w.cloud.Get(ctx, ar.vm); err == nil && state != cloud.StateRunning {
			return job.OutcomeVMLost, "VM " + strings.ToLower(string(state)), true
		}
	}
	return "", "", false
}

// preempted asks GCE, retrying an API error.
func (w *Worker) preempted(ctx context.Context, ar *attemptRun) (time.Time, bool, error) {
	var err error
	for i := 0; i < w.cfg.PreemptCheckRetries; i++ {
		var at time.Time
		var ok bool
		at, ok, err = w.cloud.Preempted(ctx, ar.vm, ar.vm.Created)
		if err == nil {
			return at, ok, nil
		}
		if i == w.cfg.PreemptCheckRetries-1 || !grace.Sleep(ctx, w.cfg.PreemptCheckInterval) {
			break
		}
	}
	w.logf("%s preemption check for %s failed: %v", ar.prefix, ar.vm.Name, err)
	return time.Time{}, false, err
}

func (w *Worker) pullLog(ctx context.Context, ar *attemptRun) error {
	ar.logMu.Lock()
	from := ar.offset
	ar.logMu.Unlock()
	data, err := w.results.Log(ctx, ar.vm, ar.run, from)
	if err != nil {
		return err
	}
	w.appendLogBytes(ar, from, data)
	return nil
}

// streamLog streams the log while the job runs: a VM can wedge seconds after
// its job prints the summary, before the next poll, and only an already-open
// session still delivers it. A poll restarts the stream if it has dropped.
func (w *Worker) streamLog(ar *attemptRun) {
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
		err := w.results.Follow(ctx, ar.vm, ar.run, from, &logWriter{w: w, ar: ar, pos: from})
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
			w.logf("%s log stream from %s failed, polls carry on: %v", ar.prefix, ar.vm.Name, err)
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

// endLogWithNote ends the log with a line of the runner's own; the stream is ended
// first, so it can't split the line or land after it.
func (w *Worker) endLogWithNote(ar *attemptRun, line string) {
	ar.endStream()
	ar.logMu.Lock()
	defer ar.logMu.Unlock()
	if len(ar.partial) > 0 {
		line = "\n" + line
	}
	_ = job.AppendFile(ar.logPath, []byte(line+"\n"))
}

type logWriter struct {
	w   *Worker
	ar  *attemptRun
	pos int64
}

func (l *logWriter) Write(p []byte) (int, error) {
	l.w.appendLogBytes(l.ar, l.pos, p)
	l.pos += int64(len(p))
	return len(p), nil
}

// appendLogBytes appends the part of data, read from offset from, that lies past
// the log's end: the stream's and the polls' reads overlap.
func (w *Worker) appendLogBytes(ar *attemptRun, from int64, data []byte) {
	ar.logMu.Lock()
	defer ar.logMu.Unlock()
	skip := ar.offset - from
	// A read from beyond the end leaves a gap; the next read fills it.
	if skip < 0 || skip >= int64(len(data)) {
		return
	}
	data = data[skip:]
	ar.offset += int64(len(data))
	_ = job.AppendFile(ar.logPath, data)
	lines := bytes.Split(append(ar.partial, data...), []byte("\n"))
	ar.partial = append([]byte(nil), lines[len(lines)-1]...)
	for _, line := range lines[:len(lines)-1] {
		if job.IsMonitored(string(line)) {
			w.logf("%s %s", ar.prefix, line)
		}
	}
}

func (w *Worker) captureSerial(ctx context.Context, ar *attemptRun) {
	sctx, cancel := grace.Ctx(ctx, time.Minute)
	defer cancel()
	out, err := w.cloud.SerialOutput(sctx, ar.vm)
	if err != nil {
		w.logf("%s could not capture the serial console of %s: %v", ar.prefix, ar.vm.Name, err)
		return
	}
	_ = os.WriteFile(w.layout.SerialLogPath(ar.run.Job.ID, ar.a.Attempt), out, 0o644)
	ar.serialCaptured = true
}

// captureLateSerial saves a retired VM's console again once the kernel has had
// time to report a hung task, which it does only minutes after the task
// blocks.  The job's verdict is already in, but the VM's delete and the
// lane's end both wait for this.
func (w *Worker) captureLateSerial(ctx context.Context, ar *attemptRun) {
	if !ar.serialCaptured || w.now().Sub(ar.lastOK) < w.cfg.PollRetryWindow {
		return
	}
	at := ar.lastOK.Add(w.cfg.LateSerialAfter)
	for w.now().Before(at) {
		if !grace.Sleep(ctx, w.cfg.PollInterval) {
			return
		}
	}
	sctx, cancel := grace.Ctx(ctx, time.Minute)
	defer cancel()
	out, err := w.cloud.SerialOutput(sctx, ar.vm)
	if err != nil {
		w.logf("%s could not capture the serial console of %s again: %v", ar.prefix, ar.vm.Name, err)
		return
	}
	_ = os.WriteFile(w.layout.LateSerialLogPath(ar.run.Job.ID, ar.a.Attempt), out, 0o644)
}

// remember stores a passed job's reports under its memo key, in the layout
// the batch memo restores.  A failed store is only a warning.
func (w *Worker) remember(ctx context.Context, ar *attemptRun, fromLog bool) {
	j := ar.run.Job
	if j.MemoKey == "" || w.memo == nil || !job.HasReports(w.layout.ReportDir(j.ID)) {
		return
	}
	paths := []string{filepath.Join(j.ID, "report")}
	src := fmt.Sprintf("%s@%s\n", envOr("CI_WORKFLOW_NAME", "unknown"), envOr("CI_GIT_SHA", "unknown"))
	if err := os.WriteFile(filepath.Join(w.layout.JobDir(j.ID), "batch-memo-source"), []byte(src), 0o644); err == nil {
		paths = append(paths, filepath.Join(j.ID, "batch-memo-source"))
	}
	if fromLog {
		logCopy := filepath.Join(j.ID, filepath.Base(ar.logPath))
		if data, err := os.ReadFile(ar.logPath); err == nil && os.WriteFile(filepath.Join(w.layout.Dir, logCopy), data, 0o644) == nil {
			paths = append(paths, logCopy)
		}
	}
	// A stalled store would hold a passed job's VM until the lane deadline.
	mctx, cancel := grace.Ctx(ctx, w.cfg.MemoTimeout)
	defer cancel()
	if err := w.memo.Store(mctx, j.MemoKey, w.layout.Dir, paths); err != nil {
		w.logf("%s WARNING: could not memoise the pass (not fatal): %v", ar.prefix, err)
	}
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func (w *Worker) retry(ctx context.Context, f func() error) error {
	start := w.now()
	backoff := w.cfg.PollInterval
	for {
		err := f()
		if err == nil || ctx.Err() != nil || w.now().Sub(start) >= w.cfg.PollRetryWindow {
			return err
		}
		if !grace.Sleep(ctx, backoff) {
			return ctx.Err()
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}
