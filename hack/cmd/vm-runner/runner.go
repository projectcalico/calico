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
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/grace"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/loop"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/vmmanager"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/worker"
)

// maxAttempts bounds the attempts of a job that keeps losing its VM; the
// second loss moves it to on demand.
const (
	maxAttempts          = 3
	lossesBeforeOnDemand = 2
)

// Config is one lane's pool and timing settings.
type Config struct {
	Profile     cloud.Profile
	Regions     []string
	Prefix      string
	VMs         int
	OnDemandCap int
	TotalCap    int
	Deadline    time.Time
	Artifacts   string
	// SimulatePreempt lists job ids whose first attempt, on a spot VM, GCE is
	// asked to preempt.
	SimulatePreempt []string
	RunID           string
	LaneID          string
	// CapacityScores is the lane's recorded spot capacity scores, if any.
	CapacityScores string

	PollInterval    time.Duration
	PollRetryWindow time.Duration
	// LateSerialAfter is how long after a VM stops answering its console is
	// saved again; a hung task is reported 2-4 minutes after it blocks.
	LateSerialAfter      time.Duration
	CollectMargin        time.Duration
	CreateRetryInterval  time.Duration
	PreemptCheckRetries  int
	PreemptCheckInterval time.Duration
	FetchTimeout         time.Duration
	Out                  io.Writer
}

func (c *Config) setDefaults() {
	if c.PollInterval == 0 {
		c.PollInterval = 10 * time.Second
	}
	if c.PollRetryWindow == 0 {
		c.PollRetryWindow = 2 * time.Minute
	}
	if c.LateSerialAfter == 0 {
		c.LateSerialAfter = 4*time.Minute + 30*time.Second
	}
	if c.CollectMargin == 0 {
		c.CollectMargin = 5 * time.Minute
	}
	if c.CreateRetryInterval == 0 {
		c.CreateRetryInterval = 2 * time.Minute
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
	if c.Out == nil {
		c.Out = os.Stdout
	}
	if c.TotalCap == 0 {
		c.TotalCap = c.VMs
	}
	if c.OnDemandCap == 0 {
		c.OnDemandCap = c.TotalCap
	}
}

// Runner owns one lane's queue.  Only the loop goroutine touches the fields
// below the divider; attempts post their results to it.
type Runner struct {
	cfg    Config
	vms    *vmmanager.VMManager
	worker *worker.Worker
	layout job.Layout
	now    func() time.Time
	log    *log.Logger
	loop   *loop.Loop

	// Scheduler state.
	start    time.Time
	jobs     []*jobState
	queue    []*jobState
	stopping bool
}

type jobState struct {
	job           job.Job
	attempts      []job.Attempt
	losses        int
	needsOnDemand bool
	done          bool
	outcome       job.Outcome
	reason        string
	// req is the job's pending ask for a VM while it is queued.
	req *vmmanager.Request
}

func NewRunner(cfg Config, c cloud.Cloud, results worker.ResultSource, hooks Hooks, memo worker.Memo) *Runner {
	cfg.setDefaults()
	r := &Runner{
		cfg:    cfg,
		layout: job.Layout{Dir: cfg.Artifacts},
		now:    time.Now,
		log:    log.New(cfg.Out, "", 0),
		loop:   loop.New(),
	}
	now := func() time.Time { return r.now() }
	r.vms = vmmanager.New(vmmanager.Config{
		Profile: cfg.Profile, Regions: cfg.Regions, Prefix: cfg.Prefix, VMs: cfg.VMs,
		OnDemandCap: cfg.OnDemandCap, TotalCap: cfg.TotalCap, CreateRetryInterval: cfg.CreateRetryInterval, Now: now,
	}, c, hooks, r.layout, r.loop, r.log)
	r.worker = worker.New(worker.Config{
		PollInterval: cfg.PollInterval, PollRetryWindow: cfg.PollRetryWindow, LateSerialAfter: cfg.LateSerialAfter,
		PreemptCheckRetries: cfg.PreemptCheckRetries, PreemptCheckInterval: cfg.PreemptCheckInterval,
		FetchTimeout: cfg.FetchTimeout, Now: now,
	}, c, results, hooks, memo, r.layout, r.log)
	return r
}

func (r *Runner) logf(format string, args ...any) {
	r.log.Printf(format, args...)
}

// Run runs every job and returns their records.  It returns an error only
// when the runner itself fails before any job starts.
func (r *Runner) Run(ctx context.Context, jobs []job.Job) ([]job.Record, error) {
	ctx = grace.WithStopClock(ctx, grace.Budget)
	if err := os.MkdirAll(r.cfg.Artifacts, 0o755); err != nil {
		return nil, err
	}
	r.start = r.now()
	if err := r.vms.Start(ctx); err != nil {
		return nil, err
	}
	for _, j := range jobs {
		js := &jobState{job: j}
		r.jobs = append(r.jobs, js)
		r.queue = append(r.queue, js)
	}
	r.schedule(ctx)
	r.vms.Sweep()
	return r.records(), nil
}

func (r *Runner) schedule(ctx context.Context) {
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()
	for _, js := range r.queue {
		r.request(workerCtx, js, false)
	}
	step := func() {
		if ctx.Err() != nil && !r.stopping {
			r.logf("Runner stopping: %v", ctx.Err())
			r.stopping = true
			cancelWorkers()
			r.vms.Shutdown()
		}
		r.dispatch(workerCtx)
	}
	r.loop.Run(ctx, r.cfg.PollInterval, step, r.finished)
}

// finished is true once no job can still run and every VM and create has
// wound down.
func (r *Runner) finished() bool {
	if !r.vms.Idle() {
		return false
	}
	for _, js := range r.jobs {
		if !js.done {
			return false
		}
	}
	return true
}

// request asks for a VM for a queued job; first puts it ahead of the others.
func (r *Runner) request(ctx context.Context, js *jobState, first bool) {
	s := vmmanager.Spec{Key: js.job.ID, Types: js.job.MachineTypes, First: first}
	cb := func(l vmmanager.Lease) { r.assign(ctx, js, l) }
	if js.needsOnDemand {
		js.req = r.vms.GetOnDemandVM(s, cb)
	} else {
		js.req = r.vms.GetBestEffortVM(s, cb)
	}
}

func (r *Runner) assign(ctx context.Context, js *jobState, l vmmanager.Lease) {
	r.queue = slices.DeleteFunc(r.queue, func(q *jobState) bool { return q == js })
	js.req = nil
	a := worker.Assignment{
		Job:             js.job,
		Attempt:         len(js.attempts) + 1,
		Losses:          js.losses,
		SimulatePreempt: len(js.attempts) == 0 && slices.Contains(r.cfg.SimulatePreempt, js.job.ID),
	}
	idle := make(chan struct{})
	r.loop.Go(func() {
		defer close(idle)
		r.worker.Run(ctx, l.VM, a, func(res worker.Result) {
			r.loop.Post(func() {
				r.vms.Release(l, res.Retire, idle)
				r.onJobDone(ctx, js, res.Attempt, res.Unrun)
			})
		})
	})
}

// onJobDone records an attempt.  unrun is an assignment the worker gave back
// unstarted.
func (r *Runner) onJobDone(ctx context.Context, js *jobState, a job.Attempt, unrun bool) {
	if unrun {
		r.finish(js, job.OutcomeNotRun, "runner stopped")
		return
	}
	js.attempts = append(js.attempts, a)
	if !a.Outcome.IsLoss() {
		r.finish(js, a.Outcome, a.Reason)
		return
	}
	js.losses++
	if r.stopping {
		r.finish(js, job.OutcomeNotRun, "runner stopped")
		return
	}
	if len(js.attempts) >= maxAttempts {
		r.finish(js, job.OutcomeLost, fmt.Sprintf("lost its VM on all %d attempts", maxAttempts))
		return
	}
	if js.losses >= lossesBeforeOnDemand {
		js.needsOnDemand = true
	}
	r.logf("Job %s: attempt %d %s on %s (%s); requeued%s.", js.job.ID, len(js.attempts), a.Outcome, a.VM, a.Reason,
		map[bool]string{true: " for an on-demand VM", false: ""}[js.needsOnDemand])
	r.queue = append([]*jobState{js}, r.queue...)
	r.request(ctx, js, true)
}

// finish records a job's final outcome and writes what consumers expect of it.
func (r *Runner) finish(js *jobState, outcome job.Outcome, reason string) {
	if js.req != nil {
		js.req.Cancel()
		js.req = nil
	}
	js.done = true
	js.outcome = outcome
	js.reason = reason
	id := js.job.ID
	if outcome != job.OutcomePass {
		if _, err := os.Stat(r.layout.LogPath(id)); err == nil {
			_ = os.Rename(r.layout.LogPath(id), r.layout.FailedLogPath(id))
		}
		if !job.HasFailingReport(r.layout.ReportDir(id)) {
			msg := fmt.Sprintf("Job %s ended %s", id, outcome)
			if reason != "" {
				msg += ": " + reason
			}
			if err := job.WriteSyntheticJUnit(r.layout.ReportDir(id), js.job, string(outcome), msg, true, r.jobElapsed(js)); err != nil {
				r.logf("WARNING: could not write a JUnit report for job %s: %v", id, err)
			}
		}
	}
	r.logf("Job %s: %s%s", id, strings.ToUpper(string(outcome)), map[bool]string{true: " (" + reason + ")", false: ""}[reason != ""])
}

func (r *Runner) jobElapsed(js *jobState) time.Duration {
	var d time.Duration
	for _, a := range js.attempts {
		d += a.End.Sub(a.Start)
	}
	return d
}

// fits says whether js can still start and be collected before the deadline.
func (r *Runner) fits(js *jobState, now time.Time) bool {
	return r.cfg.Deadline.IsZero() || r.cfg.Deadline.Sub(now) >= js.job.Timeout()+r.cfg.CollectMargin
}

// dispatch runs after every posted closure, so a decision never waits for a
// tick.
func (r *Runner) dispatch(ctx context.Context) {
	now := r.now()

	// Jobs that can no longer fit before the deadline never will.
	kept := r.queue[:0]
	for _, js := range r.queue {
		if r.stopping {
			r.finish(js, job.OutcomeNotRun, "runner stopped")
			continue
		}
		if err := r.vms.Rejected(); err != nil {
			r.finish(js, job.OutcomeNotRun, job.ReasonRejected+err.Error())
			continue
		}
		if !r.fits(js, now) {
			reason := "lane deadline"
			if r.vms.ShortOfCapacity() {
				reason = job.ReasonNoCapacity
			}
			r.finish(js, job.OutcomeNotRun, reason)
			continue
		}
		kept = append(kept, js)
	}
	r.queue = kept

	r.vms.Step(ctx)
}

func (r *Runner) records() []job.Record {
	var recs []job.Record
	for _, js := range r.jobs {
		recs = append(recs, job.Record{ID: js.job.ID, Outcome: js.outcome, Reason: js.reason, Attempts: js.attempts})
	}
	return recs
}
