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

// Package orchestrator runs a lane's jobs: it queues them, asks for a VM for
// each, runs attempts and decides on retries.
package orchestrator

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
	// Now is the clock; tests run it faster than real time.
	Now func() time.Time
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
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.TotalCap == 0 {
		c.TotalCap = c.VMs
	}
	if c.OnDemandCap == 0 {
		c.OnDemandCap = c.TotalCap
	}
}

// Hooks are the profile's setup, clean and snapshot scripts.
type Hooks interface {
	vmmanager.Hooks
	worker.Snapshotter
}

// Orchestrator owns one lane's queue.  Only the loop goroutine touches its
// state; attempts post their results to it.
type Orchestrator struct {
	cfg    Config
	vms    *vmmanager.VMManager
	worker *worker.Worker
	layout job.Layout
	log    *log.Logger
	loop   *loop.Loop

	jobs     []*jobState
	queue    []*jobState
	stopping bool
	// attemptCtx is what attempts, setups and cleans run under; it ends as
	// soon as the run starts stopping.
	attemptCtx   context.Context
	stopAttempts context.CancelFunc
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

// New wires a lane's VM manager and worker to one loop; zero settings in cfg
// take their defaults.
func New(cfg Config, c cloud.Cloud, results worker.ResultSource, hooks Hooks, memo worker.Memo) *Orchestrator {
	cfg.setDefaults()
	o := &Orchestrator{
		cfg:    cfg,
		layout: job.Layout{Dir: cfg.Artifacts},
		log:    log.New(cfg.Out, "", 0),
		loop:   loop.New(),
	}
	o.vms = vmmanager.New(vmmanager.Config{
		Profile: cfg.Profile, Regions: cfg.Regions, Prefix: cfg.Prefix, VMs: cfg.VMs,
		OnDemandCap: cfg.OnDemandCap, TotalCap: cfg.TotalCap, CreateRetryInterval: cfg.CreateRetryInterval, Now: cfg.Now,
	}, c, hooks, o.layout, o.loop, o.log)
	o.worker = worker.New(worker.Config{
		PollInterval: cfg.PollInterval, PollRetryWindow: cfg.PollRetryWindow, LateSerialAfter: cfg.LateSerialAfter,
		PreemptCheckRetries: cfg.PreemptCheckRetries, PreemptCheckInterval: cfg.PreemptCheckInterval,
		FetchTimeout: cfg.FetchTimeout, Now: cfg.Now,
	}, c, results, hooks, memo, o.layout, o.log)
	return o
}

func (o *Orchestrator) logf(format string, args ...any) {
	o.log.Printf(format, args...)
}

// Run runs every job and returns their records.  It returns an error only
// when the runner itself fails before any job starts.
func (o *Orchestrator) Run(ctx context.Context, jobs []job.Job) ([]job.Record, error) {
	ctx = grace.WithStopClock(ctx, grace.Budget)
	if err := os.MkdirAll(o.cfg.Artifacts, 0o755); err != nil {
		return nil, err
	}
	if err := o.vms.Start(ctx); err != nil {
		return nil, err
	}
	o.attemptCtx, o.stopAttempts = context.WithCancel(ctx)
	defer o.stopAttempts()
	o.enqueue(jobs)
	o.loop.Run(ctx, o.cfg.PollInterval, func() { o.step(ctx) }, o.finished)
	o.vms.Sweep()
	return o.records(), nil
}

func (o *Orchestrator) enqueue(jobs []job.Job) {
	for _, j := range jobs {
		js := &jobState{job: j}
		o.jobs = append(o.jobs, js)
		o.queue = append(o.queue, js)
		o.request(js, false)
	}
}

// step runs after every posted closure, so a decision never waits for a
// tick.
func (o *Orchestrator) step(ctx context.Context) {
	if ctx.Err() != nil && !o.stopping {
		o.logf("Runner stopping: %v", ctx.Err())
		o.stopping = true
		o.stopAttempts()
		o.vms.Shutdown()
	}
	o.expire()
	o.vms.Step(o.attemptCtx)
}

// finished is true once no job can still run and every VM and create has
// wound down.
func (o *Orchestrator) finished() bool {
	if !o.vms.Idle() {
		return false
	}
	for _, js := range o.jobs {
		if !js.done {
			return false
		}
	}
	return true
}

// request asks for a VM for a queued job; first puts it ahead of the others.
func (o *Orchestrator) request(js *jobState, first bool) {
	s := vmmanager.Spec{Key: js.job.ID, Types: js.job.MachineTypes, First: first}
	cb := func(l vmmanager.Lease) { o.assign(js, l) }
	if js.needsOnDemand {
		js.req = o.vms.GetOnDemandVM(s, cb)
	} else {
		js.req = o.vms.GetBestEffortVM(s, cb)
	}
}

func (o *Orchestrator) assign(js *jobState, l vmmanager.Lease) {
	o.queue = slices.DeleteFunc(o.queue, func(q *jobState) bool { return q == js })
	js.req = nil
	a := worker.Assignment{
		Job:             js.job,
		Attempt:         len(js.attempts) + 1,
		Losses:          js.losses,
		SimulatePreempt: len(js.attempts) == 0 && slices.Contains(o.cfg.SimulatePreempt, js.job.ID),
	}
	ctx, idle := o.attemptCtx, make(chan struct{})
	o.loop.Go(func() {
		defer close(idle)
		var res worker.Result
		o.worker.Run(ctx, l.VM, a, func(r worker.Result) {
			res = r
			o.loop.Post(func() {
				o.vms.Release(l, r.Retire, idle)
				o.onAttemptDone(js, r.Attempt, r.Unrun)
			})
		})
		if !res.Retire && !res.Unrun {
			o.worker.Forget(l.Context(), l.VM, a)
		}
	})
}

// onAttemptDone records an attempt.  unrun is an assignment the worker gave back
// unstarted.
func (o *Orchestrator) onAttemptDone(js *jobState, a job.Attempt, unrun bool) {
	if unrun {
		o.finish(js, job.OutcomeNotRun, "runner stopped")
		return
	}
	js.attempts = append(js.attempts, a)
	if !a.Outcome.IsLoss() {
		o.finish(js, a.Outcome, a.Reason)
		return
	}
	js.losses++
	if o.stopping {
		o.finish(js, job.OutcomeNotRun, "runner stopped")
		return
	}
	if len(js.attempts) >= maxAttempts {
		o.finish(js, job.OutcomeLost, fmt.Sprintf("lost its VM on all %d attempts", maxAttempts))
		return
	}
	if js.losses >= lossesBeforeOnDemand {
		js.needsOnDemand = true
	}
	onDemand := ""
	if js.needsOnDemand {
		onDemand = " for an on-demand VM"
	}
	o.logf("Job %s: attempt %d %s on %s (%s); requeued%s.", js.job.ID, len(js.attempts), a.Outcome, a.VM, a.Reason, onDemand)
	o.queue = append([]*jobState{js}, o.queue...)
	o.request(js, true)
}

// finish records a job's final outcome and writes what consumers expect of it.
func (o *Orchestrator) finish(js *jobState, outcome job.Outcome, reason string) {
	if js.req != nil {
		js.req.Cancel()
		js.req = nil
	}
	js.done = true
	js.outcome = outcome
	js.reason = reason
	id := js.job.ID
	if outcome != job.OutcomePass {
		if _, err := os.Stat(o.layout.LogPath(id)); err == nil {
			_ = os.Rename(o.layout.LogPath(id), o.layout.FailedLogPath(id))
		}
		if !job.HasFailingReport(o.layout.ReportDir(id)) {
			msg := fmt.Sprintf("Job %s ended %s", id, outcome)
			if reason != "" {
				msg += ": " + reason
			}
			if err := job.WriteSyntheticJUnit(o.layout.ReportDir(id), js.job, string(outcome), msg, true, o.jobElapsed(js)); err != nil {
				o.logf("WARNING: could not write a JUnit report for job %s: %v", id, err)
			}
		}
	}
	o.logf("Job %s: %s%s", id, strings.ToUpper(string(outcome)), job.Parenthesised(reason))
}

func (o *Orchestrator) jobElapsed(js *jobState) time.Duration {
	var d time.Duration
	for _, a := range js.attempts {
		d += a.End.Sub(a.Start)
	}
	return d
}

// fits says whether js can still start and be collected before the deadline.
func (o *Orchestrator) fits(js *jobState, now time.Time) bool {
	return o.cfg.Deadline.IsZero() || o.cfg.Deadline.Sub(now) >= js.job.Timeout()+o.cfg.CollectMargin
}

// expire finishes the queued jobs that can't run: the run is stopping, no VM
// can ever be had, or they can no longer fit before the deadline.
func (o *Orchestrator) expire() {
	now := o.cfg.Now()
	kept := o.queue[:0]
	for _, js := range o.queue {
		if o.stopping {
			o.finish(js, job.OutcomeNotRun, "runner stopped")
			continue
		}
		if err := o.vms.Rejected(); err != nil {
			o.finish(js, job.OutcomeNotRun, job.ReasonRejected+err.Error())
			continue
		}
		if !o.fits(js, now) {
			reason := "lane deadline"
			if o.vms.ShortOfCapacity() {
				reason = job.ReasonNoCapacity
			}
			o.finish(js, job.OutcomeNotRun, reason)
			continue
		}
		kept = append(kept, js)
	}
	o.queue = kept
}

func (o *Orchestrator) records() []job.Record {
	var recs []job.Record
	for _, js := range o.jobs {
		recs = append(recs, job.Record{ID: js.job.ID, Outcome: js.outcome, Reason: js.reason, Attempts: js.attempts})
	}
	return recs
}
