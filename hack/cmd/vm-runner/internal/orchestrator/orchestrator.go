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

// Package orchestrator runs a lane's jobs: it queues them, matches them to the
// pool's idle VMs, runs attempts and decides on retries.
package orchestrator

import (
	"context"
	"errors"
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

// PoolConfig and WorkerConfig name the embedded settings apart; both packages
// call theirs Config.
type (
	PoolConfig   = vmmanager.Config
	WorkerConfig = worker.Config
)

// Config is one lane's pool and timing settings.
type Config struct {
	PoolConfig
	WorkerConfig
	Deadline  time.Time
	Artifacts string
	// SimulatePreempt lists job ids whose first attempt, on a spot VM, GCE is
	// asked to preempt.
	SimulatePreempt []string
	CollectMargin   time.Duration
	Out             io.Writer
	// Now is the lane's one clock; it replaces the embedded settings' clocks.
	// Tests run it faster than real time.
	Now func() time.Time
}

func (c *Config) setDefaults() {
	if c.Now == nil {
		c.Now = time.Now
	}
	c.PoolConfig.Now, c.WorkerConfig.Now = c.Now, c.Now
	c.PoolConfig.SetDefaults()
	c.WorkerConfig.SetDefaults()
	if c.CollectMargin == 0 {
		c.CollectMargin = 5 * time.Minute
	}
	if c.Out == nil {
		c.Out = os.Stdout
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
	// attemptCtx is what attempts run under; it ends as soon as the run
	// starts stopping.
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
	o.vms = vmmanager.New(cfg.PoolConfig, c, hooks, o.layout, o.loop, o.log)
	o.worker = worker.New(cfg.WorkerConfig, c, results, hooks, memo, o.layout, o.log)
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
	o.expireUnrunnableJobs()
	if o.stopping {
		o.vms.Step(nil, nil)
		return
	}
	demand, givenUp := o.matchJobsToVMs()
	o.vms.Step(demand, givenUp)
}

// finished is true once no job can still run and every VM and create has
// wound down.
func (o *Orchestrator) finished() bool {
	if !o.vms.Drained() {
		return false
	}
	for _, js := range o.jobs {
		if !js.done {
			return false
		}
	}
	return true
}

// matchJobsToVMs walks the queue in order: each job takes the idle VM that
// costs the jobs behind it least.  A job that can't be created for lack of
// room gives up an idle VM nobody behind it can use, to make the room; the
// first such job may give up one they could use, or at the cap every freed
// VM would go to the plain jobs behind it until the queue drains.
// It returns the unmatched jobs' needs, in queue order, and the VMs given up.
func (o *Orchestrator) matchJobsToVMs() (demand []vmmanager.Need, givenUp []string) {
	free := o.vms.IdleVMs()
	queue := slices.Clone(o.queue)
	needs := make([]vmmanager.Need, len(queue))
	for i, js := range queue {
		needs[i] = o.needOf(js)
	}
	headStarved := false
	for i, js := range queue {
		n, behind := needs[i], needs[i+1:]
		if j := bestVMFor(n, free, behind); j >= 0 {
			o.startAttempt(js, o.vms.Take(free[j].VM.Name))
			free = slices.Delete(free, j, j+1)
			continue
		}
		demand = append(demand, n)
		starved, onDemandVM := o.vms.ShortOfRoom(demand, givenUp)
		if !starved {
			continue
		}
		if j := vmToGiveUp(free, onDemandVM, behind, !headStarved); j >= 0 {
			givenUp = append(givenUp, free[j].VM.Name)
			free = slices.Delete(free, j, j+1)
		}
		headStarved = true
	}
	return demand, givenUp
}

// needOf drops a job's machine types once none can be had.
func (o *Orchestrator) needOf(js *jobState) vmmanager.Need {
	n := vmmanager.Need{OnDemand: js.needsOnDemand, Types: js.job.MachineTypes}
	if len(n.Types) > 0 && o.vms.TypesUnavailable(n) {
		n.Types = nil
	}
	return n
}

// bestVMFor picks the free VM that satisfies n and fits the fewest jobs
// behind, preferring one made for n, then spot; -1 if none satisfies n.
func bestVMFor(n vmmanager.Need, free []vmmanager.IdleVM, behind []vmmanager.Need) int {
	best, bestRank := -1, [3]int{}
	for i, f := range free {
		if !n.SatisfiedBy(f.VM) {
			continue
		}
		rank := [3]int{jobsFitting(f.VM, behind), boolRank(f.MadeFor.Key() != n.Key()), boolRank(f.VM.Model == cloud.Standard)}
		if best < 0 || slices.Compare(rank[:], bestRank[:]) < 0 {
			best, bestRank = i, rank
		}
	}
	return best
}

// vmToGiveUp picks the free VM whose loss costs the jobs behind least, on
// demand only if onDemandVM, else spot first, since on-demand VMs are capped
// and retries need them; -1 if none qualifies.  Unless mayCostBehind, only a
// VM no job behind fits qualifies: trading a ready VM for a cold boot gains
// nothing.
func vmToGiveUp(free []vmmanager.IdleVM, onDemandVM bool, behind []vmmanager.Need, mayCostBehind bool) int {
	best, bestRank := -1, [2]int{}
	for i, f := range free {
		isOD := f.VM.Model == cloud.Standard
		if onDemandVM && !isOD {
			continue
		}
		fits := jobsFitting(f.VM, behind)
		if fits > 0 && !mayCostBehind {
			continue
		}
		rank := [2]int{fits, boolRank(isOD)}
		if best < 0 || slices.Compare(rank[:], bestRank[:]) < 0 {
			best, bestRank = i, rank
		}
	}
	return best
}

func jobsFitting(vm cloud.VM, needs []vmmanager.Need) int {
	n := 0
	for _, need := range needs {
		if need.SatisfiedBy(vm) {
			n++
		}
	}
	return n
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (o *Orchestrator) startAttempt(js *jobState, l vmmanager.Lease) {
	a := o.dequeue(js)
	ctx := o.attemptCtx
	o.loop.Go(func() {
		defer l.Done()
		o.worker.Run(ctx, l.Context(), l.VM, a, func(r worker.Result) {
			o.loop.Post(func() {
				o.vms.Release(l, r.Retire)
				o.onAttemptDone(js, r.Attempt, r.Unrun)
			})
		})
	})
}

// dequeue takes a job off the queue for its next attempt.
func (o *Orchestrator) dequeue(js *jobState) worker.Assignment {
	o.queue = slices.DeleteFunc(o.queue, func(q *jobState) bool { return q == js })
	return worker.Assignment{
		Job:             js.job,
		Attempt:         len(js.attempts) + 1,
		Losses:          js.losses,
		SimulatePreempt: len(js.attempts) == 0 && slices.Contains(o.cfg.SimulatePreempt, js.job.ID),
	}
}

// onAttemptDone records an attempt.  unrun is an assignment the worker gave back
// unstarted.
func (o *Orchestrator) onAttemptDone(js *jobState, a job.Attempt, unrun bool) {
	if unrun {
		o.finishJob(js, job.OutcomeNotRun, "runner stopped")
		return
	}
	js.attempts = append(js.attempts, a)
	if !a.Outcome.IsLoss() {
		o.finishJob(js, a.Outcome, a.Reason)
		return
	}
	js.losses++
	if o.stopping {
		o.finishJob(js, job.OutcomeNotRun, "runner stopped")
		return
	}
	if len(js.attempts) >= maxAttempts {
		o.finishJob(js, job.OutcomeLost, fmt.Sprintf("lost its VM on all %d attempts", maxAttempts))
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
}

// finishJob records a job's final outcome and writes what consumers expect of
// it.
func (o *Orchestrator) finishJob(js *jobState, outcome job.Outcome, reason string) {
	js.done = true
	js.outcome = outcome
	js.reason = reason
	id := js.job.ID
	if err := o.layout.WriteOutcome(js.job, outcome, reason, o.jobElapsed(js)); err != nil {
		o.logf("WARNING: could not write a JUnit report for job %s: %v", id, err)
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

// fitsBeforeDeadline says whether js can still start and be collected before
// the deadline.
func (o *Orchestrator) fitsBeforeDeadline(js *jobState, now time.Time) bool {
	return o.cfg.Deadline.IsZero() || o.cfg.Deadline.Sub(now) >= js.job.Timeout()+o.cfg.CollectMargin
}

// expireUnrunnableJobs finishes the queued jobs that can't run: the run is
// stopping, no VM can ever be had, or they can no longer fit before the
// deadline.
func (o *Orchestrator) expireUnrunnableJobs() {
	now := o.cfg.Now()
	kept := o.queue[:0]
	for _, js := range o.queue {
		if o.stopping {
			o.finishJob(js, job.OutcomeNotRun, "runner stopped")
			continue
		}
		if err := o.vms.Rejected(); err != nil {
			prefix := job.ReasonRejected
			if _, ok := errors.AsType[*vmmanager.SetupsFailedError](err); ok {
				prefix = job.ReasonSetupsFailed
			}
			o.finishJob(js, job.OutcomeNotRun, prefix+err.Error())
			continue
		}
		if !o.fitsBeforeDeadline(js, now) {
			reason := "lane deadline"
			if o.vms.ShortOfCapacity() {
				reason = job.ReasonNoCapacity
			}
			o.finishJob(js, job.OutcomeNotRun, reason)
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
