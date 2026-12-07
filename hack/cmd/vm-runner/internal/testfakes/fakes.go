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

package testfakes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
)

// fakeCloud is GCE in memory.  create decides each BulkCreate; by default
// every VM is created in zone <region>-a.
type Cloud struct {
	Mu          sync.Mutex
	VMs         map[string]cloud.VM
	PreemptedAt map[uint64]time.Time
	nextID      uint64
	Creates     []cloud.CreateReq
	Created     []cloud.VM
	Deleted     []string
	Listed      []string
	// serials is when each serial console was read, in real time.
	serials   []time.Time
	Simulated []string
	Create    func(req cloud.CreateReq) (n int, err error)
	// preemptLag is how many lookups miss a preemption before GCE lists it.
	PreemptLag int
	// preemptErrs is how many lookups fail before one succeeds.
	PreemptErrs  int
	PreemptCalls int
	ListErr      error
}

func NewCloud() *Cloud {
	return &Cloud{VMs: map[string]cloud.VM{}, PreemptedAt: map[uint64]time.Time{}}
}

func (c *Cloud) BulkCreate(_ context.Context, req cloud.CreateReq) ([]cloud.VM, error) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.Creates = append(c.Creates, req)
	n := len(req.Names)
	if c.Create != nil {
		var err error
		if n, err = c.Create(req); err != nil {
			return nil, err
		}
	}
	var out []cloud.VM
	for _, name := range req.Names[:n] {
		c.nextID++
		vm := cloud.VM{Name: name, Region: req.Region, Zone: req.Region + "-a", Model: req.Model, Type: req.Type,
			ID: c.nextID, IP: "10.0.0.1", Created: time.Now()}
		c.VMs[name] = vm
		c.Created = append(c.Created, vm)
		out = append(out, vm)
	}
	return out, nil
}

func (c *Cloud) Delete(_ context.Context, vms ...cloud.VM) error {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	for _, vm := range vms {
		delete(c.VMs, vm.Name)
		c.Deleted = append(c.Deleted, vm.Name)
	}
	return nil
}

func (c *Cloud) Get(_ context.Context, vm cloud.VM) (cloud.State, error) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	if got, ok := c.VMs[vm.Name]; ok && got.ID == vm.ID {
		return cloud.StateRunning, nil
	}
	return cloud.StateNotFound, nil
}

func (c *Cloud) ListPool(_ context.Context, prefix string) ([]cloud.VM, error) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.Listed = append(c.Listed, prefix)
	re := regexp.MustCompile("^" + regexp.QuoteMeta(prefix) + "-[0-9]+$")
	var out []cloud.VM
	for name, vm := range c.VMs {
		if re.MatchString(name) {
			out = append(out, vm)
		}
	}
	return out, c.ListErr
}

func (c *Cloud) SerialOutput(context.Context, cloud.VM) ([]byte, error) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.serials = append(c.serials, time.Now())
	return []byte("serial console\n"), nil
}

func (c *Cloud) SerialReads() []time.Time {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	return slices.Clone(c.serials)
}

func (c *Cloud) Preempted(_ context.Context, vm cloud.VM, since time.Time) (time.Time, bool, error) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.PreemptCalls++
	if c.PreemptErrs > 0 {
		c.PreemptErrs--
		return time.Time{}, false, errors.New("compute API unavailable")
	}
	at, ok := c.PreemptedAt[vm.ID]
	if ok && c.PreemptLag > 0 {
		c.PreemptLag--
		return time.Time{}, false, nil
	}
	return at, ok && !at.Before(since), nil
}

func (c *Cloud) SimulatePreemption(_ context.Context, vm cloud.VM) error {
	c.Mu.Lock()
	c.Simulated = append(c.Simulated, vm.Name)
	c.Mu.Unlock()
	c.Preempt(vm)
	return nil
}

// preempt does what GCE does to a preempted spot VM with action DELETE.
func (c *Cloud) Preempt(vm cloud.VM) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.PreemptedAt[vm.ID] = time.Now()
	delete(c.VMs, vm.Name)
}

// vanish deletes a VM without a preemption record.
func (c *Cloud) Vanish(vm cloud.VM) {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	delete(c.VMs, vm.Name)
}

func (c *Cloud) Alive(name string) bool {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	_, ok := c.VMs[name]
	return ok
}

func (c *Cloud) CreatedVMs() []cloud.VM {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	return append([]cloud.VM(nil), c.Created...)
}

// fakeJob scripts one attempt.
type Job struct {
	Polls  int // Status calls before it is done
	RC     int
	Log    string
	Report bool
	// hang never finishes; gone loses its process; wedge stops answering
	// with the VM still up; preempt and vanish lose the VM.
	Hang, Gone, Wedge, Preempt, Vanish bool
	StartErr, FetchFail                bool
	// shutdown is a preemption that kills the job before the VM goes.
	Shutdown bool
	// lateTail ends the log as the VM wedges: two polls answer, then no new
	// SSH connection does, so only an already-open stream sees it.
	LateTail string
	// afterStop is output still in the stream's pipe when it is cut.
	AfterStop string
	// followErr fails every stream, leaving the polls to read the log;
	// flap alternates two errors; recovers alternates an error and a clean end.
	FollowErr, Flap, Recovers bool
}

type Run struct {
	Plan    Job
	VM      cloud.VM
	Polls   int
	Follows int
	Killed  bool
}

type StartRec struct {
	VM      cloud.VM
	Job     string
	Attempt int
}

type Results struct {
	Mu      sync.Mutex
	cloud   *Cloud
	Plan    func(vm cloud.VM, run job.Run) Job
	Runs    map[string]*Run
	Starts  []StartRec
	Kills   int
	Follows int
	// ForgetHangs makes Forget wait for its context, as on a VM that stopped
	// answering after its job.
	ForgetHangs bool
}

func NewResults(c *Cloud, plan func(cloud.VM, job.Run) Job) *Results {
	if plan == nil {
		plan = func(cloud.VM, job.Run) Job { return PassJob() }
	}
	return &Results{cloud: c, Plan: plan, Runs: map[string]*Run{}}
}

func PassJob() Job {
	return Job{Polls: 2, Log: "Ran 3 of 3 Specs\nSUCCESS! -- 3 Passed\n", Report: true}
}

func RunKey(run job.Run) string { return fmt.Sprintf("%s/%d", run.Job.ID, run.Attempt) }

var (
	ErrSSHRefused = errors.New("ssh: connect to host: Connection refused")
	ErrSSHTimeout = errors.New("ssh: connect to host: Connection timed out")
)

func (f *Results) reachable(vm cloud.VM, fr *Run) bool {
	if fr != nil && fr.Plan.LateTail != "" {
		return f.cloud.Alive(vm.Name) && fr.Polls < 2
	}
	return f.cloud.Alive(vm.Name) && (fr == nil || !fr.Plan.Wedge || fr.Polls == 0)
}

func (f *Results) Start(_ context.Context, vm cloud.VM, run job.Run) error {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	plan := f.Plan(vm, run)
	if plan.StartErr || !f.cloud.Alive(vm.Name) {
		return ErrSSHRefused
	}
	f.Starts = append(f.Starts, StartRec{VM: vm, Job: run.Job.ID, Attempt: run.Attempt})
	f.Runs[RunKey(run)] = &Run{Plan: plan, VM: vm}
	return nil
}

func (f *Results) Status(_ context.Context, vm cloud.VM, run job.Run) (job.Status, error) {
	f.Mu.Lock()
	fr := f.Runs[RunKey(run)]
	f.Mu.Unlock()
	// After one answered poll, so the log has been pulled.
	if fr.Plan.Preempt && fr.Polls == 1 {
		f.cloud.Preempt(vm)
	}
	if fr.Plan.Vanish && fr.Polls == 1 {
		f.cloud.Vanish(vm)
	}
	if fr.Plan.Shutdown && fr.Polls == 1 {
		f.cloud.Mu.Lock()
		f.cloud.PreemptedAt[vm.ID] = time.Now()
		f.cloud.Mu.Unlock()
		f.Mu.Lock()
		fr.Killed = true
		f.Mu.Unlock()
	}
	if !f.reachable(vm, fr) {
		return job.Status{}, ErrSSHRefused
	}
	f.Mu.Lock()
	defer f.Mu.Unlock()
	fr.Polls++
	switch {
	case fr.Killed:
		return job.Status{State: job.Done, RC: 143}, nil
	case fr.Plan.Gone:
		return job.Status{State: job.Gone}, nil
	case fr.Plan.Hang || fr.Plan.Wedge || fr.Plan.LateTail != "" || fr.Plan.Preempt || fr.Plan.Vanish || fr.Polls < fr.Plan.Polls:
		return job.Status{State: job.Running}, nil
	}
	return job.Status{State: job.Done, RC: fr.Plan.RC}, nil
}

func (f *Results) Log(_ context.Context, vm cloud.VM, run job.Run, from int64) ([]byte, error) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	fr := f.Runs[RunKey(run)]
	if fr.Plan.LateTail != "" && !f.reachable(vm, fr) {
		return nil, ErrSSHRefused
	}
	if int(from) >= len(fr.Plan.Log) {
		return nil, nil
	}
	return []byte(fr.Plan.Log[from:]), nil
}

// Follow delivers a log only for a lateTail plan, so every other test reads
// its log through the polls. It holds the connection open as a wedged VM's
// would.
func (f *Results) Follow(ctx context.Context, vm cloud.VM, run job.Run, from int64, w io.Writer) error {
	f.Mu.Lock()
	fr := f.Runs[RunKey(run)]
	f.Follows++
	fr.Follows++
	if fr.Plan.Flap && fr.Follows%2 == 0 {
		f.Mu.Unlock()
		return ErrSSHTimeout
	}
	if fr.Plan.Recovers && fr.Follows%2 == 0 {
		f.Mu.Unlock()
		return nil
	}
	if fr.Plan.FollowErr || !f.reachable(vm, fr) {
		f.Mu.Unlock()
		return ErrSSHRefused
	}
	full := ""
	if fr.Plan.LateTail != "" {
		full = fr.Plan.Log + fr.Plan.LateTail
	}
	after := fr.Plan.AfterStop
	f.Mu.Unlock()
	if int(from) < len(full) {
		if _, err := w.Write([]byte(full[from:])); err != nil {
			return err
		}
	}
	<-ctx.Done()
	if after != "" {
		_, _ = w.Write([]byte(after))
	}
	return ctx.Err()
}

func (f *Results) Fetch(_ context.Context, vm cloud.VM, run job.Run, dir string) error {
	f.Mu.Lock()
	fr := f.Runs[RunKey(run)]
	f.Mu.Unlock()
	if !f.reachable(vm, fr) || fr.Plan.FetchFail {
		return ErrSSHRefused
	}
	if err := os.MkdirAll(filepath.Join(dir, "report"), 0o755); err != nil {
		return err
	}
	if fr.Plan.Report {
		return os.WriteFile(filepath.Join(dir, "report", "felix_fv.xml"), []byte("<testsuites/>"), 0o644)
	}
	return nil
}

func (f *Results) Kill(_ context.Context, vm cloud.VM, run job.Run) error {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	f.Kills++
	if fr := f.Runs[RunKey(run)]; fr != nil {
		fr.Killed = true
	}
	return nil
}

func (f *Results) Forget(ctx context.Context, _ cloud.VM, _ job.Run) error {
	f.Mu.Lock()
	hangs := f.ForgetHangs
	f.Mu.Unlock()
	if hangs {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

type Hooks struct {
	Mu        sync.Mutex
	SetupFail func(vm cloud.VM) bool
	// setupHang makes a setup run until it is cancelled.
	SetupHang func(vm cloud.VM) bool
	CleanFail func(vm cloud.VM) bool
	Setups    int
	Cleans    int
	Snapshots []string
	// OnSnapshot, if set, runs as each snapshot is taken.
	OnSnapshot func(vm cloud.VM)
}

func (h *Hooks) Setup(ctx context.Context, vm cloud.VM, logPath string) error {
	h.Mu.Lock()
	h.Setups++
	h.Mu.Unlock()
	_ = job.AppendFile(logPath, []byte("setup "+vm.Name+"\n"))
	if h.SetupHang != nil && h.SetupHang(vm) {
		<-ctx.Done()
		return ctx.Err()
	}
	if h.SetupFail != nil && h.SetupFail(vm) {
		return errors.New("setup failed")
	}
	return nil
}

func (h *Hooks) Clean(_ context.Context, vm cloud.VM, _ string) error {
	h.Mu.Lock()
	h.Cleans++
	h.Mu.Unlock()
	if h.CleanFail != nil && h.CleanFail(vm) {
		return errors.New("clean failed")
	}
	return nil
}

func (h *Hooks) Snapshot(_ context.Context, vm cloud.VM, _ job.Run, logPath string) error {
	h.Mu.Lock()
	h.Snapshots = append(h.Snapshots, vm.Name)
	on := h.OnSnapshot
	h.Mu.Unlock()
	if on != nil {
		on(vm)
	}
	return job.AppendFile(logPath, []byte("snapshot "+vm.Name+"\n"))
}

func (h *Hooks) SnapshotCount() int {
	h.Mu.Lock()
	defer h.Mu.Unlock()
	return len(h.Snapshots)
}

type Memo struct {
	mu     sync.Mutex
	stored map[string][]string
}

func (m *Memo) Store(_ context.Context, key, _ string, paths []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stored == nil {
		m.stored = map[string][]string{}
	}
	m.stored[key] = paths
	return nil
}

func (m *Memo) Keys() map[string][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stored
}

// timeScale makes a virtual minute last 60 ms, so job timeouts and the
// deadline can be exercised in real minutes' units.
const TimeScale = 1000

// Buffer is a goroutine-safe log sink.
type Buffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *Buffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *Buffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
