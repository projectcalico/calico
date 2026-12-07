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

// Package vmmanager keeps a lane's pool of VMs: it creates them, sets them up,
// hands them to requests, cleans them for reuse and deletes them.
package vmmanager

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/loop"
)

const (
	setupFailuresToShrink = 2
	SetupFailuresToGiveUp = 6
)

// Config is the pool's shape and pacing.
type Config struct {
	Profile             cloud.Profile
	Regions             []string
	Prefix              string
	VMs                 int
	OnDemandCap         int
	TotalCap            int
	CreateRetryInterval time.Duration
	// Now is the clock; tests run it faster than real time.
	Now func() time.Time
}

// SetDefaults fills in the settings left zero.
func (c *Config) SetDefaults() {
	if c.TotalCap == 0 {
		c.TotalCap = c.VMs
	}
	if c.OnDemandCap == 0 {
		c.OnDemandCap = c.TotalCap
	}
	if c.CreateRetryInterval == 0 {
		c.CreateRetryInterval = 2 * time.Minute
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// Hooks are the profile's setup and clean scripts.
type Hooks interface {
	Setup(ctx context.Context, vm cloud.VM, logPath string) error
	Clean(ctx context.Context, vm cloud.VM, logPath string) error
}

// Spec is what a request needs of a VM.
type Spec struct {
	// Key names the requester across its requests, so a job's retries keep
	// what its earlier requests learned: types that can't be had, a create
	// still under way, a create back-off.
	Key string
	// Types, in order of preference, restricts the VM; empty takes any type
	// the profile allows.
	Types []string
	// First serves this request ahead of every pending one.
	First bool
}

// Lease is a VM handed to a request.  Release gives it back once the job's
// outcome is known, and Done once nothing more runs on it.
type Lease struct {
	VM   cloud.VM
	v    *vmState
	done chan struct{}
}

// Done says the holder has finished with the VM, so it may be cleaned or
// deleted.  Call it exactly once, from any goroutine.
func (l Lease) Done() {
	close(l.done)
}

// Context ends when the VM is retired or the run stops.
func (l Lease) Context() context.Context {
	return l.v.ctx
}

// Request is a pending ask for a VM.
type Request struct {
	m        *VMManager
	key      string
	types    []string
	onDemand bool
	cb       func(Lease)
	// gone is set once the request is served or cancelled.
	gone bool
}

// keyState is what a requester's earlier requests learned.
type keyState struct {
	// createPending is set while a create for this requester alone runs;
	// typesFailed once one has found none of its types anywhere.
	createPending    bool
	typesFailed      bool
	retryCreateAfter time.Time
}

type vmPhase int

const (
	// phasePreparing covers a VM's setup and every clean after a job.
	phasePreparing vmPhase = iota
	phaseIdle
	phaseBusy
	phaseRetiring
)

type vmState struct {
	vm    cloud.VM
	phase vmPhase
	// forKey is the requester this VM was created for, if any.
	forKey string
	// cancel abandons the VM's setup or clean.
	cancel context.CancelFunc
	ctx    context.Context
	// released is set once a lease on it ends, so a second Release is caught.
	released bool
}

type createRequest struct {
	count        int
	onDemandOnly bool
	types        []string
	odAllowance  int
	forKey       string
}

// VMManager owns the pool.  Its methods run on the loop goroutine only;
// create, setup and clean goroutines post their results back to it.
type VMManager struct {
	cfg     Config
	cloud   cloud.Cloud
	hooks   Hooks
	layout  job.Layout
	loop    *loop.Loop
	log     *log.Logger
	nameSeq atomic.Int64
	// ctx is what creates, setups and cleans run under; Shutdown ends it.
	ctx     context.Context
	cancel  context.CancelFunc
	deletes sync.WaitGroup
	// deleting holds the VMs this run asked GCE to delete; the only state
	// delete goroutines write.
	deleting sync.Map

	pending []*Request
	keys    map[string]*keyState
	vms     map[string]*vmState
	// setupFailsInARow counts failed setups since the last that worked.
	setupFailsInARow int
	setupEverOK      bool
	firstSetupFailAt time.Time
	pendingTotal     int
	pendingForKeys   int
	pendingOnDemand  int
	creating         int
	target           int
	failsSinceShrink int
	createBlockedTil time.Time
	capacityFailed   bool
	createRejected   error
	createdAny       bool
	stopping         bool
}

// New makes an empty pool; Start runs before the first request.
func New(cfg Config, c cloud.Cloud, h Hooks, layout job.Layout, l *loop.Loop, log *log.Logger) *VMManager {
	cfg.SetDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &VMManager{cfg: cfg, cloud: c, hooks: h, layout: layout, loop: l, log: log, ctx: ctx, cancel: cancel,
		keys: map[string]*keyState{}, vms: map[string]*vmState{}, target: cfg.VMs}
}

// Start deletes the VMs an earlier attempt of the step left under the prefix,
// and numbers this run's VMs past them.  The pool's work keeps ctx's values,
// such as its stop deadline, but ends only at Shutdown: the run decides when
// it is stopping.
func (m *VMManager) Start(ctx context.Context) error {
	m.ctx, m.cancel = context.WithCancel(context.WithoutCancel(ctx))
	// A retried CI step finds the previous attempt's VMs under the same names.
	stale, err := m.cloud.ListPool(ctx, m.cfg.Prefix)
	unreachable := errors.Is(err, cloud.ErrPartialList)
	if unreachable {
		m.logf("WARNING: %v; stale VMs there are left to the final sweep.", err)
		err = nil
	}
	if err != nil {
		return fmt.Errorf("listing VMs named %s-<n>: %w", m.cfg.Prefix, err)
	}
	for _, vm := range stale {
		var n int64
		if _, err := fmt.Sscanf(vm.Name[len(m.cfg.Prefix)+1:], "%d", &n); err == nil && n > m.nameSeq.Load() {
			// GCE holds a name until its delete finishes, which isn't awaited.
			m.nameSeq.Store(n)
		}
	}
	if unreachable {
		// Unseen stale VMs may hold any number a long run reached, failed
		// creates included; skip well past them.
		m.nameSeq.Add(1_000_000)
	}
	if len(stale) > 0 {
		m.logf("Deleting %d VMs left by an earlier attempt of this step.", len(stale))
		for _, vm := range stale {
			if err := m.cloud.Delete(ctx, vm); err != nil {
				m.logf("WARNING: could not delete %s: %v", vm.Name, err)
				continue
			}
			m.deleting.Store(vm.ID, true)
		}
	}
	return nil
}

// GetBestEffortVM asks for a VM, spot first, falling back to on demand within
// the on-demand cap.  cb gets the VM, from inside a later Step.
func (m *VMManager) GetBestEffortVM(s Spec, cb func(Lease)) *Request {
	return m.request(s, false, cb)
}

// GetOnDemandVM asks for an on-demand VM, which waits for room under the
// on-demand cap.
func (m *VMManager) GetOnDemandVM(s Spec, cb func(Lease)) *Request {
	return m.request(s, true, cb)
}

func (m *VMManager) request(s Spec, onDemand bool, cb func(Lease)) *Request {
	r := &Request{m: m, key: s.Key, types: slices.Clone(s.Types), onDemand: onDemand, cb: cb}
	if m.keys[s.Key] == nil {
		m.keys[s.Key] = &keyState{}
	}
	if s.First {
		m.pending = append([]*Request{r}, m.pending...)
	} else {
		m.pending = append(m.pending, r)
	}
	return r
}

// Cancel withdraws the request; its callback never fires after this.
func (r *Request) Cancel() {
	if r.gone {
		return
	}
	r.gone = true
	r.m.pending = slices.DeleteFunc(r.m.pending, func(q *Request) bool { return q == r })
}

// Release hands a leased VM back as soon as its job's outcome is known, so it
// stops counting as busy; the clean or delete waits for Done, since the holder
// may still be saving the VM's console.
func (m *VMManager) Release(l Lease, retire bool) {
	v := l.v
	if v.released {
		panic("vmmanager: VM " + v.vm.Name + " released twice")
	}
	v.released = true
	if retire || m.stopping {
		// Running out of work cancels only VMs being prepared, and the worker
		// may still be saving this one's console.
		v.phase = phaseRetiring
		m.loop.Go(func() {
			<-l.done
			m.loop.Post(func() { m.exit(v.vm.Name) })
		})
		return
	}
	v.phase = phasePreparing
	m.loop.Go(func() {
		<-l.done
		ctx := v.ctx
		if ctx.Err() != nil {
			m.loop.Post(func() { m.exit(v.vm.Name) })
			return
		}
		err := m.hooks.Clean(ctx, v.vm, m.layout.CleanLogPath(v.vm.Name))
		if err != nil && ctx.Err() == nil {
			m.logf("VM %s: clean FAILED, retiring it: %v", v.vm.Name, err)
		}
		ok := err == nil && ctx.Err() == nil
		m.loop.Post(func() {
			if ok && v.phase == phasePreparing {
				v.phase = phaseIdle
				return
			}
			m.exit(v.vm.Name)
		})
	})
}

// Rejected is why no request can be served: GCE refused every create, or the
// first setups all failed, and no VM or create is left that might serve one.
func (m *VMManager) Rejected() error {
	if m.createRejected != nil && len(m.vms) == 0 && m.creating == 0 {
		return m.createRejected
	}
	return nil
}

// ShortOfCapacity says the pool has no VM and the last general create came
// up short.
func (m *VMManager) ShortOfCapacity() bool {
	return len(m.vms) == 0 && m.capacityFailed
}

// Idle says no VM is in any phase and no create is in flight.
func (m *VMManager) Idle() bool {
	return m.creating == 0 && len(m.vms) == 0
}

// Shutdown stops creating and ends every setup, clean and create; Step then
// retires idle VMs.  Repeat calls are no-ops.
func (m *VMManager) Shutdown() {
	m.stopping = true
	m.cancel()
}

// Step assigns idle VMs to requests, provisions what the requests still need
// and retires what nothing needs.  It runs after every posted closure, so a
// decision never waits for a tick.
func (m *VMManager) Step() {
	m.serve()
	if !m.stopping && m.createRejected == nil {
		m.provision()
	}
	m.retireIdle()
}

// serve hands idle VMs to pending requests, in their order.
func (m *VMManager) serve() {
	blocked := m.blockedByCap()
	for _, v := range m.sortedVMs() {
		// Once stopping, no request may be served.
		if v.phase != phaseIdle || m.stopping {
			continue
		}
		order := m.pending
		if r := m.reservedFor(v); r != nil {
			// Its requester paid for it; a blocked request waits for the next free VM.
			order = append([]*Request{r}, m.pending...)
		} else if i := slices.IndexFunc(blocked, func(r *Request) bool { return m.eligible(r, v.vm) }); i >= 0 {
			order = append([]*Request{blocked[i]}, order...)
			blocked = slices.Delete(blocked, i, i+1)
		} else if len(blocked) > 0 {
			// Handing this VM on would keep the pool at the cap for good.
			blocked = blocked[1:]
			continue
		}
		for _, r := range order {
			if r.gone || !m.eligible(r, v.vm) {
				continue
			}
			m.pending = slices.DeleteFunc(m.pending, func(q *Request) bool { return q == r })
			r.gone = true
			v.phase = phaseBusy
			v.released = false
			r.cb(Lease{VM: v.vm, v: v, done: make(chan struct{})})
			break
		}
	}
}

func (m *VMManager) logf(format string, args ...any) {
	m.log.Printf(format, args...)
}

func (m *VMManager) now() time.Time {
	return m.cfg.Now()
}

// eligible says whether vm may serve r now.
func (m *VMManager) eligible(r *Request, vm cloud.VM) bool {
	if r.onDemand && vm.Model != cloud.Standard {
		return false
	}
	if len(r.types) > 0 && !m.keys[r.key].typesFailed && !slices.Contains(r.types, vm.Type) {
		return false
	}
	return true
}

func (m *VMManager) sortedVMs() []*vmState {
	vs := make([]*vmState, 0, len(m.vms))
	for _, v := range m.vms {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].vm.Name < vs[j].vm.Name })
	return vs
}

// poolCounts sizes the pool for the caps and the target.  A retiring VM still
// exists, and may for minutes while its console is captured again, so the caps
// count it; the target doesn't, so it is replaced meanwhile.
type poolCounts struct {
	live, idleOrBooting    int
	capped, cappedOnDemand int
}

func (m *VMManager) counts() poolCounts {
	var c poolCounts
	for _, v := range m.vms {
		c.capped++
		if v.vm.Model == cloud.Standard {
			c.cappedOnDemand++
		}
		if v.phase == phaseRetiring {
			continue
		}
		c.live++
		if (v.phase == phaseIdle || v.phase == phasePreparing) && m.reservedFor(v) == nil {
			c.idleOrBooting++
		}
	}
	return c
}

// reservedFor is the pending request v was created for, if it can run on v.
func (m *VMManager) reservedFor(v *vmState) *Request {
	if v.forKey == "" {
		return nil
	}
	for _, r := range m.pending {
		if r.key == v.forKey && m.eligible(r, v.vm) {
			return r
		}
	}
	return nil
}

// onDemandCap is the cap on live on-demand VMs; STANDARD applies only the
// total cap.
func (m *VMManager) onDemandCap() int {
	if !m.cfg.Profile.SpotEnabled() {
		return m.cfg.TotalCap
	}
	return m.cfg.OnDemandCap
}

// covered reports whether a live VM that is idle or booting could serve r.
func (m *VMManager) covered(r *Request, taken map[string]bool) bool {
	for _, v := range m.sortedVMs() {
		if taken[v.vm.Name] || (v.phase != phaseIdle && v.phase != phasePreparing) {
			continue
		}
		if m.eligible(r, v.vm) {
			taken[v.vm.Name] = true
			return true
		}
	}
	return false
}

// blockedByCap lists the pending requests that need their own create and get
// none only because the pool is at its total cap.
func (m *VMManager) blockedByCap() []*Request {
	if m.stopping || m.createRejected != nil {
		return nil
	}
	c := m.counts()
	if c.capped+m.pendingTotal < m.cfg.TotalCap {
		return nil
	}
	var out []*Request
	taken := map[string]bool{}
	for _, r := range m.pending {
		if m.wantsOwnCreate(r, taken) && (!r.onDemand || c.cappedOnDemand+m.pendingOnDemand < m.onDemandCap()) {
			out = append(out, r)
		}
	}
	return out
}

// wantsOwnCreate is true for a request that needs an on-demand VM or
// particular types, has no create under way, and no live VM could serve.
func (m *VMManager) wantsOwnCreate(r *Request, taken map[string]bool) bool {
	ks := m.keys[r.key]
	special := r.onDemand || (len(r.types) > 0 && !ks.typesFailed)
	return special && !ks.createPending && !m.now().Before(ks.retryCreateAfter) && !m.covered(r, taken)
}

func (m *VMManager) provision() {
	now := m.now()
	m.createForRequests()
	m.topUp(now)
}

// createForRequests starts a create for each request that needs a VM of its
// own: on demand, or of particular types.
func (m *VMManager) createForRequests() {
	c := m.counts()
	taken := map[string]bool{}

	for _, r := range m.pending {
		if !m.wantsOwnCreate(r, taken) {
			continue
		}
		if r.onDemand && c.cappedOnDemand+m.pendingOnDemand >= m.onDemandCap() {
			continue // Waits for an on-demand VM to free up.
		}
		if c.capped+m.pendingTotal >= m.cfg.TotalCap {
			if !m.retireOneIdle(func(vm cloud.VM) bool { return !m.eligible(r, vm) }) {
				continue
			}
			c = m.counts()
		}
		ks := m.keys[r.key]
		req := createRequest{count: 1, onDemandOnly: r.onDemand, forKey: r.key}
		if len(r.types) > 0 && !ks.typesFailed {
			req.types = r.types
		}
		if r.onDemand || !m.cfg.Profile.SpotEnabled() {
			req.odAllowance = 1
		} else {
			req.odAllowance = min(1, max(0, m.onDemandCap()-c.cappedOnDemand-m.pendingOnDemand))
		}
		ks.createPending = true
		m.startCreate(req)
	}
}

// topUp grows the pool toward its target for the requests any VM can serve.
func (m *VMManager) topUp(now time.Time) {
	c := m.counts()
	if now.Before(m.createBlockedTil) {
		return
	}
	if c.live == 0 && m.pendingTotal == 0 && m.target == 0 && len(m.pending) > 0 {
		m.target = 1 // An empty pool still retries.
	}
	want := 0
	for _, r := range m.pending {
		if !r.onDemand && (len(r.types) == 0 || m.keys[r.key].typesFailed) {
			want++
		}
	}
	want -= c.idleOrBooting + m.pendingTotal - m.pendingForKeys
	room := min(m.target-c.live, m.cfg.TotalCap-c.capped) - m.pendingTotal
	n := min(want, room)
	if n <= 0 {
		return
	}
	od := max(0, min(n, m.onDemandCap()-c.cappedOnDemand-m.pendingOnDemand))
	m.startCreate(createRequest{count: n, odAllowance: od})
}

func (m *VMManager) startCreate(req createRequest) {
	ctx := m.ctx
	m.creating++
	m.pendingTotal += req.count
	if req.forKey != "" {
		m.pendingForKeys += req.count
	}
	m.pendingOnDemand += req.odAllowance
	m.loop.Go(func() {
		vms, rejected := m.create(ctx, req)
		m.loop.Post(func() { m.onCreated(req, vms, rejected) })
	})
}

// onCreated takes a create's VMs; rejected is set when every step refused it
// for a reason other than capacity, such as a bad image or service account.
func (m *VMManager) onCreated(req createRequest, vms []cloud.VM, rejected error) {
	m.endCreate(req, len(vms) > 0)
	m.learnFromCreate(req, len(vms), rejected)
	m.adopt(req.forKey, vms)
}

func (m *VMManager) endCreate(req createRequest, createdAny bool) {
	m.creating--
	m.pendingTotal -= req.count
	if req.forKey != "" {
		m.pendingForKeys -= req.count
	}
	m.pendingOnDemand -= req.odAllowance
	if createdAny {
		m.createdAny = true
	}
}

// learnFromCreate adjusts later creates to how this one went.
func (m *VMManager) learnFromCreate(req createRequest, created int, rejected error) {
	// Once creates have worked, a rejection is no proof they never will; the
	// general back-off below covers it.
	if rejected != nil && m.createRejected == nil && req.forKey == "" && !m.createdAny {
		m.logf("GCE rejected every create, not for capacity; creating no more VMs: %v", rejected)
		m.createRejected = rejected
	}
	if req.forKey != "" {
		ks := m.keys[req.forKey]
		ks.createPending = false
		if created == 0 {
			// Only a walk that could reach on demand proves the types can't be had.
			triedAll := req.odAllowance > 0 || rejected != nil
			if len(req.types) > 0 && triedAll {
				m.logf("No VM of %s could be created for job %s; it will take any VM.", strings.Join(req.types, " or "), req.forKey)
				ks.typesFailed = true
			} else {
				ks.retryCreateAfter = m.now().Add(m.cfg.CreateRetryInterval)
			}
		}
	}
	if req.forKey == "" {
		m.capacityFailed = created < req.count
		if m.capacityFailed {
			// Back off general creates; every step of the order came up short.
			m.createBlockedTil = m.now().Add(m.cfg.CreateRetryInterval)
		}
	}
}

// adopt sets up a create's VMs, or deletes those nothing will use.
func (m *VMManager) adopt(forKey string, vms []cloud.VM) {
	warm := m.anyBusy() && !m.anySpare()
	for _, vm := range vms {
		if m.stopping || (len(m.pending) == 0 && !warm) {
			m.deleteVM(vm)
			continue
		}
		warm = false
		vctx, cancel := context.WithCancel(m.ctx)
		v := &vmState{vm: vm, phase: phasePreparing, forKey: forKey, cancel: cancel, ctx: vctx}
		m.vms[vm.Name] = v
		m.loop.Go(func() { m.setup(v) })
	}
}

// setup runs on its own goroutine.
func (m *VMManager) setup(v *vmState) {
	ctx, vm := v.ctx, v.vm
	setupLog := m.layout.SetupLogPath(vm.Name)
	err := m.hooks.Setup(ctx, vm, setupLog)
	if ctx.Err() != nil {
		m.loop.Post(func() { m.exit(vm.Name) })
		return
	}
	if err != nil {
		m.logf("VM %s (%s %s in %s): setup FAILED: %v; log in %s", vm.Name, vm.Model, vm.Type, vm.Zone, err, filepath.Base(setupLog))
	} else {
		m.logf("VM %s (%s %s in %s): ready.", vm.Name, vm.Model, vm.Type, vm.Zone)
	}
	ok := err == nil
	m.loop.Post(func() {
		m.onSetup(vm, ok)
		if ok && v.phase == phasePreparing {
			v.phase = phaseIdle
			return
		}
		m.exit(vm.Name)
	})
}

func (m *VMManager) onSetup(vm cloud.VM, ok bool) {
	if v := m.vms[vm.Name]; v != nil && v.phase == phaseRetiring {
		return
	}
	if ok {
		m.failsSinceShrink = 0
		m.setupFailsInARow = 0
		m.setupEverOK = true
		// A VM that was still setting up when the pool gave up proves it can.
		m.createRejected = nil
		// Failures are often passing (preempted while booting, a short outage).
		if m.target < m.cfg.VMs {
			m.target++
		}
		return
	}
	// The general target's shrink below doesn't bound a requester's own creates.
	if v := m.vms[vm.Name]; v != nil && v.forKey != "" {
		m.keys[v.forKey].retryCreateAfter = m.now().Add(m.cfg.CreateRetryInterval)
	}
	m.failsSinceShrink++
	if m.setupFailsInARow == 0 {
		m.firstSetupFailAt = m.now()
	}
	m.setupFailsInARow++
	// Without a pause an always-failing setup would churn VMs until the deadline.
	if m.setupFailsInARow >= setupFailuresToShrink {
		m.createBlockedTil = m.now().Add(m.cfg.CreateRetryInterval)
	}
	if !m.setupEverOK && m.setupFailsInARow >= SetupFailuresToGiveUp && m.createRejected == nil &&
		m.now().Sub(m.firstSetupFailAt) >= 2*m.cfg.CreateRetryInterval {
		m.createRejected = fmt.Errorf("the first %d VM setups all failed; see the setup logs", m.setupFailsInARow)
		m.logf("%v.", m.createRejected)
	}
	if m.failsSinceShrink >= setupFailuresToShrink && m.target > 0 {
		m.target--
		m.failsSinceShrink = 0
		m.logf("Two VM setups in a row failed; the pool's target size is now %d.", m.target)
	}
}

// exit forgets a VM whose last goroutine is done, and deletes it.
func (m *VMManager) exit(name string) {
	v := m.vms[name]
	if v == nil {
		return
	}
	delete(m.vms, name)
	v.cancel()
	m.deleteVM(v.vm)
}

// retireOneIdle retires one idle VM that pick accepts, preferring spot.
func (m *VMManager) retireOneIdle(pick func(cloud.VM) bool) bool {
	var best *vmState
	for _, v := range m.sortedVMs() {
		if v.phase != phaseIdle || m.reservedFor(v) != nil || !pick(v.vm) {
			continue
		}
		if best == nil || (best.vm.Model == cloud.Standard && v.vm.Model == cloud.Spot) {
			best = v
		}
	}
	if best == nil {
		return false
	}
	m.retire(best)
	return true
}

// retire deletes an idle VM; nothing else is running on it.
func (m *VMManager) retire(v *vmState) {
	v.phase = phaseRetiring
	m.exit(v.vm.Name)
}

func (m *VMManager) anyBusy() bool {
	for _, v := range m.vms {
		if v.phase == phaseBusy {
			return true
		}
	}
	return false
}

// anySpare says whether a VM is idle or still setting up.
func (m *VMManager) anySpare() bool {
	for _, v := range m.vms {
		if v.phase == phaseIdle || v.phase == phasePreparing {
			return true
		}
	}
	return false
}

// retireIdle deletes idle VMs no pending request can use, keeping one warm
// while a job still runs so a late retry doesn't pay a cold boot.
func (m *VMManager) retireIdle() {
	running := m.anyBusy()
	if !running && len(m.pending) == 0 {
		for _, v := range m.vms {
			if v.phase == phasePreparing {
				v.phase = phaseRetiring
				v.cancel()
			}
		}
	}
	keptWarm := false
	for _, v := range m.sortedVMs() {
		if v.phase != phaseIdle {
			continue
		}
		useful := false
		for _, r := range m.pending {
			ks := m.keys[r.key]
			if m.eligible(r, v.vm) || (len(r.types) > 0 && !ks.typesFailed && ks.createPending) {
				useful = true
				break
			}
		}
		if useful && !m.stopping {
			continue
		}
		if running && !keptWarm && !m.stopping {
			keptWarm = true
			continue
		}
		m.retire(v)
	}
}

func (m *VMManager) deleteVM(vm cloud.VM) {
	m.deletes.Add(1)
	go func() {
		defer m.deletes.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := m.cloud.Delete(ctx, vm); err != nil {
			m.logf("WARNING: could not delete VM %s: %v", vm.Name, err)
			return
		}
		m.deleting.Store(vm.ID, true)
	}()
}

// Sweep waits for the deletes and removes anything left under the prefix.
// It runs after the loop has stopped.
func (m *VMManager) Sweep() {
	m.deletes.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	left, err := m.cloud.ListPool(ctx, m.cfg.Prefix)
	if err != nil {
		m.logf("WARNING: could not list every VM for the final sweep: %v", err)
		if !errors.Is(err, cloud.ErrPartialList) {
			return
		}
	}
	// GCE is still deleting the VMs this run deleted; asking again only errors.
	left = slices.DeleteFunc(left, func(vm cloud.VM) bool {
		_, ok := m.deleting.Load(vm.ID)
		return ok
	})
	if len(left) > 0 {
		if err := m.cloud.Delete(ctx, left...); err != nil {
			m.logf("WARNING: final sweep could not delete every VM: %v", err)
		}
	}
}

// newNames allocates VM names; they are never reused.
func (m *VMManager) newNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%s-%d", m.cfg.Prefix, m.nameSeq.Add(1))
	}
	return names
}

// create walks the provisioning order for req, keeping partial results.  A
// rejection other than capacity moves on too, since it may be one region's or
// one type's; only when every step was rejected that way is it returned.
func (m *VMManager) create(ctx context.Context, req createRequest) ([]cloud.VM, error) {
	order := cloud.ProvisioningOrder(m.cfg.Profile, m.cfg.Regions, req.types, req.onDemandOnly)
	var got []cloud.VM
	var rejected error
	sawCapacity := false
	remaining, odLeft := req.count, req.odAllowance
	for _, st := range order {
		for _, t := range st.Types {
			if remaining == 0 || ctx.Err() != nil {
				return got, nil
			}
			n := remaining
			if st.Model == cloud.Standard {
				n = min(n, odLeft)
			}
			if n == 0 {
				continue
			}
			vms, err := m.cloud.BulkCreate(ctx, cloud.CreateReq{Names: m.newNames(n), Region: st.Region, Model: st.Model, Type: t, MinCount: 1})
			kind := map[cloud.Model]string{cloud.Spot: "spot", cloud.Standard: "on-demand"}[st.Model]
			if err != nil {
				m.logf("Create %d × %s %s in %s: %v", n, t, kind, st.Region, err)
				if cloud.IsCapacityError(err) {
					sawCapacity = true
				} else {
					rejected = err
				}
			} else {
				m.logf("Created %d of %d × %s %s in %s.", len(vms), n, t, kind, st.Region)
			}
			got = append(got, vms...)
			remaining -= len(vms)
			if st.Model == cloud.Standard {
				odLeft -= len(vms)
			}
		}
	}
	if remaining > 0 {
		m.logf("Every step of the provisioning order fell short: %d of %d VMs created.", req.count-remaining, req.count)
	}
	if len(got) > 0 || sawCapacity || ctx.Err() != nil {
		return got, nil
	}
	return got, rejected
}
