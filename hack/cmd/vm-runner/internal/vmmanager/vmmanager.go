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

// Package vmmanager sizes a lane's pool of VMs to the demand it is given: it
// creates them, sets them up, lends idle ones out, cleans them for reuse and
// deletes them.  Which job runs on which VM is the caller's choice.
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
		// One over the pool, so a VM held while its console is captured again,
		// or a retry that needs on demand, doesn't wait for a pool VM to free.
		c.TotalCap = c.VMs + 1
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

// Lease is a VM lent to a job.  Release gives it back once the job's outcome
// is known, and Done once nothing more runs on it.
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

// needState is what creates for one need have learned.
type needState struct {
	// pending is how many VMs its creates in flight may still bring.
	pending          int
	retryCreateAfter time.Time
	// typesUnavailable is set once a create found none of its types as spot
	// or on demand; jobs then take any type.
	typesUnavailable bool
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
	vm      cloud.VM
	phase   vmPhase
	madeFor Need
	// cancel abandons the VM's setup or clean.
	cancel context.CancelFunc
	ctx    context.Context
	// released is set once a lease on it ends, so a second Release is caught.
	released bool
}

type createRequest struct {
	need        Need
	count       int
	odAllowance int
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

	needs map[string]*needState
	vms   map[string]*vmState
	// creates holds each create in flight's cancel, by id.
	creates      map[int]context.CancelFunc
	nextCreateID int
	// setupFailsInARow counts failed setups since the last that worked.
	setupFailsInARow int
	setupEverOK      bool
	firstSetupFailAt time.Time
	// failsSinceShrink counts failed setups since the last that worked or the
	// last time the target shrank.
	failsSinceShrink  int
	setupBackOffUntil time.Time
	pendingTotal      int
	pendingOnDemand   int
	creating          int
	target            int
	capacityFailed    bool
	createRejected    error
	createdAny        bool
	stopping          bool
}

// New makes an empty pool; Start runs before the first Step.
func New(cfg Config, c cloud.Cloud, h Hooks, layout job.Layout, l *loop.Loop, log *log.Logger) *VMManager {
	cfg.SetDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &VMManager{cfg: cfg, cloud: c, hooks: h, layout: layout, loop: l, log: log, ctx: ctx, cancel: cancel,
		needs: map[string]*needState{}, vms: map[string]*vmState{}, creates: map[int]context.CancelFunc{},
		target: max(1, cfg.VMs)}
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

// IdleVMs lists the VMs ready for a job, in name order.
func (m *VMManager) IdleVMs() []IdleVM {
	var out []IdleVM
	for _, v := range m.sortedVMs() {
		if v.phase == phaseIdle {
			out = append(out, IdleVM{VM: v.vm, MadeFor: v.madeFor})
		}
	}
	return out
}

// Take lends an idle VM out.
func (m *VMManager) Take(name string) Lease {
	v := m.vms[name]
	if v == nil || v.phase != phaseIdle {
		panic("vmmanager: VM " + name + " taken while not idle")
	}
	v.phase = phaseBusy
	v.released = false
	return Lease{VM: v.vm, v: v, done: make(chan struct{})}
}

// TypesUnavailable says no VM of n's types can be had; its jobs should take
// any type.
func (m *VMManager) TypesUnavailable(n Need) bool {
	ns := m.needs[n.Key()]
	return ns != nil && ns.typesUnavailable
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
			m.loop.Post(func() { m.forgetAndDeleteVM(v.vm.Name) })
		})
		return
	}
	v.phase = phasePreparing
	m.loop.Go(func() {
		<-l.done
		ctx := v.ctx
		if ctx.Err() != nil {
			m.loop.Post(func() { m.forgetAndDeleteVM(v.vm.Name) })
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
			m.forgetAndDeleteVM(v.vm.Name)
		})
	})
}

// Rejected is why no job can be served: GCE refused every create, or the
// first setups all failed, and no VM or create is left that might serve one.
func (m *VMManager) Rejected() error {
	if m.createRejected != nil && len(m.vms) == 0 && m.creating == 0 {
		return m.createRejected
	}
	return nil
}

// ShortOfCapacity says the pool has no VM and the last create came up short.
func (m *VMManager) ShortOfCapacity() bool {
	return len(m.vms) == 0 && m.capacityFailed
}

// Drained says no VM is in any phase and no create is in flight.
func (m *VMManager) Drained() bool {
	return m.creating == 0 && len(m.vms) == 0
}

// Shutdown stops creating and ends every setup, clean and create; Step then
// retires idle VMs.  Repeat calls are no-ops.
func (m *VMManager) Shutdown() {
	m.stopping = true
	m.cancel()
}

// Step retires givenUp and every other idle VM the caller didn't take (but
// one warm spare), then creates for the demand: one need per waiting job, in
// queue order.  The caller has already taken every idle VM it can use.
func (m *VMManager) Step(demand []Need, givenUp []string) {
	for _, name := range givenUp {
		v := m.vms[name]
		if v == nil || v.phase != phaseIdle {
			panic("vmmanager: VM " + name + " given up while not idle")
		}
		m.retireIdleVM(v)
	}
	m.retireUnneededVMs(len(demand) > 0)
	if !m.stopping {
		m.createFor(demand)
	}
}

// retireUnneededVMs keeps one idle VM while a job runs, so a late retry
// doesn't pay a cold boot.
func (m *VMManager) retireUnneededVMs(demanded bool) {
	busy := m.anyBusy()
	if !busy && !demanded {
		for _, cancel := range m.creates {
			cancel()
		}
		for _, v := range m.vms {
			if v.phase == phasePreparing {
				v.phase = phaseRetiring
				v.cancel()
			}
		}
	}
	keptSpare := m.stopping || !busy
	for _, v := range m.sortedVMs() {
		if v.phase != phaseIdle {
			continue
		}
		if !keptSpare {
			keptSpare = true
			continue
		}
		m.retireIdleVM(v)
	}
}

func (m *VMManager) logf(format string, args ...any) {
	m.log.Printf(format, args...)
}

func (m *VMManager) now() time.Time {
	return m.cfg.Now()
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
	live                   int
	capped, cappedOnDemand int
}

func (m *VMManager) counts() poolCounts {
	var c poolCounts
	for _, v := range m.vms {
		c.capped++
		if v.vm.Model == cloud.Standard {
			c.cappedOnDemand++
		}
		if v.phase != phaseRetiring {
			c.live++
		}
	}
	return c
}

// onDemandCap is the cap on on-demand VMs; STANDARD applies only the total
// cap.
func (m *VMManager) onDemandCap() int {
	if !m.cfg.Profile.SpotEnabled() {
		return m.cfg.TotalCap
	}
	return m.cfg.OnDemandCap
}

func (m *VMManager) need(n Need) *needState {
	k := n.Key()
	if m.needs[k] == nil {
		m.needs[k] = &needState{}
	}
	return m.needs[k]
}

func (m *VMManager) startCreate(req createRequest) {
	ctx, cancel := context.WithCancel(m.ctx)
	id := m.nextCreateID
	m.nextCreateID++
	m.creates[id] = cancel
	m.creating++
	m.pendingTotal += req.count
	m.pendingOnDemand += req.odAllowance
	m.need(req.need).pending += req.count
	m.loop.Go(func() {
		vms, rejected := m.create(ctx, req)
		cancelled := ctx.Err() != nil
		m.loop.Post(func() {
			delete(m.creates, id)
			cancel()
			m.onCreated(req, vms, rejected, cancelled)
		})
	})
}

// onCreated takes a create's VMs; rejected is set when every step refused it
// for a reason other than capacity, such as a bad image or service account.
func (m *VMManager) onCreated(req createRequest, vms []cloud.VM, rejected error, cancelled bool) {
	m.endCreate(req, len(vms) > 0)
	if cancelled {
		// Nothing wants its VMs, and its error is the cancellation's.
		for _, vm := range vms {
			m.deleteVM(vm)
		}
		return
	}
	m.learnFromCreate(req, len(vms), rejected)
	m.setUpCreatedVMs(req.need, vms)
}

func (m *VMManager) endCreate(req createRequest, createdAny bool) {
	m.creating--
	m.pendingTotal -= req.count
	m.pendingOnDemand -= req.odAllowance
	m.need(req.need).pending -= req.count
	if createdAny {
		m.createdAny = true
	}
}

// learnFromCreate adjusts later creates for req's need to how this one went.
func (m *VMManager) learnFromCreate(req createRequest, created int, rejected error) {
	// Types can't cause a rejection of an untyped create; and once creates
	// have worked, a rejection is no proof they never will.
	if rejected != nil && m.createRejected == nil && len(req.need.Types) == 0 && !m.createdAny {
		m.logf("GCE rejected every create, not for capacity; creating no more VMs: %v", rejected)
		m.createRejected = rejected
	}
	// A short typed or on-demand create says nothing about plain capacity.
	if req.need.plain() {
		m.capacityFailed = created < req.count
	}
	if created >= req.count {
		return
	}
	ns := m.need(req.need)
	// Only a walk that could reach on demand proves the types can't be had.
	triedAll := req.need.OnDemand || req.odAllowance > 0 || rejected != nil
	if created == 0 && len(req.need.Types) > 0 && triedAll {
		m.logf("No VM of %s could be created; its jobs will take any VM.", strings.Join(req.need.Types, " or "))
		ns.typesUnavailable = true
		if !req.need.OnDemand && req.odAllowance > 0 {
			m.need(Need{OnDemand: true, Types: req.need.Types}).typesUnavailable = true
		}
		return
	}
	// Every step of the order came up short; asking again at once would too.
	ns.retryCreateAfter = m.now().Add(m.cfg.CreateRetryInterval)
}

// setUpCreatedVMs sets up a create's VMs; any no job takes is retired once
// idle.
func (m *VMManager) setUpCreatedVMs(madeFor Need, vms []cloud.VM) {
	for _, vm := range vms {
		if m.stopping {
			m.deleteVM(vm)
			continue
		}
		vctx, cancel := context.WithCancel(m.ctx)
		v := &vmState{vm: vm, phase: phasePreparing, madeFor: madeFor, cancel: cancel, ctx: vctx}
		m.vms[vm.Name] = v
		m.loop.Go(func() { m.setUpVM(v) })
	}
}

// setUpVM runs on its own goroutine.
func (m *VMManager) setUpVM(v *vmState) {
	ctx, vm := v.ctx, v.vm
	setupLog := m.layout.SetupLogPath(vm.Name)
	err := m.hooks.Setup(ctx, vm, setupLog)
	if ctx.Err() != nil {
		m.loop.Post(func() { m.forgetAndDeleteVM(vm.Name) })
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
		m.forgetAndDeleteVM(vm.Name)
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
	if m.setupFailsInARow == 0 {
		m.firstSetupFailAt = m.now()
	}
	m.setupFailsInARow++
	m.failsSinceShrink++
	if !m.setupEverOK && m.setupFailsInARow >= SetupFailuresToGiveUp && m.createRejected == nil &&
		m.now().Sub(m.firstSetupFailAt) >= 2*m.cfg.CreateRetryInterval {
		m.createRejected = fmt.Errorf("the first %d VM setups all failed; see the setup logs", m.setupFailsInARow)
		m.logf("%v.", m.createRejected)
	}
	if m.setupFailsInARow >= setupFailuresToShrink {
		// Without a pause an always-failing setup would churn VMs until the deadline.
		m.setupBackOffUntil = m.now().Add(m.cfg.CreateRetryInterval)
	}
	if m.failsSinceShrink >= setupFailuresToShrink {
		m.failsSinceShrink = 0
		if m.target > 1 {
			m.target--
			m.logf("Two VM setups in a row failed; the pool's target size is now %d.", m.target)
		}
	}
}

// forgetAndDeleteVM forgets a VM whose last goroutine is done, and deletes it.
func (m *VMManager) forgetAndDeleteVM(name string) {
	v := m.vms[name]
	if v == nil {
		return
	}
	delete(m.vms, name)
	v.cancel()
	m.deleteVM(v.vm)
}

// retireIdleVM deletes an idle VM; nothing else is running on it.
func (m *VMManager) retireIdleVM(v *vmState) {
	v.phase = phaseRetiring
	m.forgetAndDeleteVM(v.vm.Name)
}

func (m *VMManager) anyBusy() bool {
	for _, v := range m.vms {
		if v.phase == phaseBusy {
			return true
		}
	}
	return false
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
	order := cloud.ProvisioningOrder(m.cfg.Profile, m.cfg.Regions, req.need.Types, req.need.OnDemand)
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
