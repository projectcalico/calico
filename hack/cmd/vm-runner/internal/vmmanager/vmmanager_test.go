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

package vmmanager

import (
	"context"
	"errors"
	"io"
	"log"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/loop"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

var (
	open     = Need{}
	onDemand = Need{OnDemand: true}
	typed    = Need{Types: []string{"c4d-standard-4"}}
)

func newManager(t *testing.T, cfg Config) *VMManager {
	cfg.Profile = cloud.Profile{Name: "test", Arch: "amd64", SpotTypes: []string{"c3d-standard-4"},
		OnDemandTypes: []string{"n2-standard-4"}, Model: cloud.Spot}
	cfg.Regions = []string{"us-central1"}
	cfg.Prefix = "fv-1"
	return New(cfg, testfakes.NewCloud(), &testfakes.Hooks{}, job.Layout{Dir: t.TempDir()}, loop.New(), log.New(io.Discard, "", 0))
}

func spotVM(name string) cloud.VM {
	return cloud.VM{Name: name, Model: cloud.Spot, Type: "c3d-standard-4"}
}

func odVM(name string) cloud.VM {
	return cloud.VM{Name: name, Model: cloud.Standard, Type: "n2-standard-4"}
}

// addVM puts a VM in the pool in the given phase.
func addVM(m *VMManager, vm cloud.VM, phase vmPhase, madeFor Need) *vmState {
	v := &vmState{vm: vm, phase: phase, madeFor: madeFor, cancel: func() {}, ctx: context.Background()}
	m.vms[vm.Name] = v
	return v
}

func TestNeedKeyKeepsTypeOrder(t *testing.T) {
	a := Need{Types: []string{"a", "b"}}
	b := Need{Types: []string{"b", "a"}}
	if a.Key() == b.Key() {
		t.Error("types in another order of preference got the same key")
	}
	if (Need{Types: []string{}}).Key() != open.Key() {
		t.Error("empty and nil types got different keys")
	}
	if onDemand.Key() == open.Key() {
		t.Error("on demand and spot-preferred got the same key")
	}
}

func TestPoolTargetRegrowsAfterSetupRecovers(t *testing.T) {
	m := newManager(t, Config{VMs: 3})
	for i := 0; i < 6; i++ {
		m.onSetup(cloud.VM{}, false)
	}
	if m.target != 1 {
		t.Fatalf("target %d after six failed setups, want 1: it never drops to 0", m.target)
	}
	for i := 0; i < 5; i++ {
		m.onSetup(cloud.VM{}, true)
	}
	if m.target != 3 {
		t.Errorf("target %d after setups recovered, want 3", m.target)
	}
}

// A VM still setting up when the give-up threshold is reached shows the setup
// works, so the pool must keep creating.
func TestSetupThatWorksAfterTheGiveUpRevivesThePool(t *testing.T) {
	now := time.Unix(0, 0)
	m := newManager(t, Config{VMs: 2, Now: func() time.Time { return now }})
	for i := 0; i < SetupFailuresToGiveUp; i++ {
		m.onSetup(cloud.VM{}, false)
		now = now.Add(time.Minute)
	}
	if m.createRejected == nil {
		t.Fatal("the pool didn't give up after its first setups all failed")
	}
	m.onSetup(cloud.VM{}, true)
	if m.createRejected != nil {
		t.Errorf("a setup that worked left the pool given up: %v", m.createRejected)
	}
}

// Room goes to waiting jobs in queue order, not grouped by need.
func TestRoomGoesInQueueOrder(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 2})
	addVM(m, spotVM("fv-1-1"), phaseBusy, open)
	got := m.allocate([]Need{typed, onDemand, typed}, nil)
	want := []outcome{gotRoom, starved, starved}
	for i := range want {
		if got[i].outcome != want[i] {
			t.Errorf("entry %d: outcome %d, want %d", i, got[i].outcome, want[i])
		}
	}
}

// A VM being set up for a need, or one its create may still bring, serves one
// waiting job of that need; other needs don't count it.
func TestVMsOnTheWayCoverOneJobOfTheirNeed(t *testing.T) {
	m := newManager(t, Config{VMs: 4})
	addVM(m, spotVM("fv-1-1"), phasePreparing, typed)
	m.need(onDemand).pending = 1
	got := m.allocate([]Need{typed, typed, onDemand, open}, nil)
	want := []outcome{covered, gotRoom, covered, gotRoom}
	for i := range want {
		if got[i].outcome != want[i] {
			t.Errorf("entry %d: outcome %d, want %d", i, got[i].outcome, want[i])
		}
	}
}

func TestShortOfRoomCountsGivenUpVMs(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 2, OnDemandCap: 1})
	addVM(m, spotVM("fv-1-1"), phaseIdle, open)
	addVM(m, spotVM("fv-1-2"), phaseBusy, open)
	if starved, odVM := m.ShortOfRoom([]Need{onDemand}, nil); !starved || odVM {
		t.Errorf("at the total cap: starved %v, onDemandVM %v; want any VM to help", starved, odVM)
	}
	if starved, _ := m.ShortOfRoom([]Need{onDemand}, []string{"fv-1-1"}); starved {
		t.Error("still starved with a VM given up")
	}
}

// With room in the pool but none on demand, only giving up an on-demand VM
// helps an on-demand job.
func TestShortOfOnDemandRoomAsksForAnOnDemandVM(t *testing.T) {
	m := newManager(t, Config{VMs: 3, TotalCap: 3, OnDemandCap: 1})
	addVM(m, odVM("fv-1-1"), phaseIdle, open)
	addVM(m, spotVM("fv-1-2"), phaseBusy, open)
	if starved, odVM := m.ShortOfRoom([]Need{onDemand}, nil); !starved || !odVM {
		t.Errorf("starved %v, onDemandVM %v; want an on-demand VM to be needed", starved, odVM)
	}
}

// A retired VM lives on while its console is captured again, so it still
// counts against the caps.
func TestRetiringVMCountsAgainstTheOnDemandCap(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 2, OnDemandCap: 1})
	addVM(m, odVM("fv-1-1"), phaseRetiring, open)
	m.Step([]Need{onDemand}, nil)
	if m.creating != 0 {
		t.Errorf("%d on-demand creates with a retiring on-demand VM at the cap of 1", m.creating)
	}
}

func TestRetiringVMCountsAgainstTheTotalCap(t *testing.T) {
	for name, n := range map[string]Need{"open": open, "typed": typed} {
		t.Run(name, func(t *testing.T) {
			m := newManager(t, Config{VMs: 2, TotalCap: 1})
			addVM(m, spotVM("fv-1-1"), phaseRetiring, open)
			m.Step([]Need{n}, nil)
			if m.creating != 0 {
				t.Errorf("%d creates with a retiring VM at the total cap of 1", m.creating)
			}
		})
	}
}

// The target counts only VMs that can still take work.
func TestRetiringVMIsReplacedBelowTheCap(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 4})
	addVM(m, spotVM("fv-1-1"), phaseRetiring, open)
	m.Step([]Need{open, open}, nil)
	if m.pendingTotal != 2 {
		t.Errorf("%d VMs being created for a target of 2 with one retiring, want 2", m.pendingTotal)
	}
}

func TestOneCreatePerNeedForSeveralJobs(t *testing.T) {
	m := newManager(t, Config{VMs: 4})
	m.Step([]Need{open, typed, open}, nil)
	if m.creating != 2 || m.need(open).pending != 2 || m.need(typed).pending != 1 {
		t.Errorf("%d creates, %d open and %d typed VMs on the way; want 2, 2, 1",
			m.creating, m.need(open).pending, m.need(typed).pending)
	}
}

func TestStepRetiresGivenUpAndUnmatchedVMsButOneSpare(t *testing.T) {
	m := newManager(t, Config{VMs: 4})
	addVM(m, spotVM("fv-1-1"), phaseBusy, open)
	addVM(m, spotVM("fv-1-2"), phaseIdle, open)
	addVM(m, spotVM("fv-1-3"), phaseIdle, open)
	addVM(m, spotVM("fv-1-4"), phaseIdle, open)
	m.Step(nil, []string{"fv-1-2"})
	if _, ok := m.vms["fv-1-2"]; ok {
		t.Error("the given-up VM wasn't retired")
	}
	if _, ok := m.vms["fv-1-3"]; !ok {
		t.Error("no warm spare kept while a job runs")
	}
	if _, ok := m.vms["fv-1-4"]; ok {
		t.Error("an idle VM beyond the spare wasn't retired")
	}
}

func TestNoWarmSpareWithNothingRunning(t *testing.T) {
	m := newManager(t, Config{VMs: 2})
	addVM(m, spotVM("fv-1-1"), phaseIdle, open)
	m.Step(nil, nil)
	if len(m.vms) != 0 {
		t.Error("an idle VM was kept with no job running")
	}
}

// A failed on-demand create says nothing about the same types as spot.
func TestTypesUnavailableIsPerNeed(t *testing.T) {
	m := newManager(t, Config{VMs: 2})
	odTyped := Need{OnDemand: true, Types: typed.Types}
	m.learnFromCreate(createRequest{need: odTyped, count: 1, odAllowance: 1}, 0, nil)
	if !m.TypesUnavailable(odTyped) {
		t.Error("an on-demand create that found none didn't mark its types unavailable")
	}
	if m.TypesUnavailable(typed) {
		t.Error("an on-demand failure marked the spot need's types unavailable")
	}
}

// A create that could only try spot proves nothing about on demand.
func TestSpotOnlyMissOnlyBacksOff(t *testing.T) {
	now := time.Unix(0, 0)
	m := newManager(t, Config{VMs: 2, Now: func() time.Time { return now }})
	m.learnFromCreate(createRequest{need: typed, count: 1}, 0, nil)
	if m.TypesUnavailable(typed) {
		t.Error("a spot-only miss marked the types unavailable")
	}
	if !m.backingOff(typed, now) {
		t.Error("a create that made nothing isn't backing off")
	}
	if m.backingOff(open, now) {
		t.Error("another need is backing off")
	}
}

func TestTakeAndReleaseGuardTheirVM(t *testing.T) {
	m := newManager(t, Config{VMs: 1})
	addVM(m, spotVM("fv-1-1"), phaseIdle, open)
	lease := m.Take("fv-1-1")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("taking a busy VM didn't panic")
			}
		}()
		m.Take("fv-1-1")
	}()
	lease.Done()
	m.Release(lease, true)
	defer func() {
		if recover() == nil {
			t.Error("a second Release didn't panic")
		}
	}()
	m.Release(lease, true)
}

// Giving up a spot VM frees total room but no on-demand room, so it can't
// help an on-demand job short of both.
func TestOnDemandShortOfBothRoomsAsksForAnOnDemandVM(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 2, OnDemandCap: 1})
	addVM(m, odVM("fv-1-1"), phaseBusy, onDemand)
	addVM(m, spotVM("fv-1-2"), phaseIdle, open)
	if starved, odVM := m.ShortOfRoom([]Need{onDemand}, nil); !starved || !odVM {
		t.Errorf("starved %v, onDemandVM %v; want an on-demand VM to be needed", starved, odVM)
	}
}

// Retries and typed jobs may use the room between --vms and --total-cap.
func TestOnlyPlainNeedsAreBoundByTheTarget(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 4})
	addVM(m, spotVM("fv-1-1"), phaseBusy, open)
	addVM(m, spotVM("fv-1-2"), phaseBusy, open)
	got := m.allocate([]Need{onDemand, typed, open}, nil)
	want := []outcome{gotRoom, gotRoom, starved}
	for i := range want {
		if got[i].outcome != want[i] {
			t.Errorf("entry %d: outcome %d, want %d", i, got[i].outcome, want[i])
		}
	}
}

// Without a pause after each failure an always-failing setup would churn VMs.
func TestEveryFailedSetupAfterTheSecondBacksOff(t *testing.T) {
	now := time.Unix(0, 0)
	m := newManager(t, Config{VMs: 3, CreateRetryInterval: time.Minute, Now: func() time.Time { return now }})
	for i := 1; i <= 4; i++ {
		m.onSetup(cloud.VM{}, false)
		if i >= 2 && !m.backingOff(open, now) {
			t.Errorf("no back-off after failed setup %d", i)
		}
		now = now.Add(2 * time.Minute)
	}
	if m.target != 1 {
		t.Errorf("target %d after four failed setups, want 1: it drops on every second", m.target)
	}
}

// A short typed or on-demand create says nothing about plain capacity.
func TestCapacityFlagFollowsPlainCreatesOnly(t *testing.T) {
	m := newManager(t, Config{VMs: 2})
	m.learnFromCreate(createRequest{need: typed, count: 1}, 0, nil)
	m.learnFromCreate(createRequest{need: onDemand, count: 1, odAllowance: 1}, 0, nil)
	if m.ShortOfCapacity() {
		t.Error("short typed and on-demand creates reported no capacity")
	}
	m.learnFromCreate(createRequest{need: open, count: 1}, 0, nil)
	m.learnFromCreate(createRequest{need: typed, count: 1}, 1, nil)
	if !m.ShortOfCapacity() {
		t.Error("a typed create that worked cleared a plain create's shortfall")
	}
}

// A spot walk that reached on demand proves the types can't be had on demand
// either.
func TestSpotWalkThroughOnDemandMarksTheOnDemandNeed(t *testing.T) {
	m := newManager(t, Config{VMs: 2})
	m.learnFromCreate(createRequest{need: typed, count: 1, odAllowance: 1}, 0, nil)
	if !m.TypesUnavailable(Need{OnDemand: true, Types: typed.Types}) {
		t.Error("the on-demand need will retry types the spot walk found nowhere")
	}
}

// A spot job only falling back must not take the on-demand room a job that
// needs on demand was given.
func TestOnDemandNeedsGetOnDemandRoomBeforeAllowances(t *testing.T) {
	m := newManager(t, Config{VMs: 3, TotalCap: 3, OnDemandCap: 1})
	addVM(m, odVM("fv-1-1"), phaseIdle, open)
	got := m.allocate([]Need{typed, onDemand}, []string{"fv-1-1"})
	if got[1].outcome != gotRoom || got[0].odAllowance != 0 {
		t.Errorf("on-demand entry %d, typed allowance %d; want gotRoom and 0", got[1].outcome, got[0].odAllowance)
	}
}

// Once nothing runs and nothing waits, a create in flight only holds the run
// open: under a stockout GCE can take minutes to answer.
func TestCreateNobodyNeedsIsCancelled(t *testing.T) {
	m := newManager(t, Config{VMs: 2})
	m.Step([]Need{open}, nil)
	if len(m.creates) != 1 {
		t.Fatalf("%d creates in flight, want 1", len(m.creates))
	}
	cancelled := false
	for id, c := range m.creates {
		m.creates[id] = func() { cancelled = true; c() }
	}
	m.Step(nil, nil)
	if !cancelled {
		t.Error("the create nobody needs was left running")
	}
}

// A cancelled create's error is no rejection, and its VMs aren't wanted.
func TestCancelledCreateTeachesNothing(t *testing.T) {
	m := newManager(t, Config{VMs: 2})
	req := createRequest{need: open, count: 2}
	m.creating, m.pendingTotal, m.need(open).pending = 1, 2, 2
	m.onCreated(req, []cloud.VM{spotVM("fv-1-9")}, errors.New("context canceled"), true)
	if m.createRejected != nil || m.backingOff(open, m.now()) {
		t.Errorf("a cancelled create left the pool rejected (%v) or backing off", m.createRejected)
	}
	if len(m.vms) != 0 || m.creating != 0 {
		t.Errorf("%d VMs kept and %d creates counted after a cancelled create", len(m.vms), m.creating)
	}
}

// The slot over the pool lets a retiring VM be replaced, and a retry or the
// typed job start, without waiting for a pool VM to come free.
func TestTotalCapDefaultsToOneOverThePool(t *testing.T) {
	c := Config{VMs: 4}
	c.SetDefaults()
	if c.TotalCap != 5 || c.OnDemandCap != 5 {
		t.Errorf("total cap %d, on-demand cap %d; want 5 and 5", c.TotalCap, c.OnDemandCap)
	}
}
