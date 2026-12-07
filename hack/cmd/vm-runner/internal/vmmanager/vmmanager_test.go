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
	"io"
	"log"
	"testing"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/loop"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/testfakes"
)

func newManager(t *testing.T, cfg Config) *VMManager {
	cfg.Profile = cloud.Profile{Name: "test", Arch: "amd64", SpotTypes: []string{"c3d-standard-4"},
		OnDemandTypes: []string{"n2-standard-4"}, Model: cloud.Spot}
	cfg.Regions = []string{"us-central1"}
	cfg.Prefix = "fv-1"
	return New(cfg, testfakes.NewCloud(), &testfakes.Hooks{}, job.Layout{Dir: t.TempDir()}, loop.New(), log.New(io.Discard, "", 0))
}

// idleVM puts an idle VM in the pool, as if it had been created for key.
func idleVM(m *VMManager, vm cloud.VM, forKey string) *vmState {
	v := &vmState{vm: vm, phase: phaseIdle, forKey: forKey, cancel: func() {}, ctx: context.Background()}
	m.vms[vm.Name] = v
	return v
}

func TestPoolTargetRegrowsAfterSetupRecovers(t *testing.T) {
	m := newManager(t, Config{VMs: 3})
	for i := 0; i < 4; i++ {
		m.onSetup(cloud.VM{}, false)
	}
	if m.target != 1 {
		t.Fatalf("target %d after four failed setups, want 1", m.target)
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

// At the total cap, a VM created for a pending request must go to it rather
// than be retired to make room for another blocked one.
func TestVMMadeForAPendingRequestIsNotRetiredAtTheCap(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 2, OnDemandCap: 1})
	busy := idleVM(m, cloud.VM{Name: "fv-1-1", Model: cloud.Spot, Type: "c3d-standard-4"}, "")
	busy.phase = phaseBusy
	mine := idleVM(m, cloud.VM{Name: "fv-1-2", Model: cloud.Standard, Type: "n2-standard-4"}, "1")
	var got []string
	m.GetOnDemandVM(Spec{Key: "1"}, func(l Lease) { got = append(got, "1 on "+l.VM.Name) })
	m.GetBestEffortVM(Spec{Key: "ut", Types: []string{"c4d-standard-4"}}, func(l Lease) { got = append(got, "ut on "+l.VM.Name) })

	m.Step()

	if mine.phase == phaseRetiring {
		t.Fatal("the VM made for request 1 was retired to make room for ut")
	}
	if len(got) != 1 || got[0] != "1 on fv-1-2" {
		t.Errorf("leases %v, want [1 on fv-1-2]", got)
	}
}

// A retired VM lives on while its console is captured again, so it still
// counts against the caps.
func TestRetiringVMCountsAgainstTheOnDemandCap(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 2, OnDemandCap: 1})
	old := idleVM(m, cloud.VM{Name: "fv-1-1", Model: cloud.Standard, Type: "n2-standard-4"}, "")
	old.phase = phaseRetiring
	m.GetOnDemandVM(Spec{Key: "1"}, func(Lease) {})
	m.Step()
	if m.creating != 0 {
		t.Errorf("%d on-demand creates with a retiring on-demand VM at the cap of 1", m.creating)
	}
}

func TestRetiringVMCountsAgainstTheTotalCap(t *testing.T) {
	for name, spec := range map[string]Spec{
		"any VM":         {Key: "1"},
		"particular VMs": {Key: "1", Types: []string{"c4d-standard-4"}},
	} {
		t.Run(name, func(t *testing.T) {
			m := newManager(t, Config{VMs: 2, TotalCap: 1})
			old := idleVM(m, cloud.VM{Name: "fv-1-1", Model: cloud.Spot, Type: "c3d-standard-4"}, "")
			old.phase = phaseRetiring
			m.GetBestEffortVM(spec, func(Lease) {})
			m.Step()
			if m.creating != 0 {
				t.Errorf("%d creates with a retiring VM at the total cap of 1", m.creating)
			}
		})
	}
}

// The target counts only VMs that can still take work.
func TestRetiringVMIsReplacedBelowTheCap(t *testing.T) {
	m := newManager(t, Config{VMs: 2, TotalCap: 4})
	old := idleVM(m, cloud.VM{Name: "fv-1-1", Model: cloud.Spot, Type: "c3d-standard-4"}, "")
	old.phase = phaseRetiring
	m.GetBestEffortVM(Spec{Key: "1"}, func(Lease) {})
	m.GetBestEffortVM(Spec{Key: "2"}, func(Lease) {})
	m.Step()
	if m.pendingTotal != 2 {
		t.Errorf("%d VMs being created for a target of 2 with one retiring, want 2", m.pendingTotal)
	}
}

func TestCancelledRequestNeverFires(t *testing.T) {
	m := newManager(t, Config{VMs: 1})
	idleVM(m, cloud.VM{Name: "fv-1-1", Model: cloud.Spot, Type: "c3d-standard-4"}, "")
	fired := false
	m.GetBestEffortVM(Spec{Key: "1"}, func(Lease) { fired = true }).Cancel()
	m.Step()
	if fired {
		t.Error("a cancelled request got a VM")
	}
}

func TestCancelAfterTheCallbackIsANoOp(t *testing.T) {
	m := newManager(t, Config{VMs: 2})
	idleVM(m, cloud.VM{Name: "fv-1-1", Model: cloud.Spot, Type: "c3d-standard-4"}, "")
	var leases []Lease
	first := m.GetBestEffortVM(Spec{Key: "1"}, func(l Lease) { leases = append(leases, l) })
	m.Step()
	if len(leases) != 1 {
		t.Fatalf("%d leases, want 1", len(leases))
	}
	second := m.GetBestEffortVM(Spec{Key: "2"}, func(l Lease) { leases = append(leases, l) })
	first.Cancel()
	if len(m.pending) != 1 || m.pending[0] != second {
		t.Errorf("cancelling a served request changed the pending list: %v", m.pending)
	}
}

func TestSecondReleasePanics(t *testing.T) {
	m := newManager(t, Config{VMs: 1})
	idleVM(m, cloud.VM{Name: "fv-1-1", Model: cloud.Spot, Type: "c3d-standard-4"}, "")
	var lease Lease
	m.GetBestEffortVM(Spec{Key: "1"}, func(l Lease) { lease = l })
	m.Step()
	lease.Done()
	m.Release(lease, true)
	defer func() {
		if recover() == nil {
			t.Error("a second Release didn't panic")
		}
	}()
	m.Release(lease, true)
}
