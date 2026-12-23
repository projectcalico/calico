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

package orchestrator

import (
	"testing"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/vmmanager"
)

var (
	anyNeed  = vmmanager.Need{}
	odNeed   = vmmanager.Need{OnDemand: true}
	c4dNeed  = vmmanager.Need{Types: []string{"c4d-standard-4"}}
	spotC3D  = cloud.VM{Name: "fv-1", Model: cloud.Spot, Type: "c3d-standard-4"}
	spotC4D  = cloud.VM{Name: "fv-2", Model: cloud.Spot, Type: "c4d-standard-4"}
	odN2     = cloud.VM{Name: "fv-3", Model: cloud.Standard, Type: "n2-standard-4"}
	odN2Late = cloud.VM{Name: "fv-4", Model: cloud.Standard, Type: "n2-standard-4"}
)

func names(free []vmmanager.IdleVM, i int) string {
	if i < 0 {
		return "none"
	}
	return free[i].VM.Name
}

func TestBestVMFor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		need   vmmanager.Need
		free   []vmmanager.IdleVM
		behind []vmmanager.Need
		want   string
	}{
		{
			// The typed VM also fits the typed job behind.
			name:   "leaves the VM a later job needs",
			need:   anyNeed,
			free:   []vmmanager.IdleVM{{VM: spotC4D, MadeFor: c4dNeed}, {VM: spotC3D, MadeFor: anyNeed}},
			behind: []vmmanager.Need{c4dNeed},
			want:   "fv-1",
		},
		{
			name: "prefers the VM made for the need",
			need: anyNeed,
			free: []vmmanager.IdleVM{{VM: spotC4D, MadeFor: c4dNeed}, {VM: spotC3D, MadeFor: anyNeed}},
			want: "fv-1",
		},
		{
			name: "prefers spot",
			need: anyNeed,
			free: []vmmanager.IdleVM{{VM: odN2, MadeFor: anyNeed}, {VM: spotC3D, MadeFor: anyNeed}},
			want: "fv-1",
		},
		{
			name: "on demand takes only on demand",
			need: odNeed,
			free: []vmmanager.IdleVM{{VM: spotC3D, MadeFor: odNeed}},
			want: "none",
		},
		{
			name: "types restrict the VM",
			need: c4dNeed,
			free: []vmmanager.IdleVM{{VM: spotC3D, MadeFor: c4dNeed}},
			want: "none",
		},
		{
			name: "ties go to the first by name",
			need: anyNeed,
			free: []vmmanager.IdleVM{{VM: odN2, MadeFor: anyNeed}, {VM: odN2Late, MadeFor: anyNeed}},
			want: "fv-3",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := names(tc.free, bestVMFor(tc.need, tc.free, tc.behind)); got != tc.want {
				t.Errorf("took %s, want %s", got, tc.want)
			}
		})
	}
}

func TestVMToGiveUp(t *testing.T) {
	free := []vmmanager.IdleVM{{VM: spotC3D}, {VM: spotC4D}, {VM: odN2}}
	for _, tc := range []struct {
		name       string
		onDemandVM bool
		behind     []vmmanager.Need
		want       string
	}{
		{name: "the first when nothing waits behind", want: "fv-1"},
		{name: "one no job behind fits", behind: []vmmanager.Need{c4dNeed, odNeed}, want: "fv-1"},
		{name: "spares the VM a later job fits", behind: []vmmanager.Need{{Types: []string{"c3d-standard-4"}}}, want: "fv-2"},
		{name: "only on demand when asked", onDemandVM: true, want: "fv-3"},
		{name: "none a job behind fits", behind: []vmmanager.Need{anyNeed}, want: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := names(free, vmToGiveUp(free, tc.onDemandVM, tc.behind, false)); got != tc.want {
				t.Errorf("gave up %s, want %s", got, tc.want)
			}
		})
	}
	// The head of the queue may cost the jobs behind, but as little as it can.
	both := []vmmanager.Need{anyNeed, {Types: []string{"c3d-standard-4"}}}
	if got := names(free, vmToGiveUp(free, false, both, true)); got != "fv-2" {
		t.Errorf("head gave up %s, want fv-2, which fewest jobs behind fit", got)
	}
	// On-demand VMs are capped and wanted by retries.
	odFirst := []vmmanager.IdleVM{{VM: odN2}, {VM: spotC3D}}
	if got := names(odFirst, vmToGiveUp(odFirst, false, nil, false)); got != "fv-1" {
		t.Errorf("gave up %s, want the spot fv-1", got)
	}
	if got := vmToGiveUp([]vmmanager.IdleVM{{VM: spotC3D}}, true, nil, false); got != -1 {
		t.Errorf("gave up a spot VM when only on demand helps")
	}
}
