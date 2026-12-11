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
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
)

type outcome int

const (
	// covered: a VM made for the need is being prepared or created already.
	covered outcome = iota
	backingOff
	gotRoom
	starved
)

// allocation is what one demand entry gets.
type allocation struct {
	outcome outcome
	// onDemandVM, when starved, says only retiring an on-demand VM would help.
	onDemandVM bool
	// odAllowance is 1 when the entry's VM may be created on demand.
	odAllowance int
}

// allocate hands out room to the demand, one entry per waiting job, in queue
// order.  givenUp VMs count as already retired.  Creating and answering the
// matcher both go through here, so they can't disagree.
//
// Only plain needs are held to the target: a retry on demand or a typed job
// may use the headroom up to the total cap, even when failed setups have
// shrunk the target.
func (m *VMManager) allocate(demand []Need, givenUp []string) []allocation {
	c := m.counts()
	for _, name := range givenUp {
		c.capped--
		c.live--
		if m.vms[name].vm.Model == cloud.Standard {
			c.cappedOnDemand--
		}
	}
	room := m.cfg.TotalCap - c.capped - m.pendingTotal
	poolRoom := m.target - c.live - m.pendingTotal
	odRoom := m.onDemandCap() - c.cappedOnDemand - m.pendingOnDemand
	coming := map[string]int{}
	for _, v := range m.vms {
		if v.phase == phasePreparing {
			coming[v.madeFor.Key()]++
		}
	}
	for k, ns := range m.needs {
		coming[k] += ns.pending
	}
	now := m.now()
	out := make([]allocation, len(demand))
	for i, n := range demand {
		k := n.Key()
		switch {
		case coming[k] > 0:
			coming[k]--
			out[i].outcome = covered
		case m.backingOff(n, now):
			out[i].outcome = backingOff
		case room >= 1 && (!n.plain() || poolRoom >= 1) && (!n.OnDemand || odRoom >= 1):
			room--
			poolRoom--
			out[i].outcome = gotRoom
			if n.OnDemand {
				odRoom--
				out[i].odAllowance = 1
			}
		default:
			out[i].outcome = starved
			// A spot VM given up would free total room but no on-demand room.
			out[i].onDemandVM = n.OnDemand && odRoom < 1
		}
	}
	// Spot creates fall back to on demand only with what jobs that need it
	// left over.
	for i, n := range demand {
		if odRoom < 1 {
			break
		}
		if out[i].outcome == gotRoom && !n.OnDemand {
			odRoom--
			out[i].odAllowance = 1
		}
	}
	return out
}

func (m *VMManager) backingOff(n Need, now time.Time) bool {
	if m.stopping || m.createRejected != nil || now.Before(m.setupBackOffUntil) {
		return true
	}
	ns := m.needs[n.Key()]
	return ns != nil && now.Before(ns.retryCreateAfter)
}

// ShortOfRoom says whether the last demand entry can't be created for lack of
// room, and whether only giving up an on-demand VM would help.  It ignores the
// unmatched idle VMs the step will retire, which can only add room.
func (m *VMManager) ShortOfRoom(demand []Need, givenUp []string) (starvedForRoom, onDemandVM bool) {
	if len(demand) == 0 {
		return false, false
	}
	a := m.allocate(demand, givenUp)[len(demand)-1]
	return a.outcome == starved, a.onDemandVM
}

// createFor starts one create per need for the entries that got room.
func (m *VMManager) createFor(demand []Need) {
	var order []string
	reqs := map[string]*createRequest{}
	for i, a := range m.allocate(demand, nil) {
		if a.outcome != gotRoom {
			continue
		}
		k := demand[i].Key()
		r := reqs[k]
		if r == nil {
			r = &createRequest{need: demand[i]}
			reqs[k] = r
			order = append(order, k)
		}
		r.count++
		r.odAllowance += a.odAllowance
	}
	for _, k := range order {
		m.startCreate(*reqs[k])
	}
}
