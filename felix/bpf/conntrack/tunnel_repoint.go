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

package conntrack

import (
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

type IfindexRepointer interface {
	RepointIfindex(oldIfindex, newIfindex int) (int, error)
}

type IfindexReplacement struct {
	OldIfindex, NewIfindex int
}

// TunnelIfaceRepointer moves BPF conntrack legs off a replaced tunnel device. Otherwise
// established flows keep egressing to the deleted device.
type TunnelIfaceRepointer struct {
	lock     sync.Mutex
	families map[int]IfindexRepointer
	started  bool
	// pending holds replacements reported before Start; the tunnel goroutines run before the families exist.
	pending []IfindexReplacement
}

func NewTunnelIfaceRepointer() *TunnelIfaceRepointer {
	return &TunnelIfaceRepointer{
		families: map[int]IfindexRepointer{},
	}
}

// AddFamily adds the per-family program runner. It takes effect at Start.
func (r *TunnelIfaceRepointer) AddFamily(ipVersion int, c IfindexRepointer) {
	r.lock.Lock()
	defer r.lock.Unlock()

	r.families[ipVersion] = c
}

// Start repoints the pending replacements for every family; later ones are repointed as they come.
func (r *TunnelIfaceRepointer) Start() {
	r.lock.Lock()
	defer r.lock.Unlock()

	for _, rp := range r.pending {
		r.repointAll(rp)
	}
	r.pending = nil
	r.started = true
}

// OnTunnelReplaced is called from the tunnel device goroutines.
func (r *TunnelIfaceRepointer) OnTunnelReplaced(oldIfindex, newIfindex int) {
	r.lock.Lock()
	defer r.lock.Unlock()

	rp := IfindexReplacement{OldIfindex: oldIfindex, NewIfindex: newIfindex}
	if !r.started {
		r.pending = append(r.pending, rp)
		return
	}
	r.repointAll(rp)
}

func (r *TunnelIfaceRepointer) repointAll(rp IfindexReplacement) {
	for ipVersion, c := range r.families {
		repoint(ipVersion, c, rp)
	}
}

func repoint(ipVersion int, c IfindexRepointer, rp IfindexReplacement) {
	logCtx := log.WithFields(log.Fields{
		"ipVersion":  ipVersion,
		"oldIfindex": rp.OldIfindex,
		"newIfindex": rp.NewIfindex,
	})
	start := time.Now()
	n, err := c.RepointIfindex(rp.OldIfindex, rp.NewIfindex)
	logCtx = logCtx.WithField("timeTaken", time.Since(start))
	if err != nil {
		logCtx.WithError(err).Error("Failed to repoint conntrack entries to the replaced tunnel device; established flows through it may stay stuck.")
		return
	}
	logCtx.WithField("legs", n).Info("Repointed conntrack entries to the replaced tunnel device.")
}
