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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// VXLANReplaceRecordFile holds the old ifindex of an unrepointed vxlan.calico replacement; /var/run, like conntrack, does not survive a reboot.
const VXLANReplaceRecordFile = "/var/run/calico/bpf/vxlan-replace"

const noRecord = 0 // kernel never assigns ifindex 0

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

	// recordFile survives a Felix restart, so a replacement cut short is finished later.
	recordFile string
	// recordedIfindex is the old ifindex in recordFile, noRecord if none.
	recordedIfindex int
}

func NewTunnelIfaceRepointer(recordFile string) *TunnelIfaceRepointer {
	return &TunnelIfaceRepointer{
		families:   map[int]IfindexRepointer{},
		recordFile: recordFile,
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

// RecordReplacing persists that the device with oldIfindex is about to be replaced. Call it before deleting it.
func (r *TunnelIfaceRepointer) RecordReplacing(oldIfindex int) error {
	r.lock.Lock()
	defer r.lock.Unlock()

	if err := os.MkdirAll(filepath.Dir(r.recordFile), 0o700); err != nil {
		return fmt.Errorf("failed to create the directory of %s: %w", r.recordFile, err)
	}
	if err := os.WriteFile(r.recordFile, []byte(strconv.Itoa(oldIfindex)), 0o600); err != nil {
		return fmt.Errorf("failed to record the tunnel replacement: %w", err)
	}
	r.recordedIfindex = oldIfindex
	return nil
}

// ResumeReplacing finishes a replacement that an earlier Felix recorded but did not repoint.
func (r *TunnelIfaceRepointer) ResumeReplacing(currentIfindex int) {
	data, err := os.ReadFile(r.recordFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	logCtx := log.WithField("record", r.recordFile)
	oldIfindex, perr := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || perr != nil || oldIfindex == currentIfindex {
		// Unreadable, or the device was never deleted: nothing to repoint.
		logCtx.WithError(errors.Join(err, perr)).Info("Dropping tunnel replacement record.")
		r.removeRecord()
		return
	}

	logCtx.WithFields(log.Fields{"oldIfindex": oldIfindex, "newIfindex": currentIfindex}).Info(
		"Finishing a tunnel device replacement that was not repointed.")
	r.lock.Lock()
	r.recordedIfindex = oldIfindex
	r.lock.Unlock()
	r.OnTunnelReplaced(oldIfindex, currentIfindex)
}

func (r *TunnelIfaceRepointer) repointAll(rp IfindexReplacement) {
	if len(r.families) == 0 {
		log.WithFields(log.Fields{"oldIfindex": rp.OldIfindex, "newIfindex": rp.NewIfindex}).Error(
			"No conntrack cleaner to repoint the replaced tunnel device with; established flows through it may stay stuck.")
		return
	}
	ok := true
	for ipVersion, c := range r.families {
		ok = repoint(ipVersion, c, rp) && ok
	}
	if !ok || rp.OldIfindex != r.recordedIfindex {
		// A failed repoint keeps its record, so the next Felix start retries it.
		return
	}
	r.removeRecord()
	r.recordedIfindex = noRecord
}

func (r *TunnelIfaceRepointer) removeRecord() {
	if err := os.Remove(r.recordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.WithError(err).WithField("record", r.recordFile).Warn("Failed to remove tunnel replacement record.")
	}
}

func repoint(ipVersion int, c IfindexRepointer, rp IfindexReplacement) bool {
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
		return false
	}
	logCtx.WithField("legs", n).Info("Repointed conntrack entries to the replaced tunnel device.")
	return true
}
