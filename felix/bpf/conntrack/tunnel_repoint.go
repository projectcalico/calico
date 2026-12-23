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

// TunnelIfindexDir holds a file per tunnel device; /var/run, like conntrack, does not survive a reboot.
const TunnelIfindexDir = "/var/run/calico/bpf/tunnel-ifindex"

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
	pending []deviceReplacement

	// dir has each device's ifindex that its legs point to, so a restarted Felix finishes an interrupted repoint.
	dir string
	// seen is each device's ifindex as last reported.
	seen map[string]int
}

type deviceReplacement struct {
	device string
	IfindexReplacement
}

func NewTunnelIfaceRepointer(dir string) *TunnelIfaceRepointer {
	return &TunnelIfaceRepointer{
		families: map[int]IfindexRepointer{},
		dir:      dir,
		seen:     map[string]int{},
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

// OnTunnelIfindex is called from the tunnel device goroutines whenever a device's ifindex changes, first sight included.
func (r *TunnelIfaceRepointer) OnTunnelIfindex(device string, ifindex int) {
	r.lock.Lock()
	defer r.lock.Unlock()

	old, ok := r.seen[device]
	if !ok {
		old = r.readIfindex(device)
	}
	r.seen[device] = ifindex
	if old == ifindex {
		return
	}
	if old == noRecord {
		r.writeIfindex(device, ifindex)
		return
	}

	log.WithFields(log.Fields{"device": device, "oldIfindex": old, "newIfindex": ifindex}).Info(
		"Tunnel device replaced; repointing its conntrack entries.")
	rp := deviceReplacement{device: device, IfindexReplacement: IfindexReplacement{OldIfindex: old, NewIfindex: ifindex}}
	if !r.started {
		r.pending = append(r.pending, rp)
		return
	}
	r.repointAll(rp)
}

func (r *TunnelIfaceRepointer) repointAll(rp deviceReplacement) {
	if len(r.families) == 0 {
		log.WithFields(log.Fields{"device": rp.device, "oldIfindex": rp.OldIfindex, "newIfindex": rp.NewIfindex}).Error(
			"No conntrack cleaner to repoint the replaced tunnel device with; established flows through it may stay stuck.")
		return
	}
	ok := true
	for ipVersion, c := range r.families {
		ok = repoint(ipVersion, c, rp.IfindexReplacement) && ok
	}
	if ok {
		// A failed repoint keeps the old ifindex, so the next Felix start retries it.
		r.writeIfindex(rp.device, rp.NewIfindex)
	}
}

func (r *TunnelIfaceRepointer) readIfindex(device string) int {
	file := filepath.Join(r.dir, device)
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return noRecord
	}
	ifindex, perr := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || perr != nil {
		log.WithError(errors.Join(err, perr)).WithField("file", file).Warn("Ignoring unreadable tunnel ifindex file.")
		return noRecord
	}
	return ifindex
}

func (r *TunnelIfaceRepointer) writeIfindex(device string, ifindex int) {
	if err := writeFileAtomic(filepath.Join(r.dir, device), []byte(strconv.Itoa(ifindex))); err != nil {
		log.WithError(err).WithField("device", device).Warn(
			"Failed to record the tunnel device ifindex; a Felix restart during its repoint will not finish it.")
	}
}

func writeFileAtomic(file string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return fmt.Errorf("failed to create the directory of %s: %w", file, err)
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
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
