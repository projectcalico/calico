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
	"net"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	v4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/qos"
)

// ConnLimitPodInfo describes a pod with connection limits configured.
type ConnLimitPodInfo struct {
	IfIndex         uint32
	HasIngressLimit bool
	HasEgressLimit  bool
}

// ConnLimitPodInfoProvider is a function that returns the current set of
// connection-limited pods, keyed by their IP address (as a 4-byte or 16-byte string).
type ConnLimitPodInfoProvider func() map[string]ConnLimitPodInfo

type connlimitKey struct {
	ifindex   uint32
	direction uint16
}

// ConnLimitScanner is an EntryScannerSynced that periodically recounts active
// TCP connections per interface+direction using the BPF CT map and writes the
// true count to the cali_qos_conn BPF map. This corrects any drift from LRU
// eviction or connection close without explicit decrement.
//
// The BPF dataplane increments the count on new TCP SYN. This scanner
// periodically recounts all established connections and overwrites the count,
// serving as the sole decrement mechanism (connections that close or time out
// simply aren't counted on the next scan).
// connLimitScannerRunEveryN downsamples the scanner relative to the parent CT
// scan loop, which runs every timeouts.ScanPeriod.
//
// N = 1 because the recount is no longer only a drift safety net: an RST no
// longer decrements on the fast path, so this is what returns the slot of an
// RST-closed connection once its entry is purged.
const connLimitScannerRunEveryN = 1

// connLimitQoSMap is the subset of the cali_qos_conn BPF map API that the
// scanner needs. Narrowed from maps.MapWithUpdateWithFlags so tests can
// supply a small fake without taking a dependency on the full Map interface
// (avoids an import cycle with felix/bpf/mock, which itself depends on
// conntrack). The scanner only touches the connection-limit map — packet-
// rate state lives in a separate cali_qos map that the scanner never
// reads or writes; this is what prevents the lost-update race that
// motivated the split (see qos.h).
type connLimitQoSMap interface {
	Get(k []byte) ([]byte, error)
	BatchUpdate(ks, vs [][]byte, flags uint64) (int, error)
}

var (
	_ QueuedEntryScanner  = (*ConnLimitScanner)(nil)
	_ IncompleteScanAware = (*ConnLimitScanner)(nil)
)

type ConnLimitScanner struct {
	qosMap     connLimitQoSMap
	getPodInfo ConnLimitPodInfoProvider
	podInfo    map[string]ConnLimitPodInfo
	counts     map[connlimitKey]uint32
	// family is the IP family this scanner runs over (4 or 6). Used as
	// the family dimension when writing back to the cali_qos_conn map so
	// v4 and v6 each update their own counter, avoiding the dual-stack
	// overwrite that would otherwise happen with a shared map entry.
	family      uint16
	iterCount   int
	skipThisRun bool
	queued      []KeyInterface
	get         EntryGet
	incomplete  bool
}

// NewConnLimitScanner creates a new ConnLimitScanner. family must be either
// qos.IPFamilyV4 (4) or qos.IPFamilyV6 (6) — it identifies which family's
// CT map this scanner is walking and which family's cali_qos_conn entry
// it writes back to.
func NewConnLimitScanner(
	qosMap connLimitQoSMap,
	getPodInfo ConnLimitPodInfoProvider,
	family uint16,
) *ConnLimitScanner {
	return &ConnLimitScanner{
		qosMap:     qosMap,
		getPodInfo: getPodInfo,
		family:     family,
		counts:     make(map[connlimitKey]uint32),
	}
}

// IterationStart satisfies EntryScannerSynced. Downsamples the recount to run
// on iterations 1, 1+N, 1+2N, ... so a recount fires on the first CT scan
// after Felix starts (rather than waiting for the Nth scan).
func (s *ConnLimitScanner) IterationStart() {
	s.iterCount++
	s.skipThisRun = connLimitScannerRunEveryN > 1 && (s.iterCount-1)%connLimitScannerRunEveryN != 0
	if s.skipThisRun {
		return
	}
	s.podInfo = s.getPodInfo()
	s.counts = make(map[connlimitKey]uint32)
	s.queued = s.queued[:0]
	s.incomplete = false
}

// Check satisfies EntryScanner. For each active TCP CT entry, it counts the
// connection against the appropriate interface+direction based on the pod IP
// and opener bit.
func (s *ConnLimitScanner) Check(ctKey KeyInterface, ctVal ValueInterface, get EntryGet) (ScanVerdict, int64) {
	if s.skipThisRun || len(s.podInfo) == 0 {
		return ScanVerdictOK, 0
	}
	s.count(ctKey, ctVal)
	return ScanVerdictOK, 0
}

// CheckQueued defers an entry queued for the BPF cleaner to IterationEnd,
// since the cleaner may yet keep it.
func (s *ConnLimitScanner) CheckQueued(ctKey KeyInterface, get EntryGet) {
	if s.skipThisRun || len(s.podInfo) == 0 || ctKey.Proto() != 6 {
		return
	}
	_, aLimited := s.podInfo[ipToString(ctKey.AddrA())]
	_, bLimited := s.podInfo[ipToString(ctKey.AddrB())]
	if !aLimited && !bLimited {
		return
	}
	s.queued = append(s.queued, ctKey)
	s.get = get
}

// ScanIncomplete keeps the previous counts. A stale count holds slots; a
// partial one frees slots live connections still hold.
func (s *ConnLimitScanner) ScanIncomplete() {
	s.incomplete = true
}

func (s *ConnLimitScanner) count(ctKey KeyInterface, ctVal ValueInterface) {
	if ctKey.Proto() != 6 { // TCP only
		return
	}
	if ctVal.Type() == TypeNATForward {
		return
	}

	data := ctVal.Data()

	// Skip a close both endpoints agreed on; the fast path decremented it.
	// Only DSR takes one FIN as the whole close, because the return leg
	// never reaches this hook (CORE-13478 Failure.6).
	if (ctVal.IsForwardDSR() && data.FINsSeenDSR()) || data.FINsSeen() {
		return
	}

	// No RST state is skipped: a pod emits RSTs at will and would hide its
	// own live connections (CORE-13478 Failure.1).

	// Only count fully established connections.
	if !data.Established() {
		return
	}

	addrA := ctKey.AddrA()
	addrB := ctKey.AddrB()
	ipA := ipToString(addrA)
	ipB := ipToString(addrB)

	podA, podAIsLimited := s.podInfo[ipA]
	podB, podBIsLimited := s.podInfo[ipB]

	if !podAIsLimited && !podBIsLimited {
		return
	}

	aIsOpener := data.A2B.Opener

	// to-wep stamps this when it skips the ingress limit for a local-host
	// source. CORE-13478 Failure.4.
	hostOpened := ctVal.Flags()&v4.FlagHostOrigin != 0

	if podAIsLimited {
		if aIsOpener && podA.HasEgressLimit {
			s.counts[connlimitKey{ifindex: podA.IfIndex, direction: 0}]++
		} else if !aIsOpener && podA.HasIngressLimit && !hostOpened {
			s.counts[connlimitKey{ifindex: podA.IfIndex, direction: 1}]++
		}
	}

	if podBIsLimited {
		if !aIsOpener && podB.HasEgressLimit {
			s.counts[connlimitKey{ifindex: podB.IfIndex, direction: 0}]++
		} else if aIsOpener && podB.HasIngressLimit && !hostOpened {
			s.counts[connlimitKey{ifindex: podB.IfIndex, direction: 1}]++
		}
	}
}

// IterationEnd satisfies EntryScannerSynced. Collects per-entry updates for
// the cali_qos BPF map (preserving all fields except current_count) and
// writes them in a single batch.
func (s *ConnLimitScanner) IterationEnd() {
	if s.skipThisRun {
		return
	}
	if len(s.podInfo) == 0 {
		return
	}
	if s.incomplete {
		log.Warn("ConnLimitScanner: conntrack walk failed; leaving counts unchanged until the next full scan.")
		s.queued = s.queued[:0]
		return
	}

	// This runs after the scan's last BPF cleaner run, so the re-read sees what
	// the cleaner kept.
	for _, k := range s.queued {
		if v, err := s.get(k); err == nil {
			s.count(k, v)
		} else if !maps.IsNotExists(err) {
			log.WithError(err).WithField("key", k).Warn("ConnLimitScanner: failed to re-read an entry queued for cleanup; leaving it uncounted.")
		}
	}
	s.queued = s.queued[:0]

	log.WithField("counts", s.counts).WithField("numPods", len(s.podInfo)).Debug("ConnLimitScanner: recount done")

	batchCap := len(s.counts) + 2*len(s.podInfo)
	batchK := make([][]byte, 0, batchCap)
	batchV := make([][]byte, 0, batchCap)

	appendUpdate := func(ifindex uint32, direction uint16, count uint32) {
		if k, v, changed := s.prepareUpdate(ifindex, direction, count); changed {
			batchK = append(batchK, k)
			batchV = append(batchV, v)
		}
	}

	// Active counts.
	for key, count := range s.counts {
		appendUpdate(key.ifindex, key.direction, uint32(count))
	}

	// Zero out counts for limited pods with no active connections.
	seen := make(map[connlimitKey]bool)
	for _, pod := range s.podInfo {
		if pod.HasIngressLimit {
			key := connlimitKey{ifindex: pod.IfIndex, direction: 1}
			if !seen[key] {
				seen[key] = true
				if _, counted := s.counts[key]; !counted {
					appendUpdate(pod.IfIndex, 1, 0)
				}
			}
		}
		if pod.HasEgressLimit {
			key := connlimitKey{ifindex: pod.IfIndex, direction: 0}
			if !seen[key] {
				seen[key] = true
				if _, counted := s.counts[key]; !counted {
					appendUpdate(pod.IfIndex, 0, 0)
				}
			}
		}
	}

	if len(batchK) == 0 {
		return
	}
	applied, err := s.qosMap.BatchUpdate(batchK, batchV, unix.BPF_F_LOCK)
	if err != nil {
		log.WithError(err).
			WithField("applied", applied).
			WithField("requested", len(batchK)).
			Warn("ConnLimitScanner: BatchUpdate failed; some entries may not have been recounted.")
	}
}

// prepareUpdate reads the existing cali_qos_conn entry and returns the key
// bytes and a new value with current_count replaced by `count` (preserving
// max_connections). Returns changed=false when the existing count already
// matches `count`, or when the read fails. Packet-rate state lives in a
// separate map (cali_qos) that the scanner never touches.
func (s *ConnLimitScanner) prepareUpdate(ifindex uint32, direction uint16, count uint32) (keyBytes, valBytes []byte, changed bool) {
	qosKey := qos.NewKey(ifindex, direction, s.family)
	qosValBytes, err := s.qosMap.Get(qosKey.AsBytes())
	if err != nil {
		if !maps.IsNotExists(err) {
			log.WithField("ifindex", ifindex).WithField("direction", direction).WithError(err).Debug("ConnLimitScanner: error reading cali_qos_conn entry.")
		}
		return nil, nil, false
	}
	existing := qos.ConnValueFromBytes(qosValBytes)
	if existing.CurrentCount() == count {
		return nil, nil, false
	}
	newVal := qos.NewConnValue(existing.MaxConnections(), count)
	return qosKey.AsBytes(), newVal.AsBytes(), true
}

// ipToString converts a net.IP to a string key for map lookup.
func ipToString(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return string(ip4)
	}
	return string(ip.To16())
}
