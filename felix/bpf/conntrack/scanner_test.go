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

package conntrack_test

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/conntrack/cleanupv1"
	v4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/mock"
	"github.com/projectcalico/calico/felix/bpf/qos"
)

var (
	scanTestPodIP    = net.ParseIP("10.65.0.2").To4()
	scanTestRemoteIP = net.ParseIP("10.65.1.2").To4()
	scanTestSvcIP    = net.ParseIP("10.96.0.10").To4()
)

// TestConnLimitScannerSkipsEntryQueuedForBPFCleaner checks the recount leaves
// out an entry the cleaner purges, so it does not take back the freed slot.
func TestConnLimitScannerSkipsEntryQueuedForBPFCleaner(t *testing.T) {
	f := newConnLimitScanFixture(t)
	f.addConn(40000)
	purged := f.addConn(40001)

	f.scan(mock.NewMockBPFCleaner(f.ctMap, f.ctCleanupMap), deleteKeyScanner{purged})

	if f.ctMap.ContainsKey(purged.AsBytes()) {
		t.Fatal("BPF cleaner did not purge the entry the scanner deleted")
	}
	if n := f.currentCount(); n != 1 {
		t.Errorf("current_count = %d after purging one of two connections, want 1", n)
	}
}

// TestConnLimitScannerSkipsNATEntriesQueuedForBPFCleaner gives the NAT pair
// distinct last_seen values so the scanner pairs them before queuing.
func TestConnLimitScannerSkipsNATEntriesQueuedForBPFCleaner(t *testing.T) {
	f := newConnLimitScanFixture(t)
	f.addConn(40000)
	revKey := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, 40001, scanTestPodIP, 8055)
	fwdKey := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, 40001, scanTestSvcIP, 80)
	f.put(revKey, conntrack.NewValueNATReverse(7, 0, established(true), established(false), nil, scanTestSvcIP, 80))
	f.put(fwdKey, conntrack.NewValueNATForward(5, 0, revKey))

	f.scan(mock.NewMockBPFCleaner(f.ctMap, f.ctCleanupMap), deleteKeyScanner{revKey, fwdKey})

	if f.ctMap.ContainsKey(revKey.AsBytes()) || f.ctMap.ContainsKey(fwdKey.AsBytes()) {
		t.Fatal("BPF cleaner did not purge the NAT pair the scanner deleted")
	}
	if n := f.currentCount(); n != 1 {
		t.Errorf("current_count = %d after purging the service connection, want 1", n)
	}
}

// TestConnLimitScannerSkipsPurgedEntryFlaggedForRST checks an RST flag on a
// purged entry does not bring its slot back.
func TestConnLimitScannerSkipsPurgedEntryFlaggedForRST(t *testing.T) {
	f := newConnLimitScanFixture(t)
	f.addConn(40000)
	purged := f.addConn(40001)

	f.scan(mock.NewMockBPFCleaner(f.ctMap, f.ctCleanupMap), deleteKeyScanner{purged}, removedPodScanner(t, scanTestRemoteIP))

	if n := f.currentCount(); n != 1 {
		t.Errorf("current_count = %d after purging one of two connections, want 1", n)
	}
}

// TestConnLimitScannerCountsQueuedEntryTheCleanerKeeps covers an entry that
// traffic revives between queuing and the cleaner run.
func TestConnLimitScannerCountsQueuedEntryTheCleanerKeeps(t *testing.T) {
	f := newConnLimitScanFixture(t)
	f.addConn(40000)
	revived := f.addConn(40001)

	f.scan(revivingCleaner{}, deleteKeyScanner{revived})

	if n := f.currentCount(); n != 2 {
		t.Errorf("current_count = %d with both connections still in the CT map, want 2", n)
	}
}

// TestConnLimitScannerCountsQueuedEntriesWhenCleanerFails checks a failed
// cleaner run releases no slot.
func TestConnLimitScannerCountsQueuedEntriesWhenCleanerFails(t *testing.T) {
	f := newConnLimitScanFixture(t)
	a := f.addConn(40000)
	b := f.addConn(40001)

	f.scan(&failingCleaner{}, deleteKeyScanner{a, b})

	if n := f.currentCount(); n != 2 {
		t.Errorf("current_count = %d with both connections still in the CT map, want 2", n)
	}
}

// TestConnLimitScannerKeepsCountWhenWalkFails checks a failed CT walk does not
// overwrite the count with one built from part of the map.
func TestConnLimitScannerKeepsCountWhenWalkFails(t *testing.T) {
	f := newConnLimitScanFixture(t)
	f.addConn(40000)
	f.ctMap.IterErr = errors.New("injected walk failure")

	f.scan(mock.NewMockBPFCleaner(f.ctMap, f.ctCleanupMap), deleteKeyScanner{})

	if n := f.currentCount(); n != 3 {
		t.Errorf("current_count = %d after a failed walk, want the previous 3", n)
	}
}

// TestScannerFlagsRSTOnEntryQueuedForBPFCleaner checks workload removal still
// sees a queued entry. It flags RSTs in one scan only.
func TestScannerFlagsRSTOnEntryQueuedForBPFCleaner(t *testing.T) {
	ctMap := mock.NewMockMap(conntrack.MapParams)
	ctCleanupMap := mock.NewMockMap(cleanupv1.MapParams)
	k := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, 40000, scanTestPodIP, 8055)
	v := conntrack.NewValueNormal(0, 0, established(true), established(false))
	if err := ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
		t.Fatal(err)
	}

	conntrack.NewScanner(ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", ctCleanupMap, 4, revivingCleaner{},
		deleteKeyScanner{k}, removedPodScanner(t, scanTestPodIP)).Scan()

	raw, err := ctMap.Get(k.AsBytes())
	if err != nil {
		t.Fatalf("revived entry is gone: %v", err)
	}
	if conntrack.ValueFromBytes(raw).Flags()&v4.FlagSendRST == 0 {
		t.Error("revived entry to a removed workload is not flagged for RST")
	}
}

// TestScannerRSTDoesNotRecreatePurgedEntry checks the RST flag write does not
// bring back an entry the BPF cleaner purged in the same scan.
func TestScannerRSTDoesNotRecreatePurgedEntry(t *testing.T) {
	ctMap := mock.NewMockMap(conntrack.MapParams)
	ctCleanupMap := mock.NewMockMap(cleanupv1.MapParams)
	k := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, 40000, scanTestPodIP, 8055)
	v := conntrack.NewValueNormal(0, 0, established(true), established(false))
	if err := ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
		t.Fatal(err)
	}

	conntrack.NewScanner(ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", ctCleanupMap, 4, mock.NewMockBPFCleaner(ctMap, ctCleanupMap),
		deleteKeyScanner{k}, removedPodScanner(t, scanTestPodIP)).Scan()

	if ctMap.ContainsKey(k.AsBytes()) {
		t.Error("RST flag write re-created the entry the BPF cleaner purged")
	}
}

// TestScannerRSTKeepsStateOfRevivedEntry checks the RST flag lands on the
// entry's current value, not the one read before traffic revived it.
func TestScannerRSTKeepsStateOfRevivedEntry(t *testing.T) {
	ctMap := mock.NewMockMap(conntrack.MapParams)
	ctCleanupMap := mock.NewMockMap(cleanupv1.MapParams)
	k := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, 40000, scanTestPodIP, 8055)
	v := conntrack.NewValueNormal(0, 0, established(true), established(false))
	if err := ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
		t.Fatal(err)
	}
	revived := conntrack.NewValueNormal(99, 0, established(true), established(false))
	cleaner := revivingCleaner{revive: func() {
		if err := ctMap.Update(k.AsBytes(), revived.AsBytes()); err != nil {
			t.Fatal(err)
		}
	}}

	conntrack.NewScanner(ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", ctCleanupMap, 4, cleaner,
		deleteKeyScanner{k}, removedPodScanner(t, scanTestPodIP)).Scan()

	raw, err := ctMap.Get(k.AsBytes())
	if err != nil {
		t.Fatalf("revived entry is gone: %v", err)
	}
	got := conntrack.ValueFromBytes(raw)
	if got.LastSeen() != 99 {
		t.Errorf("last_seen = %d, want the revived 99", got.LastSeen())
	}
	if got.Flags()&v4.FlagSendRST == 0 {
		t.Error("revived entry to a removed workload is not flagged for RST")
	}
}

// TestScannerRSTKeepsBPFCloseOfLiveEntry checks the RST flag does not undo a
// close BPF recorded during the scan, or its connlimit decrement claim.
func TestScannerRSTKeepsBPFCloseOfLiveEntry(t *testing.T) {
	f := newConnLimitScanFixture(t)
	k := f.addConn(40000)
	closed := conntrack.NewValueNormal(99, v4.FlagConnLimitDec,
		conntrack.Leg{SynSeen: true, AckSeen: true, FinSeen: true, Opener: true},
		conntrack.Leg{SynSeen: true, AckSeen: true, FinSeen: true})
	bpfClose := bpfWriteScanner(func() { f.put(k, closed) })

	f.scan(mock.NewMockBPFCleaner(f.ctMap, f.ctCleanupMap), bpfClose, removedPodScanner(t, scanTestRemoteIP))

	raw, err := f.ctMap.Get(k.AsBytes())
	if err != nil {
		t.Fatalf("entry is gone: %v", err)
	}
	got := conntrack.ValueFromBytes(raw)
	if !got.Data().FINsSeen() || got.Flags()&v4.FlagConnLimitDec == 0 {
		t.Errorf("RST write undid the close: FINs=%v connlimit-dec=%v, want both",
			got.Data().FINsSeen(), got.Flags()&v4.FlagConnLimitDec != 0)
	}
	if got.Flags()&v4.FlagSendRST == 0 {
		t.Error("entry to a removed workload is not flagged for RST")
	}
}

// TestScannerFlagsRSTWhenWalkFailsLate checks entries visited before a walk
// error still get their RST, since workload removal forgets the IP afterwards.
func TestScannerFlagsRSTWhenWalkFailsLate(t *testing.T) {
	ctMap := failLateMap{mock.NewMockMap(conntrack.MapParams)}
	ctCleanupMap := mock.NewMockMap(cleanupv1.MapParams)
	live := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, 40000, scanTestPodIP, 8055)
	queued := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, 40001, scanTestPodIP, 8055)
	for _, k := range []conntrack.Key{live, queued} {
		v := conntrack.NewValueNormal(0, 0, established(true), established(false))
		if err := ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
			t.Fatal(err)
		}
	}

	conntrack.NewScanner(ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", ctCleanupMap, 4, mock.NewMockBPFCleaner(ctMap.Map, ctCleanupMap),
		deleteKeyScanner{queued}, removedPodScanner(t, scanTestPodIP)).Scan()

	for name, k := range map[string]conntrack.Key{"live": live, "queued": queued} {
		raw, err := ctMap.Get(k.AsBytes())
		if err != nil {
			t.Fatalf("%s entry is gone: %v", name, err)
		}
		if conntrack.ValueFromBytes(raw).Flags()&v4.FlagSendRST == 0 {
			t.Errorf("%s entry to a removed workload is not flagged for RST after the walk failed", name)
		}
	}
}

// failLateMap visits every entry, then fails the walk.
type failLateMap struct {
	*mock.Map
}

func (m failLateMap) Iter(f maps.IterCallback) error {
	if err := m.Map.Iter(f); err != nil {
		return err
	}
	return errors.New("injected walk failure after the last entry")
}

// removedPodScanner returns a workload removal scanner that has already taken
// in the removal of the workload with this IP.
func removedPodScanner(t *testing.T, ip net.IP) *conntrack.WorkloadRemoveScannerTCP {
	ipCh := make(chan string, 1)
	wrs := conntrack.NewWorkloadRemoveScannerTCP(ipCh)
	t.Cleanup(wrs.Stop)
	ipCh <- ip.String()
	deadline := time.Now().Add(5 * time.Second)
	for wrs.NumIPsPending() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("workload removal never reached the scanner")
		}
		time.Sleep(time.Millisecond)
	}
	return wrs
}

const scanTestPodIfIndex = 9

type connLimitScanFixture struct {
	t            *testing.T
	ctMap        *mock.Map
	ctCleanupMap *mock.Map
	qosMap       *mock.Map
	qosKey       []byte
}

// newConnLimitScanFixture limits ingress to the pod, starting from a stale
// count so every test proves the recount wrote it.
func newConnLimitScanFixture(t *testing.T) *connLimitScanFixture {
	f := &connLimitScanFixture{
		t:            t,
		ctMap:        mock.NewMockMap(conntrack.MapParams),
		ctCleanupMap: mock.NewMockMap(cleanupv1.MapParams),
		qosMap:       mock.NewMockMap(qos.ConnMapParams),
		qosKey:       qos.NewKey(scanTestPodIfIndex, 1, qos.IPFamilyV4).AsBytes(),
	}
	if err := f.qosMap.Update(f.qosKey, qos.NewConnValue(4, 3).AsBytes()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *connLimitScanFixture) scan(cleaner conntrack.Cleaner, before ...conntrack.EntryScanner) {
	connLimit := conntrack.NewConnLimitScanner(f.qosMap, func() map[string]conntrack.ConnLimitPodInfo {
		return map[string]conntrack.ConnLimitPodInfo{
			string(scanTestPodIP): {IfIndex: scanTestPodIfIndex, HasIngressLimit: true},
		}
	}, qos.IPFamilyV4)
	conntrack.NewScanner(f.ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", f.ctCleanupMap, 4, cleaner, append(before, connLimit)...).Scan()
}

func (f *connLimitScanFixture) addConn(remotePort uint16) conntrack.Key {
	k := conntrack.NewKey(conntrack.ProtoTCP, scanTestRemoteIP, remotePort, scanTestPodIP, 8055)
	f.put(k, conntrack.NewValueNormal(0, 0, established(true), established(false)))
	return k
}

func (f *connLimitScanFixture) put(k conntrack.Key, v conntrack.Value) {
	if err := f.ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *connLimitScanFixture) currentCount() uint32 {
	v, err := f.qosMap.Get(f.qosKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return qos.ConnValueFromBytes(v).CurrentCount()
}

func established(opener bool) conntrack.Leg {
	return conntrack.Leg{SynSeen: true, AckSeen: true, Opener: opener}
}

// deleteKeyScanner deletes the given keys. As in real NAT expiry, it hands a
// NAT forward entry its reverse entry's last_seen.
type deleteKeyScanner []conntrack.Key

func (d deleteKeyScanner) Check(k conntrack.KeyInterface, v conntrack.ValueInterface, get conntrack.EntryGet) (conntrack.ScanVerdict, int64) {
	for _, key := range d {
		if string(k.AsBytes()) != string(key.AsBytes()) {
			continue
		}
		if v.Type() == conntrack.TypeNATForward {
			if rev, err := get(v.ReverseNATKey()); err == nil {
				return conntrack.ScanVerdictDelete, rev.LastSeen()
			}
		}
		return conntrack.ScanVerdictDelete, v.LastSeen()
	}
	return conntrack.ScanVerdictOK, v.LastSeen()
}

// bpfWriteScanner plays a BPF write that lands after the walk read the entry.
type bpfWriteScanner func()

func (w bpfWriteScanner) Check(_ conntrack.KeyInterface, v conntrack.ValueInterface, _ conntrack.EntryGet) (conntrack.ScanVerdict, int64) {
	w()
	return conntrack.ScanVerdictOK, v.LastSeen()
}

// revivingCleaner keeps every queued entry, as the real cleaner does once
// traffic has bumped last_seen. revive, if set, plays that traffic.
type revivingCleaner struct {
	revive func()
}

func (c revivingCleaner) Run(...conntrack.RunOpt) (*conntrack.CleanupContext, error) {
	if c.revive != nil {
		c.revive()
	}
	return &conntrack.CleanupContext{}, nil
}

func (revivingCleaner) Close() error { return nil }
