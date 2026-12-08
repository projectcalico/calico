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
	"net"
	"testing"
	"time"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/conntrack/cleanupv1"
	v4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
	"github.com/projectcalico/calico/felix/bpf/mock"
	"github.com/projectcalico/calico/felix/bpf/qos"
)

// The BPF cleaner frees the slot of the entry it purges; a recount in the
// same pass that still counted that entry would take the slot back.
func TestConnLimitScannerSkipsEntryQueuedForBPFCleaner(t *testing.T) {
	const podIfIndex = 9
	podIP := net.ParseIP("10.65.0.2").To4()
	remoteIP := net.ParseIP("10.65.1.2").To4()

	ctMap := mock.NewMockMap(conntrack.MapParams)
	ctCleanupMap := mock.NewMockMap(cleanupv1.MapParams)
	established := func(opener bool) conntrack.Leg {
		return conntrack.Leg{SynSeen: true, AckSeen: true, Opener: opener}
	}
	addConn := func(remotePort uint16) conntrack.Key {
		k := conntrack.NewKey(conntrack.ProtoTCP, remoteIP, remotePort, podIP, 8055)
		v := conntrack.NewValueNormal(0, 0, established(true), established(false))
		if err := ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
			t.Fatal(err)
		}
		return k
	}
	addConn(40000)
	purged := addConn(40001)

	qosMap := mock.NewMockMap(qos.ConnMapParams)
	qosKey := qos.NewKey(podIfIndex, 1, qos.IPFamilyV4).AsBytes()
	if err := qosMap.Update(qosKey, qos.NewConnValue(4, 2).AsBytes()); err != nil {
		t.Fatal(err)
	}
	connLimit := conntrack.NewConnLimitScanner(qosMap, func() map[string]conntrack.ConnLimitPodInfo {
		return map[string]conntrack.ConnLimitPodInfo{
			string(podIP): {IfIndex: podIfIndex, HasIngressLimit: true},
		}
	}, qos.IPFamilyV4)

	s := conntrack.NewScanner(ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", ctCleanupMap, 4, mock.NewMockBPFCleaner(ctMap, ctCleanupMap),
		deleteKeyScanner{purged}, connLimit)
	s.Scan()

	if ctMap.ContainsKey(purged.AsBytes()) {
		t.Fatal("BPF cleaner did not purge the entry the scanner deleted")
	}
	v, err := qosMap.Get(qosKey)
	if err != nil {
		t.Fatal(err)
	}
	if n := qos.ConnValueFromBytes(v).CurrentCount(); n != 1 {
		t.Errorf("current_count = %d after purging one of two connections, want 1", n)
	}
}

func TestConnLimitScannerSkipsNATEntriesQueuedForBPFCleaner(t *testing.T) {
	const podIfIndex = 9
	podIP := net.ParseIP("10.65.0.2").To4()
	remoteIP := net.ParseIP("10.65.1.2").To4()
	svcIP := net.ParseIP("10.96.0.10").To4()

	ctMap := mock.NewMockMap(conntrack.MapParams)
	ctCleanupMap := mock.NewMockMap(cleanupv1.MapParams)
	established := func(opener bool) conntrack.Leg {
		return conntrack.Leg{SynSeen: true, AckSeen: true, Opener: opener}
	}
	put := func(k conntrack.Key, v conntrack.Value) {
		if err := ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
			t.Fatal(err)
		}
	}
	put(conntrack.NewKey(conntrack.ProtoTCP, remoteIP, 40000, podIP, 8055),
		conntrack.NewValueNormal(0, 0, established(true), established(false)))
	revKey := conntrack.NewKey(conntrack.ProtoTCP, remoteIP, 40001, podIP, 8055)
	fwdKey := conntrack.NewKey(conntrack.ProtoTCP, remoteIP, 40001, svcIP, 80)
	put(revKey, conntrack.NewValueNATReverse(0, 0, established(true), established(false), nil, svcIP, 80))
	put(fwdKey, conntrack.NewValueNATForward(0, 0, revKey))

	qosMap := mock.NewMockMap(qos.ConnMapParams)
	qosKey := qos.NewKey(podIfIndex, 1, qos.IPFamilyV4).AsBytes()
	if err := qosMap.Update(qosKey, qos.NewConnValue(4, 2).AsBytes()); err != nil {
		t.Fatal(err)
	}
	connLimit := conntrack.NewConnLimitScanner(qosMap, func() map[string]conntrack.ConnLimitPodInfo {
		return map[string]conntrack.ConnLimitPodInfo{
			string(podIP): {IfIndex: podIfIndex, HasIngressLimit: true},
		}
	}, qos.IPFamilyV4)

	s := conntrack.NewScanner(ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", ctCleanupMap, 4, mock.NewMockBPFCleaner(ctMap, ctCleanupMap),
		deleteKeyScanner{revKey, fwdKey}, connLimit)
	s.Scan()

	if ctMap.ContainsKey(revKey.AsBytes()) || ctMap.ContainsKey(fwdKey.AsBytes()) {
		t.Fatal("BPF cleaner did not purge the NAT pair the scanner deleted")
	}
	v, err := qosMap.Get(qosKey)
	if err != nil {
		t.Fatal(err)
	}
	if n := qos.ConnValueFromBytes(v).CurrentCount(); n != 1 {
		t.Errorf("current_count = %d after purging the service connection, want 1", n)
	}
}

// Workload removal flags RSTs in one scan only; a queued entry may yet survive.
func TestScannerFlagsRSTOnEntryQueuedForBPFCleaner(t *testing.T) {
	podIP := net.ParseIP("10.65.0.2").To4()
	remoteIP := net.ParseIP("10.65.1.2").To4()

	ctMap := mock.NewMockMap(conntrack.MapParams)
	ctCleanupMap := mock.NewMockMap(cleanupv1.MapParams)
	established := func(opener bool) conntrack.Leg {
		return conntrack.Leg{SynSeen: true, AckSeen: true, Opener: opener}
	}
	k := conntrack.NewKey(conntrack.ProtoTCP, remoteIP, 40000, podIP, 8055)
	v := conntrack.NewValueNormal(0, 0, established(true), established(false))
	if err := ctMap.Update(k.AsBytes(), v.AsBytes()); err != nil {
		t.Fatal(err)
	}

	ipCh := make(chan string, 1)
	wrs := conntrack.NewWorkloadRemoveScannerTCP(ipCh)
	defer wrs.Stop()
	ipCh <- podIP.String()
	deadline := time.Now().Add(5 * time.Second)
	for wrs.NumIPsPending() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("workload removal never reached the scanner")
		}
		time.Sleep(time.Millisecond)
	}

	s := conntrack.NewScanner(ctMap, conntrack.KeyFromBytes, conntrack.ValueFromBytes,
		nil, "Disabled", ctCleanupMap, 4, revivingCleaner{},
		deleteKeyScanner{k}, wrs)
	s.Scan()

	raw, err := ctMap.Get(k.AsBytes())
	if err != nil {
		t.Fatalf("revived entry is gone: %v", err)
	}
	if conntrack.ValueFromBytes(raw).Flags()&v4.FlagSendRST == 0 {
		t.Error("revived entry to a removed workload is not flagged for RST")
	}
}

type deleteKeyScanner []conntrack.Key

func (d deleteKeyScanner) Check(k conntrack.KeyInterface, v conntrack.ValueInterface, _ conntrack.EntryGet) (conntrack.ScanVerdict, int64) {
	for _, key := range d {
		if string(k.AsBytes()) == string(key.AsBytes()) {
			return conntrack.ScanVerdictDelete, v.LastSeen()
		}
	}
	return conntrack.ScanVerdictOK, v.LastSeen()
}

// revivingCleaner keeps every queued entry, as the real cleaner does once
// traffic has bumped last_seen.
type revivingCleaner struct{}

func (revivingCleaner) Run(...conntrack.RunOpt) (*conntrack.CleanupContext, error) {
	return &conntrack.CleanupContext{}, nil
}

func (revivingCleaner) Close() error { return nil }
