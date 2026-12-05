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

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/conntrack/cleanupv1"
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
		deleteKeyScanner{key: purged}, connLimit)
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

type deleteKeyScanner struct {
	key conntrack.Key
}

func (d deleteKeyScanner) Check(k conntrack.KeyInterface, v conntrack.ValueInterface, _ conntrack.EntryGet) (conntrack.ScanVerdict, int64) {
	if string(k.AsBytes()) == string(d.key.AsBytes()) {
		return conntrack.ScanVerdictDelete, v.LastSeen()
	}
	return conntrack.ScanVerdictOK, v.LastSeen()
}
