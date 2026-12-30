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
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
)

type fakeRepointer struct {
	calls []conntrack.IfindexReplacement
	err   error
}

func (f *fakeRepointer) RepointIfindex(oldIfindex, newIfindex int) (int, error) {
	f.calls = append(f.calls, conntrack.IfindexReplacement{OldIfindex: oldIfindex, NewIfindex: newIfindex})
	return 1, f.err
}

const dev = "vxlan.calico"

func ifindexFile(t *testing.T) (dir, file string) {
	dir = t.TempDir()
	return dir, filepath.Join(dir, dev)
}

func TestTunnelIfaceRepointerQueuesUntilStart(t *testing.T) {
	RegisterTestingT(t)
	dir, _ := ifindexFile(t)
	r := conntrack.NewTunnelIfaceRepointer(dir)

	r.OnTunnelIfindex(dev, 10)
	r.OnTunnelIfindex(dev, 20)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.OnTunnelIfindex(dev, 30)
	v6 := &fakeRepointer{}
	r.AddFamily(6, v6)
	Expect(v4.calls).To(BeEmpty())
	Expect(v6.calls).To(BeEmpty())

	r.Start()
	want := []conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}, {OldIfindex: 20, NewIfindex: 30}}
	Expect(v4.calls).To(Equal(want))
	Expect(v6.calls).To(Equal(want))
}

func TestTunnelIfaceRepointerRepointsAllFamiliesAfterStart(t *testing.T) {
	RegisterTestingT(t)
	dir, _ := ifindexFile(t)
	r := conntrack.NewTunnelIfaceRepointer(dir)
	v4 := &fakeRepointer{}
	v6 := &fakeRepointer{err: errors.New("boom")}
	r.AddFamily(4, v4)
	r.AddFamily(6, v6)
	r.Start()

	r.OnTunnelIfindex(dev, 10)
	r.OnTunnelIfindex(dev, 20)
	Expect(v4.calls).To(Equal([]conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}}))
	Expect(v6.calls).To(Equal([]conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}}))

	r.OnTunnelIfindex(dev, 30)
	Expect(v4.calls).To(HaveLen(2), "each replacement after Start is repointed once, not replayed")
}

func TestTunnelIfaceRepointerRecordsFirstSight(t *testing.T) {
	RegisterTestingT(t)
	dir, file := ifindexFile(t)
	r := conntrack.NewTunnelIfaceRepointer(dir)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.Start()

	r.OnTunnelIfindex(dev, 10)
	Expect(v4.calls).To(BeEmpty())
	Expect(os.ReadFile(file)).To(Equal([]byte("10")))
}

func TestTunnelIfaceRepointerRecordsOnlyAfterRepoint(t *testing.T) {
	RegisterTestingT(t)
	dir, file := ifindexFile(t)
	r := conntrack.NewTunnelIfaceRepointer(dir)
	r.AddFamily(4, &fakeRepointer{})

	r.OnTunnelIfindex(dev, 10)
	r.OnTunnelIfindex(dev, 20)
	Expect(os.ReadFile(file)).To(Equal([]byte("10")), "not repointed before Start")

	r.Start()
	Expect(os.ReadFile(file)).To(Equal([]byte("20")))
}

func TestTunnelIfaceRepointerKeepsOldIfindexWhenRepointFails(t *testing.T) {
	RegisterTestingT(t)
	dir, file := ifindexFile(t)
	r := conntrack.NewTunnelIfaceRepointer(dir)
	r.AddFamily(4, &fakeRepointer{})
	r.AddFamily(6, &fakeRepointer{err: errors.New("boom")})
	r.Start()

	r.OnTunnelIfindex(dev, 10)
	r.OnTunnelIfindex(dev, 20)
	Expect(os.ReadFile(file)).To(Equal([]byte("10")), "the next Felix start retries it")
}

func TestTunnelIfaceRepointerKeepsOldIfindexWithoutFamilies(t *testing.T) {
	RegisterTestingT(t)
	dir, file := ifindexFile(t)
	r := conntrack.NewTunnelIfaceRepointer(dir)
	r.Start()

	r.OnTunnelIfindex(dev, 10)
	r.OnTunnelIfindex(dev, 20)
	Expect(os.ReadFile(file)).To(Equal([]byte("10")), "nothing was repointed")
}

func TestTunnelIfaceRepointerRepointsDeviceReplacedAcrossRestart(t *testing.T) {
	RegisterTestingT(t)
	dir, file := ifindexFile(t)
	conntrack.NewTunnelIfaceRepointer(dir).OnTunnelIfindex(dev, 10)

	// A restarted Felix finds another device, replaced by itself before the repoint or by someone else.
	r := conntrack.NewTunnelIfaceRepointer(dir)
	r.OnTunnelIfindex(dev, 20)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.Start()

	Expect(v4.calls).To(Equal([]conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}}))
	Expect(os.ReadFile(file)).To(Equal([]byte("20")))
}

func TestTunnelIfaceRepointerSkipsUnchangedDeviceAcrossRestart(t *testing.T) {
	RegisterTestingT(t)
	dir, _ := ifindexFile(t)
	conntrack.NewTunnelIfaceRepointer(dir).OnTunnelIfindex(dev, 10)

	r := conntrack.NewTunnelIfaceRepointer(dir)
	r.OnTunnelIfindex(dev, 10)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.Start()

	Expect(v4.calls).To(BeEmpty())
}

func TestTunnelIfaceRepointerTracksDevicesSeparately(t *testing.T) {
	RegisterTestingT(t)
	dir, _ := ifindexFile(t)
	r := conntrack.NewTunnelIfaceRepointer(dir)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.Start()

	r.OnTunnelIfindex(dev, 10)
	r.OnTunnelIfindex("wireguard.cali", 11)
	Expect(v4.calls).To(BeEmpty())
	Expect(os.ReadFile(filepath.Join(dir, "wireguard.cali"))).To(Equal([]byte("11")))
}
