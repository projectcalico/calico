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

func TestTunnelIfaceRepointerQueuesUntilStart(t *testing.T) {
	RegisterTestingT(t)
	r := conntrack.NewTunnelIfaceRepointer(filepath.Join(t.TempDir(), "vxlan-replace"))

	r.OnTunnelReplaced(10, 20)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.OnTunnelReplaced(20, 30)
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
	r := conntrack.NewTunnelIfaceRepointer(filepath.Join(t.TempDir(), "vxlan-replace"))
	v4 := &fakeRepointer{}
	v6 := &fakeRepointer{err: errors.New("boom")}
	r.AddFamily(4, v4)
	r.AddFamily(6, v6)
	r.Start()

	r.OnTunnelReplaced(10, 20)
	Expect(v4.calls).To(Equal([]conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}}))
	Expect(v6.calls).To(Equal([]conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}}))

	r.OnTunnelReplaced(20, 30)
	Expect(v4.calls).To(HaveLen(2), "each replacement after Start is repointed once, not replayed")
}

func TestTunnelIfaceRepointerRemovesRecordOnlyAfterRepoint(t *testing.T) {
	RegisterTestingT(t)
	record := filepath.Join(t.TempDir(), "vxlan-replace")
	r := conntrack.NewTunnelIfaceRepointer(record)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)

	Expect(r.RecordReplacing(10)).To(Succeed())
	Expect(os.ReadFile(record)).To(Equal([]byte("10")))
	r.OnTunnelReplaced(10, 20)
	Expect(record).To(BeAnExistingFile(), "not repointed before Start")

	r.Start()
	Expect(v4.calls).To(Equal([]conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}}))
	Expect(record).NotTo(BeAnExistingFile())
}

func TestTunnelIfaceRepointerKeepsRecordWhenRepointFails(t *testing.T) {
	RegisterTestingT(t)
	record := filepath.Join(t.TempDir(), "vxlan-replace")
	r := conntrack.NewTunnelIfaceRepointer(record)
	r.AddFamily(4, &fakeRepointer{})
	r.AddFamily(6, &fakeRepointer{err: errors.New("boom")})
	r.Start()

	Expect(r.RecordReplacing(10)).To(Succeed())
	r.OnTunnelReplaced(10, 20)
	Expect(record).To(BeAnExistingFile(), "the next Felix start retries it")
}

func TestTunnelIfaceRepointerResumesUnfinishedReplacement(t *testing.T) {
	RegisterTestingT(t)
	record := filepath.Join(t.TempDir(), "vxlan-replace")
	Expect(conntrack.NewTunnelIfaceRepointer(record).RecordReplacing(10)).To(Succeed())

	// A restarted Felix.
	r := conntrack.NewTunnelIfaceRepointer(record)
	r.ResumeReplacing(20)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.Start()

	Expect(v4.calls).To(Equal([]conntrack.IfindexReplacement{{OldIfindex: 10, NewIfindex: 20}}))
	Expect(record).NotTo(BeAnExistingFile())
}

func TestTunnelIfaceRepointerDropsRecordOfUndeletedDevice(t *testing.T) {
	RegisterTestingT(t)
	record := filepath.Join(t.TempDir(), "vxlan-replace")
	Expect(conntrack.NewTunnelIfaceRepointer(record).RecordReplacing(10)).To(Succeed())

	r := conntrack.NewTunnelIfaceRepointer(record)
	r.ResumeReplacing(10)
	v4 := &fakeRepointer{}
	r.AddFamily(4, v4)
	r.Start()

	Expect(v4.calls).To(BeEmpty())
	Expect(record).NotTo(BeAnExistingFile())
}

func TestTunnelIfaceRepointerKeepsRecordWithoutFamilies(t *testing.T) {
	RegisterTestingT(t)
	record := filepath.Join(t.TempDir(), "vxlan-replace")
	r := conntrack.NewTunnelIfaceRepointer(record)
	r.Start()

	Expect(r.RecordReplacing(10)).To(Succeed())
	r.OnTunnelReplaced(10, 20)
	Expect(record).To(BeAnExistingFile(), "nothing was repointed")
}
