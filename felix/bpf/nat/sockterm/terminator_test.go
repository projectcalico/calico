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

package sockterm

import (
	"context"
	"net"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"golang.org/x/sys/unix"

	"github.com/projectcalico/calico/felix/bpf/mock"
	"github.com/projectcalico/calico/felix/bpf/nat"
)

type fakeDiag struct {
	socks     []Socket
	destroyed []uint64
	err       map[uint64]error
}

func (d *fakeDiag) ConnectedUDP(peer net.IP, port uint16) ([]Socket, error) {
	var out []Socket
	for _, s := range d.socks {
		if peer == nil || s.Dst.Equal(peer) && s.DstPort == port {
			out = append(out, s)
		}
	}
	return out, nil
}

func (d *fakeDiag) Destroy(s Socket) error {
	if err := d.err[s.Cookie]; err != nil {
		return err
	}
	d.destroyed = append(d.destroyed, s.Cookie)
	return nil
}

func sock(cookie uint64, dst string, port uint16) Socket {
	return Socket{Family: unix.AF_INET, Src: net.ParseIP("10.0.0.1"), SrcPort: 40000, Dst: net.ParseIP(dst), DstPort: port, Cookie: cookie}
}

func ep(ip string, port uint16) Endpoint {
	return Endpoint{IP: net.ParseIP(ip), Port: port}
}

func srmsg(m *mock.Map, cookie uint64, backend, frontend Endpoint) {
	k := nat.NewSendRecvMsgKey(cookie, backend.IP, backend.Port)
	var v nat.SendRecvMsgValue
	copy(v[0:4], frontend.IP.To4())
	v[4] = byte(frontend.Port >> 8)
	v[5] = byte(frontend.Port)
	_ = m.Update(k[:], v[:])
}

func TestBackendGoneOwnership(t *testing.T) {
	RegisterTestingT(t)

	svc := ep("10.96.0.10", 53)
	other := ep("10.96.0.20", 53)
	backend := ep("192.168.1.5", 5353)

	v4 := mock.NewMockMap(nat.SendRecvMsgMapParameters)
	srmsg(v4, 1, backend, svc)   // translated through the service: destroyed
	srmsg(v4, 2, backend, other) // through another service sharing the backend: skipped
	// cookie 3 has no entry: a direct connection, skipped
	srmsg(v4, 4, ep("192.168.1.6", 5353), svc) // different backend: not a candidate

	d := &fakeDiag{socks: []Socket{
		sock(1, "192.168.1.5", 5353),
		sock(2, "192.168.1.5", 5353),
		sock(3, "192.168.1.5", 5353),
		sock(4, "192.168.1.6", 5353),
	}}

	res, err := New(d, SendRecvOwners{V4: v4}).BackendGone(svc, backend)
	Expect(err).NotTo(HaveOccurred())
	Expect(res).To(Equal(Result{Destroyed: 1, Skipped: 2}))
	Expect(d.destroyed).To(Equal([]uint64{1}))
}

func TestBackendGoneDestroyErrors(t *testing.T) {
	RegisterTestingT(t)

	svc := ep("10.96.0.10", 53)
	backend := ep("192.168.1.5", 5353)

	v4 := mock.NewMockMap(nat.SendRecvMsgMapParameters)
	for c := uint64(1); c <= 3; c++ {
		srmsg(v4, c, backend, svc)
	}
	d := &fakeDiag{
		socks: []Socket{sock(1, "192.168.1.5", 5353), sock(2, "192.168.1.5", 5353), sock(3, "192.168.1.5", 5353)},
		err:   map[uint64]error{1: unix.ENOENT, 2: unix.EOPNOTSUPP},
	}

	res, err := New(d, SendRecvOwners{V4: v4}).BackendGone(svc, backend)
	Expect(err).NotTo(HaveOccurred())
	Expect(res).To(Equal(Result{Destroyed: 1}))
	Expect(d.destroyed).To(Equal([]uint64{3}))
}

func TestSendRecvOwnersV6(t *testing.T) {
	RegisterTestingT(t)

	backend := ep("fd00::5", 5353)
	v6 := mock.NewMockMap(nat.SendRecvMsgMapV6Parameters)
	k := nat.NewSendRecvMsgKeyV6(7, backend.IP, backend.Port)
	var v nat.SendRecvMsgValueV6
	copy(v[0:16], net.ParseIP("fd00:96::10"))
	v[16], v[17] = 0, 53
	Expect(v6.Update(k[:], v[:])).To(Succeed())

	o := SendRecvOwners{V6: v6}
	fe, ok := o.Frontend(7, backend)
	Expect(ok).To(BeTrue())
	Expect(fe.IP.Equal(net.ParseIP("fd00:96::10"))).To(BeTrue())
	Expect(fe.Port).To(Equal(uint16(53)))

	_, ok = o.Frontend(7, ep("192.168.1.5", 5353))
	Expect(ok).To(BeFalse(), "v4 backend with no v4 map")
}

func TestSweep(t *testing.T) {
	RegisterTestingT(t)

	mapped := sock(2, "::ffff:10.96.0.10", 53)
	mapped.Family = unix.AF_INET6
	d := &fakeDiag{socks: []Socket{
		sock(1, "10.96.0.10", 53),    // peer is a frontend: untranslated
		mapped,                       // same, on a v4-mapped AF_INET6 socket
		sock(3, "192.168.1.5", 5353), // peer is a backend: translated
		sock(4, "10.96.0.10", 54),    // frontend IP, other port
	}}

	res, err := New(d, SendRecvOwners{}).Sweep([]Endpoint{ep("10.96.0.10", 53), ep("10.96.0.20", 53)})
	Expect(err).NotTo(HaveOccurred())
	Expect(res.Destroyed).To(Equal(2))
	Expect(d.destroyed).To(ConsistOf(uint64(1), uint64(2)))
}

func TestUDPFrontends(t *testing.T) {
	RegisterTestingT(t)

	m := mock.NewMockMap(nat.FrontendMapParameters)
	for _, k := range []nat.FrontendKey{
		nat.NewNATKey(net.ParseIP("10.96.0.10"), 53, 17),
		nat.NewNATKey(net.ParseIP("10.96.0.10"), 53, 6),
		nat.NewNATKey(net.ParseIP("192.0.2.1"), 5000, 17),
	} {
		v := nat.NewNATValue(1, 1, 0, 0)
		Expect(m.Update(k[:], v[:])).To(Succeed())
	}

	fes, err := UDPFrontends(m, nat.FrontendKeyFromBytes)
	Expect(err).NotTo(HaveOccurred())
	Expect(fes).To(ConsistOf(
		Endpoint{IP: net.ParseIP("10.96.0.10").To4(), Port: 53},
		Endpoint{IP: net.ParseIP("192.0.2.1").To4(), Port: 5000},
	))
}

func TestCleanerSweepsPinnedUnionSynced(t *testing.T) {
	RegisterTestingT(t)

	d := &fakeDiag{socks: []Socket{
		sock(1, "10.96.0.10", 53), // frontend only in the pinned maps: a service deleted while Felix was down
		sock(2, "10.96.0.20", 53), // frontend only after the first Apply
		sock(3, "10.96.0.30", 53), // not a frontend
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := NewCleaner(New(d, SendRecvOwners{}), []Endpoint{ep("10.96.0.10", 53)})
	c.Start(ctx)
	c.FrontendsSynced([]Endpoint{ep("10.96.0.20", 53)})
	done := make(chan struct{})
	c.work <- func() { close(done) }
	Eventually(done, time.Second).Should(BeClosed())
	Expect(d.destroyed).To(ConsistOf(uint64(1), uint64(2)))
}
