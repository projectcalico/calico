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

package ut_test

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	. "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"

	"github.com/projectcalico/calico/felix/bpf"
	"github.com/projectcalico/calico/felix/bpf/conntrack"
	ctv4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
	"github.com/projectcalico/calico/felix/bpf/ifstate"
	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/nat"
	"github.com/projectcalico/calico/felix/bpf/routes"
	"github.com/projectcalico/calico/felix/ip"
)

const (
	directSvcPort     = 5678
	directClientPort  = 1234
	directBackendPort = 666
)

// directFixture is a service with a backend on node 2 and one on node 3. Node 1
// forwards to node 2; the kernel reaches node 2 through dev.
type directFixture struct {
	v6   bool
	opts []testOption
	dev  netlink.Link

	svcIP, clientIP, backendIP, otherBackendIP, node1, node2, node3 net.IP

	ctMap, rtMap, natMap, natBEMap maps.Map
}

func newDirectFixture(t *testing.T, v6 bool) *directFixture {
	RegisterTestingT(t)

	f := &directFixture{
		v6:   v6,
		opts: []testOption{withNPCrossSubnetEncap()},

		// The service is node 1's NodePort: routed by its destination, a
		// packet that node 2 fails to recognise would return to node 1.
		svcIP: node1ip, clientIP: ipv4Default.SrcIP,
		backendIP: net.IPv4(8, 8, 8, 8).To4(), otherBackendIP: net.IPv4(9, 9, 9, 9).To4(),
		node1: node1ip, node2: node2ip, node3: node3ip,

		ctMap: ctMap, rtMap: rtMap, natMap: natMap, natBEMap: natBEMap,
	}
	if v6 {
		f.opts = append(f.opts, withIPv6())
		f.svcIP, f.clientIP = node1ipV6, ipv6Default.SrcIP
		f.backendIP, f.otherBackendIP = net.ParseIP("abcd::8:8:8:8"), net.ParseIP("abcd::9:9:9:9")
		f.node1, f.node2, f.node3 = node1ipV6, node2ipV6, node3ipV6
		f.ctMap, f.rtMap, f.natMap, f.natBEMap = ctMapV6, rtMapV6, natMapV6, natBEMapV6
	}

	bpfIfaceName = "DIR1"
	oldHostIP := hostIP
	t.Cleanup(func() { bpfIfaceName, hostIP, skbMark = "", oldHostIP, 0 })
	cleanUpMaps()
	t.Cleanup(cleanUpMaps)

	f.dev = createHostIf("direct0")
	t.Cleanup(func() { _ = netlink.LinkDel(f.dev) })
	Expect(netlink.LinkSetUp(f.dev)).NotTo(HaveOccurred())
	f.kernelRoute(nil)

	f.atNode1()
	return f
}

// kernelRoute replaces the kernel's route to node 2.
func (f *directFixture) kernelRoute(gw net.IP) {
	rt := &netlink.Route{Dst: f.hostNet(f.node2), LinkIndex: f.dev.Attrs().Index, Gw: gw}
	if gw != nil {
		rt.Flags = int(netlink.FLAG_ONLINK)
	}
	ExpectWithOffset(1, netlink.RouteReplace(rt)).NotTo(HaveOccurred())
}

func (f *directFixture) hostNet(addr net.IP) *net.IPNet {
	if f.v6 {
		return &net.IPNet{IP: addr, Mask: net.CIDRMask(128, 128)}
	}
	return &net.IPNet{IP: addr, Mask: net.CIDRMask(32, 32)}
}

func (f *directFixture) route(addr net.IP, flags routes.Flags, nextHop net.IP) {
	var k, v []byte
	cidr := ip.CIDRFromIPNet(f.hostNet(addr))
	if f.v6 {
		k = routes.NewKeyV6(cidr.(ip.V6CIDR)).AsBytes()
		v = routes.NewValueV6(flags).AsBytes()
		if nextHop != nil {
			v = routes.NewValueV6WithNextHop(flags, ip.FromNetIP(nextHop).(ip.V6Addr)).AsBytes()
		}
	} else {
		k = routes.NewKey(cidr.(ip.V4CIDR)).AsBytes()
		v = routes.NewValue(flags).AsBytes()
		if nextHop != nil {
			v = routes.NewValueWithNextHop(flags, ip.FromNetIP(nextHop).(ip.V4Addr)).AsBytes()
		}
	}
	ExpectWithOffset(1, f.rtMap.Update(k, v)).NotTo(HaveOccurred())
}

// service programs the frontend and its backends; the first local ones are local.
func (f *directFixture) service(local uint32, backends ...net.IP) {
	for _, proto := range []uint8{6, 17} {
		var k, v []byte
		if f.v6 {
			k = nat.NewNATKeyV6(f.svcIP, directSvcPort, proto).AsBytes()
			v = nat.NewNATValueV6(0, uint32(len(backends)), local, 0).AsBytes()
		} else {
			k = nat.NewNATKey(f.svcIP, directSvcPort, proto).AsBytes()
			v = nat.NewNATValue(0, uint32(len(backends)), local, 0).AsBytes()
		}
		ExpectWithOffset(1, f.natMap.Update(k, v)).NotTo(HaveOccurred())
	}
	for i, b := range backends {
		var k, v []byte
		if f.v6 {
			k = nat.NewNATBackendKeyV6(0, uint32(i)).AsBytes()
			v = nat.NewNATBackendValueV6(b, directBackendPort).AsBytes()
		} else {
			k = nat.NewNATBackendKey(0, uint32(i)).AsBytes()
			v = nat.NewNATBackendValue(b, directBackendPort).AsBytes()
		}
		ExpectWithOffset(1, f.natBEMap.Update(k, v)).NotTo(HaveOccurred())
	}
}

func (f *directFixture) atNode1() {
	hostIP = f.node1
	resetMap(f.ctMap)
	f.route(f.node1, routes.FlagsLocalHost, nil)
	f.route(f.node2, routes.FlagsRemoteHost|routes.FlagSameSubnet, f.node2)
	f.route(f.backendIP, routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, f.node2)
	f.service(0, f.backendIP)
}

func (f *directFixture) atNode2() {
	hostIP = f.node2
	resetMap(f.ctMap)
	f.route(f.node1, routes.FlagsRemoteHost|routes.FlagSameSubnet, f.node1)
	f.route(f.node2, routes.FlagsLocalHost, nil)
	f.route(f.backendIP, routes.FlagsLocalWorkload|routes.FlagInIPAMPool, nil)
	f.route(f.otherBackendIP, routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, f.node3)
	f.service(1, f.backendIP, f.otherBackendIP)
}

func (f *directFixture) tcp(syn bool, payload []byte) []byte {
	var (
		pkt []byte
		err error
	)
	if f.v6 {
		_, _, _, _, pkt, err = testPacketTCPV6WithPayload(f.svcIP, directClientPort, directSvcPort, syn, payload)
	} else {
		_, _, _, _, pkt, err = testPacketTCPV4WithPayload(f.svcIP, directClientPort, directSvcPort, syn, payload)
	}
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	return pkt
}

func (f *directFixture) udp() []byte {
	var (
		pkt []byte
		err error
	)
	if f.v6 {
		_, _, _, _, pkt, err = testPacketUDPDefaultNPV6(f.svcIP)
	} else {
		_, _, _, _, pkt, err = testPacketUDPDefaultNP(f.svcIP)
	}
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	return pkt
}

func (f *directFixture) fromHEP(t *testing.T, pkt []byte) (res bpfRunResult) {
	f.withProg(t, func(run func([]byte) bpfRunResult) { res = run(pkt) })
	return res
}

// withProg loads the program once for several packets. Loading it takes long
// enough to matter to a test that depends on time.
func (f *directFixture) withProg(t *testing.T, test func(run func(pkt []byte) bpfRunResult)) {
	skbMark = 0
	runBpfTest(t, "calico_from_host_ep_dsr", nil, func(bpfrun bpfProgRunFn) {
		test(func(pkt []byte) bpfRunResult {
			res, err := bpfrun(pkt)
			Expect(err).NotTo(HaveOccurred())
			return res
		})
	}, f.opts...)
}

func (f *directFixture) dst(pkt []byte) string {
	p := gopacket.NewPacket(pkt, layers.LayerTypeEthernet, gopacket.Default)
	ExpectWithOffset(1, p.NetworkLayer()).NotTo(BeNil())
	return net.IP(p.NetworkLayer().NetworkFlow().Dst().Raw()).String()
}

func (f *directFixture) expectTunneled(res bpfRunResult, node net.IP) {
	// A retransmitted SYN takes the host stack.
	ExpectWithOffset(1, res.Retval).To(Or(Equal(resTC_ACT_REDIRECT), Equal(resTC_ACT_UNSPEC)))
	ExpectWithOffset(1, f.dst(res.dataOut)).To(Equal(node.String()))
	p := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default)
	checkVxlan(p)
}

func (f *directFixture) expectDirect(res bpfRunResult, pkt []byte) {
	ExpectWithOffset(1, res.Retval).To(Equal(resTC_ACT_REDIRECT))
	ExpectWithOffset(1, res.dataOut).To(Equal(pkt), "packet should leave as it came")
}

// ageUDP moves all UDP times in conntrack into the past.
func (f *directFixture) ageUDP(tunneled, seen time.Duration) {
	type kv struct{ k, v []byte }
	var entries []kv
	Expect(f.ctMap.Iter(func(k, v []byte) maps.IteratorAction {
		entries = append(entries, kv{append([]byte{}, k...), append([]byte{}, v...)})
		return maps.IterNone
	})).NotTo(HaveOccurred())
	now := bpf.KTimeNanos()
	for _, e := range entries {
		binary.LittleEndian.PutUint64(e.v[ctv4.VoRSTSeen:], uint64(now-int64(tunneled)))
		binary.LittleEndian.PutUint64(e.v[ctv4.VoLastSeen:], uint64(now-int64(seen)))
		Expect(f.ctMap.Update(e.k, e.v)).NotTo(HaveOccurred())
	}
}

func forBothFamilies(t *testing.T, test func(t *testing.T, v6 bool)) {
	for _, v6 := range []bool{false, true} {
		name := "v4"
		if v6 {
			name = "v6"
		}
		t.Run(name, func(t *testing.T) { test(t, v6) })
	}
}

func TestNATNodePortDirectTCP(t *testing.T) {
	forBothFamilies(t, func(t *testing.T, v6 bool) {
		f := newDirectFixture(t, v6)
		syn, ack := f.tcp(true, nil), f.tcp(false, []byte("data"))

		// Node 1
		tunneledSYN := f.fromHEP(t, syn)
		f.expectTunneled(tunneledSYN, f.node2)
		f.expectDirect(f.fromHEP(t, ack), ack)
		f.expectTunneled(f.fromHEP(t, syn), f.node2) // retransmission

		// Node 2
		f.atNode2()
		Expect(f.dst(f.fromHEP(t, tunneledSYN.dataOut).dataOut)).To(Equal(f.backendIP.String()))
		for range 5 {
			res := f.fromHEP(t, ack)
			Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT))
			Expect(f.dst(res.dataOut)).To(Equal(f.backendIP.String()))
		}

		// The reply is still treated as one for a client behind node 1.
		if !v6 {
			ct, err := conntrack.LoadMapMem(f.ctMap)
			Expect(err).NotTo(HaveOccurred())
			rev := ct[conntrack.NewKey(6, f.clientIP, directClientPort, f.backendIP, directBackendPort)]
			Expect(rev.Data().TunIP.String()).To(Equal(f.node1.String()))
		}
	})
}

// TestNATNodePortDirectOldReceiver has node 2 run without the feature, as
// during an upgrade.
func TestNATNodePortDirectOldReceiver(t *testing.T) {
	forBothFamilies(t, func(t *testing.T, v6 bool) {
		f := newDirectFixture(t, v6)
		syn, ack := f.tcp(true, nil), f.tcp(false, []byte("data"))
		tunneledSYN := f.fromHEP(t, syn)
		f.expectDirect(f.fromHEP(t, ack), ack)

		f.atNode2()
		f.opts = f.opts[1:]
		Expect(f.dst(f.fromHEP(t, tunneledSYN.dataOut).dataOut)).To(Equal(f.backendIP.String()))
		Expect(f.dst(f.fromHEP(t, ack).dataOut)).To(Equal(f.backendIP.String()))
	})
}

func TestNATNodePortDirectNotPossible(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *directFixture)
	}{
		{"disabled", func(_ *testing.T, f *directFixture) {
			f.opts = f.opts[1:]
		}},
		{"other subnet", func(_ *testing.T, f *directFixture) {
			f.route(f.node2, routes.FlagsRemoteHost, f.node2)
		}},
		{"unknown node", func(_ *testing.T, f *directFixture) {
			resetMap(f.rtMap)
			f.route(f.backendIP, routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, f.node2)
		}},
		{"client opted out of DSR", func(_ *testing.T, f *directFixture) {
			f.route(f.clientIP, routes.FlagNoDSR, nil)
		}},
		{"kernel has a gateway to the node", func(_ *testing.T, f *directFixture) {
			f.kernelRoute(f.node3)
		}},
		{"kernel has a tunnel to the node", func(t *testing.T, f *directFixture) {
			k := ifstate.NewKey(uint32(f.dev.Attrs().Index))
			v := ifstate.NewValue(ifstate.FlgWireguard|ifstate.FlgIPv4Ready|ifstate.FlgIPv6Ready,
				f.dev.Attrs().Name, -1, -1, -1, -1, -1, -1, -1, -1)
			Expect(ifstateMap.Update(k.AsBytes(), v.AsBytes())).NotTo(HaveOccurred())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forBothFamilies(t, func(t *testing.T, v6 bool) {
				f := newDirectFixture(t, v6)
				tc.setup(t, f)
				f.expectTunneled(f.fromHEP(t, f.tcp(true, nil)), f.node2)
				f.expectTunneled(f.fromHEP(t, f.tcp(false, []byte("data"))), f.node2)
			})
		})
	}
}

// TestNATNodePortDirectMTU sends packets that exceed the tunnel MTU.
func TestNATNodePortDirectMTU(t *testing.T) {
	forBothFamilies(t, func(t *testing.T, v6 bool) {
		f := newDirectFixture(t, v6)
		big := f.tcp(false, make([]byte, 1300))
		if !v6 {
			big[20] |= 0x40 // DF
			binary.BigEndian.PutUint16(big[24:], 0)
			binary.BigEndian.PutUint16(big[24:], ipv4Checksum(big[14:34]))
		}
		Expect(len(big)).To(BeNumerically(">", int(natTunnelMTU)))
		f.expectTunneled(f.fromHEP(t, f.tcp(true, nil)), f.node2)
		f.expectDirect(f.fromHEP(t, big), big)

		// It no longer fits the device either, so the client must be told.
		Expect(netlink.LinkSetMTU(f.dev, 1280)).NotTo(HaveOccurred())
		res := f.fromHEP(t, big)
		Expect(f.dst(res.dataOut)).To(Equal(f.clientIP.String()))
		p := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default)
		if v6 {
			Expect(p.Layer(layers.LayerTypeICMPv6)).NotTo(BeNil())
		} else {
			Expect(p.Layer(layers.LayerTypeICMPv4)).NotTo(BeNil())
		}
	})
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func TestNATNodePortDirectUDP(t *testing.T) {
	forBothFamilies(t, func(t *testing.T, v6 bool) {
		f := newDirectFixture(t, v6)
		pkt := f.udp()

		var first bpfRunResult
		f.withProg(t, func(run func([]byte) bpfRunResult) {
			first = run(pkt)
			f.expectTunneled(first, f.node2)
			f.expectTunneled(run(pkt), f.node2)

			f.ageUDP(3*time.Second, time.Second)
			f.expectDirect(run(pkt), pkt)

			// Pause
			f.ageUDP(time.Minute, 3*time.Second)
			f.expectTunneled(run(pkt), f.node2)
			f.expectTunneled(run(pkt), f.node2)
		})

		f.atNode2()
		Expect(f.dst(f.fromHEP(t, first.dataOut).dataOut)).To(Equal(f.backendIP.String()))
		Expect(f.dst(f.fromHEP(t, pkt).dataOut)).To(Equal(f.backendIP.String()))
	})
}

// TestNATNodePortDirectUDPComesBack covers a backend node that forgot the flow
// and picked a backend on the node that forwards the flow to it.
func TestNATNodePortDirectUDPComesBack(t *testing.T) {
	forBothFamilies(t, func(t *testing.T, v6 bool) {
		f := newDirectFixture(t, v6)
		pkt := f.udp()

		// Node 2 has no entry for the packet and only knows a backend on node 1.
		hostIP = f.node2
		f.route(f.node1, routes.FlagsRemoteHost|routes.FlagSameSubnet, f.node1)
		f.route(f.node2, routes.FlagsLocalHost, nil)
		f.route(f.otherBackendIP, routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, f.node1)
		f.service(0, f.otherBackendIP)
		back := f.fromHEP(t, pkt)
		f.expectTunneled(back, f.node1)

		// Node 1 forwards the flow to node 2...
		f.atNode1()
		f.expectTunneled(f.fromHEP(t, pkt), f.node2)

		// ...until node 2 hands it back.
		f.route(f.otherBackendIP, routes.FlagsLocalWorkload|routes.FlagInIPAMPool, nil)
		f.service(1, f.otherBackendIP, f.backendIP)
		Expect(f.dst(f.fromHEP(t, back.dataOut).dataOut)).To(Equal(f.otherBackendIP.String()))
		Expect(f.dst(f.fromHEP(t, pkt).dataOut)).To(Equal(f.otherBackendIP.String()))
	})
}
