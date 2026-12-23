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
	"net"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	ctv4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
	"github.com/projectcalico/calico/felix/bpf/counters"
	"github.com/projectcalico/calico/felix/bpf/hook"
	"github.com/projectcalico/calico/felix/bpf/routes"
	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
	"github.com/projectcalico/calico/felix/ip"
)

func TestTunnelMarkSet(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "TNL"
	defer func() { bpfIfaceName = "" }()
	defer cleanUpMaps()

	// Create a dummy device to simulate the tunnel device so bpf_fib_lookup
	// can resolve the destination and return an ifindex.
	dummy := createHostIf("tunl_test0")
	defer func() { _ = netlink.LinkDel(dummy) }()

	// Bring the device up (createHostIf sets the flag but we need the kernel
	// to actually transition it).
	err := netlink.LinkSetUp(dummy)
	Expect(err).NotTo(HaveOccurred())

	// Add a host route for the destination CIDR via the dummy device so
	// bpf_fib_lookup resolves it.
	destCIDR := &net.IPNet{
		IP:   net.IPv4(2, 2, 2, 0).To4(),
		Mask: net.IPv4Mask(255, 255, 255, 0),
	}
	err = netlink.RouteAdd(&netlink.Route{
		Dst:       destCIDR,
		LinkIndex: dummy.Attrs().Index,
	})
	Expect(err).NotTo(HaveOccurred())

	_, _, _, _, pktBytes, err := testPacketUDPDefault()
	Expect(err).NotTo(HaveOccurred())

	resetCTMap(ctMap) // ensure it is clean

	hostIP = node1ip

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())

	// Insert route to the destination as a tunneled remote workload.
	err = rtMap.Update(
		routes.NewKey(ip.CIDRFromIPNet(destCIDR).(ip.V4CIDR)).AsBytes(),
		routes.NewValueWithNextHop(
			routes.FlagsRemoteWorkload|routes.FlagInIPAMPool|routes.FlagTunneled,
			ip.FromNetIP(node2ip).(ip.V4Addr),
		).AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())

	skbMark = 0
	// Leaving workload — should set the tunnel key and mark.
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))

		// Verify conntrack entry was created.
		ct, err := conntrack.LoadMapMem(ctMap)
		Expect(err).NotTo(HaveOccurred())
		Expect(ct).NotTo(BeEmpty())
	})

	expectMark(tcdefs.MarkSeenTunnelKeySet)
}

// BYPASS_FWD without the tunnel key must still get the key set on an encapsulating HEP.
func TestTunnelBypassForwardSetsKey(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "TNLb"
	defer func() { bpfIfaceName = "" }()
	defer cleanUpMaps()

	_, _, _, _, pktBytes, err := testPacketUDPDefault()
	Expect(err).NotTo(HaveOccurred())

	hostIP = node1ip

	defer resetRTMap(rtMap)
	err = rtMap.Update(
		routes.NewKey(ip.MustParseCIDROrIP("2.2.2.0/24").(ip.V4CIDR)).AsBytes(),
		routes.NewValueWithNextHop(
			routes.FlagsRemoteWorkload|routes.FlagInIPAMPool|routes.FlagTunneled,
			ip.FromNetIP(node2ip).(ip.V4Addr),
		).AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())

	// Forwarding needs the destination's route, so a packet left unparsed is dropped.
	skbMark = tcdefs.MarkSeenBypassForward
	runBpfTest(t, "calico_to_host_ep", nil, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.RetvalStr()).To(Equal("TC_ACT_UNSPEC"))
	}, withIfaceEncaps())
}

// The receiver's IP stack accepts an inner frame only when it is addressed to
// the tunnel device. A tunneled packet must therefore leave through a neighbour
// redirect, so the kernel writes the VTEP MACs.
func TestTunnelRedirectNeigh(t *testing.T) {
	RegisterTestingT(t)

	vtepIP := net.IPv4(10, 65, 0, 2).To4()

	// Routes the destination through the tunnel device the way the VXLAN
	// manager does.
	setup := func(t *testing.T, name string, flags routes.Flags) ctPinFixture {
		f := setupCtPinFixture(t, name)
		Expect(rtMap.Update(
			routes.NewKey(ip.CIDRFromIPNet(ctPinDstCIDR()).(ip.V4CIDR)).AsBytes(),
			routes.NewValueWithNextHop(flags, ip.FromNetIP(node2ip).(ip.V4Addr)).AsBytes(),
		)).NotTo(HaveOccurred())

		rt := &netlink.Route{
			Dst:       ctPinDstCIDR(),
			LinkIndex: f.tunl.Attrs().Index,
			Gw:        vtepIP,
			Flags:     int(netlink.FLAG_ONLINK),
		}
		Expect(netlink.RouteAdd(rt)).NotTo(HaveOccurred())
		t.Cleanup(func() { _ = netlink.RouteDel(rt) })
		return f
	}

	vxlanRoute := routes.FlagsRemoteWorkload | routes.FlagInIPAMPool | routes.FlagTunneled | routes.FlagVXLAN

	run := func(t *testing.T, pkt []byte, mark int, wantNeigh bool) {
		Expect(counters.Flush(countersMap, ctPinWlIfindex, hook.Ingress)).NotTo(HaveOccurred())

		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(pkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		})
		expectMark(mark)

		c, err := counters.Read(countersMap, ctPinWlIfindex, hook.Ingress)
		Expect(err).NotTo(HaveOccurred())
		if wantNeigh {
			Expect(c[counters.RedirectNeigh]).To(BeNumerically("==", 1))
			Expect(c[counters.Redirect]).To(BeZero())
		} else {
			Expect(c[counters.RedirectNeigh]).To(BeZero())
			Expect(c[counters.Redirect]).To(BeNumerically("==", 1))
		}
	}

	pkt := ctPinUDPPacket(srcIP, dstIP)

	t.Run("new flow", func(t *testing.T) {
		setup(t, "TNEIGH1", vxlanRoute)
		run(t, pkt, tcdefs.MarkSeenTunnelKeySet, true)
	})

	// Conntrack already names the tunnel device, so the program skips the FIB.
	addTunnelHint := func(f ctPinFixture, dst net.IP, flags uint32) {
		key := ctv4.NewKey(17, srcIP, uint16(udpDefault.SrcPort), dst, uint16(udpDefault.DstPort))
		legSrcToDst := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, Opener: true,
			Workload: true, Ifindex: ctPinWlIfindex}
		legDstToSrc := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true,
			Tunnel: true, Checked: true, Ifindex: uint32(f.tunl.Attrs().Index)}
		val := ctv4.NewValueNormal(0, flags, legSrcToDst, legDstToSrc)
		Expect(f.ctMap.Update(key.AsBytes(), val.AsBytes())).NotTo(HaveOccurred())
	}

	t.Run("flow with a tunnel hint in conntrack", func(t *testing.T) {
		f := setup(t, "TNEIGH2", vxlanRoute)
		addTunnelHint(f, dstIP, 0)
		run(t, pkt, tcdefs.MarkSeenTunnelKeySet|tcdefs.MarkSeenBypass, true)
	})

	// The client's node IP has a plain host route, so only the conntrack flag
	// says that the reply goes back through the tunnel.
	t.Run("reply to a host-networked client", func(t *testing.T) {
		const flagOverlayReply = 1 << 23 // CALI_CT_FLAG_OVERLAY_REPLY

		f := setupCtPinFixture(t, "TNEIGH4")
		Expect(rtMap.Update(
			routes.NewKey(ip.MustParseCIDROrIP(node2ip.String()).(ip.V4CIDR)).AsBytes(),
			routes.NewValueWithNextHop(routes.FlagsRemoteHost, ip.FromNetIP(node2ip).(ip.V4Addr)).AsBytes(),
		)).NotTo(HaveOccurred())
		addTunnelHint(f, node2ip, flagOverlayReply)
		run(t, ctPinUDPPacket(srcIP, node2ip), tcdefs.MarkSeenTunnelKeySet|tcdefs.MarkSeenBypass, true)
	})

	// IPIP and WireGuard routes are tunneled too, but have no inner frame.
	t.Run("tunneled route that is not VXLAN", func(t *testing.T) {
		setup(t, "TNEIGH3", routes.FlagsRemoteWorkload|routes.FlagInIPAMPool|routes.FlagTunneled)
		run(t, pkt, tcdefs.MarkSeenTunnelKeySet, false)
	})
}
