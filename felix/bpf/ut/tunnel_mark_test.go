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

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	. "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	ctv4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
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

// A receiver that does not run BPF accepts an inner frame only when it is
// addressed to its tunnel device. A tunneled packet must therefore leave with
// the MACs the kernel would write when routing it through the tunnel.
func TestTunnelInnerMACs(t *testing.T) {
	RegisterTestingT(t)

	vtepIP := net.IPv4(10, 65, 0, 2).To4()
	vtepMAC := net.HardwareAddr{0x66, 0xd2, 0xbc, 0xa5, 0x45, 0x91}

	// Routes the destination through the tunnel device the way the VXLAN
	// manager does: via the remote VTEP, with a permanent neighbour for it.
	setup := func(t *testing.T, name string, withNeigh bool) ctPinFixture {
		f := setupCtPinFixture(t, name)
		f.tunneledCaliRoute(t, ctPinDstCIDR())

		rt := &netlink.Route{
			Dst:       ctPinDstCIDR(),
			LinkIndex: f.tunl.Attrs().Index,
			Gw:        vtepIP,
			Flags:     int(netlink.FLAG_ONLINK),
		}
		Expect(netlink.RouteAdd(rt)).NotTo(HaveOccurred())
		t.Cleanup(func() { _ = netlink.RouteDel(rt) })

		if withNeigh {
			Expect(netlink.NeighSet(&netlink.Neigh{
				LinkIndex:    f.tunl.Attrs().Index,
				State:        netlink.NUD_PERMANENT,
				IP:           vtepIP,
				HardwareAddr: vtepMAC,
			})).NotTo(HaveOccurred())
		}
		return f
	}

	// The device's MAC as the kernel reports it; the fixture's copy predates
	// the kernel assigning one.
	tunlMAC := func(f ctPinFixture) net.HardwareAddr {
		link, err := netlink.LinkByIndex(f.tunl.Attrs().Index)
		Expect(err).NotTo(HaveOccurred())
		return link.Attrs().HardwareAddr
	}

	run := func(t *testing.T, pkt []byte, mark int) *layers.Ethernet {
		var eth *layers.Ethernet
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(pkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))

			l := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default).
				Layer(layers.LayerTypeEthernet)
			Expect(l).NotTo(BeNil())
			eth = l.(*layers.Ethernet)
		})
		expectMark(mark)
		return eth
	}

	pkt := ctPinUDPPacket(srcIP, dstIP)

	t.Run("new flow", func(t *testing.T) {
		f := setup(t, "TMAC1", true)

		eth := run(t, pkt, tcdefs.MarkSeenTunnelKeySet)
		Expect(eth.DstMAC).To(Equal(vtepMAC))
		Expect(eth.SrcMAC).To(Equal(tunlMAC(f)))
	})

	// Conntrack already names the tunnel device, so nothing but the MACs
	// needs the FIB.
	t.Run("flow with a tunnel hint in conntrack", func(t *testing.T) {
		f := setup(t, "TMAC2", true)

		key := ctv4.NewKey(17, srcIP, uint16(udpDefault.SrcPort), dstIP, uint16(udpDefault.DstPort))
		legSrcToDst := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, Opener: true,
			Workload: true, Ifindex: ctPinWlIfindex}
		legDstToSrc := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true,
			Tunnel: true, Checked: true, Ifindex: uint32(f.tunl.Attrs().Index)}
		val := ctv4.NewValueNormal(0, 0, legSrcToDst, legDstToSrc)
		Expect(f.ctMap.Update(key.AsBytes(), val.AsBytes())).NotTo(HaveOccurred())

		eth := run(t, pkt, tcdefs.MarkSeenTunnelKeySet|tcdefs.MarkSeenBypass)
		Expect(eth.DstMAC).To(Equal(vtepMAC))
		Expect(eth.SrcMAC).To(Equal(tunlMAC(f)))
	})

	// Without a neighbour there are no MACs to write. The packet still goes
	// out, because a BPF receiver accepts the frame as it is.
	t.Run("no neighbour for the remote VTEP", func(t *testing.T) {
		setup(t, "TMAC3", false)

		eth := run(t, pkt, tcdefs.MarkSeenTunnelKeySet)
		Expect(eth.DstMAC).To(Equal(ethDefault.DstMAC))
		Expect(eth.SrcMAC).To(Equal(ethDefault.SrcMAC))
	})
}
