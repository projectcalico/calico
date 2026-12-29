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
	"os"
	"testing"

	"github.com/gopacket/gopacket/layers"
	. "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"

	ctv4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
	"github.com/projectcalico/calico/felix/bpf/counters"
	"github.com/projectcalico/calico/felix/bpf/hook"
	"github.com/projectcalico/calico/felix/bpf/routes"
	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
	"github.com/projectcalico/calico/felix/ip"
)

const tunnelTestWlIfindex = 1 // the BPF UT skb ifindex

// The receiver's IP stack accepts an inner frame only when it is addressed to
// the tunnel device. A tunneled packet must therefore leave through a neighbour
// redirect, so the kernel writes the VTEP MACs.
func TestTunnelRedirectNeigh(t *testing.T) {
	RegisterTestingT(t)

	dstCIDR := &net.IPNet{IP: net.IPv4(2, 2, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}

	setup := func(t *testing.T, name string, flags routes.Flags) netlink.Link {
		tunl := setupTunnelTest(t, name, dstCIDR, net.IPv4(10, 65, 0, 2).To4())
		hostIP = node1ip
		resetCTMap(ctMap)
		t.Cleanup(func() { resetCTMap(ctMap) })
		t.Cleanup(func() { resetRTMap(rtMap) })

		Expect(rtMap.Update(
			routes.NewKey(srcV4CIDR).AsBytes(),
			routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, tunnelTestWlIfindex).AsBytes(),
		)).NotTo(HaveOccurred())
		Expect(rtMap.Update(
			routes.NewKey(ip.CIDRFromIPNet(dstCIDR).(ip.V4CIDR)).AsBytes(),
			routes.NewValueWithNextHop(flags, ip.FromNetIP(node2ip).(ip.V4Addr)).AsBytes(),
		)).NotTo(HaveOccurred())
		return tunl
	}

	vxlanRoute := routes.FlagsRemoteWorkload | routes.FlagInIPAMPool | routes.FlagTunneled | routes.FlagVXLAN

	_, _, _, _, pkt, err := testPacketUDPDefault()
	Expect(err).NotTo(HaveOccurred())

	t.Run("new flow", func(t *testing.T) {
		setup(t, "TNEIGH1", vxlanRoute)
		runTunnelRedirect(t, pkt, tcdefs.MarkSeenTunnelKeySet, true)
	})

	t.Run("established flow", func(t *testing.T) {
		tunl := setup(t, "TNEIGH2", vxlanRoute)
		key := ctv4.NewKey(17, srcIP, uint16(udpDefault.SrcPort), dstIP, uint16(udpDefault.DstPort))
		legSrcToDst, legDstToSrc := tunnelTestLegs(tunl)
		val := ctv4.NewValueNormal(0, 0, legSrcToDst, legDstToSrc)
		Expect(ctMap.Update(key.AsBytes(), val.AsBytes())).NotTo(HaveOccurred())
		runTunnelRedirect(t, pkt, tcdefs.MarkSeenTunnelKeySet|tcdefs.MarkSeenBypass, true)
	})

	// IPIP and WireGuard routes are tunneled too, but have no inner frame.
	t.Run("tunneled route that is not VXLAN", func(t *testing.T) {
		setup(t, "TNEIGH3", routes.FlagsRemoteWorkload|routes.FlagInIPAMPool|routes.FlagTunneled)
		runTunnelRedirect(t, pkt, tcdefs.MarkSeenTunnelKeySet, false)
	})
}

func TestTunnelRedirectNeighIPv6(t *testing.T) {
	RegisterTestingT(t)

	setup := func(t *testing.T, name string) netlink.Link {
		RegisterTestingT(t)

		// The kernel refuses an IPv6 FIB lookup on a device that does not forward.
		setSysctl(t, "/proc/sys/net/ipv6/conf/all/disable_ipv6", "0")
		setSysctl(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")

		dst := dstV6CIDR.ToIPNet()
		tunl := setupTunnelTest(t, name, &dst, net.ParseIP("dead:beef::1:1"))
		hostIP = node1ipV6
		resetCTMapV6(ctMapV6)
		t.Cleanup(func() { resetCTMapV6(ctMapV6) })
		t.Cleanup(func() { resetRTMapV6(rtMapV6) })

		Expect(rtMapV6.Update(
			routes.NewKeyV6(srcV6CIDR).AsBytes(),
			routes.NewValueV6WithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, tunnelTestWlIfindex).AsBytes(),
		)).NotTo(HaveOccurred())
		Expect(rtMapV6.Update(
			routes.NewKeyV6(dstV6CIDR).AsBytes(),
			routes.NewValueV6WithNextHop(
				routes.FlagsRemoteWorkload|routes.FlagInIPAMPool|routes.FlagTunneled|routes.FlagVXLAN,
				ip.FromNetIP(node2ipV6),
			).AsBytes(),
		)).NotTo(HaveOccurred())
		return tunl
	}

	ipl := *ipv6Default
	ipl.NextHeader = layers.IPProtocolUDP
	_, _, _, _, pkt, err := testPacketV6(nil, &ipl, udpDefault, nil)
	Expect(err).NotTo(HaveOccurred())

	t.Run("new flow", func(t *testing.T) {
		setup(t, "TN6_1")
		runTunnelRedirect(t, pkt, tcdefs.MarkSeenTunnelKeySet, true, withIPv6())
	})

	t.Run("established flow", func(t *testing.T) {
		tunl := setup(t, "TN6_2")
		key := ctv4.NewKeyV6(17, srcIPv6, uint16(udpDefault.SrcPort), dstIPv6, uint16(udpDefault.DstPort))
		legSrcToDst, legDstToSrc := tunnelTestLegs(tunl)
		val := ctv4.NewValueV6Normal(0, 0, legSrcToDst, legDstToSrc)
		Expect(ctMapV6.Update(key.AsBytes(), val.AsBytes())).NotTo(HaveOccurred())
		runTunnelRedirect(t, pkt, tcdefs.MarkSeenTunnelKeySet|tcdefs.MarkSeenBypass, true, withIPv6())
	})
}

// setupTunnelTest creates a tunnel device and routes dst through it with a VTEP
// address as the gateway, the way the VXLAN routes are programmed.
func setupTunnelTest(t *testing.T, name string, dst *net.IPNet, vtep net.IP) netlink.Link {
	RegisterTestingT(t) // rebind Gomega so a failure stops this subtest, not the parent

	bpfIfaceName = name
	t.Cleanup(func() { bpfIfaceName = "" })
	t.Cleanup(cleanUpMaps)
	skbMark = 0

	tunl := createHostIf("tneigh_tunl0")
	t.Cleanup(func() { _ = netlink.LinkDel(tunl) })
	Expect(netlink.LinkSetUp(tunl)).NotTo(HaveOccurred())

	// The kernel removes the route together with the device.
	Expect(netlink.RouteAdd(&netlink.Route{
		Dst:       dst,
		LinkIndex: tunl.Attrs().Index,
		Gw:        vtep,
		Flags:     int(netlink.FLAG_ONLINK),
	})).NotTo(HaveOccurred())
	return tunl
}

func tunnelTestLegs(tunl netlink.Link) (srcToDst, dstToSrc ctv4.Leg) {
	srcToDst = ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, Opener: true,
		Workload: true, Ifindex: tunnelTestWlIfindex}
	dstToSrc = ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true,
		Ifindex: uint32(tunl.Attrs().Index)}
	return srcToDst, dstToSrc
}

// runTunnelRedirect sends pkt out of a workload and checks which kind of
// redirect the program chose.
func runTunnelRedirect(t *testing.T, pkt []byte, mark int, wantNeigh bool, opts ...testOption) {
	// Flush only resets an existing entry.
	Expect(counters.EnsureExists(countersMap, tunnelTestWlIfindex, hook.Ingress)).NotTo(HaveOccurred())
	Expect(counters.Flush(countersMap, tunnelTestWlIfindex, hook.Ingress)).NotTo(HaveOccurred())

	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	}, opts...)
	expectMark(mark)

	c, err := counters.Read(countersMap, tunnelTestWlIfindex, hook.Ingress)
	Expect(err).NotTo(HaveOccurred())
	if wantNeigh {
		Expect(c[counters.RedirectNeigh]).To(BeNumerically("==", 1))
		Expect(c[counters.Redirect]).To(BeZero())
	} else {
		Expect(c[counters.RedirectNeigh]).To(BeZero())
		Expect(c[counters.Redirect]).To(BeNumerically("==", 1))
	}
}

func setSysctl(t *testing.T, path, value string) {
	old, err := os.ReadFile(path)
	Expect(err).NotTo(HaveOccurred())
	Expect(os.WriteFile(path, []byte(value), 0o644)).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = os.WriteFile(path, old, 0o644) })
}
