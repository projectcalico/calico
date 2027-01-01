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
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	. "github.com/onsi/gomega"
	"github.com/vishvananda/netlink"
)

const ipProtoVRRP = layers.IPProtocol(112)

// vrrpV6Packet builds a VRRPv3 advertisement, which RFC 5798 requires to come
// from a link-local address.
func vrrpV6Packet(dst net.IP) []byte {
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01},
		DstMAC:       []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x12},
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip := &layers.IPv6{
		Version:    6,
		HopLimit:   255,
		SrcIP:      net.ParseIP("fe80::200:5eff:fe00:5301"),
		DstIP:      dst,
		NextHeader: ipProtoVRRP,
	}
	// Version 3, advertisement, VRID 51, priority 100, one IPv6 address.
	vrrp := []byte{
		0x31, 0x33, 0x64, 0x01, 0x00, 0x64, 0x00, 0x00,
		0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
	}

	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		eth, ip, gopacket.Payload(vrrp))
	Expect(err).NotTo(HaveOccurred())
	return buf.Bytes()
}

func TestHostRPFLinkLocalSourceV6(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "RPLL"
	defer func() { bpfIfaceName = "" }()
	hostIP = node1ipV6

	cases := []struct {
		name   string
		dst    net.IP
		opt    testOption
		retval int
	}{
		{"multicast dest, loose RPF", net.ParseIP("ff02::12"), withRPFEnabled(), resTC_ACT_UNSPEC},
		{"multicast dest, strict RPF", net.ParseIP("ff02::12"), withRPFStrict(), resTC_ACT_UNSPEC},
		{"global unicast dest, loose RPF", dstIPv6, withRPFEnabled(), resTC_ACT_SHOT},
		{"site-local dest, loose RPF", net.ParseIP("fec0::1"), withRPFEnabled(), resTC_ACT_SHOT},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetMap(ctMapV6)
			pkt := vrrpV6Packet(c.dst)

			skbMark = 0
			runBpfTest(t, "calico_from_host_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
				res, err := bpfrun(pkt)
				Expect(err).NotTo(HaveOccurred())
				Expect(res.Retval).To(Equal(c.retval), res.RetvalStr())
			}, withIPv6(), c.opt)
		})
	}
}

func TestHostRPFMulticastDestGlobalSourceV6(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "RPMC"
	defer func() { bpfIfaceName = "" }()
	defer cleanUpMaps()
	hostIP = node1ipV6

	routeDev := createForwardingV6Iface(t, "rpf_mc0")
	otherDev := createForwardingV6Iface(t, "rpf_mc1")

	route := &netlink.Route{
		Dst:       &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(64, 128)},
		LinkIndex: routeDev.Attrs().Index,
	}
	Expect(netlink.RouteAdd(route)).NotTo(HaveOccurred())
	defer func() { _ = netlink.RouteDel(route) }()

	ipHdr := *ipv6Default
	ipHdr.SrcIP = net.ParseIP("2001:db8::1")
	ipHdr.DstIP = net.ParseIP("ff05::1")
	_, _, _, _, pkt, err := testPacketV6(nil, &ipHdr, udpDefault, nil)
	Expect(err).NotTo(HaveOccurred())

	cases := []struct {
		name    string
		ingress netlink.Link
		opt     testOption
		retval  int
	}{
		{"route via ingress device, loose RPF", routeDev, withRPFEnabled(), resTC_ACT_UNSPEC},
		{"route via ingress device, strict RPF", routeDev, withRPFStrict(), resTC_ACT_UNSPEC},
		// Loose passing here shows that the strict drop below is due to the
		// device mismatch and not to a failed lookup.
		{"route via another device, loose RPF", otherDev, withRPFEnabled(), resTC_ACT_UNSPEC},
		{"route via another device, strict RPF", otherDev, withRPFStrict(), resTC_ACT_SHOT},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			RegisterTestingT(t)
			resetMap(ctMapV6)

			skbMark = 0
			runBpfTest(t, "calico_from_host_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
				res, err := bpfrun(pkt)
				Expect(err).NotTo(HaveOccurred())
				Expect(res.Retval).To(Equal(c.retval), res.RetvalStr())
			}, withIPv6(), c.opt, withIngressIfindex(uint32(c.ingress.Attrs().Index)))
		})
	}
}

// createForwardingV6Iface creates a device that bpf_fib_lookup accepts as an
// IPv6 ingress: the helper refuses devices that have forwarding off.
func createForwardingV6Iface(t *testing.T, name string) netlink.Link {
	link := createHostIf(name)
	t.Cleanup(func() { _ = netlink.LinkDel(link) })

	// Container runtimes commonly disable IPv6 on new devices.
	for _, sysctl := range []struct{ key, value string }{
		{"disable_ipv6", "0"},
		{"forwarding", "1"},
	} {
		path := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/%s", name, sysctl.key)
		Expect(os.WriteFile(path, []byte(sysctl.value), 0o644)).NotTo(HaveOccurred())
	}
	Expect(netlink.LinkSetUp(link)).NotTo(HaveOccurred())
	return link
}
