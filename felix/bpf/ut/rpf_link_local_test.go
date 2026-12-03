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
