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

package events

import (
	"encoding/binary"
	"net"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/calc"
)

var _ = Describe("CollectorPolicyListener", func() {
	var l *CollectorPolicyListener

	BeforeEach(func() {
		l = NewCollectorPolicyListener(calc.NewLookupsCache())
		Expect(l.Start()).To(Succeed())
	})

	AfterEach(func() {
		l.Stop()
	})

	// policyVerdict lays out a policy verdict event the way the BPF programs fill in their state
	// when there is no NAT. For ICMP the source port holds the identifier and the destination
	// ports hold the type and code, type first.
	policyVerdict := func(v6 bool, src, dst string, ipProto uint8, sport uint16, dport [2]byte) Event {
		data := make([]byte, offsetRuleIDs+8)
		typ := TypePolicyVerdict
		ipLen := uintptr(4)
		if v6 {
			typ = TypePolicyVerdictV6
			ipLen = 16
		}
		ipBytes := func(ip string) []byte {
			if v6 {
				return net.ParseIP(ip).To16()
			}
			return net.ParseIP(ip).To4()
		}
		copy(data[offsetSrcAddr:offsetSrcAddr+ipLen], ipBytes(src))
		copy(data[offsetDstAddr:offsetDstAddr+ipLen], ipBytes(dst))
		copy(data[offsetPostNATDstAddr:offsetPostNATDstAddr+ipLen], ipBytes(dst))
		binary.LittleEndian.PutUint16(data[offsetSrcPort:offsetSrcPort+2], sport)
		copy(data[offsetDstPort:offsetDstPort+2], dport[:])
		copy(data[offsetPostNATDstPort:offsetPostNATDstPort+2], dport[:])
		data[offsetIPProto] = ipProto
		binary.LittleEndian.PutUint32(data[offsetRulesHit:offsetRulesHit+4], 1)
		return Event{typ: typ, data: data}
	}

	It("should report ICMP like the iptables dataplane: identifier, then type<<8|code", func() {
		// Echo request (8), code 0, identifier 0x77.
		l.EventHandler(policyVerdict(false, "10.0.0.1", "10.0.0.2", protoICMP, 0x77, [2]byte{8, 0}))
		pktInfo := <-l.PacketInfoChan()
		Expect(pktInfo.Tuple.Proto).To(Equal(protoICMP))
		Expect(pktInfo.Tuple.L4Src).To(Equal(0x77))
		Expect(pktInfo.Tuple.L4Dst).To(Equal(8 << 8))
		Expect(pktInfo.IsDNAT).To(BeFalse())
	})

	It("should report the ICMP code in the low byte of the destination port", func() {
		// Destination unreachable (3), host unreachable (1).
		l.EventHandler(policyVerdict(false, "10.0.0.1", "10.0.0.2", protoICMP, 0, [2]byte{3, 1}))
		pktInfo := <-l.PacketInfoChan()
		Expect(pktInfo.Tuple.L4Dst).To(Equal(3<<8 | 1))
		Expect(pktInfo.IsDNAT).To(BeFalse())
	})

	It("should report the ICMPv6 type in the high byte of the destination port", func() {
		// Echo request (128).
		l.EventHandler(policyVerdict(true, "fd00::1", "fd00::2", protoICMPv6, 0x77, [2]byte{128, 0}))
		pktInfo := <-l.PacketInfoChan()
		Expect(pktInfo.Tuple.Proto).To(Equal(protoICMPv6))
		Expect(pktInfo.Tuple.L4Src).To(Equal(0x77))
		Expect(pktInfo.Tuple.L4Dst).To(Equal(128 << 8))
		Expect(pktInfo.IsDNAT).To(BeFalse())
	})

	It("should leave TCP ports alone", func() {
		var port [2]byte
		binary.LittleEndian.PutUint16(port[:], 8080)
		l.EventHandler(policyVerdict(false, "10.0.0.1", "10.0.0.2", 6, 40000, port))
		pktInfo := <-l.PacketInfoChan()
		Expect(pktInfo.Tuple.L4Src).To(Equal(40000))
		Expect(pktInfo.Tuple.L4Dst).To(Equal(8080))
		Expect(pktInfo.IsDNAT).To(BeFalse())
	})
})
