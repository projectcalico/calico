// Copyright (c) 2022 Tigera, Inc. All rights reserved.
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
	"fmt"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/nat"
	"github.com/projectcalico/calico/felix/bpf/routes"
	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
)

func TestTCPRecycleClosedConn(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()
	bpfIfaceName = "REC1"

	resetCTMap(ctMap) // ensure it is clean

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    7890,
		SYN:        true,
		DataOffset: 5,
	}

	_, _, _, _, synPkt, err := testPacketV4(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		pktR := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default)
		fmt.Printf("pktR = %+v\n", pktR)
	})
	expectMark(tcdefs.MarkSeen)

	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveLen(1))

	var (
		ctKey conntrack.Key
		ctVal conntrack.Value
	)

	for ctKey, ctVal = range ct {
		// Get the only k,v in the map
	}

	v := ctVal.Data()
	v.A2B.FinSeen = true
	v.A2B.AckSeen = true
	v.A2B.Opener = true
	ctVal.SetLegA2B(v.A2B)
	v.B2A.FinSeen = true
	v.B2A.AckSeen = true
	v.B2A.Opener = true
	ctVal.SetLegB2A(v.B2A)

	fmt.Printf("ctVal = %+v\n", ctVal)

	_ = ctMap.Update(ctKey.AsBytes(), ctVal.AsBytes())

	bpfIfaceName = "REC2"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		pktR := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default)
		fmt.Printf("pktR = %+v\n", pktR)
	})
	expectMark(tcdefs.MarkSeen)

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveLen(1))

	for ctKey, ctVal = range ct {
		// Get the only k,v in the map
	}

	v = ctVal.Data()
	Expect(v.A2B.FinSeen).To(BeFalse())
	Expect(v.B2A.FinSeen).To(BeFalse())
}

func TestTCPRecycleClosedConnNAT(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()
	bpfIfaceName = "Rec1"

	resetCTMap(ctMap) // ensure it is clean

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    7890,
		SYN:        true,
		DataOffset: 5,
	}

	_, ipv4, l4, _, synPkt, err := testPacketV4(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())
	tcp := l4.(*layers.TCP)

	err = natMap.Update(
		nat.NewNATKey(ipv4.DstIP, uint16(tcp.DstPort), uint8(ipv4.Protocol)).AsBytes(),
		nat.NewNATValue(0, 1, 0, 0).AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())

	natIP := net.IPv4(8, 8, 8, 8)
	natPort := uint16(666)

	err = natBEMap.Update(
		nat.NewNATBackendKey(0, 0).AsBytes(),
		nat.NewNATBackendValue(natIP, natPort).AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		pktR := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default)
		fmt.Printf("pktR = %+v\n", pktR)
	})
	expectMark(tcdefs.MarkSeen)

	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveLen(2))

	var (
		ctKey conntrack.Key
		ctVal conntrack.Value
	)

	for ctKey, ctVal = range ct {
		if ctVal.Type() == conntrack.TypeNATReverse {
			break
		}
	}

	v := ctVal.Data()
	v.A2B.FinSeen = true
	v.A2B.AckSeen = true
	v.A2B.Opener = true
	ctVal.SetLegA2B(v.A2B)
	v.B2A.FinSeen = true
	v.B2A.AckSeen = true
	v.B2A.Opener = true
	ctVal.SetLegB2A(v.B2A)

	fmt.Printf("ctVal = %+v\n", ctVal)

	_ = ctMap.Update(ctKey.AsBytes(), ctVal.AsBytes())

	skbMark = 0
	bpfIfaceName = "Rec2"
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		pktR := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default)
		fmt.Printf("pktR = %+v\n", pktR)
	})
	expectMark(tcdefs.MarkSeen)

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveLen(2))

	for ctKey, ctVal = range ct {
		if ctVal.Type() == conntrack.TypeNATReverse {
			break
		}
	}

	v = ctVal.Data()
	Expect(v.A2B.FinSeen).To(BeFalse())
	Expect(v.B2A.FinSeen).To(BeFalse())
}

// TestTCPRecycleClosedNATReverse covers a SYN sent straight to the backend that hits a closed service connection's reverse entry.
func TestTCPRecycleClosedNATReverse(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()
	bpfIfaceName = "RcR1"

	resetCTMap(ctMap)
	defer resetCTMap(ctMap)

	natIP := net.IPv4(8, 8, 8, 8).To4()
	natPort := uint16(666)

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    7890,
		SYN:        true,
		DataOffset: 5,
	}

	_, ipv4, l4, _, svcSynPkt, err := testPacketV4(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())
	tcp := l4.(*layers.TCP)
	svcIP := ipv4.DstIP

	err = natMap.Update(
		nat.NewNATKey(svcIP, uint16(tcp.DstPort), uint8(ipv4.Protocol)).AsBytes(),
		nat.NewNATValue(0, 1, 0, 0).AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())
	defer resetMap(natMap)
	err = natBEMap.Update(
		nat.NewNATBackendKey(0, 0).AsBytes(),
		nat.NewNATBackendValue(natIP, natPort).AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())
	defer resetMap(natBEMap)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	fwdKey := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, svcIP, 7890)
	revKey := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, natIP, natPort)

	// Open the service connection, then close it in both directions.
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(svcSynPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(fwdKey))
	Expect(ct).To(HaveKey(revKey))
	revVal := ct[revKey]
	Expect(revVal.Type()).To(Equal(conntrack.TypeNATReverse))

	v := revVal.Data()
	v.A2B.FinSeen = true
	v.A2B.AckSeen = true
	revVal.SetLegA2B(v.A2B)
	v.B2A.FinSeen = true
	v.B2A.AckSeen = true
	revVal.SetLegB2A(v.B2A)
	Expect(ctMap.Update(revKey.AsBytes(), revVal.AsBytes())).NotTo(HaveOccurred())

	// A new SYN straight to the backend recycles the closed reverse entry.
	directIP := *ipv4Default
	directIP.DstIP = natIP
	directSyn := *tcpSyn
	directSyn.DstPort = layers.TCPPort(natPort)
	_, _, _, _, directSynPkt, err := testPacketV4(nil, &directIP, &directSyn, nil)
	Expect(err).NotTo(HaveOccurred())

	bpfIfaceName = "RcR2"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(directSynPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(revKey))
	Expect(ct[revKey].Type()).To(Equal(conntrack.TypeNormal),
		"the SYN must open a new connection, not reuse the closed NAT reverse entry")
	Expect(ct[revKey].Data().FINsSeen()).To(BeFalse())
	newConn := ct[revKey]

	// The old forward entry names the new connection's key; its packets must not ride that connection.
	svcAck := *tcpSyn
	svcAck.SYN = false
	svcAck.ACK = true
	_, _, _, _, svcAckPkt, err := testPacketV4(nil, nil, &svcAck, nil)
	Expect(err).NotTo(HaveOccurred())

	bpfIfaceName = "RcR3"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(svcAckPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT))
	})

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).NotTo(HaveKey(fwdKey))
	Expect(ct).To(HaveKeyWithValue(revKey, newConn))

	// Once the direct connection closes, the pod can use the service again from the same port.
	v = newConn.Data()
	v.A2B.FinSeen = true
	newConn.SetLegA2B(v.A2B)
	v.B2A.FinSeen = true
	v.B2A.AckSeen = true
	newConn.SetLegB2A(v.B2A)
	Expect(ctMap.Update(revKey.AsBytes(), newConn.AsBytes())).NotTo(HaveOccurred())

	bpfIfaceName = "RcR4"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(svcSynPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(fwdKey))
	Expect(ct).To(HaveKey(revKey))
	Expect(ct[revKey].Type()).To(Equal(conntrack.TypeNATReverse))
	Expect(ct[revKey].Data().FINsSeen()).To(BeFalse())
}

// TestTCPRecycleClosedNATReverseOtherService checks that a SYN to another service with the same backend recycles a closed reverse entry.
func TestTCPRecycleClosedNATReverseOtherService(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()
	bpfIfaceName = "RcS1"

	resetCTMap(ctMap)
	defer resetCTMap(ctMap)

	natIP := net.IPv4(8, 8, 8, 8).To4()
	natPort := uint16(666)
	svc1Port := uint16(7890)
	svc2Port := uint16(7891)

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    layers.TCPPort(svc1Port),
		SYN:        true,
		DataOffset: 5,
	}
	_, ipv4, _, _, svc1SynPkt, err := testPacketV4(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())
	svc2Syn := *tcpSyn
	svc2Syn.DstPort = layers.TCPPort(svc2Port)
	_, _, _, _, svc2SynPkt, err := testPacketV4(nil, nil, &svc2Syn, nil)
	Expect(err).NotTo(HaveOccurred())

	defer resetMap(natMap)
	defer resetMap(natBEMap)
	for id, port := range []uint16{svc1Port, svc2Port} {
		Expect(natMap.Update(
			nat.NewNATKey(ipv4.DstIP, port, uint8(ipv4.Protocol)).AsBytes(),
			nat.NewNATValue(uint32(id), 1, 0, 0).AsBytes(),
		)).NotTo(HaveOccurred())
		Expect(natBEMap.Update(
			nat.NewNATBackendKey(uint32(id), 0).AsBytes(),
			nat.NewNATBackendValue(natIP, natPort).AsBytes(),
		)).NotTo(HaveOccurred())
	}

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	revKey := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, natIP, natPort)

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(svc1SynPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(revKey))
	revVal := ct[revKey]
	Expect(revVal.OrigPort()).To(Equal(svc1Port))

	v := revVal.Data()
	v.A2B.FinSeen = true
	v.A2B.AckSeen = true
	revVal.SetLegA2B(v.A2B)
	v.B2A.FinSeen = true
	v.B2A.AckSeen = true
	revVal.SetLegB2A(v.B2A)
	Expect(ctMap.Update(revKey.AsBytes(), revVal.AsBytes())).NotTo(HaveOccurred())

	bpfIfaceName = "RcS2"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(svc2SynPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(revKey))
	Expect(ct[revKey].Type()).To(Equal(conntrack.TypeNATReverse))
	Expect(ct[revKey].OrigPort()).To(Equal(svc2Port))
	Expect(ct[revKey].Data().FINsSeen()).To(BeFalse())
	svc2Rev := ct[revKey]

	// The first service's forward entry is left behind; its packets must not ride the new connection.
	svc1Fwd := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, ipv4.DstIP, svc1Port)
	svc2Fwd := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, ipv4.DstIP, svc2Port)
	Expect(ct).To(HaveKey(svc1Fwd))

	svc1Ack := *tcpSyn
	svc1Ack.SYN = false
	svc1Ack.ACK = true
	_, _, _, _, svc1AckPkt, err := testPacketV4(nil, nil, &svc1Ack, nil)
	Expect(err).NotTo(HaveOccurred())

	bpfIfaceName = "RcS3"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(svc1AckPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT))
	})

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).NotTo(HaveKey(svc1Fwd))
	Expect(ct).To(HaveKey(svc2Fwd))
	Expect(ct).To(HaveKeyWithValue(revKey, svc2Rev))
}

// TestTCPRecycleClosedNATReverseV6 checks create-time and lookup-time recycling of a closed reverse entry over IPv6.
func TestTCPRecycleClosedNATReverseV6(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()
	bpfIfaceName = "Rc61"

	resetCTMapV6(ctMapV6)
	defer resetCTMapV6(ctMapV6)

	natIP := net.ParseIP("abcd::ffff:0808:0808")
	natPort := uint16(666)
	svc1Port := uint16(7890)
	svc2Port := uint16(7891)

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    layers.TCPPort(svc1Port),
		SYN:        true,
		DataOffset: 5,
	}
	_, ipv6, _, _, svc1SynPkt, err := testPacketV6(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())
	svcIP := ipv6.DstIP
	svc2Syn := *tcpSyn
	svc2Syn.DstPort = layers.TCPPort(svc2Port)
	_, _, _, _, svc2SynPkt, err := testPacketV6(nil, nil, &svc2Syn, nil)
	Expect(err).NotTo(HaveOccurred())
	directIP := *ipv6Default
	directIP.DstIP = natIP
	directSyn := *tcpSyn
	directSyn.DstPort = layers.TCPPort(natPort)
	_, _, _, _, directSynPkt, err := testPacketV6(nil, &directIP, &directSyn, nil)
	Expect(err).NotTo(HaveOccurred())

	defer resetMap(natMapV6)
	defer resetMap(natBEMapV6)
	for id, port := range []uint16{svc1Port, svc2Port} {
		Expect(natMapV6.Update(
			nat.NewNATKeyV6(svcIP, port, uint8(layers.IPProtocolTCP)).AsBytes(),
			nat.NewNATValueV6(uint32(id), 1, 0, 0).AsBytes(),
		)).NotTo(HaveOccurred())
		Expect(natBEMapV6.Update(
			nat.NewNATBackendKeyV6(uint32(id), 0).AsBytes(),
			nat.NewNATBackendValueV6(natIP, natPort).AsBytes(),
		)).NotTo(HaveOccurred())
	}

	rtKey := routes.NewKeyV6(srcV6CIDR).AsBytes()
	rtVal := routes.NewValueV6WithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMapV6)
	Expect(rtMapV6.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	revKey := conntrack.NewKeyV6(uint8(layers.IPProtocolTCP), srcIPv6, 54321, natIP, natPort)

	closeRev := func() {
		ct, err := conntrack.LoadMapMemV6(ctMapV6)
		Expect(err).NotTo(HaveOccurred())
		Expect(ct).To(HaveKey(revKey))
		revVal := ct[revKey]
		v := revVal.Data()
		v.A2B.FinSeen = true
		v.A2B.AckSeen = true
		revVal.SetLegA2B(v.A2B)
		v.B2A.FinSeen = true
		v.B2A.AckSeen = true
		revVal.SetLegB2A(v.B2A)
		Expect(ctMapV6.Update(revKey.AsBytes(), revVal.AsBytes())).NotTo(HaveOccurred())
	}

	runSyn := func(iface string, pkt []byte) conntrack.MapMemV6 {
		bpfIfaceName = iface
		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(pkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withIPv6())
		ct, err := conntrack.LoadMapMemV6(ctMapV6)
		Expect(err).NotTo(HaveOccurred())
		Expect(ct).To(HaveKey(revKey))
		Expect(ct[revKey].Data().FINsSeen()).To(BeFalse())
		return ct
	}

	ct := runSyn("Rc61", svc1SynPkt)
	Expect(ct[revKey].Type()).To(Equal(conntrack.TypeNATReverse))
	Expect(ct[revKey].OrigPort()).To(Equal(svc1Port))

	// Another service with the same backend recycles the closed entry when it creates its reverse entry.
	closeRev()
	ct = runSyn("Rc62", svc2SynPkt)
	Expect(ct[revKey].Type()).To(Equal(conntrack.TypeNATReverse))
	Expect(ct[revKey].OrigPort()).To(Equal(svc2Port))

	// A direct SYN to the backend recycles the closed entry at lookup.
	closeRev()
	ct = runSyn("Rc63", directSynPkt)
	Expect(ct[revKey].Type()).To(Equal(conntrack.TypeNormal))
}

// TestTCPRecycleNeedsFINsBothWays checks that a SYN recycles an entry only after FINs both ways or a refused SYN.
func TestTCPRecycleNeedsFINsBothWays(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    7890,
		SYN:        true,
		DataOffset: 5,
	}
	_, ipv4, _, _, synPkt, err := testPacketV4(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	// srcIP < dstIP, so A is the workload, which opens the connection.
	key := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, dstIP, 7890)
	est := conntrack.Leg{SynSeen: true, AckSeen: true, Approved: true}

	with := func(l conntrack.Leg, f func(*conntrack.Leg)) conntrack.Leg {
		f(&l)
		return l
	}
	opener := func(l *conntrack.Leg) { l.Opener = true }
	fin := func(l *conntrack.Leg) { l.FinSeen = true }
	rst := func(l *conntrack.Leg) { l.RstSeen = true }

	for _, tc := range []struct {
		name           string
		a, b           conntrack.Leg
		expectRecycled bool
	}{
		{name: "FIN both ways", a: with(with(est, opener), fin), b: with(est, fin), expectRecycled: true},
		{name: "FIN and RST", a: with(with(est, opener), fin), b: with(est, rst)},
		{name: "RST both ways", a: with(with(est, opener), rst), b: with(est, rst)},
		{name: "established, server RST", a: with(est, opener), b: with(est, rst)},
		{
			name:           "server refused the SYN",
			a:              conntrack.Leg{SynSeen: true, Opener: true, Approved: true},
			b:              conntrack.Leg{RstSeen: true},
			expectRecycled: true,
		},
		{
			name: "client aborted its SYN",
			a:    conntrack.Leg{SynSeen: true, RstSeen: true, Opener: true, Approved: true},
		},
		{
			name: "Maglev failover entry (no SYN seen), server RST",
			a:    conntrack.Leg{Opener: true, Approved: true},
			b:    conntrack.Leg{RstSeen: true, Approved: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			RegisterTestingT(t)
			resetCTMap(ctMap)
			defer resetCTMap(ctMap)

			// A recycled entry is created afresh with packets = 1; a reused one keeps this count.
			tc.a.Packets = 10
			old := conntrack.NewValueNormal(0, 0, tc.a, tc.b)
			Expect(ctMap.Update(key.AsBytes(), old.AsBytes())).NotTo(HaveOccurred())

			bpfIfaceName = "RcF1"
			skbMark = 0
			runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
				res, err := bpfrun(synPkt)
				Expect(err).NotTo(HaveOccurred())
				Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
			})

			ct, err := conntrack.LoadMapMem(ctMap)
			Expect(err).NotTo(HaveOccurred())
			Expect(ct).To(HaveKey(key))
			Expect(ct[key].Data().A2B.Packets == 1).To(Equal(tc.expectRecycled))
		})
	}
}

// TestTCPRecycleRefusedConn checks that a SYN reusing a refused connection's tuple starts a new flow, NAT lookup included.
func TestTCPRecycleRefusedConn(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()

	const isn = 1000

	natIP := net.IPv4(8, 8, 8, 8).To4()
	natPort := uint16(666)

	synPkt := func(seq uint32) []byte {
		_, _, _, _, pkt, err := testPacketV4(nil, nil, &layers.TCP{
			SrcPort:    54321,
			DstPort:    7890,
			SYN:        true,
			Seq:        seq,
			DataOffset: 5,
		}, nil)
		Expect(err).NotTo(HaveOccurred())
		return pkt
	}

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	key := conntrack.NewKey(uint8(layers.IPProtocolTCP), srcIP, 54321, dstIP, 7890)

	// retryISN is a second SYN, from a new socket on the same port, before any reply.
	const retryISN = isn + 3000

	for _, tc := range []struct {
		name           string
		retry          bool
		ack            bool
		ackSeq         uint32
		expectRecycled bool
	}{
		{name: "RST ACKs the SYN", ack: true, ackSeq: isn + 1, expectRecycled: true},
		{name: "RST with a wrong ACK", ack: true, ackSeq: isn + 7},
		{name: "RST without ACK"},
		{name: "retry with a new ISN, RST ACKs it", retry: true, ack: true, ackSeq: retryISN + 1, expectRecycled: true},
		// Same packets as a spoofed SYN Y while X is live; we trust the newest SYN.
		{name: "retry with a new ISN, RST ACKs the old one", retry: true, ack: true, ackSeq: isn + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			RegisterTestingT(t)
			resetCTMap(ctMap)
			defer resetCTMap(ctMap)
			defer resetMap(natMap)
			defer resetMap(natBEMap)

			// No service yet: the SYN gets a NORMAL entry.
			bpfIfaceName = "RfS1"
			skbMark = 0
			runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
				res, err := bpfrun(synPkt(isn))
				Expect(err).NotTo(HaveOccurred())
				Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
			})

			if tc.retry {
				bpfIfaceName = "RfS0"
				skbMark = 0
				runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
					res, err := bpfrun(synPkt(retryISN))
					Expect(err).NotTo(HaveOccurred())
					Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
				})
			}

			rstIP := *ipv4Default
			rstIP.SrcIP, rstIP.DstIP = dstIP, srcIP
			_, _, _, _, rstPkt, err := testPacketV4(nil, &rstIP, &layers.TCP{
				SrcPort:    7890,
				DstPort:    54321,
				RST:        true,
				ACK:        tc.ack,
				Ack:        tc.ackSeq,
				DataOffset: 5,
			}, nil)
			Expect(err).NotTo(HaveOccurred())

			// to-WEP only gets packets an ingress program has already marked as seen.
			bpfIfaceName = "RfR1"
			skbMark = tcdefs.MarkSeen
			runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
				_, err := bpfrun(rstPkt)
				Expect(err).NotTo(HaveOccurred())
			})

			ct, err := conntrack.LoadMapMem(ctMap)
			Expect(err).NotTo(HaveOccurred())
			Expect(ct).To(HaveKey(key))
			Expect(ct[key].Data().RSTSeen()).To(Equal(tc.expectRecycled),
				"only an RST that ACKs the SYN is recorded")

			// The service appears; a SYN from the same port must reach it only if the old flow was refused.
			Expect(natMap.Update(
				nat.NewNATKey(dstIP, 7890, uint8(layers.IPProtocolTCP)).AsBytes(),
				nat.NewNATValue(0, 1, 0, 0).AsBytes(),
			)).NotTo(HaveOccurred())
			Expect(natBEMap.Update(
				nat.NewNATBackendKey(0, 0).AsBytes(),
				nat.NewNATBackendValue(natIP, natPort).AsBytes(),
			)).NotTo(HaveOccurred())

			bpfIfaceName = "RfS2"
			skbMark = 0
			runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
				res, err := bpfrun(synPkt(isn + 5000))
				Expect(err).NotTo(HaveOccurred())
				Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
			})

			ct, err = conntrack.LoadMapMem(ctMap)
			Expect(err).NotTo(HaveOccurred())
			Expect(ct).To(HaveKey(key))
			if tc.expectRecycled {
				Expect(ct[key].Type()).To(Equal(conntrack.TypeNATForward))
			} else {
				Expect(ct[key].Type()).To(Equal(conntrack.TypeNormal))
			}
		})
	}
}

// TestTCPSynAckToRetryNewISN checks that a SYN-ACK to a retry with a new ISN, from a new socket on the same port, marks the handshake.
func TestTCPSynAckToRetryNewISN(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()

	const (
		isn      = 1000
		retryISN = isn + 3000
	)

	synPkt := func(seq uint32) []byte {
		_, _, _, _, pkt, err := testPacketV4(nil, nil, &layers.TCP{
			SrcPort:    54321,
			DstPort:    7890,
			SYN:        true,
			Seq:        seq,
			DataOffset: 5,
		}, nil)
		Expect(err).NotTo(HaveOccurred())
		return pkt
	}

	resetCTMap(ctMap)
	defer resetCTMap(ctMap)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	key := conntrack.NewKey(uint8(layers.IPProtocolTCP), srcIP, 54321, dstIP, 7890)

	for i, seq := range []uint32{isn, retryISN} {
		bpfIfaceName = fmt.Sprintf("SrS%d", i)
		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt(seq))
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		})
	}

	synAckIP := *ipv4Default
	synAckIP.SrcIP, synAckIP.DstIP = dstIP, srcIP
	_, _, _, _, synAckPkt, err := testPacketV4(nil, &synAckIP, &layers.TCP{
		SrcPort:    7890,
		DstPort:    54321,
		SYN:        true,
		ACK:        true,
		Seq:        5000,
		Ack:        retryISN + 1,
		DataOffset: 5,
	}, nil)
	Expect(err).NotTo(HaveOccurred())

	// to-WEP only gets packets an ingress program has already marked as seen.
	bpfIfaceName = "SrSA"
	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		_, err := bpfrun(synAckPkt)
		Expect(err).NotTo(HaveOccurred())
	})

	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(key))
	// srcIP < dstIP, so B is the server's leg.
	Expect(ct[key].Data().B2A.SynSeen).To(BeTrue(), "the SYN-ACK to the retry was not matched")
}

// TestTCPSynFailingRPFKeepsISN checks that a SYN with a new ISN that fails RPF does not replace the stored ISN.
func TestTCPSynFailingRPFKeepsISN(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()

	const (
		isn      = 1000
		spoofISN = isn + 3000
		// The UT's skb ifindex is 1; the client is moved to ifindex 2 so packets on 1 fail RPF.
		clientIfIndex = 2
	)

	synPkt := func(seq uint32) []byte {
		_, _, _, _, pkt, err := testPacketV4(nil, nil, &layers.TCP{
			SrcPort:    54321,
			DstPort:    7890,
			SYN:        true,
			Seq:        seq,
			DataOffset: 5,
		}, nil)
		Expect(err).NotTo(HaveOccurred())
		return pkt
	}

	resetCTMap(ctMap)
	defer resetCTMap(ctMap)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey,
		routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes())).NotTo(HaveOccurred())

	key := conntrack.NewKey(uint8(layers.IPProtocolTCP), srcIP, 54321, dstIP, 7890)

	bpfIfaceName = "SfR1"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt(isn))
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	// The client now lives on clientIfIndex, in both the route and its CT leg.
	Expect(rtMap.Update(rtKey,
		routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, clientIfIndex).AsBytes())).NotTo(HaveOccurred())
	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(key))
	val := ct[key]
	// srcIP < dstIP, so A is the client's leg.
	legA := val.Data().A2B
	legA.Ifindex = clientIfIndex
	val.SetLegA2B(legA)
	Expect(ctMap.Update(key.AsBytes(), val.AsBytes())).NotTo(HaveOccurred())

	// A SYN with the client's address and a new ISN arrives on the wrong interface.
	bpfIfaceName = "SfR2"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt(spoofISN))
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT))
	})

	synAckIP := *ipv4Default
	synAckIP.SrcIP, synAckIP.DstIP = dstIP, srcIP
	_, _, _, _, synAckPkt, err := testPacketV4(nil, &synAckIP, &layers.TCP{
		SrcPort:    7890,
		DstPort:    54321,
		SYN:        true,
		ACK:        true,
		Seq:        5000,
		Ack:        isn + 1,
		DataOffset: 5,
	}, nil)
	Expect(err).NotTo(HaveOccurred())

	// to-WEP only gets packets an ingress program has already marked as seen.
	bpfIfaceName = "SfRA"
	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		_, err := bpfrun(synAckPkt)
		Expect(err).NotTo(HaveOccurred())
	})

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(key))
	Expect(ct[key].Data().B2A.SynSeen).To(BeTrue(), "the SYN that failed RPF replaced the stored ISN")
}

// TestTCPRecycleRefusedNATConn checks that a retry after a service backend refused the SYN gets a fresh backend pick.
func TestTCPRecycleRefusedNATConn(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()

	const isn = 1000

	be1IP := net.IPv4(8, 8, 8, 8).To4()
	be1Port := uint16(666)
	be2IP := net.IPv4(9, 9, 9, 9).To4()
	be2Port := uint16(999)

	synPkt := func(seq uint32) []byte {
		_, _, _, _, pkt, err := testPacketV4(nil, nil, &layers.TCP{
			SrcPort:    54321,
			DstPort:    7890,
			SYN:        true,
			Seq:        seq,
			DataOffset: 5,
		}, nil)
		Expect(err).NotTo(HaveOccurred())
		return pkt
	}

	resetCTMap(ctMap)
	defer resetCTMap(ctMap)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	defer resetMap(natMap)
	defer resetMap(natBEMap)
	Expect(natMap.Update(
		nat.NewNATKey(dstIP, 7890, uint8(layers.IPProtocolTCP)).AsBytes(),
		nat.NewNATValue(0, 1, 0, 0).AsBytes(),
	)).NotTo(HaveOccurred())
	setBackend := func(ip net.IP, port uint16) {
		Expect(natBEMap.Update(
			nat.NewNATBackendKey(0, 0).AsBytes(),
			nat.NewNATBackendValue(ip, port).AsBytes(),
		)).NotTo(HaveOccurred())
	}
	setBackend(be1IP, be1Port)

	fwdKey := conntrack.NewKey(uint8(layers.IPProtocolTCP), srcIP, 54321, dstIP, 7890)
	rev1Key := conntrack.NewKey(uint8(layers.IPProtocolTCP), srcIP, 54321, be1IP, be1Port)
	rev2Key := conntrack.NewKey(uint8(layers.IPProtocolTCP), srcIP, 54321, be2IP, be2Port)

	bpfIfaceName = "RfN1"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt(isn))
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	// Backend 1 refuses.
	rstIP := *ipv4Default
	rstIP.SrcIP, rstIP.DstIP = be1IP, srcIP
	_, _, _, _, rstPkt, err := testPacketV4(nil, &rstIP, &layers.TCP{
		SrcPort:    layers.TCPPort(be1Port),
		DstPort:    54321,
		RST:        true,
		ACK:        true,
		Ack:        isn + 1,
		DataOffset: 5,
	}, nil)
	Expect(err).NotTo(HaveOccurred())

	// to-WEP only gets packets an ingress program has already marked as seen.
	bpfIfaceName = "RfN2"
	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		_, err := bpfrun(rstPkt)
		Expect(err).NotTo(HaveOccurred())
	})

	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKey(rev1Key))
	Expect(ct[rev1Key].Data().RSTSeen()).To(BeTrue())

	// The retry hits the forward entry; it must be recycled and NAT pick again.
	setBackend(be2IP, be2Port)
	bpfIfaceName = "RfN3"
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt(isn + 5000))
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	})

	ct, err = conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).NotTo(HaveKey(rev1Key))
	Expect(ct).To(HaveKey(rev2Key))
	Expect(ct[rev2Key].Type()).To(Equal(conntrack.TypeNATReverse))
	Expect(ct).To(HaveKey(fwdKey))
	Expect(ct[fwdKey].ReverseNATKey()).To(Equal(rev2Key))
}

// TestTCPNATCreateOverForwardEntry checks a NAT'd SYN whose post-NAT key holds another flow's forward entry.
func TestTCPNATCreateOverForwardEntry(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()

	natIP := net.IPv4(8, 8, 8, 8).To4()
	natPort := uint16(666)
	otherBackendIP := net.IPv4(9, 9, 9, 9).To4()
	otherBackendPort := uint16(999)

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    7890,
		SYN:        true,
		DataOffset: 5,
	}
	_, ipv4, l4, _, synPkt, err := testPacketV4(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())
	tcp := l4.(*layers.TCP)

	Expect(natMap.Update(
		nat.NewNATKey(ipv4.DstIP, uint16(tcp.DstPort), uint8(ipv4.Protocol)).AsBytes(),
		nat.NewNATValue(0, 1, 0, 0).AsBytes(),
	)).NotTo(HaveOccurred())
	defer resetMap(natMap)
	Expect(natBEMap.Update(
		nat.NewNATBackendKey(0, 0).AsBytes(),
		nat.NewNATBackendValue(natIP, natPort).AsBytes(),
	)).NotTo(HaveOccurred())
	defer resetMap(natBEMap)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	// Another flow used natIP:natPort as its service, so its forward entry sits at our post-NAT key.
	postNATKey := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, natIP, natPort)
	otherRevKey := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, 54321, otherBackendIP, otherBackendPort)
	otherFwd := conntrack.NewValueNATForward(0, 0, otherRevKey)
	otherRev := func(fin bool) conntrack.Value {
		return conntrack.NewValueNATReverse(0, 0,
			conntrack.Leg{SynSeen: true, AckSeen: true, FinSeen: fin, Opener: true, Approved: true},
			conntrack.Leg{SynSeen: true, AckSeen: true, FinSeen: fin, Approved: true},
			nil, natIP, natPort)
	}

	closedRev, liveRev := otherRev(true), otherRev(false)
	// The forward entry's client port is 54321, so this reverse entry belongs to another flow.
	otherClientRev := otherRev(false)
	otherClientRev.SetOrigSport(54322)

	for _, tc := range []struct {
		name       string
		rev        *conntrack.Value
		expCreated bool
		expKeepRev bool
	}{
		{name: "stale forward entry", expCreated: true},
		{name: "closed connection", rev: &closedRev, expCreated: true},
		{name: "another client port's live connection", rev: &otherClientRev, expCreated: true, expKeepRev: true},
		{name: "live connection", rev: &liveRev},
	} {
		t.Run(tc.name, func(t *testing.T) {
			RegisterTestingT(t)
			resetCTMap(ctMap)
			defer resetCTMap(ctMap)

			Expect(ctMap.Update(postNATKey.AsBytes(), otherFwd.AsBytes())).NotTo(HaveOccurred())
			if tc.rev != nil {
				Expect(ctMap.Update(otherRevKey.AsBytes(), tc.rev.AsBytes())).NotTo(HaveOccurred())
			}

			bpfIfaceName = "NcF1"
			skbMark = 0
			runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
				res, err := bpfrun(synPkt)
				Expect(err).NotTo(HaveOccurred())
				if tc.expCreated {
					Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
				} else {
					Expect(res.Retval).To(Equal(resTC_ACT_SHOT))
				}
			})

			ct, err := conntrack.LoadMapMem(ctMap)
			Expect(err).NotTo(HaveOccurred())
			Expect(ct).To(HaveKey(postNATKey))
			if tc.expCreated {
				Expect(ct[postNATKey].Type()).To(Equal(conntrack.TypeNATReverse))
				Expect(ct[postNATKey].OrigPort()).To(Equal(uint16(7890)))
				if tc.expKeepRev {
					Expect(ct).To(HaveKeyWithValue(otherRevKey, *tc.rev))
				} else {
					Expect(ct).NotTo(HaveKey(otherRevKey))
				}
			} else {
				Expect(ct).To(HaveKeyWithValue(postNATKey, otherFwd))
				Expect(ct).To(HaveKeyWithValue(otherRevKey, *tc.rev))
			}
		})
	}
}

// TestTCPSeenNATCreateOverForwardEntry checks that a marked NAT'd SYN finding a forward entry at its post-NAT key is dropped, not tracked on it.
func TestTCPSeenNATCreateOverForwardEntry(t *testing.T) {
	RegisterTestingT(t)

	defer func() { bpfIfaceName = "" }()

	natIP := net.IPv4(8, 8, 8, 8).To4()
	natPort := uint16(666)
	otherBackendIP := net.IPv4(9, 9, 9, 9).To4()
	otherBackendPort := uint16(999)

	tcpSyn := &layers.TCP{
		SrcPort:    54321,
		DstPort:    7890,
		SYN:        true,
		DataOffset: 5,
	}
	_, ipv4, l4, _, synPkt, err := testPacketV4(nil, nil, tcpSyn, nil)
	Expect(err).NotTo(HaveOccurred())
	tcp := l4.(*layers.TCP)

	Expect(natMap.Update(
		nat.NewNATKey(ipv4.DstIP, uint16(tcp.DstPort), uint8(ipv4.Protocol)).AsBytes(),
		nat.NewNATValue(0, 1, 0, 0).AsBytes(),
	)).NotTo(HaveOccurred())
	defer resetMap(natMap)
	Expect(natBEMap.Update(
		nat.NewNATBackendKey(0, 0).AsBytes(),
		nat.NewNATBackendValue(natIP, natPort).AsBytes(),
	)).NotTo(HaveOccurred())
	defer resetMap(natBEMap)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())

	postNATKey := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, uint16(tcp.SrcPort), natIP, natPort)
	otherRevKey := conntrack.NewKey(uint8(ipv4.Protocol), srcIP, uint16(tcp.SrcPort), otherBackendIP, otherBackendPort)
	otherFwd := conntrack.NewValueNATForward(0, 0, otherRevKey)

	resetCTMap(ctMap)
	defer resetCTMap(ctMap)
	Expect(ctMap.Update(postNATKey.AsBytes(), otherFwd.AsBytes())).NotTo(HaveOccurred())

	// runBpfTest rejects a marked packet from a workload, so run the program directly.
	ctxIn := make([]byte, 18*4)
	binary.LittleEndian.PutUint32(ctxIn[2*4:3*4], tcdefs.MarkSeen)
	bpfIfaceName = "SNcF"
	setupAndRun(t, "debug", "calico_from_workload_ep", rulesDefaultAllow, func(progName string) {
		res, err := bpftoolProgRun(progName, synPkt, ctxIn)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT))
	})

	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	Expect(ct).To(HaveKeyWithValue(postNATKey, otherFwd),
		"a marked packet must not write TCP legs over a forward entry")
}
