// Copyright (c) 2025 Tigera, Inc. All rights reserved.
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

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	ctv4 "github.com/projectcalico/calico/felix/bpf/conntrack/v4"
	"github.com/projectcalico/calico/felix/bpf/qos"
	"github.com/projectcalico/calico/felix/bpf/routes"
	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
)

// TestQoSPacketRate tests the BPF implementation of packet rate QoS controls. It
// sets ingress and egress limits of 1 packet per second and attempts to send/receive
// 2 packets, expecting one to be successful and one to be dropped.
func TestQoSPacketRate(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWvwl"
	defer func() { bpfIfaceName = "" }()
	_, _, _, _, pktBytes, err := testPacketUDPDefault()
	Expect(err).NotTo(HaveOccurred())

	ctMap := conntrack.Map()
	err = ctMap.EnsureExists()
	Expect(err).NotTo(HaveOccurred())
	resetCTMap(ctMap) // ensure it is clean
	defer resetCTMap(ctMap)

	ifIndex := 1

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	// Populate QoS map
	resetQoSMap(qosMap)
	defer resetQoSMap(qosMap)
	key1 := qos.NewKey(uint32(ifIndex), 1, qos.IPFamilyV4)
	key2 := qos.NewKey(uint32(ifIndex), 0, qos.IPFamilyV4)
	value := qos.NewValue(1, 1, -1, 0)

	err = qosMap.Update(
		key1.AsBytes(),
		value.AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())
	err = qosMap.Update(
		key2.AsBytes(),
		value.AsBytes(),
	)
	Expect(err).NotTo(HaveOccurred())

	// Ingress, allow first packet, drop second (because of 1/sec limit)
	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC))

		res, err = bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT))
	}, withIngressQoSPacketRate())

	resetCTMap(ctMap) // ensure it is clean

	// Egress, allow first packet, drop second (because of 1/sec limit)
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))

		res, err = bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT))
	}, withEgressQoSPacketRate())
}

// The ingress packet-rate limit counts established traffic whatever host-stack code rides with BYPASS.
func TestQoSPacketRateIgnoresBypass(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWvwl"
	defer func() { bpfIfaceName = "" }()
	_, _, _, _, pktBytes, err := testPacketUDPDefault()
	Expect(err).NotTo(HaveOccurred())

	resetCTMap(ctMap)
	defer resetCTMap(ctMap)
	resetQoSMap(qosMap)
	defer resetQoSMap(qosMap)

	for _, mark := range []uint32{
		tcdefs.MarkSeenBypass,
		tcdefs.MarkSeenSkipFIB | tcdefs.MarkSeenBypass,
		tcdefs.MarkSeenNATOutgoing,
	} {
		// 1 packet/s with a burst of 1: only the first packet fits.
		Expect(qosMap.Update(qos.NewKey(1, 1, qos.IPFamilyV4).AsBytes(),
			qos.NewValue(1, 1, -1, 0).AsBytes())).NotTo(HaveOccurred())

		skbMark = mark
		runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			for i, want := range []string{"TC_ACT_UNSPEC", "TC_ACT_SHOT"} {
				res, err := bpfrun(pktBytes)
				Expect(err).NotTo(HaveOccurred())
				Expect(res.RetvalStr()).To(Equal(want), "mark 0x%08x packet %d", mark, i+1)
			}
		}, withIngressQoSPacketRate())
	}
}

type dscpTestCase struct {
	progName        string
	expectedSKBMark uint32
	srcAddr         net.IP
	dstAddr         net.IP
	expectedRet     int
	inDSCP          int8
	expectedOutDSCP int8
}

func TestDSCPv4_WEP(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWvwl"
	defer func() { bpfIfaceName = "" }()

	ctMap := conntrack.Map()
	err := ctMap.EnsureExists()
	Expect(err).NotTo(HaveOccurred())
	resetCTMap(ctMap) // ensure it is clean
	defer resetCTMap(ctMap)

	ifIndex := 1

	externalAddr := net.IPv4(3, 3, 3, 3) // a new address that, based on route map, is outside cluster.

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	for _, tc := range []dscpTestCase{
		// Dest outside cluster.
		{"calico_from_workload_ep", 0, srcIP, externalAddr, resTC_ACT_REDIRECT, 16, 16},
		{"calico_to_workload_ep", tcdefs.MarkSeen, srcIP, externalAddr, resTC_ACT_UNSPEC, 20, -1},

		// Src outside cluster.
		{"calico_to_workload_ep", tcdefs.MarkSeen, externalAddr, dstIP, resTC_ACT_UNSPEC, 20, -1},

		// Src and dest both inside cluster.
		{"calico_from_workload_ep", 0, srcIP, dstIP, resTC_ACT_REDIRECT, 16, -1},
	} {
		skbMark = tc.expectedSKBMark
		runBpfTest(t, tc.progName, rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			testDSCP(bpfrun, tc, false)
		}, withEgressDSCP(tc.inDSCP))
		resetCTMap(ctMap) // ensure it is clean
	}
}

func TestDSCPv4_HEP(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWvwl"
	defer func() { bpfIfaceName = "" }()

	ctMap := conntrack.Map()
	err := ctMap.EnsureExists()
	Expect(err).NotTo(HaveOccurred())
	resetCTMap(ctMap) // ensure it is clean
	defer resetCTMap(ctMap)

	ifIndex := 1

	externalAddr := net.IPv4(3, 3, 3, 3) // a new address that, based on route map, is outside cluster.

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalHost, ifIndex).AsBytes()
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteHost, ifIndex).AsBytes()
	err = rtMap.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	for _, tc := range []dscpTestCase{
		// Dest outside cluster.
		{"calico_to_host_ep", tcdefs.MarkSeen, srcIP, externalAddr, resTC_ACT_UNSPEC, 8, 8},
		{"calico_from_host_ep", 0, dstIP, externalAddr, resTC_ACT_UNSPEC, 40, -1},

		// Src outside cluster.
		{"calico_to_host_ep", tcdefs.MarkSeen, externalAddr, srcIP, resTC_ACT_UNSPEC, 8, -1},
		{"calico_from_host_ep", 0, externalAddr, dstIP, resTC_ACT_UNSPEC, 40, -1},

		// Src and dest are both hosts.
		{"calico_to_host_ep", tcdefs.MarkSeen, srcIP, dstIP, resTC_ACT_UNSPEC, 8, 8},
	} {
		skbMark = tc.expectedSKBMark
		runBpfTest(t, tc.progName, rulesAllowUDP, func(bpfrun bpfProgRunFn) {
			testDSCP(bpfrun, tc, false)
		}, withEgressDSCP(tc.inDSCP))
		resetCTMap(ctMap) // ensure it is clean
	}
}

func TestDSCPv6_WEP(t *testing.T) {
	RegisterTestingT(t)
	hostIP = node1ipV6

	bpfIfaceName = "HWvwl"
	defer func() { bpfIfaceName = "" }()

	ctMap := conntrack.Map()
	err := ctMap.EnsureExists()
	Expect(err).NotTo(HaveOccurred())
	resetCTMap(ctMap) // ensure it is clean
	defer resetCTMap(ctMap)

	ifIndex := 1

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKeyV6(srcV6CIDR).AsBytes()
	rtVal := routes.NewValueV6WithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	err = rtMapV6.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())

	rtKey = routes.NewKeyV6(dstV6CIDR).AsBytes()
	rtVal = routes.NewValueV6WithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	err = rtMapV6.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	defer resetRTMap(rtMapV6)

	externalAddr := net.ParseIP("dead:cafe::1") // a new address that, based on route map, is outside cluster.

	for _, tc := range []dscpTestCase{
		// Dest outside cluster.
		{"calico_from_workload_ep", 0, srcIPv6, externalAddr, resTC_ACT_REDIRECT, 16, 16},
		{"calico_to_workload_ep", tcdefs.MarkSeen, srcIPv6, externalAddr, resTC_ACT_UNSPEC, 20, -1},

		// Src outside cluster.
		{"calico_to_workload_ep", tcdefs.MarkSeen, externalAddr, dstIPv6, resTC_ACT_UNSPEC, 20, -1},

		// Src and dest both inside cluster.
		{"calico_from_workload_ep", 0, srcIPv6, dstIPv6, resTC_ACT_REDIRECT, 16, -1},
	} {
		skbMark = tc.expectedSKBMark
		runBpfTest(t, tc.progName, rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			testDSCP(bpfrun, tc, true)
		}, withEgressDSCP(tc.inDSCP), withIPv6())
		resetCTMap(ctMap) // ensure it is clean
	}
}

func TestDSCPv6_HEP(t *testing.T) {
	RegisterTestingT(t)
	hostIP = node1ipV6

	bpfIfaceName = "HWvwl"
	defer func() { bpfIfaceName = "" }()

	ctMap := conntrack.Map()
	err := ctMap.EnsureExists()
	Expect(err).NotTo(HaveOccurred())
	resetCTMap(ctMap) // ensure it is clean
	defer resetCTMap(ctMap)

	ifIndex := 1

	// Insert a reverse route for the source workload.
	rtKey := routes.NewKeyV6(srcV6CIDR).AsBytes()
	rtVal := routes.NewValueV6WithIfIndex(routes.FlagsLocalHost, ifIndex).AsBytes()
	err = rtMapV6.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())

	rtKey = routes.NewKeyV6(dstV6CIDR).AsBytes()
	rtVal = routes.NewValueV6WithIfIndex(routes.FlagsRemoteHost, ifIndex).AsBytes()
	err = rtMapV6.Update(rtKey, rtVal)
	Expect(err).NotTo(HaveOccurred())
	defer resetRTMap(rtMapV6)

	externalAddr := net.ParseIP("dead:cafe::1") // a new address that, based on route map, is outside cluster.

	for _, tc := range []dscpTestCase{
		// Dest outside cluster.
		{"calico_to_host_ep", tcdefs.MarkSeen, srcIPv6, externalAddr, resTC_ACT_UNSPEC, 8, 8},
		{"calico_from_host_ep", 0, dstIPv6, externalAddr, resTC_ACT_UNSPEC, 40, -1},

		// Src outside cluster.
		{"calico_to_host_ep", tcdefs.MarkSeen, externalAddr, dstIPv6, resTC_ACT_UNSPEC, 8, -1},
		{"calico_from_host_ep", 0, externalAddr, dstIPv6, resTC_ACT_UNSPEC, 40, -1},

		// Src and dest both hosts.
		{"calico_to_host_ep", tcdefs.MarkSeen, srcIPv6, dstIPv6, resTC_ACT_UNSPEC, 8, 8},
	} {
		skbMark = tc.expectedSKBMark
		runBpfTest(t, tc.progName, rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			testDSCP(bpfrun, tc, true)
		}, withEgressDSCP(tc.inDSCP), withIPv6())
		resetCTMap(ctMap) // ensure it is clean
	}
}

func testDSCP(bpfrun bpfProgRunFn, tc dscpTestCase, forIPv6 bool) {
	var (
		inPktBytes, expPktBytes []byte
		err                     error
	)

	if forIPv6 {
		ipv6Hdr := *ipv6Default
		ipv6Hdr.DstIP = tc.dstAddr
		ipv6Hdr.SrcIP = tc.srcAddr
		_, _, _, _, inPktBytes, err = testPacketV6(nil, &ipv6Hdr, nil, nil)
		Expect(err).NotTo(HaveOccurred())

		if tc.expectedOutDSCP >= 0 {
			ipv6Hdr.TrafficClass = uint8(tc.expectedOutDSCP << 2) // DSCP (6bits) + ECN (2bits)
		}
		_, _, _, _, expPktBytes, err = testPacketV6(nil, &ipv6Hdr, nil, nil)
		Expect(err).NotTo(HaveOccurred())
	} else {
		ipv4Hdr := *ipv4Default
		ipv4Hdr.DstIP = tc.dstAddr
		ipv4Hdr.SrcIP = tc.srcAddr
		_, _, _, _, inPktBytes, err = testPacketV4(nil, &ipv4Hdr, nil, nil)
		Expect(err).NotTo(HaveOccurred())

		if tc.expectedOutDSCP >= 0 {
			ipv4Hdr.TOS = uint8(tc.expectedOutDSCP) << 2 // DSCP (6bits) + ECN (2bits)
		}
		_, _, _, _, expPktBytes, err = testPacketV4(nil, &ipv4Hdr, nil, nil)
		Expect(err).NotTo(HaveOccurred())
	}

	res, err := bpfrun(inPktBytes)
	Expect(err).NotTo(HaveOccurred())

	Expect(res.Retval).To(Equal(tc.expectedRet))
	Expect(res.dataOut).To(HaveLen(len(expPktBytes)))
	Expect(res.dataOut).To(Equal(expPktBytes))
}

// TestQoSConnLimitEgressRecycleNotDoubleCounted verifies that when the BPF
// conntrack lookup recycles an existing CT entry (tcp_recycled path) and
// treats the new SYN as CT_NEW, the egress connection-limit counter does not
// double-count.
//
// Sub-case A exercises the "well-behaved" path where the close-time
// decrement already fired (CONNLIMIT_DEC set on the old entry): the recycle
// helper bails idempotently, the new SYN increments — net delta 0.
//
// Sub-case B exercises the "decrement-was-missed" path where the old entry
// was counted (CONNLIMIT_EGRESS set) but never decremented (CONNLIMIT_DEC
// NOT set): without the fix the counter would drift from 1 → 2, with the
// fix the recycle helper decrements (1 → 0) and then the new SYN
// re-increments (0 → 1).
func TestQoSConnLimitEgressRecycleNotDoubleCounted(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWcr"
	defer func() { bpfIfaceName = "" }()

	const (
		// ifIndex must match the BPF UT's default skb ifindex so the
		// workload RPF check (route iface vs skb iface) passes.
		// TestQoSPacketRate uses 1; same here.
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 12345
		dstPort        uint16 = 8055
	)

	// Routes (same shape as TestQoSPacketRate): local workload source,
	// remote workload destination.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())

	// preloadCTEntry installs a recyclable NORMAL CT entry for the
	// (srcIP, srcPort, dstIP, dstPort) tuple this test uses. Both legs
	// carry fin_seen so tcp_recycled() returns true. The leg ifindex is
	// set on the opener leg (a) to match our pod interface, which is
	// where qos_connlimit_decrement_for_ct will read it from.
	legA := ctv4.Leg{SynSeen: true, AckSeen: true, FinSeen: true, Opener: true, Ifindex: ifIndex}
	legB := ctv4.Leg{SynSeen: true, AckSeen: true, FinSeen: true}
	// The CT key normalizes the A/B ordering; we use NewKey with
	// proto/IPs/ports in our tuple's source-first order — internal
	// normalization picks A and B based on src_lt_dest. The keys
	// the BPF program looks up must match exactly, so we use the
	// same constructor here that the BPF lookup uses logically.
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	preloadCTEntry := func(flags uint32) {
		v := ctv4.NewValueNormal(time.Duration(0), flags, legA, legB)
		Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())
	}

	// seedQoSCount populates the egress connlimit map entry for ifIndex
	// with max=maxConnections and the given current_count.
	seedQoSCount := func(current uint32) {
		key := qos.NewKey(uint32(ifIndex), 0 /* egress */, qos.IPFamilyV4)
		v := qos.NewConnValue(maxConnections, current)
		Expect(qosConnMap.Update(key.AsBytes(), v.AsBytes())).NotTo(HaveOccurred())
	}

	readQoSCount := func() uint32 {
		key := qos.NewKey(uint32(ifIndex), 0, qos.IPFamilyV4)
		b, err := qosConnMap.Get(key.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	// SYN packet from srcIP:srcPort → dstIP:dstPort.
	_, _, _, _, pktBytes, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	t.Run("recycle of properly-closed entry: counter stays at 1", func(t *testing.T) {
		RegisterTestingT(t)
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		defer resetCTMap(ctMap)
		defer resetQoSMap(qosConnMap)

		// Close-time decrement already fired on the old entry, leaving
		// CONNLIMIT_DEC set and the QoS counter at 0.
		preloadCTEntry(ctv4.FlagConnLimitOut | ctv4.FlagConnLimitDec)
		seedQoSCount(0)

		// Run the from_wep program. Because there's a matching CT
		// entry in the "fin both sides" state, calico_ct_lookup hits
		// tcp_recycled, deletes the entry, and falls through to
		// CT_NEW; new_flow_entrypoint then runs and increments.
		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(pktBytes)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withEgressQoSConnLimit())

		// Net delta: 0 → 1. Recycle helper bails on CONNLIMIT_DEC; new
		// SYN increments to 1.
		Expect(readQoSCount()).To(Equal(uint32(1)))
	})

	t.Run("recycle of never-decremented entry: counter stays at 1, not 2", func(t *testing.T) {
		RegisterTestingT(t)
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		defer resetCTMap(ctMap)
		defer resetQoSMap(qosConnMap)

		// Old entry was counted at SYN time (CONNLIMIT_EGRESS set) but
		// never decremented (CONNLIMIT_DEC NOT set). QoS counter is at
		// 1, reflecting the leaked count.
		preloadCTEntry(ctv4.FlagConnLimitOut)
		seedQoSCount(1)

		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(pktBytes)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withEgressQoSConnLimit())

		// With the fix: recycle helper sets CONNLIMIT_DEC and
		// decrements 1 → 0; new_flow_entrypoint then increments 0 → 1.
		// Without the fix: 1 + 1 = 2 (drift).
		Expect(readQoSCount()).To(Equal(uint32(1)))
	})

	t.Run("recycle of never-decremented NAT reverse entry: counter stays at 1, not 2", func(t *testing.T) {
		RegisterTestingT(t)
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		defer resetCTMap(ctMap)
		defer resetQoSMap(qosConnMap)

		// A closed, still-counted service connection left its reverse entry; the pod now connects to the backend directly.
		v := ctv4.NewValueNATReverse(time.Duration(0), ctv4.FlagConnLimitOut, legA, legB,
			nil, net.IPv4(10, 96, 0, 1), 80)
		Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())
		seedQoSCount(1)

		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(pktBytes)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withEgressQoSConnLimit())

		Expect(readQoSCount()).To(Equal(uint32(1)))
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		Expect(ctv4.ValueFromBytes(b).Type()).To(Equal(ctv4.TypeNormal))
	})
}

// TestQoSConnLimitIngressRetransmissionOfRejectedStillOverLimit verifies that
// when a SYN retransmission arrives at to-wep for a connection that was
// previously rejected (CT entry carries CONNLIMIT_INGRESS_REJECTED) AND the
// counter is still at the limit, the BPF dataplane:
//
//   - re-runs qos_connlimit_check_and_increment, which fails because the
//     counter is saturated;
//   - rejects the retransmission with TCP RST (same diagnostic path as the
//     first-SYN reject); and
//   - leaves the QoS counter at the limit (the failed check does not
//     increment).
//
// The relevant logic lives in tc.c:~1421 (calico_to_workload_ep ingress
// connlimit handling). The branch fires when CONNLIMIT_INGRESS_REJECTED is
// propagated to result.flags (but not CONNLIMIT_INGRESS) — the "second
// chance" path. The companion test
// TestQoSConnLimitIngressRetransmissionOfRejectedSecondChance covers the
// case where the second chance succeeds (counter has dipped below the
// limit).
func TestQoSConnLimitIngressRetransmissionOfRejectedStillOverLimit(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWretxR"
	defer func() { bpfIfaceName = "" }()

	const (
		// ifIndex must match the BPF UT's default skb ifindex so the
		// to-wep program's RPF check passes (route iface == skb iface).
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 23456 // remote opener
		dstPort        uint16 = 8055  // workload listening port
	)

	// Routes (same shape as TestQoSPacketRate's ingress test).
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// Pre-populate the CT entry for the 5-tuple that was rejected on its
	// first SYN. State: opener (srcIP) sent SYN; responder (dstIP) never
	// responded. Flag: CONNLIMIT_INGRESS_REJECTED only — under the new
	// semantics, CONNLIMIT_INGRESS is set only on a successful count, so a
	// rejected entry carries REJECTED alone. No FIN/RST on either side, so
	// tcp_recycled() returns false and the existing entry is used.
	legA := ctv4.Leg{SynSeen: true, Opener: true}
	legB := ctv4.Leg{Ifindex: ifIndex}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0),
		ctv4.FlagConnLimitInRej,
		legA, legB)
	Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

	// Pre-populate the ingress connlimit map entry with the counter AT
	// the limit. The retransmission's second-chance check should re-run
	// and fail (current_count >= max_connections), keeping the rejection.
	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, maxConnections).AsBytes())).
		NotTo(HaveOccurred())

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	// Retransmitted SYN matching the same 5-tuple as the rejected entry.
	_, _, _, _, pktBytes, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	// Ingress program: skb already marked seen (the packet passed through
	// from-hep earlier).
	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		// TC_ACT_UNSPEC at this hook would transmit the RST on into
		// the pod, away from the client it is addressed to.
		Expect(res.Retval).NotTo(Equal(resTC_ACT_UNSPEC))
	}, withIngressQoSConnLimit())

	// Counter must be unchanged — qos_connlimit_check_and_increment fails
	// (current_count >= max_connections) without incrementing.
	Expect(readQoSCount()).To(Equal(uint32(maxConnections)))

	// CT entry's flags must be unchanged: REJECTED still set, INGRESS not
	// set (the retransmission didn't successfully count).
	ctValBytes, err := ctMap.Get(k.AsBytes())
	Expect(err).NotTo(HaveOccurred())
	ctVal := ctv4.ValueFromBytes(ctValBytes)
	Expect(ctVal.Flags() & ctv4.FlagConnLimitInRej).To(Equal(ctv4.FlagConnLimitInRej))
	Expect(ctVal.Flags() & ctv4.FlagConnLimitIn).To(Equal(uint32(0)))
}

// TestQoSConnLimitIngressRetransmissionOfRejectedSecondChance verifies the
// "second-chance accept" path: a SYN retransmission for a previously-rejected
// CT entry succeeds when the counter has dipped below the limit since the
// original rejection (e.g. another connection closed in the meantime).
//
// On success the BPF dataplane:
//
//   - increments the QoS counter (current_count → maxConnections);
//   - sets CONNLIMIT_INGRESS on the CT entry;
//   - clears CONNLIMIT_INGRESS_REJECTED on the CT entry (mandatory — the
//     cleanup-time decrement gates on INGRESS && !INGRESS_REJECTED, so
//     leaving REJECTED set would leak the slot upward at close time);
//   - allows the SYN through (no TCP RST).
func TestQoSConnLimitIngressRetransmissionOfRejectedSecondChance(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWretxS"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 23456
		dstPort        uint16 = 8055
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// CT entry from the original rejection — REJECTED only, no INGRESS.
	legA := ctv4.Leg{SynSeen: true, Opener: true}
	legB := ctv4.Leg{Ifindex: ifIndex}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0),
		ctv4.FlagConnLimitInRej,
		legA, legB)
	Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

	// QoS counter is one below the limit — slot has freed since the
	// original rejection. The retransmission's second-chance check
	// should re-run and succeed.
	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, maxConnections-1).AsBytes())).
		NotTo(HaveOccurred())

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	_, _, _, _, pktBytes, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		// Accepted path: no TCP_RST tail call. The packet proceeds
		// through forward_or_drop; BPF returns TC_ACT_UNSPEC, kernel
		// forwards the SYN to the workload normally.
		Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC))
	}, withIngressQoSConnLimit())

	// Counter incremented from maxConnections-1 to maxConnections.
	Expect(readQoSCount()).To(Equal(uint32(maxConnections)))

	// CT entry flags now have INGRESS set and REJECTED cleared.
	ctValBytes, err := ctMap.Get(k.AsBytes())
	Expect(err).NotTo(HaveOccurred())
	ctVal := ctv4.ValueFromBytes(ctValBytes)
	Expect(ctVal.Flags() & ctv4.FlagConnLimitIn).To(Equal(ctv4.FlagConnLimitIn))
	Expect(ctVal.Flags() & ctv4.FlagConnLimitInRej).To(Equal(uint32(0)))
}

// TestQoSConnLimitIngressRetransmissionOfAccepted verifies that when a SYN
// retransmission arrives at to-wep for a connection that was previously
// *accepted* (CT entry carries CONNLIMIT_INGRESS), the BPF dataplane:
//
//   - allows the retransmission (the connection already exists); and
//   - does NOT re-increment the QoS counter (the entry was already counted
//     on its first SYN).
//
// This pins the new "INGRESS-precedes-REJECTED" precedence in tc.c — even
// if a concurrent-SYN race left both flags on the same entry, the presence
// of CONNLIMIT_INGRESS wins and the retransmission is allowed.
func TestQoSConnLimitIngressRetransmissionOfAccepted(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWretxa"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 23457
		dstPort        uint16 = 8055
	)

	// Routes (same shape as the rejected-retransmission test).
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// Pre-populate the CT entry for an accepted connection. Flag:
	// CONNLIMIT_INGRESS only — the entry contributed to the counter on
	// its first SYN. No FIN/RST.
	legA := ctv4.Leg{SynSeen: true, Opener: true}
	legB := ctv4.Leg{Ifindex: ifIndex}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0),
		ctv4.FlagConnLimitIn,
		legA, legB)
	Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

	// Connlimit map: max=3, current=1 (this entry was already counted).
	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, 1).AsBytes())).
		NotTo(HaveOccurred())

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	// Retransmitted SYN matching the accepted entry's 5-tuple.
	_, _, _, _, pktBytes, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(pktBytes)
		Expect(err).NotTo(HaveOccurred())
		// Retransmission allowed: program returns TC_ACT_UNSPEC (no
		// reject, no special verdict — packet proceeds normally).
		Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC))
	}, withIngressQoSConnLimit())

	// Counter must be unchanged at 1 — the "already counted" arm of the
	// ingress check does NOT call qos_connlimit_check_and_increment.
	Expect(readQoSCount()).To(Equal(uint32(1)))
}

// TestQoSConnLimitIngressFirstSYN covers the plain first-SYN admission
// decision at to-wep, both outcomes. The sibling tests in this file all cover
// retransmission and recycle cases; this is the base case they build on.
//
// "First SYN" here means the first SYN seen at *this* hook, not the first in
// the system: the ingress block in tc.c is gated on is_tcp_syn(), which reads
// CT_RES_SYN, and calico_ct_lookup only sets that on a lookup hit. The
// source-side program (from-wep or from-hep) has therefore already created the
// CT entry by the time the SYN reaches to-wep. What distinguishes a first SYN
// is that the entry carries neither CONNLIMIT_INGRESS nor
// CONNLIMIT_INGRESS_REJECTED yet.
func TestQoSConnLimitIngressFirstSYN(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWfsi"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 23460 // remote opener
		dstPort        uint16 = 8055  // workload listening port
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)

	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	readCTFlags := func() uint32 {
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return ctv4.ValueFromBytes(b).Flags()
	}

	// The CT entry the source-side program created: opener has sent its SYN,
	// the responder has not replied, and no connlimit flag has been set yet.
	// current is the counter value this sub-case starts from.
	seed := func(current uint32) {
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)

		legA := ctv4.Leg{SynSeen: true, Opener: true}
		legB := ctv4.Leg{Ifindex: ifIndex}
		v := ctv4.NewValueNormal(time.Duration(0), 0 /* no connlimit flags */, legA, legB)
		Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

		Expect(qosConnMap.Update(qosKey.AsBytes(),
			qos.NewConnValue(maxConnections, current).AsBytes())).NotTo(HaveOccurred())
	}

	_, _, _, _, synPkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	t.Run("under the limit: counted and admitted", func(t *testing.T) {
		RegisterTestingT(t)
		seed(1)
		defer resetQoSMap(qosConnMap)

		skbMark = tcdefs.MarkSeen
		runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			// Admitted: no TCP_RST tail call, packet proceeds normally.
			Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC))
		}, withIngressQoSConnLimit())

		Expect(readQoSCount()).To(Equal(uint32(2)), "first SYN was not counted")
		Expect(readCTFlags()&ctv4.FlagConnLimitIn).To(Equal(ctv4.FlagConnLimitIn),
			"admitted SYN must stamp CONNLIMIT_INGRESS, or nothing can decrement it on close")
		Expect(readCTFlags() & ctv4.FlagConnLimitInRej).To(Equal(uint32(0)))
	})

	t.Run("at the limit: rejected and not counted", func(t *testing.T) {
		RegisterTestingT(t)
		seed(maxConnections)
		defer resetQoSMap(qosConnMap)

		skbMark = tcdefs.MarkSeen
		runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			// TC_ACT_UNSPEC here would send the RST into the pod.
			Expect(res.Retval).NotTo(Equal(resTC_ACT_UNSPEC))
		}, withIngressQoSConnLimit())

		// The failed check must not increment.
		Expect(readQoSCount()).To(Equal(uint32(maxConnections)))
		// Guard against a vacuous pass: REJECTED proves the check ran and
		// failed, rather than the SYN never reaching the block.
		Expect(readCTFlags()&ctv4.FlagConnLimitInRej).To(Equal(ctv4.FlagConnLimitInRej),
			"rejected SYN must stamp CONNLIMIT_INGRESS_REJECTED")
		Expect(readCTFlags() & ctv4.FlagConnLimitIn).To(Equal(uint32(0)))
	})
}

// Covers CORE-13478 Failure.4: a host-origin SYN skips policy, so the ingress
// limit never sees it.
func TestQoSConnLimitIngressHostOriginatedSYNSkipsCheck(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWhos"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 23461 // the node itself
		dstPort        uint16 = 8055  // workload listening port
	)

	// A local-host source route is what tc.c tests before skipping policy.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalHost, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)

	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	readCTFlags := func() uint32 {
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return ctv4.ValueFromBytes(b).Flags()
	}

	// No CT entry: this is the first SYN of a new host-origin connection, and
	// the program creates the entry itself.
	resetCTMap(ctMap)
	resetQoSMap(qosConnMap)
	defer resetQoSMap(qosConnMap)

	// Already at the limit, so a policed SYN would be rejected here.
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, maxConnections).AsBytes())).NotTo(HaveOccurred())

	_, _, _, _, synPkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	t.Run("at the limit: host-origin SYN is admitted", func(t *testing.T) {
		RegisterTestingT(t)

		// tc.c only skips policy for a packet no other program has seen.
		skbMark = 0
		runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			// Admitted despite being at the limit: no TCP_RST tail call.
			Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC))
		}, withIngressQoSConnLimit(), withFromHost())

		Expect(readQoSCount()).To(Equal(uint32(maxConnections)), "host-origin SYN was counted")

		// Neither flag proves the block was skipped rather than run. The
		// recount must make the same distinction.
		Expect(readCTFlags() & ctv4.FlagConnLimitIn).To(Equal(uint32(0)))
		Expect(readCTFlags() & ctv4.FlagConnLimitInRej).To(Equal(uint32(0)))

		// The stamp the recount keys on, so the two cannot drift apart.
		Expect(readCTFlags()&ctv4.FlagHostOrigin).To(Equal(ctv4.FlagHostOrigin),
			"host-origin SYN must stamp HOST_ORIGIN")
	})
}

// TestQoSConnLimitEgressFirstSYN covers the plain first-SYN admission decision
// at from-wep, both outcomes.
//
// The egress path differs from ingress in more than direction: the check sits
// in a different block (tc.c, after policy rather than at to-wep), there is no
// pre-existing CT entry — this is a genuinely new flow — and CONNLIMIT_EGRESS
// is applied through ct_ctx_nat->flags as the entry is created rather than
// stamped onto an existing one. So ingress passing is not evidence that egress
// does.
func TestQoSConnLimitEgressFirstSYN(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWfse"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 12349
		dstPort        uint16 = 8055
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)

	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	qosKey := qos.NewKey(uint32(ifIndex), 0 /* egress */, qos.IPFamilyV4)

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	// No CT entry: a genuinely new outbound flow.
	seed := func(current uint32) {
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		Expect(qosConnMap.Update(qosKey.AsBytes(),
			qos.NewConnValue(maxConnections, current).AsBytes())).NotTo(HaveOccurred())
	}

	_, _, _, _, synPkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	t.Run("under the limit: counted and admitted", func(t *testing.T) {
		RegisterTestingT(t)
		seed(1)
		defer resetQoSMap(qosConnMap)

		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withEgressQoSConnLimit())

		Expect(readQoSCount()).To(Equal(uint32(2)), "first SYN was not counted")

		// The new CT entry must carry CONNLIMIT_EGRESS, or the close and
		// cleanup paths cannot decrement it.
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred(), "no CT entry was created for the admitted flow")
		Expect(ctv4.ValueFromBytes(b).Flags()&ctv4.FlagConnLimitOut).
			To(Equal(ctv4.FlagConnLimitOut), "admitted flow must be stamped CONNLIMIT_EGRESS")
	})

	t.Run("at the limit: rejected and not counted", func(t *testing.T) {
		RegisterTestingT(t)
		seed(maxConnections)
		defer resetQoSMap(qosConnMap)

		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			// Note the return code does NOT distinguish reject from admit on
			// egress: the reject path tail-calls PROG_INDEX_TCP_RST, which
			// builds the RST and redirects it back to the workload, so both
			// outcomes return TC_ACT_REDIRECT. Do not use it as the signal
			// that the limit fired.
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withEgressQoSConnLimit())

		Expect(readQoSCount()).To(Equal(uint32(maxConnections)))

		// This is the discriminator instead. The check sits ahead of the CT
		// create, and a rejected SYN goes straight to deny, so the flow
		// leaves no conntrack state — whereas the admitted case above ends
		// with an entry stamped CONNLIMIT_EGRESS. Without this the assertion
		// on the counter would pass just as happily if the SYN had never
		// reached the check at all.
		_, err := ctMap.Get(k.AsBytes())
		Expect(err).To(HaveOccurred(),
			"rejected SYN must not create a CT entry")
	})
}

// TestQoSConnLimitV6FirstSYN is the IPv6 counterpart of the first-SYN tests
// above. The v4 and v6 dataplanes are the same C source compiled twice
// (IPVER6), so the admission *logic* cannot differ between them; what can
// differ is whether the v6 programs reach the check at all and which
// cali_qos_conn entry they address, since family is part of that map's key.
// Those are what this covers, which is why it does not port every v4 case —
// the retransmission and recycle paths are family-agnostic and already
// covered.
func TestQoSConnLimitV6FirstSYN(t *testing.T) {
	RegisterTestingT(t)

	hostIP = node1ipV6
	defer func() { hostIP = node1ip }()

	bpfIfaceName = "HWfs6"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 23461
		dstPort        uint16 = 8055
	)

	rtKey := routes.NewKeyV6(srcV6CIDR).AsBytes()
	rtVal := routes.NewValueV6WithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMapV6.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKeyV6(dstV6CIDR).AsBytes()
	rtVal = routes.NewValueV6WithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMapV6.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMapV6)

	ctMap := conntrack.MapV6()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)

	k := conntrack.NewKeyV6(6, srcIPv6, srcPort, dstIPv6, dstPort)
	// Family is part of the cali_qos_conn key: a v6 program must address the
	// family=6 entry, not the v4 one.
	ingressKey := qos.NewKey(uint32(ifIndex), 1, qos.IPFamilyV6)
	egressKey := qos.NewKey(uint32(ifIndex), 0, qos.IPFamilyV6)

	readCount := func(qk qos.Key) uint32 {
		b, err := qosConnMap.Get(qk.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	readCTFlags := func() uint32 {
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return ctv4.ValueV6FromBytes(b).Flags()
	}

	_, _, _, _, synPkt, err := testPacketTCPV6WithPayload(dstIPv6, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	t.Run("ingress under the limit: counted and admitted", func(t *testing.T) {
		RegisterTestingT(t)
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		defer resetQoSMap(qosConnMap)

		// The CT entry the source-side program created, not yet counted.
		legA := ctv4.Leg{SynSeen: true, Opener: true}
		legB := ctv4.Leg{Ifindex: ifIndex}
		v := conntrack.NewValueV6Normal(time.Duration(0), 0, legA, legB)
		Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())
		Expect(qosConnMap.Update(ingressKey.AsBytes(),
			qos.NewConnValue(maxConnections, 1).AsBytes())).NotTo(HaveOccurred())

		skbMark = tcdefs.MarkSeen
		runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC))
		}, withIngressQoSConnLimit(), withIPv6())

		Expect(readCount(ingressKey)).To(Equal(uint32(2)), "v6 first SYN was not counted")
		Expect(readCTFlags() & ctv4.FlagConnLimitIn).To(Equal(ctv4.FlagConnLimitIn))
	})

	t.Run("ingress at the limit: rejected and not counted", func(t *testing.T) {
		RegisterTestingT(t)
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		defer resetQoSMap(qosConnMap)

		legA := ctv4.Leg{SynSeen: true, Opener: true}
		legB := ctv4.Leg{Ifindex: ifIndex}
		v := conntrack.NewValueV6Normal(time.Duration(0), 0, legA, legB)
		Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())
		Expect(qosConnMap.Update(ingressKey.AsBytes(),
			qos.NewConnValue(maxConnections, maxConnections).AsBytes())).NotTo(HaveOccurred())

		skbMark = tcdefs.MarkSeen
		runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			// TC_ACT_UNSPEC here would send the RST into the pod.
			Expect(res.Retval).NotTo(Equal(resTC_ACT_UNSPEC))
		}, withIngressQoSConnLimit(), withIPv6())

		Expect(readCount(ingressKey)).To(Equal(uint32(maxConnections)))
		// REJECTED proves the check ran and failed, rather than the SYN never
		// reaching the block — the counter alone cannot tell those apart.
		Expect(readCTFlags() & ctv4.FlagConnLimitInRej).To(Equal(ctv4.FlagConnLimitInRej))
	})

	t.Run("egress under the limit: counted and admitted", func(t *testing.T) {
		RegisterTestingT(t)
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		defer resetQoSMap(qosConnMap)

		// No CT entry: a genuinely new outbound v6 flow.
		Expect(qosConnMap.Update(egressKey.AsBytes(),
			qos.NewConnValue(maxConnections, 1).AsBytes())).NotTo(HaveOccurred())

		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withEgressQoSConnLimit(), withIPv6())

		Expect(readCount(egressKey)).To(Equal(uint32(2)), "v6 first SYN was not counted")
		Expect(readCTFlags()&ctv4.FlagConnLimitOut).To(Equal(ctv4.FlagConnLimitOut),
			"admitted v6 flow must be stamped CONNLIMIT_EGRESS")
	})
}

// TestQoSConnLimitV6DualStackCountersAreIndependent verifies that a v6
// connection increments the family=6 counter and leaves the family=4 counter
// for the same interface and direction untouched.
//
// There is one cali_qos_conn map for both families; they are separated only by
// the family field of the key, which the C side fills from the compile-time
// IPVER6 and the Go side from the scanner's configured family. This is the
// invariant that separation exists for, and it is the one thing a v4-only or
// v6-only test cannot catch: either would pass unchanged if the family
// dimension were dropped from the key altogether, because each would simply
// find the single remaining entry.
func TestQoSConnLimitV6DualStackCountersAreIndependent(t *testing.T) {
	RegisterTestingT(t)

	hostIP = node1ipV6
	defer func() { hostIP = node1ip }()

	bpfIfaceName = "HWds6"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 12350
		dstPort        uint16 = 8055
	)

	rtKey := routes.NewKeyV6(srcV6CIDR).AsBytes()
	rtVal := routes.NewValueV6WithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMapV6.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKeyV6(dstV6CIDR).AsBytes()
	rtVal = routes.NewValueV6WithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMapV6.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMapV6)

	ctMap := conntrack.MapV6()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// A dual-stack pod: one egress entry per family on the same ifindex. The
	// v4 side is mid-flight with two connections of its own.
	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	v4Key := qos.NewKey(uint32(ifIndex), 0, qos.IPFamilyV4)
	v6Key := qos.NewKey(uint32(ifIndex), 0, qos.IPFamilyV6)
	Expect(qosConnMap.Update(v4Key.AsBytes(),
		qos.NewConnValue(maxConnections, 2).AsBytes())).NotTo(HaveOccurred())
	Expect(qosConnMap.Update(v6Key.AsBytes(),
		qos.NewConnValue(maxConnections, 0).AsBytes())).NotTo(HaveOccurred())

	readCount := func(qk qos.Key) uint32 {
		b, err := qosConnMap.Get(qk.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	_, _, _, _, synPkt, err := testPacketTCPV6WithPayload(dstIPv6, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
	}, withEgressQoSConnLimit(), withIPv6())

	Expect(readCount(v6Key)).To(Equal(uint32(1)),
		"the v6 connection should have been counted against the v6 entry")
	Expect(readCount(v4Key)).To(Equal(uint32(2)),
		"a v6 connection must not touch the v4 counter for the same interface")
}

// TestQoSConnLimitEgressSpuriousRSTKeepsSlot: a spurious RST on a live
// connection must not cost it an egress connlimit slot.
func TestQoSConnLimitEgressSpuriousRSTKeepsSlot(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWrst"
	defer func() { bpfIfaceName = "" }()

	const (
		// ifIndex must match the BPF UT's default skb ifindex so the
		// workload RPF check (route iface vs skb iface) passes.
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 12346 // local workload, the opener
		dstPort        uint16 = 8055
	)

	// Routes: local workload source, remote workload destination (same shape
	// as TestQoSConnLimitEgressRecycleNotDoubleCounted).
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// A fully-established egress connection that was counted against the
	// egress limit on its first SYN (CONNLIMIT_EGRESS set, CONNLIMIT_DEC
	// clear). No FIN and no RST on either leg. The opener leg carries the
	// pod ifindex, which is where qos_connlimit_decrement_for_ct reads it.
	//
	// Approved must be set on both legs: from_wep is CALI_F_TO_HOST, so
	// calico_ct_lookup checks src_to_dst->approved (conntrack.h:1041) and
	// would otherwise return CALI_CT_INVALID for these non-SYN packets and
	// drop them before they demonstrate anything.
	legA := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, Opener: true, Ifindex: ifIndex}
	legB := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0), ctv4.FlagConnLimitOut, legA, legB)
	Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

	// Egress connlimit map: max=3, current=1 — this one live connection.
	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 0 /* egress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, 1).AsBytes())).
		NotTo(HaveOccurred())

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	readCTVal := func() ctv4.ValueInterface {
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return ctv4.ValueFromBytes(b)
	}

	ip := *ipv4Default
	ip.DstIP = dstIP

	// An RST on the live connection's 5-tuple. Nothing in the BPF path
	// checks its sequence number, which is what lets a peer's stack discard
	// it (leaving the connection up) while the dataplane treats it as a
	// close.
	rstPkt, dataPkt := spuriousRSTThenTrafficPackets(&ip, srcPort, dstPort)

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(rstPkt)
		Expect(err).NotTo(HaveOccurred())
		// The RST must actually reach the conntrack path — if it were
		// dropped the counter would be untouched and this test would
		// pass vacuously.
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT))
	}, withEgressQoSConnLimit())

	// Guard, not the behaviour under test: a non-zero RST timestamp proves
	// the RST branch at conntrack.h:1079 executed, so the assertions below
	// are meaningful rather than vacuous.
	Expect(readCTVal().RSTSeen()).NotTo(BeZero(),
		"RST was not recorded on the CT entry; the packet never reached the RST path")

	// An RST releases nothing: one packet from either side is not evidence
	// a connection is over.
	Expect(readQoSCount()).To(Equal(uint32(1)),
		"an RST released a slot on the fast path")

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(dataPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT))
	}, withEgressQoSConnLimit())

	// The connection is demonstrably still live: traffic flowed after the
	// RST, and the dataplane itself has withdrawn the per-leg RST marks.
	Expect(readCTVal().Data().RSTSeen()).To(BeFalse(),
		"per-leg rst_seen should have been cleared by the continued traffic")

	// Nothing decremented, so nothing claimed the latch either.
	Expect(readCTVal().Flags()&ctv4.FlagConnLimitDec).To(Equal(uint32(0)),
		"an RST claimed CONNLIMIT_DEC")

	// Run the real ConnLimitScanner over the real CT entry, exactly as the
	// CT scan loop does. This is the seam the bug lived in: the packet path
	// and the scanner were each locally reasonable, and only their
	// composition was wrong, so assert the composition.
	runConnLimitRecount(k, readCTVal(), srcIP, conntrack.ConnLimitPodInfo{
		IfIndex: ifIndex, HasEgressLimit: true,
	})

	Expect(readQoSCount()).To(Equal(uint32(1)),
		"recount dropped a live connection after a spurious RST")
}

// TestQoSConnLimitEgressForgedRSTAdmitsExtraConnection reproduces CORE-13478
// Failure.1. A forged RST frees a slot the pod spends before any recount.
func TestQoSConnLimitEgressForgedRSTAdmitsExtraConnection(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWfrg"
	defer func() { bpfIfaceName = "" }()

	const (
		// ifIndex must match the BPF UT's default skb ifindex so the
		// workload RPF check (route iface vs skb iface) passes.
		ifIndex               = 1
		maxConnections        = 3
		dstPort        uint16 = 8055
		// A source port for the control SYN, which must be refused.
		refusedPort uint16 = 12420
		// The sequence number the forged RST carries.
		podSeq uint32 = 0x11223344
	)

	// Paired by index: forging an RST on victimPorts[i] pays for extraPorts[i].
	victimPorts := []uint16{12401, 12402, 12403}
	extraPorts := []uint16{12411, 12412, 12413}

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)

	qosKey := qos.NewKey(uint32(ifIndex), 0 /* egress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, uint32(len(victimPorts))).AsBytes())).
		NotTo(HaveOccurred())

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	ctKeyFor := func(srcPort uint16) ctv4.Key {
		return ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	}

	ctEntryExists := func(srcPort uint16) bool {
		_, err := ctMap.Get(ctKeyFor(srcPort).AsBytes())
		return err == nil
	}

	readCTVal := func(srcPort uint16) ctv4.ValueInterface {
		b, err := ctMap.Get(ctKeyFor(srcPort).AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return ctv4.ValueFromBytes(b)
	}

	// Approved on both legs, or calico_ct_lookup returns CALI_CT_INVALID and
	// drops the non-SYN packets below.
	for _, srcPort := range victimPorts {
		legA := ctv4.Leg{
			SynSeen: true, AckSeen: true, Approved: true, Opener: true,
			Ifindex: ifIndex, Seqno: podSeq,
		}
		legB := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true}
		v := ctv4.NewValueNormal(time.Duration(0), ctv4.FlagConnLimitOut, legA, legB)
		Expect(ctMap.Update(ctKeyFor(srcPort).AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())
	}

	sendFromWorkload := func(pkt []byte) {
		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(pkt)
			Expect(err).NotTo(HaveOccurred())
			// Guard only: on egress the reject path also returns
			// TC_ACT_REDIRECT, so the CT entry is the discriminator.
			Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT))
		}, withEgressQoSConnLimit())
	}

	synFor := func(srcPort uint16) []byte {
		_, _, _, _, pkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
		Expect(err).NotTo(HaveOccurred())
		return pkt
	}

	// Control: the limit refuses a SYN before the attack starts.
	Expect(readQoSCount()).To(Equal(uint32(maxConnections)))
	sendFromWorkload(synFor(refusedPort))
	Expect(ctEntryExists(refusedPort)).To(BeFalse(),
		"a SYN at the limit must be rejected and leave no CT entry")
	Expect(readQoSCount()).To(Equal(uint32(maxConnections)))

	ip := *ipv4Default
	ip.DstIP = dstIP

	admitted := 0
	for i, victim := range victimPorts {
		_, dataPkt := spuriousRSTThenTrafficPackets(&ip, victim, dstPort)
		rstPkt := forgedRSTPacket(&ip, victim, dstPort, podSeq)

		sendFromWorkload(rstPkt)
		Expect(readCTVal(victim).RSTSeen()).NotTo(BeZero(),
			"RST never reached the conntrack path; this round would be vacuous")
		t.Logf("round %d: count after forged RST: %d/%d", i+1, readQoSCount(), maxConnections)

		sendFromWorkload(synFor(extraPorts[i]))
		if ctEntryExists(extraPorts[i]) {
			admitted++
		}

		// The RST'd connection is still live, so that RST was no genuine
		// close.
		sendFromWorkload(dataPkt)
		Expect(readCTVal(victim).Data().RSTSeen()).To(BeFalse(),
			"per-leg rst_seen should have been cleared by the continued traffic")
	}

	for _, srcPort := range victimPorts {
		Expect(ctEntryExists(srcPort)).To(BeTrue(),
			"a connection the pod forged an RST for is no longer tracked")
	}

	t.Logf("CORE-13478: %d admissions bought with %d forged RSTs, limit %d, count %d",
		admitted, len(victimPorts), maxConnections, readQoSCount())

	Expect(admitted).To(BeZero(),
		"forged RSTs bought admissions the egress limit should have refused")
}

// runConnLimitRecount drives the real ConnLimitScanner over a single CT entry
// the way the conntrack scan loop does — IterationStart, one Check, then
// IterationEnd, which is where the recounted value is written back to the
// cali_qos_conn map. podIP is the limited pod's address; the scanner resolves
// an entry to a pod by matching the CT key's addresses against its pod map.
func runConnLimitRecount(k ctv4.Key, val ctv4.ValueInterface, podIP net.IP, info conntrack.ConnLimitPodInfo) {
	scanner := conntrack.NewConnLimitScanner(qosConnMap,
		func() map[string]conntrack.ConnLimitPodInfo {
			return map[string]conntrack.ConnLimitPodInfo{
				string(podIP.To4()): info,
			}
		}, qos.IPFamilyV4)

	scanner.IterationStart()
	scanner.Check(k, val, nil)
	scanner.IterationEnd()
}

// TestQoSConnLimitIngressSpuriousRSTKeepsSlot is the ingress twin of the
// egress test above.

// Ingress accounting differs: the pod ifindex comes from the non-opener leg
// and the scanner picks direction from the opener bit.

// TestQoSConnLimitSpuriousRSTReleasesStaleDecClaim verifies that once
// calico_ct_lookup concludes an RST was spurious, it also releases the
// CONNLIMIT_DEC claim that RST caused, so the connection's genuine close still
// decrements on the fast path.
//
// A spurious RST decrements the counter and latches CONNLIMIT_DEC. The recount
// restores the slot, but nothing released the latch, so when the connection
// eventually closed for real qos_connlimit_decrement_for_ct bailed and the slot
// came back only at recount speed (~30s) instead of immediately. The latch
// describes a decrement that the recount has since rebased away, so it has to
// be released at the same point the dataplane already decides the RST was
// spurious — two minutes of continued traffic, where it clears v->rst_seen.
//
// The entry is staged in its post-recount state rather than replayed packet by
// packet: established and approved, counted against the egress limit,
// CONNLIMIT_DEC still latched from the earlier spurious RST, per-leg RST bits
// already cleared by resumed traffic, and the peer's FIN seen. A single FIN
// from the pod then has to do three things in one pass through
// calico_ct_lookup: release the stale latch, complete the FIN exchange, and
// decrement.
func TestQoSConnLimitSpuriousRSTReleasesStaleDecClaim(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWrstD"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 12347
		dstPort        uint16 = 8055
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// The pod is the opener; the peer has already sent its FIN, so the pod's
	// FIN below completes the exchange. CONNLIMIT_DEC is latched from the
	// spurious RST; the per-leg RST bits are not set, because traffic resumed
	// and conntrack.h:571-576 cleared them.
	legA := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, Opener: true, Ifindex: ifIndex}
	legB := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, FinSeen: true}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0),
		ctv4.FlagConnLimitOut|ctv4.FlagConnLimitDec, legA, legB)

	// Backdate the value's RST timestamp so the two-minute window has already
	// elapsed. bpf_ktime_get_ns() counts from boot, so 1ns is effectively
	// "at boot", which is only two minutes ago once the kernel has been up that
	// long; a freshly booted test VM may not have been.
	waitForKTime(2*time.Minute + time.Second)
	vb := v.AsBytes()
	binary.LittleEndian.PutUint64(vb[ctv4.VoRSTSeen:ctv4.VoRSTSeen+8], 1)
	Expect(ctMap.Update(k.AsBytes(), vb[:])).NotTo(HaveOccurred())

	// The recount has already restored this connection's slot.
	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 0 /* egress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, 1).AsBytes())).
		NotTo(HaveOccurred())

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	readCTVal := func() ctv4.ValueInterface {
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return ctv4.ValueFromBytes(b)
	}

	ip := *ipv4Default
	ip.DstIP = dstIP

	// The pod's FIN, completing the bilateral close.
	_, _, _, _, finPkt, err := testPacketV4(nil, &ip, &layers.TCP{
		FIN:        true,
		ACK:        true,
		SrcPort:    layers.TCPPort(srcPort),
		DstPort:    layers.TCPPort(dstPort),
		DataOffset: 5,
	}, nil)
	Expect(err).NotTo(HaveOccurred())

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(finPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT))
	}, withEgressQoSConnLimit())

	// Guard, not the behaviour under test: a cleared RST timestamp proves the
	// two-minute branch actually ran. Without this a host up for less than
	// 2 minutes would fail the real assertion below for the wrong reason.
	Expect(readCTVal().RSTSeen()).To(BeZero(),
		"two-minute spurious-RST branch did not run; the rest of this test proves nothing")

	// The real close decremented on the fast path, despite the stale latch.
	Expect(readQoSCount()).To(Equal(uint32(0)),
		"stale CONNLIMIT_DEC claim suppressed the decrement on a genuine close")
}

func TestQoSConnLimitIngressSpuriousRSTKeepsSlot(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWrstI"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 23458 // remote opener
		dstPort        uint16 = 8055  // workload listening port
	)

	// Routes: same shape as the other ingress connlimit tests.
	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// An established inbound connection counted against the ingress limit:
	// CONNLIMIT_INGRESS set, CONNLIMIT_DEC clear, and crucially
	// CONNLIMIT_INGRESS_REJECTED clear (with it set, the ingress arm of the
	// decrement is skipped and this test could not distinguish the bug from
	// correct behaviour).
	//
	// The remote is the opener on leg A, so the pod is the responder on leg B
	// and leg B carries the pod ifindex — that is the leg the ingress arm of
	// qos_connlimit_decrement_for_ct reads. Approved is needed on both legs
	// for the same reason as the egress twin: to_wep is CALI_F_FROM_HOST and
	// checks dst_to_src->approved (conntrack.h:1054), so unapproved non-SYN
	// packets would be dropped as CALI_CT_INVALID.
	legA := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, Opener: true}
	legB := ctv4.Leg{SynSeen: true, AckSeen: true, Approved: true, Ifindex: ifIndex}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0), ctv4.FlagConnLimitIn, legA, legB)
	Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

	// Ingress connlimit map: max=3, current=1 — this one live connection.
	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, 1).AsBytes())).
		NotTo(HaveOccurred())

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	readCTVal := func() ctv4.ValueInterface {
		b, err := ctMap.Get(k.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return ctv4.ValueFromBytes(b)
	}

	ip := *ipv4Default
	ip.DstIP = dstIP

	// Inbound RST on the live connection's 5-tuple, then inbound traffic
	// that proves the connection survived it.
	rstPkt, dataPkt := spuriousRSTThenTrafficPackets(&ip, srcPort, dstPort)

	// Ingress program: skb already marked seen (the packet passed through
	// from-hep earlier), matching the other ingress connlimit tests.
	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(rstPkt)
		Expect(err).NotTo(HaveOccurred())
		// The RST must actually reach the conntrack path — if it were
		// dropped the counter would be untouched and this test would
		// pass vacuously.
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT))
	}, withIngressQoSConnLimit())

	// Guard, not the behaviour under test: proves the RST branch executed.
	Expect(readCTVal().RSTSeen()).NotTo(BeZero(),
		"RST was not recorded on the CT entry; the packet never reached the RST path")

	// An RST releases nothing here either.
	Expect(readQoSCount()).To(Equal(uint32(1)),
		"an RST released a slot on the fast path")

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(dataPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT))
	}, withIngressQoSConnLimit())

	// The connection is demonstrably still live.
	Expect(readCTVal().Data().RSTSeen()).To(BeFalse(),
		"per-leg rst_seen should have been cleared by the continued traffic")

	Expect(readCTVal().Flags()&ctv4.FlagConnLimitDec).To(Equal(uint32(0)),
		"an RST claimed CONNLIMIT_DEC")

	// The pod is the responder here, so it is the CT key's dst address.
	runConnLimitRecount(k, readCTVal(), dstIP, conntrack.ConnLimitPodInfo{
		IfIndex: ifIndex, HasIngressLimit: true,
	})

	Expect(readQoSCount()).To(Equal(uint32(1)),
		"recount dropped a live connection after a spurious RST")
}

// spuriousRSTThenTrafficPackets builds the two packets the spurious-RST tests
// replay over a live connection, in order:
//
//   - an RST on the connection's 5-tuple, carrying no valid sequence number.
//     Nothing in the BPF path validates one (conntrack.h:1079 stamps the entry
//     for any RST matching the tuple, and ct_tcp_entry_update's seqno checks
//     cover only SYN+ACK and bare ACK), which is what lets a real peer's stack
//     discard this while the dataplane counts it as a close.
//   - continued traffic: a normal ACK-bearing data packet. With both legs
//     already ACKed this takes the "Normal packet" arm of ct_tcp_entry_update
//     and clears the per-leg rst_seen bits (conntrack.h:571-576), so the
//     dataplane itself withdraws its own close signal.
//
// Both directions use the same builder: which leg the RST lands on is decided
// by the CT entry's opener bit and the program under test, not by the packet.
func spuriousRSTThenTrafficPackets(ip *layers.IPv4, srcPort, dstPort uint16) (rstPkt, dataPkt []byte) {
	_, _, _, _, rstPkt, err := testPacketV4(nil, ip, &layers.TCP{
		RST:        true,
		SrcPort:    layers.TCPPort(srcPort),
		DstPort:    layers.TCPPort(dstPort),
		DataOffset: 5,
	}, nil)
	Expect(err).NotTo(HaveOccurred())

	_, _, _, _, dataPkt, err = testPacketV4(nil, ip, &layers.TCP{
		ACK:        true,
		PSH:        true,
		SrcPort:    layers.TCPPort(srcPort),
		DstPort:    layers.TCPPort(dstPort),
		DataOffset: 5,
	}, []byte("hello"))
	Expect(err).NotTo(HaveOccurred())

	return rstPkt, dataPkt
}

// TestQoSConnLimitIngressRejectRSTIsAddressedAndSent covers CORE-13478
// Failure.2.

// The RST is addressed to the client, so TC_ACT_UNSPEC here sends it into the
// pod instead.
func TestQoSConnLimitIngressRejectRSTIsAddressedAndSent(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWinR"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 1
		srcPort        uint16 = 23457 // remote client
		dstPort        uint16 = 8055  // workload listening port
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// A SYN already rejected once, so the check re-runs and rejects again.
	legA := ctv4.Leg{SynSeen: true, Opener: true}
	legB := ctv4.Leg{Ifindex: ifIndex}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0), ctv4.FlagConnLimitInRej, legA, legB)
	Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, maxConnections).AsBytes())).NotTo(HaveOccurred())

	// A bare SYN, as a real client sends: no payload, so the RST must
	// acknowledge exactly ISN+1.
	_, ipv4, tcpSyn, _, synPkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort,
		true /* syn */, []byte{})
	Expect(err).NotTo(HaveOccurred())

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())

		pktR := gopacket.NewPacket(res.dataOut, layers.LayerTypeEthernet, gopacket.Default)

		ipL := pktR.Layer(layers.LayerTypeIPv4)
		Expect(ipL).NotTo(BeNil(), "no IPv4 layer in the emitted packet")
		ipR := ipL.(*layers.IPv4)
		Expect(ipR.SrcIP).To(Equal(ipv4.DstIP), "RST source should be the pod")
		Expect(ipR.DstIP).To(Equal(ipv4.SrcIP), "RST destination should be the client")

		tcpL := pktR.Layer(layers.LayerTypeTCP)
		Expect(tcpL).NotTo(BeNil(), "no TCP layer in the emitted packet")
		tcpR := tcpL.(*layers.TCP)
		Expect(tcpR.RST).To(BeTrue(), "the reject path emitted no RST")
		Expect(tcpR.SrcPort).To(Equal(tcpSyn.DstPort))
		Expect(tcpR.DstPort).To(Equal(tcpSyn.SrcPort))

		// A SYN-SENT client only accepts an RST that acknowledges its SYN.
		Expect(tcpR.ACK).To(BeTrue(), "RST to a SYN must carry ACK")
		Expect(tcpR.Ack).To(Equal(tcpSyn.Seq+1), "RST must acknowledge the SYN")

		t.Logf("CORE-13478: to-wep returned %s for an RST addressed to %v",
			res.RetvalStr(), ipR.DstIP)
		Expect(res.Retval).NotTo(Equal(resTC_ACT_UNSPEC),
			"the RST is addressed to the client but nothing redirects it, so it "+
				"is transmitted on out of the veth into the pod")
	}, withIngressQoSConnLimit())
}

// Under netkit the rejection RST leaves through the pod's own device and
// re-enters at from-wep, where conntrack must admit it.
func TestQoSConnLimitIngressRejectApprovesReplyLeg(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWapp"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 1
		srcPort        uint16 = 23458 // remote client
		dstPort        uint16 = 8055  // workload listening port
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	// legA is the client (opener), so legB carries the pod's replies.
	legA := ctv4.Leg{SynSeen: true, Opener: true}
	legB := ctv4.Leg{Ifindex: ifIndex}
	k := ctv4.NewKey(6, srcIP, srcPort, dstIP, dstPort)
	v := ctv4.NewValueNormal(time.Duration(0), ctv4.FlagConnLimitInRej, legA, legB)
	Expect(ctMap.Update(k.AsBytes(), v.AsBytes()[:])).NotTo(HaveOccurred())

	Expect(ctv4.ValueFromBytes(v.AsBytes()[:]).Data().B2A.Approved).To(BeFalse(),
		"the reply leg starts unapproved, or this test proves nothing")

	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 1 /* ingress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, maxConnections).AsBytes())).NotTo(HaveOccurred())

	_, _, _, _, synPkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort,
		true /* syn */, []byte{})
	Expect(err).NotTo(HaveOccurred())

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).NotTo(Equal(resTC_ACT_UNSPEC), "the SYN was not rejected")
	}, withIngressQoSConnLimit())

	b, err := ctMap.Get(k.AsBytes())
	Expect(err).NotTo(HaveOccurred())
	data := ctv4.ValueFromBytes(b).Data()

	Expect(data.B2A.Approved).To(BeTrue(),
		"the reply leg was not approved, so under netkit from-wep denies the "+
			"rejection RST and the client waits out tcp_syn_retries")
}

// TestQoSConnLimitEgressRejectRSTSurvivesReturnTrip covers CORE-13478
// Failure.2: the rejection RST must reach the pod that sent the SYN.

// The redirect puts it back through the pod's own to-wep program, which a
// single-program test cannot see.
func TestQoSConnLimitEgressRejectRSTSurvivesReturnTrip(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWrtn"
	defer func() { bpfIfaceName = "" }()

	const (
		ifIndex               = 1
		maxConnections        = 1
		srcPort        uint16 = 12451
		dstPort        uint16 = 8055
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)
	resetCTMap(ctMap)

	defer resetQoSMap(qosConnMap)
	resetQoSMap(qosConnMap)
	qosKey := qos.NewKey(uint32(ifIndex), 0 /* egress */, qos.IPFamilyV4)
	Expect(qosConnMap.Update(qosKey.AsBytes(),
		qos.NewConnValue(maxConnections, maxConnections).AsBytes())).NotTo(HaveOccurred())

	_, _, _, _, synPkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	// Hop 1: the SYN is over the limit, so from-wep builds an RST for the pod.
	var rstPkt []byte
	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(synPkt)
		Expect(err).NotTo(HaveOccurred())
		rstPkt = res.dataOut
	}, withEgressQoSConnLimit())

	pktR := gopacket.NewPacket(rstPkt, layers.LayerTypeEthernet, gopacket.Default)
	tcpL := pktR.Layer(layers.LayerTypeTCP)
	Expect(tcpL).NotTo(BeNil(), "from-wep emitted no TCP packet")
	Expect(tcpL.(*layers.TCP).RST).To(BeTrue(), "from-wep did not emit an RST")

	// Hop 2: the redirect puts that RST on the pod's veth, carrying whatever
	// mark hop 1 left on it.
	t.Logf("CORE-13478: mark after hop 1 = %#x", skbMark)
	runBpfTest(t, "calico_to_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(rstPkt)
		Expect(err).NotTo(HaveOccurred())
		t.Logf("CORE-13478: to-wep returned %s for the rejection RST", res.RetvalStr())
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT),
			"the pod's own to-wep program dropped the rejection RST, so the "+
				"client never sees it")
	})
}

// forgedRSTPacket builds an RST carrying an explicit sequence number.
func forgedRSTPacket(ip *layers.IPv4, srcPort, dstPort uint16, seq uint32) []byte {
	_, _, _, _, pkt, err := testPacketV4(nil, ip, &layers.TCP{
		RST:        true,
		Seq:        seq,
		SrcPort:    layers.TCPPort(srcPort),
		DstPort:    layers.TCPPort(dstPort),
		DataOffset: 5,
	}, nil)
	Expect(err).NotTo(HaveOccurred())

	return pkt
}

// TestQoSConnLimitEgressGatedOnConfiguredFlag verifies that the egress
// connection-limit check is gated on EGRESS_CONN_LIMIT_CONFIGURED, matching
// the ingress check and the egress CT stamp.
//
// The egress check ran on every from-WEP TCP SYN and fired whenever a
// cali_qos_conn entry with max_connections > 0 existed, while the stamp that
// marks the CT entry CONNLIMIT_EGRESS was gated on the global. Felix writes
// the map entry and sets ap.EgressConnLimitConfigured in the same pass
// (bpf_ep_mgr.go), but the program only picks the global up when it is
// reattached, so a connection opened in that window was counted without being
// flagged — and qos_connlimit_decrement_for_ct returns early for an entry
// carrying neither CONNLIMIT_INGRESS nor _EGRESS, so neither the close path
// nor the cleanup path could decrement it.
//
// ConnLimitScanner rebases current_count on pod identity rather than on those
// flags, so the drift was transient rather than a leak. The asymmetry is still
// worth removing: gating both on the global closes the window and skips the
// map lookup entirely for endpoints with no egress limit, which is what the
// design doc already describes — "the per-direction ... flags gate the BPF
// connlimit code path entirely when no limit is configured for that attach
// point".
func TestQoSConnLimitEgressGatedOnConfiguredFlag(t *testing.T) {
	RegisterTestingT(t)

	bpfIfaceName = "HWegg"
	defer func() { bpfIfaceName = "" }()

	const (
		// ifIndex must match the BPF UT's default skb ifindex so the
		// workload RPF check passes.
		ifIndex               = 1
		maxConnections        = 3
		srcPort        uint16 = 12348
		dstPort        uint16 = 8055
	)

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	rtKey = routes.NewKey(dstV4CIDR).AsBytes()
	rtVal = routes.NewValueWithIfIndex(routes.FlagsRemoteWorkload|routes.FlagInIPAMPool, ifIndex).AsBytes()
	Expect(rtMap.Update(rtKey, rtVal)).NotTo(HaveOccurred())
	defer resetRTMap(rtMap)

	ctMap := conntrack.Map()
	Expect(ctMap.EnsureExists()).NotTo(HaveOccurred())
	defer resetCTMap(ctMap)

	qosKey := qos.NewKey(uint32(ifIndex), 0 /* egress */, qos.IPFamilyV4)

	readQoSCount := func() uint32 {
		b, err := qosConnMap.Get(qosKey.AsBytes())
		Expect(err).NotTo(HaveOccurred())
		return qos.ConnValueFromBytes(b).CurrentCount()
	}

	// A configured limit with the counter at zero -- the map entry Felix has
	// already written. Whether it is enforced is what the two cases differ on.
	seed := func() {
		resetCTMap(ctMap)
		resetQoSMap(qosConnMap)
		Expect(qosConnMap.Update(qosKey.AsBytes(),
			qos.NewConnValue(maxConnections, 0).AsBytes())).NotTo(HaveOccurred())
	}

	_, _, _, _, synPkt, err := testPacketTCPV4WithPayload(dstIP, srcPort, dstPort, true /* syn */, nil)
	Expect(err).NotTo(HaveOccurred())

	// Positive control. Without it the case below would pass for any reason
	// the SYN failed to reach the check at all.
	t.Run("global set: SYN is counted", func(t *testing.T) {
		RegisterTestingT(t)
		seed()
		defer resetQoSMap(qosConnMap)

		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		}, withEgressQoSConnLimit())

		Expect(readQoSCount()).To(Equal(uint32(1)))
	})

	t.Run("global clear: SYN is not counted", func(t *testing.T) {
		RegisterTestingT(t)
		seed()
		defer resetQoSMap(qosConnMap)

		// No withEgressQoSConnLimit(): the program as it is attached before
		// Felix reattaches it with the new global, while the map entry
		// seeded above is already in place.
		skbMark = 0
		runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
			res, err := bpfrun(synPkt)
			Expect(err).NotTo(HaveOccurred())
			Expect(res.Retval).To(Equal(resTC_ACT_REDIRECT))
		})

		Expect(readQoSCount()).To(Equal(uint32(0)),
			"egress connlimit check ran without EGRESS_CONN_LIMIT_CONFIGURED; "+
				"the connection is counted but the CT stamp is gated, "+
				"so nothing can decrement it")
	})
}
