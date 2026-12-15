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
	"testing"

	"github.com/gopacket/gopacket/layers"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/polprog"
	"github.com/projectcalico/calico/felix/bpf/routes"
	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
	"github.com/projectcalico/calico/felix/proto"
)

var rulesAllowEchoRequestOnly = &polprog.Rules{
	SuppressNormalHostPolicy: true,
	Tiers: []polprog.Tier{{
		Name: "base tier",
		Policies: []polprog.Policy{{
			Name: "allow echo request only",
			Rules: []polprog.Rule{{Rule: &proto.Rule{
				Action:   "Allow",
				Protocol: &proto.Protocol{NumberOrName: &proto.Protocol_Name{Name: "icmp"}},
				Icmp:     &proto.Rule_IcmpType{IcmpType: 8},
			}}},
		}},
	}},
}

const (
	icmpEchoRequest      = 8
	icmpTimestampRequest = 13
)

func icmpCTEntries() int {
	ct, err := conntrack.LoadMapMem(ctMap)
	Expect(err).NotTo(HaveOccurred())
	n := 0
	for k := range ct {
		if k.Proto() == 1 {
			n++
		}
	}
	return n
}

// An ICMP conntrack entry covers one exchange, so after a ping is allowed, a timestamp request
// between the same pair still goes through policy.
func TestICMPConntrackOtherTypeSameDirection(t *testing.T) {
	RegisterTestingT(t)

	defer resetBPFMaps()

	bpfIfaceName = "ICTY"
	defer func() { bpfIfaceName = "" }()

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).To(Succeed())

	timestamp := makeICMPEcho(dstIP, srcIP, icmpTimestampRequest)
	ping := makeICMPEcho(dstIP, srcIP, icmpEchoRequest)

	skbMark = tcdefs.MarkSeen

	runBpfTest(t, "calico_to_workload_ep", rulesAllowEchoRequestOnly, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(timestamp)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT), "with no conntrack entry, policy must drop the timestamp request")
	})
	Expect(icmpCTEntries()).To(Equal(0))

	runBpfTest(t, "calico_to_workload_ep", rulesAllowEchoRequestOnly, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(ping)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC), "policy must allow the echo request")
	})
	dumpCTMap(ctMap)
	Expect(icmpCTEntries()).To(Equal(1))

	runBpfTest(t, "calico_to_workload_ep", rulesAllowEchoRequestOnly, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(timestamp)
		Expect(err).NotTo(HaveOccurred())
		dumpCTMap(ctMap)
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT), "the timestamp request needs its own conntrack entry, so policy must drop it")
	})
}

// The peer's own echo request is a new exchange, so a workload that pings a peer still applies its
// ingress policy to the peer's pings.
func TestICMPConntrackNewRequestFromPeer(t *testing.T) {
	RegisterTestingT(t)

	defer resetBPFMaps()

	bpfIfaceName = "ICPR"
	defer func() { bpfIfaceName = "" }()

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).To(Succeed())

	inboundPing := makeICMPEcho(dstIP, srcIP, icmpEchoRequest)
	outboundPing := makeICMPEcho(srcIP, dstIP, icmpEchoRequest)

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesAllowUDP, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(inboundPing)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT), "with no conntrack entry, ingress policy must drop the peer's ping")
	})
	Expect(icmpCTEntries()).To(Equal(0))

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(outboundPing)
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT), "egress policy must allow the workload's ping")
	})
	dumpCTMap(ctMap)
	Expect(icmpCTEntries()).To(Equal(1))

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesAllowUDP, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(inboundPing)
		Expect(err).NotTo(HaveOccurred())
		dumpCTMap(ctMap)
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT), "the peer's echo request needs its own conntrack entry, so ingress policy must drop it")
	})
}

// An ICMP error about a ping finds the ping's conntrack entry from the echo request it quotes,
// so the error is related and passes ingress policy that drops ICMP.
func TestICMPConntrackErrorQuotingPing(t *testing.T) {
	RegisterTestingT(t)

	defer resetBPFMaps()

	bpfIfaceName = "ICER"
	defer func() { bpfIfaceName = "" }()
	hostIP = node1ip

	rtKey := routes.NewKey(srcV4CIDR).AsBytes()
	rtVal := routes.NewValueWithIfIndex(routes.FlagsLocalWorkload|routes.FlagInIPAMPool, 1).AsBytes()
	defer resetRTMap(rtMap)
	Expect(rtMap.Update(rtKey, rtVal)).To(Succeed())

	const echoID = 0x4321

	quotedPing := func(id uint16) []byte {
		inner := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			SrcIP:    srcIP,
			DstIP:    dstIP,
			Protocol: layers.IPProtocolICMPv4,
			Length:   20 + 8,
		}
		echo := &layers.ICMPv4{
			TypeCode: layers.CreateICMPv4TypeCode(icmpEchoRequest, 0),
			Id:       id,
			Seq:      1,
		}
		return makeICMPErrorFrom(node1ip, inner, echo, 3 /* Unreachable */, 1 /* Host unreachable */)
	}

	skbMark = 0
	runBpfTest(t, "calico_from_workload_ep", rulesDefaultAllow, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(makeICMPEchoWithID(srcIP, dstIP, icmpEchoRequest, echoID))
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).NotTo(Equal(resTC_ACT_SHOT), "egress policy must allow the workload's ping")
	})
	dumpCTMap(ctMap)
	Expect(icmpCTEntries()).To(Equal(1))

	skbMark = tcdefs.MarkSeen
	runBpfTest(t, "calico_to_workload_ep", rulesAllowUDP, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(quotedPing(echoID))
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_UNSPEC), "the error quotes the ping, so it is related and allowed")
	})

	runBpfTest(t, "calico_to_workload_ep", rulesAllowUDP, func(bpfrun bpfProgRunFn) {
		res, err := bpfrun(quotedPing(echoID + 1))
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Retval).To(Equal(resTC_ACT_SHOT), "the error quotes a ping with no conntrack entry, so policy must drop it")
	})
}
