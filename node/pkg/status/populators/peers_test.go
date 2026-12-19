// Copyright (c) 2021-2026 Tigera, Inc. All rights reserved.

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

package populator

import (
	"bufio"
	"net"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
)

var _ = Describe("Test BIRD BGP peer Scanner", func() {

	It("should be able to scan a table with multiple valid and invalid lines", func() {

		table := `0001 BIRD 1.5.0 ready.
2002-name     proto    table    state  since       info
1002-kernel1  Kernel   master   up     2016-11-21
 device1  Device   master   up     2016-11-21
 direct1  Direct   master   up     2016-11-21
 Mesh_172_17_8_102 BGP      master   up     2016-11-21  Established
 Global_172_17_8_103 BGP      master   up     2016-11-21  Established
 Node_172_17_8_104 BGP      master   down     2016-11-21  Failed  Socket: error
0000
We never get here
`
		mesh_172_17_8_102 := `0001 BIRD 1.5.0 ready.
name     proto    table    state  since       info
mesh_172_17_8_102 BGP      master   up     2016-11-21    Established
Preference:     100
Input filter:   ACCEPT
Output filter:  packet_bgp
Routes:         0 imported, 1 exported, 0 preferred
Route change stats:     received   rejected   filtered    ignored   accepted
  Import updates:              0          0          0          0          0
  Import withdraws:            0          0        ---          0          0
  Export updates:              1          0          0        ---          1
  Export withdraws:            0        ---        ---        ---          0
BGP state:          Established
  Neighbor address: 172.17.8.102
  Neighbor AS:      65530
  Neighbor ID:      147.75.36.73
  Neighbor caps:    refresh restart-aware AS4
  Session:          external AS4
  Source address:   10.99.182.129
  Hold timer:       66/90
  Keepalive timer:  18/30
0000
`
		mesh_172_17_8_103 := `0001 BIRD 1.5.0 ready.
name     proto    table    state  since       info
mesh_172_17_8_103 BGP      master   up     2016-11-21    Established
Preference:     100
Input filter:   ACCEPT
Output filter:  packet_bgp
Routes:         0 imported, 1 exported, 0 preferred
Route change stats:     received   rejected   filtered    ignored   accepted
  Import updates:              0          0          0          0          0
  Import withdraws:            0          0        ---          0          0
  Export updates:              1          0          0        ---          1
  Export withdraws:            0        ---        ---        ---          0
BGP state:          Established
  Neighbor address: 172.17.8.103
  Neighbor AS:      65530
  Neighbor ID:      147.75.36.73
  Neighbor caps:    refresh restart-aware AS4
  Session:          external AS4
  Source address:   10.99.182.129
  Hold timer:       66/90
  Keepalive timer:  18/30
0000
`
		mesh_172_17_8_104 := `0001 BIRD 1.5.0 ready.
name     proto    table    state  since       info
mesh_172_17_8_104 BGP      master   up     2016-11-21    Established
Preference:     100
Input filter:   ACCEPT
Output filter:  packet_bgp
Routes:         0 imported, 1 exported, 0 preferred
Route change stats:     received   rejected   filtered    ignored   accepted
  Import updates:              0          0          0          0          0
  Import withdraws:            0          0        ---          0          0
  Export updates:              1          0          0        ---          1
  Export withdraws:            0        ---        ---        ---          0
BGP state:          OpenSent
  Neighbor address: 172.17.8.104
  Neighbor AS:      65530
  Neighbor ID:      147.75.36.73
  Neighbor caps:    refresh restart-aware AS4
  Session:          external AS4
  Source address:   10.99.182.129
  Hold timer:       66/90
  Keepalive timer:  18/30
0000
`
		expectedPeers := []*bgpPeer{
			{
				session:  "Mesh_172_17_8_102",
				peerIP:   "172.17.8.102",
				peerType: "Mesh",
				state:    "up",
				since:    "2016-11-21",
				bgpState: "Established",
				info:     "",
			},
			{
				session:  "Global_172_17_8_103",
				peerIP:   "172.17.8.103",
				peerType: "Global",
				state:    "up",
				since:    "2016-11-21",
				bgpState: "Established",
				info:     "",
			},
			{
				session:  "Node_172_17_8_104",
				peerIP:   "172.17.8.104",
				peerType: "Node",
				state:    "down",
				since:    "2016-11-21",
				bgpState: "OpenSent",
				info:     "Socket: error",
			},
		}
		bgpPeers, err := scanBIRDPeers(IPFamilyV4, getMockBirdConn(IPFamilyV4, table).conn)
		Expect(bgpPeers).To(HaveLen(3))
		Expect(err).NotTo(HaveOccurred())

		err = bgpPeers[0].complete(getMockBirdConn(IPFamilyV4, mesh_172_17_8_102))
		Expect(err).NotTo(HaveOccurred())
		err = bgpPeers[1].complete(getMockBirdConn(IPFamilyV4, mesh_172_17_8_103))
		Expect(err).NotTo(HaveOccurred())
		err = bgpPeers[2].complete(getMockBirdConn(IPFamilyV4, mesh_172_17_8_104))
		Expect(err).NotTo(HaveOccurred())

		Expect(bgpPeers).To(Equal(expectedPeers))
		Expect(err).NotTo(HaveOccurred())

		// Check we can print peers.
		printPeers(bgpPeers, GinkgoWriter)
	})

	It("should not allow a table with invalid headings", func() {
		table := `0001 BIRD 1.5.0 ready.
2002-name     proto    table    state  foo       info
1002-kernel1  Kernel   master   up     2016-11-21
 device1  Device   master   up     2016-11-21
0000
`
		_, err := readBIRDPeers(getMockBirdConn(IPFamilyV4, table), false)
		Expect(err).To(HaveOccurred())
	})

	It("should not allow a table with a rogue entry", func() {
		table := `0001 BIRD 1.5.0 ready.
2002-name     proto    table    state  since       info
1002-kernel1  Kernel   master   up     2016-11-21
 device1  Device   master   up     2016-11-21
9000
`
		_, err := readBIRDPeers(getMockBirdConn(IPFamilyV4, table), false)
		Expect(err).To(HaveOccurred())
	})

	It("should be able to scan an ipv6 table", func() {

		table := `0001 BIRD 1.5.0 ready.
2002-name     proto    table    state  since       info
1002-kernel1  Kernel   master   up     2016-11-21
 device1  Device   master   up     2016-11-21
 direct1  Direct   master   up     2016-11-21
 Mesh_2001_20__8 BGP      master   up     2016-11-21  Established
0000
We never get here
`
		mesh_2001_20__8 := `0001 BIRD 1.5.0 ready.
name     proto    table    state  since       info
mesh_2001_20__8 BGP      master   up     2016-11-21    Established
Preference:     100
Input filter:   ACCEPT
Output filter:  packet_bgp
Routes:         0 imported, 1 exported, 0 preferred
Route change stats:     received   rejected   filtered    ignored   accepted
  Import updates:              0          0          0          0          0
  Import withdraws:            0          0        ---          0          0
  Export updates:              1          0          0        ---          1
  Export withdraws:            0        ---        ---        ---          0
BGP state:          Established
  Neighbor address: 2001:20::8
  Neighbor AS:      65530
  Neighbor ID:      147.75.36.73
  Neighbor caps:    refresh restart-aware AS4
  Session:          external AS4
  Source address:   2001:20::1
  Hold timer:       66/90
  Keepalive timer:  18/30
0000
`
		expectedPeers := []*bgpPeer{
			{
				session:  "Mesh_2001_20__8",
				peerIP:   "2001:20::8",
				peerType: "Mesh",
				state:    "up",
				since:    "2016-11-21",
				bgpState: "Established",
				info:     "",
			},
		}
		bgpPeers, err := scanBIRDPeers(IPFamilyV6, getMockBirdConn(IPFamilyV6, table).conn)
		Expect(bgpPeers).To(HaveLen(1))
		Expect(err).NotTo(HaveOccurred())

		err = bgpPeers[0].complete(getMockBirdConn(IPFamilyV6, mesh_2001_20__8))
		Expect(err).NotTo(HaveOccurred())

		Expect(bgpPeers).To(Equal(expectedPeers))
		Expect(err).NotTo(HaveOccurred())

		// Check we can print peers.
		printPeers(bgpPeers, GinkgoWriter)
	})

	DescribeTable("Convert to v3 object",
		func(b *bgpPeer, v3Peer v3.CalicoNodePeer) {
			apiPeer := b.toNodeStatusAPI()
			Expect(apiPeer).To(Equal(v3Peer))
		},
		Entry(
			"status ready",
			&bgpPeer{

				session:  "Mesh_2001_20__8",
				peerIP:   "2001:20::8",
				peerType: "Mesh",
				state:    "up",
				since:    "2016-11-21",
				bgpState: "Established",
				info:     "",
			},
			v3.CalicoNodePeer{
				PeerIP: "2001:20::8",
				Type:   v3.BGPPeerTypeNodeMesh,
				State:  v3.BGPSessionStateEstablished,
				Since:  "2016-11-21",
			},
		),
	)
})

var _ = Describe("BIRD BGP peers populator with no BIRD socket", func() {
	var status *v3.CalicoNodeStatus

	BeforeEach(func() {
		for _, ipv := range []IPFamily{IPFamilyV4, IPFamilyV6} {
			_, err := getBirdConn(ipv)
			Expect(err).To(BeAssignableToTypeOf(ErrorSocketConnection{}), "test needs BIRD sockets to be absent")
		}
		status = &v3.CalicoNodeStatus{}
		status.Status.BGP = v3.CalicoNodeBGPStatus{
			NumberEstablishedV4: 1,
			PeersV4:             []v3.CalicoNodePeer{{PeerIP: "172.17.0.5", State: v3.BGPSessionStateEstablished}},
			NumberEstablishedV6: 1,
			PeersV6:             []v3.CalicoNodePeer{{PeerIP: "fd00::5", State: v3.BGPSessionStateEstablished}},
		}
	})

	It("clears only the IPv6 peers when the IPv6 socket is unreachable", func() {
		Expect(NewBirdBGPPeers(IPFamilyV6).Populate(status)).To(Succeed())
		Expect(status.Status.BGP.PeersV6).To(BeEmpty())
		Expect(status.Status.BGP.NumberEstablishedV6).To(BeZero())
		Expect(status.Status.BGP.PeersV4).To(HaveLen(1))
		Expect(status.Status.BGP.NumberEstablishedV4).To(Equal(1))
	})

	It("clears only the IPv4 peers when the IPv4 socket is unreachable", func() {
		Expect(NewBirdBGPPeers(IPFamilyV4).Populate(status)).To(Succeed())
		Expect(status.Status.BGP.PeersV4).To(BeEmpty())
		Expect(status.Status.BGP.NumberEstablishedV4).To(BeZero())
		Expect(status.Status.BGP.PeersV6).To(HaveLen(1))
		Expect(status.Status.BGP.NumberEstablishedV6).To(Equal(1))
	})
})

// birdPeerDetail is BIRD's reply to "show protocols all <session>", cut down to the fields read.
// Only the first line of a reply block carries its code.
func birdPeerDetail(bgpState, neighbor string) string {
	return "1006-  Preference:     100\n" +
		"   BGP state:          " + bgpState + "\n" +
		"       Neighbor address: " + neighbor + "\n" +
		"0000 \n"
}

// fakeBIRD serves BIRD's CLI on a pipe.  It answers a command it has no reply for as BIRD answers
// "show protocols all" for a protocol that has gone: with an error and no end-of-reply marker.
// The returned function closes the connection and returns the commands received.
func fakeBIRD(ipv IPFamily, replies map[string]string) (*birdConn, func() []string) {
	client, server := net.Pipe()
	var commands []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(server)
		for scanner.Scan() {
			cmd := scanner.Text()
			commands = append(commands, cmd)
			reply, ok := replies[cmd]
			if !ok {
				reply = "9002 " + strings.TrimPrefix(cmd, "show protocols all ") + " is not a protocol\n"
			}
			if _, err := server.Write([]byte(reply)); err != nil {
				return
			}
		}
	}()
	bc := &birdConn{ipv: ipv, conn: client}
	return bc, func() []string {
		bc.Close()
		<-done
		return commands
	}
}

var _ = Describe("BIRD BGP sessions", func() {
	It("reports disabled sessions and sessions with local workloads", func() {
		table := "0001 BIRD v0.3.3+birdv1.6.8 ready.\n" +
			"2002-name     proto    table    state  since       info\n" +
			"1002-kernel1  Kernel   master   up     10:04:45    \n" +
			// "birdcl disable" leaves the info column empty.
			" Mesh_192_168_97_4 BGP      master   down   10:35:07    \n" +
			" Local_Workload_192_168_162_134 BGP      master   up     10:04:47    Established   \n" +
			"0000 \n"
		peers, err := scanBIRDPeers(IPFamilyV4, getMockBirdConn(IPFamilyV4, table).conn)
		Expect(err).NotTo(HaveOccurred())
		Expect(peers).To(HaveLen(2))
		Expect(peers[0].complete(getMockBirdConn(IPFamilyV4, birdPeerDetail("Down", "192.168.97.4")))).To(Succeed())
		Expect(peers[1].complete(getMockBirdConn(IPFamilyV4, birdPeerDetail("Established", "192.168.162.134")))).To(Succeed())

		Expect(toSessions(peers)).To(Equal([]BGPSession{
			{Name: "Mesh_192_168_97_4", PeerIP: "192.168.97.4", PeerType: "NodeMesh", Established: false},
			{Name: "Local_Workload_192_168_162_134", PeerIP: "192.168.162.134", PeerType: "LocalWorkload", Established: true},
		}))
	})

	It("only queries BIRD for local workload peers for the callers that report them", func() {
		replies := map[string]string{
			"show protocols": "0001 BIRD v0.3.3+birdv1.6.8 ready.\n" +
				"2002-name     proto    table    state  since       info\n" +
				"1002-Mesh_192_168_97_4 BGP      master   up     10:04:45    Established\n" +
				" Local_Workload_192_168_162_134 BGP      master   up     10:04:47    Established\n" +
				"0000 \n",
			"show protocols all Mesh_192_168_97_4": birdPeerDetail("Established", "192.168.97.4"),
		}
		meshSession := BGPSession{Name: "Mesh_192_168_97_4", PeerIP: "192.168.97.4", PeerType: "NodeMesh", Established: true}

		By("skipping a local workload that went away after the peer summary")
		bc, commands := fakeBIRD(IPFamilyV4, replies)
		peers, err := readBIRDPeers(bc, false)
		Expect(err).NotTo(HaveOccurred())
		Expect(toSessions(peers)).To(Equal([]BGPSession{meshSession}))
		Expect(commands()).To(Equal([]string{"show protocols", "show protocols all Mesh_192_168_97_4"}))

		By("reporting local workloads when asked for them")
		replies["show protocols all Local_Workload_192_168_162_134"] = birdPeerDetail("Established", "192.168.162.134")
		bc, commands = fakeBIRD(IPFamilyV4, replies)
		peers, err = readBIRDPeers(bc, true)
		Expect(err).NotTo(HaveOccurred())
		Expect(toSessions(peers)).To(Equal([]BGPSession{
			meshSession,
			{Name: "Local_Workload_192_168_162_134", PeerIP: "192.168.162.134", PeerType: "LocalWorkload", Established: true},
		}))
		commands()
	})

	It("reports IPv6 sessions with local workloads", func() {
		table := "2002-name     proto    table    state  since       info\n" +
			"1002-Local_Workload_fd00_10_244_0_586d_4461_e980_a284 BGP      master   start  10:04:47    Passive\n" +
			"0000 \n"
		peers, err := scanBIRDPeers(IPFamilyV6, getMockBirdConn(IPFamilyV6, table).conn)
		Expect(err).NotTo(HaveOccurred())
		Expect(peers).To(HaveLen(1))
		Expect(peers[0].complete(getMockBirdConn(IPFamilyV6, birdPeerDetail("Active", "fd00:10:244:0:586d:4461:e980:a284")))).To(Succeed())

		Expect(toSessions(peers)).To(Equal([]BGPSession{{
			Name:     "Local_Workload_fd00_10_244_0_586d_4461_e980_a284",
			PeerIP:   "fd00:10:244:0:586d:4461:e980:a284",
			PeerType: "LocalWorkload",
		}}))
	})

	It("rejects a peer summary that ends before BIRD's end-of-reply marker", func() {
		table := "2002-name     proto    table    state  since       info\n" +
			"1002-Mesh_192_168_97_4 BGP      master   up     10:04:47    Established\n"
		_, err := scanBIRDPeers(IPFamilyV4, getMockBirdConn(IPFamilyV4, table).conn)
		Expect(err).To(MatchError(errIncompleteBIRDReply))
	})

	It("rejects peer details that end before BIRD's end-of-reply marker", func() {
		peer := bgpPeer{session: "Mesh_192_168_97_4"}
		Expect(peer.complete(getMockBirdConn(IPFamilyV4, "1006-  Preference:     100\n   BGP state:          Established\n"))).
			To(MatchError(errIncompleteBIRDReply))
	})
})

var _ = Describe("BIRD socket connection errors", func() {
	var socketPath, fallbackSocketPath string

	BeforeEach(func() {
		dir := GinkgoT().TempDir()
		socketPath, fallbackSocketPath = filepath.Join(dir, "bird.ctl"), filepath.Join(dir, "fallback.ctl")
	})

	It("reports the sockets as missing when neither exists", func() {
		_, err := dialBird(IPFamilyV4, socketPath, fallbackSocketPath)
		Expect(err).To(BeAssignableToTypeOf(ErrorSocketConnection{}))
		Expect(err.(ErrorSocketConnection).SocketMissing()).To(BeTrue())
	})

	It("does not report as missing the socket that a crashed BIRD left behind", func() {
		lis, err := net.Listen("unix", socketPath)
		Expect(err).NotTo(HaveOccurred())
		lis.(*net.UnixListener).SetUnlinkOnClose(false)
		Expect(lis.Close()).To(Succeed())

		_, err = dialBird(IPFamilyV4, socketPath, fallbackSocketPath)
		Expect(err).To(BeAssignableToTypeOf(ErrorSocketConnection{}))
		Expect(err.(ErrorSocketConnection).SocketMissing()).To(BeFalse())
		Expect(err.Error()).To(ContainSubstring("connection refused"))
	})
})
