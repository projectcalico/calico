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
	"net"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
)

// birdPeer is how BIRD lists a BGP protocol in its reply to "show protocols all": a row of the
// protocol table and then its details, cut down to the fields read.
func birdPeer(row, bgpState, neighbor string) string {
	return birdPeerWithRoutes(row, "", bgpState, neighbor)
}

// birdPeerWithRoutes is birdPeer with the route counts line that BIRD shows while the protocol is up.
func birdPeerWithRoutes(row, routes, bgpState, neighbor string) string {
	if routes != "" {
		routes = "   Routes:         " + routes + "\n"
	}
	return "1002-" + row + "\n" +
		"1006-  Description:    Connection to BGP peer\n" +
		"   Preference:     100\n" +
		routes +
		"   BGP state:          " + bgpState + "\n" +
		"     Neighbor address: " + neighbor + "\n" +
		"     Neighbor AS:      64512\n" +
		" \n"
}

const birdTableStart = "0001 BIRD v0.3.3+birdv1.6.8 ready.\n" +
	"2002-name     proto    table    state  since       info\n" +
	"1002-kernel1  Kernel   master   up     2016-11-21\n" +
	"1006-  Preference:     10\n" +
	"   Input filter:   ACCEPT\n" +
	" \n"

var _ = Describe("Test BIRD BGP peer Scanner", func() {

	It("should be able to scan a table with multiple valid and invalid lines", func() {
		table := birdTableStart +
			"1002-device1  Device   master   up     2016-11-21\n" +
			"1006-  Preference:     240\n" +
			" \n" +
			birdPeer("Mesh_172_17_8_102 BGP      master   up     2016-11-21  Established", "Established", "172.17.8.102") +
			// A BGP protocol that Calico didn't name, for example from a customised template.
			birdPeer("custom_peer BGP      master   up     2016-11-21  Active", "Active", "10.9.9.9") +
			birdPeer("Global_172_17_8_103 BGP      master   up     2016-11-21  Established", "Established", "172.17.8.103") +
			birdPeer("Node_172_17_8_104 BGP      master   down     2016-11-21  Failed  Socket: error", "OpenSent", "172.17.8.104") +
			"0000 \n" +
			"We never get here\n"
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
		bgpPeers, err := readBIRDPeers(getMockBirdConn(IPFamilyV4, table), false)
		Expect(err).NotTo(HaveOccurred())
		Expect(bgpPeers).To(Equal(expectedPeers))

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
		table := birdTableStart +
			birdPeer("Mesh_2001_20__8 BGP      master   up     2016-11-21  Established", "Established", "2001:20::8") +
			"0000 \n"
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
		bgpPeers, err := readBIRDPeers(getMockBirdConn(IPFamilyV6, table), false)
		Expect(err).NotTo(HaveOccurred())
		Expect(bgpPeers).To(Equal(expectedPeers))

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

var _ = Describe("BIRD BGP sessions", func() {
	It("reports disabled sessions and sessions with local workloads", func() {
		table := birdTableStart +
			// "birdcl disable" leaves the info column empty.
			birdPeer("Mesh_192_168_97_4 BGP      master   down   10:35:07    ", "Down", "192.168.97.4") +
			birdPeer("Local_Workload_192_168_162_134 BGP      master   up     10:04:47    Established   ", "Established", "192.168.162.134") +
			"0000 \n"
		mesh := BGPSession{Name: "Mesh_192_168_97_4", PeerIP: "192.168.97.4", PeerType: "NodeMesh"}

		peers, err := readBIRDPeers(getMockBirdConn(IPFamilyV4, table), true)
		Expect(err).NotTo(HaveOccurred())
		Expect(toSessions(peers)).To(Equal([]BGPSession{
			mesh,
			{Name: "Local_Workload_192_168_162_134", PeerIP: "192.168.162.134", PeerType: "LocalWorkload", Established: true, State: v3.BGPSessionStateEstablished},
		}))

		By("leaving local workloads out for CalicoNodeStatus")
		peers, err = readBIRDPeers(getMockBirdConn(IPFamilyV4, table), false)
		Expect(err).NotTo(HaveOccurred())
		Expect(toSessions(peers)).To(Equal([]BGPSession{mesh}))
	})

	It("reports IPv6 sessions with local workloads", func() {
		table := birdTableStart +
			birdPeer("Local_Workload_fd00_10_244_0_586d_4461_e980_a284 BGP      master   start  10:04:47    Passive", "Active", "fd00:10:244:0:586d:4461:e980:a284") +
			"0000 \n"
		peers, err := readBIRDPeers(getMockBirdConn(IPFamilyV6, table), true)
		Expect(err).NotTo(HaveOccurred())
		Expect(toSessions(peers)).To(Equal([]BGPSession{{
			Name:     "Local_Workload_fd00_10_244_0_586d_4461_e980_a284",
			PeerIP:   "fd00:10:244:0:586d:4461:e980:a284",
			PeerType: "LocalWorkload",
			State:    v3.BGPSessionStateActive,
		}}))
	})

	It("reports route counts when BIRD shows them, and session states", func() {
		table := birdTableStart +
			birdPeerWithRoutes("Mesh_10_0_0_1 BGP      master   up     10:04:47    Established", "12 imported, 34 exported, 100 preferred", "Established", "10.0.0.1") +
			birdPeerWithRoutes("Mesh_10_0_0_2 BGP      master   up     10:04:47    Established", "5 imported, 2 filtered, 7 exported, 3 preferred", "Established", "10.0.0.2") +
			birdPeer("Mesh_10_0_0_3 BGP      master   start  10:04:47    Connect", "Connect", "10.0.0.3") +
			birdPeer("Mesh_10_0_0_4 BGP      master   start  10:04:47    Passive", "Passive", "10.0.0.4") +
			"0000 \n"
		peers, err := readBIRDPeers(getMockBirdConn(IPFamilyV4, table), true)
		Expect(err).NotTo(HaveOccurred())
		sessions := toSessions(peers)
		Expect(sessions).To(HaveLen(4))
		Expect(sessions[0].Routes).To(Equal(&BGPRoutes{Imported: 12, Exported: 34, Preferred: 100}))
		Expect(sessions[1].Routes).To(Equal(&BGPRoutes{Imported: 5, Exported: 7, Preferred: 3}))
		Expect(sessions[2].Routes).To(BeNil())
		Expect(sessions[2].State).To(Equal(v3.BGPSessionStateConnect))
		Expect(sessions[3].State).To(Equal(v3.BGPSessionStateIdle))
	})

	It("rejects a reply that ends before BIRD's end-of-reply marker", func() {
		table := birdTableStart +
			birdPeer("Mesh_192_168_97_4 BGP      master   up     10:04:47    Established", "Established", "192.168.97.4")
		_, err := scanBIRDPeers(IPFamilyV4, getMockBirdConn(IPFamilyV4, table).conn)
		Expect(err).To(MatchError(errIncompleteBIRDReply))
	})
})

var _ = Describe("BIRD socket connection errors", func() {
	var socketPath, fallbackSocketPath string

	BeforeEach(func() {
		dir := GinkgoT().TempDir()
		socketPath, fallbackSocketPath = filepath.Join(dir, "bird.ctl"), filepath.Join(dir, "fallback.ctl")
	})

	It("reports why each socket path failed", func() {
		// The socket that a crashed BIRD leaves behind.
		lis, err := net.Listen("unix", socketPath)
		Expect(err).NotTo(HaveOccurred())
		lis.(*net.UnixListener).SetUnlinkOnClose(false)
		Expect(lis.Close()).To(Succeed())

		_, err = dialBird(IPFamilyV4, socketPath, fallbackSocketPath)
		Expect(err).To(BeAssignableToTypeOf(ErrorSocketConnection{}))
		Expect(err.Error()).To(ContainSubstring("connection refused"))
		Expect(err.Error()).To(ContainSubstring(fallbackSocketPath + ": connect: no such file or directory"))
	})
})
