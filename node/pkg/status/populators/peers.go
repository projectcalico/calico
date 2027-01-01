// Copyright (c) 2016-2026 Tigera, Inc. All rights reserved.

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
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	log "github.com/sirupsen/logrus"
)

// localWorkloadPeerType is the session name prefix of peerings with workloads on this node.
// CalicoNodeStatus has no peer type for them, so they are only reported by GetBGPSessions.
const localWorkloadPeerType = "Local_Workload"

// Check for Word_<IP> where every octate is separated by "_", regardless of IP protocols
// Example match: "Mesh_192_168_56_101" or "Mesh_fd80_24e2_f998_72d7__2"
var bgpPeerRegex = regexp.MustCompile(`^(Global|Node|Mesh|` + localWorkloadPeerType + `)_(.+)$`)

// birdRoutesRegex matches a BGP protocol's route counts in BIRD v1 "show protocols all" output,
// which leaves them out while the protocol is down, e.g. disabled.
var birdRoutesRegex = regexp.MustCompile(`^Routes:\s+(\d+) imported, (?:\d+ filtered, )?(\d+) exported, (\d+) preferred$`)

// errIncompleteBIRDReply means BIRD closed the connection before the end of its reply, which
// would otherwise look like a reply with fewer sessions or fields in it.
var errIncompleteBIRDReply = errors.New("BIRD closed the connection before the end of its reply")

// Mapping the BIRD/GoBGP type extracted from the peer name to the display type.
var bgpTypeMap = map[string]apiv3.BGPPeerType{
	"Global": apiv3.BGPPeerTypeGlobalPeer,
	"Mesh":   apiv3.BGPPeerTypeNodeMesh,
	"Node":   apiv3.BGPPeerTypeNodePeer,
}

// Expected BIRD protocol table columns
var birdExpectedHeadings = []string{"name", "proto", "table", "state", "since", "info"}

// bgpPeer is a structure containing details about a BGP peer.
type bgpPeer struct {
	session  string
	peerIP   string
	peerType string
	state    string
	since    string
	bgpState string
	info     string
	routes   *BGPRoutes
}

var birdStateToBGPState map[string]apiv3.BGPSessionState = map[string]apiv3.BGPSessionState{
	"Idle":        apiv3.BGPSessionStateIdle,
	"Connect":     apiv3.BGPSessionStateConnect,
	"Active":      apiv3.BGPSessionStateActive,
	"OpenSent":    apiv3.BGPSessionStateOpenSent,
	"OpenConfirm": apiv3.BGPSessionStateOpenConfirm,
	"Established": apiv3.BGPSessionStateEstablished,
	"Close":       apiv3.BGPSessionStateClose,
}

// BGPSessionStates lists the BGP session states in the order of the BGP finite state machine.
var BGPSessionStates = []apiv3.BGPSessionState{
	apiv3.BGPSessionStateIdle,
	apiv3.BGPSessionStateConnect,
	apiv3.BGPSessionStateActive,
	apiv3.BGPSessionStateOpenSent,
	apiv3.BGPSessionStateOpenConfirm,
	apiv3.BGPSessionStateEstablished,
	apiv3.BGPSessionStateClose,
}

func (b *bgpPeer) toNodeStatusAPI() apiv3.CalicoNodePeer {
	return apiv3.CalicoNodePeer{
		PeerIP: b.peerIP,
		Type:   bgpTypeMap[b.peerType],
		State:  birdStateToBGPState[b.bgpState],
		Since:  b.since,
	}
}

// Get BGP peer type and peer IP from session name.
func sessionNameToTypeAndPeerIP(ipSep, name string) (string, string, error) {
	// Check the name of the peer is of the correct format.  This regex
	// returns two components:
	// -  A type (Global|Node|Mesh) which we can map to a display type
	// -  An IP address (with _ separating the octets)
	sm := bgpPeerRegex.FindStringSubmatch(name)
	if len(sm) != 3 {
		log.Debugf("Not a valid line: peer name '%s' is not correct format", name)
		return "", "", fmt.Errorf("not a valid line: session name '%s' is not a correct format", name)
	}

	if _, ok := bgpTypeMap[sm[1]]; !ok && sm[1] != localWorkloadPeerType {
		return "", "", fmt.Errorf("peer type '%s' is not recognized", sm[1])
	}

	ip := strings.ReplaceAll(sm[2], "_", ipSep)
	return sm[1], ip, nil
}

// Unmarshal a peer from a line in the BIRD protocol output.  Returns true if
// successful, false otherwise.
func (b *bgpPeer) unmarshalBIRD(line, ipSep string) bool {
	// Split into fields.  We expect at least 5 columns:
	// 	name, proto, table, state, since and info.
	// The info column contains the BGP state plus possibly some additional
	// info (which will be columns > 6).  It is empty for a session that has
	// been disabled through the BIRD CLI.
	//
	// Peer names will be of the format described by bgpPeerRegex.
	log.Debugf("Parsing line: %s", line)

	columns := strings.Fields(line)
	if len(columns) < 5 {
		log.Debug("Not a valid line: fewer than 5 columns.")
		return false
	}
	if columns[1] != "BGP" {
		log.Debugf("Not a valid line(%s): protocol is not BGP", line)
		return false
	}

	peerType, _, err := sessionNameToTypeAndPeerIP(ipSep, columns[0])
	if err != nil {
		log.WithError(err).Warnf("Not a valid line(%s)", line)
		return false
	}

	// All good, set the session name
	b.session = columns[0]
	b.peerType = peerType

	// Store remaining columns (piecing back together the info string)
	b.state = columns[3]
	b.since = columns[4]
	if len(columns) > 6 {
		b.info = strings.Join(columns[6:], " ")
	}

	return true
}

// readBIRDPeers queries BIRD and return BGP peer info.  It leaves out local workload peers unless
// asked for them, because CalicoNodeStatus has no peer type for them.
func readBIRDPeers(bc *birdConn, includeLocalWorkloads bool) ([]*bgpPeer, error) {
	c := bc.conn
	ipv := bc.ipv
	log.Debugf("Getting BGP peers for IPv%s", ipv)

	// A single "show protocols all" returns every protocol with its details.  Querying the details
	// of each peer separately takes a round trip per peer, and BIRD resets the connection under
	// such a stream of commands once there are hundreds of peers.
	_, err := c.Write([]byte("show protocols all\n"))
	if err != nil {
		return nil, fmt.Errorf("Error executing command: unable to write to BIRD socket: %s", err)
	}

	log.Debugln("Reading output from BIRD for BGP peers")
	peers, err := scanBIRDPeers(ipv, c)
	if err != nil {
		return nil, fmt.Errorf("Error executing command: %v", err)
	}
	if !includeLocalWorkloads {
		peers = slices.DeleteFunc(peers, func(p *bgpPeer) bool { return p.peerType == localWorkloadPeerType })
	}
	if len(peers) == 0 {
		log.Debugf("No IPv%s peers found.\n", ipv)
	}
	return peers, nil
}

// scanBIRDPeers scans through BIRD output to return a slice of bgpPeer
// structs.
//
// We split this out from the main printBIRDPeers() function to allow us to
// test this processing in isolation.
func scanBIRDPeers(ipv IPFamily, conn net.Conn) ([]*bgpPeer, error) {
	// Determine the separator to use for an IP address, based on the
	// IP version.
	ipSep := ipv.Separator()

	// The following is sample output from BIRD.  Each reply block starts with its code, and
	// its further lines start with a space instead.  Protocol rows (1002) are each followed by
	// that protocol's details (1006).
	//
	// 	0001 BIRD v0.3.3+birdv1.6.8 ready.
	// 	2002-name     proto    table    state  since       info
	// 	1002-kernel1  Kernel   master   up     11:16:35
	// 	1006-  Preference:     10
	// 	   Input filter:   (unnamed)
	// 	1002-Mesh_172_17_8_102 BGP      master   up     11:16:40    Established
	// 	1006-  Description:    Connection to BGP peer
	// 	   Preference:     100
	// 	   BGP state:          Established
	// 	     Neighbor address: 172.17.8.102
	// 	     Neighbor AS:      64512
	// 	0000
	scanner := bufio.NewScanner(conn)
	peers := []*bgpPeer{}

	// The peer whose details are being read, if the current protocol is a peer.
	var peer *bgpPeer
	code := ""

	// Set a time-out for reading from the socket connection.
	err := conn.SetReadDeadline(time.Now().Add(birdTimeOut))
	if err != nil {
		return nil, errors.New("failed to set time-out")
	}

	for scanner.Scan() {
		// Process the next line that has been read by the scanner.
		str := scanner.Text()
		log.Debugf("Read: %s\n", str)

		var line string
		if strings.HasPrefix(str, " ") {
			line = str[1:]
		} else if len(str) >= 5 && str[4] == '-' {
			code, line = str[:4], str[5:]
		} else if strings.HasPrefix(str, "0000") {
			// "0000" means end of data
			return peers, nil
		} else if strings.HasPrefix(str, "0001") {
			// "0001" code means BIRD is ready.
			continue
		} else {
			// Format of row is unexpected.
			return nil, fmt.Errorf("unexpected output line from BIRD: %s", str)
		}

		switch code {
		case "2002":
			// "2002" code means start of headings
			f := strings.Fields(line)
			if !reflect.DeepEqual(f, birdExpectedHeadings) {
				return nil, errors.New("unknown BIRD table output format")
			}
		case "1002":
			// "1002" code means a row of the protocol table.
			peer = &bgpPeer{}
			if peer.unmarshalBIRD(line, ipSep) {
				peers = append(peers, peer)
			} else {
				peer = nil
			}
		case "1006":
			// "1006" code means the details of the protocol in the previous row.
			if peer == nil {
				break
			}
			detail := strings.TrimSpace(line)
			if state, ok := strings.CutPrefix(detail, "BGP state:"); ok {
				peer.bgpState = strings.TrimSpace(state)
			} else if ip, ok := strings.CutPrefix(detail, "Neighbor address:"); ok {
				peer.peerIP = strings.TrimSpace(ip)
			} else if m := birdRoutesRegex.FindStringSubmatch(detail); m != nil {
				peer.routes = &BGPRoutes{Imported: atoi(m[1]), Exported: atoi(m[2]), Preferred: atoi(m[3])}
			}
		default:
			return nil, fmt.Errorf("unexpected output line from BIRD: %s", str)
		}

		// Before reading the next line, adjust the time-out for
		// reading from the socket connection.
		err = conn.SetReadDeadline(time.Now().Add(birdTimeOut))
		if err != nil {
			return nil, errors.New("failed to adjust time-out")
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, errIncompleteBIRDReply
}

// atoi is only given strings of digits, so it can only fail on overflow.
func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func getBGPPeers(ipv IPFamily, includeLocalWorkloads bool) ([]*bgpPeer, error) {
	bc, err := getBirdConn(ipv)
	if err != nil {
		return nil, err
	}
	defer bc.Close()

	peers, err := readBIRDPeers(bc, includeLocalWorkloads)
	if err != nil {
		log.WithError(err).Errorf("failed to get bird BGP peers")
		return nil, err
	}

	return peers, nil
}

// BGPSession is one BGP session of the local BIRD daemon.
type BGPSession struct {
	// Name is the BIRD protocol name.  Unlike the peer IP, it is unique per session: two
	// sessions to the same peer IP on different ports differ only by name.
	Name   string
	PeerIP string
	// PeerType is NodeMesh, NodePeer, GlobalPeer or LocalWorkload.
	PeerType    string
	Established bool
	// State is empty if BIRD reports a state outside the BGP state machine, e.g. for a
	// disabled session.
	State apiv3.BGPSessionState
	// Routes is nil if BIRD did not report route counts, which it leaves out while the protocol is
	// down, e.g. disabled.  A session that is merely not established still reports them.
	Routes *BGPRoutes
}

// BGPRoutes counts the routes of a BGP session.
type BGPRoutes struct {
	Imported  int
	Exported  int
	Preferred int
}

// GetBGPSessions queries BIRD for its BGP sessions in the given IP family.  It returns an
// ErrorSocketConnection if it cannot connect to BIRD.
func GetBGPSessions(ipv IPFamily) ([]BGPSession, error) {
	peers, err := getBGPPeers(ipv, true)
	if err != nil {
		return nil, err
	}
	return toSessions(peers), nil
}

func toSessions(peers []*bgpPeer) []BGPSession {
	sessions := make([]BGPSession, 0, len(peers))
	for _, p := range peers {
		peerType := string(bgpTypeMap[p.peerType])
		if p.peerType == localWorkloadPeerType {
			peerType = "LocalWorkload"
		}
		state := birdStateToBGPState[p.bgpState]
		if p.bgpState == "Passive" {
			// A passive peer waiting for an incoming connection is Idle in the BGP FSM.
			state = apiv3.BGPSessionStateIdle
		}
		sessions = append(sessions, BGPSession{
			Name:        p.session,
			PeerIP:      p.peerIP,
			PeerType:    peerType,
			Established: state == apiv3.BGPSessionStateEstablished,
			State:       state,
			Routes:      p.routes,
		})
	}
	return sessions
}

// BirdBGPPeers implement populator interface.
type BirdBGPPeers struct {
	ipv IPFamily
}

func NewBirdBGPPeers(ipv IPFamily) BirdBGPPeers {
	return BirdBGPPeers{ipv: ipv}
}

func (b BirdBGPPeers) Populate(status *apiv3.CalicoNodeStatus) error {
	// CalicoNodeStatus has no peer type for local workload peers.
	peers, err := getBGPPeers(b.ipv, false)
	if err != nil {
		// If it is a connection error, e.g. BGP is not enabled,
		// set empty status.
		if _, ok := err.(ErrorSocketConnection); ok {
			// Clear only this family, since the other family's populator may already have filled its own fields.
			bgp := &status.Status.BGP
			if b.ipv == IPFamilyV4 {
				bgp.PeersV4, bgp.NumberEstablishedV4, bgp.NumberNotEstablishedV4 = nil, 0, 0
			} else {
				bgp.PeersV6, bgp.NumberEstablishedV6, bgp.NumberNotEstablishedV6 = nil, 0, 0
			}
			return nil
		}
		log.WithError(err).Errorf("failed to get bird BGP peers")
		return err
	}

	bgp := &status.Status.BGP
	if b.ipv == IPFamilyV4 {
		bgp.PeersV4, bgp.NumberEstablishedV4, bgp.NumberNotEstablishedV4 = toNodeStatusPeers(peers)
	} else {
		bgp.PeersV6, bgp.NumberEstablishedV6, bgp.NumberNotEstablishedV6 = toNodeStatusPeers(peers)
	}

	return nil
}

// toNodeStatusPeers converts peers to CalicoNodeStatus peers, and counts how many are and are
// not established.
func toNodeStatusPeers(peers []*bgpPeer) ([]apiv3.CalicoNodePeer, int, int) {
	numEstablished := 0
	numNonEstablished := 0

	result := []apiv3.CalicoNodePeer{}
	for _, p := range peers {
		if p.state == "up" {
			numEstablished++
		} else {
			numNonEstablished++
		}
		result = append(result, p.toNodeStatusAPI())
	}
	return result, numEstablished, numNonEstablished
}

// Show displays bgp peers.
func (b BirdBGPPeers) Show() {
	peers, err := getBGPPeers(b.ipv, false)
	if err != nil {
		fmt.Printf("Error getting bird BGP peers: %v\n", err)
		return
	}

	fmt.Printf("\nbird v%s BGP peers\n", b.ipv.String())
	printPeers(peers, os.Stdout)
}

// printPeers prints out the slice of peers in table format.
func printPeers(peers []*bgpPeer, out io.Writer) {
	t := table.NewWriter()
	t.SetOutputMirror(out)
	t.AppendHeader(table.Row{"Peer address", "Peer type", "State", "Since", "BGPState"})
	for _, peer := range peers {
		t.AppendRow(table.Row{peer.peerIP, peer.peerType, peer.state, peer.since, peer.bgpState})
	}
	t.Render()
}
