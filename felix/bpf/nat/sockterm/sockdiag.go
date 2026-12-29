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

package sockterm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// vishvananda/netlink cannot filter a UDP dump or destroy a UDP socket, so
// this file carries the small sock_diag request builder that we need.

const (
	sizeofSockID    = 48
	sizeofReqV2     = 8 + sizeofSockID
	sizeofDiagMsg   = 4 + sizeofSockID + 20
	sizeofBcOp      = 4
	sizeofHostcond  = 8
	inetDiagReqBC   = 1 // INET_DIAG_REQ_BYTECODE
	inetDiagBCDCond = 8 // INET_DIAG_BC_D_COND
	tcpEstablished  = 1
	maxDumpRetries  = 3
)

// Socket is one connected UDP socket as reported by the kernel.
type Socket struct {
	Family  uint8
	Src     net.IP
	SrcPort uint16
	Dst     net.IP
	DstPort uint16
	Cookie  uint64

	id [sizeofSockID]byte
}

func (s Socket) String() string {
	return fmt.Sprintf("udp %s:%d->%s:%d cookie=0x%x", s.Src, s.SrcPort, s.Dst, s.DstPort, s.Cookie)
}

// Diag dumps and destroys connected UDP sockets in the netns it runs in.
type Diag interface {
	// ConnectedUDP returns the connected UDP sockets of both families. A
	// nil peer returns all of them; otherwise only those whose peer is
	// peer:port, including v4-mapped peers on AF_INET6 sockets.
	ConnectedUDP(peer net.IP, port uint16) ([]Socket, error)
	// Destroy destroys the socket. The kernel matches the cookie as well as
	// the tuple, so a reused tuple cannot destroy a different socket.
	Destroy(s Socket) error
}

// NetlinkDiag implements Diag with NETLINK_SOCK_DIAG.
type NetlinkDiag struct{}

func (NetlinkDiag) ConnectedUDP(peer net.IP, port uint16) ([]Socket, error) {
	families := []uint8{unix.AF_INET, unix.AF_INET6}
	if peer != nil && peer.To4() == nil {
		families = []uint8{unix.AF_INET6}
	}

	var out []Socket
	for _, f := range families {
		socks, err := dumpUDP(f, peer, port)
		if err != nil {
			return nil, err
		}
		out = append(out, socks...)
	}
	return out, nil
}

func dumpUDP(family uint8, peer net.IP, port uint16) ([]Socket, error) {
	var err error
	for range maxDumpRetries {
		var socks []Socket
		req := nl.NewNetlinkRequest(nl.SOCK_DIAG_BY_FAMILY, unix.NLM_F_DUMP)
		req.AddRawData(dumpRequest(family, peer, port))
		err = req.ExecuteIter(unix.NETLINK_INET_DIAG, nl.SOCK_DIAG_BY_FAMILY, func(msg []byte) bool {
			if s, perr := parseDiagMsg(msg); perr == nil {
				socks = append(socks, s)
			}
			return true
		})
		if err == nil {
			return socks, nil
		}
		if !errors.Is(err, nl.ErrDumpInterrupted) {
			return nil, fmt.Errorf("sock_diag dump of UDP family %d: %w", family, err)
		}
	}
	return nil, fmt.Errorf("sock_diag dump of UDP family %d: %w", family, err)
}

func (NetlinkDiag) Destroy(s Socket) error {
	req := nl.NewNetlinkRequest(nl.SOCK_DESTROY, unix.NLM_F_ACK)
	req.AddRawData(reqV2(s.Family, s.id))
	_, err := req.Execute(unix.NETLINK_INET_DIAG, 0)
	return err
}

// dumpRequest builds an inet_diag_req_v2 for established UDP sockets, with a
// bytecode filter on the peer when one is given.
func dumpRequest(family uint8, peer net.IP, port uint16) []byte {
	b := reqV2(family, [sizeofSockID]byte{})
	binary.NativeEndian.PutUint32(b[4:8], 1<<tcpEstablished)
	// The kernel ignores the cookie in a dump; mark it as "no cookie".
	binary.NativeEndian.PutUint32(b[8+40:], ^uint32(0))
	binary.NativeEndian.PutUint32(b[8+44:], ^uint32(0))
	if peer == nil {
		return b
	}

	bc := peerBytecode(peer, port)
	attr := make([]byte, unix.SizeofNlAttr+len(bc))
	binary.NativeEndian.PutUint16(attr[0:2], uint16(len(attr)))
	binary.NativeEndian.PutUint16(attr[2:4], inetDiagReqBC)
	copy(attr[unix.SizeofNlAttr:], bc)
	return append(b, attr...)
}

func reqV2(family uint8, id [sizeofSockID]byte) []byte {
	b := make([]byte, sizeofReqV2)
	b[0] = family
	b[1] = unix.IPPROTO_UDP
	copy(b[8:], id[:])
	return b
}

// peerBytecode is a single INET_DIAG_BC_D_COND: on a match it jumps to the
// end of the program (accept), otherwise 4 bytes past it (reject). A v4
// condition also matches v4-mapped peers on AF_INET6 sockets.
func peerBytecode(peer net.IP, port uint16) []byte {
	family := uint8(unix.AF_INET6)
	addr := peer.To16()
	if v4 := peer.To4(); v4 != nil {
		family = unix.AF_INET
		addr = v4
	}
	l := sizeofBcOp + sizeofHostcond + len(addr)
	b := make([]byte, l)
	b[0] = inetDiagBCDCond
	b[1] = uint8(l)
	binary.NativeEndian.PutUint16(b[2:4], uint16(l+4))
	b[4] = family
	b[5] = uint8(len(addr) * 8)
	binary.NativeEndian.PutUint32(b[8:12], uint32(port))
	copy(b[12:], addr)
	return b
}

func parseDiagMsg(msg []byte) (Socket, error) {
	if len(msg) < sizeofDiagMsg {
		return Socket{}, fmt.Errorf("short inet_diag_msg: %d bytes", len(msg))
	}
	var s Socket
	s.Family = msg[0]
	copy(s.id[:], msg[4:4+sizeofSockID])
	id := s.id[:]
	s.SrcPort = binary.BigEndian.Uint16(id[0:2])
	s.DstPort = binary.BigEndian.Uint16(id[2:4])
	if s.Family == unix.AF_INET {
		s.Src = net.IP(append([]byte(nil), id[4:8]...))
		s.Dst = net.IP(append([]byte(nil), id[20:24]...))
	} else {
		s.Src = net.IP(append([]byte(nil), id[4:20]...))
		s.Dst = net.IP(append([]byte(nil), id[20:36]...))
	}
	s.Cookie = uint64(binary.NativeEndian.Uint32(id[40:44])) |
		uint64(binary.NativeEndian.Uint32(id[44:48]))<<32
	return s, nil
}
