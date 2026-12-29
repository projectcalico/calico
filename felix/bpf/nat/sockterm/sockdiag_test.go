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
	"net"
	"os"
	"testing"

	. "github.com/onsi/gomega"
	"golang.org/x/sys/unix"

	"github.com/projectcalico/calico/felix/bpf/nat"
)

func TestDumpRequestEncoding(t *testing.T) {
	RegisterTestingT(t)

	b := dumpRequest(unix.AF_INET6, nil, 0)
	Expect(b).To(HaveLen(sizeofReqV2))
	Expect(b[0]).To(Equal(uint8(unix.AF_INET6)))
	Expect(b[1]).To(Equal(uint8(unix.IPPROTO_UDP)))
	Expect(binary.NativeEndian.Uint32(b[4:8])).To(Equal(uint32(1 << tcpEstablished)))

	b = dumpRequest(unix.AF_INET6, net.ParseIP("10.1.2.3"), 5353)
	attr := b[sizeofReqV2:]
	Expect(binary.NativeEndian.Uint16(attr[2:4])).To(Equal(uint16(inetDiagReqBC)))
	bc := attr[unix.SizeofNlAttr:]
	Expect(bc).To(HaveLen(16))
	Expect(bc[0]).To(Equal(uint8(inetDiagBCDCond)))
	Expect(bc[1]).To(Equal(uint8(16)), "yes jumps to the end")
	Expect(binary.NativeEndian.Uint16(bc[2:4])).To(Equal(uint16(20)), "no jumps past the end")
	Expect(bc[4]).To(Equal(uint8(unix.AF_INET)), "a v4 peer filters as v4 on an AF_INET6 dump")
	Expect(bc[5]).To(Equal(uint8(32)))
	Expect(binary.NativeEndian.Uint32(bc[8:12])).To(Equal(uint32(5353)))
	Expect(net.IP(bc[12:16]).Equal(net.ParseIP("10.1.2.3"))).To(BeTrue())

	bc = peerBytecode(net.ParseIP("fd00::1"), 53)
	Expect(bc).To(HaveLen(28))
	Expect(bc[4]).To(Equal(uint8(unix.AF_INET6)))
	Expect(bc[5]).To(Equal(uint8(128)))
}

func TestParseDiagMsg(t *testing.T) {
	RegisterTestingT(t)

	msg := make([]byte, sizeofDiagMsg)
	msg[0] = unix.AF_INET
	msg[1] = tcpEstablished
	id := msg[4:]
	binary.BigEndian.PutUint16(id[0:2], 40000)
	binary.BigEndian.PutUint16(id[2:4], 53)
	copy(id[4:8], net.ParseIP("10.0.0.1").To4())
	copy(id[20:24], net.ParseIP("10.96.0.10").To4())
	binary.NativeEndian.PutUint32(id[40:44], 0x89abcdef)
	binary.NativeEndian.PutUint32(id[44:48], 0x01234567)

	s, err := parseDiagMsg(msg)
	Expect(err).NotTo(HaveOccurred())
	Expect(s.SrcPort).To(Equal(uint16(40000)))
	Expect(s.DstPort).To(Equal(uint16(53)))
	Expect(s.Src.Equal(net.ParseIP("10.0.0.1"))).To(BeTrue())
	Expect(s.Dst.Equal(net.ParseIP("10.96.0.10"))).To(BeTrue())
	Expect(s.Cookie).To(Equal(uint64(0x0123456789abcdef)))
	Expect(s.id[:]).To(Equal(id[:sizeofSockID]))

	_, err = parseDiagMsg(msg[:10])
	Expect(err).To(HaveOccurred())
}

// connectedUDP returns a UDP socket of the given family connected to addr,
// and its socket cookie.
func connectedUDP(t *testing.T, family int, addr unix.Sockaddr) (int, uint64) {
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = unix.Close(fd) })
	Expect(unix.Connect(fd, addr)).To(Succeed())
	c, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	Expect(err).NotTo(HaveOccurred())
	return fd, c
}

func cookies(socks []Socket) []uint64 {
	var out []uint64
	for _, s := range socks {
		out = append(out, s.Cookie)
	}
	return out
}

func TestNetlinkDiagKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for SOCK_DESTROY")
	}
	RegisterTestingT(t)

	lo := [4]byte{127, 0, 0, 1}
	mapped := [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}

	fd4, c4 := connectedUDP(t, unix.AF_INET, &unix.SockaddrInet4{Port: 45353, Addr: lo})
	fd6, c6 := connectedUDP(t, unix.AF_INET6, &unix.SockaddrInet6{Port: 45353, Addr: mapped})
	_, cOther := connectedUDP(t, unix.AF_INET, &unix.SockaddrInet4{Port: 45354, Addr: lo})

	d := NetlinkDiag{}
	socks, err := d.ConnectedUDP(net.ParseIP("127.0.0.1"), 45353)
	Expect(err).NotTo(HaveOccurred())
	Expect(cookies(socks)).To(ConsistOf(c4, c6), "peer filter matches the v4-mapped socket and not the other port")

	all, err := d.ConnectedUDP(nil, 0)
	Expect(err).NotTo(HaveOccurred())
	Expect(cookies(all)).To(ContainElements(c4, c6, cOther))

	for _, s := range socks {
		Expect(d.Destroy(s)).To(Succeed())
	}
	for _, fd := range []int{fd4, fd6} {
		_, _, err := unix.Recvfrom(fd, make([]byte, 1), unix.MSG_DONTWAIT)
		Expect(errors.Is(err, unix.ECONNABORTED)).To(BeTrue(), "recv after destroy: %v", err)
		_, err = unix.Write(fd, []byte("x"))
		Expect(errors.Is(err, unix.EDESTADDRREQ)).To(BeTrue(), "the destroy disconnects the socket: %v", err)
	}

	stale := socks[0]
	Expect(errors.Is(d.Destroy(stale), unix.ENOENT)).To(BeTrue(), "a destroyed socket is gone")
}

type destroyErrDiag struct {
	NetlinkDiag
	err error
}

func (d destroyErrDiag) Destroy(Socket) error {
	return d.err
}

func TestSelfTest(t *testing.T) {
	RegisterTestingT(t)

	Expect(SelfTest(destroyErrDiag{})).To(Succeed())
	Expect(SelfTest(destroyErrDiag{err: unix.ENOENT})).To(Succeed(), "a vanished socket counts as supported")

	err := SelfTest(destroyErrDiag{err: unix.EOPNOTSUPP})
	var sce *nat.StartupCheckError
	Expect(errors.As(err, &sce)).To(BeTrue())
	Expect(sce.Check).To(Equal("socket destroy"))
	Expect(errors.Is(err, unix.EOPNOTSUPP)).To(BeTrue())
	Expect(err.Error()).To(ContainSubstring(`startup check "socket destroy" failed`))

	if os.Geteuid() == 0 {
		Expect(SelfTest(NetlinkDiag{})).To(Succeed())
	}
}
