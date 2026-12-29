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
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"

	"github.com/projectcalico/calico/felix/bpf/nat"
)

const selfTestPort = 9

// SelfTest destroys a scratch UDP socket connected to loopback, which proves
// that the kernel can do what the terminator needs. Only a failure to dump or
// destroy is an error; the scratch socket vanishing first counts as success.
func SelfTest(d Diag) error {
	fail := func(err error) error {
		return &nat.StartupCheckError{Check: "socket destroy", Err: err}
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fail(fmt.Errorf("scratch socket: %w", err))
	}
	defer func() { _ = unix.Close(fd) }()

	lo := net.IPv4(127, 0, 0, 1)
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: selfTestPort, Addr: [4]byte(lo.To4())}); err != nil {
		return fail(fmt.Errorf("scratch socket connect: %w", err))
	}
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		return fail(fmt.Errorf("scratch socket cookie: %w", err))
	}

	socks, err := d.ConnectedUDP(lo, selfTestPort)
	if err != nil {
		return fail(err)
	}
	for _, s := range socks {
		if s.Cookie != cookie {
			continue
		}
		if err := d.Destroy(s); err != nil && !errors.Is(err, unix.ENOENT) {
			return fail(err)
		}
		return nil
	}
	return fail(errors.New("scratch socket missing from the sock_diag dump"))
}
