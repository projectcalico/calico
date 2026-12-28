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

// Package sockterm destroys connected host UDP sockets whose CTLB-chosen
// backend left its service, so that the application reconnects to a live
// backend.
package sockterm

import (
	"errors"
	"fmt"
	"net"
	"sync"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/nat"
)

// Endpoint is an IP and port.
type Endpoint struct {
	IP   net.IP
	Port uint16
}

func (e Endpoint) String() string {
	return net.JoinHostPort(e.IP.String(), fmt.Sprint(e.Port))
}

// Owners tells which frontend, if any, CTLB translated a socket through to
// reach a backend.
type Owners interface {
	Frontend(cookie uint64, backend Endpoint) (Endpoint, bool)
}

// SendRecvOwners reads the ownership from the CTLB reverse-NAT maps. V6 may
// be nil when IPv6 is off.
type SendRecvOwners struct {
	V4 maps.Map
	V6 maps.Map
}

func (o SendRecvOwners) Frontend(cookie uint64, backend Endpoint) (Endpoint, bool) {
	if backend.IP.To4() != nil {
		if o.V4 == nil {
			return Endpoint{}, false
		}
		k := nat.NewSendRecvMsgKey(cookie, backend.IP, backend.Port)
		v, err := o.V4.Get(k[:])
		if err != nil {
			return Endpoint{}, false
		}
		var val nat.SendRecvMsgValue
		copy(val[:], v)
		return Endpoint{IP: val.IP(), Port: val.Port()}, true
	}
	if o.V6 == nil {
		return Endpoint{}, false
	}
	k := nat.NewSendRecvMsgKeyV6(cookie, backend.IP, backend.Port)
	v, err := o.V6.Get(k[:])
	if err != nil {
		return Endpoint{}, false
	}
	var val nat.SendRecvMsgValueV6
	copy(val[:], v)
	return Endpoint{IP: val.IP(), Port: val.Port()}, true
}

// Result counts what one termination did.
type Result struct {
	Destroyed int
	Skipped   int
}

// Terminator destroys host UDP sockets connected to departed backends.
type Terminator struct {
	diag   Diag
	owners Owners

	unsupportedOnce sync.Once
}

func New(diag Diag, owners Owners) *Terminator {
	return &Terminator{diag: diag, owners: owners}
}

// BackendGone destroys the connected host UDP sockets that CTLB translated
// through frontend to backend. A candidate is destroyed only when its
// reverse-NAT entry exists and names frontend; anything else is skipped.
func (t *Terminator) BackendGone(frontend, backend Endpoint) (Result, error) {
	var res Result

	socks, err := t.diag.ConnectedUDP(backend.IP, backend.Port)
	if err != nil {
		return res, err
	}

	for _, s := range socks {
		fe, ok := t.owners.Frontend(s.Cookie, backend)
		if !ok || !fe.IP.Equal(frontend.IP) || fe.Port != frontend.Port {
			res.Skipped++
			continue
		}
		if t.destroy(s) {
			res.Destroyed++
		}
	}
	counterDestroyed.WithLabelValues(reasonBackendGone).Add(float64(res.Destroyed))
	counterSkipped.Add(float64(res.Skipped))

	return res, nil
}

func (t *Terminator) destroy(s Socket) bool {
	err := t.diag.Destroy(s)
	switch {
	case err == nil:
		log.WithField("socket", s).Debug("Destroyed stale UDP socket")
		return true
	case errors.Is(err, unix.ENOENT):
		return false
	case errors.Is(err, unix.EOPNOTSUPP):
		t.unsupportedOnce.Do(func() {
			log.WithError(err).Error("Kernel cannot destroy sockets; stale host UDP sockets will persist")
		})
		return false
	default:
		log.WithError(err).WithField("socket", s).Warn("Failed to destroy stale UDP socket")
		return false
	}
}
