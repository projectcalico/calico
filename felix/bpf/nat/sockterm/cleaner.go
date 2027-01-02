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
	"context"
	"net"

	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/nat"
)

var (
	counterDestroyed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "felix_bpf_ctlb_udp_sockets_destroyed_total",
		Help: "Total number of connected host UDP sockets destroyed, by reason",
	}, []string{"reason"})
	counterSkipped = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "felix_bpf_ctlb_udp_sockets_skipped_total",
		Help: "Total number of candidate host UDP sockets not destroyed because no CTLB entry ties them to the departed backend's service",
	})
)

func init() {
	prometheus.MustRegister(counterDestroyed, counterSkipped)
}

const (
	reasonBackendGone = "backend_gone"
	reasonSweep       = "sweep"
)

// Departure is a backend that left a UDP frontend.
type Departure struct {
	Frontend Endpoint
	Backend  Endpoint
}

func frontendKey(ip net.IP, port uint16) Endpoint {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return Endpoint{IP: ip, Port: port}
}

// Sweep destroys every connected host UDP socket whose peer is a frontend.
// While the CTLB hooks are attached such a socket was never translated, so
// it can never reach a backend.
func (t *Terminator) Sweep(frontends []Endpoint) (Result, error) {
	var res Result

	set := make(map[string]struct{}, len(frontends))
	for _, fe := range frontends {
		set[frontendKey(fe.IP, fe.Port).String()] = struct{}{}
	}

	socks, err := t.diag.ConnectedUDP(nil, 0)
	if err != nil {
		return res, err
	}
	for _, s := range socks {
		if _, ok := set[frontendKey(s.Dst, s.DstPort).String()]; !ok {
			continue
		}
		if t.destroy(s) {
			res.Destroyed++
		}
	}
	counterDestroyed.WithLabelValues(reasonSweep).Add(float64(res.Destroyed))
	return res, nil
}

// UDPFrontends returns the UDP frontends in a NAT frontend map.
func UDPFrontends(m maps.Map, keyFromBytes func([]byte) nat.FrontendKeyInterface) ([]Endpoint, error) {
	var out []Endpoint
	err := m.Iter(func(k, v []byte) maps.IteratorAction {
		key := keyFromBytes(k)
		if key.Proto() == 17 {
			out = append(out, Endpoint{IP: key.Addr(), Port: key.Port()})
		}
		return maps.IterNone
	})
	return out, err
}

// Cleaner runs the sweep and the terminations on its own goroutine, so that
// the syncer's Apply does not wait for netlink.
type Cleaner struct {
	t      *Terminator
	pinned []Endpoint
	work   chan func()
}

// NewCleaner returns a Cleaner. pinned is the UDP frontends read from the
// pinned NAT maps before the proxy's first Apply, which still name the
// frontends of services deleted while Felix was down.
func NewCleaner(t *Terminator, pinned []Endpoint) *Cleaner {
	return &Cleaner{t: t, pinned: pinned, work: make(chan func(), 100)}
}

func (c *Cleaner) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case w := <-c.work:
				w()
			}
		}
	}()
}

// FrontendsSynced sweeps against the union of the pinned frontends and the
// frontends after the first Apply.
func (c *Cleaner) FrontendsSynced(frontends []Endpoint) {
	all := append(append([]Endpoint(nil), c.pinned...), frontends...)
	c.pinned = nil
	c.work <- func() {
		res, err := c.t.Sweep(all)
		if err != nil {
			log.WithError(err).Error("Failed to sweep untranslated host UDP sockets")
			return
		}
		log.WithField("destroyed", res.Destroyed).Info("Swept untranslated host UDP sockets")
	}
}

// BackendsDeparted destroys the host UDP sockets connected to the departed
// backends through their frontends.
func (c *Cleaner) BackendsDeparted(deps []Departure) {
	c.work <- func() {
		for _, d := range deps {
			res, err := c.t.BackendGone(d.Frontend, d.Backend)
			if err != nil {
				log.WithError(err).WithField("backend", d.Backend).Warn("Failed to find sockets of a departed UDP backend")
				continue
			}
			if res.Destroyed > 0 {
				log.WithFields(log.Fields{"frontend": d.Frontend, "backend": d.Backend, "destroyed": res.Destroyed}).
					Info("Destroyed host UDP sockets of a departed backend")
			}
		}
	}
}
