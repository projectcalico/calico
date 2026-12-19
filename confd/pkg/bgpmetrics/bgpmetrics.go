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

// Package bgpmetrics serves Prometheus metrics about the BGP sessions of the local BIRD
// daemon, enabled and configured through the default BGPConfiguration.
package bgpmetrics

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	log "github.com/sirupsen/logrus"

	populator "github.com/projectcalico/calico/node/pkg/status/populators"
)

const DefaultPort = 9900

var listenRetryInterval = 5 * time.Second

var peerUpDesc = prometheus.NewDesc(
	"calico_bgp_peer_up",
	"Whether the BGP session with a peer is established (1) or not (0).",
	[]string{"ip_version", "peer_ip", "peer_type", "session"},
	nil,
)

// SessionReader returns the BGP sessions of one IP family.
type SessionReader func(ipv populator.IPFamily) ([]populator.BGPSession, error)

// Server runs the metrics HTTP server while the BGPConfiguration enables it.
type Server struct {
	handler http.Handler

	lock    sync.Mutex
	port    int
	cancel  context.CancelFunc
	stopped chan struct{}
	// closed is set by Stop, after which the server never starts again.
	closed bool
}

func NewServer() *Server {
	return newServer(populator.GetBGPSessions)
}

func newServer(readSessions SessionReader) *Server {
	registry := prometheus.NewRegistry()
	registry.MustRegister(&collector{readSessions: readSessions})
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	return &Server{handler: mux}
}

// OnConfigUpdate starts, restarts or stops the server to match the default BGPConfiguration,
// which is nil if it does not exist, and the port BIRD listens for BGP connections on.
func (s *Server) OnConfigUpdate(cfg *apiv3.BGPConfiguration, bgpListenPort int) {
	port := desiredPort(cfg)
	if port != 0 && port == bgpListenPort {
		// Holding BIRD's port would take down every BGP session the next time BIRD starts.
		log.WithField("port", port).Error(
			"Not starting the BGP Prometheus metrics server because BGP listens on its port; " +
				"set a different BGPConfiguration prometheusMetricsPort")
		port = 0
	}

	s.lock.Lock()
	defer s.lock.Unlock()
	if s.closed || port == s.port {
		return
	}
	s.stopLocked()
	if port == 0 {
		log.Info("BGP Prometheus metrics server disabled")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.port, s.cancel, s.stopped = port, cancel, make(chan struct{})
	go s.serve(ctx, net.JoinHostPort("", strconv.Itoa(port)), s.stopped)
}

// Stop stops the server for good: config updates that race with shutdown cannot restart it.
func (s *Server) Stop() {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.closed = true
	s.stopLocked()
}

func (s *Server) stopLocked() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	<-s.stopped
	s.port, s.cancel, s.stopped = 0, nil, nil
}

// serve keeps the server listening until ctx is cancelled, retrying while the port is taken.
func (s *Server) serve(ctx context.Context, addr string, stopped chan struct{}) {
	defer close(stopped)
	logCtx := log.WithField("addr", addr)
	for {
		lis, err := net.Listen("tcp", addr)
		if err == nil {
			logCtx.Info("Starting BGP Prometheus metrics server")
			srv := &http.Server{Handler: s.handler, ReadHeaderTimeout: 10 * time.Second}
			stopServer := context.AfterFunc(ctx, func() { _ = srv.Close() })
			err = srv.Serve(lis)
			stopServer()
		}
		if ctx.Err() != nil {
			return
		}
		logCtx.WithError(err).Errorf("BGP Prometheus metrics server failed, retrying in %v", listenRetryInterval)
		select {
		case <-ctx.Done():
			return
		case <-time.After(listenRetryInterval):
		}
	}
}

// desiredPort returns the port the server should listen on, or 0 if it should not run.
func desiredPort(cfg *apiv3.BGPConfiguration) int {
	if cfg == nil || cfg.Spec.PrometheusMetricsEnabled == nil || !*cfg.Spec.PrometheusMetricsEnabled {
		return 0
	}
	if cfg.Spec.PrometheusMetricsPort != nil {
		return *cfg.Spec.PrometheusMetricsPort
	}
	return DefaultPort
}

// collector queries BIRD on every scrape, so the metrics are as fresh as the scrape.
type collector struct {
	readSessions SessionReader
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- peerUpDesc
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	for _, ipv := range []populator.IPFamily{populator.IPFamilyV4, populator.IPFamilyV6} {
		sessions, err := c.readSessions(ipv)
		var connErr populator.ErrorSocketConnection
		if errors.As(err, &connErr) && connErr.SocketMissing() {
			// BIRD only runs for the IP families that the node uses.
			log.WithError(err).Debug("BIRD not running, no BGP metrics for this IP family")
			continue
		} else if err != nil {
			// Fail the scrape rather than silently drop the series of sessions that may be down.
			ch <- prometheus.NewInvalidMetric(peerUpDesc, err)
			continue
		}
		for _, s := range sessions {
			up := 0.0
			if s.Established {
				up = 1
			}
			ch <- prometheus.MustNewConstMetric(peerUpDesc, prometheus.GaugeValue, up,
				ipv.String(), s.PeerIP, s.PeerType, s.Name)
		}
	}
}
