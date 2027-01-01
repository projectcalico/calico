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

package bgpmetrics

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	populator "github.com/projectcalico/calico/node/pkg/status/populators"
)

const bgpPort = 179

func fakeSessions(byFamily map[populator.IPFamily][]populator.BGPSession, errs map[populator.IPFamily]error) SessionReader {
	return func(ipv populator.IPFamily) ([]populator.BGPSession, error) {
		if err := errs[ipv]; err != nil {
			return nil, err
		}
		return byFamily[ipv], nil
	}
}

func session(name, ip, peerType string, established bool) populator.BGPSession {
	s := populator.BGPSession{Name: name, PeerIP: ip, PeerType: peerType, Established: established}
	if established {
		s.State = apiv3.BGPSessionStateEstablished
	}
	return s
}

func socketErr(errs ...error) error {
	if len(errs) == 1 {
		return populator.ErrorSocketConnection{Err: errs[0]}
	}
	return populator.ErrorSocketConnection{Err: fmt.Errorf("%w; %w", errs[0], errs[1])}
}

func TestCollectorReportsEachSession(t *testing.T) {
	c := &collector{readSessions: fakeSessions(
		map[populator.IPFamily][]populator.BGPSession{
			populator.IPFamilyV4: {
				session("Mesh_10_0_0_2", "10.0.0.2", "NodeMesh", true),
				session("Node_10_0_0_9", "10.0.0.9", "NodePeer", false),
				// Same peer on a different port: only the session label tells them apart.
				session("Node_10_0_0_9_port_1790", "10.0.0.9", "NodePeer", true),
				session("Global_10_0_0_7", "10.0.0.7", "GlobalPeer", false),
				session("Local_Workload_10_0_0_66", "10.0.0.66", "LocalWorkload", true),
			},
		},
		// IPv6 BIRD runs on an IPv4-only node too, with no sessions.
		nil,
	)}

	expected := `
# HELP calico_bgp_bird_query_success Whether querying BIRD for its BGP sessions succeeded (1) or not (0).
# TYPE calico_bgp_bird_query_success gauge
calico_bgp_bird_query_success{ip_version="4"} 1
calico_bgp_bird_query_success{ip_version="6"} 1
# HELP calico_bgp_peer_up Whether the BGP session with a peer is established (1) or not (0).
# TYPE calico_bgp_peer_up gauge
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2"} 1
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.66",peer_type="LocalWorkload",session="Local_Workload_10_0_0_66"} 1
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.7",peer_type="GlobalPeer",session="Global_10_0_0_7"} 0
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.9",peer_type="NodePeer",session="Node_10_0_0_9"} 0
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.9",peer_type="NodePeer",session="Node_10_0_0_9_port_1790"} 1
`
	require.NoError(t, testutil.CollectAndCompare(c, strings.NewReader(expected), "calico_bgp_bird_query_success", "calico_bgp_peer_up"))
}

func TestCollectorReportsStateAndRoutes(t *testing.T) {
	established := session("Mesh_10_0_0_2", "10.0.0.2", "NodeMesh", true)
	established.Routes = &populator.BGPRoutes{Imported: 12, Exported: 34, Preferred: 10}
	// BIRD reports no route counts for a session that is down.
	active := session("Mesh_fd00__3", "fd00::3", "NodeMesh", false)
	active.State = apiv3.BGPSessionStateActive
	c := &collector{readSessions: fakeSessions(map[populator.IPFamily][]populator.BGPSession{
		populator.IPFamilyV4: {established},
		populator.IPFamilyV6: {active},
	}, nil)}

	expected := `
# HELP calico_bgp_peer_routes Number of routes of the BGP session with a peer, by whether they were imported, exported or preferred.
# TYPE calico_bgp_peer_routes gauge
calico_bgp_peer_routes{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",route_type="exported",session="Mesh_10_0_0_2"} 34
calico_bgp_peer_routes{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",route_type="imported",session="Mesh_10_0_0_2"} 12
calico_bgp_peer_routes{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",route_type="preferred",session="Mesh_10_0_0_2"} 10
# HELP calico_bgp_peer_state Whether the BGP session with a peer is in the given BGP state (1) or not (0).
# TYPE calico_bgp_peer_state gauge
calico_bgp_peer_state{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2",state="Active"} 0
calico_bgp_peer_state{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2",state="Close"} 0
calico_bgp_peer_state{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2",state="Connect"} 0
calico_bgp_peer_state{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2",state="Established"} 1
calico_bgp_peer_state{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2",state="Idle"} 0
calico_bgp_peer_state{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2",state="OpenConfirm"} 0
calico_bgp_peer_state{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2",state="OpenSent"} 0
calico_bgp_peer_state{ip_version="6",peer_ip="fd00::3",peer_type="NodeMesh",session="Mesh_fd00__3",state="Active"} 1
calico_bgp_peer_state{ip_version="6",peer_ip="fd00::3",peer_type="NodeMesh",session="Mesh_fd00__3",state="Close"} 0
calico_bgp_peer_state{ip_version="6",peer_ip="fd00::3",peer_type="NodeMesh",session="Mesh_fd00__3",state="Connect"} 0
calico_bgp_peer_state{ip_version="6",peer_ip="fd00::3",peer_type="NodeMesh",session="Mesh_fd00__3",state="Established"} 0
calico_bgp_peer_state{ip_version="6",peer_ip="fd00::3",peer_type="NodeMesh",session="Mesh_fd00__3",state="Idle"} 0
calico_bgp_peer_state{ip_version="6",peer_ip="fd00::3",peer_type="NodeMesh",session="Mesh_fd00__3",state="OpenConfirm"} 0
calico_bgp_peer_state{ip_version="6",peer_ip="fd00::3",peer_type="NodeMesh",session="Mesh_fd00__3",state="OpenSent"} 0
`
	require.NoError(t, testutil.CollectAndCompare(c, strings.NewReader(expected), "calico_bgp_peer_routes", "calico_bgp_peer_state"))
}

func TestCollectorReportsBIRDQueryFailurePerFamily(t *testing.T) {
	missing := socketErr(fs.ErrNotExist, fs.ErrNotExist)
	v4Session := session("Mesh_10_0_0_2", "10.0.0.2", "NodeMesh", true)
	v6Session := session("Mesh_fd00__2", "fd00::2", "NodeMesh", true)
	for _, tc := range []struct {
		name     string
		errs     map[populator.IPFamily]error
		expected string
	}{
		{"read error", map[populator.IPFamily]error{populator.IPFamilyV4: errors.New("read timeout")}, `
calico_bgp_bird_query_success{ip_version="4"} 0
calico_bgp_bird_query_success{ip_version="6"} 1
calico_bgp_peer_up{ip_version="6",peer_ip="fd00::2",peer_type="NodeMesh",session="Mesh_fd00__2"} 1
`},
		// The socket left behind by a BIRD that crashed.
		{"connection refused", map[populator.IPFamily]error{populator.IPFamilyV6: socketErr(syscall.ECONNREFUSED, fs.ErrNotExist)}, `
calico_bgp_bird_query_success{ip_version="4"} 1
calico_bgp_bird_query_success{ip_version="6"} 0
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2"} 1
`},
		{"permission denied", map[populator.IPFamily]error{populator.IPFamilyV4: socketErr(fs.ErrPermission, fs.ErrNotExist)}, `
calico_bgp_bird_query_success{ip_version="4"} 0
calico_bgp_bird_query_success{ip_version="6"} 1
calico_bgp_peer_up{ip_version="6",peer_ip="fd00::2",peer_type="NodeMesh",session="Mesh_fd00__2"} 1
`},
		{"both missing", map[populator.IPFamily]error{populator.IPFamilyV4: missing, populator.IPFamilyV6: missing}, `
calico_bgp_bird_query_success{ip_version="4"} 0
calico_bgp_bird_query_success{ip_version="6"} 0
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &collector{readSessions: fakeSessions(map[populator.IPFamily][]populator.BGPSession{
				populator.IPFamilyV4: {v4Session},
				populator.IPFamilyV6: {v6Session},
			}, tc.errs)}
			reg := prometheus.NewPedanticRegistry()
			reg.MustRegister(c)
			expected := `
# HELP calico_bgp_bird_query_success Whether querying BIRD for its BGP sessions succeeded (1) or not (0).
# TYPE calico_bgp_bird_query_success gauge
# HELP calico_bgp_peer_up Whether the BGP session with a peer is established (1) or not (0).
# TYPE calico_bgp_peer_up gauge
` + tc.expected
			require.NoError(t, testutil.GatherAndCompare(reg, strings.NewReader(expected), "calico_bgp_bird_query_success", "calico_bgp_peer_up"))
		})
	}
}

func TestDesiredPort(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec *apiv3.BGPConfigurationSpec
		want int
	}{
		{"no BGPConfiguration", nil, 0},
		{"unset", &apiv3.BGPConfigurationSpec{}, 0},
		{"disabled with port", &apiv3.BGPConfigurationSpec{PrometheusMetricsEnabled: ptr.To(false), PrometheusMetricsPort: ptr.To(1234)}, 0},
		{"enabled, default port", &apiv3.BGPConfigurationSpec{PrometheusMetricsEnabled: ptr.To(true)}, DefaultPort},
		{"enabled, custom port", &apiv3.BGPConfigurationSpec{PrometheusMetricsEnabled: ptr.To(true), PrometheusMetricsPort: ptr.To(1234)}, 1234},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg *apiv3.BGPConfiguration
			if tc.spec != nil {
				cfg = &apiv3.BGPConfiguration{Spec: *tc.spec}
			}
			assert.Equal(t, tc.want, desiredPort(cfg))
		})
	}
}

func TestServerFollowsConfig(t *testing.T) {
	s := newServer(fakeSessions(map[populator.IPFamily][]populator.BGPSession{
		populator.IPFamilyV4: {session("Mesh_10_0_0_2", "10.0.0.2", "NodeMesh", true)},
	}, nil))
	t.Cleanup(s.Stop)
	port1, port2 := freePort(t), freePort(t)

	s.OnConfigUpdate(metricsConfig(true, port1), bgpPort)
	body := eventuallyScrape(t, port1)
	assert.Contains(t, body, `calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2"} 1`)

	s.OnConfigUpdate(metricsConfig(true, port2), bgpPort)
	eventuallyScrape(t, port2)
	assertNotListening(t, port1)

	s.OnConfigUpdate(metricsConfig(false, port2), bgpPort)
	assertNotListening(t, port2)

	s.OnConfigUpdate(metricsConfig(true, port1), bgpPort)
	eventuallyScrape(t, port1)

	// Deleting the default BGPConfiguration disables the server.
	s.OnConfigUpdate(nil, bgpPort)
	assertNotListening(t, port1)
}

func TestServerLeavesBGPListenPortToBGP(t *testing.T) {
	s := newServer(fakeSessions(nil, nil))
	t.Cleanup(s.Stop)
	port := freePort(t)

	s.OnConfigUpdate(metricsConfig(true, port), port)
	assertNotListening(t, port)

	s.OnConfigUpdate(metricsConfig(true, port), bgpPort)
	eventuallyScrape(t, port)

	// BGP moving onto the metrics port, e.g. through a per-node BGPConfiguration, stops the server.
	s.OnConfigUpdate(metricsConfig(true, port), port)
	assertNotListening(t, port)
}

func TestServerDoesNotRestartAfterStop(t *testing.T) {
	s := newServer(fakeSessions(nil, nil))
	port := freePort(t)

	s.Stop()
	s.OnConfigUpdate(metricsConfig(true, port), bgpPort)
	assertNotListening(t, port)
}

func TestServerRetriesWhilePortIsTaken(t *testing.T) {
	defer func(orig time.Duration) { listenRetryInterval = orig }(listenRetryInterval)
	listenRetryInterval = 50 * time.Millisecond

	lis, err := net.Listen("tcp", ":0")
	require.NoError(t, err)
	port := lis.Addr().(*net.TCPAddr).Port

	s := newServer(fakeSessions(nil, nil))
	t.Cleanup(s.Stop)
	s.OnConfigUpdate(metricsConfig(true, port), bgpPort)

	// Give the server time to fail to listen before freeing the port.
	time.Sleep(3 * listenRetryInterval)
	require.NoError(t, lis.Close())
	eventuallyScrape(t, port)
}

func metricsConfig(enabled bool, port int) *apiv3.BGPConfiguration {
	return &apiv3.BGPConfiguration{Spec: apiv3.BGPConfigurationSpec{
		PrometheusMetricsEnabled: ptr.To(enabled),
		PrometheusMetricsPort:    ptr.To(port),
	}}
}

func freePort(t *testing.T) int {
	t.Helper()
	lis, err := net.Listen("tcp", ":0")
	require.NoError(t, err)
	defer func() { _ = lis.Close() }()
	return lis.Addr().(*net.TCPAddr).Port
}

func eventuallyScrape(t *testing.T, port int) string {
	t.Helper()
	var body string
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", port))
		if !assert.NoError(c, err) {
			return
		}
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(c, http.StatusOK, resp.StatusCode)
		b, err := io.ReadAll(resp.Body)
		assert.NoError(c, err)
		body = string(b)
	}, 5*time.Second, 50*time.Millisecond)
	return body
}

// assertNotListening checks synchronously: OnConfigUpdate only returns once the old
// server has stopped.
func assertNotListening(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err == nil {
		_ = conn.Close()
	}
	assert.Error(t, err, "expected nothing listening on port %d", port)
}

func TestServerLimitsConcurrentScrapes(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	s := newServer(func(populator.IPFamily) ([]populator.BGPSession, error) {
		started <- struct{}{}
		<-release
		return nil, nil
	})

	scrape := func() int {
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Code
	}
	codes := make(chan int, maxScrapesInFlight)
	for range maxScrapesInFlight {
		go func() { codes <- scrape() }()
		<-started
	}

	overLimit := make(chan int, 1)
	go func() { overLimit <- scrape() }()
	select {
	case code := <-overLimit:
		assert.Equal(t, http.StatusServiceUnavailable, code)
	case <-started:
		t.Fatal("a scrape beyond the limit queried BIRD")
	case <-time.After(5 * time.Second):
		t.Fatal("a scrape beyond the limit was not rejected")
	}

	close(release)
	for range maxScrapesInFlight {
		<-started // The IPv6 query of each in-flight scrape.
	}
	for range maxScrapesInFlight {
		assert.Equal(t, http.StatusOK, <-codes)
	}
}

func TestServerTimesOutClientsThatStopReading(t *testing.T) {
	defer func(orig time.Duration) { writeTimeout = orig }(writeTimeout)
	writeTimeout = 200 * time.Millisecond

	s := newServer(fakeSessions(nil, nil))
	// Writes until the client's buffers fill, as a large scrape would to a client not reading it.
	writeErr := make(chan error, 1)
	s.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 64*1024)
		for {
			if _, err := w.Write(chunk); err != nil {
				writeErr <- err
				return
			}
		}
	})
	t.Cleanup(s.Stop)
	port := freePort(t)
	s.OnConfigUpdate(metricsConfig(true, port), bgpPort)

	conn := eventuallyDial(t, port)
	_, err := fmt.Fprintf(conn, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
	require.NoError(t, err)

	select {
	case err := <-writeErr:
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(10 * time.Second):
		t.Fatal("the response to a client that stopped reading never timed out")
	}
}

func TestServerTimesOutClientsThatNeverSendTheirRequestBody(t *testing.T) {
	defer func(orig time.Duration) { readTimeout = orig }(readTimeout)
	readTimeout = 200 * time.Millisecond

	// Enough sessions for the response to outgrow net/http's 2KiB response buffer, so the
	// server drains the request body while the scrape still holds its slot.
	var sessions []populator.BGPSession
	for i := range 50 {
		sessions = append(sessions, session(fmt.Sprintf("Mesh_10_0_0_%d", i), fmt.Sprintf("10.0.0.%d", i), "NodeMesh", true))
	}
	scraping := make(chan struct{}, maxScrapesInFlight)
	s := newServer(func(ipv populator.IPFamily) ([]populator.BGPSession, error) {
		if ipv != populator.IPFamilyV4 {
			return nil, nil
		}
		select {
		case scraping <- struct{}{}:
		default:
		}
		return sessions, nil
	})
	t.Cleanup(s.Stop)
	port := freePort(t)
	s.OnConfigUpdate(metricsConfig(true, port), bgpPort)

	for range maxScrapesInFlight {
		conn := eventuallyDial(t, port)
		_, err := fmt.Fprintf(conn, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n")
		require.NoError(t, err)
	}
	for range maxScrapesInFlight {
		<-scraping
	}

	eventuallyScrape(t, port)
}

func eventuallyDial(t *testing.T, port int) net.Conn {
	t.Helper()
	var conn net.Conn
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var err error
		conn, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		assert.NoError(c, err)
	}, 5*time.Second, 50*time.Millisecond)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}
