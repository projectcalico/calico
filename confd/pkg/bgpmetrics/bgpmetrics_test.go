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
	return populator.BGPSession{Name: name, PeerIP: ip, PeerType: peerType, Established: established}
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
		map[populator.IPFamily]error{
			// No BIRD for IPv6 on this node.
			populator.IPFamilyV6: socketErr(fs.ErrNotExist, fs.ErrNotExist),
		},
	)}

	expected := `
# HELP calico_bgp_peer_up Whether the BGP session with a peer is established (1) or not (0).
# TYPE calico_bgp_peer_up gauge
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.2",peer_type="NodeMesh",session="Mesh_10_0_0_2"} 1
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.66",peer_type="LocalWorkload",session="Local_Workload_10_0_0_66"} 1
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.7",peer_type="GlobalPeer",session="Global_10_0_0_7"} 0
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.9",peer_type="NodePeer",session="Node_10_0_0_9"} 0
calico_bgp_peer_up{ip_version="4",peer_ip="10.0.0.9",peer_type="NodePeer",session="Node_10_0_0_9_port_1790"} 1
`
	require.NoError(t, testutil.CollectAndCompare(c, strings.NewReader(expected)))
}

func TestCollectorFailsScrapeOnBIRDError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"read error", errors.New("read timeout")},
		// The socket left behind by a BIRD that crashed.
		{"connection refused", socketErr(syscall.ECONNREFUSED, fs.ErrNotExist)},
		{"permission denied", socketErr(fs.ErrPermission, fs.ErrNotExist)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &collector{readSessions: fakeSessions(nil, map[populator.IPFamily]error{populator.IPFamilyV4: tc.err})}
			reg := prometheus.NewPedanticRegistry()
			reg.MustRegister(c)
			_, err := reg.Gather()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err.Error())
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
