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

package intdataplane

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mdlayher/arp"
	"github.com/mdlayher/ethernet"
	"github.com/mdlayher/ndp"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/projectcalico/calico/felix/netlinkshim/mocknetlink"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

const (
	// testReadTimeout is the per-read deadline used by unit-test managers: small so
	// a listener that loops on a read timeout (and teardown) is near-instant rather
	// than waiting the production readDeadlineInterval.
	testReadTimeout = 10 * time.Millisecond

	// testAnnounceInterval merely enables periodic re-announcement (any value > 0
	// does). The re-announcement tests inject a mockTicker and fire ticks by
	// hand, so the actual duration is never waited on — keeping the tests
	// deterministic rather than racing a real wall-clock interval.
	testAnnounceInterval = 40 * time.Millisecond
)

// mockTicker is a tickerShim whose ticks the test fires by hand via tick(), so
// the periodic re-announce loop runs deterministically instead of racing a real
// wall-clock interval.
type mockTicker struct {
	c chan time.Time
}

func newMockTicker() *mockTicker {
	return &mockTicker{c: make(chan time.Time, 1)}
}

func (t *mockTicker) Chan() <-chan time.Time { return t.c }
func (t *mockTicker) Stop()                  {}

// tick fires a single re-announce tick. Tests gate successive ticks behind an
// Eventually on the resulting writes, so the buffered channel never blocks.
func (t *mockTicker) tick() { t.c <- time.Time{} }

func newMockNetlinkForProxyNeigh() *mocknetlink.MockNetlinkDataplane {
	dp := mocknetlink.New()
	// ifindex 1 is reserved for "lo" by the shared mock, so number our
	// interfaces from 2 upwards.
	dp.AddIface(2, "eth0", true, true)
	dp.AddIface(3, "eth1", true, true)
	// Mark the handle "open" so the NetlinkOpen assertions in LinkByName /
	// AddrList pass (the manager is handed an already-opened handle).
	dp.NetlinkOpen = true
	return dp
}

// setIfaceAddr sets (replacing any existing) the addresses that AddrList reports
// for the named interface on the mock netlink dataplane.
func setIfaceAddr(nl *mocknetlink.MockNetlinkDataplane, name string, cidrs ...string) {
	var addrs []netlink.Addr
	for _, cidr := range cidrs {
		ip, ipnet, _ := net.ParseCIDR(cidr)
		if ip != nil {
			ipnet.IP = ip
		}
		addrs = append(addrs, netlink.Addr{IPNet: ipnet})
	}
	nl.NameToLink[name].Addrs = addrs
}

// readTimeoutError mimics the net.Error a real arp/ndp socket returns when its
// read deadline expires, so the mock listeners exercise the same
// timeout-then-recheck-context loop as production rather than blocking forever.
type readTimeoutError struct{}

func (readTimeoutError) Error() string   { return "read timeout" }
func (readTimeoutError) Timeout() bool   { return true }
func (readTimeoutError) Temporary() bool { return true }

// deadlineCh returns a channel that fires at deadline, or nil (blocks forever)
// when the deadline is unset — mirroring a socket with no read deadline set.
func deadlineCh(deadline time.Time) <-chan time.Time {
	if deadline.IsZero() {
		return nil
	}
	return time.After(time.Until(deadline))
}

// --- Mock ARP client ---

type mockARPClient struct {
	mu           sync.Mutex
	reads        chan *arp.Packet
	readErr      chan error
	writes       []arpWrite
	hwAddr       net.HardwareAddr
	readDeadline time.Time
	// deadlineChanged is closed (and replaced) whenever SetReadDeadline is
	// called, so a blocked Read re-evaluates against the new deadline — as a
	// real socket does when SetReadDeadline is called concurrently with Read.
	deadlineChanged chan struct{}
}

type arpWrite struct {
	packet *arp.Packet
	dest   net.HardwareAddr
}

func newMockARPClient(hwAddr net.HardwareAddr) *mockARPClient {
	return &mockARPClient{
		reads:           make(chan *arp.Packet, 10),
		readErr:         make(chan error, 1),
		hwAddr:          hwAddr,
		deadlineChanged: make(chan struct{}),
	}
}

func (c *mockARPClient) Read() (*arp.Packet, *ethernet.Frame, error) {
	for {
		c.mu.Lock()
		deadline, changed := c.readDeadline, c.deadlineChanged
		c.mu.Unlock()
		select {
		case err := <-c.readErr:
			return nil, nil, err
		case pkt, ok := <-c.reads:
			if !ok {
				return nil, nil, fmt.Errorf("closed")
			}
			return pkt, nil, nil
		case <-deadlineCh(deadline):
			return nil, nil, readTimeoutError{}
		case <-changed:
			// Deadline was updated (e.g. a wake); re-evaluate it.
		}
	}
}

func (c *mockARPClient) Reply(req *arp.Packet, hwAddr net.HardwareAddr, ip netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	pkt, _ := arp.NewPacket(arp.OperationReply, hwAddr, ip, req.SenderHardwareAddr, req.SenderIP)
	c.writes = append(c.writes, arpWrite{packet: pkt, dest: req.SenderHardwareAddr})
	return nil
}

func (c *mockARPClient) WriteTo(p *arp.Packet, addr net.HardwareAddr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, arpWrite{packet: p, dest: addr})
	return nil
}

func (c *mockARPClient) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	// Wake any in-flight Read so it re-evaluates against the new deadline.
	close(c.deadlineChanged)
	c.deadlineChanged = make(chan struct{})
	return nil
}

func (c *mockARPClient) Close() error {
	close(c.reads)
	return nil
}

func (c *mockARPClient) getWrites() []arpWrite {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]arpWrite, len(c.writes))
	copy(result, c.writes)
	return result
}

func (c *mockARPClient) resetWrites() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = nil
}

// --- Mock NDP conn ---

type mockNDPConn struct {
	mu           sync.Mutex
	reads        chan ndpRead
	writes       []ndpWrite
	joinedGroups []netip.Addr
	leftGroups   []netip.Addr
	readDeadline time.Time
	// deadlineChanged is closed (and replaced) whenever SetReadDeadline is
	// called, so a blocked ReadFrom re-evaluates against the new deadline — as
	// a real socket does when SetReadDeadline races a read.
	deadlineChanged chan struct{}
}

type ndpWrite struct {
	msg ndp.Message
	dst netip.Addr
}

// ndpRead is an incoming NDP message plus the source address it arrived from,
// so tests can drive both unicast solicitations and :: DAD probes.
type ndpRead struct {
	msg ndp.Message
	src netip.Addr
}

func newMockNDPConn() *mockNDPConn {
	return &mockNDPConn{
		reads:           make(chan ndpRead, 10),
		deadlineChanged: make(chan struct{}),
	}
}

func (c *mockNDPConn) ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error) {
	for {
		c.mu.Lock()
		deadline, changed := c.readDeadline, c.deadlineChanged
		c.mu.Unlock()
		select {
		case r, ok := <-c.reads:
			if !ok {
				return nil, nil, netip.Addr{}, fmt.Errorf("closed")
			}
			return r.msg, nil, r.src, nil
		case <-deadlineCh(deadline):
			return nil, nil, netip.Addr{}, readTimeoutError{}
		case <-changed:
			// Deadline was updated (e.g. a wake); re-evaluate it.
		}
	}
}

func (c *mockNDPConn) WriteTo(m ndp.Message, cm *ipv6.ControlMessage, dst netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, ndpWrite{msg: m, dst: dst})
	return nil
}

func (c *mockNDPConn) JoinGroup(group netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.joinedGroups = append(c.joinedGroups, group)
	return nil
}

func (c *mockNDPConn) LeaveGroup(group netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.leftGroups = append(c.leftGroups, group)
	return nil
}

func (c *mockNDPConn) getJoinedGroups() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]netip.Addr, len(c.joinedGroups))
	copy(out, c.joinedGroups)
	return out
}

func (c *mockNDPConn) getLeftGroups() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]netip.Addr, len(c.leftGroups))
	copy(out, c.leftGroups)
	return out
}

func (c *mockNDPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	// Wake any in-flight ReadFrom so it re-evaluates against the new deadline.
	close(c.deadlineChanged)
	c.deadlineChanged = make(chan struct{})
	return nil
}

func (c *mockNDPConn) Close() error {
	close(c.reads)
	return nil
}

func (c *mockNDPConn) getWrites() []ndpWrite {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]ndpWrite, len(c.writes))
	copy(result, c.writes)
	return result
}

func (c *mockNDPConn) resetWrites() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = nil
}

// --- Test helpers ---

func newTestProxyNeighManager(nl *mocknetlink.MockNetlinkDataplane, arpClients map[string]*mockARPClient) *proxyNeighManager {
	return newTestProxyNeighManagerWithHostname(nl, arpClients, "test-node")
}

func newTestProxyNeighManagerWithHostname(nl *mocknetlink.MockNetlinkDataplane, arpClients map[string]*mockARPClient, hostname string) *proxyNeighManager {
	config := Config{
		Hostname: hostname,
		RulesConfig: rules.Config{
			WorkloadIfacePrefixes: []string{"cali"},
		},
	}
	af := func(ifaceName string) (arpClient, net.HardwareAddr, error) {
		if c, ok := arpClients[ifaceName]; ok {
			return c, c.hwAddr, nil
		}
		return nil, nil, fmt.Errorf("no mock for %s", ifaceName)
	}
	mgr := newProxyNeighManagerWithShims(config, 4, nl, af, nil, testReadTimeout, 0)
	// Register a default no-encap pool covering the test subnet.
	sendNoEncapPool(mgr, "default-test-pool", "10.0.0.0/8")
	return mgr
}

// ndpTestHWAddr is the MAC the test NDP listener answers with.
var ndpTestHWAddr = net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x06}

// ndpTestLinkLocal is the link-local address test NDP listeners are bound to.
const ndpTestLinkLocal = "fe80::1"

func newTestProxyNDPManager(nl *mocknetlink.MockNetlinkDataplane, ndpConns map[string]*mockNDPConn) *proxyNeighManager {
	config := Config{
		RulesConfig: rules.Config{
			WorkloadIfacePrefixes: []string{"cali"},
		},
	}
	nf := func(ifaceName string) (ndpConn, net.HardwareAddr, netip.Addr, error) {
		if c, ok := ndpConns[ifaceName]; ok {
			return c, ndpTestHWAddr, netip.MustParseAddr(ndpTestLinkLocal + "%" + ifaceName), nil
		}
		return nil, nil, netip.Addr{}, fmt.Errorf("no mock for %s", ifaceName)
	}
	mgr := newProxyNeighManagerWithShims(config, 6, nl, nil, nf, testReadTimeout, 0)
	sendNoEncapPool(mgr, "default-test-pool-v6", "fd00::/8")
	return mgr
}

func sendNoEncapPool(mgr *proxyNeighManager, poolID, cidr string) {
	mgr.OnUpdate(&proto.IPAMPoolUpdate{
		Id: poolID,
		Pool: &proto.IPAMPool{
			Cidr:      cidr,
			IpipMode:  "Never",
			VxlanMode: "Never",
		},
	})
}

func sendIfaceAddrsUpdate(mgr *proxyNeighManager, name string, addrs ...string) {
	mgr.OnUpdate(&ifaceAddrsUpdate{
		Name:  name,
		Addrs: set.FromArray(addrs),
	})
}

func sendHostMetadata(mgr *proxyNeighManager, hostname, ipv4Addr string, ifaceCIDRs ...string) {
	mgr.OnUpdate(&proto.HostMetadataUpdate{
		Hostname:       hostname,
		Ipv4Addr:       ipv4Addr,
		InterfaceCidrs: ifaceCIDRs,
	})
}

func proxyNeighWepUpdate(orchID, wlID, epID string, ipv4Nets ...string) *proto.WorkloadEndpointUpdate {
	return &proto.WorkloadEndpointUpdate{
		Id: &proto.WorkloadEndpointID{
			OrchestratorId: orchID,
			WorkloadId:     wlID,
			EndpointId:     epID,
		},
		Endpoint: &proto.WorkloadEndpoint{
			Ipv4Nets: ipv4Nets,
		},
	}
}

func proxyNeighWepRemove(orchID, wlID, epID string) *proto.WorkloadEndpointRemove {
	return &proto.WorkloadEndpointRemove{
		Id: &proto.WorkloadEndpointID{
			OrchestratorId: orchID,
			WorkloadId:     wlID,
			EndpointId:     epID,
		},
	}
}

func wepUpdateV6(orchID, wlID, epID string, ipv6Nets ...string) *proto.WorkloadEndpointUpdate {
	return &proto.WorkloadEndpointUpdate{
		Id: &proto.WorkloadEndpointID{
			OrchestratorId: orchID,
			WorkloadId:     wlID,
			EndpointId:     epID,
		},
		Endpoint: &proto.WorkloadEndpoint{
			Ipv6Nets: ipv6Nets,
		},
	}
}

func svcUpdate(name, namespace, svcType string, ingressIPs ...string) *proto.ServiceUpdate {
	return &proto.ServiceUpdate{
		Name:                   name,
		Namespace:              namespace,
		Type:                   svcType,
		LoadbalancerIngressIps: ingressIPs,
	}
}

// getDesiredIPs returns the desired IP set for an interface from the manager's listener.
func getDesiredIPs(mgr *proxyNeighManager, ifaceName string) set.Set[string] {
	l, ok := mgr.listeners[ifaceName]
	if !ok {
		return nil
	}
	d := l.desired.Load()
	if d == nil {
		return nil
	}
	return *d
}

// injectARPRequest pushes an ARP "who-has targetIP" request (from senderHW /
// senderIP) onto the client's read channel, simulating a request arriving on
// the wire.
func (c *mockARPClient) injectARPRequest(senderHW net.HardwareAddr, senderIP, targetIP string) {
	pkt, err := arp.NewPacket(arp.OperationRequest, senderHW, netip.MustParseAddr(senderIP),
		make(net.HardwareAddr, 6), netip.MustParseAddr(targetIP))
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	c.reads <- pkt
}

// injectNS pushes an IPv6 Neighbor Solicitation for targetIP, arriving from src,
// onto the conn's read channel.
func (c *mockNDPConn) injectNS(src, targetIP string) {
	c.reads <- ndpRead{
		msg: &ndp.NeighborSolicitation{TargetAddress: netip.MustParseAddr(targetIP)},
		src: netip.MustParseAddr(src),
	}
}

// --- Tests ---

var _ = Describe("Proxy neighbor manager (IPv4)", func() {
	var (
		mgr        *proxyNeighManager
		nl         *mocknetlink.MockNetlinkDataplane
		arpClients map[string]*mockARPClient
	)

	BeforeEach(func() {
		nl = newMockNetlinkForProxyNeigh()
		arpClients = map[string]*mockARPClient{
			"eth0": newMockARPClient(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}),
			"eth1": newMockARPClient(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}),
		}
		mgr = newTestProxyNeighManager(nl, arpClients)
	})

	AfterEach(func() {
		mgr.Stop()
	})

	Describe("basic enable", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should have 10.0.0.50 in desired set for eth0", func() {
			desired := getDesiredIPs(mgr, "eth0")
			Expect(desired.Contains("10.0.0.50")).To(BeTrue())
		})

		It("should start a listener on eth0", func() {
			Expect(mgr.listeners).To(HaveKey("eth0"))
		})

		It("should send a correct gratuitous ARP for the new IP", func() {
			Eventually(func() int {
				return len(arpClients["eth0"].getWrites())
			}).Should(Equal(1))
			garp := arpClients["eth0"].getWrites()[0]
			Expect(garp.packet.Operation).To(Equal(arp.OperationRequest))
			Expect(garp.packet.SenderHardwareAddr).To(Equal(arpClients["eth0"].hwAddr))
			Expect(garp.packet.SenderIP.String()).To(Equal("10.0.0.50"))
			Expect(garp.packet.TargetIP.String()).To(Equal("10.0.0.50"))
			Expect(garp.dest).To(Equal(ethernet.Broadcast))
		})
	})

	Describe("workload removed", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(getDesiredIPs(mgr, "eth0").Contains("10.0.0.50")).To(BeTrue())

			mgr.OnUpdate(proxyNeighWepRemove("k8s", "default/pod1", "eth0"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should remove the IP from the desired set", func() {
			// No interfaces should have any desired IPs, listener should be stopped.
			Expect(mgr.listeners).To(BeEmpty())
		})
	})

	Describe("multiple pods same interface", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod2", "eth0", "10.0.0.51/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should have both IPs in the desired set", func() {
			desired := getDesiredIPs(mgr, "eth0")
			Expect(desired.Contains("10.0.0.50")).To(BeTrue())
			Expect(desired.Contains("10.0.0.51")).To(BeTrue())
		})
	})

	Describe("no match - pod outside any host subnet", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "192.168.1.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should not start any listeners", func() {
			Expect(mgr.listeners).To(BeEmpty())
		})
	})

	Describe("workload interface filtered", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "cali12345", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should not track cali interfaces", func() {
			Expect(mgr.hostIfaceToCIDRs).ToNot(HaveKey("cali12345"))
		})
	})

	Describe("GARP not sent for existing IPs on second reconciliation", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())

			// Wait for the initial GARP (the announce is asynchronous on the
			// listener goroutine), then reset writes and trigger another
			// reconciliation.
			Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			arpClients["eth0"].resetWrites()
			mgr.dirty = true
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should not send GARP again", func() {
			Consistently(func() int {
				return len(arpClients["eth0"].getWrites())
			}).Should(Equal(0))
		})
	})

	Describe("interface removed", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(mgr.listeners).To(HaveKey("eth0"))

			// Interface removed.
			mgr.OnUpdate(&ifaceAddrsUpdate{Name: "eth0", Addrs: nil})
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should stop the listener", func() {
			Expect(mgr.listeners).ToNot(HaveKey("eth0"))
		})
	})

	Describe("encapsulated pool filtered", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			// Remove the default no-encap pool and add a VXLAN pool.
			mgr.OnUpdate(&proto.IPAMPoolRemove{Id: "default-test-pool"})
			mgr.OnUpdate(&proto.IPAMPoolUpdate{
				Id: "vxlan-pool",
				Pool: &proto.IPAMPool{
					Cidr:      "10.0.0.0/8",
					VxlanMode: "Always",
				},
			})
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should not respond for IPs in encapsulated pools", func() {
			Expect(mgr.listeners).To(BeEmpty())
		})
	})

	Describe("multiple interfaces", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			setIfaceAddr(nl, "eth1", "10.1.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			sendIfaceAddrsUpdate(mgr, "eth1", "10.1.0.1")
			// One pod in each host interface's subnet.
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod-a", "eth0", "10.0.0.50/32"))
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod-b", "eth0", "10.1.0.50/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("starts a listener on each interface", func() {
			Expect(mgr.listeners).To(HaveKey("eth0"))
			Expect(mgr.listeners).To(HaveKey("eth1"))
		})

		It("assigns each pod IP only to the interface whose subnet contains it", func() {
			Expect(getDesiredIPs(mgr, "eth0").Contains("10.0.0.50")).To(BeTrue())
			Expect(getDesiredIPs(mgr, "eth0").Contains("10.1.0.50")).To(BeFalse())
			Expect(getDesiredIPs(mgr, "eth1").Contains("10.1.0.50")).To(BeTrue())
			Expect(getDesiredIPs(mgr, "eth1").Contains("10.0.0.50")).To(BeFalse())
		})

		It("answers ARP on each interface using that interface's own MAC", func() {
			requesterHW := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x99}
			// Wait for the initial GARP on each interface (announce is
			// asynchronous on the listener goroutine), then reset so we observe
			// only the replies.
			Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			Eventually(func() int { return len(arpClients["eth1"].getWrites()) }).Should(Equal(1))
			arpClients["eth0"].resetWrites()
			arpClients["eth1"].resetWrites()

			arpClients["eth0"].injectARPRequest(requesterHW, "10.0.0.200", "10.0.0.50")
			arpClients["eth1"].injectARPRequest(requesterHW, "10.1.0.200", "10.1.0.50")

			Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			Eventually(func() int { return len(arpClients["eth1"].getWrites()) }).Should(Equal(1))

			eth0Reply := arpClients["eth0"].getWrites()[0]
			Expect(eth0Reply.packet.SenderHardwareAddr).To(Equal(arpClients["eth0"].hwAddr))
			Expect(eth0Reply.packet.SenderIP.String()).To(Equal("10.0.0.50"))

			eth1Reply := arpClients["eth1"].getWrites()[0]
			Expect(eth1Reply.packet.SenderHardwareAddr).To(Equal(arpClients["eth1"].hwAddr))
			Expect(eth1Reply.packet.SenderIP.String()).To(Equal("10.1.0.50"))
		})
	})

	Describe("answering ARP requests", func() {
		const ownedIP = "10.0.0.50"
		requesterHW := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x99}

		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", ownedIP+"/32"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(getDesiredIPs(mgr, "eth0").Contains(ownedIP)).To(BeTrue())
			// Drop the gratuitous ARP sent on enable so we only observe replies.
			// Wait for it first, since the announce is asynchronous on the
			// listener goroutine.
			Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			arpClients["eth0"].resetWrites()
		})

		It("replies to a request for an owned IP with the correct packet", func() {
			arpClients["eth0"].injectARPRequest(requesterHW, "10.0.0.200", ownedIP)

			Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			reply := arpClients["eth0"].getWrites()[0]
			Expect(reply.packet.Operation).To(Equal(arp.OperationReply))
			Expect(reply.packet.SenderHardwareAddr).To(Equal(arpClients["eth0"].hwAddr))
			Expect(reply.packet.SenderIP.String()).To(Equal(ownedIP))
			Expect(reply.packet.TargetHardwareAddr).To(Equal(requesterHW))
			Expect(reply.packet.TargetIP.String()).To(Equal("10.0.0.200"))
			Expect(reply.dest).To(Equal(requesterHW))
		})

		It("ignores a request for an IP it does not own", func() {
			// Send an un-owned request, then an owned one. The listener processes
			// them in order, so seeing exactly one reply — for the owned IP —
			// proves the un-owned request was read and ignored.
			arpClients["eth0"].injectARPRequest(requesterHW, "10.0.0.200", "10.0.0.99")
			arpClients["eth0"].injectARPRequest(requesterHW, "10.0.0.200", ownedIP)

			Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			Consistently(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			Expect(arpClients["eth0"].getWrites()[0].packet.SenderIP.String()).To(Equal(ownedIP))
		})

		It("ignores its own gratuitous ARP (sender MAC is the device's own)", func() {
			arpClients["eth0"].injectARPRequest(arpClients["eth0"].hwAddr, ownedIP, ownedIP)
			arpClients["eth0"].injectARPRequest(requesterHW, "10.0.0.200", ownedIP)

			Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			Consistently(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
			Expect(arpClients["eth0"].getWrites()[0].packet.TargetHardwareAddr).To(Equal(requesterHW))
		})
	})
})

var _ = Describe("Proxy neighbor manager - LoadBalancer IPs", func() {
	It("is claimed by exactly one node, which answers and GARPs for it", func() {
		const vip = "10.0.0.100"
		answering := 0
		for _, host := range []string{"node-a", "node-b", "node-c"} {
			nl := newMockNetlinkForProxyNeigh()
			arpClients := map[string]*mockARPClient{
				"eth0": newMockARPClient(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}),
			}
			mgr := newTestProxyNeighManagerWithHostname(nl, arpClients, host)
			sendHostMetadata(mgr, "node-a", "1.1.1.1", "10.0.0.1/24")
			sendHostMetadata(mgr, "node-b", "1.1.1.2", "10.0.0.2/24")
			sendHostMetadata(mgr, "node-c", "1.1.1.3", "10.0.0.3/24")
			setIfaceAddr(nl, "eth0", "10.0.0.1/24")
			sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
			mgr.OnUpdate(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())

			if d := getDesiredIPs(mgr, "eth0"); d != nil && d.Contains(vip) {
				answering++
				// The owning node announces the VIP with a gratuitous ARP.
				Eventually(func() int {
					return len(arpClients["eth0"].getWrites())
				}).Should(BeNumerically(">=", 1))
			} else {
				// Non-owning nodes don't open a listener for it at all.
				Expect(mgr.listeners).To(BeEmpty())
			}
			mgr.Stop()
		}
		Expect(answering).To(Equal(1)) // exactly one node owns the VIP
	})

	It("drops a node from the election when it loses its address in the family", func() {
		const vip = "10.0.0.100"
		nodes := newLBNodes("node-a", "node-b", "node-c")
		defer nodes.stop()
		nodes.sendNodes()
		nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
		owners := nodes.owners(vip)
		Expect(owners).To(HaveLen(1))

		// The owner's Node keeps only an IPv6 address, so it can no longer own
		// IPv4 VIPs and another node must take over.
		nodes.send(&proto.HostMetadataUpdate{Hostname: owners[0], Ipv6Addr: "fd00::1"})
		newOwners := nodes.owners(vip)
		Expect(newOwners).To(HaveLen(1))
		Expect(newOwners[0]).NotTo(Equal(owners[0]))
	})

	Describe("restricted to nodes with an interface in the VIP's subnet", func() {
		const (
			vip            = "10.0.0.100"
			unannouncedMsg = "No node reports an interface in the subnet of this LoadBalancer IP, so no node will answer ARP/NDP for it"
		)
		var nodes *lbNodes

		// withCIDRs is host's update with the given interface CIDRs instead.
		withCIDRs := func(host string, cidrs ...string) *proto.HostMetadataUpdate {
			u := nodes.nodeUpdate(host)
			u.InterfaceCidrs = cidrs
			return u
		}

		BeforeEach(func() {
			nodes = newLBNodes("node-a", "node-b", "node-c")
		})

		AfterEach(func() {
			nodes.stop()
		})

		It("moves a VIP off a node that leaves its subnet, and back once the node returns", func() {
			nodes.sendNodes()
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			owners := nodes.owners(vip)
			Expect(owners).To(HaveLen(1))
			owner := owners[0]

			nodes.send(withCIDRs(owner, "192.168.5.1/24"))
			owners = nodes.owners(vip)
			Expect(owners).To(HaveLen(1))
			Expect(owners[0]).NotTo(Equal(owner))
			// The new owner announces itself with a gratuitous ARP.
			Eventually(func() int {
				return len(nodes.arp[owners[0]].getWrites())
			}).Should(BeNumerically(">=", 1))

			nodes.send(nodes.nodeUpdate(owner))
			Expect(nodes.owners(vip)).To(Equal([]string{owner}))
		})

		It("leaves a VIP on its owner when another node leaves its subnet", func() {
			nodes.sendNodes()
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			owners := nodes.owners(vip)
			Expect(owners).To(HaveLen(1))
			other := nodes.hosts[0]
			if other == owners[0] {
				other = nodes.hosts[1]
			}

			nodes.send(withCIDRs(other, "192.168.5.1/24"))
			Expect(nodes.owners(vip)).To(Equal(owners))
		})

		It("gives a VIP only to a node that reports an interface in its subnet", func() {
			// node-a reports no interfaces, and node-b only an IPv6 one.
			nodes.send(withCIDRs("node-a"))
			nodes.send(withCIDRs("node-b", "fd00::2/64"))
			nodes.send(nodes.nodeUpdate("node-c"))
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			Expect(nodes.owners(vip)).To(Equal([]string{"node-c"}))
		})

		It("re-runs the election when a node starts reporting the VIP's subnet", func() {
			for _, host := range nodes.hosts {
				nodes.send(withCIDRs(host))
			}
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			Expect(nodes.owners(vip)).To(BeEmpty())

			nodes.send(nodes.nodeUpdate("node-b"))
			Expect(nodes.owners(vip)).To(Equal([]string{"node-b"}))
		})

		It("announces a VIP from no node when no node has an interface in its subnet, and logs it once", func() {
			logs := captureLogs()
			for _, host := range nodes.hosts {
				nodes.send(withCIDRs(host, "192.168.5.1/24"))
			}
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			Expect(nodes.owners(vip)).To(BeEmpty())
			Expect(countLogs(logs, logrus.InfoLevel, unannouncedMsg)).To(Equal(len(nodes.hosts)))

			// A node update re-runs the election without changing why the VIP has
			// no owner.
			nodes.send(withCIDRs("node-a", "192.168.5.1/24"))
			Expect(nodes.owners(vip)).To(BeEmpty())
			Expect(countLogs(logs, logrus.InfoLevel, unannouncedMsg)).To(Equal(len(nodes.hosts)))
		})

		It("doesn't log a VIP while the ring is empty", func() {
			logs := captureLogs()
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			Expect(nodes.owners(vip)).To(BeEmpty())
			Expect(countLogs(logs, logrus.InfoLevel, unannouncedMsg)).To(BeZero())
		})

		It("collects each node subnet once, leaving out removed nodes", func() {
			mgr := nodes.mgrs["node-a"]
			mgr.OnUpdate(withCIDRs("node-a", "10.0.0.1/24"))
			mgr.OnUpdate(withCIDRs("node-b", "10.0.0.2/24", "192.168.5.2/24"))
			mgr.OnUpdate(withCIDRs("node-c", "172.16.0.3/16"))
			mgr.OnUpdate(&proto.HostMetadataRemove{Hostname: "node-c"})
			var subnets []string
			for _, s := range mgr.allNodeSubnets() {
				subnets = append(subnets, s.String())
			}
			Expect(subnets).To(ConsistOf("10.0.0.0/24", "192.168.5.0/24"))
		})

		It("doesn't log a VIP outside every no-encap pool", func() {
			logs := captureLogs()
			nodes.sendNodes()
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", "172.16.0.100"))
			Expect(nodes.owners("172.16.0.100")).To(BeEmpty())
			Expect(countLogs(logs, logrus.InfoLevel, unannouncedMsg)).To(BeZero())
		})

		It("doesn't re-run the election on a pod update", func() {
			nodes.sendNodes()
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			owners := nodes.owners(vip)
			Expect(owners).To(HaveLen(1))

			nodes.send(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
			for host, mgr := range nodes.mgrs {
				Expect(mgr.lbElectionDirty).To(BeFalse(), "election marked dirty on %s", host)
			}
			Expect(nodes.owners(vip)).To(Equal(owners))
		})

		It("stops announcing a VIP once its pool is encapsulated", func() {
			nodes.sendNodes()
			nodes.send(svcUpdate("my-svc", "default", "LoadBalancer", vip))
			Expect(nodes.owners(vip)).To(HaveLen(1))

			nodes.send(&proto.IPAMPoolUpdate{
				Id:   "default-test-pool",
				Pool: &proto.IPAMPool{Cidr: "10.0.0.0/8", IpipMode: "Never", VxlanMode: "Always"},
			})
			Expect(nodes.owners(vip)).To(BeEmpty())
		})
	})
})

var _ = Describe("Proxy NDP manager (IPv6) - LoadBalancer IPs", func() {
	const vip = "fd00::100"
	var (
		mgr      *proxyNeighManager
		ndpConns map[string]*mockNDPConn
	)

	BeforeEach(func() {
		nl := newMockNetlinkForProxyNeigh()
		ndpConns = map[string]*mockNDPConn{"eth0": newMockNDPConn()}
		mgr = newTestProxyNDPManager(nl, ndpConns)
		mgr.hostname = "node-a"
		setIfaceAddr(nl, "eth0", "fd00::1/64")
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1")
	})

	AfterEach(func() {
		mgr.Stop()
	})

	It("answers for a VIP in the subnet of an interface the node reports", func() {
		mgr.OnUpdate(&proto.HostMetadataUpdate{
			Hostname:       "node-a",
			Ipv6Addr:       "fd00::1",
			InterfaceCidrs: []string{"10.0.0.1/24", "fd00::1/64"},
		})
		mgr.OnUpdate(svcUpdate("my-svc", "default", "LoadBalancer", vip))
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		desired := getDesiredIPs(mgr, "eth0")
		Expect(desired).NotTo(BeNil())
		Expect(desired.Contains(vip)).To(BeTrue())
		// It announces the VIP with an unsolicited NA.
		Eventually(func() int {
			return len(ndpConns["eth0"].getWrites())
		}).Should(BeNumerically(">=", 1))
	})

	It("doesn't answer for a VIP when the node reports only IPv4 interfaces", func() {
		mgr.OnUpdate(&proto.HostMetadataUpdate{
			Hostname:       "node-a",
			Ipv6Addr:       "fd00::1",
			InterfaceCidrs: []string{"10.0.0.1/24"},
		})
		mgr.OnUpdate(svcUpdate("my-svc", "default", "LoadBalancer", vip))
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(getDesiredIPs(mgr, "eth0")).To(BeNil())
	})
})

// captureLogs records what the standard logger logs for the rest of the spec.
func captureLogs() *logrustest.Hook {
	old := logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))
	DeferCleanup(func() { logrus.StandardLogger().ReplaceHooks(old) })
	return logrustest.NewGlobal()
}

// countLogs returns how many entries hook recorded at level with message msg.
func countLogs(hook *logrustest.Hook, level logrus.Level, msg string) int {
	n := 0
	for _, e := range hook.AllEntries() {
		if e.Level == level && e.Message == msg {
			n++
		}
	}
	return n
}

// lbNodes simulates the IPv4 proxy-neighbour managers of several nodes that all
// receive the same updates, so a spec can ask which of them claims a VIP.
type lbNodes struct {
	hosts []string
	mgrs  map[string]*proxyNeighManager
	arp   map[string]*mockARPClient
}

// newLBNodes returns a manager per host, each with eth0 in 10.0.0.0/24.
func newLBNodes(hosts ...string) *lbNodes {
	n := &lbNodes{
		hosts: hosts,
		mgrs:  map[string]*proxyNeighManager{},
		arp:   map[string]*mockARPClient{},
	}
	for i, host := range hosts {
		hwAddr := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, byte(i + 1)}
		nl := newMockNetlinkForProxyNeigh()
		mgr := newTestProxyNeighManagerWithHostname(nl, nil, host)
		// Hand out a fresh mock each time a listener starts, as the real factory
		// does.
		mgr.arpFactory = func(string) (arpClient, net.HardwareAddr, error) {
			c := newMockARPClient(hwAddr)
			n.arp[host] = c
			return c, hwAddr, nil
		}
		setIfaceAddr(nl, "eth0", "10.0.0.1/24")
		sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
		n.mgrs[host] = mgr
	}
	return n
}

// send delivers msg to every node's manager.
func (n *lbNodes) send(msg any) {
	for _, mgr := range n.mgrs {
		mgr.OnUpdate(msg)
	}
}

// sendNodes sends every node's nodeUpdate.
func (n *lbNodes) sendNodes() {
	for _, host := range n.hosts {
		n.send(n.nodeUpdate(host))
	}
}

// nodeUpdate is host's HostMetadataUpdate, with a fixed IPv4 address and an
// interface in 10.0.0.0/24.
func (n *lbNodes) nodeUpdate(host string) *proto.HostMetadataUpdate {
	i := slices.Index(n.hosts, host) + 1
	return &proto.HostMetadataUpdate{
		Hostname:       host,
		Ipv4Addr:       fmt.Sprintf("1.1.1.%d", i),
		InterfaceCidrs: []string{fmt.Sprintf("10.0.0.%d/24", i)},
	}
}

// owners completes every manager's deferred work and returns the nodes whose
// eth0 listener answers for ip.
func (n *lbNodes) owners(ip string) []string {
	var owners []string
	for _, host := range n.hosts {
		ExpectWithOffset(1, n.mgrs[host].CompleteDeferredWork()).To(Succeed())
		if d := getDesiredIPs(n.mgrs[host], "eth0"); d != nil && d.Contains(ip) {
			owners = append(owners, host)
		}
	}
	return owners
}

func (n *lbNodes) stop() {
	for _, mgr := range n.mgrs {
		mgr.Stop()
	}
}

var _ = Describe("Proxy NDP manager (IPv6)", func() {
	var (
		mgr      *proxyNeighManager
		nl       *mocknetlink.MockNetlinkDataplane
		ndpConns map[string]*mockNDPConn
	)

	BeforeEach(func() {
		nl = newMockNetlinkForProxyNeigh()
		ndpConns = map[string]*mockNDPConn{
			"eth0": newMockNDPConn(),
		}
		mgr = newTestProxyNDPManager(nl, ndpConns)
	})

	AfterEach(func() {
		mgr.Stop()
	})

	Describe("basic IPv6 proxy NDP entry", func() {
		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "fd00::1/64", ndpTestLinkLocal+"/64")
			sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1")
			mgr.OnUpdate(wepUpdateV6("k8s", "default/pod1", "eth0", "fd00::50/128"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("should have fd00::50 in desired set for eth0", func() {
			desired := getDesiredIPs(mgr, "eth0")
			Expect(desired.Contains("fd00::50")).To(BeTrue())
		})

		It("should start a listener", func() {
			Expect(mgr.listeners).To(HaveKey("eth0"))
		})

		It("should send a correct unsolicited NA", func() {
			Eventually(func() int {
				return len(ndpConns["eth0"].getWrites())
			}).Should(Equal(1))
			write := ndpConns["eth0"].getWrites()[0]
			na, ok := write.msg.(*ndp.NeighborAdvertisement)
			Expect(ok).To(BeTrue())
			Expect(na.TargetAddress.String()).To(Equal("fd00::50"))
			Expect(na.Override).To(BeTrue())
			Expect(na.Solicited).To(BeFalse()) // unsolicited
			// Sent to all-nodes multicast, carrying this interface's MAC.
			Expect(write.dst.String()).To(Equal("ff02::1"))
			Expect(na.Options).To(HaveLen(1))
			lla, ok := na.Options[0].(*ndp.LinkLayerAddress)
			Expect(ok).To(BeTrue())
			Expect(lla.Direction).To(Equal(ndp.Target))
			Expect(lla.Addr).To(Equal(ndpTestHWAddr))
		})

		It("joins the desired IP's solicited-node multicast group", func() {
			// Without joining this group the kernel never delivers Neighbor
			// Solicitations for the proxied IP to the listener, so it could
			// never answer them. The join is asynchronous on the listener
			// goroutine.
			want, err := ndp.SolicitedNodeMulticast(netip.MustParseAddr("fd00::50"))
			Expect(err).NotTo(HaveOccurred())
			Eventually(func() []netip.Addr {
				return ndpConns["eth0"].getJoinedGroups()
			}).Should(ContainElement(want))
		})

		It("leaves the solicited-node multicast group when the IP is no longer desired", func() {
			// Wait for the initial join so there is actually a subscription to
			// leave: the announce is asynchronous and coalescing, so if we moved
			// the pod before the join landed the listener would simply never
			// join (nor leave) fd00::50's group.
			group, err := ndp.SolicitedNodeMulticast(netip.MustParseAddr("fd00::50"))
			Expect(err).NotTo(HaveOccurred())
			Eventually(func() []netip.Addr {
				return ndpConns["eth0"].getJoinedGroups()
			}).Should(ContainElement(group))

			// Move the pod to a different host-subnet IP: fd00::50 drops out of
			// the desired set, so its group should be left.
			mgr.OnUpdate(wepUpdateV6("k8s", "default/pod1", "eth0", "fd00::51/128"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(getDesiredIPs(mgr, "eth0").Contains("fd00::50")).To(BeFalse())

			Eventually(func() []netip.Addr {
				return ndpConns["eth0"].getLeftGroups()
			}).Should(ContainElement(group))
		})
	})

	Describe("answering Neighbor Solicitations", func() {
		const ownedIP = "fd00::50"

		BeforeEach(func() {
			setIfaceAddr(nl, "eth0", "fd00::1/64", ndpTestLinkLocal+"/64")
			sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1")
			mgr.OnUpdate(wepUpdateV6("k8s", "default/pod1", "eth0", ownedIP+"/128"))
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(getDesiredIPs(mgr, "eth0").Contains(ownedIP)).To(BeTrue())
			// Drop the unsolicited NA sent on enable so we only observe replies.
			// Wait for it first, since the announce is asynchronous on the
			// listener goroutine.
			Eventually(func() int { return len(ndpConns["eth0"].getWrites()) }).Should(Equal(1))
			ndpConns["eth0"].resetWrites()
		})

		It("replies to a unicast solicitation with a solicited NA", func() {
			ndpConns["eth0"].injectNS("fe80::1234", ownedIP)

			Eventually(func() int { return len(ndpConns["eth0"].getWrites()) }).Should(Equal(1))
			write := ndpConns["eth0"].getWrites()[0]
			na, ok := write.msg.(*ndp.NeighborAdvertisement)
			Expect(ok).To(BeTrue())
			Expect(na.TargetAddress.String()).To(Equal(ownedIP))
			Expect(na.Solicited).To(BeTrue())
			Expect(na.Override).To(BeTrue())
			Expect(write.dst.String()).To(Equal("fe80::1234")) // unicast back to the requester
			Expect(na.Options).To(HaveLen(1))
			lla, ok := na.Options[0].(*ndp.LinkLayerAddress)
			Expect(ok).To(BeTrue())
			Expect(lla.Addr).To(Equal(ndpTestHWAddr))
		})

		// A solicitation from :: is Duplicate Address Detection; we can't
		// unicast back, so the NA goes to ff02::1 with the Solicited flag clear.
		DescribeTable("replies to a DAD probe (unspecified source) via all-nodes multicast",
			func(src string) {
				ndpConns["eth0"].injectNS(src, ownedIP)

				Eventually(func() int { return len(ndpConns["eth0"].getWrites()) }).Should(Equal(1))
				write := ndpConns["eth0"].getWrites()[0]
				na, ok := write.msg.(*ndp.NeighborAdvertisement)
				Expect(ok).To(BeTrue())
				Expect(na.TargetAddress.String()).To(Equal(ownedIP))
				Expect(na.Solicited).To(BeFalse())
				Expect(write.dst.String()).To(Equal("ff02::1"))
			},
			Entry("bare unspecified source", "::"),
			Entry("unspecified source with interface zone", "::%eth0"),
		)

		It("ignores a solicitation for an IP it does not own", func() {
			ndpConns["eth0"].injectNS("fe80::1234", "fd00::99")
			ndpConns["eth0"].injectNS("fe80::1234", ownedIP)

			Eventually(func() int { return len(ndpConns["eth0"].getWrites()) }).Should(Equal(1))
			Consistently(func() int { return len(ndpConns["eth0"].getWrites()) }).Should(Equal(1))
			na, ok := ndpConns["eth0"].getWrites()[0].msg.(*ndp.NeighborAdvertisement)
			Expect(ok).To(BeTrue())
			Expect(na.TargetAddress.String()).To(Equal(ownedIP))
		})
	})
})

var _ = Describe("Proxy neighbor manager - live migration", func() {
	var (
		mgr        *proxyNeighManager
		nl         *mocknetlink.MockNetlinkDataplane
		arpClients map[string]*mockARPClient
	)

	BeforeEach(func() {
		nl = newMockNetlinkForProxyNeigh()
		arpClients = map[string]*mockARPClient{
			"eth0": newMockARPClient(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}),
		}
		mgr = newTestProxyNeighManager(nl, arpClients)
		setIfaceAddr(nl, "eth0", "10.0.0.1/24")
		sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
	})

	AfterEach(func() {
		mgr.Stop()
	})

	It("should not respond for SOURCE migration role", func() {
		mgr.OnUpdate(&proto.WorkloadEndpointUpdate{
			Id: &proto.WorkloadEndpointID{
				OrchestratorId: "k8s",
				WorkloadId:     "default/pod1",
				EndpointId:     "eth0",
			},
			Endpoint: &proto.WorkloadEndpoint{
				Ipv4Nets:          []string{"10.0.0.50/32"},
				LiveMigrationRole: proto.LiveMigrationRole_SOURCE,
			},
		})
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(mgr.listeners).To(BeEmpty())
	})

	It("should respond for TARGET migration role", func() {
		mgr.OnUpdate(&proto.WorkloadEndpointUpdate{
			Id: &proto.WorkloadEndpointID{
				OrchestratorId: "k8s",
				WorkloadId:     "default/pod1",
				EndpointId:     "eth0",
			},
			Endpoint: &proto.WorkloadEndpoint{
				Ipv4Nets:          []string{"10.0.0.50/32"},
				LiveMigrationRole: proto.LiveMigrationRole_TARGET,
			},
		})
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		desired := getDesiredIPs(mgr, "eth0")
		Expect(desired).To(HaveKey("10.0.0.50"))
	})
})

var _ = Describe("Proxy neighbor manager - listener recreation", func() {
	var (
		mgr     *proxyNeighManager
		nl      *mocknetlink.MockNetlinkDataplane
		created []*mockARPClient
	)

	BeforeEach(func() {
		nl = newMockNetlinkForProxyNeigh()
		created = nil
		config := Config{
			Hostname:    "test-node",
			RulesConfig: rules.Config{WorkloadIfacePrefixes: []string{"cali"}},
		}
		// Hand out a fresh mock each time a listener is (re)started, recording
		// them so the test can inject a failure into the first one and confirm a
		// second one gets created.
		af := func(ifaceName string) (arpClient, net.HardwareAddr, error) {
			c := newMockARPClient(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01})
			created = append(created, c)
			return c, c.hwAddr, nil
		}
		mgr = newProxyNeighManagerWithShims(config, 4, nl, af, nil, testReadTimeout, 0)
		sendNoEncapPool(mgr, "default-test-pool", "10.0.0.0/8")
		setIfaceAddr(nl, "eth0", "10.0.0.1/24")
		sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
		mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(mgr.listeners).To(HaveKey("eth0"))
		Expect(created).To(HaveLen(1))
	})

	AfterEach(func() { mgr.Stop() })

	It("recreates a listener after an unrecoverable read error", func() {
		first := mgr.listeners["eth0"]

		// Simulate a broken socket: a persistent, non-timeout read error.
		created[0].readErr <- fmt.Errorf("socket boom")

		// The listener goroutine flags itself failed and exits.
		Eventually(first.failed.Load).Should(BeTrue())

		// A plain reconcile - with nothing else having dirtied the manager -
		// must drop the failed listener and start a fresh one.
		Expect(mgr.CompleteDeferredWork()).To(Succeed())

		recreated := mgr.listeners["eth0"]
		Expect(recreated).ToNot(BeIdenticalTo(first))
		Expect(recreated.failed.Load()).To(BeFalse())
		Expect(created).To(HaveLen(2))
		// The fresh listener still answers for the pod IP.
		Expect(getDesiredIPs(mgr, "eth0").Contains("10.0.0.50")).To(BeTrue())
	})

	It("is a no-op when nothing is dirty and no listener has failed", func() {
		first := mgr.listeners["eth0"]
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(mgr.listeners["eth0"]).To(BeIdenticalTo(first))
		Expect(created).To(HaveLen(1))
	})
})

var _ = Describe("Proxy NDP manager - link-local address change", func() {
	const ownedIP = "fd00::50"

	var (
		mgr       *proxyNeighManager
		nl        *mocknetlink.MockNetlinkDataplane
		created   []*mockNDPConn
		linkLocal string
		listenErr error
	)

	BeforeEach(func() {
		nl = newMockNetlinkForProxyNeigh()
		created = nil
		linkLocal = "fe80::1"
		listenErr = nil
		config := Config{
			RulesConfig: rules.Config{WorkloadIfacePrefixes: []string{"cali"}},
		}
		// Like ndp.Listen, each new conn is bound to the current link-local, or
		// fails with listenErr.
		nf := func(ifaceName string) (ndpConn, net.HardwareAddr, netip.Addr, error) {
			if listenErr != nil {
				return nil, nil, netip.Addr{}, listenErr
			}
			c := newMockNDPConn()
			created = append(created, c)
			return c, ndpTestHWAddr, netip.MustParseAddr(linkLocal + "%" + ifaceName), nil
		}
		mgr = newProxyNeighManagerWithShims(config, 6, nl, nil, nf, testReadTimeout, 0)
		sendNoEncapPool(mgr, "default-test-pool-v6", "fd00::/8")
		setIfaceAddr(nl, "eth0", "fd00::1/64", "fe80::1/64")
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1", "fe80::1")
		mgr.OnUpdate(wepUpdateV6("k8s", "default/pod1", "eth0", ownedIP+"/128"))
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(created).To(HaveLen(1))
		Eventually(func() int { return len(created[0].getWrites()) }).Should(Equal(1))
	})

	AfterEach(func() { mgr.Stop() })

	// expectAnnounced waits for c to join ownedIP's solicited-node group and
	// send an NA for it.
	expectAnnounced := func(c *mockNDPConn) {
		group, err := ndp.SolicitedNodeMulticast(netip.MustParseAddr(ownedIP))
		Expect(err).NotTo(HaveOccurred())
		Eventually(c.getJoinedGroups).Should(ContainElement(group))
		Eventually(func() int { return len(c.getWrites()) }).Should(Equal(1))
		na, ok := c.getWrites()[0].msg.(*ndp.NeighborAdvertisement)
		Expect(ok).To(BeTrue())
		Expect(na.TargetAddress.String()).To(Equal(ownedIP))
	}

	It("recreates the listener on the new link-local when the bound one is removed", func() {
		first := mgr.listeners["eth0"]

		linkLocal = "fe80::2"
		setIfaceAddr(nl, "eth0", "fd00::1/64", "fe80::2/64")
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1", "fe80::2")
		Expect(mgr.CompleteDeferredWork()).To(Succeed())

		Expect(mgr.listeners["eth0"]).NotTo(BeIdenticalTo(first))
		Expect(created).To(HaveLen(2))
		Expect(mgr.listeners["eth0"].boundAddr.WithZone("")).To(Equal(netip.MustParseAddr("fe80::2")))
		expectAnnounced(created[1])
	})

	It("keeps the listener while its bound link-local is still configured", func() {
		first := mgr.listeners["eth0"]

		// The update omits fe80::1 while netlink still lists it, as under a VRF.
		setIfaceAddr(nl, "eth0", "fd00::1/64", "fd00::2/64", "fe80::1/64")
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1", "fd00::2")
		Expect(mgr.CompleteDeferredWork()).To(Succeed())

		Expect(mgr.listeners["eth0"]).To(BeIdenticalTo(first))
		Expect(created).To(HaveLen(1))
	})

	It("drops the listener when its bound link-local fails DAD", func() {
		setIfaceAddr(nl, "eth0", "fd00::1/64", "fe80::1/64")
		nl.NameToLink["eth0"].Addrs[1].Flags = unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED
		listenErr = errors.New("bind: cannot assign requested address")
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1")
		Expect(mgr.CompleteDeferredWork()).To(MatchError(listenErr))
		Expect(mgr.listeners).NotTo(HaveKey("eth0"))
	})

	It("retries the listener until the new link-local is usable", func() {
		By("Removing the bound link-local before a new one exists")
		setIfaceAddr(nl, "eth0", "fd00::1/64")
		listenErr = errors.New(`ndp: address "linklocal" not found on interface "eth0"`)
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1")
		Expect(mgr.CompleteDeferredWork()).To(MatchError(listenErr))
		Expect(mgr.listeners).NotTo(HaveKey("eth0"))

		By("Retrying while the new link-local is still tentative")
		setIfaceAddr(nl, "eth0", "fd00::1/64", "fe80::2/64")
		listenErr = errors.New("bind: cannot assign requested address")
		Expect(mgr.CompleteDeferredWork()).To(MatchError(listenErr))
		Expect(mgr.listeners).NotTo(HaveKey("eth0"))

		By("Starting the listener once the new link-local passes DAD")
		listenErr = nil
		linkLocal = "fe80::2"
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1", "fe80::2")
		Expect(mgr.CompleteDeferredWork()).To(Succeed())

		Expect(created).To(HaveLen(2))
		Expect(mgr.listeners["eth0"].boundAddr.WithZone("")).To(Equal(netip.MustParseAddr("fe80::2")))
		expectAnnounced(created[1])
	})
})

var _ = Describe("Proxy neighbor manager - periodic re-announcement", func() {
	It("re-sends gratuitous ARP for owned IPs on the announce interval (IPv4)", func() {
		nl := newMockNetlinkForProxyNeigh()
		arpClients := map[string]*mockARPClient{
			"eth0": newMockARPClient(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}),
		}
		config := Config{
			Hostname:    "test-node",
			RulesConfig: rules.Config{WorkloadIfacePrefixes: []string{"cali"}},
		}
		af := func(ifaceName string) (arpClient, net.HardwareAddr, error) {
			if c, ok := arpClients[ifaceName]; ok {
				return c, c.hwAddr, nil
			}
			return nil, nil, fmt.Errorf("no mock for %s", ifaceName)
		}
		mgr := newProxyNeighManagerWithShims(config, 4, nl, af, nil, testReadTimeout, testAnnounceInterval)
		ticker := newMockTicker()
		mgr.newTicker = func(time.Duration) tickerShim { return ticker }
		defer mgr.Stop()
		sendNoEncapPool(mgr, "default-test-pool", "10.0.0.0/8")
		setIfaceAddr(nl, "eth0", "10.0.0.1/24")
		sendIfaceAddrsUpdate(mgr, "eth0", "10.0.0.1")
		mgr.OnUpdate(proxyNeighWepUpdate("k8s", "default/pod1", "eth0", "10.0.0.50/32"))
		Expect(mgr.CompleteDeferredWork()).To(Succeed())

		// The initial announce fires once on add.
		Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(1))
		// Each fired tick drives one more refresh round (one owned IP), with no
		// reconcile in between.
		ticker.tick()
		Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(2))
		ticker.tick()
		Eventually(func() int { return len(arpClients["eth0"].getWrites()) }).Should(Equal(3))

		// Every refresh is a well-formed GARP for the owned IP.
		for _, w := range arpClients["eth0"].getWrites() {
			Expect(w.packet.Operation).To(Equal(arp.OperationRequest))
			Expect(w.packet.SenderHardwareAddr).To(Equal(arpClients["eth0"].hwAddr))
			Expect(w.packet.SenderIP.String()).To(Equal("10.0.0.50"))
			Expect(w.packet.TargetIP.String()).To(Equal("10.0.0.50"))
			Expect(w.dest).To(Equal(ethernet.Broadcast))
		}
	})

	It("re-sends unsolicited NA without re-joining the multicast group (IPv6)", func() {
		nl := newMockNetlinkForProxyNeigh()
		ndpConns := map[string]*mockNDPConn{"eth0": newMockNDPConn()}
		config := Config{
			RulesConfig: rules.Config{WorkloadIfacePrefixes: []string{"cali"}},
		}
		nf := func(ifaceName string) (ndpConn, net.HardwareAddr, netip.Addr, error) {
			if c, ok := ndpConns[ifaceName]; ok {
				return c, ndpTestHWAddr, netip.MustParseAddr(ndpTestLinkLocal + "%" + ifaceName), nil
			}
			return nil, nil, netip.Addr{}, fmt.Errorf("no mock for %s", ifaceName)
		}
		mgr := newProxyNeighManagerWithShims(config, 6, nl, nil, nf, testReadTimeout, testAnnounceInterval)
		ticker := newMockTicker()
		mgr.newTicker = func(time.Duration) tickerShim { return ticker }
		defer mgr.Stop()
		sendNoEncapPool(mgr, "default-test-pool-v6", "fd00::/8")
		setIfaceAddr(nl, "eth0", "fd00::1/64", ndpTestLinkLocal+"/64")
		sendIfaceAddrsUpdate(mgr, "eth0", "fd00::1")
		mgr.OnUpdate(wepUpdateV6("k8s", "default/pod1", "eth0", "fd00::50/128"))
		Expect(mgr.CompleteDeferredWork()).To(Succeed())

		// The initial announce fires once on add; each fired tick drives one more
		// unsolicited NA for the owned IP.
		Eventually(func() int { return len(ndpConns["eth0"].getWrites()) }).Should(Equal(1))
		ticker.tick()
		Eventually(func() int { return len(ndpConns["eth0"].getWrites()) }).Should(Equal(2))

		// The solicited-node group is joined exactly once on add — the refresh
		// must not re-join it every interval.
		want, err := ndp.SolicitedNodeMulticast(netip.MustParseAddr("fd00::50"))
		Expect(err).NotTo(HaveOccurred())
		Consistently(func() []netip.Addr {
			return ndpConns["eth0"].getJoinedGroups()
		}).Should(ConsistOf(want))

		// Every write is an unsolicited NA for the owned IP.
		for _, w := range ndpConns["eth0"].getWrites() {
			na, ok := w.msg.(*ndp.NeighborAdvertisement)
			Expect(ok).To(BeTrue())
			Expect(na.TargetAddress.String()).To(Equal("fd00::50"))
			Expect(na.Solicited).To(BeFalse())
			Expect(na.Override).To(BeTrue())
			Expect(w.dst.String()).To(Equal("ff02::1"))
		}
	})

	It("takes the re-announce interval from the LocalSubnetL2ReachabilityRefreshInterval config", func() {
		config := Config{
			Hostname:                                 "test-node",
			LocalSubnetL2ReachabilityRefreshInterval: 90 * time.Second,
			RulesConfig:                              rules.Config{WorkloadIfacePrefixes: []string{"cali"}},
		}
		mgr := newProxyNeighManager(config, 4)
		defer mgr.Stop()
		Expect(mgr.announceInterval).To(Equal(90 * time.Second))
	})

	It("disables periodic re-announcement when the config interval is zero", func() {
		config := Config{
			Hostname:    "test-node",
			RulesConfig: rules.Config{WorkloadIfacePrefixes: []string{"cali"}},
		}
		mgr := newProxyNeighManager(config, 4)
		defer mgr.Stop()
		Expect(mgr.announceInterval).To(BeZero())
	})
})
