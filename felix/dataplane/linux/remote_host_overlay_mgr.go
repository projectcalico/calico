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
	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/environment"
	"github.com/projectcalico/calico/felix/ip"
	"github.com/projectcalico/calico/felix/netlinkshim"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/routerule"
	"github.com/projectcalico/calico/felix/routetable"
	"github.com/projectcalico/calico/felix/routetable/ownershippol"
	"github.com/projectcalico/calico/lib/logrusr"
	"github.com/projectcalico/calico/libcalico-go/lib/selector"
	"github.com/projectcalico/calico/libcalico-go/lib/set"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
)

// remoteHostOverlayRulePriority puts the rule just ahead of the main table's (32766).
const remoteHostOverlayRulePriority = 32765

// remoteHostOverlayManager implements RemoteHostOverlayRoutesEnabled: in its own routing table, it routes
// each remote VTEP's node IP via that VTEP's tunnel address, and a rule per VXLAN IP pool selects
// the table for traffic from that pool. Host traffic, including the VXLAN packets themselves,
// keeps using the main table. Only peers whose Node labels match peerSelector get a route.
// When disabled, it removes the table's routes and rules.
type remoteHostOverlayManager struct {
	enabled      bool
	peerSelector *selector.Selector
	hostname     string
	ipVersion    uint8
	tunnelIface  string
	mtu          int
	tableIndex   int

	routeTable routetable.Interface
	routeRules routeRules

	vtepsByNode  map[string]*proto.VXLANTunnelEndpointUpdate
	labelsByNode map[string]map[string]string
	// localNodeIP is this node's VTEP parent address; a pool containing it gets no rule, as the
	// node's own traffic, VXLAN packets included, would then take the table.
	localNodeIP ip.Addr
	// sameSubnetNodeByDst records, per VXLAN block route, the remote node that is reached
	// without encapsulation (CrossSubnet). Their node IPs are left to the main table.
	sameSubnetNodeByDst map[string]string
	poolCIDRsByID       map[string]ip.CIDR
	activeRules         map[ip.CIDR]*routerule.Rule

	dirty  bool
	logCtx *logrus.Entry
}

func newRemoteHostOverlayManager(
	enabled bool,
	ipVersion uint8,
	tunnelIface string,
	mtu int,
	tableIndex int,
	dpConfig Config,
	opRecorder logrusr.OpRecorder,
	featureDetector environment.FeatureDetectorIface,
) *remoteHostOverlayManager {
	logCtx := logrus.WithFields(logrus.Fields{"ipVersion": ipVersion, "table": tableIndex})
	var rt routetable.Interface = &routetable.DummyTable{}
	if !dpConfig.RouteSyncDisabled {
		rt = routetable.New(
			// Felix allocated the table, so every route in it is ours.
			&ownershippol.ExclusiveOwnershipPolicy{},
			ipVersion,
			dpConfig.NetlinkTimeout,
			nil,
			dpConfig.DeviceRouteProtocol,
			true,
			tableIndex,
			opRecorder,
			featureDetector,
		)
	}
	rr, err := routerule.New(
		int(ipVersion),
		set.From(tableIndex),
		routerule.RulesMatchSrcFWMarkTable,
		routerule.RulesMatchSrcFWMarkTable,
		dpConfig.NetlinkTimeout,
		func() (routerule.HandleIface, error) { return netlinkshim.NewRealNetlink() },
		opRecorder,
	)
	if err != nil {
		logCtx.WithError(err).Error("Failed to create routing rule manager for remote host overlay routes.")
		return nil
	}
	peerSelector, err := selector.Parse(dpConfig.RemoteHostOverlayPeerSelector)
	if err != nil {
		logCtx.WithError(err).Error("Invalid RemoteHostOverlayRoutesPeerSelector; no remote host overlay routes will be programmed.")
		enabled = false
		peerSelector = selector.All
	}
	return newRemoteHostOverlayManagerWithShims(enabled, peerSelector, dpConfig.Hostname, ipVersion, tunnelIface, mtu, rt, rr)
}

func newRemoteHostOverlayManagerWithShims(
	enabled bool,
	peerSelector *selector.Selector,
	hostname string,
	ipVersion uint8,
	tunnelIface string,
	mtu int,
	routeTable routetable.Interface,
	routeRules routeRules,
) *remoteHostOverlayManager {
	return &remoteHostOverlayManager{
		enabled:             enabled,
		peerSelector:        peerSelector,
		hostname:            hostname,
		ipVersion:           ipVersion,
		tunnelIface:         tunnelIface,
		mtu:                 mtu,
		tableIndex:          routeTable.Index(),
		routeTable:          routeTable,
		routeRules:          routeRules,
		vtepsByNode:         map[string]*proto.VXLANTunnelEndpointUpdate{},
		labelsByNode:        map[string]map[string]string{},
		sameSubnetNodeByDst: map[string]string{},
		poolCIDRsByID:       map[string]ip.CIDR{},
		activeRules:         map[ip.CIDR]*routerule.Rule{},
		dirty:               true,
		logCtx: logrus.WithFields(logrus.Fields{
			"ipVersion": ipVersion,
			"table":     routeTable.Index(),
		}),
	}
}

func (m *remoteHostOverlayManager) OnUpdate(msg any) {
	if !m.enabled {
		return
	}
	switch msg := msg.(type) {
	case *proto.VXLANTunnelEndpointUpdate:
		addrs := m.vtepAddrs(msg)
		if addrs == ([2]string{}) {
			return
		}
		if msg.Node == m.hostname {
			m.localNodeIP = ip.FromIPOrCIDRString(addrs[1])
		} else {
			m.vtepsByNode[msg.Node] = msg
		}
		m.dirty = true
	case *proto.VXLANTunnelEndpointRemove:
		if msg.Node == m.hostname {
			m.localNodeIP = nil
		} else {
			delete(m.vtepsByNode, msg.Node)
		}
		m.dirty = true
	case *proto.HostMetadataUpdate:
		m.labelsByNode[msg.Hostname] = msg.Labels
		m.dirty = true
	case *proto.HostMetadataRemove:
		delete(m.labelsByNode, msg.Hostname)
		m.dirty = true
	case *proto.RouteUpdate:
		if msg.IpPoolType == proto.IPPoolType_VXLAN && isRemoteWorkload(msg) && msg.SameSubnet {
			m.sameSubnetNodeByDst[msg.Dst] = msg.DstNodeName
			m.dirty = true
		} else {
			m.removeSameSubnetRoute(msg.Dst)
		}
	case *proto.RouteRemove:
		m.removeSameSubnetRoute(msg.Dst)
	case *proto.IPAMPoolUpdate:
		delete(m.poolCIDRsByID, msg.Id)
		if cidr, ok := m.vxlanPoolCIDR(msg.Pool); ok {
			m.poolCIDRsByID[msg.Id] = cidr
		}
		m.dirty = true
	case *proto.IPAMPoolRemove:
		delete(m.poolCIDRsByID, msg.Id)
		m.dirty = true
	}
}

func (m *remoteHostOverlayManager) removeSameSubnetRoute(dst string) {
	if _, ok := m.sameSubnetNodeByDst[dst]; ok {
		delete(m.sameSubnetNodeByDst, dst)
		m.dirty = true
	}
}

// vtepAddrs returns the VTEP's tunnel address and node IP for this manager's IP version.
func (m *remoteHostOverlayManager) vtepAddrs(vtep *proto.VXLANTunnelEndpointUpdate) [2]string {
	if m.ipVersion == 6 {
		if vtep.Ipv6Addr == "" || vtep.ParentDeviceIpv6 == "" {
			return [2]string{}
		}
		return [2]string{vtep.Ipv6Addr, vtep.ParentDeviceIpv6}
	}
	if vtep.Ipv4Addr == "" || vtep.ParentDeviceIp == "" {
		return [2]string{}
	}
	return [2]string{vtep.Ipv4Addr, vtep.ParentDeviceIp}
}

// vxlanPoolCIDR returns the CIDR of a VXLAN pool of this manager's IP version that holds workloads.
func (m *remoteHostOverlayManager) vxlanPoolCIDR(pool *proto.IPAMPool) (ip.CIDR, bool) {
	if pool == nil || isLoadBalancerOnly(pool) {
		return nil, false
	}
	mode := pool.VxlanMode
	if mode == "" || apiv3.VXLANMode(mode) == apiv3.VXLANModeNever || apiv3.EncapMode(mode) == apiv3.Never {
		return nil, false
	}
	cidr, err := ip.CIDRFromString(pool.Cidr)
	if err != nil || cidr.Version() != m.ipVersion {
		return nil, false
	}
	return cidr, true
}

func (m *remoteHostOverlayManager) CompleteDeferredWork() error {
	if !m.dirty {
		return nil
	}
	m.dirty = false

	sameSubnetNodes := set.New[string]()
	for _, node := range m.sameSubnetNodeByDst {
		sameSubnetNodes.Add(node)
	}
	var routes []routetable.Target
	for node, vtep := range m.vtepsByNode {
		if sameSubnetNodes.Contains(node) || !m.peerSelector.Evaluate(m.labelsByNode[node]) {
			continue
		}
		addrs := m.vtepAddrs(vtep)
		nodeIP := ip.FromIPOrCIDRString(addrs[1])
		if nodeIP == nil {
			m.logCtx.WithField("vtep", vtep).Warn("Failed to parse VTEP node IP")
			continue
		}
		routes = append(routes, routetable.Target{
			Type:     routetable.TargetTypeVXLAN,
			RouteKey: routetable.RouteKey{CIDR: nodeIP.AsCIDR()},
			GW:       ip.FromString(addrs[0]),
			MTU:      m.mtu,
		})
	}
	m.routeTable.SetRoutes(routetable.RouteClassVXLANTunnel, m.tunnelIface, routes)

	wanted := set.New[ip.CIDR]()
	for _, cidr := range m.poolCIDRsByID {
		if m.localNodeIP != nil && cidr.Contains(m.localNodeIP) {
			m.logCtx.WithFields(logrus.Fields{"pool": cidr, "nodeIP": m.localNodeIP}).Warn(
				"IP pool contains this node's IP; not routing its traffic to remote hosts through the tunnel.")
			continue
		}
		wanted.Add(cidr)
	}
	for cidr, rule := range m.activeRules {
		if !wanted.Contains(cidr) {
			m.routeRules.RemoveRule(rule)
			delete(m.activeRules, cidr)
		}
	}
	for cidr := range wanted.All() {
		if _, ok := m.activeRules[cidr]; ok {
			continue
		}
		rule := routerule.NewRule(int(m.ipVersion), remoteHostOverlayRulePriority).
			MatchSrcAddress(cidr.ToIPNet()).
			GoToTable(m.tableIndex)
		m.routeRules.SetRule(rule)
		m.activeRules[cidr] = rule
	}
	return nil
}

func (m *remoteHostOverlayManager) GetRouteTableSyncers() []routetable.SyncerInterface {
	return []routetable.SyncerInterface{m.routeTable}
}

func (m *remoteHostOverlayManager) GetRouteRules() []routeRules {
	return []routeRules{m.routeRules}
}
