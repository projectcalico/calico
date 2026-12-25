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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/ip"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/routerule"
	"github.com/projectcalico/calico/felix/routetable"
	"github.com/projectcalico/calico/libcalico-go/lib/selector"
)

type mockRouteRules struct {
	rules []*routerule.Rule
}

func (r *mockRouteRules) SetRule(rule *routerule.Rule) {
	r.rules = append(r.rules, rule)
}

func (r *mockRouteRules) RemoveRule(rule *routerule.Rule) {
	for i, existing := range r.rules {
		if routerule.RulesMatchSrcFWMarkTable(existing, rule) {
			r.rules = append(r.rules[:i], r.rules[i+1:]...)
			return
		}
	}
}

func (r *mockRouteRules) QueueResync() {}
func (r *mockRouteRules) Apply() error { return nil }

// srcs returns the source CIDRs of the rules, checking each one's priority and table.
func (r *mockRouteRules) srcs(table int) []string {
	var srcs []string
	for _, rule := range r.rules {
		nl := rule.NetLinkRule()
		Expect(nl.Priority).To(Equal(remoteHostOverlayRulePriority))
		Expect(nl.Table).To(Equal(table))
		srcs = append(srcs, nl.Src.String())
	}
	return srcs
}

var _ = Describe("remoteHostOverlayManager", func() {
	const table = 7
	var (
		rt  *mockRouteTable
		rr  *mockRouteRules
		mgr *remoteHostOverlayManager
	)

	newMgrSel := func(enabled bool, ipVersion uint8, iface, sel string) {
		rt = &mockRouteTable{
			index:         table,
			currentRoutes: map[string][]routetable.Target{},
		}
		rr = &mockRouteRules{}
		peerSelector, err := selector.Parse(sel)
		Expect(err).NotTo(HaveOccurred())
		mgr = newRemoteHostOverlayManagerWithShims(enabled, peerSelector, "node1", ipVersion, iface, 1400, rt, rr)
	}
	newMgr := func(enabled bool, ipVersion uint8, iface string) {
		newMgrSel(enabled, ipVersion, iface, "all()")
	}

	vxlanRoute := func(nodeIP, gw string) routetable.Target {
		return routetable.Target{
			Type:     routetable.TargetTypeVXLAN,
			RouteKey: routetable.RouteKey{CIDR: ip.MustParseCIDROrIP(nodeIP)},
			GW:       ip.FromString(gw),
			MTU:      1400,
		}
	}

	sendVTEPs := func() {
		mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node: "node1", Mac: "00:0a:74:9d:68:16", Ipv4Addr: "10.0.0.0", ParentDeviceIp: "172.0.0.1",
		})
		mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node: "node2", Mac: "00:0a:74:9d:68:17", Ipv4Addr: "10.0.1.0", ParentDeviceIp: "172.0.0.2",
			Ipv6Addr: "fd00:10:1::", ParentDeviceIpv6: "fd00:172::2",
		})
		mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node: "node3", Mac: "00:0a:74:9d:68:18", Ipv4Addr: "10.0.2.0", ParentDeviceIp: "172.0.1.3",
		})
	}

	sendPools := func() {
		mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "vxlan", Pool: &proto.IPAMPool{
			Cidr: "10.0.0.0/16", VxlanMode: "Always", Masquerade: true,
		}})
		mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "vxlan-cs", Pool: &proto.IPAMPool{
			Cidr: "10.1.0.0/16", VxlanMode: "CrossSubnet",
		}})
		mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "ipip", Pool: &proto.IPAMPool{
			Cidr: "10.2.0.0/16", IpipMode: "Always", VxlanMode: "Never",
		}})
		mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "lb", Pool: &proto.IPAMPool{
			Cidr: "10.3.0.0/16", VxlanMode: "Always", AllowedUses: []string{"LoadBalancer"},
		}})
		mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "vxlan-v6", Pool: &proto.IPAMPool{
			Cidr: "fd00:10::/48", VxlanMode: "Always",
		}})
	}

	Context("enabled, IPv4", func() {
		BeforeEach(func() {
			newMgr(true, 4, "vxlan.calico")
			sendVTEPs()
			sendPools()
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
		})

		It("routes remote node IPs via their tunnel addresses", func() {
			rt.checkRoutes("vxlan.calico", []routetable.Target{
				vxlanRoute("172.0.0.2", "10.0.1.0"),
				vxlanRoute("172.0.1.3", "10.0.2.0"),
			})
		})

		It("adds a rule per VXLAN pool of its IP version", func() {
			Expect(rr.srcs(table)).To(ConsistOf("10.0.0.0/16", "10.1.0.0/16"))
		})

		It("follows VTEP removal", func() {
			mgr.OnUpdate(&proto.VXLANTunnelEndpointRemove{Node: "node3"})
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			rt.checkRoutes("vxlan.calico", []routetable.Target{
				vxlanRoute("172.0.0.2", "10.0.1.0"),
			})
		})

		It("follows pool changes", func() {
			mgr.OnUpdate(&proto.IPAMPoolRemove{Id: "vxlan-cs"})
			mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "vxlan", Pool: &proto.IPAMPool{
				Cidr: "10.0.0.0/16", VxlanMode: "Never", IpipMode: "Always",
			}})
			mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "ipip", Pool: &proto.IPAMPool{
				Cidr: "10.2.0.0/16", VxlanMode: "Always",
			}})
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(rr.srcs(table)).To(ConsistOf("10.2.0.0/16"))
		})

		It("leaves nodes reached without encapsulation to the main table", func() {
			sameSubnet := &proto.RouteUpdate{
				Types:       proto.RouteType_REMOTE_WORKLOAD,
				IpPoolType:  proto.IPPoolType_VXLAN,
				Dst:         "10.1.2.0/26",
				DstNodeName: "node3",
				DstNodeIp:   "172.0.1.3",
				SameSubnet:  true,
			}
			mgr.OnUpdate(sameSubnet)
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			rt.checkRoutes("vxlan.calico", []routetable.Target{
				vxlanRoute("172.0.0.2", "10.0.1.0"),
			})

			mgr.OnUpdate(&proto.RouteRemove{Dst: "10.1.2.0/26"})
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(rt.currentRoutes["vxlan.calico"]).To(HaveLen(2))

			mgr.OnUpdate(sameSubnet)
			sameSubnet = &proto.RouteUpdate{
				Types:       proto.RouteType_REMOTE_WORKLOAD,
				IpPoolType:  proto.IPPoolType_VXLAN,
				Dst:         "10.1.2.0/26",
				DstNodeName: "node3",
				DstNodeIp:   "172.0.1.3",
			}
			mgr.OnUpdate(sameSubnet)
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			Expect(rt.currentRoutes["vxlan.calico"]).To(HaveLen(2))
		})
	})

	It("routes only peers that match the peer selector", func() {
		newMgrSel(true, 4, "vxlan.calico", "has(edge)")
		sendVTEPs()
		sendPools()
		mgr.OnUpdate(&proto.HostMetadataUpdate{Hostname: "node3", Labels: map[string]string{"edge": ""}})
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		rt.checkRoutes("vxlan.calico", []routetable.Target{
			vxlanRoute("172.0.1.3", "10.0.2.0"),
		})

		mgr.OnUpdate(&proto.HostMetadataUpdate{Hostname: "node2", Labels: map[string]string{"edge": ""}})
		mgr.OnUpdate(&proto.HostMetadataRemove{Hostname: "node3"})
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		rt.checkRoutes("vxlan.calico", []routetable.Target{
			vxlanRoute("172.0.0.2", "10.0.1.0"),
		})
	})

	It("adds no rule for a pool that contains this node's IP", func() {
		newMgr(true, 4, "vxlan.calico")
		sendVTEPs()
		sendPools()
		mgr.OnUpdate(&proto.IPAMPoolUpdate{Id: "wide", Pool: &proto.IPAMPool{
			Cidr: "172.0.0.0/16", VxlanMode: "Always",
		}})
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(rr.srcs(table)).To(ConsistOf("10.0.0.0/16", "10.1.0.0/16"))

		mgr.OnUpdate(&proto.VXLANTunnelEndpointRemove{Node: "node1"})
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(rr.srcs(table)).To(ConsistOf("10.0.0.0/16", "10.1.0.0/16", "172.0.0.0/16"))
	})

	It("handles IPv6 VTEPs and pools", func() {
		newMgr(true, 6, "vxlan-v6.calico")
		sendVTEPs()
		sendPools()
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		rt.checkRoutes("vxlan-v6.calico", []routetable.Target{
			vxlanRoute("fd00:172::2", "fd00:10:1::"),
		})
		Expect(rr.srcs(table)).To(ConsistOf("fd00:10::/48"))
	})

	It("programs nothing when disabled, so leftovers are removed", func() {
		newMgr(false, 4, "vxlan.calico")
		sendVTEPs()
		sendPools()
		Expect(mgr.CompleteDeferredWork()).To(Succeed())
		Expect(rt.currentRoutes).To(HaveKeyWithValue("vxlan.calico", BeEmpty()))
		Expect(rr.rules).To(BeEmpty())
		Expect(mgr.GetRouteTableSyncers()).To(ConsistOf(rt))
		Expect(mgr.GetRouteRules()).To(ConsistOf(rr))
	})
})
