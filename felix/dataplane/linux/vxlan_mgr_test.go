// Copyright (c) 2019-2026 Tigera, Inc. All rights reserved.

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
	"context"
	"fmt"
	"net"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"

	bpfnat "github.com/projectcalico/calico/felix/bpf/nat"
	dpsets "github.com/projectcalico/calico/felix/dataplane/ipsets"
	"github.com/projectcalico/calico/felix/dataplane/linux/dataplanedefs"
	"github.com/projectcalico/calico/felix/ip"
	"github.com/projectcalico/calico/felix/netlinkshim/mocknetlink"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/routetable"
	"github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/felix/vxlanfdb"
	"github.com/projectcalico/calico/lib/logrusr"
	"github.com/projectcalico/calico/libcalico-go/lib/health"
)

type mockVXLANFDB struct {
	setVTEPsCalls int
	currentVTEPs  []vxlanfdb.VTEP
}

func (t *mockVXLANFDB) SetVTEPs(targets []vxlanfdb.VTEP) {
	logrus.WithFields(logrus.Fields{
		"targets": targets,
	}).Debug("SetVTEPs")
	t.currentVTEPs = targets
	t.setVTEPsCalls++
}

var _ = DescribeTable("vxlanLinksIncompat",
	func(l1, l2 *netlink.Vxlan, expected string) {
		Expect(vxlanLinksIncompat(l1, l2)).To(Equal(expected))
	},
	Entry("identical legacy devices", &netlink.Vxlan{
		VxlanId: 4096, VtepDevIndex: 2, Port: 4789,
	}, &netlink.Vxlan{
		VxlanId: 4096, VtepDevIndex: 2, Port: 4789,
	}, ""),
	Entry("identical flow-based devices", &netlink.Vxlan{
		FlowBased: true, Port: 4789,
	}, &netlink.Vxlan{
		FlowBased: true, Port: 4789,
	}, ""),
	Entry("legacy to flow-based (iptables to eBPF)", &netlink.Vxlan{
		VxlanId: 4096, VtepDevIndex: 2, Port: 4789,
	}, &netlink.Vxlan{
		FlowBased: true, Port: 4789,
	}, "flow-based mode: false vs true"),
	Entry("flow-based to legacy (eBPF to iptables)", &netlink.Vxlan{
		FlowBased: true, Port: 4789,
	}, &netlink.Vxlan{
		VxlanId: 4096, VtepDevIndex: 2, Port: 4789,
	}, "flow-based mode: true vs false"),
	Entry("flow-based without to with VNI filter (upgrade)", &netlink.Vxlan{
		FlowBased: true, Port: 4789,
	}, &netlink.Vxlan{
		FlowBased: true, VniFilter: true, Port: 4789,
	}, "vni filter: false vs true"),
	Entry("identical VNI-filtering devices", &netlink.Vxlan{
		FlowBased: true, VniFilter: true, Port: 4789,
	}, &netlink.Vxlan{
		FlowBased: true, VniFilter: true, Port: 4789,
	}, ""),
	Entry("VNI mismatch", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789,
	}, &netlink.Vxlan{
		VxlanId: 4097, Port: 4789,
	}, "vni: 4096 vs 4097"),
	Entry("port mismatch", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4790,
	}, "port: 4789 vs 4790"),
	Entry("GBP mismatch", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, GBP: true,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, GBP: false,
	}, "gbp: true vs false"),
	Entry("L2miss mismatch", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, L2miss: true,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, L2miss: false,
	}, "l2miss: true vs false"),
	Entry("identical source-port range", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 49152, PortHigh: 65535,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 49152, PortHigh: 65535,
	}, ""),
	Entry("source-port range mismatch (low)", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 49152, PortHigh: 65535,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 32768, PortHigh: 65535,
	}, "source port range: [49152,65535] vs [32768,65535]"),
	Entry("source-port range mismatch (high)", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 49152, PortHigh: 65535,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 49152, PortHigh: 60000,
	}, "source port range: [49152,65535] vs [49152,60000]"),
	Entry("configured source-port range replaces kernel defaults", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 49152, PortHigh: 65535,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4789,
	}, "source port range: [49152,65535] vs [0,0]"),
	Entry("unset desired source-port range leaves the existing range unchanged", &netlink.Vxlan{
		VxlanId: 4096, Port: 4789,
	}, &netlink.Vxlan{
		VxlanId: 4096, Port: 4789, PortLow: 49152, PortHigh: 65535,
	}, ""),
)

var _ = Describe("VXLANManager", func() {
	var (
		vxlanMgr, vxlanMgrV6   *vxlanManager
		rt                     *mockRouteTable
		fdb                    *mockVXLANFDB
		dataplane, dataplaneV6 *mocknetlink.MockNetlinkDataplane
	)

	BeforeEach(func() {
		rt = &mockRouteTable{
			currentRoutes: map[string][]routetable.Target{},
		}

		fdb = &mockVXLANFDB{}

		opRecorder := logrusr.NewSummarizer("test")

		dataplane = mocknetlink.New()
		_, err := dataplane.NewMockNetlink()
		Expect(err).NotTo(HaveOccurred())
		dataplane.ImmediateLinkUp = true
		eth0 := dataplane.AddIface(2, "eth0", true, true)
		Expect(dataplane.AddrAdd(eth0, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(172, 0, 0, 2)}})).To(Succeed())
		dataplane.ResetDeltas()

		dataplaneV6 = mocknetlink.New()
		_, err = dataplaneV6.NewMockNetlink()
		Expect(err).NotTo(HaveOccurred())
		dataplaneV6.ImmediateLinkUp = true
		eth0V6 := dataplaneV6.AddIface(2, "eth0", true, true)
		Expect(dataplaneV6.AddrAdd(eth0V6, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("fc00:10:96::2")}})).To(Succeed())
		dataplaneV6.ResetDeltas()

		dpConfig := Config{
			MaxIPSetSize:       5,
			Hostname:           "node1",
			ExternalNodesCidrs: []string{"10.0.0.0/24"},
			RulesConfig: rules.Config{
				VXLANVNI:  1,
				VXLANPort: 20,
			},
		}
		vxlanMgr = newVXLANManagerWithShims(
			dpsets.NewMockIPSets(),
			rt,
			fdb,
			dataplanedefs.VXLANIfaceNameV4,
			4,
			4444,
			dpConfig,
			opRecorder,
			dataplane,
		)

		dpConfigV6 := Config{
			MaxIPSetSize:       5,
			Hostname:           "node1",
			ExternalNodesCidrs: []string{"fd00:10:244::/112"},
			RulesConfig: rules.Config{
				VXLANVNI:  1,
				VXLANPort: 20,
			},
		}
		vxlanMgrV6 = newVXLANManagerWithShims(
			dpsets.NewMockIPSets(),
			rt,
			fdb,
			dataplanedefs.VXLANIfaceNameV6,
			6,
			6666,
			dpConfigV6,
			opRecorder,
			dataplaneV6,
		)
	})

	It("successfully adds a route to the parent interface", func() {
		vxlanMgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node1",
			Mac:            "00:0a:74:9d:68:16",
			Ipv4Addr:       "10.0.0.0",
			ParentDeviceIp: "172.0.0.2",
		})

		vxlanMgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node2",
			Mac:            "00:0a:95:9d:68:16",
			Ipv4Addr:       "10.0.80.0/32",
			ParentDeviceIp: "172.0.12.1",
		})

		localVTEP := vxlanMgr.getLocalVTEP()
		Expect(localVTEP).NotTo(BeNil())

		vxlanMgr.routeMgr.OnParentDeviceUpdate("eth0")

		Expect(vxlanMgr.myVTEP).NotTo(BeNil())
		Expect(vxlanMgr.routeMgr.parentDevice).NotTo(BeEmpty())

		parent, err := vxlanMgr.routeMgr.detectParentIface()
		Expect(err).NotTo(HaveOccurred())
		Expect(parent).NotTo(BeNil())

		link, addr, err := vxlanMgr.device(parent)
		Expect(err).NotTo(HaveOccurred())
		Expect(link).NotTo(BeNil())
		Expect(addr).NotTo(BeZero())

		err = vxlanMgr.routeMgr.configureTunnelDevice(link, addr, 50, false)
		Expect(err).NotTo(HaveOccurred())

		Expect(parent).NotTo(BeNil())
		Expect(err).NotTo(HaveOccurred())

		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "172.0.0.1/26",
			DstNodeName: "node2",
			DstNodeIp:   "172.8.8.8",
			SameSubnet:  true,
		})

		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "172.0.0.2/26",
			DstNodeName: "node2",
			DstNodeIp:   "172.8.8.8",
		})

		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "172.0.0.0/26",
			DstNodeName: "node1",
			DstNodeIp:   "172.8.8.8",
			SameSubnet:  true,
		})

		// Borrowed /32 should not be programmed as blackhole.
		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "172.0.0.1/32",
			DstNodeName: "node1",
			DstNodeIp:   "172.8.8.7",
			SameSubnet:  true,
		})

		Expect(rt.currentRoutes["vxlan.calico"]).To(HaveLen(0))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(0))

		err = vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		Expect(rt.currentRoutes["vxlan.calico"]).To(HaveLen(1))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(1))
		Expect(rt.currentRoutes["eth0"]).NotTo(BeNil())

		mac, err := net.ParseMAC("00:0a:95:9d:68:16")
		Expect(err).NotTo(HaveOccurred())
		Expect(fdb.currentVTEPs).To(ConsistOf(vxlanfdb.VTEP{
			HostIP:    ip.FromString("172.0.12.1"),
			TunnelIP:  ip.FromString("10.0.80.0"),
			TunnelMAC: mac,
		}))
		Expect(fdb.setVTEPsCalls).To(Equal(1))
		err = vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())
		Expect(fdb.setVTEPsCalls).To(Equal(1))
	})

	It("successfully adds a IPv6 route to the parent interface", func() {
		vxlanMgrV6.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:             "node1",
			MacV6:            "00:0a:74:9d:68:16",
			Ipv6Addr:         "fd00:10:244::",
			ParentDeviceIpv6: "fc00:10:96::2",
		})

		vxlanMgrV6.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:             "node2",
			MacV6:            "00:0a:95:9d:68:16",
			Ipv6Addr:         "fd00:10:96::/112",
			ParentDeviceIpv6: "fc00:10:10::1",
		})

		localVTEP := vxlanMgrV6.getLocalVTEP()
		Expect(localVTEP).NotTo(BeNil())

		vxlanMgrV6.routeMgr.OnParentDeviceUpdate("eth0")

		Expect(vxlanMgrV6.myVTEP).NotTo(BeNil())
		Expect(vxlanMgrV6.routeMgr.parentDevice).NotTo(BeEmpty())

		parent, err := vxlanMgrV6.routeMgr.detectParentIface()
		Expect(err).NotTo(HaveOccurred())
		Expect(parent).NotTo(BeNil())

		link, addr, err := vxlanMgrV6.device(parent)
		Expect(err).NotTo(HaveOccurred())
		Expect(link).NotTo(BeNil())
		Expect(addr).NotTo(BeZero())

		err = vxlanMgrV6.routeMgr.configureTunnelDevice(link, addr, 50, false)
		Expect(err).NotTo(HaveOccurred())

		Expect(parent).NotTo(BeNil())
		Expect(err).NotTo(HaveOccurred())

		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::1/112",
			DstNodeName: "node2",
			DstNodeIp:   "fc00:10:10::8",
			SameSubnet:  true,
		})

		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::2/112",
			DstNodeName: "node2",
			DstNodeIp:   "fc00:10:10::8",
		})

		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::/112",
			DstNodeName: "node1",
			DstNodeIp:   "fc00:10:10::8",
			SameSubnet:  true,
		})

		// Borrowed /128 should not be programmed as blackhole.
		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::1/128",
			DstNodeName: "node1",
			DstNodeIp:   "fc00:10:10::7",
			SameSubnet:  true,
		})

		Expect(rt.currentRoutes["vxlan-v6.calico"]).To(HaveLen(0))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(0))

		err = vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		Expect(rt.currentRoutes["vxlan-v6.calico"]).To(HaveLen(1))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(1))
		Expect(rt.currentRoutes["eth0"]).NotTo(BeNil())

		mac, err := net.ParseMAC("00:0a:95:9d:68:16")
		Expect(err).NotTo(HaveOccurred())
		Expect(fdb.currentVTEPs).To(ConsistOf(vxlanfdb.VTEP{
			HostIP:    ip.FromString("fc00:10:10::1"),
			TunnelIP:  ip.FromString("fd00:10:96::"),
			TunnelMAC: mac,
		}))
		Expect(fdb.setVTEPsCalls).To(Equal(1))
		err = vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())
		Expect(fdb.setVTEPsCalls).To(Equal(1))
	})

	It("should fall back to programming tunneled routes if the parent device is not known", func() {
		parentNameC := make(chan string)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go vxlanMgr.keepVXLANDeviceInSync(ctx, 1400, false, 1*time.Second, parentNameC)

		By("Sending another node's VTEP and route.")
		vxlanMgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node2",
			Mac:            "00:0a:95:9d:68:16",
			Ipv4Addr:       "10.0.80.0/32",
			ParentDeviceIp: "172.0.12.1",
		})
		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "172.0.0.1/26",
			DstNodeName: "node2",
			DstNodeIp:   "172.8.8.8",
			SameSubnet:  true,
		})

		err := vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())
		Expect(vxlanMgr.routeMgr.routesDirty).To(BeFalse())
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4]).To(HaveLen(1))

		By("Sending another local VTEP.")
		vxlanMgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node1",
			Mac:            "00:0a:74:9d:68:16",
			Ipv4Addr:       "10.0.0.0",
			ParentDeviceIp: "172.0.0.2",
		})
		localVTEP := vxlanMgr.getLocalVTEP()
		Expect(localVTEP).NotTo(BeNil())

		// Note: parent name is sent after configuration so this receive
		// ensures we don't race.
		Eventually(parentNameC, "2s").Should(Receive(Equal("eth0")))
		vxlanMgr.routeMgr.OnParentDeviceUpdate("eth0")

		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		err = vxlanMgr.CompleteDeferredWork()

		Expect(err).NotTo(HaveOccurred())
		Expect(vxlanMgr.routeMgr.routesDirty).To(BeFalse())
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(1))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4]).To(HaveLen(0))
	})

	It("IPv6: should fall back to programming tunneled routes if the parent device is not known", func() {
		parentNameC := make(chan string)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go vxlanMgrV6.keepVXLANDeviceInSync(ctx, 1400, false, 1*time.Second, parentNameC)

		By("Sending another node's VTEP and route.")
		vxlanMgrV6.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:             "node2",
			MacV6:            "00:0a:95:9d:68:16",
			Ipv6Addr:         "fd00:10:96::/112",
			ParentDeviceIpv6: "fc00:10:10::1",
		})
		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::1/112",
			DstNodeName: "node2",
			DstNodeIp:   "fc00:10:10::8",
			SameSubnet:  true,
		})

		err := vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())
		Expect(vxlanMgrV6.routeMgr.routesDirty).To(BeFalse())
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6]).To(HaveLen(1))

		By("Sending another local VTEP.")
		vxlanMgrV6.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:             "node1",
			MacV6:            "00:0a:74:9d:68:16",
			Ipv6Addr:         "fd00:10:244::",
			ParentDeviceIpv6: "fc00:10:96::2",
		})
		localVTEP := vxlanMgrV6.getLocalVTEP()
		Expect(localVTEP).NotTo(BeNil())

		// Note: parent name is sent after configuration so this receive
		// ensures we don't race.
		Eventually(parentNameC, "2s").Should(Receive(Equal("eth0")))
		vxlanMgrV6.routeMgr.OnParentDeviceUpdate("eth0")

		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		err = vxlanMgrV6.CompleteDeferredWork()

		Expect(err).NotTo(HaveOccurred())
		Expect(vxlanMgrV6.routeMgr.routesDirty).To(BeFalse())
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(1))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6]).To(HaveLen(0))
	})

	It("should program directly connected routes for remote VTEPs with borrowed IP addresses", func() {
		By("Sending a borrowed tunnel IP address")
		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_TUNNEL,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "10.0.1.1/32",
			DstNodeName: "node2",
			DstNodeIp:   "172.16.0.1",
			Borrowed:    true,
		})

		err := vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect a directly connected route to the borrowed IP.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4]).To(HaveLen(1))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4][0]).To(Equal(
			routetable.Target{
				RouteKey: routetable.RouteKey{
					CIDR: ip.MustParseCIDROrIP("10.0.1.1/32"),
				},
				MTU: 4444,
			}))

		// Delete the route.
		vxlanMgr.OnUpdate(&proto.RouteRemove{
			Dst: "10.0.1.1/32",
		})

		err = vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect no routes.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4]).To(HaveLen(0))
	})

	It("IPv6: should program directly connected routes for remote VTEPs with borrowed IP addresses", func() {
		By("Sending a borrowed tunnel IP address")
		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_TUNNEL,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::1/112",
			DstNodeName: "node2",
			DstNodeIp:   "fc00:10:10::8",
			Borrowed:    true,
		})

		err := vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect a directly connected route to the borrowed IP.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6]).To(HaveLen(1))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6][0]).To(Equal(
			routetable.Target{
				RouteKey: routetable.RouteKey{
					CIDR: ip.MustParseCIDROrIP("fc00:10:244::1/112"),
				},
				MTU: 6666,
			}))

		// Delete the route.
		vxlanMgrV6.OnUpdate(&proto.RouteRemove{
			Dst: "fc00:10:244::1/112",
		})

		err = vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect no routes.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6]).To(HaveLen(0))
	})

	It("should only program black hole routes for local endpoints", func() {
		vxlanMgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node1",
			Mac:            "00:0a:74:9d:68:16",
			Ipv4Addr:       "10.0.0.0",
			ParentDeviceIp: "172.0.0.2",
		})

		vxlanMgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node2",
			Mac:            "00:0a:95:9d:68:16",
			Ipv4Addr:       "10.0.80.0/32",
			ParentDeviceIp: "172.0.12.1",
		})

		localVTEP := vxlanMgr.getLocalVTEP()
		Expect(localVTEP).NotTo(BeNil())

		vxlanMgr.routeMgr.OnParentDeviceUpdate("eth0")

		Expect(vxlanMgr.myVTEP).NotTo(BeNil())
		Expect(vxlanMgr.routeMgr.parentDevice).NotTo(BeEmpty())

		parent, err := vxlanMgr.routeMgr.detectParentIface()
		Expect(err).NotTo(HaveOccurred())
		Expect(parent).NotTo(BeNil())

		link, addr, err := vxlanMgr.device(parent)
		Expect(err).NotTo(HaveOccurred())
		Expect(link).NotTo(BeNil())
		Expect(addr).NotTo(BeZero())

		err = vxlanMgr.routeMgr.configureTunnelDevice(link, addr, 50, false)
		Expect(err).NotTo(HaveOccurred())

		Expect(parent).NotTo(BeNil())
		Expect(err).NotTo(HaveOccurred())

		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "172.0.0.0/26",
			DstNodeName: "node1",
			DstNodeIp:   "172.8.8.8",
			SameSubnet:  true,
		})

		// Borrowed /32 should not be programmed as blackhole.
		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "172.0.0.1/32",
			DstNodeName: "node1",
			DstNodeIp:   "172.8.8.7",
			SameSubnet:  true,
		})

		Expect(rt.currentRoutes["vxlan.calico"]).To(HaveLen(0))
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(0))

		err = vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		Expect(rt.currentRoutes["vxlan.calico"]).To(HaveLen(0))
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(1)) // Black hole route
	})

	It("IPv6: should only program black hole routes for local endpoints", func() {
		vxlanMgrV6.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:             "node1",
			MacV6:            "00:0a:74:9d:68:16",
			Ipv6Addr:         "fd00:10:244::",
			ParentDeviceIpv6: "fc00:10:96::2",
		})

		vxlanMgrV6.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:             "node2",
			MacV6:            "00:0a:95:9d:68:16",
			Ipv6Addr:         "fd00:10:96::/112",
			ParentDeviceIpv6: "fc00:10:10::1",
		})

		localVTEP := vxlanMgrV6.getLocalVTEP()
		Expect(localVTEP).NotTo(BeNil())

		vxlanMgrV6.routeMgr.OnParentDeviceUpdate("eth0")

		Expect(vxlanMgrV6.myVTEP).NotTo(BeNil())
		Expect(vxlanMgrV6.routeMgr.parentDevice).NotTo(BeEmpty())

		parent, err := vxlanMgrV6.routeMgr.detectParentIface()
		Expect(err).NotTo(HaveOccurred())
		Expect(parent).NotTo(BeNil())

		link, addr, err := vxlanMgrV6.device(parent)
		Expect(err).NotTo(HaveOccurred())
		Expect(link).NotTo(BeNil())
		Expect(addr).NotTo(BeZero())

		err = vxlanMgrV6.routeMgr.configureTunnelDevice(link, addr, 50, false)
		Expect(err).NotTo(HaveOccurred())

		Expect(parent).NotTo(BeNil())
		Expect(err).NotTo(HaveOccurred())

		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::/112",
			DstNodeName: "node1",
			DstNodeIp:   "fc00:10:10::8",
			SameSubnet:  true,
		})

		// Borrowed /128 should not be programmed as blackhole.
		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_LOCAL_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::1/128",
			DstNodeName: "node1",
			DstNodeIp:   "fc00:10:10::7",
			SameSubnet:  true,
		})

		Expect(rt.currentRoutes["vxlan-v6.calico"]).To(HaveLen(0))
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(0))

		err = vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		Expect(rt.currentRoutes["vxlan-v6.calico"]).To(HaveLen(0))
		Expect(rt.currentRoutes["eth0"]).To(HaveLen(0))
		Expect(rt.currentRoutes[routetable.InterfaceNone]).To(HaveLen(1)) // Black hole route
	})

	It("should program directly connected routes for remote VTEPs", func() {
		By("Sending a non-borrowed tunnel IP address")
		vxlanMgr.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_TUNNEL | proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "10.0.1.1/32",
			DstNodeName: "node2",
			DstNodeIp:   "172.16.0.1",
			Borrowed:    false,
		})

		err := vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect a directly connected route for the remote VTEP.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4]).To(HaveLen(1))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4][0]).To(Equal(
			routetable.Target{
				RouteKey: routetable.RouteKey{
					CIDR: ip.MustParseCIDROrIP("10.0.1.1/32"),
				},
				MTU: 4444,
			}))

		// Delete the route.
		vxlanMgr.OnUpdate(&proto.RouteRemove{
			Dst: "10.0.1.1/32",
		})

		err = vxlanMgr.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect no routes.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV4]).To(HaveLen(0))
	})

	It("IPv6: should program directly connected routes for remote VTEPs", func() {
		By("Sending a non-borrowed tunnel IP address")
		vxlanMgrV6.OnUpdate(&proto.RouteUpdate{
			Types:       proto.RouteType_REMOTE_TUNNEL | proto.RouteType_REMOTE_WORKLOAD,
			IpPoolType:  proto.IPPoolType_VXLAN,
			Dst:         "fc00:10:244::1/112",
			DstNodeName: "node2",
			DstNodeIp:   "fc00:10:10::8",
			Borrowed:    false,
		})

		err := vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect a directly connected route for the remote VTEP.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6]).To(HaveLen(1))
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6][0]).To(Equal(
			routetable.Target{
				RouteKey: routetable.RouteKey{
					CIDR: ip.MustParseCIDROrIP("fc00:10:244::1/112"),
				},
				MTU: 6666,
			}))

		// Delete the route.
		vxlanMgrV6.OnUpdate(&proto.RouteRemove{
			Dst: "fc00:10:244::1/112",
		})

		err = vxlanMgrV6.CompleteDeferredWork()
		Expect(err).NotTo(HaveOccurred())

		// Expect no routes.
		Expect(rt.currentRoutes[dataplanedefs.VXLANIfaceNameV6]).To(HaveLen(0))
	})

	DescribeTable("reconciles the VXLAN source-port range on an existing device",
		func(ipVersion uint8) {
			mgr, dp := vxlanMgr, dataplane
			if ipVersion == 6 {
				mgr, dp = vxlanMgrV6, dataplaneV6
			}
			mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
				Node:             "node1",
				Mac:              "00:0a:74:9d:68:16",
				MacV6:            "00:0a:74:9d:68:17",
				Ipv4Addr:         "10.0.0.0",
				Ipv6Addr:         "fd00:10:244::",
				ParentDeviceIp:   "172.0.0.2",
				ParentDeviceIpv6: "fc00:10:96::2",
			})
			mgr.routeMgr.OnParentDeviceUpdate("eth0")
			parent, err := mgr.routeMgr.detectParentIface()
			Expect(err).NotTo(HaveOccurred())

			link, addr, err := mgr.device(parent)
			Expect(err).NotTo(HaveOccurred())
			Expect(mgr.routeMgr.configureTunnelDevice(link, addr, 1450, false)).To(Succeed())
			actual, err := dp.LinkByName(mgr.vxlanDevice)
			Expect(err).NotTo(HaveOccurred())
			Expect(actual.(*netlink.Vxlan).PortLow).To(BeZero())
			Expect(actual.(*netlink.Vxlan).PortHigh).To(BeZero())
			dp.ResetDeltas()

			mgr.vxlanSrcPortMin = 50000
			mgr.vxlanSrcPortMax = 50001
			link, addr, err = mgr.device(parent)
			Expect(err).NotTo(HaveOccurred())
			Expect(mgr.routeMgr.configureTunnelDevice(link, addr, 1450, false)).To(Succeed())
			Expect(dp.NumLinkAddCalls).To(Equal(1))
			Expect(dp.NumLinkDeleteCalls).To(Equal(1))
			actual, err = dp.LinkByName(mgr.vxlanDevice)
			Expect(err).NotTo(HaveOccurred())
			Expect(actual.(*netlink.Vxlan).PortLow).To(Equal(50000))
			Expect(actual.(*netlink.Vxlan).PortHigh).To(Equal(50001))
			dp.ResetDeltas()

			Expect(mgr.routeMgr.configureTunnelDevice(link, addr, 1450, false)).To(Succeed())
			Expect(dp.NumLinkAddCalls).To(BeZero())
			Expect(dp.NumLinkDeleteCalls).To(BeZero())

			mgr.vxlanSrcPortMin = 0
			mgr.vxlanSrcPortMax = 0
			link, addr, err = mgr.device(parent)
			Expect(err).NotTo(HaveOccurred())
			Expect(mgr.routeMgr.configureTunnelDevice(link, addr, 1450, false)).To(Succeed())
			Expect(dp.NumLinkAddCalls).To(BeZero())
			Expect(dp.NumLinkDeleteCalls).To(BeZero())
			actual, err = dp.LinkByName(mgr.vxlanDevice)
			Expect(err).NotTo(HaveOccurred())
			Expect(actual.(*netlink.Vxlan).PortLow).To(Equal(50000))
			Expect(actual.(*netlink.Vxlan).PortHigh).To(Equal(50001))
		},
		Entry("IPv4", uint8(4)),
		Entry("IPv6", uint8(6)),
	)

	It("plumbs the VXLAN source-port range into the netlink device", func() {
		// Re-create the manager with a configured port range. Avoid using
		// the BeforeEach-provided manager since we want different config.
		dataplane := mocknetlink.New()
		_, err := dataplane.NewMockNetlink()
		Expect(err).NotTo(HaveOccurred())
		dataplane.ImmediateLinkUp = true
		eth0 := dataplane.AddIface(2, "eth0", true, true)
		Expect(dataplane.AddrAdd(eth0, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(172, 0, 0, 2)}})).To(Succeed())
		dataplane.ResetDeltas()

		dpConfig := Config{
			MaxIPSetSize:       5,
			Hostname:           "node1",
			ExternalNodesCidrs: []string{"10.0.0.0/24"},
			VXLANSrcPortMin:    49152,
			VXLANSrcPortMax:    65535,
			RulesConfig: rules.Config{
				VXLANVNI:  1,
				VXLANPort: 20,
			},
		}
		mgr := newVXLANManagerWithShims(
			dpsets.NewMockIPSets(),
			rt,
			fdb,
			dataplanedefs.VXLANIfaceNameV4,
			4,
			4444,
			dpConfig,
			logrusr.NewSummarizer("test"),
			dataplane,
		)

		mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node1",
			Mac:            "00:0a:74:9d:68:16",
			Ipv4Addr:       "10.0.0.0",
			ParentDeviceIp: "172.0.0.2",
		})
		mgr.routeMgr.OnParentDeviceUpdate("eth0")

		parent, err := mgr.routeMgr.detectParentIface()
		Expect(err).NotTo(HaveOccurred())
		Expect(parent).NotTo(BeNil())

		link, _, err := mgr.device(parent)
		Expect(err).NotTo(HaveOccurred())
		Expect(link).NotTo(BeNil())
		vxlan, ok := link.(*netlink.Vxlan)
		Expect(ok).To(BeTrue())
		Expect(vxlan.PortLow).To(Equal(49152))
		Expect(vxlan.PortHigh).To(Equal(65535))
	})
})

var _ = Describe("VXLANManager in BPF mode", func() {
	var (
		dataplane *mocknetlink.MockNetlinkDataplane
		dpConfig  Config
	)

	BeforeEach(func() {
		dataplane = mocknetlink.New()
		_, err := dataplane.NewMockNetlink()
		Expect(err).NotTo(HaveOccurred())
		dataplane.ImmediateLinkUp = true
		eth0 := dataplane.AddIface(2, "eth0", true, true)
		Expect(dataplane.AddrAdd(eth0, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(172, 0, 0, 2)}})).To(Succeed())
		dataplane.ResetDeltas()

		dpConfig = Config{
			MaxIPSetSize:     5,
			Hostname:         "node1",
			BPFEnabled:       true,
			HealthAggregator: health.NewHealthAggregator(),
			RulesConfig: rules.Config{
				VXLANVNI:  4096,
				VXLANPort: 4789,
			},
		}
	})

	newMgr := func(opts ...vxlanMgrOption) *vxlanManager {
		mgr := newVXLANManagerWithShims(
			dpsets.NewMockIPSets(),
			&mockRouteTable{currentRoutes: map[string][]routetable.Target{}},
			&mockVXLANFDB{},
			dataplanedefs.VXLANIfaceNameV4,
			4,
			0,
			dpConfig,
			logrusr.NewSummarizer("test"),
			dataplane,
			opts...,
		)
		mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
			Node:           "node1",
			Mac:            "00:0a:74:9d:68:16",
			Ipv4Addr:       "10.0.0.0",
			ParentDeviceIp: "172.0.0.2",
		})
		mgr.routeMgr.OnParentDeviceUpdate("eth0")
		return mgr
	}

	configure := func(mgr *vxlanManager) error {
		parent, err := mgr.routeMgr.detectParentIface()
		Expect(err).NotTo(HaveOccurred())
		link, addr, err := mgr.device(parent)
		Expect(err).NotTo(HaveOccurred())
		return mgr.routeMgr.configureTunnelDevice(link, addr, 0, false)
	}

	configureDevice := func(opts ...vxlanMgrOption) error {
		return configure(newMgr(opts...))
	}

	withVNIFilter := func() vxlanMgrOption {
		return vxlanMgrWithVNIFilter(bpfOverlayTunnelID(&dpConfig.RulesConfig))
	}

	vxlanDevice := func() (*netlink.Vxlan, *mocknetlink.MockLink) {
		ml := dataplane.NameToLink[dataplanedefs.VXLANIfaceNameV4]
		Expect(ml).NotTo(BeNil())
		vx, ok := ml.ConcreteLink.(*netlink.Vxlan)
		Expect(ok).To(BeTrue())
		return vx, ml
	}

	addOtherDevice := func(vni uint32) *netlink.Vxlan {
		la := netlink.NewLinkAttrs()
		la.Name = "vxlan-other"
		other := &netlink.Vxlan{LinkAttrs: la, FlowBased: true, VniFilter: true, Port: 4789}
		Expect(dataplane.LinkAdd(other)).To(Succeed())
		Expect(dataplane.BridgeVniAdd(other, vni)).To(Succeed())
		return other
	}

	expectReady := func() {
		summary := dpConfig.HealthAggregator.Summary()
		ExpectWithOffset(1, summary.Ready).To(BeTrue(), summary.Detail)
	}

	expectNotReady := func(detail string) {
		summary := dpConfig.HealthAggregator.Summary()
		ExpectWithOffset(1, summary.Ready).To(BeFalse())
		ExpectWithOffset(1, summary.Detail).To(ContainSubstring(detail))
	}

	addExistingDevice := func(vniFilter bool, vnis ...uint32) {
		la := netlink.NewLinkAttrs()
		la.Name = dataplanedefs.VXLANIfaceNameV4
		la.Index = 7 // Distinct from the mock's counter-based indexes, which restart on ResetDeltas.
		vx := &netlink.Vxlan{LinkAttrs: la, FlowBased: true, VniFilter: vniFilter, Port: 4789}
		Expect(dataplane.LinkAdd(vx)).To(Succeed())
		for _, vni := range vnis {
			Expect(dataplane.BridgeVniAdd(vx, vni)).To(Succeed())
		}
		dataplane.ResetDeltas()
	}

	Describe("IPv6 neighbours on the shared dual-stack device", func() {
		newV6Mgr := func(fdb *mockVXLANFDB, opts ...vxlanMgrOption) *vxlanManager {
			mgr := newVXLANManagerWithShims(
				dpsets.NewMockIPSets(),
				&mockRouteTable{currentRoutes: map[string][]routetable.Target{}},
				fdb,
				dataplanedefs.VXLANIfaceNameV4,
				6,
				0,
				dpConfig,
				logrusr.NewSummarizer("test"),
				dataplane,
				opts...,
			)
			mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
				Node:             "node2",
				Mac:              "00:0a:95:9d:68:16",
				Ipv4Addr:         "10.0.80.0",
				ParentDeviceIp:   "172.0.0.3",
				MacV6:            "00:0a:95:9d:68:26",
				Ipv6Addr:         "fd00:10:244::",
				ParentDeviceIpv6: "fc00:10:96::3",
			})
			mgr.OnUpdate(&proto.VXLANTunnelEndpointUpdate{
				Node:             "node3",
				MacV6:            "00:0a:95:9d:68:36",
				Ipv6Addr:         "fd00:10:245::",
				ParentDeviceIpv6: "fc00:10:96::4",
			})
			Expect(mgr.CompleteDeferredWork()).To(Succeed())
			return mgr
		}

		macsByNode := func(fdb *mockVXLANFDB) map[string]string {
			macs := map[string]string{}
			for _, v := range fdb.currentVTEPs {
				macs[v.HostIP.String()] = v.TunnelMAC.String()
			}
			return macs
		}

		It("uses the IPv4 VTEP MAC, which is the MAC of the remote device", func() {
			fdb := &mockVXLANFDB{}
			newV6Mgr(fdb, vxlanMgrWithDualStack())
			Expect(macsByNode(fdb)).To(Equal(map[string]string{
				"fc00:10:96::3": "00:0a:95:9d:68:16",
				// An IPv6-only node has no IPv4 VTEP; its device has the IPv6 MAC.
				"fc00:10:96::4": "00:0a:95:9d:68:36",
			}))
		})

		It("uses the IPv6 VTEP MAC without an IPv4 VXLAN device", func() {
			fdb := &mockVXLANFDB{}
			newV6Mgr(fdb)
			Expect(macsByNode(fdb)).To(Equal(map[string]string{
				"fc00:10:96::3": "00:0a:95:9d:68:26",
				"fc00:10:96::4": "00:0a:95:9d:68:36",
			}))
		})
	})

	It("creates a plain flow-based device without the VNI filter option", func() {
		Expect(configureDevice()).To(Succeed())
		vx, ml := vxlanDevice()
		Expect(vx.FlowBased).To(BeTrue())
		Expect(vx.VniFilter).To(BeFalse())
		Expect(ml.VNIs).To(BeNil())
	})

	It("creates a VNI-filtering device that accepts only the overlay and NAT VNIs", func() {
		Expect(configureDevice(withVNIFilter())).To(Succeed())
		vx, ml := vxlanDevice()
		Expect(vx.FlowBased).To(BeTrue())
		Expect(vx.VniFilter).To(BeTrue())
		Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(4096), bpfnat.NodePortVXLANTunnelVNI))
		expectReady()
	})

	DescribeTable("filters on the BPF tunnel ID when another overlay is enabled",
		func(enable func(rc *rules.Config)) {
			enable(&dpConfig.RulesConfig)
			Expect(configureDevice(withVNIFilter())).To(Succeed())
			_, ml := vxlanDevice()
			Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(1), bpfnat.NodePortVXLANTunnelVNI))
		},
		Entry("IPIP", func(rc *rules.Config) { rc.IPIPEnabled = true }),
		Entry("WireGuard", func(rc *rules.Config) { rc.WireguardEnabled = true }),
		Entry("WireGuard v6", func(rc *rules.Config) { rc.WireguardEnabledV6 = true }),
	)

	Describe("reporting the device ifindex", func() {
		var reported []string
		withCallback := func() vxlanMgrOption {
			return vxlanMgrWithTunnelIfindexCallback(func(device string, ifindex int) {
				reported = append(reported, fmt.Sprintf("%s %d deletes=%d", device, ifindex, dataplane.NumLinkDeleteCalls))
			})
		}
		report := func(ifindex, deletes int) string {
			return fmt.Sprintf("%s %d deletes=%d", dataplanedefs.VXLANIfaceNameV4, ifindex, deletes)
		}
		BeforeEach(func() {
			reported = nil
		})

		It("reports the old device before deleting it to add the VNI filter, then the new one", func() {
			addExistingDevice(false)
			_, old := vxlanDevice()
			mgr := newMgr(withVNIFilter(), withCallback())
			mgr.routeMgr.allowVNIFilterRecreate()
			Expect(configure(mgr)).To(Succeed())
			_, ml := vxlanDevice()
			Expect(ml.LinkAttrs.Index).NotTo(Equal(old.LinkAttrs.Index))
			Expect(reported).To(Equal([]string{report(old.LinkAttrs.Index, 0), report(ml.LinkAttrs.Index, 1)}))
		})

		It("reports the device recreated after someone deleted it", func() {
			mgr := newMgr(withVNIFilter(), withCallback())
			Expect(configure(mgr)).To(Succeed())
			_, old := vxlanDevice()

			Expect(dataplane.LinkDel(old)).To(Succeed())
			Expect(configure(mgr)).To(Succeed())
			_, ml := vxlanDevice()
			Expect(reported).To(Equal([]string{report(old.LinkAttrs.Index, 0), report(ml.LinkAttrs.Index, 1)}))
		})

		It("reports an unchanged device once", func() {
			addExistingDevice(true, 4096, bpfnat.NodePortVXLANTunnelVNI)
			mgr := newMgr(withVNIFilter(), withCallback())
			Expect(configure(mgr)).To(Succeed())
			Expect(configure(mgr)).To(Succeed())
			Expect(reported).To(Equal([]string{report(7, 0)}))
		})
	})

	Describe("deferring the VNI filter recreate", func() {
		var reported []int
		newDeferringMgr := func() *vxlanManager {
			return newMgr(withVNIFilter(),
				vxlanMgrWithTunnelIfindexCallback(func(_ string, ifindex int) {
					reported = append(reported, ifindex)
				}))
		}
		BeforeEach(func() {
			reported = nil
		})

		It("keeps an unfiltered device until allowed, then recreates it with the filter", func() {
			addExistingDevice(false)
			_, old := vxlanDevice()
			mgr := newDeferringMgr()

			Expect(configure(mgr)).To(Succeed())
			Expect(dataplane.NumLinkDeleteCalls).To(BeZero())
			Expect(dataplane.NumBridgeVniListCalls).To(BeZero())
			vx, _ := vxlanDevice()
			Expect(vx.VniFilter).To(BeFalse())

			mgr.routeMgr.allowVNIFilterRecreate()
			Expect(mgr.routeMgr.tunnelChangedC).To(HaveLen(1), "device thread should be kicked")
			Expect(configure(mgr)).To(Succeed())
			Expect(dataplane.NumLinkDeleteCalls).To(Equal(1))
			vx, ml := vxlanDevice()
			Expect(vx.VniFilter).To(BeTrue())
			Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(4096), bpfnat.NodePortVXLANTunnelVNI))
			Expect(reported).To(Equal([]int{old.LinkAttrs.Index, ml.LinkAttrs.Index}))
		})

		It("recreates at once when something else mismatches too", func() {
			la := netlink.NewLinkAttrs()
			la.Name = dataplanedefs.VXLANIfaceNameV4
			la.Index = 7
			Expect(dataplane.LinkAdd(&netlink.Vxlan{LinkAttrs: la, FlowBased: true, Port: 4790})).To(Succeed())
			dataplane.ResetDeltas()

			Expect(configure(newDeferringMgr())).To(Succeed())
			Expect(dataplane.NumLinkDeleteCalls).To(Equal(1))
			vx, _ := vxlanDevice()
			Expect(vx.VniFilter).To(BeTrue())
		})
	})

	It("removes stale VNIs from an existing VNI-filtering device", func() {
		addExistingDevice(true, 4096, 7777)
		Expect(configureDevice(withVNIFilter())).To(Succeed())
		Expect(dataplane.NumLinkDeleteCalls).To(Equal(0))
		_, ml := vxlanDevice()
		Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(4096), bpfnat.NodePortVXLANTunnelVNI))
	})

	It("removes a stale VNI range in one call", func() {
		addExistingDevice(true, 4096)
		vx := dataplane.NameToLink[dataplanedefs.VXLANIfaceNameV4].ConcreteLink
		Expect(dataplane.BridgeVniAddRange(vx, 1, 100000)).To(Succeed())
		dataplane.ResetDeltas()

		Expect(configureDevice(withVNIFilter())).To(Succeed())
		Expect(dataplane.NumBridgeVniDelCalls).To(Equal(1))
		_, ml := vxlanDevice()
		Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(4096), bpfnat.NodePortVXLANTunnelVNI))
	})

	It("keeps a range that holds only wanted VNIs", func() {
		dpConfig.RulesConfig.VXLANVNI = 0xca11bf
		addExistingDevice(true, 0xca11bf, bpfnat.NodePortVXLANTunnelVNI)
		Expect(configureDevice(withVNIFilter())).To(Succeed())
		Expect(dataplane.NumBridgeVniDelCalls).To(Equal(0))
		_, ml := vxlanDevice()
		Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(0xca11bf), bpfnat.NodePortVXLANTunnelVNI))
	})

	It("restores a VNI removed from the live device", func() {
		mgr := newMgr(withVNIFilter())
		Expect(configure(mgr)).To(Succeed())

		vx, ml := vxlanDevice()
		Expect(dataplane.BridgeVniDel(vx, 4096)).To(Succeed())
		dataplane.ResetDeltas()

		Expect(configure(mgr)).To(Succeed())
		Expect(dataplane.NumLinkDeleteCalls).To(Equal(0))
		Expect(dataplane.NumBridgeVniListCalls).To(Equal(1))
		Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(4096), bpfnat.NodePortVXLANTunnelVNI))
	})

	It("keeps an unfiltered device when the kernel ignores the VNI filter", func() {
		dataplane.KernelLacksVniFilter = true
		mgr := newMgr(withVNIFilter())
		Expect(configure(mgr)).To(Succeed())
		deletes := dataplane.NumLinkDeleteCalls

		Expect(configure(mgr)).To(Succeed())
		Expect(dataplane.NumLinkDeleteCalls).To(Equal(deletes), "device should not be recreated again")
		Expect(dataplane.NumBridgeVniListCalls).To(BeZero())
		Expect(mgr.routeMgr.vniFilterSupported).To(BeFalse(), "the filter dropped by the kernel is noticed, so a new device is not deferred")
		vx, _ := vxlanDevice()
		Expect(vx.VniFilter).To(BeFalse())
	})

	DescribeTable("rejects an overlay VNI that the VNI filter can't hold",
		func(vni int, reason string) {
			logs := captureLogs()
			dpConfig.RulesConfig.VXLANVNI = vni
			mgr := newMgr(withVNIFilter())
			expectNotReady(reason)
			Expect(countLogs(logs, logrus.ErrorLevel,
				"Invalid VXLANVNI; VXLAN traffic between nodes will fail until VXLANVNI is changed.")).To(Equal(1))

			Expect(configure(mgr)).To(Succeed(), "the device should still come up for NodePort forwarding")
			_, ml := vxlanDevice()
			Expect(ml.VNIs.Slice()).To(ConsistOf(bpfnat.NodePortVXLANTunnelVNI))
			expectNotReady(reason)
		},
		Entry("zero", 0, "VXLANVNI 0 is not supported by the eBPF dataplane"),
		Entry("NodePort VNI", int(bpfnat.NodePortVXLANTunnelVNI),
			"VXLANVNI 13242816 is reserved by the eBPF dataplane for NodePort forwarding"),
	)

	It("ignores VXLANVNI 0 when the overlay uses the shared IPIP/WireGuard tunnel ID", func() {
		dpConfig.RulesConfig.VXLANVNI = 0
		dpConfig.RulesConfig.IPIPEnabled = true
		Expect(configureDevice(withVNIFilter())).To(Succeed())
		_, ml := vxlanDevice()
		Expect(ml.VNIs.Slice()).To(ConsistOf(uint32(1), bpfnat.NodePortVXLANTunnelVNI))
		expectReady()
	})

	It("names the conflict when another device on the port owns the overlay VNI", func() {
		addOtherDevice(4096)

		Expect(configureDevice(withVNIFilter())).To(MatchError(
			ContainSubstring("VNI 4096 is already used by another VXLAN device on port 4789; change VXLANVNI")))
		expectNotReady("VNI 4096 is already used")
	})

	It("names the reserved NodePort VNI when another device on the port owns it, until it is freed", func() {
		other := addOtherDevice(bpfnat.NodePortVXLANTunnelVNI)
		mgr := newMgr(withVNIFilter())

		err := configure(mgr)
		Expect(err).To(MatchError(ContainSubstring(
			"VNI 13242816, reserved by the eBPF dataplane for NodePort forwarding, is already used by another VXLAN device on port 4789")))
		Expect(err.Error()).NotTo(ContainSubstring("VXLANVNI"))
		expectNotReady("VNI 13242816, reserved by the eBPF dataplane for NodePort forwarding")

		Expect(dataplane.BridgeVniDel(other, bpfnat.NodePortVXLANTunnelVNI)).To(Succeed())
		Expect(configure(mgr)).To(Succeed())
		expectReady()
	})

	It("returns an error if the VNI filter cannot be listed", func() {
		dataplane.FailuresToSimulate = mocknetlink.FailNextBridgeVni
		Expect(configureDevice(withVNIFilter())).To(MatchError(ContainSubstring("VNI filter")))
	})
})
