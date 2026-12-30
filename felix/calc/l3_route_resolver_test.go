// Copyright (c) 2022-2026 Tigera, Inc. All rights reserved.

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

package calc

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"

	"github.com/projectcalico/calico/felix/ip"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/encap"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	"github.com/projectcalico/calico/libcalico-go/lib/net"
)

var _ = Describe("L3RouteResolver", func() {
	Describe("L3RouteResolver UTs", func() {
		var l3RR *L3RouteResolver
		var eventBuf rtEventsMock

		BeforeEach(func() {
			eventBuf = make(rtEventsMock, 100)
			l3RR = NewL3RouteResolver("test-hostname", eventBuf, "CalicoIPAM")
			l3RR.OnAlive = func() {}
		})

		It("onNodeUpdate should add entries to the correct IP version tries", func() {
			Expect(l3RR.trie.v4T).To(Equal(&ip.CIDRTrie{}))
			Expect(l3RR.trie.v6T).To(Equal(&ip.CIDRTrie{}))

			nodeInfo := &l3rrNodeInfo{
				V4Addr: ip.FromString("192.168.0.1").(ip.V4Addr),
				V6Addr: ip.FromString("dead:beef::1").(ip.V6Addr),
			}

			l3RR.onNodeUpdate("nodeName1", nodeInfo)

			ri := RouteInfo{}
			ri.Host.NodeNames = []string{"nodeName1"}

			expectedV4T := &ip.CIDRTrie{}
			cidrV4, _ := ip.CIDRFromString("192.168.0.1/32")
			expectedV4T.Update(cidrV4, ri)
			Expect(l3RR.trie.v4T).To(Equal(expectedV4T))

			expectedV6T := &ip.CIDRTrie{}
			cidrV6, _ := ip.CIDRFromString("dead:beef::1/128")
			expectedV6T.Update(cidrV6, ri)
			Expect(l3RR.trie.v6T).To(Equal(expectedV6T))
		})

		It("should add crossSubnet routes in pure V6 env", func() {
			cidr, _ := ip.CIDRFromString("dead:beef::/122")
			ipnet := net.IPNet{IPNet: cidr.ToIPNet()}
			v1Pool := model.IPPool{
				CIDR:      ipnet,
				VXLANMode: encap.CrossSubnet,
			}

			l3RR.OnPoolUpdate(api.Update{
				KVPair: model.KVPair{
					Key:   model.IPPoolKey{CIDR: model.PrefixFromIPNet(v1Pool.CIDR)},
					Value: &v1Pool,
				},
			})

			cidr, _ = ip.CIDRFromString("abcd:eeee::/32")
			nodeInfo := &l3rrNodeInfo{
				V6Addr:      ip.FromString("abcd:eeee::1").(ip.V6Addr),
				V6CIDR:      cidr.(ip.V6CIDR),
				VXLANV6Addr: ip.FromString("abcd:0000::1").(ip.V6Addr),
			}

			l3RR.onNodeUpdate("test-hostname", nodeInfo)

			cidr, _ = ip.CIDRFromString("abcd:ffff::/32")
			nodeInfo = &l3rrNodeInfo{
				V6Addr:      ip.FromString("abcd:ffff::1").(ip.V6Addr),
				V6CIDR:      cidr.(ip.V6CIDR),
				VXLANV6Addr: ip.FromString("abcd:0001::1").(ip.V6Addr),
			}

			l3RR.onNodeUpdate("nodeName1", nodeInfo)

			cidr, _ = ip.CIDRFromString("dead:beef::1/122")

			l3RR.OnWorkloadUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.WorkloadEndpointKey{
						Hostname:   "test-hostname",
						WorkloadID: "w1",
						EndpointID: "ep1",
					},
					Value: &model.WorkloadEndpoint{
						Name:     "w1",
						IPv6Nets: []net.IPNet{{IPNet: cidr.ToIPNet()}},
					},
				},
			})

			// drain all route updates
		drainLoop:
			for {
				select {
				case <-eventBuf:
				default:
					break drainLoop
				}
			}

			cidr, _ = ip.CIDRFromString("dead:beef::2/122")

			l3RR.OnWorkloadUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.WorkloadEndpointKey{
						Hostname:   "nodeName1",
						WorkloadID: "w2",
						EndpointID: "ep2",
					},
					Value: &model.WorkloadEndpoint{
						Name:     "w2",
						IPv6Nets: []net.IPNet{{IPNet: cidr.ToIPNet()}},
					},
				},
			})

			rt := (<-eventBuf).(*proto.RouteUpdate)
			Expect(rt.Types).To(Equal(proto.RouteType_REMOTE_WORKLOAD))
			Expect(rt.SameSubnet).NotTo(BeTrue())
		})
	})
	Describe("tunnel IP within IPAM block", func() {
		var l3RR *L3RouteResolver
		var eventBuf rtEventsMock

		BeforeEach(func() {
			eventBuf = make(rtEventsMock, 100)
			l3RR = NewL3RouteResolver("local-host", eventBuf, "CalicoIPAM")
			l3RR.OnAlive = func() {}
		})

		drainEvents := func() []*proto.RouteUpdate {
			var routes []*proto.RouteUpdate
			for {
				select {
				case ev := <-eventBuf:
					if rt, ok := ev.(*proto.RouteUpdate); ok {
						routes = append(routes, rt)
					}
				default:
					return routes
				}
			}
		}

		findRoute := func(routes []*proto.RouteUpdate, dst string) *proto.RouteUpdate {
			for _, rt := range routes {
				if rt.Dst == dst {
					return rt
				}
			}
			return nil
		}

		// Set up a remote host with a VXLAN tunnel IP that falls within an IPAM block.
		// The tunnel IP 10.0.1.0 is the first address of the /29 block 10.0.1.0/29.
		// In production (KIND clusters), this causes the tunnel route to get REMOTE_WORKLOAD
		// OR'd in alongside REMOTE_TUNNEL, which triggers spurious /32 route programming.
		It("should not add REMOTE_WORKLOAD to a tunnel IP just because it falls within a block", func() {
			// Add the IP pool.
			poolCIDR, _ := ip.CIDRFromString("10.0.0.0/16")
			pool := model.IPPool{
				CIDR:      net.IPNet{IPNet: poolCIDR.ToIPNet()},
				VXLANMode: encap.Always,
			}
			l3RR.OnPoolUpdate(api.Update{
				KVPair: model.KVPair{
					Key:   model.IPPoolKey{CIDR: model.PrefixFromIPNet(pool.CIDR)},
					Value: &pool,
				},
			})
			drainEvents()

			// Add the IPAM block (10.0.1.0/29) with affinity to remote-host.
			remoteAffinity := "host:remote-host"
			blockCIDR := net.MustParseCIDR("10.0.1.0/29")
			l3RR.OnBlockUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.BlockKey{CIDR: model.PrefixFromIPNet(blockCIDR)},
					Value: &model.AllocationBlock{
						CIDR:        blockCIDR,
						Affinity:    &remoteAffinity,
						Allocations: make([]*int, 8),
						Unallocated: []int{0, 1, 2, 3, 4, 5, 6, 7},
					},
				},
			})
			drainEvents()

			// Add the remote host IP and VXLAN tunnel address via OnNodeUpdate +
			// a direct tunnel address update. The tunnel IP 10.0.1.0 falls within
			// the block 10.0.1.0/29.
			l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{
				V4Addr:    ip.FromString("192.168.0.2").(ip.V4Addr),
				VXLANAddr: ip.FromString("10.0.1.0"),
			})
			l3RR.flush()

			routes := drainEvents()

			// Find the tunnel route for 10.0.1.0/32.
			tunnelRoute := findRoute(routes, "10.0.1.0/32")
			Expect(tunnelRoute).NotTo(BeNil(), "expected a route for the tunnel IP 10.0.1.0/32")

			// The tunnel route should only have REMOTE_TUNNEL, not REMOTE_WORKLOAD.
			// If REMOTE_WORKLOAD is present, the route manager will incorrectly program
			// an extra /32 directly-connected route on the tunnel device.
			Expect(tunnelRoute.Types&proto.RouteType_REMOTE_TUNNEL).NotTo(BeZero(),
				"tunnel route should have REMOTE_TUNNEL type")
			Expect(tunnelRoute.Types&proto.RouteType_REMOTE_WORKLOAD).To(BeZero(),
				"tunnel route should NOT have REMOTE_WORKLOAD just because it falls within a block")
		})

		It("should add REMOTE_WORKLOAD to a tunnel IP in a /32 block", func() {
			// A dedicated tunnel pool with blockSize=32 creates /32 blocks for each
			// tunnel IP. In this case the block IS the tunnel IP, and the route manager
			// needs REMOTE_WORKLOAD to program the directly-connected /32 route.
			poolCIDR, _ := ip.CIDRFromString("10.0.0.0/16")
			pool := model.IPPool{
				CIDR:      net.IPNet{IPNet: poolCIDR.ToIPNet()},
				VXLANMode: encap.Always,
			}
			l3RR.OnPoolUpdate(api.Update{
				KVPair: model.KVPair{
					Key:   model.IPPoolKey{CIDR: model.PrefixFromIPNet(pool.CIDR)},
					Value: &pool,
				},
			})
			drainEvents()

			// Add a /32 IPAM block at the same CIDR as the tunnel IP.
			remoteAffinity := "host:remote-host"
			blockCIDR := net.MustParseCIDR("10.0.1.0/32")
			l3RR.OnBlockUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.BlockKey{CIDR: model.PrefixFromIPNet(blockCIDR)},
					Value: &model.AllocationBlock{
						CIDR:        blockCIDR,
						Affinity:    &remoteAffinity,
						Allocations: make([]*int, 1),
						Unallocated: []int{0},
					},
				},
			})
			drainEvents()

			l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{
				V4Addr:    ip.FromString("192.168.0.2").(ip.V4Addr),
				VXLANAddr: ip.FromString("10.0.1.0"),
			})
			l3RR.flush()

			routes := drainEvents()

			tunnelRoute := findRoute(routes, "10.0.1.0/32")
			Expect(tunnelRoute).NotTo(BeNil(), "expected a route for the tunnel IP 10.0.1.0/32")

			// With a /32 block, the tunnel route should have BOTH types so the route
			// manager programs a directly-connected route.
			Expect(tunnelRoute.Types&proto.RouteType_REMOTE_TUNNEL).NotTo(BeZero(),
				"tunnel route should have REMOTE_TUNNEL type")
			Expect(tunnelRoute.Types&proto.RouteType_REMOTE_WORKLOAD).NotTo(BeZero(),
				"tunnel route in /32 block should have REMOTE_WORKLOAD")
		})

		// addVXLANPool adds a VXLAN pool covering 10.0.0.0/16.
		addVXLANPool := func() {
			poolCIDR, _ := ip.CIDRFromString("10.0.0.0/16")
			pool := model.IPPool{
				CIDR:      net.IPNet{IPNet: poolCIDR.ToIPNet()},
				VXLANMode: encap.Always,
			}
			l3RR.OnPoolUpdate(api.Update{
				KVPair: model.KVPair{
					Key:   model.IPPoolKey{CIDR: model.PrefixFromIPNet(pool.CIDR)},
					Value: &pool,
				},
			})
		}

		// addBorrowedBlock adds the /31 block 10.0.1.0/31, affine to owner, whose
		// second address 10.0.1.1 is borrowed by borrower.
		addBorrowedBlock := func(owner, borrower string) {
			affinity := "host:" + owner
			blockCIDR := net.MustParseCIDR("10.0.1.0/31")
			attr0, attr1 := 0, 1
			l3RR.OnBlockUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.BlockKey{CIDR: model.PrefixFromIPNet(blockCIDR)},
					Value: &model.AllocationBlock{
						CIDR:        blockCIDR,
						Affinity:    &affinity,
						Allocations: []*int{&attr0, &attr1},
						Unallocated: []int{},
						Attributes: []model.AllocationAttribute{
							{ActiveOwnerAttrs: map[string]string{model.IPAMBlockAttributeNode: owner}},
							{ActiveOwnerAttrs: map[string]string{model.IPAMBlockAttributeNode: borrower}},
						},
					},
				},
			})
		}

		It("should not add REMOTE_WORKLOAD to the local node's borrowed tunnel IP", func() {
			// REMOTE_WORKLOAD here makes the route manager route our own tunnel IP via our own node IP.
			addVXLANPool()
			addBorrowedBlock("remote-host", "local-host")
			l3RR.flush()
			drainEvents()
			l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{
				V4Addr:    ip.FromString("192.168.0.2").(ip.V4Addr),
				VXLANAddr: ip.FromString("10.0.1.0"),
			})
			l3RR.onNodeUpdate("local-host", &l3rrNodeInfo{
				V4Addr:    ip.FromString("192.168.0.1").(ip.V4Addr),
				VXLANAddr: ip.FromString("10.0.1.1"),
			})
			l3RR.flush()

			tunnelRoute := findRoute(drainEvents(), "10.0.1.1/32")
			Expect(tunnelRoute).NotTo(BeNil(), "expected a route for the local tunnel IP 10.0.1.1/32")
			Expect(tunnelRoute.DstNodeName).To(Equal("local-host"))
			Expect(tunnelRoute.Types&proto.RouteType_LOCAL_TUNNEL).NotTo(BeZero(),
				"local tunnel route should have LOCAL_TUNNEL")
			Expect(tunnelRoute.Types&proto.RouteType_REMOTE_WORKLOAD).To(BeZero(),
				"local tunnel route should NOT have REMOTE_WORKLOAD from the owner's block")
		})

		It("should keep REMOTE_WORKLOAD on a remote node's borrowed tunnel IP", func() {
			addVXLANPool()
			addBorrowedBlock("remote-host", "remote-host-2")
			l3RR.flush()
			drainEvents()
			l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{
				V4Addr:    ip.FromString("192.168.0.2").(ip.V4Addr),
				VXLANAddr: ip.FromString("10.0.1.0"),
			})
			l3RR.onNodeUpdate("remote-host-2", &l3rrNodeInfo{
				V4Addr:    ip.FromString("192.168.0.3").(ip.V4Addr),
				VXLANAddr: ip.FromString("10.0.1.1"),
			})
			l3RR.flush()

			tunnelRoute := findRoute(drainEvents(), "10.0.1.1/32")
			Expect(tunnelRoute).NotTo(BeNil(), "expected a route for the borrowed tunnel IP 10.0.1.1/32")
			Expect(tunnelRoute.DstNodeName).To(Equal("remote-host-2"))
			Expect(tunnelRoute.Borrowed).To(BeTrue())
			Expect(tunnelRoute.Types&proto.RouteType_REMOTE_TUNNEL).NotTo(BeZero(),
				"borrowed tunnel route should have REMOTE_TUNNEL")
			Expect(tunnelRoute.Types&proto.RouteType_REMOTE_WORKLOAD).NotTo(BeZero(),
				"borrowed tunnel route should keep REMOTE_WORKLOAD")
		})
	})

	Describe("same subnet flag of a node's IP", func() {
		var l3RR *L3RouteResolver
		var sent map[string]*proto.RouteUpdate

		// setLocal puts the local node into the subnets of the near (1) or the far (2) node.
		setLocal := func(i string) {
			l3RR.onNodeUpdate("local-host", &l3rrNodeInfo{
				V4Addr: ip.FromString("10.0." + i + ".1").(ip.V4Addr),
				V4CIDR: ip.MustParseCIDROrIP("10.0." + i + ".0/24").(ip.V4CIDR),
				V6Addr: ip.FromString("fd00:" + i + "::1").(ip.V6Addr),
				V6CIDR: ip.MustParseCIDROrIP("fd00:" + i + "::/64").(ip.V6CIDR),
			})
			l3RR.flush()
		}

		BeforeEach(func() {
			sent = map[string]*proto.RouteUpdate{}
			l3RR = NewL3RouteResolver("local-host", routeRecorder(sent), "CalicoIPAM")
			l3RR.OnAlive = func() {}
			for name, i := range map[string]string{"near": "1", "far": "2"} {
				l3RR.onNodeUpdate(name, &l3rrNodeInfo{
					V4Addr:    ip.FromString("10.0." + i + ".2").(ip.V4Addr),
					V6Addr:    ip.FromString("fd00:" + i + "::2").(ip.V6Addr),
					Addresses: []ip.Addr{ip.FromString("10.0.1.10" + i)},
				})
			}
			l3RR.flush()
		})

		It("should follow the local node's CIDR without any IP pool", func() {
			Expect(sent["10.0.1.2/32"].SameSubnet).To(BeFalse(), "our CIDR isn't known yet")

			setLocal("1")
			Expect(sent["10.0.1.2/32"].SameSubnet).To(BeTrue())
			Expect(sent["fd00:1::2/128"].SameSubnet).To(BeTrue())
			Expect(sent["10.0.2.2/32"].SameSubnet).To(BeFalse())
			Expect(sent["fd00:2::2/128"].SameSubnet).To(BeFalse())

			setLocal("2")
			Expect(sent["10.0.1.2/32"].SameSubnet).To(BeFalse())
			Expect(sent["fd00:1::2/128"].SameSubnet).To(BeFalse())
			Expect(sent["10.0.2.2/32"].SameSubnet).To(BeTrue())
			Expect(sent["fd00:2::2/128"].SameSubnet).To(BeTrue())
		})

		It("should not be set on a node's additional addresses", func() {
			setLocal("1")
			Expect(sent).To(HaveKey("10.0.1.101/32"))
			Expect(sent["10.0.1.101/32"].SameSubnet).To(BeFalse())
			Expect(sent["10.0.1.102/32"].SameSubnet).To(BeFalse())
		})
	})

	Describe("host IP within IPAM block", func() {
		var l3RR *L3RouteResolver
		var eventBuf rtEventsMock

		BeforeEach(func() {
			eventBuf = make(rtEventsMock, 100)
			l3RR = NewL3RouteResolver("local-host", eventBuf, "CalicoIPAM")
			l3RR.OnAlive = func() {}
		})

		drainEvents := func() []*proto.RouteUpdate {
			var routes []*proto.RouteUpdate
			for {
				select {
				case ev := <-eventBuf:
					if rt, ok := ev.(*proto.RouteUpdate); ok {
						routes = append(routes, rt)
					}
				default:
					return routes
				}
			}
		}

		findRoute := func(routes []*proto.RouteUpdate, dst string) *proto.RouteUpdate {
			for _, rt := range routes {
				if rt.Dst == dst {
					return rt
				}
			}
			return nil
		}

		// A per-node IP pool can put a node's own host IP inside one of its IPAM blocks
		// (e.g. node IP 10.0.1.1 sits inside the block 10.0.1.0/24 for that node's pool).
		// The host IP route must not pick up REMOTE_WORKLOAD from the containing block,
		// otherwise the route manager programs the node's own IP via the tunnel device and
		// breaks connectivity to the node. See https://github.com/projectcalico/calico/issues/12847.
		It("should not add REMOTE_WORKLOAD to a host IP just because it falls within a block", func() {
			poolCIDR, _ := ip.CIDRFromString("10.0.0.0/16")
			pool := model.IPPool{
				CIDR:      net.IPNet{IPNet: poolCIDR.ToIPNet()},
				VXLANMode: encap.Always,
			}
			l3RR.OnPoolUpdate(api.Update{
				KVPair: model.KVPair{
					Key:   model.IPPoolKey{CIDR: model.PrefixFromIPNet(pool.CIDR)},
					Value: &pool,
				},
			})
			drainEvents()

			// The block 10.0.1.0/24 is affined to remote-host, whose own IP (10.0.1.1)
			// falls within it.
			remoteAffinity := "host:remote-host"
			blockCIDR := net.MustParseCIDR("10.0.1.0/24")
			l3RR.OnBlockUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.BlockKey{CIDR: model.PrefixFromIPNet(blockCIDR)},
					Value: &model.AllocationBlock{
						CIDR:        blockCIDR,
						Affinity:    &remoteAffinity,
						Allocations: make([]*int, 256),
						Unallocated: []int{},
					},
				},
			})
			drainEvents()

			l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{
				V4Addr: ip.FromString("10.0.1.1").(ip.V4Addr),
			})
			l3RR.flush()

			routes := drainEvents()

			hostRoute := findRoute(routes, "10.0.1.1/32")
			Expect(hostRoute).NotTo(BeNil(), "expected a route for the host IP 10.0.1.1/32")

			Expect(hostRoute.Types&proto.RouteType_REMOTE_HOST).NotTo(BeZero(),
				"host route should have REMOTE_HOST type")
			Expect(hostRoute.Types&proto.RouteType_REMOTE_WORKLOAD).To(BeZero(),
				"host route should NOT have REMOTE_WORKLOAD just because it falls within a block")
		})

		// Regression guard for the suppression above. A remote block that doesn't contain
		// the node's own host IP is a genuine remote workload route and must keep
		// REMOTE_WORKLOAD, which it gets solely from the block type flags. Suppressing those
		// flags unconditionally would pass the host-IP test above but break real workload
		// routing.
		It("should still add REMOTE_WORKLOAD to a remote block route", func() {
			poolCIDR, _ := ip.CIDRFromString("10.0.0.0/16")
			pool := model.IPPool{
				CIDR:      net.IPNet{IPNet: poolCIDR.ToIPNet()},
				VXLANMode: encap.Always,
			}
			l3RR.OnPoolUpdate(api.Update{
				KVPair: model.KVPair{
					Key:   model.IPPoolKey{CIDR: model.PrefixFromIPNet(pool.CIDR)},
					Value: &pool,
				},
			})

			remoteAffinity := "host:remote-host"
			blockCIDR := net.MustParseCIDR("10.0.1.0/24")
			l3RR.OnBlockUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.BlockKey{CIDR: model.PrefixFromIPNet(blockCIDR)},
					Value: &model.AllocationBlock{
						CIDR:        blockCIDR,
						Affinity:    &remoteAffinity,
						Allocations: make([]*int, 256),
						Unallocated: []int{},
					},
				},
			})

			// The node's host IP is outside the block, so nothing suppresses the block's
			// workload type.
			l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{
				V4Addr: ip.FromString("192.168.0.2").(ip.V4Addr),
			})
			l3RR.flush()

			routes := drainEvents()

			blockRoute := findRoute(routes, "10.0.1.0/24")
			Expect(blockRoute).NotTo(BeNil(), "expected a route for the block 10.0.1.0/24")
			Expect(blockRoute.Types&proto.RouteType_REMOTE_WORKLOAD).NotTo(BeZero(),
				"remote block route should keep REMOTE_WORKLOAD")
		})
	})

	It("should not set IpPoolType but still propagate NatOutgoing for LoadBalancer-only pools", func() {
		eventBuf := make(rtEventsMock, 100)
		l3RR := NewL3RouteResolver("local-host", eventBuf, "CalicoIPAM")
		l3RR.OnAlive = func() {}

		lbPoolCIDR, _ := ip.CIDRFromString("10.96.0.0/16")
		l3RR.OnPoolUpdate(api.Update{
			KVPair: model.KVPair{
				Key: model.IPPoolKey{CIDR: model.PrefixFromIPNet(net.IPNet{IPNet: lbPoolCIDR.ToIPNet()})},
				Value: &model.IPPool{
					CIDR:        net.IPNet{IPNet: lbPoolCIDR.ToIPNet()},
					Masquerade:  true,
					AllowedUses: []v3.IPPoolAllowedUse{v3.IPPoolAllowedUseLoadBalancer},
				},
			},
		})

		remoteAffinity := "virtual:loadbalancer"
		blockCIDR := net.MustParseCIDR("10.96.1.0/26")
		l3RR.OnBlockUpdate(api.Update{
			KVPair: model.KVPair{
				Key: model.BlockKey{CIDR: model.PrefixFromIPNet(blockCIDR)},
				Value: &model.AllocationBlock{
					CIDR:        blockCIDR,
					Affinity:    &remoteAffinity,
					Allocations: make([]*int, 64),
					Unallocated: []int{0},
				},
			},
		})

		l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{V4Addr: ip.FromString("192.168.0.2").(ip.V4Addr)})
		l3RR.flush()

		var routes []*proto.RouteUpdate
		for len(eventBuf) > 0 {
			if rt, ok := (<-eventBuf).(*proto.RouteUpdate); ok {
				routes = append(routes, rt)
			}
		}
		var blockRoute *proto.RouteUpdate
		for _, rt := range routes {
			if rt.Dst == "10.96.1.0/26" {
				blockRoute = rt
			}
		}
		Expect(blockRoute).NotTo(BeNil(), "expected a route for 10.96.1.0/26")
		Expect(blockRoute.IpPoolType).To(Equal(proto.IPPoolType_NONE))
		Expect(blockRoute.NatOutgoing).To(BeTrue())
	})

	It("should set IpPoolType for pools with Workload and LoadBalancer uses", func() {
		eventBuf := make(rtEventsMock, 100)
		l3RR := NewL3RouteResolver("local-host", eventBuf, "CalicoIPAM")
		l3RR.OnAlive = func() {}

		mixedPoolCIDR, _ := ip.CIDRFromString("10.0.0.0/16")
		l3RR.OnPoolUpdate(api.Update{
			KVPair: model.KVPair{
				Key: model.IPPoolKey{CIDR: model.PrefixFromIPNet(net.IPNet{IPNet: mixedPoolCIDR.ToIPNet()})},
				Value: &model.IPPool{
					CIDR:        net.IPNet{IPNet: mixedPoolCIDR.ToIPNet()},
					VXLANMode:   encap.Always,
					Masquerade:  true,
					AllowedUses: []v3.IPPoolAllowedUse{v3.IPPoolAllowedUseWorkload, v3.IPPoolAllowedUseLoadBalancer},
				},
			},
		})

		remoteAffinity := "host:remote-host"
		blockCIDR := net.MustParseCIDR("10.0.1.0/26")
		l3RR.OnBlockUpdate(api.Update{
			KVPair: model.KVPair{
				Key: model.BlockKey{CIDR: model.PrefixFromIPNet(blockCIDR)},
				Value: &model.AllocationBlock{
					CIDR:        blockCIDR,
					Affinity:    &remoteAffinity,
					Allocations: make([]*int, 64),
					Unallocated: []int{0},
				},
			},
		})

		l3RR.onNodeUpdate("remote-host", &l3rrNodeInfo{
			V4Addr:    ip.FromString("192.168.0.2").(ip.V4Addr),
			VXLANAddr: ip.FromString("10.0.1.1"),
		})
		l3RR.flush()

		var routes []*proto.RouteUpdate
		for len(eventBuf) > 0 {
			if rt, ok := (<-eventBuf).(*proto.RouteUpdate); ok {
				routes = append(routes, rt)
			}
		}
		var blockRoute *proto.RouteUpdate
		for _, rt := range routes {
			if rt.Dst == "10.0.1.0/26" {
				blockRoute = rt
			}
		}
		Expect(blockRoute).NotTo(BeNil(), "expected a route for 10.0.1.0/26")
		Expect(blockRoute.IpPoolType).To(Equal(proto.IPPoolType_VXLAN))
	})

	Describe("l3rrNodeInfo UTs", func() {
		It("should not return empty IP addresses in AddressesAsCIDRs()", func() {
			var (
				emptyV4Addr ip.V4Addr
				emptyV6Addr ip.V6Addr
			)
			info := l3rrNodeInfo{
				V4Addr: emptyV4Addr,
				V6Addr: emptyV6Addr,
			}
			Expect(info.AddressesAsCIDRs()).To(Equal([]ip.CIDR{}))
		})
		It("should not panic on nil addresses in AddressesAsCIDRs()", func() {
			// Test for issue #11384: SIGSEGV on null address
			// When ExternalIP is empty, a nil ip.Addr can end up in the Addresses slice.
			// The nil check should prevent a panic when AsCIDR() is called.
			info := l3rrNodeInfo{
				Addresses: []ip.Addr{nil, ip.FromString("192.168.0.1"), nil},
			}
			cidrs := info.AddressesAsCIDRs()
			Expect(cidrs).To(HaveLen(1))
			Expect(cidrs[0].String()).To(Equal("192.168.0.1/32"))
		})
		It("should consider VXLANV6Addr in Equal() method", func() {
			info1 := l3rrNodeInfo{
				VXLANV6Addr: ip.FromString("dead:beef::1"),
			}
			info2 := l3rrNodeInfo{
				VXLANV6Addr: ip.FromString("dead:beef::2"),
			}
			Expect(info1.Equal(info1)).To(BeTrue())
			Expect(info1.Equal(info2)).To(BeFalse())
		})
		It("should consider WireguardV6Addr in Equal() method", func() {
			info1 := l3rrNodeInfo{
				WireguardV6Addr: ip.FromString("dead:beef::1"),
			}
			info2 := l3rrNodeInfo{
				WireguardV6Addr: ip.FromString("dead:beef::2"),
			}
			Expect(info1.Equal(info1)).To(BeTrue())
			Expect(info1.Equal(info2)).To(BeFalse())
		})
	})
})

// routeRecorder keeps the latest route for each destination.
type routeRecorder map[string]*proto.RouteUpdate

func (r routeRecorder) OnRouteUpdate(update *proto.RouteUpdate) {
	r[update.Dst] = update
}

func (r routeRecorder) OnRouteRemove(dst string) {
	delete(r, dst)
}

type rtEventsMock chan any

func (m rtEventsMock) OnRouteUpdate(update *proto.RouteUpdate) {
	m <- update
}

func (m rtEventsMock) OnRouteRemove(dst string) {
	m <- dst
}
