// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.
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

package bgp

import (
	"context"
	"fmt"

	"github.com/onsi/ginkgo/v2"

	//nolint:staticcheck // Ignore ST1001: should not use dot imports
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/utils"
	"github.com/projectcalico/calico/e2e/pkg/utils/client"
	"github.com/projectcalico/calico/e2e/pkg/utils/conncheck"
)

// exportPoolCIDR is the IPv4 pool the export test creates and toggles BGP export on.
const exportPoolCIDR = "172.24.0.0/16"

var _ = describe.CalicoDescribe(
	describe.WithTeam(describe.Core),
	describe.Covers(area.BGPPeer),
	describe.Requires(capability.BGP),
	describe.Requires(capability.Operator),
	describe.Requires(capability.V3CRDs),
	describe.Requires(capability.IPv4),
	describe.WithSerial(),
	"BGP export tests",
	func() {
		// Define variables common across all tests.
		var err error
		var cli ctrlclient.Client
		var checker conncheck.ConnectionTester
		var server1 conncheck.Server
		var client1 conncheck.Client
		var restoreBGPConfig func()
		var bgpStatus *BGPStatusMonitor

		// The client's node and the server's addresses in the test pool. Each phase checks
		// whether BIRD on the client's node has learned a route to them.
		var clientNode string
		var serverIPs []string

		// Create a new framework for the tests.
		f := utils.NewDefaultFramework("bgp-export")

		ginkgo.BeforeEach(func() {
			// Create a connection tester for the test.
			checker = conncheck.NewConnectionTester(f)

			cli, err = client.New(f.ClientConfig())
			Expect(err).NotTo(HaveOccurred())

			// We need a minimum of two nodes for BGP peering tests.
			utils.RequireNodeCount(f, 2)

			utils.RequireBGPEnabled(cli)

			// Ensure full mesh BGP is functioning before each test.
			restoreBGPConfig = ensureInitialBGPConfig(cli)

			// Set up CalicoNodeStatus resources for BGP diagnostics and convergence waits.
			bgpStatus = NewBGPStatusMonitor(cli)

			// Create an IP pool for the test.
			pool := v3.NewIPPool()
			pool.Name = "bgp-export-pool"
			pool.Spec.CIDR = exportPoolCIDR
			pool.Spec.NATOutgoing = true
			pool.Spec.BlockSize = 26
			pool.Spec.DisableBGPExport = false
			err = cli.Create(context.Background(), pool)
			Expect(err).NotTo(HaveOccurred(), "Error creating IP pool")
			ginkgo.DeferCleanup(func() {
				err = cli.Delete(context.Background(), pool)
				Expect(err).NotTo(HaveOccurred(), "Error deleting IP pool")
			})

			// Create a server and a client on different nodes in the test pool. No traffic flows,
			// since clouds don't route an unencapsulated pool; the client only picks which node
			// reads the routes.
			ginkgo.By(fmt.Sprintf("Creating server pod in namespace %s", f.Namespace.Name))

			// Use customizers to ensure pods use the test IP pool and avoid landing on the same node.
			customtizer := conncheck.CombineCustomizers(
				conncheck.UseV4IPPool(pool.Name),
				conncheck.AvoidEachOther,
			)
			server1 = conncheck.NewServer(
				"server",
				f.Namespace,
				conncheck.WithServerLabels(map[string]string{"role": "server"}),
				conncheck.WithServerPodCustomizer(customtizer),
			)
			client1 = conncheck.NewClient(
				"client",
				f.Namespace,
				conncheck.WithClientCustomizer(customtizer),
			)
			checker.AddServer(server1)
			checker.AddClient(client1)
			checker.Deploy()

			// The mesh is the starting point, so the client's node learns the server's block from it.
			bgpStatus.WaitForEstablished()
			clientNode = client1.Pod().Spec.NodeName
			serverIPs = ipsWithin(podIPs(server1.Pod()), exportPoolCIDR)
			bgpStatus.WaitForLearnedRoutes(clientNode, serverIPs, v3.RouteSourceTypeNodeMesh)
		})

		ginkgo.AfterEach(func() {
			checker.Stop()
			restoreBGPConfig()
		})

		// Verifies that BIRD stops advertising a pool's blocks to explicit peers once the pool
		// has BGP export disabled.
		ginkgo.It("should not export pools with export disabled", func() {
			// Disable the node to node mesh and replace it with explicit peerings.
			disableFullMesh(cli)
			ginkgo.By("Creating a BGPPeer that peers every node with every other, simulating full mesh")
			peer := &v3.BGPPeer{
				ObjectMeta: metav1.ObjectMeta{Name: "peer-to-self"},
				Spec: v3.BGPPeerSpec{
					NodeSelector: "all()",
					PeerSelector: "all()",
				},
			}
			err = cli.Create(context.Background(), peer)
			Expect(err).NotTo(HaveOccurred(), "Error creating BGPPeer resource")
			ginkgo.DeferCleanup(func() {
				err := cli.Delete(context.Background(), peer)
				Expect(err).NotTo(HaveOccurred(), "Error deleting BGPPeer resource during cleanup")
			})

			// The explicit peer carries the route before export is turned off, so its absence
			// afterwards is down to the export setting.
			bgpStatus.WaitForLearnedRoutes(clientNode, serverIPs, v3.RouteSourceTypeBGPPeer)

			// Disable BGP export on the pool.
			pool := &v3.IPPool{}
			err = cli.Get(context.Background(), ctrlclient.ObjectKey{Name: "bgp-export-pool"}, pool)
			Expect(err).NotTo(HaveOccurred(), "Error querying IP pool")
			pool.Spec.DisableBGPExport = true
			err = cli.Update(context.Background(), pool)
			Expect(err).NotTo(HaveOccurred(), "Error updating IP pool")

			// The client's node withdraws its route to the server's test pool address. Addresses
			// from other pools, such as an IPv6 pool on a dual-stack cluster, aren't checked.
			bgpStatus.WaitForNoLearnedRoutes(clientNode, serverIPs)
		})
	})
