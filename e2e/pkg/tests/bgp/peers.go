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
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/utils"
	"github.com/projectcalico/calico/e2e/pkg/utils/client"
	"github.com/projectcalico/calico/e2e/pkg/utils/conncheck"
)

var _ = describe.CalicoDescribe(
	describe.WithTeam(describe.Core),
	describe.Covers(area.BGPPeer),
	describe.Requires(capability.BGP),
	describe.Requires(capability.Operator),
	describe.Requires(capability.V3CRDs),
	describe.WithSerial(),
	"BGPPeer",
	func() {
		// Define variables common across all tests.
		var err error
		var cli ctrlclient.Client
		var checker conncheck.ConnectionTester
		var server1 conncheck.Server
		var client1 conncheck.Client
		var restoreBGPConfig func()
		var bgpStatus *BGPStatusMonitor

		// The client's node and the server's addresses. Each phase checks whether BIRD on the
		// client's node has learned a route to the server, and from which kind of peer.
		var clientNode string
		var serverIPs []string

		// Create a new framework for the tests.
		f := utils.NewDefaultFramework("bgppeer")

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

			// Before each test, perform the following steps:
			// - Create a server pod and corresponding service in the main namespace for the test.
			// - Create a client pod on another node and assert that it can connect to the service.
			ginkgo.By(fmt.Sprintf("Creating server pod in namespace %s", f.Namespace.Name))
			server1 = conncheck.NewServer(
				"server",
				f.Namespace,
				conncheck.WithServerLabels(map[string]string{"role": "server"}),
				conncheck.WithServerPodCustomizer(conncheck.AvoidEachOther),
			)
			client1 = conncheck.NewClient(
				"client",
				f.Namespace,
				conncheck.WithClientCustomizer(conncheck.AvoidEachOther),
			)
			checker.AddServer(server1)
			checker.AddClient(client1)
			checker.Deploy()

			// Verify initial connectivity.
			checker.ResetExpectations()
			checker.ExpectSuccess(client1, server1.ClusterIPs()...)
			checker.Execute()

			// The mesh is the starting point, so the client's node learns the server's block from it.
			clientNode = client1.Pod().Spec.NodeName
			serverIPs = podIPs(server1.Pod())
			bgpStatus.WaitForLearnedRoutes(clientNode, serverIPs, v3.RouteSourceTypeNodeMesh)
		})

		ginkgo.AfterEach(func() {
			checker.Stop()
			restoreBGPConfig()
		})

		// Verifies that global and per-node BGPPeers carry the routes the mesh carried once it is
		// off. The assertions read BIRD's routing table, so they hold whether BIRD or Felix
		// programs the kernel routes.
		ginkgo.It("should support BGP peers", func() {
			// Disable full mesh BGP.
			disableFullMesh(cli)

			bgpStatus.WaitForNoMeshPeers()

			// With no peers left, BIRD withdraws the server's route.
			bgpStatus.WaitForNoLearnedRoutes(clientNode, serverIPs)

			// Create a BGPPeer to re-enable route exchange.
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
				if !errors.IsNotFound(err) {
					Expect(err).NotTo(HaveOccurred(), "Error deleting BGPPeer resource during cleanup")
				}
			})

			// The route comes back from the explicit peer, and traffic still flows.
			bgpStatus.WaitForLearnedRoutes(clientNode, serverIPs, v3.RouteSourceTypeBGPPeer)
			checker.ResetExpectations()
			checker.ExpectSuccess(client1, server1.ClusterIPs()...)
			checker.Execute()

			// Delete the BGPPeer, leaving no peers at all.
			ginkgo.By("Deleting the BGPPeer to stop route exchange again")
			err = cli.Delete(context.Background(), peer)
			Expect(err).NotTo(HaveOccurred(), "Error deleting BGPPeer resource")

			bgpStatus.WaitForNoPeers()
			bgpStatus.WaitForNoLearnedRoutes(clientNode, serverIPs)

			// Create per-node BGPPeers to re-enable route exchange.
			ginkgo.By("Creating per-node BGPPeers to re-enable route exchange")
			nodes := &corev1.NodeList{}
			err = cli.List(context.Background(), nodes)
			Expect(err).NotTo(HaveOccurred(), "Error querying nodes in the cluster")
			for _, node := range nodes.Items {
				for _, node2 := range nodes.Items {
					if node.Name == node2.Name {
						continue
					}
					peer := &v3.BGPPeer{
						ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("peer-%s-to-%s", node.Name, node2.Name)},
						Spec: v3.BGPPeerSpec{
							Node:         node.Name,
							PeerSelector: fmt.Sprintf("kubernetes.io/hostname == '%s'", node2.Name),
						},
					}
					err = cli.Create(context.Background(), peer)
					Expect(err).NotTo(HaveOccurred(), "Error creating per-node BGPPeer resource")
					ginkgo.DeferCleanup(func() {
						err := cli.Delete(context.Background(), peer)
						if !errors.IsNotFound(err) {
							Expect(err).NotTo(HaveOccurred(), "Error deleting per-node BGPPeer resource during cleanup")
						}
					})
				}
			}

			// The per-node peers carry the route, and traffic still flows.
			bgpStatus.WaitForLearnedRoutes(clientNode, serverIPs, v3.RouteSourceTypeBGPPeer)
			checker.ResetExpectations()
			checker.ExpectSuccess(client1, server1.ClusterIPs()...)
			checker.Execute()
		})
	})
