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

package fv_test

import (
	"context"
	"fmt"
	"net"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/utils"
	"github.com/projectcalico/calico/felix/fv/workload"
	options2 "github.com/projectcalico/calico/libcalico-go/lib/options"
)

func bpfHostNetworkedServiceTests(bt *bpfTestContext) {
	It("should have connectivity when DNAT redirects to-host traffic to a local pod.", func() {
		protocol := "tcp"
		if bt.testOpts.protocol == "udp" {
			protocol = "udp"
		}

		hostIP0 := TargetIP(bt.felixIP(0))
		hostPort := uint16(8080)
		target := net.JoinHostPort(bt.w[0][0].IP, "8055")

		var (
			tool      string
			nftFamily string
		)
		if bt.testOpts.ipv6 {
			tool = "ip6tables"
			nftFamily = "ip6"
		} else {
			tool = "iptables"
			nftFamily = "ip"
		}

		policy := api.NewNetworkPolicy()
		policy.Name = "allow-all"
		policy.Namespace = "default"
		one := float64(1)
		policy.Spec.Order = &one
		policy.Spec.Ingress = []api.Rule{{Action: api.Allow}}
		policy.Spec.Egress = []api.Rule{{Action: api.Allow}}
		policy.Spec.Selector = "all()"
		_, err := bt.calicoClient.NetworkPolicies().Create(utils.Ctx, policy, utils.NoOptions)
		Expect(err).NotTo(HaveOccurred())

		expectNormalConnectivity := func() {
			bt.cc.ResetExpectations()
			bt.cc.ExpectNone(bt.tc.Felixes[1], hostIP0, hostPort)
			bt.cc.ExpectNone(bt.externalClient, hostIP0, hostPort)
			bt.cc.ExpectNone(bt.w[1][0], hostIP0, hostPort)
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()
		}

		By("checking initial connectivity", func() {
			expectNormalConnectivity()
		})

		By("installing 3rd party DNAT rules", func() {
			// Install a DNAT in first felix
			if NFTMode() {
				bt.tc.Felixes[0].Exec("nft", "create", "table", nftFamily, "destnat")
				bt.tc.Felixes[0].Exec("nft", "add", "chain", nftFamily, "destnat", "prerouting", "{ type nat hook prerouting priority dstnat; }")
				bt.tc.Felixes[0].Exec("nft", "add", "rule", nftFamily, "destnat", "prerouting", protocol, "dport", fmt.Sprintf("%d", hostPort), "dnat", target)
			} else {
				bt.tc.Felixes[0].Exec(
					tool, "-w", "10", "-W", "100000", "-t", "nat", "-A", "PREROUTING", "-p", protocol, "-m", protocol,
					"--dport", fmt.Sprintf("%d", hostPort), "-j", "DNAT", "--to-destination", target)

				bt.cc.ResetExpectations()
				bt.cc.ExpectSome(bt.tc.Felixes[1], hostIP0, hostPort)
				bt.cc.ExpectSome(bt.externalClient, hostIP0, hostPort)
				bt.cc.ExpectSome(bt.w[1][0], hostIP0, hostPort)
				bt.cc.CheckConnectivity()
				bt.cc.ResetExpectations()
			}
		})

		By("removing 3rd party rules and check connectivity is back to normal again", func() {
			if NFTMode() {
				bt.tc.Felixes[0].Exec("nft", "delete", "table", nftFamily, "destnat")
			} else {
				bt.tc.Felixes[0].Exec(
					tool, "-w", "10", "-W", "100000", "-t", "nat", "-D", "PREROUTING", "-p", protocol, "-m", protocol,
					"--dport", fmt.Sprintf("%d", hostPort), "-j", "DNAT", "--to-destination", target)
			}

			expectNormalConnectivity()
		})
	})

	It("should have connectivity from host-networked pods via service to host-networked backend", func() {
		By("Setting up the service")
		testSvc := k8sService("host-svc", bt.clusterIP, bt.hostW[0], 80, 8055, 0, bt.testOpts.protocol)
		testSvcNamespace := testSvc.Namespace
		k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
		_, err := k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
		Expect(err).NotTo(HaveOccurred())
		Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
			"Service endpoints didn't get created? Is controller-manager happy?")

		By("Testing connectivity")
		port := uint16(testSvc.Spec.Ports[0].Port)

		hostW0SrcIP := ExpectWithSrcIPs(bt.felixIP(0))
		hostW1SrcIP := ExpectWithSrcIPs(bt.felixIP(1))

		bt.cc.Expect(Some, bt.hostW[0], TargetIP(bt.clusterIP), ExpectWithPorts(port), hostW0SrcIP)
		bt.cc.Expect(Some, bt.hostW[1], TargetIP(bt.clusterIP), ExpectWithPorts(port), hostW1SrcIP)
		bt.cc.CheckConnectivity()
	})
}

func bpfHostInterfaceTests(bt *bpfTestContext) {
	Describe("3rd party CNI", func() {
		// We do not use tunnel in such environments, no need to test.
		if bt.testOpts.tunnel != "none" {
			return
		}

		BeforeEach(func() {
			// To mimic 3rd party CNI, we do not install IPPools and set the source to
			// learn routes to WorkloadIPs as IPAM/CNI is not going to provide either.
			bt.options.UseIPPools = false
			bt.options.SimulateBIRDRoutes = true
			bt.options.ExtraEnvVars["FELIX_ROUTESOURCE"] = "WorkloadIPs"
			bt.setupCluster(2)
		})

		Describe("CNI installs NAT outgoing iptable rules", func() {
			var extWorkload *workload.Workload
			BeforeEach(func() {
				c := infrastructure.RunExtClient(bt.infra, "ext-workload")
				extWorkload = &workload.Workload{
					C:        c,
					Name:     "ext-workload",
					Ports:    "4321",
					Protocol: bt.testOpts.protocol,
					IP:       bt.containerIP(c),
				}

				err := extWorkload.Start(bt.infra) // FIXME
				Expect(err).NotTo(HaveOccurred())

				// On an nftables node, the CNI writes its rule through iptables-nft.
				tool := "iptables"
				if bt.testOpts.ipv6 {
					tool = "ip6tables"
				}
				if NFTMode() {
					tool += "-nft"
				}

				for _, felix := range bt.tc.Felixes {
					felix.Exec(tool, "-t", "nat", "-A", "POSTROUTING", "-d", extWorkload.IP, "-j", "MASQUERADE")
				}
			})

			It("should have connectivity to external workload", func() {
				By("allowing any traffic", func() {
					pol := api.NewGlobalNetworkPolicy()
					pol.Namespace = "fv"
					pol.Name = "policy-1"
					pol.Spec.Ingress = []api.Rule{{Action: "Allow"}}
					pol.Spec.Egress = []api.Rule{{Action: "Allow"}}
					pol.Spec.Selector = "all()"

					pol = bt.createPolicy(pol)

					bt.cc.ExpectSome(bt.w[1][0], bt.w[0][0])
					bt.cc.ExpectSome(bt.w[1][1], bt.w[0][0])
					bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
					bt.cc.ResetExpectations()
				})

				By("checking connectivity to the external workload", func() {
					bt.cc.Expect(Some, bt.w[0][0], extWorkload, ExpectWithPorts(4321), ExpectWithSrcIPs(bt.felixIP(0)))
					bt.cc.Expect(Some, bt.w[1][0], extWorkload, ExpectWithPorts(4321), ExpectWithSrcIPs(bt.felixIP(1)))
					bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
				})
			})

			AfterEach(func() {
				extWorkload.Stop()
			})
		})
	})

	Context("With host interface not managed by calico", func() {
		BeforeEach(func() {
			bt.setupCluster(2)
			poolName := infrastructure.DefaultIPPoolName
			if bt.testOpts.ipv6 {
				poolName = infrastructure.DefaultIPv6PoolName
			}
			pool, err := bt.calicoClient.IPPools().Get(context.TODO(), poolName, options2.GetOptions{})
			Expect(err).NotTo(HaveOccurred())
			pool.Spec.NATOutgoing = false
			pool, err = bt.calicoClient.IPPools().Update(context.TODO(), pool, options2.SetOptions{})
			Expect(err).NotTo(HaveOccurred())

			pol := api.NewGlobalNetworkPolicy()
			pol.Name = "allow-all"
			pol.Spec.Ingress = []api.Rule{{Action: api.Allow}}
			pol.Spec.Egress = []api.Rule{{Action: api.Allow}}
			pol.Spec.Selector = "all()"

			pol = bt.createPolicy(pol)
		})

		if bt.testOpts.protocol == "udp" || bt.testOpts.tunnel == "ipip" || bt.testOpts.ipv6 {
			return
		}
		It("should allow traffic from workload to this host device", func() {
			var (
				test30            *workload.Workload
				test30IP          string
				test30ExtIP       string
				test30Route, mask string
			)
			if bt.testOpts.ipv6 {
				test30IP = "fd00::3001"
				test30ExtIP = "1000::0030"
				test30Route = "fd00::3000/120"
				mask = "128"
			} else {
				test30IP = "192.168.30.1"
				test30ExtIP = "10.0.0.30"
				test30Route = "192.168.30.0/24"
				mask = "32"
			}

			test30 = &workload.Workload{
				Name:          "test30",
				C:             bt.tc.Felixes[1].Container,
				IP:            test30IP,
				Ports:         "57005", // 0xdead
				Protocol:      bt.testOpts.protocol,
				InterfaceName: "test30",
				MTU:           1500, // Need to match host MTU or felix will restart.
			}
			err := test30.Start(bt.infra)
			Expect(err).NotTo(HaveOccurred())
			// assign address to test30 and add route to the .30 network
			if bt.testOpts.ipv6 {
				bt.tc.Felixes[1].Exec("ip", "-6", "route", "add", test30Route, "dev", "test30")
				bt.tc.Felixes[1].Exec("ip", "-6", "addr", "add", test30ExtIP+"/"+mask, "dev", "test30")
				_, err = test30.RunCmd("ip", "-6", "route", "add", test30ExtIP+"/"+mask, "dev", "eth0")
				Expect(err).NotTo(HaveOccurred())
				// Add a route to the test workload to the fake external
				// client emulated by the test-workload
				_, err = test30.RunCmd("ip", "-6", "route", "add", bt.w[1][1].IP+"/"+mask, "via", test30ExtIP)
				Expect(err).NotTo(HaveOccurred())

			} else {
				bt.tc.Felixes[1].Exec("ip", "route", "add", test30Route, "dev", "test30")
				bt.tc.Felixes[1].Exec("ip", "addr", "add", test30ExtIP+"/"+mask, "dev", "test30")
				_, err = test30.RunCmd("ip", "route", "add", test30ExtIP+"/"+mask, "dev", "eth0")
				Expect(err).NotTo(HaveOccurred())
				// Add a route to the test workload to the fake external
				// client emulated by the test-workload
				_, err = test30.RunCmd("ip", "route", "add", bt.w[1][1].IP+"/"+mask, "via", test30ExtIP)
				Expect(err).NotTo(HaveOccurred())

			}

			bt.cc.ResetExpectations()
			bt.cc.ExpectSome(bt.w[1][1], TargetIP(test30.IP), 0xdead)
			bt.cc.CheckConnectivity()
		})
	})
}
