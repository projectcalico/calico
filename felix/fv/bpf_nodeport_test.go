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
	"regexp"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	log "github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/projectcalico/calico/felix/bpf/conntrack/timeouts"
	"github.com/projectcalico/calico/felix/bpf/nat"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/workload"
)

func bpfNodePortTests(bt *bpfTestContext) {
	nodePortsTest := func(extLocal, intLocal bool) {
		var (
			testSvc          *v1.Service
			testSvcNamespace string
			feKey            nat.FrontendKeyInterface
			family           int
		)

		BeforeEach(func() {
			k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
			testSvc = bt.nodePortTestService(extLocal, intLocal)
			testSvcNamespace = testSvc.Namespace
			_, err := k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
				"Service endpoints didn't get created? Is controller-manager happy?")
		})

		It("should have connectivity from all workloads via a service to workload 0", func() {
			clusterIP := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)

			exp := Some
			if intLocal {
				exp = None
			}

			w00Expects := []ExpectationOption{ExpectWithPorts(port)}
			hostW0SrcIP := ExpectWithSrcIPs(bt.felixIP(0))
			if bt.testOpts.ipv6 {
				hostW0SrcIP = ExpectWithSrcIPs(bt.felixIP(0))
				switch bt.testOpts.tunnel {
				case "wireguard":
					hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
				}
			}

			if !bt.testOpts.connTimeEnabled {
				w00Expects = append(w00Expects, hostW0SrcIP)
			}

			bt.cc.Expect(Some, bt.w[0][0], TargetIP(clusterIP), w00Expects...)
			bt.cc.Expect(Some, bt.w[0][1], TargetIP(clusterIP), ExpectWithPorts(port))
			bt.cc.Expect(exp, bt.w[1][0], TargetIP(clusterIP), ExpectWithPorts(port))
			bt.cc.Expect(exp, bt.w[1][1], TargetIP(clusterIP), ExpectWithPorts(port))
			bt.cc.CheckConnectivity()
		})

		if intLocal {
			It("should not have connectivity from all workloads via a nodeport to non-local workload 0", func() {
				By("Checking connectivity")

				node0IP := bt.felixIP(0)
				node1IP := bt.felixIP(1)

				// Should work through the nodeport from a pod on the node where the backend is
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(node0IP), bt.npPort)

				// Should not work through the nodeport from a node where the backend is not.
				bt.cc.ExpectNone(bt.w[1][0], TargetIP(node0IP), bt.npPort)
				bt.cc.ExpectNone(bt.w[1][1], TargetIP(node0IP), bt.npPort)
				bt.cc.ExpectNone(bt.w[0][1], TargetIP(node1IP), bt.npPort)
				bt.cc.ExpectNone(bt.w[1][0], TargetIP(node1IP), bt.npPort)
				bt.cc.ExpectNone(bt.w[1][1], TargetIP(node1IP), bt.npPort)

				bt.cc.CheckConnectivity()

				// Enough to test for one protocol
				if bt.testIfTCP {
					By("checking correct NAT entries for remote nodeports")

					ipOK := []string{
						"255.255.255.255", "10.101.0.1", "dead:beef::abcd:0:0:1", /* API server */
						testSvc.Spec.ClusterIP, bt.testSvcExtIP0, bt.testSvcExtIP1,
					}
					for i, f := range bt.tc.Felixes {
						ipOK = append(ipOK, bt.felixIP(i))
						switch bt.testOpts.tunnel {
						case "ipip":
							ipOK = append(ipOK, f.ExpectedIPIPTunnelAddr)
						case "vxlan":
							if bt.testOpts.ipv6 {
								ipOK = append(ipOK, f.ExpectedVXLANV6TunnelAddr)
							} else {
								ipOK = append(ipOK, f.ExpectedVXLANTunnelAddr)
							}
						case "wireguard":
							if bt.testOpts.ipv6 {
								ipOK = append(ipOK, f.ExpectedWireguardV6TunnelAddr)
							} else {
								ipOK = append(ipOK, f.ExpectedWireguardTunnelAddr)
							}
						}
					}

					if bt.testOpts.ipv6 {
						family = 6
						feKey = nat.NewNATKeyV6(net.ParseIP(bt.felixIP(0)), bt.npPort, 6)
					} else {
						family = 4
						feKey = nat.NewNATKey(net.ParseIP(bt.felixIP(0)), bt.npPort, 6)
					}

					for _, felix := range bt.tc.Felixes {
						fe, _, _ := dumpNATMapsAny(family, felix)
						for key := range fe {
							Expect(key.Addr().String()).To(BeElementOf(ipOK))
						}
					}

					// RemoteNodeport on node 0
					fe, _, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])
					Expect(fe).To(HaveKey(feKey))
					be := fe[feKey]
					Expect(be.Count()).To(Equal(uint32(1)))
					Expect(be.LocalCount()).To(Equal(uint32(1)))

					// RemoteNodeport on node 1
					fe, _, _ = dumpNATMapsAny(family, bt.tc.Felixes[1])
					Expect(fe).To(HaveKey(feKey))
					be = fe[feKey]
					Expect(be.Count()).To(Equal(uint32(1)))
					Expect(be.LocalCount()).To(Equal(uint32(0)))
				}
			})
		} else if !extLocal && !intLocal {
			It("should have connectivity from all workloads via a nodeport to workload 0", func() {
				node0IP := bt.felixIP(0)
				node1IP := bt.felixIP(1)

				bt.cc.ExpectSome(bt.w[0][1], TargetIP(node0IP), bt.npPort)
				bt.cc.ExpectSome(bt.w[1][0], TargetIP(node0IP), bt.npPort)
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(node0IP), bt.npPort)

				bt.cc.ExpectSome(bt.w[0][1], TargetIP(node1IP), bt.npPort)
				bt.cc.ExpectSome(bt.w[1][0], TargetIP(node1IP), bt.npPort)
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(node1IP), bt.npPort)

				bt.cc.CheckConnectivity()
			})

			Describe("with policy enabling ingress to w[0][0] from host endpoints", func() {
				BeforeEach(func() {
					bt.pol = api.NewGlobalNetworkPolicy()
					bt.pol.Namespace = "fv"
					bt.pol.Name = "policy-host-eps"
					bt.pol.Spec.Ingress = []api.Rule{
						{
							Action: "Allow",
							Source: api.EntityRule{
								Selector: "ep-type=='host'",
							},
						},
						{
							Action: "Allow",
							Source: api.EntityRule{
								Nets: []string{bt.testSvcExtIP0 + "/" + bt.ipMask(), bt.testSvcExtIP1 + "/" + bt.ipMask()},
							},
						},
					}
					w00Selector := fmt.Sprintf("name=='%s'", bt.w[0][0].Name)
					bt.pol.Spec.Selector = w00Selector

					bt.pol = bt.createPolicy(bt.pol)
				})

				It("should have connectivity from all host-networked workloads to workload 0 via nodeport", func() {
					node0IP := bt.felixIP(0)
					node1IP := bt.felixIP(1)

					hostW0SrcIP := ExpectWithSrcIPs(node0IP)
					hostW1SrcIP := ExpectWithSrcIPs(node1IP)

					if bt.testOpts.ipv6 {
						switch bt.testOpts.tunnel {
						case "wireguard":
							if bt.testOpts.connTimeEnabled {
								hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
							}
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
						}
					} else {
						switch bt.testOpts.tunnel {
						case "wireguard":
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
						}
					}

					ports := ExpectWithPorts(bt.npPort)

					bt.cc.Expect(Some, bt.hostW[0], TargetIP(node0IP), ports, hostW0SrcIP)
					bt.cc.Expect(Some, bt.hostW[0], TargetIP(node1IP), ports, hostW0SrcIP)
					bt.cc.Expect(Some, bt.hostW[1], TargetIP(node0IP), ports, hostW1SrcIP)
					bt.cc.Expect(Some, bt.hostW[1], TargetIP(node1IP), ports, hostW1SrcIP)

					bt.cc.CheckConnectivity()
				})

				It("should have connectivity from all host-networked workloads to workload 0 via ExternalIP", func() {
					if bt.testOpts.connTimeEnabled {
						// not valid for CTLB as it is just and approx.
						return
					}
					// This test is primarily to make sure that the external
					// IPs do not interfere with the workaround and vise
					// versa.
					By("Setting ExternalIPs")
					bt.tc.Felixes[0].Exec("ip", "addr", "add", bt.testSvcExtIP0+"/"+bt.ipMask(), "dev", "eth0")
					bt.tc.Felixes[1].Exec("ip", "addr", "add", bt.testSvcExtIP1+"/"+bt.ipMask(), "dev", "eth0")

					ipRoute := []string{"ip"}
					if bt.testOpts.ipv6 {
						ipRoute = append(ipRoute, "-6")
					}

					// The external IPs must be routable
					By("Setting routes for the ExternalIPs")
					cmd := append(ipRoute[:len(ipRoute):len(ipRoute)],
						"route", "add", bt.testSvcExtIP1+"/"+bt.ipMask(), "via", bt.felixIP(1))
					bt.tc.Felixes[0].Exec(cmd...)
					cmd = append(ipRoute[:len(ipRoute):len(ipRoute)],
						"route", "add", bt.testSvcExtIP0+"/"+bt.ipMask(), "via", bt.felixIP(0))
					bt.tc.Felixes[1].Exec(cmd...)
					cmd = append(ipRoute[:len(ipRoute):len(ipRoute)],
						"route", "add", bt.testSvcExtIP1+"/"+bt.ipMask(), "via", bt.felixIP(1))
					bt.externalClient.Exec(cmd...)
					cmd = append(ipRoute[:len(ipRoute):len(ipRoute)],
						"route", "add", bt.testSvcExtIP0+"/"+bt.ipMask(), "via", bt.felixIP(0))
					bt.externalClient.Exec(cmd...)

					By("Allow ingress from external client", func() {
						bt.pol = api.NewGlobalNetworkPolicy()
						bt.pol.Namespace = "fv"
						bt.pol.Name = "policy-ext-client"
						bt.pol.Spec.Ingress = []api.Rule{
							{
								Action: "Allow",
								Source: api.EntityRule{
									Nets: []string{bt.containerIP(bt.externalClient) + "/" + bt.ipMask()},
								},
							},
						}
						w00Selector := fmt.Sprintf("name=='%s'", bt.w[0][0].Name)
						bt.pol.Spec.Selector = w00Selector

						bt.pol = bt.createPolicy(bt.pol)
					})

					node0IP := bt.felixIP(0)
					node1IP := bt.felixIP(1)

					hostW0SrcIP := ExpectWithSrcIPs(node0IP)
					hostW1SrcIP := ExpectWithSrcIPs(node1IP)
					hostW11SrcIP := ExpectWithSrcIPs(bt.testSvcExtIP1)

					if bt.testOpts.ipv6 {
						switch bt.testOpts.tunnel {
						case "none":
							hostW0SrcIP = ExpectWithSrcIPs(bt.testSvcExtIP0)
							hostW1SrcIP = ExpectWithSrcIPs(bt.testSvcExtIP1)
						case "wireguard":
							hostW0SrcIP = ExpectWithSrcIPs(bt.testSvcExtIP0)
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
							hostW11SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
						}
					} else {
						switch bt.testOpts.tunnel {
						case "wireguard":
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
							hostW11SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
						}
					}

					ports := ExpectWithPorts(80)

					bt.cc.Expect(Some, bt.hostW[0], TargetIP(bt.testSvcExtIP0), ports, ExpectWithSrcIPs(bt.testSvcExtIP0))
					bt.cc.Expect(Some, bt.hostW[1], TargetIP(bt.testSvcExtIP0), ports, hostW1SrcIP)
					bt.cc.Expect(Some, bt.hostW[0], TargetIP(bt.testSvcExtIP1), ports, hostW0SrcIP)
					bt.cc.Expect(Some, bt.hostW[1], TargetIP(bt.testSvcExtIP1), ports, hostW11SrcIP)

					bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.testSvcExtIP0), ports)
					bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.testSvcExtIP1), ports)

					bt.cc.CheckConnectivity()
				})

				_ = bt.testIfNotUDPUConnected && // two app with two sockets cannot conflict
					Context("with conflict from host-networked workloads via clusterIP and directly", func() {
						JustBeforeEach(func() {
							for i, felix := range bt.tc.Felixes {
								f := felix
								idx := i
								Eventually(func() bool {
									return checkServiceRoute(f, testSvc.Spec.ClusterIP)
								}, 10*time.Second, 300*time.Millisecond).Should(BeTrue(),
									fmt.Sprintf("felix %d failed to sync with service", idx))

								if bt.testOpts.ipv6 {
									felix.Exec("ip", "-6", "route")
								} else {
									felix.Exec("ip", "route")
								}
							}
						})
						if !bt.testOpts.connTimeEnabled {
							It("should have connection when via clusterIP starts first", func() {
								node1IP := bt.felixIP(1)

								hostW1SrcIP := ExpectWithSrcIPs(node1IP)

								switch bt.testOpts.tunnel {
								case "wireguard":
									hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
									if bt.testOpts.ipv6 {
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
									}
								}

								clusterIP := testSvc.Spec.ClusterIP
								port := uint16(testSvc.Spec.Ports[0].Port)

								By("syncing with service programming")
								ports := ExpectWithPorts(port)
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)
								bt.cc.CheckConnectivity()
								bt.cc.ResetExpectations()

								By("starting a persistent connection to cluster IP")
								pc := bt.hostW[1].StartPersistentConnection(clusterIP, int(port),
									workload.PersistentConnectionOpts{
										SourcePort:          12345,
										MonitorConnectivity: true,
									},
								)
								defer pc.Stop()

								bt.cc.Expect(Some, bt.hostW[1], bt.w[0][0], hostW1SrcIP, ExpectWithSrcPort(12345))
								bt.cc.CheckConnectivity()

								prevCount := pc.PongCount()
								Eventually(pc.PongCount, "5s").Should(BeNumerically(">", prevCount),
									"Expected to see pong responses on the connection but didn't receive any")
							})

							It("should have connection when direct starts first", func() {
								node1IP := bt.felixIP(1)

								hostW1SrcIP := ExpectWithSrcIPs(node1IP)

								switch bt.testOpts.tunnel {
								case "wireguard":
									hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
									if bt.testOpts.ipv6 {
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
									}
								}

								clusterIP := testSvc.Spec.ClusterIP
								port := uint16(testSvc.Spec.Ports[0].Port)

								By("syncing with service programming")
								ports := ExpectWithPorts(port)
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)
								bt.cc.CheckConnectivity()
								bt.cc.ResetExpectations()

								By("starting a persistent connection directly")
								pc := bt.hostW[1].StartPersistentConnection(bt.w[0][0].IP, 8055,
									workload.PersistentConnectionOpts{
										SourcePort:          12345,
										MonitorConnectivity: true,
									},
								)
								defer pc.Stop()

								bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports,
									hostW1SrcIP, ExpectWithSrcPort(12345))
								bt.cc.CheckConnectivity()

								prevCount := pc.PongCount()
								Eventually(pc.PongCount, "5s").Should(BeNumerically(">", prevCount),
									"Expected to see pong responses on the connection but didn't receive any")
							})
						}
					})

				It("should have connectivity from all host-networked workloads to workload 0 via clusterIP", func() {
					node0IP := bt.felixIP(0)
					node1IP := bt.felixIP(1)

					hostW0SrcIP := ExpectWithSrcIPs(node0IP)
					hostW1SrcIP := ExpectWithSrcIPs(node1IP)

					switch bt.testOpts.tunnel {
					case "wireguard":
						if bt.testOpts.ipv6 {
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
							hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
						} else {
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
						}
					}

					clusterIP := testSvc.Spec.ClusterIP
					ports := ExpectWithPorts(uint16(testSvc.Spec.Ports[0].Port))

					bt.tc.Felixes[0].Exec("sysctl", "-w", "net.ipv6.conf.eth0.disable_ipv6=0")
					bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv6.conf.eth0.disable_ipv6=0")

					// Also try host networked pods, both on a local and remote node.
					bt.cc.Expect(Some, bt.hostW[0], TargetIP(clusterIP), ports, hostW0SrcIP)
					bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)

					if bt.testOpts.protocol == "tcp" && !bt.testOpts.ipv6 {
						// Also excercise ipv4 as ipv6
						bt.cc.Expect(Some, bt.hostW[0], TargetIPv4AsIPv6(clusterIP), ports, hostW0SrcIP)
						bt.cc.Expect(Some, bt.hostW[1], TargetIPv4AsIPv6(clusterIP), ports, hostW1SrcIP)
					}

					bt.cc.CheckConnectivity()
				})

				It("should have connectivity from all host-networked workloads to workload 0 "+
					"via clusterIP with non-routable address set on lo", func() {
					// It only makes sense for turned off CTLB as with CTLB routing
					// picks the right source IP.
					if bt.testOpts.connTimeEnabled {
						return
					}
					By("Configuring ip on lo")
					bt.tc.Felixes[0].Exec("ip", "addr", "add", bt.loIP+"/"+bt.ipMask(), "dev", "lo")
					bt.tc.Felixes[1].Exec("ip", "addr", "add", bt.loIP+"/"+bt.ipMask(), "dev", "lo")

					By("testing connectivity")

					node0IP := bt.felixIP(0)
					node1IP := bt.felixIP(1)
					hostW0SrcIP := ExpectWithSrcIPs(node0IP)
					hostW1SrcIP := ExpectWithSrcIPs(node1IP)

					switch bt.testOpts.tunnel {
					case "wireguard":
						if bt.testOpts.ipv6 {
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
						} else {
							hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
						}
					}
					clusterIP := testSvc.Spec.ClusterIP
					ports := ExpectWithPorts(uint16(testSvc.Spec.Ports[0].Port))

					bt.cc.Expect(Some, bt.hostW[0], TargetIP(clusterIP), ports, hostW0SrcIP)
					bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)

					bt.cc.CheckConnectivity()
				})
			})
		}

		if intLocal {
			It("workload should have connectivity to self via local and not remote node", func() {
				w00Expects := []ExpectationOption{ExpectWithPorts(bt.npPort)}
				hostW0SrcIP := ExpectWithSrcIPs(bt.felixIP(0))
				if bt.testOpts.ipv6 {
					hostW0SrcIP = ExpectWithSrcIPs(bt.felixIP(0))
					switch bt.testOpts.tunnel {
					case "wireguard":
						hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
					}
				}

				if !bt.testOpts.connTimeEnabled {
					w00Expects = append(w00Expects, hostW0SrcIP)
				}

				bt.cc.Expect(None, bt.w[0][0], TargetIP(bt.felixIP(1)), w00Expects...)
				bt.cc.Expect(Some, bt.w[0][0], TargetIP(bt.felixIP(0)), w00Expects...)
				bt.cc.CheckConnectivity()
			})
		} else {
			It("workload should have connectivity to self via local/remote node", func() {
				w00Expects := []ExpectationOption{ExpectWithPorts(bt.npPort)}
				hostW0SrcIP := ExpectWithSrcIPs(bt.felixIP(0))
				if bt.testOpts.ipv6 {
					switch bt.testOpts.tunnel {
					case "wireguard":
						hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
					}
				}

				if !bt.testOpts.connTimeEnabled {
					w00Expects = append(w00Expects, hostW0SrcIP)
				}

				bt.cc.Expect(Some, bt.w[0][0], TargetIP(bt.felixIP(1)), w00Expects...)
				bt.cc.Expect(Some, bt.w[0][0], TargetIP(bt.felixIP(0)), w00Expects...)
				bt.cc.CheckConnectivity()
			})
		}

		It("should not have connectivity from external to w[0] via local/remote node", func() {
			bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
			bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(0)), bt.npPort)
			// Include a check that goes via the local nodeport to make sure the dataplane has converged.
			bt.cc.ExpectSome(bt.w[0][1], TargetIP(bt.felixIP(0)), bt.npPort)
			bt.cc.CheckConnectivity()
		})

		Describe("after updating the policy to allow traffic from externalClient", func() {
			BeforeEach(func() {
				extClIP := bt.externalClient.IP + "/32"
				if bt.testOpts.ipv6 {
					extClIP = bt.externalClient.IPv6 + "/128"
				}
				bt.pol.Spec.Ingress = []api.Rule{
					{
						Action: "Allow",
						Source: api.EntityRule{
							Nets: []string{extClIP},
						},
					},
				}
				bt.pol = bt.updatePolicy(bt.pol)
			})

			if extLocal && !bt.testOpts.connTimeEnabled {
				It("should not have connectivity from external to w[0] via node1->node0 fwd", func() {
					bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
					// Include a check that goes via the nodeport with a local backing pod to make sure the dataplane has converged.
					bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(0)), bt.npPort)
					bt.cc.CheckConnectivity()
				})
			} else if !bt.testOpts.connTimeEnabled && !intLocal /* irrelevant option for extClient */ {
				It("should have connectivity from external to w[0] via node1->node0 fwd", func() {
					By("checking the connectivity and thus populating the  neigh table", func() {
						bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
						bt.cc.CheckConnectivity()
					})

					// The test does not make sense in DSR mode as the neigh
					// table is not used on the return path.
					if !bt.testOpts.dsr {
						var srcMAC, dstMAC string

						By("making sure that neigh table is populated", func() {
							var (
								out string
								err error
							)

							if bt.testOpts.ipv6 {
								out, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "-6", "arp", "dump")
							} else {
								out, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "arp", "dump")
							}
							Expect(err).NotTo(HaveOccurred())

							arpRegexp := regexp.MustCompile(fmt.Sprintf(".*%s : (.*) -> (.*)", bt.felixIP(1)))

							lines := strings.SplitSeq(out, "\n")
							for l := range lines {
								if strings.Contains(l, bt.felixIP(1)) {
									MACs := arpRegexp.FindStringSubmatch(l)
									Expect(MACs).To(HaveLen(3))
									srcMAC = MACs[1]
									dstMAC = MACs[2]
								}
							}

							Expect(srcMAC).NotTo(Equal(""))
							Expect(dstMAC).NotTo(Equal(""))
						})

						// Since local-host networking ignores L2 addresses, we
						// need to make sure by other means that they are set
						// correctly.
						By("making sure that return VXLAN has the right MACs using tcpdump", func() {
							tcpdump := bt.tc.Felixes[0].AttachTCPDump("eth0")
							tcpdump.SetLogEnabled(true)
							tcpdump.AddMatcher("MACs", regexp.MustCompile(fmt.Sprintf("%s > %s", srcMAC, dstMAC)))
							tcpdump.Start(bt.infra, "-e", "udp", "and", "src", bt.felixIP(0), "and", "port", "4789")

							bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
							bt.cc.CheckConnectivity()

							Eventually(func() int { return tcpdump.MatchCount("MACs") }).
								Should(BeNumerically(">", 0), "MACs do not match")
						})
					}
				})

				// Our unconnected test client cannot handle multiple streams. Two
				// clients cannot use the same local address. The connected case shows
				// that it works in principle.
				_ = bt.testIfNotUDPUConnected && It("should not break connectivity with source port collision", func() {
					By("Synchronizing with policy and services")
					bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(0)), ExpectWithPorts(bt.npPort))
					bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(1)), ExpectWithPorts(bt.npPort))
					bt.cc.CheckConnectivity()

					pc := &PersistentConnection{
						Runtime:             bt.externalClient,
						RuntimeName:         bt.externalClient.Name,
						IP:                  bt.felixIP(0),
						Port:                int(bt.npPort),
						SourcePort:          12345,
						Protocol:            bt.testOpts.protocol,
						MonitorConnectivity: true,
					}

					err := pc.Start()
					Expect(err).NotTo(HaveOccurred())
					defer pc.Stop()

					Eventually(pc.PongCount, "5s").Should(
						BeNumerically(">", 0),
						"Expected to see pong responses on the connection but didn't receive any")
					log.Info("Pongs received within last 1s")

					bt.cc.ResetExpectations()
					bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(1)),
						ExpectWithPorts(bt.npPort), ExpectWithSrcPort(12345))
					bt.cc.CheckConnectivity()

					prevCount := pc.PongCount()

					Eventually(pc.PongCount, "5s").Should(BeNumerically(">", prevCount),
						"Expected to see pong responses on the connection but didn't receive any")
					log.Info("Pongs received within last 1s")
				})

				_ = bt.testIfTCP && It("should survive conntrack cleanup sweep", func() {
					By("checking the connectivity and thus syncing with service creation", func() {
						bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
						bt.cc.CheckConnectivity()
					})

					By("monitoring a persistent connection", func() {
						// Pin a source port below the ephemeral range: the kernel may
						// otherwise reuse a sync probe's port and the SYN would hit that
						// probe's (possibly RST-seen) conntrack entry.
						pc := &PersistentConnection{
							Runtime:             bt.externalClient,
							RuntimeName:         bt.externalClient.Name,
							IP:                  bt.felixIP(1),
							Port:                int(bt.npPort),
							SourcePort:          12345,
							Protocol:            bt.testOpts.protocol,
							MonitorConnectivity: true,
						}

						err := pc.Start()
						Expect(err).NotTo(HaveOccurred())
						defer pc.Stop()

						EventuallyWithOffset(1, pc.PongCount, "5s").Should(
							BeNumerically(">", 0),
							"Expected to see pong responses on the connection but didn't receive any")
						log.Info("Pongs received within last 1s")

						// We make sure that at least one iteration of the conntrack
						// cleanup executes and we periodically monitor the connection if
						// it is alive by checking that the number of PONGs keeps
						// increasing.
						start := time.Now()
						prevCount := pc.PongCount()
						for time.Since(start) < 2*timeouts.ScanPeriod {
							time.Sleep(time.Second)
							newCount := pc.PongCount()
							Expect(prevCount).Should(
								BeNumerically("<", newCount),
								"No new pongs since the last iteration. Connection broken?",
							)
							prevCount = newCount
						}
					})
				})

				_ = bt.testIfTCP && !bt.testOpts.ipv6 && bt.testOpts.bpfLogLevel == "debug" && !bt.testOpts.dsr &&
					bt.testOpts.tunnel != "vxlan" &&
					It("tcp should survive spurious RST", func() {
						bt.externalClient.Exec("ip", "route", "add", bt.w[0][0].IP, "via", bt.felixIP(0))
						pc := &PersistentConnection{
							Runtime:             bt.externalClient,
							RuntimeName:         bt.externalClient.Name,
							IP:                  bt.w[0][0].IP,
							Port:                8055,
							SourcePort:          54321,
							Protocol:            bt.testOpts.protocol,
							MonitorConnectivity: true,
							Sleep:               21 * time.Second,
						}
						tcpdump := bt.tc.Felixes[0].AttachTCPDump("eth0")
						tcpdump.SetLogEnabled(true)
						tcpdump.Start(bt.infra, "tcp", "port", "8055")

						err := pc.Start()
						Expect(err).NotTo(HaveOccurred())
						defer pc.Stop()

						EventuallyWithOffset(1, pc.PongCount, "5s").Should(
							BeNumerically(">", 0),
							"Expected to see pong responses on the connection but didn't receive any")
						log.Info("Pongs received within last 1s")

						// Now we send a spurious RST, which would bring the connection
						// down as the pace is a PING every 21s so once a periodic
						// cleanup ticks the entry is older than the TCPResetSeen timer
						// of 5s (40s by default).
						err = bt.externalClient.ExecMayFail("pktgen",
							bt.containerIP(bt.externalClient), bt.w[0][0].IP, "tcp",
							"--port-src", "54321", "--port-dst", "8055", "--tcp-rst", "--tcp-seq-no=123456")
						Expect(err).NotTo(HaveOccurred())

						time.Sleep(200 * time.Millisecond)

						// This is quite a bit artificial. We send a totally random ACK.
						// If the connection was idle for TCPResetSeen timeout, we clean
						// it up no matter what. This random ack kinda mimics that the
						// connection is not idle. (1) our conntrack does not maintain
						// the "in-window" for simplicity so it will say, OK some data
						// still going through, don't rush to clean it up. (2) it
						// triggers a proper ACK from the receiver side and its
						// ACKnowledgement from the sender side as a response, so some
						// real traffic, but no data. It allows us to control things
						// more precisely than say keepalive and minic active
						// connection.
						err = bt.externalClient.ExecMayFail("pktgen", bt.containerIP(bt.externalClient), bt.w[0][0].IP, "tcp",
							"--port-src", "54321", "--port-dst", "8055", "--tcp-ack-no=87238974", "--tcp-seq-no=98793")
						Expect(err).NotTo(HaveOccurred())

						// We make sure that at least two iteration of the conntrack
						// cleanup executes and we periodically monitor the connection if
						// it is alive by checking that the number of PONGs keeps
						// increasing. The ct entry may not be old enough in the first
						// iteration yet.
						time.Sleep(3 * timeouts.ScanPeriod)
						prevCount := pc.PongCount()

						// Try log enough to see a ping-pong
						Eventually(pc.PongCount, "22s", "1s").Should(
							BeNumerically(">", prevCount),
							"No new pongs since the last iteration. Connection broken?")
					})

				if !bt.testOpts.dsr {
					// When DSR is enabled, we need to have away how to pass the
					// original traffic back.
					//
					// felixes[0].Exec("ip", "route", "add", "192.168.20.0/24", "via", felixes[1].IP)
					//
					// This does not work since the other node would treat it as
					// DNAT due to the existing CT entries and NodePort traffix
					// otherwise :-/

					It("should have connectivity from external to w[0] via node1IP2 -> nodeIP1 -> node0 fwd", func() {
						// 192.168.20.1              +----------|---------+
						//      |                    |          |         |
						//      v                    |          |         V
						//    eth20                 eth0        |       eth0
						//  10.0.0.20:30333 --> felixes[1].IP   |   felixes[0].IP
						//                                      |        |
						//                                      |        V
						//                                      |     caliXYZ
						//                                      |    w[0][0].IP:8055
						//                                      |
						//                node1                 |      node0

						var (
							eth20                     *workload.Workload
							eth20IP, mask, eth20Route string
							eth20ExtIP                string
						)

						defer func() {
							if eth20 != nil {
								eth20.Stop()
							}
						}()
						if bt.testOpts.ipv6 {
							eth20IP = "fd00::2001"
							eth20Route = "fd00::2000/120"
							eth20ExtIP = "1000::0020"
							mask = "128"

						} else {
							eth20IP = "192.168.20.1"
							eth20Route = "192.168.20.0/24"
							eth20ExtIP = "10.0.0.20"
							mask = "32"
						}

						By("setting up node's fake external iface", func() {
							// We name the iface eth20 since such ifaces are
							// treated by felix as external to the node
							//
							// Using a test-workload creates the namespaces and the
							// interfaces to emulate the host NICs
							eth20 = &workload.Workload{
								Name:          "eth20",
								C:             bt.tc.Felixes[1].Container,
								IP:            eth20IP,
								Ports:         "57005", // 0xdead
								Protocol:      bt.testOpts.protocol,
								InterfaceName: "eth20",
								MTU:           1500, // Need to match host MTU or felix will restart.
							}
							err := eth20.Start(bt.infra)
							Expect(err).NotTo(HaveOccurred())

							// assign address to eth20 and add route to the .20 network
							if bt.testOpts.ipv6 {
								bt.tc.Felixes[1].Exec("ip", "-6", "route", "add", eth20Route, "dev", "eth20")
								bt.tc.Felixes[1].Exec("ip", "-6", "addr", "add", eth20ExtIP+"/"+mask, "dev", "eth20")
								_, err = eth20.RunCmd("ip", "-6", "route", "add", eth20ExtIP+"/"+mask, "dev", "eth0")
								Expect(err).NotTo(HaveOccurred())
								// Add a route to felix[1] to be able to reach the nodeport
								_, err = eth20.RunCmd("ip", "-6", "route", "add", bt.felixIP(1)+"/"+mask, "via", eth20ExtIP)
								Expect(err).NotTo(HaveOccurred())
							} else {
								bt.tc.Felixes[1].Exec("ip", "route", "add", eth20Route, "dev", "eth20")
								bt.tc.Felixes[1].Exec("ip", "addr", "add", eth20ExtIP+"/"+mask, "dev", "eth20")
								_, err = eth20.RunCmd("ip", "route", "add", eth20ExtIP+"/"+mask, "dev", "eth0")
								Expect(err).NotTo(HaveOccurred())
								// Add a route to felix[1] to be able to reach the nodeport
								_, err = eth20.RunCmd("ip", "route", "add", bt.felixIP(1)+"/"+mask, "via", eth20ExtIP)
								Expect(err).NotTo(HaveOccurred())
								// This multi-NIC scenario works only if the kernel's RPF check
								// is not strict so we need to override it for the test and must
								// be set properly when product is deployed. We reply on
								// iptables to do require check for us.
								bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv4.conf.eth0.rp_filter=2")
								bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv4.conf.eth20.rp_filter=2")
							}
						})

						By("setting up routes to .20 net on dest node to trigger RPF check", func() {
							if bt.testOpts.ipv6 {
								// set up a dummy interface just for the routing purpose
								bt.tc.Felixes[0].Exec("ip", "-6", "link", "add", "dummy1", "type", "dummy")
								bt.tc.Felixes[0].Exec("ip", "-6", "link", "set", "dummy1", "up")
								// set up route to the .20 net through the dummy iface. This
								// makes the .20 a universally reachable external world from the
								// internal/private eth0 network
								bt.tc.Felixes[0].Exec("ip", "-6", "route", "add", eth20Route, "dev", "dummy1")
							} else {
								// set up a dummy interface just for the routing purpose
								bt.tc.Felixes[0].Exec("ip", "link", "add", "dummy1", "type", "dummy")
								bt.tc.Felixes[0].Exec("ip", "link", "set", "dummy1", "up")
								// set up route to the .20 net through the dummy iface. This
								// makes the .20 a universally reachable external world from the
								// internal/private eth0 network
								bt.tc.Felixes[0].Exec("ip", "route", "add", eth20Route, "dev", "dummy1")
								// This multi-NIC scenario works only if the kernel's RPF check
								// is not strict so we need to override it for the test and must
								// be set properly when product is deployed. We reply on
								// iptables to do require check for us.
								bt.tc.Felixes[0].Exec("sysctl", "-w", "net.ipv4.conf.eth0.rp_filter=2")
								bt.tc.Felixes[0].Exec("sysctl", "-w", "net.ipv4.conf.dummy1.rp_filter=2")
							}
						})

						By("Allowing traffic from the eth20 network", func() {
							bt.pol.Spec.Ingress = []api.Rule{
								{
									Action: "Allow",
									Source: api.EntityRule{
										Nets: []string{
											eth20.IP + "/" + bt.ipMask(),
										},
									},
								},
							}
							bt.pol = bt.updatePolicy(bt.pol)
						})

						By("Checking that there is connectivity from eth20 network", func() {
							bt.cc.ExpectSome(eth20, TargetIP(bt.felixIP(1)), bt.npPort)
							bt.cc.CheckConnectivity()
						})
					})
				}

				if bt.testOpts.protocol == "tcp" {

					const (
						hostIfaceMTU = 1500
						podIfaceMTU  = 1450
						sendLen      = hostIfaceMTU
						recvLen      = podIfaceMTU
					)

					Context("with TCP, tx/rx close to MTU size on NP via node1->node0 ", func() {
						It("should not adjust MTU on client side if GRO off on nodes", func() {
							// force non-GSO packets on node ingress
							err := bt.tc.Felixes[1].ExecMayFail("ethtool", "-K", "eth0", "gro", "off")
							Expect(err).NotTo(HaveOccurred())

							bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(1)),
								ExpectWithPorts(bt.npPort),
								ExpectWithSendLen(sendLen),
								ExpectWithRecvLen(recvLen),
								ExpectWithClientAdjustedMTU(hostIfaceMTU, hostIfaceMTU),
							)
							bt.cc.CheckConnectivity()
						})
					})
				}
			}

			if !bt.testOpts.connTimeEnabled {
				It("should have connectivity from external to w[0] via node0", func() {
					log.WithFields(log.Fields{
						"externalClientIP": bt.containerIP(bt.externalClient),
						"nodePortIP":       bt.felixIP(1),
					}).Infof("external->nodeport connection")

					bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(0)), bt.npPort)
					bt.cc.CheckConnectivity()
				})
				if !bt.testOpts.ipv6 && !bt.testOpts.dsr &&
					bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected {
					It("should have connectivity from external to w[0] via node0 with fragments", func() {
						log.WithFields(log.Fields{
							"externalClientIP": bt.containerIP(bt.externalClient),
							"nodePortIP":       bt.felixIP(1),
						}).Infof("external->nodeport connection")

						bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(0)),
							ExpectWithPorts(bt.npPort),
							ExpectWithSendLen(4000))
						bt.cc.CheckConnectivity()

						tcpdumpHost := bt.tc.Felixes[0].AttachTCPDump("eth0")
						tcpdumpHost.SetLogEnabled(true)
						tcpdumpHost.AddMatcher("host-frags", regexp.MustCompile("proto UDP"))
						tcpdumpHost.Start(bt.infra, "-vvv", "src", bt.containerIP(bt.externalClient),
							"and", "dst", string(TargetIP(bt.felixIP(0))), "and", "ip[6:2]", "&", "0x3fff", "!=", "0") // match UDP fragments

						tcpdumpWL := bt.w[0][0].AttachTCPDump()
						tcpdumpWL.SetLogEnabled(true)
						tcpdumpWL.AddMatcher("wl-frags", regexp.MustCompile("proto UDP"))
						tcpdumpWL.Start(bt.infra, "-vvv", "src", bt.containerIP(bt.externalClient),
							"and", "dst", bt.w[0][0].IP, "and", "ip[6:2]", "&", "0x3fff", "!=", "0") // match UDP fragments
						bt.cc.CheckConnectivity()
						Eventually(tcpdumpWL.MatchCountFn("wl-frags"), "5s", "330ms").
							Should(BeNumerically("==", 3), "Expected to see 3 fragments on the wl but didn't")
					})
				}
			}
		})
	}

	Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort)), func() {
		nodePortsTest(false, false)

		if !bt.testOpts.connTimeEnabled && bt.testOpts.tunnel == "none" &&
			bt.testOpts.protocol == "tcp" && !bt.testOpts.dsr {
			Context("with small MTU between remote client and cluster", func() {
				var remoteWL *workload.Workload
				hostNP := uint16(30555)

				BeforeEach(func() {
					remoteWL = &workload.Workload{
						C:             bt.externalClient,
						Name:          "remoteWL",
						InterfaceName: "ethwl",
						Protocol:      bt.testOpts.protocol,
						MTU:           1500,
					}

					remoteWLIP := "192.168.15.15"
					remoteWL.IP = remoteWLIP
					if bt.testOpts.ipv6 {
						remoteWLIP = "dead:beef:1515::1515"
						remoteWL.IP6 = remoteWLIP
					}

					err := remoteWL.Start(bt.infra)
					Expect(err).NotTo(HaveOccurred())

					clusterIP := "10.101.0.211"
					if bt.testOpts.ipv6 {
						clusterIP = "dead:beef::abcd:0:0:211"
					}

					svcHostNP := k8sService("test-host-np", clusterIP, bt.hostW[0], 81, 8055, int32(hostNP), bt.testOpts.protocol)
					testSvcNamespace := svcHostNP.Namespace
					_, err = bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), svcHostNP, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())
					Eventually(checkSvcEndpoints(bt.k8sClient, svcHostNP), "10s").Should(Equal(1),
						"Service endpoints didn't get created? Is controller-manager happy?")

					if bt.testOpts.ipv6 {
						bt.externalClient.Exec("ip", "-6", "route", "add", remoteWLIP, "dev",
							remoteWL.InterfaceName, "scope", "link")
						bt.externalClient.Exec("ip", "-6", "route", "add", bt.w[0][0].IP, "via", bt.tc.Felixes[0].IPv6, "dev", "eth0")
						bt.externalClient.Exec("ip", "addr", "add", "169.254.169.254", "dev", remoteWL.InterfaceName)
						// Need to change the MTU on the host side of the veth. If
						// we change it on the eth0 of the docker iface, no ICMP
						// is generated.
						bt.externalClient.Exec("ip", "link", "set", "ethwl", "mtu", "1300")
						for _, f := range bt.tc.Felixes {
							f.Exec("ip", "-6", "route", "add", remoteWLIP,
								"via", bt.externalClient.IPv6, "dev", "eth0")
						}
					} else {
						bt.externalClient.Exec("ip", "route", "add", remoteWLIP, "dev",
							remoteWL.InterfaceName, "scope", "link")
						bt.externalClient.Exec("ip", "route", "add", bt.w[0][0].IP, "via", bt.tc.Felixes[0].IP, "dev", "eth0")
						bt.externalClient.Exec("ip", "addr", "add", "169.254.169.254", "dev", remoteWL.InterfaceName)
						// Need to change the MTU on the host side of the veth. If
						// we change it on the eth0 of the docker iface, not ICMP
						// is generated.
						bt.externalClient.Exec("ip", "link", "set", "ethwl", "mtu", "1300")
						for _, f := range bt.tc.Felixes {
							f.Exec("ip", "route", "add", remoteWLIP,
								"via", bt.externalClient.IP, "dev", "eth0")
						}
					}

					bt.pol.Spec.Ingress = []api.Rule{
						{
							Action: "Allow",
							Source: api.EntityRule{
								Nets: []string{remoteWLIP + "/" + bt.ipMask()},
							},
						},
					}
					bt.pol = bt.updatePolicy(bt.pol)
				})

				It("should have connectivity to service backend", func() {
					tcpdump := bt.w[0][0].AttachTCPDump()
					tcpdump.SetLogEnabled(true)
					tcpdump.AddMatcher("mtu-1300", regexp.MustCompile("mtu 1300"))
					tcpdump.Start(bt.infra, "-vvv", "icmp", "or", "icmp6")

					ipRouteFlushCache := []string{"ip", "route", "flush", "cache"}
					if bt.testOpts.ipv6 {
						ipRouteFlushCache = []string{"ip", "-6", "route", "flush", "cache"}
					}

					By("Trying directly to pod")
					bt.w[0][0].Exec(ipRouteFlushCache...)
					bt.cc.Expect(Some, remoteWL, bt.w[0][0], ExpectWithPorts(8055), ExpectWithRecvLen(1350))
					bt.cc.CheckConnectivity()
					Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

					By("Trying directly to node with pod")
					bt.cc.ResetExpectations()
					tcpdump.ResetCount("mtu-1300")
					bt.w[0][0].Exec(ipRouteFlushCache...)
					bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(0)), ExpectWithPorts(bt.npPort), ExpectWithRecvLen(1350))
					bt.cc.CheckConnectivity()
					Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

					By("Trying to node without pod")
					bt.cc.ResetExpectations()
					tcpdump.ResetCount("mtu-1300")
					bt.w[0][0].Exec(ipRouteFlushCache...)
					bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(1)), ExpectWithPorts(bt.npPort), ExpectWithRecvLen(1350))
					bt.cc.CheckConnectivity()
					Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))
				})

				It("should have connectivity to service host-networked backend", func() {
					tcpdump := bt.tc.Felixes[0].AttachTCPDump("eth0")
					tcpdump.SetLogEnabled(true)
					tcpdump.AddMatcher("mtu-1300", regexp.MustCompile("mtu 1300"))
					// we also need to watch for the ICMP forwarded to the host with the backend via VXLAN
					tcpdump.Start(bt.infra, "-vvv", "icmp", "or", "icmp6", "or", "udp", "port", "4789")

					ipRouteFlushCache := []string{"ip", "route", "flush", "cache"}
					if bt.testOpts.ipv6 {
						ipRouteFlushCache = []string{"ip", "-6", "route", "flush", "cache"}
					}

					By("Trying directly to host")
					bt.tc.Felixes[0].Exec(ipRouteFlushCache...)
					bt.cc.Expect(Some, remoteWL, bt.hostW[0], ExpectWithPorts(8055), ExpectWithRecvLen(1350))
					bt.cc.CheckConnectivity()
					Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

					By("Trying directly to node with pod")
					bt.cc.ResetExpectations()
					tcpdump.ResetCount("mtu-1300")
					bt.tc.Felixes[0].Exec(ipRouteFlushCache...)
					bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(0)), ExpectWithPorts(hostNP), ExpectWithRecvLen(1350))
					bt.cc.CheckConnectivity()
					Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

					By("Trying to node without pod")
					bt.cc.ResetExpectations()
					tcpdump.ResetCount("mtu-1300")
					bt.tc.Felixes[0].Exec(ipRouteFlushCache...)
					bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(1)), ExpectWithPorts(hostNP), ExpectWithRecvLen(1350))
					bt.cc.CheckConnectivity()
					// tpcudmp for some reason does not print content of the vxlan
					// packet when it is over ipv6
					if !bt.testOpts.ipv6 {
						Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))
					}
				})
			})
		}
	})

	// FIXME connect time shares the same NAT table and it is a lottery which one it gets
	if !bt.testOpts.connTimeEnabled {
		Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort))+
			" ExternalTrafficPolicy=local", func() {
			nodePortsTest(true, false)
		})
		Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort))+
			" InternalTrafficPolicy=local", func() {
			nodePortsTest(false, true)
		})
	}
}
