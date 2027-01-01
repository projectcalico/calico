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
	"net"
	"regexp"
	"strconv"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/projectcalico/calico/felix/bpf/nat"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
)

func bpfLoadBalancerServiceTests(bt *bpfTestContext) {
	Describe("Test Load balancer service with external IP", func() {
		if bt.testOpts.connTimeEnabled {
			// FIXME externalClient also does conntime balancing
			return
		}

		srcIPRange := []string{}
		externalIP := []string{bt.extIP}
		testSvcName := "test-lb-service-extip"
		tgtPort := 8055
		var testSvc *v1.Service
		var ip []string
		var port uint16
		BeforeEach(func() {
			bt.externalClient.Exec("ip", "route", "add", bt.extIP, "via", bt.felixIP(0))
			testSvc = k8sCreateLBServiceWithEndPoints(bt.k8sClient, testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort,
				bt.testOpts.protocol, externalIP, srcIPRange)
			// when we point Load Balancer to a node in GCE it adds local routes to the external IP on the hosts.
			// Similarity add local routes for externalIP on testContainers.Felix[0], testContainers.Felix[1]
			bt.tc.Felixes[1].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
			bt.tc.Felixes[0].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
			ip = testSvc.Spec.ExternalIPs
			port = uint16(testSvc.Spec.Ports[0].Port)
			bt.pol.Spec.Ingress = []api.Rule{
				{
					Action: "Allow",
					Source: api.EntityRule{
						Nets: []string{
							bt.containerIP(bt.externalClient) + "/" + bt.ipMask(),
							bt.w[0][1].IP + "/" + bt.ipMask(),
							bt.w[1][0].IP + "/" + bt.ipMask(),
							bt.w[1][1].IP + "/" + bt.ipMask(),
						},
					},
				},
			}
			bt.pol = bt.updatePolicy(bt.pol)
		})

		It("should have connectivity from workloads[1][0],[1][1], [0][1] and external client via external IP to workload 0", func() {
			bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
			bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)
			bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip[0]), port)
			bt.cc.ExpectSome(bt.externalClient, TargetIP(ip[0]), port)
			bt.cc.CheckConnectivity()
		})

		It("should handle temporary overlap of external IPs", func() {
			By("Having connectivity to external IP initially")
			bt.cc.ExpectSome(bt.externalClient, TargetIP(ip[0]), port)
			bt.cc.CheckConnectivity()

			By("Adding second service with same external IP")
			clusterIP2 := "10.101.0.11"

			if bt.testOpts.ipv6 {
				clusterIP2 = "dead:beef::abcd:0:0:11"
			}
			testSvc = k8sCreateLBServiceWithEndPoints(bt.k8sClient, testSvcName+"-2", clusterIP2, bt.w[0][0], 80, tgtPort,
				bt.testOpts.protocol, externalIP, srcIPRange)

			By("Deleting first service")
			err := bt.k8sClient.CoreV1().Services(testSvc.Namespace).Delete(context.Background(), testSvcName, metav1.DeleteOptions{})
			Expect(err).NotTo(HaveOccurred())

			By("Waiting for first service's NAT key to be removed from the dataplane")
			familyInt := 4
			if bt.testOpts.ipv6 {
				familyInt = 6
			}
			var deletedSvcNATKey nat.FrontendKeyInterface
			if bt.testOpts.ipv6 {
				deletedSvcNATKey = nat.NewNATKeyV6(net.ParseIP(bt.clusterIP), port, bt.numericProto)
			} else {
				deletedSvcNATKey = nat.NewNATKey(net.ParseIP(bt.clusterIP), port, bt.numericProto)
			}
			Eventually(func() bool {
				natmaps, _, _ := dumpNATMapsAny(familyInt, bt.tc.Felixes[0])
				_, ok := natmaps[deletedSvcNATKey]
				return ok
			}, "30s", "1s").Should(BeFalse(), "first service's NAT key should have been removed")

			By("And still having connectivity...")
			bt.cc.ExpectSome(bt.externalClient, TargetIP(ip[0]), port)
			bt.cc.CheckConnectivity()
		})
	})

	Context("Test load balancer service with src ranges", func() {
		var testSvc *v1.Service
		tgtPort := 8055
		externalIP := []string{bt.extIP}
		srcIPRange := []string{"10.65.1.0/24"}
		if bt.testOpts.ipv6 {
			srcIPRange = []string{"dead:beef::1:0/120"}
		}
		testSvcName := "test-lb-service-extip"
		var ip []string
		var port uint16
		BeforeEach(func() {
			testSvc = k8sCreateLBServiceWithEndPoints(bt.k8sClient, testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort,
				bt.testOpts.protocol, externalIP, srcIPRange)
			bt.tc.Felixes[1].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
			bt.tc.Felixes[0].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
			ip = testSvc.Spec.ExternalIPs
			port = uint16(testSvc.Spec.Ports[0].Port)
		})
		It("should have connectivity from workloads[1][0],[1][1] via external IP to workload 0", func() {
			bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
			bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)
			bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip[0]), port)
			bt.cc.CheckConnectivity()
		})
	})

	Context("Test load balancer service with no backend", func() {
		if bt.testOpts.connTimeEnabled || bt.testOpts.udpUnConnected {
			// Skip UDP unconnected, connecttime load balancing cases as externalClient also does conntime balancing
			return
		}

		var testSvc *v1.Service
		tgtPort := 8055
		externalIP := []string{bt.extIP}
		srcIPRange := []string{}
		testSvcName := "test-lb-service-extip"
		var port uint16
		var ip []string

		BeforeEach(func() {
			bt.externalClient.Exec("ip", "route", "add", bt.extIP, "via", bt.felixIP(0))
			// create a service workload as nil, so that the service has no backend
			testSvc = k8sCreateLBServiceWithEndPoints(bt.k8sClient, testSvcName, bt.clusterIP, nil, 80, tgtPort,
				bt.testOpts.protocol, externalIP, srcIPRange)
			bt.tc.Felixes[1].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
			bt.tc.Felixes[0].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
			ip = testSvc.Spec.ExternalIPs
			port = uint16(testSvc.Spec.Ports[0].Port)
			bt.pol.Spec.Ingress = []api.Rule{
				{
					Action: "Allow",
					Source: api.EntityRule{
						Nets: []string{
							bt.externalClient.IP + "/32",
						},
					},
				},
			}
			bt.pol = bt.updatePolicy(bt.pol)

			// The test sends a single probe. Before felix-0 has the frontend, the
			// probe misses NAT and the host stack's RST also reads as "connection
			// refused", but no ICMP unreachable is sent. The frontend can land
			// late because the local route above makes felix-0 restart its
			// service syncer.
			Eventually(func() bool {
				m, _, _ := dumpNATMapsAny(bt.ipFamily(), bt.tc.Felixes[0])
				v, ok := m[bt.natFrontendKey(ip[0], port)]
				return ok && v.Count() == 0
			}, "10s", "200ms").Should(BeTrue(), "felix-0 did not program the no-backend external IP frontend")
		})

		It("should not have connectivity from external client, and return connection refused", func() {
			icmpProto := "icmp"
			if bt.testOpts.ipv6 {
				icmpProto = "icmp6"
			}

			tcpdump := bt.externalClient.AttachTCPDump("any")
			tcpdump.SetLogEnabled(true)
			if bt.testOpts.ipv6 {
				tcpdump.AddMatcher("unreach", regexp.MustCompile(`destination unreachable`))
				tcpdump.AddMatcher("bad csum", regexp.MustCompile(`bad icmp6 cksum`))
			} else {
				tcpdump.AddMatcher("unreach", regexp.MustCompile(`port \d+ unreachable`))
				tcpdump.AddMatcher("bad csum", regexp.MustCompile(`wrong icmp cksum`))
			}

			tcpdump.Start(bt.infra, "-vv", bt.testOpts.protocol, "port", strconv.Itoa(int(port)), "or", icmpProto)

			bt.cc.Expect(None, bt.externalClient, TargetIP(ip[0]),
				ExpectWithPorts(port),
				ExpectNoneWithError("connection refused"),
			)
			bt.cc.CheckConnectivity()

			Eventually(func() int { return tcpdump.MatchCount("unreach") }, "5s", "300ms").
				Should(BeNumerically(">", 0))
			// XXX
			// Expect(tcpdump.MatchCount("bad csum")).To(Equal(0))
		})
	})

	Describe("Test load balancer service with external Client,src ranges", func() {
		if bt.testOpts.connTimeEnabled {
			// FIXME externalClient also does conntime balancing
			return
		}

		var testSvc *v1.Service
		tgtPort := 8055
		externalIP := []string{bt.extIP}
		testSvcName := "test-lb-service-extip"
		var ip []string
		var port uint16
		var srcIPRange []string
		BeforeEach(func() {
			ipRoute := []string{"ip"}
			srcIPRange = []string{"10.65.1.0/24"}
			if bt.testOpts.ipv6 {
				ipRoute = append(ipRoute, "-6")
				srcIPRange = []string{"dead:beef::1:0/120"}
			}

			cmd := append(ipRoute[:len(ipRoute):len(ipRoute)],
				"route", "add", bt.extIP, "via", bt.felixIP(0))
			bt.externalClient.Exec(cmd...)
			bt.pol.Spec.Ingress = []api.Rule{
				{
					Action: "Allow",
					Source: api.EntityRule{
						Nets: []string{
							bt.containerIP(bt.externalClient) + "/" + bt.ipMask(),
						},
					},
				},
			}
			bt.pol = bt.updatePolicy(bt.pol)
			cmd = append(ipRoute[:len(ipRoute):len(ipRoute)],
				"route", "add", "local", bt.extIP, "dev", "eth0")
			bt.tc.Felixes[1].Exec(cmd...)
			bt.tc.Felixes[0].Exec(cmd...)
		})
		Context("Test LB-service with external Client's IP not in src range", func() {
			BeforeEach(func() {
				testSvc = k8sCreateLBServiceWithEndPoints(bt.k8sClient, testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort,
					bt.testOpts.protocol, externalIP, srcIPRange)
				ip = testSvc.Spec.ExternalIPs
				port = uint16(testSvc.Spec.Ports[0].Port)
			})
			It("should not have connectivity from external Client via external IP to workload 0", func() {
				bt.cc.ExpectNone(bt.externalClient, TargetIP(ip[0]), port)
				bt.cc.CheckConnectivity()
			})
		})
		Context("Test LB-service with external Client's IP in src range", func() {
			BeforeEach(func() {
				srcIPRange = []string{bt.externalClient.IP + "/32"}
				testSvc = k8sCreateLBServiceWithEndPoints(bt.k8sClient, testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort,
					bt.testOpts.protocol, externalIP, srcIPRange)
				ip = testSvc.Spec.ExternalIPs
				port = uint16(testSvc.Spec.Ports[0].Port)
			})
			It("should have connectivity from external Client via external IP to workload 0", func() {
				bt.cc.ExpectSome(bt.externalClient, TargetIP(ip[0]), port)
				bt.cc.CheckConnectivity()
			})
		})
	})

	Context("Test Service type transitions", func() {
		if bt.testOpts.protocol != "tcp" {
			// Skip tests for UDP, UDP-Unconnected
			return
		}

		var (
			testSvc          *v1.Service
			testSvcNamespace string
		)
		testSvcName := "test-service"
		tgtPort := 8055
		externalIP := []string{bt.extIP}

		// Create a service of type clusterIP
		BeforeEach(func() {
			testSvc = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol)
			testSvcNamespace = testSvc.Namespace
			_, err := bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(1),
				"Service endpoints didn't get created. Is controller-manager happy?")
			bt.tc.Felixes[1].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
			bt.tc.Felixes[0].Exec("ip", "route", "add", "local", bt.extIP, "dev", "eth0")
		})

		It("should have connectivity from all workloads via a service to workload 0", func() {
			ip := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)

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

			bt.cc.Expect(Some, bt.w[0][0], TargetIP(ip), w00Expects...)
			bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
			bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip), port)
			bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip), port)
			bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
		})

		ItIn(bt.variants().ct(false).because("CTLB connects the workload to itself directly, never through its own endpoint"), "should police workload 0 reaching itself via a service by its own address", func() {
			bt.pol.Spec.Ingress = append([]api.Rule{{
				Action: "Deny",
				Source: api.EntityRule{Selector: "name=='" + bt.w[0][0].Name + "'"},
			}}, bt.pol.Spec.Ingress...)
			bt.pol = bt.updatePolicy(bt.pol)

			ip := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)

			bt.cc.ExpectNone(bt.w[0][0], TargetIP(ip), port)
			bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
			bt.cc.CheckConnectivity()
		})

		/* Below Context handles the following transitions.
		   Cluster IP -> External IP
		   External IP -> LoadBalancer
		   External IP -> NodePort
		   External IP -> Cluster IP
		*/
		Context("change service from cluster IP to external IP", func() {
			var testSvcWithExtIP *v1.Service
			BeforeEach(func() {
				testSvcWithExtIP = k8sServiceWithExtIP(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol, externalIP)
				k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcWithExtIP)
			})

			It("should have connectivity from all workloads via external IP to workload 0", func() {
				ip := testSvcWithExtIP.Spec.ExternalIPs
				port := uint16(testSvcWithExtIP.Spec.Ports[0].Port)
				bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip[0]), port)
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)
				bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
			})
			Context("change service type from external IP to LoadBalancer", func() {
				srcIPRange := []string{}
				var testSvcLB *v1.Service
				BeforeEach(func() {
					testSvcLB = k8sLBService(testSvcName, bt.clusterIP, bt.w[0][0].Name, 80, tgtPort, bt.testOpts.protocol,
						externalIP, srcIPRange)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcLB)
				})
				It("should have connectivity from workload 0 to service via external IP", func() {
					ip := testSvcLB.Spec.ExternalIPs
					port := uint16(testSvcLB.Spec.Ports[0].Port)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip[0]), port)
					bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
				})
			})

			Context("change Service type from external IP to nodeport", func() {
				var testSvcNodePort *v1.Service
				npPort := uint16(30333)
				BeforeEach(func() {
					testSvcNodePort = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, int32(npPort), bt.testOpts.protocol)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcNodePort)
				})
				It("should have connectivity via the node port to workload 0", func() {
					node1IP := bt.felixIP(1)
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(node1IP), npPort)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(node1IP), npPort)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(node1IP), npPort)

					ip := testSvcWithExtIP.Spec.ExternalIPs
					port := uint16(testSvcWithExtIP.Spec.Ports[0].Port)
					bt.cc.ExpectNone(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[1][1], TargetIP(ip[0]), port)
					bt.cc.CheckConnectivity()
				})
			})
			Context("change service from external IP to cluster IP", func() {
				var testSvcWithoutExtIP *v1.Service
				BeforeEach(func() {
					testSvcWithoutExtIP = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcWithoutExtIP)
				})
				It("should not have connectivity to workload 0 via external IP", func() {
					ip := testSvcWithExtIP.Spec.ExternalIPs
					port := uint16(testSvcWithExtIP.Spec.Ports[0].Port)
					bt.cc.ExpectNone(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[1][1], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip[0]), port)

					clusterIP := testSvcWithoutExtIP.Spec.ClusterIP
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(clusterIP), port)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(clusterIP), port)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(clusterIP), port)
					bt.cc.CheckConnectivity()
				})
			})
		})

		/* Below Context handles the following transitions.
		   Cluster IP -> LoadBalancer
		   LoadBalancer -> External IP
		   LoadBalancer -> NodePort
		   LoadBalancer -> Cluster IP
		*/
		Context("change service type to LoadBalancer", func() {
			srcIPRange := []string{}
			var testSvcLB *v1.Service
			BeforeEach(func() {
				testSvcLB = k8sLBService(testSvcName, bt.clusterIP, bt.w[0][0].Name, 80, tgtPort, bt.testOpts.protocol,
					externalIP, srcIPRange)
				k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcLB)
			})
			It("should have connectivity from workload 0 to service via external IP", func() {
				ip := testSvcLB.Spec.ExternalIPs
				port := uint16(testSvcLB.Spec.Ports[0].Port)
				bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip[0]), port)
				bt.cc.CheckConnectivity()
			})

			Context("change service from Loadbalancer to external IP", func() {
				var testSvcWithExtIP *v1.Service
				BeforeEach(func() {
					testSvcWithExtIP = k8sServiceWithExtIP(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol, externalIP)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcWithExtIP)
				})

				It("should have connectivity from all workloads via external IP to workload 0", func() {
					ip := testSvcWithExtIP.Spec.ExternalIPs
					port := uint16(testSvcWithExtIP.Spec.Ports[0].Port)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)
					bt.cc.CheckConnectivity()
				})
			})

			Context("change Service type from Loadbalancer to nodeport", func() {
				var testSvcNodePort *v1.Service
				npPort := uint16(30333)
				BeforeEach(func() {
					testSvcNodePort = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, int32(npPort), bt.testOpts.protocol)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcNodePort)
				})
				It("should have connectivity via the node port to workload 0 and not via external IP", func() {
					ip := testSvcLB.Spec.ExternalIPs
					port := uint16(testSvcLB.Spec.Ports[0].Port)
					bt.cc.ExpectNone(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[1][1], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip[0]), port)
					node1IP := bt.felixIP(1)
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(node1IP), npPort)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(node1IP), npPort)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(node1IP), npPort)
					bt.cc.CheckConnectivity()
				})
			})
			Context("Change service type from LoadBalancer to cluster IP", func() {
				var testSvcClusterIP *v1.Service
				BeforeEach(func() {
					testSvcClusterIP = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcClusterIP)
				})
				It("should have connectivity to workload 0 via cluster IP and not external IP", func() {
					ip := testSvcLB.Spec.ExternalIPs
					port := uint16(testSvcLB.Spec.Ports[0].Port)
					bt.cc.ExpectNone(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[1][1], TargetIP(ip[0]), port)
					bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip[0]), port)

					clusterIP := testSvcClusterIP.Spec.ClusterIP

					bt.cc.ExpectSome(bt.w[0][1], TargetIP(clusterIP), port)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(clusterIP), port)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(clusterIP), port)
					bt.cc.CheckConnectivity()
				})
			})
		})

		/* Below Context handles the following transitions.
		   Cluster IP -> NodePort
		   NodePort -> External IP
		   NodePort -> LoadBalancer
		   NodePort -> Cluster IP
		*/
		Context("change Service type to nodeport", func() {
			var testSvcNodePort *v1.Service
			npPort := uint16(30333)
			BeforeEach(func() {
				testSvcNodePort = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, int32(npPort), bt.testOpts.protocol)
				k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcNodePort)
			})
			It("should have connectivity via the node port to workload 0", func() {
				node1IP := bt.felixIP(1)
				node1IPExt := bt.tc.Felixes[1].ExternalIP
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(node1IP), npPort)
				bt.cc.ExpectSome(bt.w[1][0], TargetIP(node1IP), npPort)
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(node1IP), npPort)
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(node1IPExt), npPort)
				bt.cc.ExpectSome(bt.w[1][0], TargetIP(node1IPExt), npPort)
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(node1IPExt), npPort)
				bt.cc.CheckConnectivity()
			})

			Context("change service type from nodeport to external IP", func() {
				var testSvcWithExtIP *v1.Service
				BeforeEach(func() {
					testSvcWithExtIP = k8sServiceWithExtIP(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol, externalIP)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcWithExtIP)
				})
				It("should have connectivity via external IP to workload 0 and not node port", func() {
					ip := testSvcWithExtIP.Spec.ExternalIPs
					port := uint16(testSvcWithExtIP.Spec.Ports[0].Port)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)

					node1IP := bt.felixIP(1)
					bt.cc.ExpectNone(bt.w[0][1], TargetIP(node1IP), npPort)
					bt.cc.ExpectNone(bt.w[1][0], TargetIP(node1IP), npPort)
					bt.cc.ExpectNone(bt.w[1][1], TargetIP(node1IP), npPort)
					bt.cc.CheckConnectivity()
				})
			})
			Context("change service type from nodeport to LoadBalancer", func() {
				srcIPRange := []string{}
				var testSvcLB *v1.Service
				BeforeEach(func() {
					testSvcLB = k8sLBService(testSvcName, bt.clusterIP, bt.w[0][0].Name, 80, tgtPort, bt.testOpts.protocol,
						externalIP, srcIPRange)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcLB)
				})
				It("should have connectivity from workload 0 to service via external IP and via nodeport", func() {
					node1IP := bt.felixIP(1)

					// Note: the behaviour expected here changed around k8s v1.20.  Previously, the API
					// server would allocate a new node port when we applied the load balancer update.
					// Now, it merges the two so the service keeps its existing NodePort.
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(node1IP), npPort)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(node1IP), npPort)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(node1IP), npPort)

					// Either way, we expect the load balancer to show up.
					ip := testSvcLB.Spec.ExternalIPs
					port := uint16(testSvcLB.Spec.Ports[0].Port)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip[0]), port)
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip[0]), port)
					bt.cc.CheckConnectivity()
				})
			})
			Context("Change service type from nodeport to cluster IP", func() {
				var testSvcClusterIP *v1.Service
				BeforeEach(func() {
					testSvcClusterIP = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol)
					k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvcClusterIP)
				})
				It("should have connectivity to workload 0 via cluster IP and not via nodeport", func() {
					node1IP := bt.felixIP(1)
					bt.cc.ExpectNone(bt.w[0][1], TargetIP(node1IP), npPort)
					bt.cc.ExpectNone(bt.w[1][0], TargetIP(node1IP), npPort)
					bt.cc.ExpectNone(bt.w[1][1], TargetIP(node1IP), npPort)

					clusterIP := testSvcClusterIP.Spec.ClusterIP
					port := uint16(testSvcClusterIP.Spec.Ports[0].Port)
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(clusterIP), port)
					bt.cc.ExpectSome(bt.w[1][0], TargetIP(clusterIP), port)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(clusterIP), port)
					bt.cc.CheckConnectivity()
				})
			})
		})
	})
}
