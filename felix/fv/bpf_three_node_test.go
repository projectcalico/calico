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
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	log "github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/nat"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
)

func bpfThreeNodeTests(bt *bpfTestContext) {
	// Specs that need a third node: a second load balancer, or a client
	// off the nodeport and backend nodes.
	Describe("with a 3 node cluster", func() {
		BeforeEach(func() {
			bt.setupCluster(3)
		})

		Context("with a policy allowing ingress to w[0][0] from all regular workloads", func() {
			var k8sClient *kubernetes.Clientset

			BeforeEach(func() {
				bt.createPolicyAllowRegular()
				k8sClient = bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
			})

			Describe("Test advertised IP's with maglev enabled", func() {
				if bt.testOpts.connTimeEnabled {
					// FIXME externalClient also does conntime balancing
					return
				}

				var (
					testSvc          *v1.Service
					testSvcNamespace string
					port             uint16
					proto            uint8
				)
				tgtPort := 8055
				externalIP := bt.extIP
				testSvcName := "test-maglev-service"

				familyInt := 4
				if bt.family == "ipv6" {
					familyInt = 6
				}

				felixWithMaglevBackend := 0
				initialIngressFelix := 1
				failoverIngressFelix := 2

				newConntrackKey := func(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, family string) conntrack.KeyInterface {
					var key conntrack.KeyInterface
					// cmp := bytes.Compare(srcIP, dstIP)
					// srcLTDst := cmp < 0 || (cmp == 0 && srcPort < dstPort)

					ipA, ipB := srcIP, dstIP
					portA, portB := uint16(srcPort), dstPort
					// if !srcLTDst {
					// 	ipB, ipA = srcIP, dstIP
					// 	portB, portA = uint16(srcPort), port
					// }
					switch family {
					case "ipv4":
						key = conntrack.NewKey(proto, ipA, portA, ipB, portB)
					case "ipv6":
						key = conntrack.NewKeyV6(proto, ipA, portA, ipB, portB)
					}
					return key
				}
				checkConntrackExists := func(f *infrastructure.Felix, ctK conntrack.KeyInterface) (conntrack.ValueInterface, bool) {
					ctMap := dumpCTMapsAny(familyInt, f)
					log.Infof("Dumping CT map for felix %s, searching for key: %s", f.Name, ctK.String())

					for k, v := range ctMap {
						log.Infof("key: %s\n\tval: %s", k.String(), v.String())
					}
					v, ok := ctMap[ctK]
					return v, ok
				}
				checkConntrackExistsAnyDirection := func(f *infrastructure.Felix, ipA net.IP, portA uint16, ipB net.IP, portB uint16, family string) (conntrack.ValueInterface, bool) {
					keyAB := newConntrackKey(ipA, portA, ipB, portB, family)
					keyBA := newConntrackKey(ipB, portB, ipA, portA, family)

					val, exists := checkConntrackExists(f, keyAB)
					if !exists {
						val, exists = checkConntrackExists(f, keyBA)
					}

					return val, exists
				}
				maglevMapAnySearch := func(val nat.BackendValueInterface, family string, felix *infrastructure.Felix) nat.BackendValueInterface {
					Expect(family).To(Or(Equal("ipv4"), Equal("ipv6")))

					switch family {
					case "ipv4":
						vType := nat.BackendValue{}
						Expect(val).To(BeAssignableToTypeOf(vType))
						kvs := dumpMaglevMap(felix)
						valParsed, _ := val.(nat.BackendValue)

						for _, v := range kvs {
							if v.Addr().Equal(valParsed.Addr()) && v.Port() == valParsed.Port() {
								return v
							}
						}

					case "ipv6":
						vType := nat.BackendValueV6{}
						Expect(val).To(BeAssignableToTypeOf(vType))
						kvs := dumpMaglevMapV6(felix)
						valParsed, _ := val.(nat.BackendValueV6)

						for _, v := range kvs {
							if v.Addr().Equal(valParsed.Addr()) && v.Port() == valParsed.Port() {
								return v
							}
						}
					}
					return nil
				}
				maglevMapAnySearchFunc := func(val nat.BackendValueInterface, family string, felix *infrastructure.Felix) func() nat.BackendValueInterface {
					return func() nat.BackendValueInterface {
						return maglevMapAnySearch(val, family, felix)
					}
				}

				probeMaglevConntrackMetric := func(metricName string, felixes ...*infrastructure.Felix) []int {
					counts := make([]int, 0)
					for _, f := range felixes {
						ctCount, err := f.PromMetric(metricName).Int()
						if err != nil {
							log.WithError(err).WithField("felix", f.Name).Warn("Error while probing Felix metric. Skipping this felix")
							continue
						}
						counts = append(counts, ctCount)
					}
					return counts
				}

				BeforeEach(func() {
					switch bt.testOpts.protocol {
					case "udp":
						proto = 17
					case "tcp":
						proto = 6
					case "sctp":
						proto = 132
					default:
						log.WithField("protocol", bt.testOpts.protocol).Panic("unknown test protocol")
					}
					log.WithFields(log.Fields{"number": proto, "name": bt.testOpts.protocol}).Info("parsed protocol")

					pTCP := numorstring.ProtocolFromString("tcp")
					promPinhole := api.Rule{
						Action:   "Allow",
						Protocol: &pTCP,
						Destination: api.EntityRule{
							Ports: []numorstring.Port{
								{MinPort: 9091, MaxPort: 9091},
							},
							Nets: []string{},
						},
					}

					// Create policy allowing ingress from external client
					allowIngressFromExtClient := api.NewGlobalNetworkPolicy()
					allowIngressFromExtClient.Namespace = "fv"
					allowIngressFromExtClient.Name = "policy-ext-client"
					allowIngressFromExtClient.Spec.Ingress = []api.Rule{
						promPinhole,
						{
							Action: "Allow",
							Source: api.EntityRule{
								Nets: []string{
									bt.containerIP(bt.externalClient) + "/" + bt.ipMask(),
								},
							},
						},
					}

					allowIngressFromExtClientSelector := "all()"
					allowIngressFromExtClient.Spec.Selector = allowIngressFromExtClientSelector
					allowIngressFromExtClient = bt.createPolicy(allowIngressFromExtClient)

					// Create service with maglev annotation
					testSvc = k8sServiceWithExtIP(testSvcName, bt.clusterIP, bt.w[felixWithMaglevBackend][0], 80, tgtPort, 0,
						bt.testOpts.protocol, []string{externalIP})
					testSvc.Annotations = map[string]string{
						"lb.projectcalico.org/external-traffic-strategy": "maglev",
					}

					testSvcNamespace = testSvc.Namespace
					_, err := k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())

					Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
						"Service endpoint didn't get created. Is controller-manager happy?")
					Expect(k8sGetEpsForService(k8sClient, testSvc)[0].Endpoints[0].Addresses).Should(HaveLen(1),
						"Service endpoint didn't have the expected number of addresses.")

					Expect(testSvc.Spec.ExternalIPs).To(HaveLen(1))
					Expect(testSvc.Spec.ExternalIPs[0]).To(Equal(externalIP))
					Expect(testSvc.Spec.Ports).To(HaveLen(1))
					port = uint16(testSvc.Spec.Ports[0].Port)

					conntrackFlushWorkloadEntries(bt.tc.Felixes)

					eps := k8sGetEpsForService(k8sClient, testSvc)
					Expect(eps).NotTo(HaveLen(0), "Expected endpoints for the service")
					Expect(eps[0].Endpoints).NotTo(HaveLen(0), "Endpointslice had no endpoints")
					Expect(eps[0].Endpoints[0].Addresses).NotTo(BeEmpty(), "No addresses in endpointslice item")
					Expect(net.ParseIP(eps[0].Endpoints[0].Addresses[0])).NotTo(BeNil(), "Endpoint address was not parseable as an IP")

					var testMaglevMapVal nat.BackendValueInterface
					switch bt.family {
					case "ipv4":
						testMaglevMapVal = nat.NewNATBackendValue(net.ParseIP(eps[0].Endpoints[0].Addresses[0]), uint16(tgtPort))
					case "ipv6":
						testMaglevMapVal = nat.NewNATBackendValueV6(net.ParseIP(eps[0].Endpoints[0].Addresses[0]), uint16(tgtPort))
					default:
						log.Panicf("Unexpected IP family %s", bt.family)
					}

					log.Info("Waiting for Maglev map to converge...")
					Eventually(maglevMapAnySearchFunc(testMaglevMapVal, bt.family, bt.tc.Felixes[0]), "10s").ShouldNot(BeNil(), "A maglev map entry never showed up (Felix[0]). Looked for backend: %v", testMaglevMapVal)
					Eventually(maglevMapAnySearchFunc(testMaglevMapVal, bt.family, bt.tc.Felixes[1]), "10s").ShouldNot(BeNil(), "A maglev map entry never showed up (Felix[1]). Looked for backend: %v", testMaglevMapVal)
					Eventually(maglevMapAnySearchFunc(testMaglevMapVal, bt.family, bt.tc.Felixes[2]), "10s").ShouldNot(BeNil(), "A maglev map entry never showed up (Felix[2]). Looked for backend: %v", testMaglevMapVal)

					Expect(maglevMapAnySearch(testMaglevMapVal, bt.family, bt.tc.Felixes[1]).Addr().String()).Should(Equal(bt.w[0][0].IP))

					// Configure routes on external client and Felix nodes.
					// Use Felix[1] as a middlebox initially.
					ipRoute := []string{"ip"}
					if bt.testOpts.ipv6 {
						ipRoute = append(ipRoute, "-6")
					}

					cmdCleanRt := append(ipRoute, "route", "del", bt.clusterIP)
					_ = bt.externalClient.ExecMayFail(strings.Join(cmdCleanRt, ""))
					cmdCleanRt = append(ipRoute, "route", "del", externalIP)
					_ = bt.externalClient.ExecMayFail(strings.Join(cmdCleanRt, ""))

					cmdCIP := append(ipRoute, "route", "add", bt.clusterIP, "via", bt.felixIP(initialIngressFelix))
					bt.externalClient.Exec(cmdCIP...)
					cmdEIP := append(ipRoute, "route", "add", externalIP, "via", bt.felixIP(initialIngressFelix))
					bt.externalClient.Exec(cmdEIP...)
				})

				It("should have connectivity from external client to maglev backend via cluster IP and external IP", func() {
					probeMaglevLocalConntrackMetricFunc := func(felixes ...*infrastructure.Felix) func() []int {
						return func() []int {
							return probeMaglevConntrackMetric(fmt.Sprintf("felix_bpf_conntrack_maglev_entries_total{destination=\"local\",ip_family=\"%d\"}", familyInt), felixes...)
						}
					}
					probeMaglevRemoteConntrackMetricFunc := func(felixes ...*infrastructure.Felix) func() []int {
						return func() []int {
							return probeMaglevConntrackMetric(fmt.Sprintf("felix_bpf_conntrack_maglev_entries_total{destination=\"remote\",ip_family=\"%d\"}", familyInt), felixes...)
						}
					}

					Eventually(probeMaglevLocalConntrackMetricFunc(bt.tc.Felixes...), "10s", "1s").Should(Equal([]int{0, 0, 0}), "Expected maglev local-conntrack metric to start at 0 for all Felixes")
					Eventually(probeMaglevRemoteConntrackMetricFunc(bt.tc.Felixes...), "10s", "1s").Should(Equal([]int{0, 0, 0}), "Expected maglev remote-conntrack metric to start at 0 for all Felixes")

					bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.clusterIP), port)
					bt.cc.ExpectSome(bt.externalClient, TargetIP(externalIP), port)
					bt.cc.CheckConnectivity()

					// There is a 10-second interval between iterations of Felix's conntrack scanner (where we export the maglev conntrack metrics).
					// This means we must be very pessimistic about timeouts when searching for the prom values we're after.
					Eventually(probeMaglevRemoteConntrackMetricFunc(bt.tc.Felixes[initialIngressFelix]), "12s", "1s").Should(Equal([]int{2}), "Expected maglev-ingress felix to increment the remote-conntracks metric")
					Eventually(probeMaglevLocalConntrackMetricFunc(bt.tc.Felixes[felixWithMaglevBackend]), "12s", "1s").Should(Equal([]int{2}), "Expected felix with maglev backend to increment the local-conntracks metric")
					Consistently(probeMaglevLocalConntrackMetricFunc(bt.tc.Felixes[initialIngressFelix])).Should(Equal([]int{0}), "Expected ingress-felix to only have remote maglev conntracks, but saw metric for local maglev conntracks go up")
					Consistently(probeMaglevRemoteConntrackMetricFunc(bt.tc.Felixes[felixWithMaglevBackend])).Should(Equal([]int{0}), "Expected backing felix to only have local maglev conntracks, but saw metric for remote maglev conntracks go up")
					Consistently(probeMaglevLocalConntrackMetricFunc(bt.tc.Felixes[failoverIngressFelix])).Should(Equal([]int{0}), "No failover occurred, but an unrelated Felix's local maglev prom metrics went up")
					Consistently(probeMaglevRemoteConntrackMetricFunc(bt.tc.Felixes[failoverIngressFelix])).Should(Equal([]int{0}), "No failover occurred, but an unrelated Felix's remote maglev prom metrics went up")
				})

				testFailover := func(serviceIP string) {
					By("making a connection over a loadbalancer and then switching off routing to it")
					pc := &PersistentConnection{
						Runtime:              bt.externalClient,
						RuntimeName:          bt.externalClient.Name,
						IP:                   serviceIP,
						Port:                 int(port),
						SourcePort:           50000,
						Protocol:             bt.testOpts.protocol,
						MonitorConnectivity:  true,
						ProbeLoopFileTimeout: 15 * time.Second,
					}
					err := pc.Start()
					Expect(err).NotTo(HaveOccurred())
					defer pc.Stop()

					Eventually(pc.PongCount, "5s", "100ms").Should(BeNumerically(">", 0), "Connection failed")

					backingPodIPAddr := net.ParseIP(bt.w[0][0].IP)
					clientIPAddr := net.ParseIP(bt.containerIP(bt.externalClient))

					ctVal, ctExists := checkConntrackExistsAnyDirection(bt.tc.Felixes[1], clientIPAddr, uint16(pc.SourcePort), backingPodIPAddr, uint16(tgtPort), bt.family)
					Expect(ctExists).To(BeTrue(), "No conntrack (src->dst / dst->src) existed for the connection on Felix[1]")
					Expect(ctVal.OrigIP().String()).To(Equal(serviceIP), "Unexpected OrigIP on loadbalancer Felix service connection")

					ctVal, ctExists = checkConntrackExistsAnyDirection(bt.tc.Felixes[2], clientIPAddr, uint16(pc.SourcePort), backingPodIPAddr, uint16(tgtPort), bt.family)
					Expect(ctExists).To(BeFalse(), "Conntrack existed for the connection on Felix[2] before Felix[2] should have handled the connection: %v", ctVal)

					// Traffic is flowing over LB 1. Change ExtClient's serviceIP route to go via LB 2.
					ipRoute := []string{"ip"}
					if bt.testOpts.ipv6 {
						ipRoute = append(ipRoute, "-6")
					}
					ipRouteReplace := append(ipRoute, "route", "replace", serviceIP, "via", bt.felixIP(2))
					bt.externalClient.Exec(ipRouteReplace...)

					lastPongCount := pc.PongCount()

					checkCTExistsFn := func() bool {
						_, ctExists = checkConntrackExistsAnyDirection(bt.tc.Felixes[2], clientIPAddr, uint16(pc.SourcePort), backingPodIPAddr, uint16(tgtPort), bt.family)
						return ctExists
					}
					Eventually(checkCTExistsFn, "10s").Should(BeTrue(), "Conntrack didn't exist on Felix[2] for failover traffic. Did the failover actually occur?")

					// Check the backing node updated conntrack tun_ip to the new loadbalancer node.
					ctVal, ctExists = checkConntrackExistsAnyDirection(bt.tc.Felixes[0], clientIPAddr, uint16(pc.SourcePort), backingPodIPAddr, uint16(tgtPort), bt.family)
					Expect(ctExists).To(BeTrue(), "Conntrack didn't exist on backing Felix[0].")
					Expect(ctVal.Data().TunIP.String()).To(Equal(bt.felixIP(2)), "Backing node did not update its conntrack tun_ip to the new loadbalancer IP")

					// Connection should persist after the changeover.
					Eventually(pc.PongCount, "5s", "100ms").Should(BeNumerically(">", lastPongCount), "Connection is no longer ponging after route failover")
				}

				It("should maintain connections to a cluster IP across loadbalancer failover using maglev", func() { testFailover(bt.clusterIP) })
				It("should maintain connections to an external IP across loadbalancer failover using maglev", func() { testFailover(externalIP) })
			})

			nodePortViaThirdNode := func(extLocal bool) {
				BeforeEach(func() {
					testSvc := bt.nodePortTestService(extLocal, false)
					_, err := k8sClient.CoreV1().Services(testSvc.Namespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())
					Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
						"Service endpoints didn't get created? Is controller-manager happy?")
				})

				It("should have connectivity from a workload via a nodeport on another node to workload 0", func() {
					bt.cc.ExpectSome(bt.w[2][1], TargetIP(bt.felixIP(1)), bt.npPort)
					bt.cc.CheckConnectivity()
				})
			}

			Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort)), func() {
				nodePortViaThirdNode(false)
			})

			// FIXME connect time shares the same NAT table and it is a lottery which one it gets
			if !bt.testOpts.connTimeEnabled {
				Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort))+
					" ExternalTrafficPolicy=local", func() {
					nodePortViaThirdNode(true)
				})
			}
		})
	})
}
