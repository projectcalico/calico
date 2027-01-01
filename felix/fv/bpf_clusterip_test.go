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

	"github.com/projectcalico/calico/felix/bpf"
	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/nat"
	"github.com/projectcalico/calico/felix/bpf/proxy"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/tcpdump"
	"github.com/projectcalico/calico/felix/fv/workload"
)

func bpfClusterIPServiceTests(bt *bpfTestContext) {
	Context("with test-service configured "+bt.clusterIP+":80 -> w[0][0].IP:8055", func() {
		var (
			testSvc          *v1.Service
			testSvcNamespace string
		)

		testSvcName := "test-service"
		tgtPort := 8055

		BeforeEach(func() {
			testSvc = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, tgtPort, 0, bt.testOpts.protocol)
			testSvcNamespace = testSvc.Namespace
			_, err := bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(1),
				"Service endpoints didn't get created. Is controller-manager happy?")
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
			bt.cc.Expect(Some, bt.w[0][1], TargetIP(ip), ExpectWithPorts(port))
			bt.cc.Expect(Some, bt.w[1][0], TargetIP(ip), ExpectWithPorts(port))
			bt.cc.Expect(Some, bt.w[1][1], TargetIP(ip), ExpectWithPorts(port))
			bt.cc.CheckConnectivity()
		})

		It("should only have connectivity from the local host via a service to workload 0", func() {
			// Local host is always allowed (for kubelet health checks).
			ip := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)

			bt.cc.ExpectSome(bt.tc.Felixes[0], TargetIP(ip), port)
			bt.cc.ExpectNone(bt.tc.Felixes[1], TargetIP(ip), port)
			bt.cc.CheckConnectivity()
		})

		Describe("after updating the policy to allow traffic from hosts", func() {
			BeforeEach(func() {
				bt.pol.Spec.Ingress = []api.Rule{
					{
						Action: "Allow",
						Source: api.EntityRule{
							Selector: "ep-type == 'host'",
						},
					},
				}
				bt.pol = bt.updatePolicy(bt.pol)
			})

			It("should have connectivity from the hosts via a service to workload 0", func() {
				ip := testSvc.Spec.ClusterIP
				port := uint16(testSvc.Spec.Ports[0].Port)

				bt.cc.ExpectSome(bt.tc.Felixes[0], TargetIP(ip), port)
				bt.cc.ExpectSome(bt.tc.Felixes[1], TargetIP(ip), port)
				bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip), port)
				bt.cc.ExpectNone(bt.w[1][0], TargetIP(ip), port)
				bt.cc.CheckConnectivity()
			})
		})

		It("should have connectivity from workload via a service IP to a host-process listening on that IP", func() {
			By("Setting up a dummy service " + bt.excludeSvcIP)
			svc := k8sService("dummy-service", bt.excludeSvcIP, bt.w[0][0] /* unimportant */, 8066, 8077, 0, bt.testOpts.protocol)
			svc.Annotations = map[string]string{
				proxy.ExcludeServiceAnnotation: "true",
			}
			_, err := bt.k8sClient.CoreV1().Services(testSvc.Namespace).
				Create(context.Background(), svc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())

			natFtKey := fmt.Sprintf("%s port %d proto %d", bt.excludeSvcIP, 8066, bt.numericProto)
			Eventually(func() map[string][]string {
				return bt.tc.Felixes[0].BPFNATDump(bt.testOpts.ipv6)
			}, "5s", "300ms").Should(HaveKey(natFtKey))

			By("Adding the service IP to the host")
			// Sort of what node-local-dns does
			bt.tc.Felixes[0].Exec("ip", "link", "add", "dummy1", "type", "dummy")
			bt.tc.Felixes[0].Exec("ip", "link", "set", "dummy1", "up")
			bt.tc.Felixes[0].Exec("ip", "addr", "add", bt.excludeSvcIP+"/"+bt.ipMask(), "dev", "dummy1")

			By("Starting host workload")
			hostW := workload.Run(bt.tc.Felixes[0], "dummy", "default",
				bt.excludeSvcIP, "8066", bt.testOpts.protocol, workload.WithHostNetworked())
			defer hostW.Stop()

			bt.cc.Expect(Some, bt.w[0][0], TargetIP(bt.excludeSvcIP), ExpectWithPorts(8066))
			bt.cc.CheckConnectivity()
		})

		It("should create sane conntrack entries and clean them up", func() {
			By("Generating some traffic")
			ip := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)

			bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
			bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip), port)
			bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)

			By("Checking timestamps on conntrack entries are sane")
			// This test verifies that we correctly interpret conntrack entry timestamps by reading them back
			// and checking that they're (a) in the past and (b) sensibly recent.
			var (
				err    error
				ctDump string
			)

			if bt.testOpts.ipv6 {
				ctDump, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "conntrack", "-6", "dump", "--raw")
			} else {
				ctDump, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "conntrack", "dump", "--raw")
			}
			Expect(err).NotTo(HaveOccurred())
			re := regexp.MustCompile(`LastSeen:\s*(\d+)`)
			matches := re.FindAllStringSubmatch(ctDump, -1)
			Expect(matches).ToNot(BeEmpty(), "didn't find any conntrack entries")
			for _, match := range matches {
				lastSeenNanos, err := strconv.ParseInt(match[1], 10, 64)
				Expect(err).NotTo(HaveOccurred())
				nowNanos := bpf.KTimeNanos()
				age := time.Duration(nowNanos - lastSeenNanos)
				Expect(age).To(BeNumerically(">", 0))
				Expect(age).To(BeNumerically("<", 60*time.Second))
			}

			By("Checking conntrack entries are cleaned up")
			// We have UTs that check that all kinds of entries eventually get cleaned up.  This
			// test is mainly to check that the cleanup code actually runs and is able to actually delete
			// entries.
			numWl0ConntrackEntries := func() int {
				if bt.testOpts.ipv6 {
					ctDump, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "conntrack", "-6", "dump", "--raw")
				} else {
					ctDump, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "conntrack", "dump", "--raw")
				}
				Expect(err).NotTo(HaveOccurred())
				return strings.Count(ctDump, bt.w[0][0].IP)
			}

			startingCTEntries := numWl0ConntrackEntries()
			Expect(startingCTEntries).To(BeNumerically(">", 0))

			// TODO reduce timeouts just for this test.
			Eventually(numWl0ConntrackEntries, "180s", "5s").Should(BeNumerically("<", startingCTEntries))
		})

		Context("with test-service port updated", func() {
			var (
				testSvcUpdated      *v1.Service
				natBackBeforeUpdate []map[nat.BackendKey]nat.BackendValueInterface
				natBeforeUpdate     []map[nat.FrontendKeyInterface]nat.FrontendValue
			)

			BeforeEach(func() {
				family := 4

				var oldK nat.FrontendKeyInterface

				ip := testSvc.Spec.ClusterIP
				portOld := uint16(testSvc.Spec.Ports[0].Port)

				if bt.testOpts.ipv6 {
					family = 6
					ipv6 := net.ParseIP(ip)
					oldK = nat.NewNATKeyV6(ipv6, portOld, bt.numericProto)
				} else {
					ipv4 := net.ParseIP(ip)
					oldK = nat.NewNATKey(ipv4, portOld, bt.numericProto)
				}

				// Wait for the NAT maps to converge...
				log.Info("Waiting for NAT maps to converge...")
				startTime := time.Now()
				for {
					if time.Since(startTime) > 5*time.Second {
						Fail("NAT maps failed to converge")
					}
					natBeforeUpdate, natBackBeforeUpdate, _ = dumpNATmapsAny(family, bt.tc.Felixes)
					for i, m := range natBeforeUpdate {
						if natV, ok := m[oldK]; !ok {
							goto retry
						} else {
							bckCnt := natV.Count()
							if bckCnt != 1 {
								log.Debugf("Expected single backend, not %d; retrying...", bckCnt)
								goto retry
							}
							bckID := natV.ID()
							bckK := nat.NewNATBackendKey(bckID, 0)
							if _, ok := natBackBeforeUpdate[i][bckK]; !ok {
								log.Debugf("Backend not found %v; retrying...", bckK)
								goto retry
							}
						}
					}

					log.Infof("NAT maps converge took %v", time.Since(startTime))
					break
				retry:
					time.Sleep(100 * time.Millisecond)
					log.Info("NAT maps converge retry")
				}
				log.Info("NAT maps converged.")

				testSvcUpdated = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 88, 8055, 0, bt.testOpts.protocol)

				svc, err := bt.k8sClient.CoreV1().
					Services(testSvcNamespace).
					Get(context.Background(), testSvcName, metav1.GetOptions{})
				Expect(err).NotTo(HaveOccurred())

				testSvcUpdated.ResourceVersion = svc.ResourceVersion

				_, err = bt.k8sClient.CoreV1().Services(testSvcNamespace).Update(context.Background(), testSvcUpdated, metav1.UpdateOptions{})
				Expect(err).NotTo(HaveOccurred())
				Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(1),
					"Service endpoints didn't get created. Is controller-manager happy?")
			})

			It("should have connectivity from all workloads via the new port", func() {
				ip := testSvcUpdated.Spec.ClusterIP
				port := uint16(testSvcUpdated.Spec.Ports[0].Port)

				bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
				bt.cc.ExpectSome(bt.w[1][0], TargetIP(ip), port)
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(ip), port)
				bt.cc.CheckConnectivity()
			})

			It("should not have connectivity from all workloads via the old port", func() {
				family := 4

				var oldK, natK nat.FrontendKeyInterface

				ip := testSvc.Spec.ClusterIP
				port := uint16(testSvc.Spec.Ports[0].Port)

				bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip), port)
				bt.cc.ExpectNone(bt.w[1][0], TargetIP(ip), port)
				bt.cc.ExpectNone(bt.w[1][1], TargetIP(ip), port)
				bt.cc.CheckConnectivity()

				portOld := uint16(testSvc.Spec.Ports[0].Port)
				portNew := uint16(testSvcUpdated.Spec.Ports[0].Port)

				if bt.testOpts.ipv6 {
					family = 6
					ipv6 := net.ParseIP(ip)
					oldK = nat.NewNATKeyV6(ipv6, portOld, bt.numericProto)
					natK = nat.NewNATKeyV6(ipv6, portNew, bt.numericProto)
				} else {
					ipv4 := net.ParseIP(ip)
					oldK = nat.NewNATKey(ipv4, portOld, bt.numericProto)
					natK = nat.NewNATKey(ipv4, portNew, bt.numericProto)
				}

				natmaps, natbacks, _ := dumpNATmapsAny(family, bt.tc.Felixes)

				for i := range bt.tc.Felixes {
					Expect(natmaps[i]).To(HaveKey(natK))
					Expect(natmaps[i]).NotTo(HaveKey(oldK))

					Expect(natBeforeUpdate[i]).To(HaveKey(oldK))
					oldV := natBeforeUpdate[i][oldK]

					natV := natmaps[i][natK]
					bckCnt := natV.Count()
					bckID := natV.ID()

					log.WithField("backCnt", bckCnt).Debug("Backend count.")
					for ord := uint32(0); ord < uint32(bckCnt); ord++ {
						bckK := nat.NewNATBackendKey(bckID, ord)
						oldBckK := nat.NewNATBackendKey(oldV.ID(), ord)
						Expect(natbacks[i]).To(HaveKey(bckK))
						Expect(natBackBeforeUpdate[i]).To(HaveKey(oldBckK))
						Expect(natBackBeforeUpdate[i][oldBckK]).To(Equal(natbacks[i][bckK]))
					}

				}
			})

			It("after removing service, should not have connectivity from workloads via a service to workload 0", func() {
				var natK nat.FrontendKeyInterface

				ip := testSvcUpdated.Spec.ClusterIP
				port := uint16(testSvcUpdated.Spec.Ports[0].Port)

				family := 4
				if bt.testOpts.ipv6 {
					family = 6
					natK = nat.NewNATKeyV6(net.ParseIP(ip), port, bt.numericProto)
				} else {
					natK = nat.NewNATKey(net.ParseIP(ip), port, bt.numericProto)
				}

				var prevBpfsvcs []map[nat.FrontendKeyInterface]nat.FrontendValue

				Eventually(func() bool {
					prevBpfsvcs, _, _ = dumpNATmapsAny(family, bt.tc.Felixes)
					for _, m := range prevBpfsvcs {
						if _, ok := m[natK]; !ok {
							return false
						}
					}
					return true
				}, "5s").Should(BeTrue(), "service NAT key didn't show up")

				err := bt.k8sClient.CoreV1().
					Services(testSvcNamespace).
					Delete(context.Background(), testSvcName, metav1.DeleteOptions{})
				Expect(err).NotTo(HaveOccurred())
				Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(0))

				bt.cc.ExpectNone(bt.w[0][1], TargetIP(ip), port)
				bt.cc.ExpectNone(bt.w[1][0], TargetIP(ip), port)
				bt.cc.ExpectNone(bt.w[1][1], TargetIP(ip), port)
				bt.cc.CheckConnectivity()

				for i, f := range bt.tc.Felixes {
					natV := prevBpfsvcs[i][natK]
					bckCnt := natV.Count()
					bckID := natV.ID()

					Eventually(func() bool {
						svcs, eps, _ := dumpNATMapsAny(family, f)

						if _, ok := svcs[natK]; ok {
							return false
						}

						for ord := uint32(0); ord < uint32(bckCnt); ord++ {
							bckK := nat.NewNATBackendKey(bckID, ord)
							if _, ok := eps[bckK]; ok {
								return false
							}
						}

						return true
					}, "5s").Should(BeTrue(), "service NAT key wasn't removed correctly")
				}
			})
		})
	})

	Context("with test-service configured "+bt.clusterIP+":80 -> w[*][0].IP:8055", func() {
		testMultiBackends := func(setAffinity bool) {
			var (
				testSvc          *v1.Service
				testSvcNamespace string
			)

			testSvcName := "test-service"

			BeforeEach(func() {
				testSvc = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, 8055, 0, bt.testOpts.protocol)
				testSvcNamespace = testSvc.Namespace
				// select all pods with port 8055
				testSvc.Spec.Selector = map[string]string{"port": "8055"}
				if setAffinity {
					testSvc.Spec.SessionAffinity = "ClientIP"
				}
				_, err := bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
				Expect(err).NotTo(HaveOccurred())
				// One backend per node: every w[i][0] listens on port 8055.
				Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(len(bt.tc.Felixes)),
					"Service endpoints didn't get created? Is controller-manager happy?")
			})

			affKV := func() (nat.AffinityKeyInterface, nat.AffinityValueInterface) {
				if bt.testOpts.ipv6 {
					aff := dumpAffMapV6(bt.tc.Felixes[0])
					ExpectWithOffset(1, aff).To(HaveLen(1), "expected exactly one affinity entry")

					// get the only key
					for k, v := range aff {
						return k, v
					}
				} else {
					aff := dumpAffMap(bt.tc.Felixes[0])
					ExpectWithOffset(1, aff).To(HaveLen(1), "expected exactly one affinity entry")

					// get the only key
					for k, v := range aff {
						return k, v
					}
				}

				Fail("no value in aff map")
				return nil, nil
			}

			affLen := func() int {
				if bt.testOpts.ipv6 {
					return len(dumpAffMapV6(bt.tc.Felixes[0]))
				}
				return len(dumpAffMap(bt.tc.Felixes[0]))
			}

			family := 4
			natFEKey := func(ip string, port uint16) nat.FrontendKeyInterface {
				return nat.NewNATKeyIntf(net.ParseIP(ip), port, bt.numericProto)
			}
			if bt.testOpts.ipv6 {
				family = 6
				natFEKey = func(ip string, port uint16) nat.FrontendKeyInterface {
					return nat.NewNATKeyV6Intf(net.ParseIP(ip), port, bt.numericProto)
				}
			}

			// waitForSvcProgrammed waits until felix-0 has the service's NAT
			// frontend and its first backend. Syncing with the NAT tables stops
			// us creating an extra affinity entry when the CTLB misses but the
			// regular DNAT hits, the connection fails, and then the CTLB
			// succeeds.
			waitForSvcProgrammed := func(ip string, port uint16) {
				natFtKey := natFEKey(ip, port)
				EventuallyWithOffset(1, func() bool {
					m, be, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])

					v, ok := m[natFtKey]
					if !ok || v.Count() == 0 {
						return false
					}

					_, ok = be[nat.NewNATBackendKey(v.ID(), 0)]
					return ok
				}, 10*time.Second).Should(BeTrue(), "service was not programmed")
			}

			// Since the affinity map is shared by cgroup programs on
			// all nodes, we must be careful to use only client(s) on a
			// single node for the experiments.
			It("should have connectivity from a workload to a service with multiple backends", func() {
				ip := testSvc.Spec.ClusterIP
				port := uint16(testSvc.Spec.Ports[0].Port)

				if setAffinity {
					waitForSvcProgrammed(ip, port)
				}

				bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
				bt.cc.CheckConnectivity()

				_, val1 := affKV()

				bt.cc.CheckConnectivity()

				_, v2 := affKV()

				// This should happen consistently, but that may take quite some time.
				Expect(val1.Backend()).To(Equal(v2.Backend()))

				// The affinity entry must survive a kube-proxy sync. The
				// syncer cleans the affinity map on every sync, and it only
				// knows to keep an entry for a service it expects to have
				// affinity - which, for unconnected UDP, includes services
				// without session affinity because the CTLB enforces
				// affinity for them too.
				//
				// Creating an unrelated service forces a sync; once felix
				// has programmed it, the cleanup has definitely run.
				By("keeping the affinity across a kube-proxy sync", func() {
					syncSvcIP := "10.101.0.13"
					if bt.testOpts.ipv6 {
						syncSvcIP = "dead:beef::abcd:0:0:13"
					}
					syncSvc := k8sService("test-service-sync", syncSvcIP, bt.w[0][0], 80, 8055, 0, bt.testOpts.protocol)
					_, err := bt.k8sClient.CoreV1().Services(testSvcNamespace).
						Create(context.Background(), syncSvc, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())

					syncSvcKey := natFEKey(syncSvcIP, 80)
					Eventually(func() bool {
						m, _, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])
						_, ok := m[syncSvcKey]
						return ok
					}, "10s", "300ms").Should(BeTrue(), "kube-proxy did not sync the extra service")

					Expect(affLen()).To(Equal(1),
						"the kube-proxy sync deleted the affinity entry")
					_, v3 := affKV()
					Expect(v3.Backend()).To(Equal(val1.Backend()),
						"the kube-proxy sync changed the affinity backend")
				})

				bt.cc.ResetExpectations()

				// N.B. Client must be on felix-0 to be subject to ctlb!
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
				bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
				bt.cc.CheckConnectivity()

				mkey, mVal := affKV()
				Expect(val1.Backend()).To(Equal(mVal.Backend()))

				netIP := net.ParseIP(ip)
				if bt.testOpts.ipv6 {
					Expect(mkey.FrontendAffinityKey().AsBytes()).
						To(Equal(nat.NewNATKeyV6(netIP, port, bt.numericProto).AsBytes()[4:24]))
				} else {
					Expect(mkey.FrontendAffinityKey().AsBytes()).
						To(Equal(nat.NewNATKey(netIP, port, bt.numericProto).AsBytes()[4:12]))
				}

				Eventually(func() nat.BackendValueInterface {
					// Remove the affinity entry to emulate timer
					// expiring / no prior affinity.
					var m maps.Map
					if bt.testOpts.ipv6 {
						m = nat.AffinityMapV6()
					} else {
						m = nat.AffinityMap()
					}
					cmd, err := maps.MapDeleteKeyCmd(m, mkey.AsBytes())
					Expect(err).NotTo(HaveOccurred())
					err = bt.tc.Felixes[0].ExecMayFail(cmd...)
					if err != nil {
						Expect(err.Error()).To(ContainSubstring("No such file or directory"))
					}

					// Verify the map is empty after delete; retry if not.
					if bt.testOpts.ipv6 {
						aff := dumpAffMapV6(bt.tc.Felixes[0])
						if len(aff) != 0 {
							return nil
						}
					} else {
						aff := dumpAffMap(bt.tc.Felixes[0])
						if len(aff) != 0 {
							return nil
						}
					}

					bt.cc.CheckConnectivity()

					// The BPF datapath should have written exactly one
					// affinity entry for the connection we just made.
					// Retry if it hasn't shown up yet.
					if bt.testOpts.ipv6 {
						aff := dumpAffMapV6(bt.tc.Felixes[0])
						if len(aff) != 1 {
							return nil
						}
						if _, ok := aff[mkey.(nat.AffinityKeyV6)]; !ok {
							return nil
						}
						return aff[mkey.(nat.AffinityKeyV6)].Backend()
					}

					aff := dumpAffMap(bt.tc.Felixes[0])
					if len(aff) != 1 {
						return nil
					}
					if _, ok := aff[mkey.(nat.AffinityKey)]; !ok {
						return nil
					}
					return aff[mkey.(nat.AffinityKey)].Backend()
				}, 60*time.Second, time.Second).Should(SatisfyAll(
					Not(BeNil()),
					Not(Equal(mVal.Backend())),
				))
			})

			// The CTLB enforces its own, short, affinity for unconnected UDP on
			// every UDP service. A service that asks for session affinity has a
			// much longer timeout of its own, and that is the one the user asked
			// for, so it must win.
			if setAffinity && bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected && bt.testOpts.connTimeEnabled {
				It("should keep the affinity for longer than the CTLB's UDP timeout", func() {
					ip := testSvc.Spec.ClusterIP
					port := uint16(testSvc.Spec.Ports[0].Port)

					// Shrink the CTLB's timeout so that the test can idle past it in
					// a few seconds. The service keeps Kubernetes' default session
					// affinity timeout of 3 hours.
					By("restarting felix-0 with a 3s UDP conntrack timeout", func() {
						bt.tc.Felixes[0].SetEnv(map[string]string{"FELIX_BPFCONNTRACKTIMEOUTS": "UDPTimeout=3s"})
						bt.tc.Felixes[0].Restart()
						waitForSvcProgrammed(ip, port)
					})

					// N.B. Client must be on felix-0 to be subject to ctlb!
					bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
					bt.cc.CheckConnectivity()
					_, first := affKV()

					// Rounds idle past the CTLB's UDP timeout; random re-picks across
					// 2 backends survive 13 rounds ~1/8000 times.
					for round := range 13 {
						time.Sleep(4 * time.Second)
						bt.cc.CheckConnectivity()

						Expect(affLen()).To(Equal(1),
							fmt.Sprintf("round %d: affinity entry disappeared", round))
						_, v := affKV()
						Expect(v.Backend()).To(Equal(first.Backend()),
							fmt.Sprintf("round %d: affinity backend changed after idling "+
								"past the CTLB's UDP timeout", round))
					}
				})
			}
		}

		Context("with affinity", func() {
			testMultiBackends(true)
		})

		if bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected && bt.testOpts.connTimeEnabled {
			// We enforce affinity for unconnected UDP
			Context("without affinity", func() {
				testMultiBackends(false)
			})
		}

		It("should have connectivity with affinity after a backend is gone", func() {
			var (
				testSvc          *v1.Service
				testSvcNamespace string
				family           int
				natFtKey         nat.FrontendKeyInterface
			)

			testSvcName := "test-service"

			By("Setting up the service", func() {
				testSvc = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, 8055, 0, bt.testOpts.protocol)
				testSvcNamespace = testSvc.Namespace
				// select all pods with port 8055
				testSvc.Spec.Selector = map[string]string{"port": "8055"}
				testSvc.Spec.SessionAffinity = "ClientIP"
				_, err := bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
				Expect(err).NotTo(HaveOccurred())
				Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(len(bt.tc.Felixes)),
					"Service endpoints didn't get created? Is controller-manager happy?")
			})

			ip := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)

			By("Syncing with NAT tables", func() {
				// Sync with NAT tables to prevent creating extra entry when
				// CTLB misses but regular DNAT hits, but connection fails and
				// then CTLB succeeds.
				if bt.testOpts.ipv6 {
					natFtKey = nat.NewNATKeyV6(net.ParseIP(ip), port, bt.numericProto)
					family = 6
				} else {
					natFtKey = nat.NewNATKey(net.ParseIP(ip), port, bt.numericProto)
					family = 4
				}
				Eventually(func() bool {
					m, be, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])
					v, ok := m[natFtKey]
					if !ok || v.Count() == 0 {
						return false
					}

					beKey := nat.NewNATBackendKey(v.ID(), 0)

					_, ok = be[beKey]
					return ok
				}, 5*time.Second).Should(BeTrue())
			})

			By("make connection to a service and set affinity")
			bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
			bt.cc.CheckConnectivity()

			By("checking that affinity was created")
			if bt.testOpts.ipv6 {
				aff := dumpAffMapV6(bt.tc.Felixes[0])
				Expect(aff).To(HaveLen(1))
			} else {
				aff := dumpAffMap(bt.tc.Felixes[0])
				Expect(aff).To(HaveLen(1))
			}

			// Stop the original backends so that they are not
			// reachable with the set affinity.
			bt.w[0][0].Stop()
			bt.w[1][0].Stop()

			By("changing the service backend to completely different ones")
			testSvc8056 := k8sService(testSvcName, bt.clusterIP, bt.w[1][1], 80, 8056, 0, bt.testOpts.protocol)
			testSvc8056.Spec.SessionAffinity = "ClientIP"
			k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvc8056)

			By("checking the affinity is cleaned up")
			Eventually(func() int {
				if bt.testOpts.ipv6 {
					aff := dumpAffMapV6(bt.tc.Felixes[0])
					return len(aff)
				} else {
					aff := dumpAffMap(bt.tc.Felixes[0])
					return len(aff)
				}
			}).Should(Equal(0))

			By("making another connection to a new backend")
			ip = testSvc.Spec.ClusterIP
			port = uint16(testSvc.Spec.Ports[0].Port)

			bt.cc.ResetExpectations()
			ip = testSvc8056.Spec.ClusterIP
			port = uint16(testSvc8056.Spec.Ports[0].Port)

			bt.cc.ExpectSome(bt.w[0][1], TargetIP(ip), port)
			bt.cc.CheckConnectivity()
		})

		ItIn(bt.variants().except(bt.variants().proto("udp").ct(true)).alsoLogOff().because("with CTLB, a connected UDP socket keeps the backend it got at connect time"), "should have connectivity after a backend is replaced by a new one", func() {
			var (
				testSvc          *v1.Service
				testSvcNamespace string
			)

			testSvcName := "test-service"

			By("Setting up the service", func() {
				testSvc = k8sService(testSvcName, bt.clusterIP, bt.w[0][0], 80, 8055, 0, bt.testOpts.protocol)
				testSvcNamespace = testSvc.Namespace
				_, err := bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
				Expect(err).NotTo(HaveOccurred())
				Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(1),
					"Service endpoints didn't get created? Is controller-manager happy?")
			})

			ip := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)

			By("Syncing with NAT tables", func() {
				// Sync with NAT tables to prevent creating extra entry when
				// CTLB misses but regular DNAT hits, but connection fails and
				// then CTLB succeeds.
				var (
					natFtKey nat.FrontendKeyInterface
					family   int
				)

				if bt.testOpts.ipv6 {
					natFtKey = nat.NewNATKeyV6(net.ParseIP(ip), port, bt.numericProto)
					family = 6
				} else {
					natFtKey = nat.NewNATKey(net.ParseIP(ip), port, bt.numericProto)
					family = 4
				}
				// Check all felixes. In the shared-cgroup FV environment,
				// felix-0's CTLB program intercepts connects from all
				// containers, so its NAT maps must be synced too.
				for _, f := range bt.tc.Felixes {
					Eventually(func() bool {
						m, be, _ := dumpNATMapsAny(family, f)

						v, ok := m[natFtKey]
						if !ok || v.Count() == 0 {
							return false
						}

						beKey := nat.NewNATBackendKey(v.ID(), 0)
						_, ok = be[beKey]
						return ok
					}, 5*time.Second).Should(BeTrue())
				}
			})

			By("Making sure that backend is ready")
			bt.cc.Expect(Some, bt.w[1][1], bt.w[0][0], ExpectWithPorts(8055))
			bt.cc.CheckConnectivity()

			By("Starting a persistent connection to the service")
			pc := bt.w[1][1].StartPersistentConnection(ip, int(port),
				workload.PersistentConnectionOpts{
					// Pin a port below the ephemeral range: the kernel may
					// otherwise reuse the readiness probe's port, so the DNATed
					// flow would collide with the probe's conntrack entry.
					SourcePort:          12345,
					MonitorConnectivity: true,
					Timeout:             60 * time.Second,
				},
			)
			if bt.testOpts.protocol != "tcp" {
				defer pc.Stop()
			}

			By("Testing connectivity")
			prevCount := pc.PongCount()
			Eventually(pc.PongCount, "5s").Should(BeNumerically(">", prevCount),
				"Expected to see pong responses on the connection but didn't receive any")

			By("changing the service backend to completely different ones")
			testSvc2 := k8sService(testSvcName, bt.clusterIP, bt.w[1][0], 80, 8055, 0, bt.testOpts.protocol)
			k8sUpdateService(bt.k8sClient, testSvcNamespace, testSvcName, testSvc, testSvc2)

			var tcpd *tcpdump.TCPDump
			if bt.testOpts.protocol == "tcp" {
				tcpd = bt.w[1][1].AttachTCPDump()
				tcpd.SetLogEnabled(true)

				srcIP := bt.clusterIP
				if bt.testOpts.connTimeEnabled {
					srcIP = bt.w[0][0].IP
				}
				ipRegex := "IP"
				if bt.testOpts.ipv6 {
					ipRegex = "IP6"
				}
				tcpd.AddMatcher("tcp-rst",
					regexp.MustCompile(fmt.Sprintf(`%s %s\.\d+ > %s\.\d+: Flags \[[^\]]*R[^\]]*\]`, ipRegex, srcIP, bt.w[1][1].IP)))
				tcpd.Start(bt.infra)
			}

			By("Stopping the original backend to make sure it is not reachable")
			bt.w[0][0].Stop()
			By("removing the old workload from infra")
			bt.w[0][0].RemoveFromInfra(bt.infra)

			By("Testing connectivity continues")
			if bt.testOpts.protocol == "tcp" {
				Eventually(func() int { return tcpd.MatchCount("tcp-rst") }, "25s").ShouldNot(BeZero(),
					"Expected to see TCP RSTs on the connection after backend change")
				Eventually(pc.IsConnectionReset, "5s").Should(BeTrue(),
					"Expected the persistent connection to detect the reset after RST seen in tcpdump")
			} else {
				prevCount = pc.PongCount()
				Eventually(pc.PongCount, "15s").Should(BeNumerically(">", prevCount),
					"Expected to see pong responses on the connection but didn't receive any")
			}
		})
	})
}
