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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/projectcalico/calico/felix/bpf/nat"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/workload"
)

func bpfICMPTests(bt *bpfTestContext) {
	Context("with icmp blocked from workloads, external client", func() {
		var (
			testSvc          *v1.Service
			testSvcNamespace string
		)

		testSvcName := "test-service"
		nets := []string{"0.0.0.0/0"}
		if bt.testOpts.ipv6 {
			nets = []string{"::/0"}
		}

		BeforeEach(func() {
			icmpProto := numorstring.ProtocolFromString("icmp")
			if bt.testOpts.ipv6 {
				icmpProto = numorstring.ProtocolFromString("icmpv6")
			}
			bt.pol.Spec.Ingress = []api.Rule{
				{
					Action: "Allow",
					Source: api.EntityRule{
						Nets: nets,
					},
				},
			}
			bt.pol.Spec.Egress = []api.Rule{
				{
					Action: "Allow",
					Source: api.EntityRule{
						Nets: nets,
					},
				},
				{
					Action:   "Deny",
					Protocol: &icmpProto,
				},
			}
			bt.pol = bt.updatePolicy(bt.pol)
		})

		var tgtPort int
		var tgtWorkload *workload.Workload

		JustBeforeEach(func() {
			k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
			testSvc = k8sService(testSvcName, bt.clusterIP,
				tgtWorkload, 80, tgtPort, int32(bt.npPort), bt.testOpts.protocol)
			testSvcNamespace = testSvc.Namespace
			_, err := k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
				"Service endpoints didn't get created? Is controller-manager happy?")

			// Sync with all felixes because some fwd tests with "none"
			// connectivity need this to be set on all sides as they will not
			// retry when there is no connectivity.
			Eventually(func() bool {
				for _, flx := range bt.tc.Felixes {
					var (
						family   int
						natFtKey nat.FrontendKeyInterface
					)

					if bt.testOpts.ipv6 {
						natFtKey = nat.NewNATKeyV6Intf(net.ParseIP(bt.containerIP(flx.Container)), bt.npPort, bt.numericProto)
						family = 6
					} else {
						natFtKey = nat.NewNATKeyIntf(net.ParseIP(bt.containerIP(flx.Container)), bt.npPort, bt.numericProto)
						family = 4
					}

					m, be, _ := dumpNATMapsAny(family, flx)
					v, ok := m[natFtKey]
					if !ok || v.Count() == 0 {
						return false
					}

					beKey := nat.NewNATBackendKey(v.ID(), 0)

					if _, ok := be[beKey]; !ok {
						return false
					}
				}
				return true
			}, 5*time.Second).Should(BeTrue())

			// Sync with policy. The workload-to-workload port unreachable
			// tests send a single probe from w[1][1] that is never retried,
			// so prove its cross-node path works first.
			bt.cc.ExpectSome(bt.w[1][0], bt.w[0][0])
			bt.cc.ExpectSome(bt.w[1][1], bt.w[0][0])
			bt.cc.CheckConnectivity()
		})

		icmpProto := "icmp"
		if bt.testOpts.ipv6 {
			icmpProto = "icmp6"
		}

		Describe("with dead workload", func() {
			if bt.testOpts.connTimeEnabled {
				// FIXME externalClient also does conntime balancing
				return
			}

			BeforeEach(func() {
				bt.deadWorkload.ConfigureInInfra(bt.infra)
				tgtPort = 8057
				tgtWorkload = bt.deadWorkload
			})

			It("should get host unreachable from nodeport via node1->node0 fwd", func() {
				err := bt.tc.Felixes[0].ExecMayFail("ip", "route", "add", "unreachable", bt.deadWorkload.IP)
				Expect(err).NotTo(HaveOccurred())

				tcpdump := bt.externalClient.AttachTCPDump("any")
				tcpdump.SetLogEnabled(true)
				var matcher string
				if bt.testOpts.ipv6 {
					matcher = fmt.Sprintf("IP6 %s > %s: ICMP6, destination unreachable, unreachable route %s",
						bt.felixIP(1), bt.containerIP(bt.externalClient), bt.felixIP(1))
				} else {
					matcher = fmt.Sprintf("IP %s > %s: ICMP host %s unreachable",
						bt.felixIP(1), bt.containerIP(bt.externalClient), bt.felixIP(1))
				}
				tcpdump.AddMatcher("ICMP", regexp.MustCompile(matcher))
				tcpdump.Start(bt.infra, bt.testOpts.protocol, "port", strconv.Itoa(int(bt.npPort)), "or", icmpProto)

				bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
				bt.cc.CheckConnectivity()

				Eventually(func() int { return tcpdump.MatchCount("ICMP") }, 10*time.Second, 200*time.Millisecond).
					Should(BeNumerically(">", 0), matcher)
			})
		})

		Describe("with wrong target port", func() {
			// TCP would send RST instead of ICMP, it is enough to test one way of
			// triggering the ICMP message
			if bt.testOpts.protocol != "udp" {
				return
			}

			BeforeEach(func() {
				tgtPort = 0xdead
				tgtWorkload = bt.w[0][0]
			})

			if !bt.testOpts.connTimeEnabled {
				It("should get port unreachable via node1->node0 fwd", func() {
					tcpdump := bt.externalClient.AttachTCPDump("any")
					tcpdump.SetLogEnabled(true)

					var matcher string

					if bt.testOpts.ipv6 {
						matcher = fmt.Sprintf("IP6 %s > %s: ICMP6, destination unreachable, unreachable port, %s udp port %d",
							bt.felixIP(1), bt.containerIP(bt.externalClient), bt.felixIP(1), bt.npPort)
					} else {
						matcher = fmt.Sprintf("IP %s > %s: ICMP %s udp port %d unreachable",
							bt.felixIP(1), bt.containerIP(bt.externalClient), bt.felixIP(1), bt.npPort)
					}
					tcpdump.AddMatcher("ICMP", regexp.MustCompile(matcher))
					tcpdump.Start(bt.infra, bt.testOpts.protocol, "port", strconv.Itoa(int(bt.npPort)), "or", icmpProto)

					bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
					bt.cc.CheckConnectivity()
					Eventually(func() int { return tcpdump.MatchCount("ICMP") }, 10*time.Second, 200*time.Millisecond).
						Should(BeNumerically(">", 0), matcher)
				})
			}

			It("should get port unreachable workload to workload", func() {
				tcpdump := bt.w[1][1].AttachTCPDump()
				tcpdump.SetLogEnabled(true)

				var matcher string

				if bt.testOpts.ipv6 {
					matcher = fmt.Sprintf("IP6 %s > %s: ICMP6, destination unreachable, unreachable port, %s udp port %d",
						tgtWorkload.IP, bt.w[1][1].IP, tgtWorkload.IP, tgtPort)
				} else {
					matcher = fmt.Sprintf("IP %s > %s: ICMP %s udp port %d unreachable",
						tgtWorkload.IP, bt.w[1][1].IP, tgtWorkload.IP, tgtPort)
				}
				tcpdump.AddMatcher("ICMP", regexp.MustCompile(matcher))
				tcpdump.Start(bt.infra, bt.testOpts.protocol, "port", strconv.Itoa(tgtPort), "or", icmpProto)

				bt.cc.ExpectNone(bt.w[1][1], TargetIP(tgtWorkload.IP), uint16(tgtPort))
				bt.cc.CheckConnectivity()
				Eventually(func() int { return tcpdump.MatchCount("ICMP") }, 10*time.Second, 200*time.Millisecond).
					Should(BeNumerically(">", 0), matcher)
			})

			It("should get port unreachable workload to workload through NP", func() {
				tcpdump := bt.w[1][1].AttachTCPDump()
				tcpdump.SetLogEnabled(true)

				var matcher string

				if bt.testOpts.connTimeEnabled {
					if bt.testOpts.ipv6 {
						matcher = fmt.Sprintf("IP6 %s > %s: ICMP6, destination unreachable, unreachable port, %s udp port %d",
							tgtWorkload.IP, bt.w[1][1].IP, bt.w[0][0].IP, tgtPort)
					} else {
						matcher = fmt.Sprintf("IP %s > %s: ICMP %s udp port %d unreachable",
							tgtWorkload.IP, bt.w[1][1].IP, bt.w[0][0].IP, tgtPort)
					}
					tcpdump.AddMatcher("ICMP", regexp.MustCompile(matcher))
					tcpdump.Start(bt.infra, bt.testOpts.protocol, "port", strconv.Itoa(tgtPort), "or", icmpProto)
				} else {
					if bt.testOpts.ipv6 {
						matcher = fmt.Sprintf("IP6 %s > %s: ICMP6, destination unreachable, unreachable port, %s udp port %d",
							tgtWorkload.IP, bt.w[1][1].IP, bt.felixIP(1), bt.npPort)
					} else {
						matcher = fmt.Sprintf("IP %s > %s: ICMP %s udp port %d unreachable",
							tgtWorkload.IP, bt.w[1][1].IP, bt.felixIP(1), bt.npPort)
					}
					tcpdump.AddMatcher("ICMP", regexp.MustCompile(matcher))
					tcpdump.Start(bt.infra, bt.testOpts.protocol, "port", strconv.Itoa(int(bt.npPort)), "or", icmpProto)
				}

				bt.cc.ExpectNone(bt.w[1][1], TargetIP(bt.felixIP(1)), bt.npPort)
				bt.cc.CheckConnectivity()
				Eventually(func() int { return tcpdump.MatchCount("ICMP") }, 10*time.Second, 200*time.Millisecond).
					Should(BeNumerically(">", 0), matcher)
			})
		})
	})
}
