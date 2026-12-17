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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	log "github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/workload"
	options2 "github.com/projectcalico/calico/libcalico-go/lib/options"
)

func bpfEnableTests(bt *bpfTestContext) {
	_ = bt.testOpts.tunnel != "vxlan" && Describe("with BPF disabled to begin with", func() {
		var pc *PersistentConnection

		BeforeEach(func() {
			bt.options.TestManagesBPF = true
			// This context exercises the live iptables->BPF migration, i.e. the upgrade
			// path. Upgrading clusters keep BPFOverlayHostSourceIP at its default
			// (TunnelAddress) so the overlay device IP is preserved and pre-existing
			// connections survive the switch. The HostAddress path is covered by the main
			// matrix, and explicit legacy-mode connectivity by bpf_overlay_ip_test.go.
			bt.options.ExtraEnvVars["FELIX_BPFOverlayHostSourceIP"] = "TunnelAddress"
			bt.setupCluster(2)

			// Default to Allow...
			pol := api.NewGlobalNetworkPolicy()
			pol.Namespace = "fv"
			pol.Name = "policy-1"
			pol.Spec.Ingress = []api.Rule{{Action: "Allow"}}
			pol.Spec.Egress = []api.Rule{{Action: "Allow"}}
			pol.Spec.Selector = "all()"
			pol = bt.createPolicy(pol)

			pc = nil
			if NFTMode() && bt.testOpts.ipv6 && !bt.testOpts.dsr && bt.testOpts.tunnel == "none" && bt.testOpts.connTimeEnabled {
				// In NFT mode, we add the kube-proxy tables.
				bt.tc.Felixes[0].Exec("nft", "add", "table", "ip", "kube-proxy")
				bt.tc.Felixes[0].Exec("nft", "add", "chain", "ip", "kube-proxy", "KUBE-TEST", "{ type filter hook forward priority 0 ; }")
				bt.tc.Felixes[0].Exec("nft", "add", "table", "ip6", "kube-proxy")
				bt.tc.Felixes[0].Exec("nft", "add", "chain", "ip6", "kube-proxy", "KUBE-TEST", "{ type filter hook forward priority 0 ; }")
			}
		})

		AfterEach(func() {
			if pc != nil {
				pc.Stop()
			}
		})

		enableBPF := func() {
			By("Enabling BPF")
			// Some tests start with a felix config pre-created, try to update it...
			fc, err := bt.calicoClient.FelixConfigurations().Get(context.Background(), "default", options2.GetOptions{})
			bpfEnabled := true
			if err == nil {
				fc.Spec.BPFEnabled = &bpfEnabled
				_, err := bt.calicoClient.FelixConfigurations().Update(context.Background(), fc, options2.SetOptions{})
				Expect(err).NotTo(HaveOccurred())
			} else {
				// Fall back on creating it...
				fc = api.NewFelixConfiguration()
				fc.Name = "default"
				fc.Spec.BPFEnabled = &bpfEnabled
				fc, err = bt.calicoClient.FelixConfigurations().Create(context.Background(), fc, options2.SetOptions{})
				Expect(err).NotTo(HaveOccurred())
			}

			// Wait for BPF to be active.
			ensureAllNodesBPFProgramsAttached(bt.tc.Felixes)
			if NFTMode() && bt.testOpts.ipv6 && !bt.testOpts.dsr && bt.testOpts.tunnel == "none" && bt.testOpts.connTimeEnabled {
				Eventually(func() string {
					out, _ := bt.tc.Felixes[0].ExecOutput("nft", "list", "tables")
					return out
				}, "15s", "1s").ShouldNot(ContainSubstring("kube-proxy"))
			}
		}

		expectPongs := func() {
			count := pc.PongCount()
			EventuallyWithOffset(1, pc.PongCount, "60s").Should(
				BeNumerically(">", count),
				"Expected to see pong responses on the connection but didn't receive any")
			log.Info("Pongs received")
		}

		if bt.testOpts.protocol == "tcp" && (bt.testOpts.dsr || bt.testOpts.ipv6) {
			verifyConnectivityWhileEnablingBPF := func(from, to *workload.Workload) {
				By("Starting persistent connection")
				pc = from.StartPersistentConnection(to.IP, 8055, workload.PersistentConnectionOpts{
					MonitorConnectivity: true,
					Timeout:             60 * time.Second,
				})

				By("having initial connectivity", expectPongs)
				By("enabling BPF mode", enableBPF) // Waits for BPF programs to be installed
				By("still having connectivity on the existing connection", expectPongs)
			}

			It("should keep a connection up between hosts when BPF is enabled", func() {
				verifyConnectivityWhileEnablingBPF(bt.hostW[0], bt.hostW[1])
			})

			It("should keep a connection up between workloads on different hosts when BPF is enabled", func() {
				verifyConnectivityWhileEnablingBPF(bt.w[0][0], bt.w[1][0])
			})

			It("should keep a connection up between hosts and remote workloads when BPF is enabled", func() {
				verifyConnectivityWhileEnablingBPF(bt.hostW[0], bt.w[1][0])
			})

			It("should keep a connection up between hosts and local workloads when BPF is enabled", func() {
				verifyConnectivityWhileEnablingBPF(bt.hostW[0], bt.w[0][0])
			})

			// Connections through a service must survive the switch too.  kube-proxy
			// does not run in the FV, so we install the DNAT it would have written,
			// in the chains Felix deletes on the switch.  The connection has to
			// outlive that deletion: the DNAT binding lives in the Linux conntrack
			// entry, not in the rule.
			//
			// Pinned to one matrix point to keep the cost down; these flows pre-date
			// BPF so they never take the DSR or tunnel path.  The addresses below are
			// v4, hence the explicit IPv6 exclusion.
			if bt.testOpts.dsr && !bt.testOpts.ipv6 && bt.testOpts.tunnel == "none" {
				const (
					migrationSvcIP   = "10.101.0.99"
					migrationSvcPort = 8090
				)

				installKubeProxyService := func(felix *infrastructure.Felix, backend *workload.Workload) {
					target := net.JoinHostPort(backend.IP, backend.Ports)
					if NFTMode() {
						felix.Exec("nft", "add", "table", "ip", "kube-proxy")
						felix.Exec("nft", "add", "chain", "ip", "kube-proxy", "services",
							"{ type nat hook prerouting priority dstnat ; }")
						felix.Exec("nft", "add", "rule", "ip", "kube-proxy", "services",
							"ip", "daddr", migrationSvcIP, "tcp", "dport", fmt.Sprint(migrationSvcPort),
							"dnat", "to", target)
						return
					}
					felix.Exec("iptables", "-w", "10", "-W", "100000", "-t", "nat",
						"-N", "KUBE-SERVICES")
					felix.Exec("iptables", "-w", "10", "-W", "100000", "-t", "nat",
						"-A", "KUBE-SERVICES", "-d", migrationSvcIP, "-p", "tcp",
						"--dport", fmt.Sprint(migrationSvcPort),
						"-j", "DNAT", "--to-destination", target)
					felix.Exec("iptables", "-w", "10", "-W", "100000", "-t", "nat",
						"-I", "PREROUTING", "-j", "KUBE-SERVICES")
				}

				// Marker that Felix's kube-proxy cleanup takes away, and the
				// command that shows whether it is still there.
				kubeProxyMarker := "KUBE-SERVICES"
				dumpRulesCmd := []string{"iptables-save", "-t", "nat"}
				if NFTMode() {
					kubeProxyMarker = "kube-proxy"
					dumpRulesCmd = []string{"nft", "list", "ruleset"}
				}
				verifySvcConnectivityWhileEnablingBPF := func(client, backend *workload.Workload) {
					By("Creating the service")
					// Must agree with the DNAT target below, which uses the same port.
					backendPort, err := strconv.Atoi(backend.Ports)
					Expect(err).NotTo(HaveOccurred())
					testSvc := k8sService("migration-svc", migrationSvcIP, backend,
						migrationSvcPort, backendPort, 0, bt.testOpts.protocol)
					k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
					_, err = k8sClient.CoreV1().Services(testSvc.Namespace).Create(
						context.Background(), testSvc, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())
					Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
						"Service endpoints didn't get created? Is controller-manager happy?")

					By("Installing the rules kube-proxy would have written")
					installKubeProxyService(bt.tc.Felixes[0], backend)
					// Also proves the dump command works, so that the check for
					// their removal below cannot pass vacuously.
					Expect(bt.tc.Felixes[0].ExecOutputFn(dumpRulesCmd...)()).
						To(ContainSubstring(kubeProxyMarker))

					By("Starting persistent connection via the service")
					pc = client.StartPersistentConnection(migrationSvcIP, migrationSvcPort,
						workload.PersistentConnectionOpts{
							MonitorConnectivity: true,
							Timeout:             60 * time.Second,
						})

					By("having initial connectivity", expectPongs)
					By("enabling BPF mode", enableBPF) // Waits for BPF programs to be installed
					By("removing the kube-proxy rules", func() {
						Eventually(bt.tc.Felixes[0].ExecOutputFn(dumpRulesCmd...), "30s", "1s").
							ShouldNot(ContainSubstring(kubeProxyMarker))
					})
					By("still having connectivity on the existing connection", expectPongs)

					By("having connectivity on a new connection via the service", func() {
						bt.cc.ResetExpectations()
						bt.cc.Expect(Some, client, TargetIP(migrationSvcIP),
							ExpectWithPorts(uint16(migrationSvcPort)))
						bt.cc.CheckConnectivity()
						bt.cc.ResetExpectations()
					})
				}

				It("should keep a connection to a service with a local backend up when BPF is enabled", func() {
					verifySvcConnectivityWhileEnablingBPF(bt.w[0][1], bt.w[0][0])
				})

				It("should keep a connection to a service with a remote backend up when BPF is enabled", func() {
					verifySvcConnectivityWhileEnablingBPF(bt.w[0][1], bt.w[1][0])
				})

				// External client -> NodePort.  With a backend on another node the
				// forwarded legs enter and leave on the same host interface, which is
				// the case that matched none of the BPF-mode FORWARD accepts.
				verifyNodePortWhileEnablingBPF := func(backend *workload.Workload) {
					const (
						npSvcIP  = "10.101.0.98"
						nodePort = 30333
					)
					backendPort, err := strconv.Atoi(backend.Ports)
					Expect(err).NotTo(HaveOccurred())

					By("Creating the NodePort service")
					testSvc := k8sService("migration-np", npSvcIP, backend,
						migrationSvcPort, backendPort, int32(nodePort), bt.testOpts.protocol)
					k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
					_, err = k8sClient.CoreV1().Services(testSvc.Namespace).Create(
						context.Background(), testSvc, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())
					Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1))

					// The masquerade mimics kube-proxy, which SNATs node port traffic so
					// that replies come back via the ingress node.  Only the iptables run
					// reproduces the regression: nftables mode sets the FORWARD policy to
					// ACCEPT (see infrastructure.Felix), so nothing drops the packet there.
					By("Installing the NodePort rules kube-proxy would have written")
					f := bt.tc.Felixes[0]
					target := net.JoinHostPort(backend.IP, backend.Ports)
					if NFTMode() {
						f.Exec("nft", "add", "table", "ip", "kube-proxy")
						f.Exec("nft", "add", "chain", "ip", "kube-proxy", "nodeports",
							"{ type nat hook prerouting priority dstnat ; }")
						f.Exec("nft", "add", "rule", "ip", "kube-proxy", "nodeports",
							"fib", "daddr", "type", "local", "tcp", "dport", fmt.Sprint(nodePort),
							"dnat", "to", target)
						f.Exec("nft", "add", "chain", "ip", "kube-proxy", "masq",
							"{ type nat hook postrouting priority srcnat ; }")
						f.Exec("nft", "add", "rule", "ip", "kube-proxy", "masq",
							"ip", "daddr", backend.IP, "tcp", "dport", backend.Ports, "masquerade")
					} else {
						f.Exec("iptables", "-w", "10", "-W", "100000", "-t", "nat", "-N", "KUBE-SERVICES")
						f.Exec("iptables", "-w", "10", "-W", "100000", "-t", "nat", "-A", "KUBE-SERVICES",
							"-m", "addrtype", "--dst-type", "LOCAL", "-p", "tcp",
							"--dport", fmt.Sprint(nodePort), "-j", "DNAT", "--to-destination", target)
						f.Exec("iptables", "-w", "10", "-W", "100000", "-t", "nat",
							"-I", "PREROUTING", "-j", "KUBE-SERVICES")
						f.Exec("iptables", "-w", "10", "-W", "100000", "-t", "nat", "-A", "POSTROUTING",
							"-d", backend.IP, "-p", "tcp", "--dport", backend.Ports, "-j", "MASQUERADE")
					}

					By("Starting persistent connection from the external client to the node port")
					pc = &PersistentConnection{
						Runtime:             bt.externalClient,
						RuntimeName:         bt.externalClient.Name,
						IP:                  bt.felixIP(0),
						Port:                nodePort,
						Protocol:            bt.testOpts.protocol,
						MonitorConnectivity: true,
						Timeout:             60 * time.Second,
					}
					Expect(pc.Start()).NotTo(HaveOccurred())

					By("having initial connectivity", expectPongs)
					By("enabling BPF mode", enableBPF)
					By("still having connectivity on the existing connection", expectPongs)
				}

				It("should keep an external nodeport connection with a local backend up when BPF is enabled", func() {
					verifyNodePortWhileEnablingBPF(bt.w[0][0])
				})

				It("should keep an external nodeport connection with a remote backend up when BPF is enabled", func() {
					verifyNodePortWhileEnablingBPF(bt.w[1][0])
				})
			}
		}
	})
}
