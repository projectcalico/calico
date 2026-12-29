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
	"sort"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	log "github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/ipfrags"
	"github.com/projectcalico/calico/felix/bpf/nat"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/tcpdump"
	"github.com/projectcalico/calico/felix/fv/utils"
	"github.com/projectcalico/calico/felix/fv/workload"
	options2 "github.com/projectcalico/calico/libcalico-go/lib/options"
)

func bpfTwoNodeBasicTests(bt *bpfTestContext) {
	if bt.variants().protoFlavour("udp-unconnected").because("pktgen probes with raw UDP, so one UDP flavour suffices").matches() {
		It("should have no connectivity to a pod before it is added to the datamodel", func() {
			// Above BeforeEach adds a default-deny but for this test we want policy to be open
			// so that it's only the lack of datastore configuration that blocks traffic.
			policy := api.NewNetworkPolicy()
			policy.Name = "allow-all"
			policy.Namespace = "default"
			one := float64(1)
			policy.Spec.Order = &one
			policy.Spec.Ingress = []api.Rule{{Action: api.Allow}}
			policy.Spec.Egress = []api.Rule{{Action: api.Allow}}
			policy.Spec.Selector = "all()"
			_, err := bt.calicoClient.NetworkPolicies().Create(utils.Ctx, policy, utils.NoOptions)

			// The hardest path to secure with BPF is packets to the newly-added workload.  We can't block
			// the traffic with BPF until we have a BPF program in place so we rely on iptables catch-alls.

			// Set up a workload but do not add it to the datastore.
			wlIP := "10.65.1.5"
			if bt.testOpts.ipv6 {
				wlIP = "dead:beef::1:5"
			}
			dpOnlyWorkload := workload.New(bt.tc.Felixes[1], "w-dp", "default", wlIP, "8057", bt.testOpts.protocol)
			err = dpOnlyWorkload.Start(bt.infra)
			Expect(err).NotTo(HaveOccurred())
			bt.tc.Felixes[1].Exec("ip", "route", "add", dpOnlyWorkload.IP, "dev", dpOnlyWorkload.InterfaceName, "scope", "link")

			// Attach tcpdump to the workload so we can verify that we don't see any packets at all.  We need
			// to verify ingress and egress separately since a round-trip test would be blocked by either.
			tcpdump := dpOnlyWorkload.AttachTCPDump()
			tcpdump.SetLogEnabled(true)
			pattern := fmt.Sprintf(`IP .* %s\.8057: UDP`, dpOnlyWorkload.IP)
			if bt.testOpts.ipv6 {
				pattern = fmt.Sprintf(`IP6 .* %s\.8057: UDP`, dpOnlyWorkload.IP)
			}
			tcpdump.AddMatcher("UDP-8057", regexp.MustCompile(pattern))
			tcpdump.Start(bt.infra)

			// Send packets in the background.
			var wg sync.WaitGroup
			wg.Add(1)
			ctx, cancelFn := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancelFn()
			go func() {
				defer wg.Done()
				defer GinkgoRecover()
				for {
					if ctx.Err() != nil {
						return
					}
					_, err = bt.w[1][0].RunCmd("pktgen", bt.w[1][0].IP, dpOnlyWorkload.IP, "udp",
						"--port-src", "30444", "--port-dst", "8057")
					Expect(err).NotTo(HaveOccurred())
					time.Sleep(100 * (time.Millisecond))
				}
			}()
			defer wg.Wait()

			Consistently(tcpdump.MatchCountFn("UDP-8057"), "5s", "200ms").Should(
				BeNumerically("==", 0),
				"Traffic to the workload should be blocked before datastore is configured")

			dpOnlyWorkload.ConfigureInInfra(bt.infra)

			Eventually(tcpdump.MatchCountFn("UDP-8057"), "5s", "200ms").Should(
				BeNumerically(">", 0),
				"Traffic to the workload should be allowed after datastore is configured")
		})
	}

	ItIn(bt.variants().v4().protoFlavour("tcp").ct(false).because("the route dump has no protocol or CTLB input; its golden differs per tunnel and DSR"), "should have correct routes", func() {
		tunnelAddr := ""
		tunnelAddrFelix1 := ""
		isWireguard := false
		expectedRoutes := expectedRouteDump
		if bt.testOpts.dsr {
			expectedRoutes = expectedRouteDumpDSR
		}
		if bt.testOpts.ipv6 {
			switch {
			case bt.tc.Felixes[0].ExpectedVXLANV6TunnelAddr != "":
				tunnelAddr = bt.tc.Felixes[0].ExpectedVXLANV6TunnelAddr
				tunnelAddrFelix1 = bt.tc.Felixes[1].ExpectedVXLANV6TunnelAddr
			case bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr != "":
				tunnelAddr = bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr
				tunnelAddrFelix1 = bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr
				isWireguard = true
			}
			expectedRoutes = expectedRouteDumpV6
			if bt.testOpts.dsr {
				expectedRoutes = expectedRouteDumpV6DSR
			}
		} else {
			switch {
			case bt.tc.Felixes[0].ExpectedIPIPTunnelAddr != "":
				tunnelAddr = bt.tc.Felixes[0].ExpectedIPIPTunnelAddr
				tunnelAddrFelix1 = bt.tc.Felixes[1].ExpectedIPIPTunnelAddr
			case bt.tc.Felixes[0].ExpectedVXLANTunnelAddr != "":
				tunnelAddr = bt.tc.Felixes[0].ExpectedVXLANTunnelAddr
				tunnelAddrFelix1 = bt.tc.Felixes[1].ExpectedVXLANTunnelAddr
			case bt.tc.Felixes[0].ExpectedWireguardTunnelAddr != "":
				tunnelAddr = bt.tc.Felixes[0].ExpectedWireguardTunnelAddr
				tunnelAddrFelix1 = bt.tc.Felixes[1].ExpectedWireguardTunnelAddr
				isWireguard = true
			}
		}

		if tunnelAddr != "" {
			if isWireguard {
				// WireGuard keeps its tunnel IP on the interface (unlike
				// IPIP/VXLAN) because the BPF program needs HOST_TUNNEL_IP
				// for SNAT conflict resolution with the kernel WireGuard module.
				expectedRoutes = expectedRouteDumpWithWireguardTunnelAddr
				if bt.testOpts.dsr {
					expectedRoutes = expectedRouteDumpWithWireguardTunnelAddrDSR
				}
			} else {
				expectedRoutes = expectedRouteDumpWithTunnelAddr
				if bt.testOpts.dsr {
					expectedRoutes = expectedRouteDumpWithTunnelAddrDSR
				}
			}
		}

		dumpRoutes := func() string {
			out := ""
			var err error
			if bt.testOpts.ipv6 {
				out, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "routes", "-6", "dump")
			} else {
				out, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "routes", "dump")
			}
			if err != nil {
				return fmt.Sprint(err)
			}

			lines := strings.Split(out, "\n")
			var filteredLines []string
			idxRE := regexp.MustCompile(`idx \d+`)
			for _, l := range lines {
				l = strings.TrimLeft(l, " ")
				if len(l) == 0 {
					continue
				}
				l = strings.ReplaceAll(l, bt.felixIP(0), "FELIX_0")
				l = strings.ReplaceAll(l, bt.felixIP(1), "FELIX_1")
				l = idxRE.ReplaceAllLiteralString(l, "idx -")
				if tunnelAddr != "" {
					if bt.testOpts.ipv6 {
						l = strings.ReplaceAll(l, tunnelAddr+"/128", "FELIX_0_TNL/128")
					} else {
						l = strings.ReplaceAll(l, tunnelAddr+"/32", "FELIX_0_TNL/32")
					}
				}
				if tunnelAddrFelix1 != "" {
					if bt.testOpts.ipv6 {
						l = strings.ReplaceAll(l, tunnelAddrFelix1+"/128", "FELIX_1_TNL/128")
					} else {
						l = strings.ReplaceAll(l, tunnelAddrFelix1+"/32", "FELIX_1_TNL/32")
					}
				}
				filteredLines = append(filteredLines, l)
			}
			sort.Strings(filteredLines)
			return strings.Join(filteredLines, "\n")
		}
		Eventually(dumpRoutes, "10s", "200ms").Should(Equal(expectedRoutes), dumpRoutes)
	})

	ItIn(bt.variants().ct(false).dsr(false).tunnel("none", "vxlan").because("no service, so CTLB and DSR add nothing; vxlan covers the tunnelled paths"), "should only allow traffic from the local host by default", func() {
		// Same host, other workload.
		bt.cc.ExpectNone(bt.w[0][0], bt.w[0][1])
		bt.cc.ExpectNone(bt.w[0][1], bt.w[0][0])
		// Workloads on other host.
		bt.cc.ExpectNone(bt.w[0][0], bt.w[1][0])
		bt.cc.ExpectNone(bt.w[1][0], bt.w[0][0])
		// Hosts.
		bt.cc.ExpectSome(bt.tc.Felixes[0], bt.w[0][0])
		bt.cc.ExpectNone(bt.tc.Felixes[1], bt.w[0][0])
		bt.cc.CheckConnectivity()
	})

	ItIn(bt.variants().protoFlavour("tcp", "udp").ct(false).dsr(false).tunnel("none").because("host to host uses no service, pod IP or tunnel"), "should allow host -> host", func() {
		// XXX as long as there is no HEP policy
		// using hostW as a sink
		bt.cc.Expect(Some, bt.tc.Felixes[0], bt.hostW[0])
		bt.cc.Expect(Some, bt.tc.Felixes[0], bt.hostW[1])
		bt.cc.Expect(Some, bt.tc.Felixes[1], bt.hostW[0])
		bt.cc.CheckConnectivity()
	})
}

func bpfPolicyConnectivityTests(bt *bpfTestContext) {
	Context("with both applyOnForward=true/false", func() {
		BeforeEach(func() {
			// The next two policies are to make sure that applyOnForward of a
			// global policy is applied correctly to a host endpoint. The deny
			// policy is not applied to forwarded traffic!

			By("global policy denies traffic to host 1 on host 0", func() {
				nets := []string{bt.felixIP(1) + "/" + bt.ipMask()}
				switch bt.testOpts.tunnel {
				case "ipip":
					nets = append(nets, bt.tc.Felixes[1].ExpectedIPIPTunnelAddr+"/32")
				}

				pol := api.NewGlobalNetworkPolicy()
				pol.Namespace = "fv"
				pol.Name = "host-0-1"
				pol.Spec.Egress = []api.Rule{
					{
						Action: "Deny",
						Destination: api.EntityRule{
							Nets: nets,
						},
					},
				}
				pol.Spec.Selector = "node=='" + bt.tc.Felixes[0].Name + "'"
				pol.Spec.ApplyOnForward = false

				pol = bt.createPolicy(pol)
			})

			By("global policy allows forwarded traffic to host 1 on host 0", func() {
				nets := []string{bt.felixIP(1) + "/" + bt.ipMask()}
				switch bt.testOpts.tunnel {
				case "ipip":
					nets = append(nets, bt.tc.Felixes[1].ExpectedIPIPTunnelAddr+"/32")
				}

				pol := api.NewGlobalNetworkPolicy()
				pol.Namespace = "fv"
				pol.Name = "host-0-1-forward"
				pol.Spec.Egress = []api.Rule{
					{
						Action: "Allow",
						Destination: api.EntityRule{
							Nets: nets,
						},
					},
				}
				pol.Spec.Selector = "node=='" + bt.tc.Felixes[0].Name + "'"
				pol.Spec.ApplyOnForward = true

				pol = bt.createPolicy(pol)
			})

			bpfWaitForGlobalNetworkPolicy(bt.tc.Felixes[0], "eth0", "egress", "host-0-1")
		})

		// With a HostEndpoint Deny policy (applyOnForward:false) on
		// the source node, neither the pod's NAT-outgoing egress nor the
		// SNAT'd return traffic must be evaluated against it — both are
		// forwarded flows through the HEP, while applyOnForward:false
		// policies must only police local-host-namespace traffic.
		//
		// The reply path is the more subtle case (and the original bug
		// report): in iptables mode the reply matches
		// nf_conntrack uniformly across protocols and is classified as
		// forwarded ESTABLISHED; in BPF mode UDP replies were missing BPF
		// conntrack and getting denied because HEP egress had been bypassed
		// for the outbound NAT-out'd packet, so the host-side CT entry was
		// never written.
		//
		// The egress path locks in the symmetric guarantee: the post-SNAT
		// source IP equals the node IP, so a naive classification could
		// mistake the forwarded pod packet for host-namespace-originated
		// traffic and apply applyOnForward:false policy to it. The
		// dataplane must use the SEEN+NAT_OUT mark to keep the packet
		// classified as forwarded.
		//
		// The bug is in the workload-side -> host-side BPF conntrack handoff,
		// which is independent of tunnel/DSR mode, so we only exercise the
		// non-tunnel non-DSR matrix point to keep the test cheap.
		if bt.variants().ct(false).tunnel("none").dsr(false).or(bt.variants().v6().protoFlavour("udp")).because("no service; IPv6 UDP exists only with CTLB on").matches() {
			It("should not block SNAT'd traffic via HEP policy", func() {
				// Clear the parent Context's HEP egress policies — they constrain
				// HEP forward egress to felixIP(1) only, which prevents our pod
				// from reaching externalClient. This test only wants its own
				// deny GNP on the source node's HEP.
				_, err := bt.calicoClient.GlobalNetworkPolicies().Delete(context.Background(), "host-0-1", options2.DeleteOptions{})
				Expect(err).NotTo(HaveOccurred())
				_, err = bt.calicoClient.GlobalNetworkPolicies().Delete(context.Background(), "host-0-1-forward", options2.DeleteOptions{})
				Expect(err).NotTo(HaveOccurred())

				// Deny both ingress and egress with applyOnForward defaulting
				// to false. Neither rule should affect the pod's forwarded
				// flow through the HEP.
				denyPol := api.NewGlobalNetworkPolicy()
				denyPol.Name = "ci-1988-hep-deny"
				denyOrder := float64(10)
				denyPol.Spec.Order = &denyOrder
				denyPol.Spec.Selector = "ep-type == 'host' && node == '" + bt.tc.Felixes[0].Name + "'"
				denyPol.Spec.Types = []api.PolicyType{api.PolicyTypeIngress, api.PolicyTypeEgress}
				denyPol.Spec.Ingress = []api.Rule{{Action: "Deny"}}
				denyPol.Spec.Egress = []api.Rule{{Action: "Deny"}}
				_ = bt.createPolicy(denyPol)

				bpfWaitForGlobalNetworkPolicy(bt.tc.Felixes[0], "eth0", "ingress", "ci-1988-hep-deny")
				bpfWaitForGlobalNetworkPolicy(bt.tc.Felixes[0], "eth0", "egress", "ci-1988-hep-deny")

				// externalClient sits outside the cluster — not a felix node and not
				// in any IP pool — so NAT-outgoing applies regardless of
				// NATOutgoingExclusions setting. Start a listener on it.
				//
				// Use containerIP() so the workload's IP matches the cluster's
				// IP family — the connectivity checker defaults to ipVersion=4
				// and reads the workload's IP field, like hostW above.
				extSrv := &workload.Workload{
					C:        bt.externalClient,
					Name:     "ext-srv",
					IP:       bt.containerIP(bt.externalClient),
					Ports:    "8055",
					Protocol: bt.testOpts.protocol,
				}
				Expect(extSrv.Start(bt.infra)).NotTo(HaveOccurred())
				defer extSrv.Stop()

				// Pod traffic to externalClient is SNAT'd to felixIP(0) by
				// natOutgoing. The reply targets felixIP(0); the question is whether
				// felix[0]'s ingress hook lets it back in despite the HEP deny.
				bt.cc.ExpectSNAT(bt.w[0][0], bt.felixIP(0), extSrv)
				bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)

				// The NAT-outgoing flow has two BPF conntrack entries on the source
				// node: a workload-side entry keyed by the pre-SNAT 5-tuple
				// (pod IP) and a host-side entry keyed by the post-SNAT 5-tuple
				// (node IP). The host-side entry must exist for the reply at
				// FROM_HEP to skip policy.
				ctDumpArgs := []string{"calico-bpf", "conntrack", "dump", "--raw"}
				if bt.testOpts.ipv6 {
					ctDumpArgs = []string{"calico-bpf", "conntrack", "-6", "dump", "--raw"}
				}
				ctDump, err := bt.tc.Felixes[0].ExecOutput(ctDumpArgs...)
				Expect(err).NotTo(HaveOccurred())
				// BPF conntrack keys are canonicalized (smaller IP first), so each
				// entry can appear in either A<->B or B<->A order.
				ctEntry := func(ipA, ipB string) *regexp.Regexp {
					qA, qB := regexp.QuoteMeta(ipA), regexp.QuoteMeta(ipB)
					return regexp.MustCompile(fmt.Sprintf(
						`proto=%d (?:%s:\d+ <-> %s:8055|%s:8055 <-> %s:\d+)`,
						bt.numericProto, qA, qB, qB, qA))
				}
				podToExt := ctEntry(bt.w[0][0].IP, extSrv.IP)
				nodeToExt := ctEntry(bt.felixIP(0), extSrv.IP)
				Expect(podToExt.MatchString(ctDump)).To(BeTrue(),
					"BPF conntrack missing workload-side (pre-SNAT) entry; dump:\n"+ctDump)
				Expect(nodeToExt.MatchString(ctDump)).To(BeTrue(),
					"BPF conntrack missing host-side (post-SNAT) entry; dump:\n"+ctDump)
			})
		}

		ItIn(bt.variants().ct(true).except(bt.variants().protoFlavour("udp-conn-recvmsg")).alsoLogOff().because("no service, so one CTLB value suffices; only CTLB on has every family and tunnel"), "should handle NAT outgoing", func() {
			By("SNATting outgoing traffic with the flag set")
			bt.cc.ExpectSNAT(bt.w[0][0], bt.felixIP(0), bt.hostW[1])
			bt.cc.Expect(Some, bt.w[0][0], bt.hostW[0]) // no snat
			bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)

			if bt.testOpts.tunnel == "none" {
				By("Leaving traffic alone with the flag clear")
				poolName := infrastructure.DefaultIPPoolName
				if bt.testOpts.ipv6 {
					poolName = infrastructure.DefaultIPv6PoolName
				}
				pool, err := bt.calicoClient.IPPools().Get(context.TODO(), poolName, options2.GetOptions{})
				Expect(err).NotTo(HaveOccurred())
				pool.Spec.NATOutgoing = false
				pool, err = bt.calicoClient.IPPools().Update(context.TODO(), pool, options2.SetOptions{})
				Expect(err).NotTo(HaveOccurred())

				// Wait for the pool change to take effect
				Eventually(func() string {
					return bpfDumpRoutes(bt.tc.Felixes[0])
				}, "5s", "1s").ShouldNot(ContainSubstring("workload in-pool nat-out"))

				bt.cc.ResetExpectations()
				bt.cc.ExpectSNAT(bt.w[0][0], bt.w[0][0].IP, bt.hostW[1])
				bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)

				By("SNATting again with the flag set")
				pool.Spec.NATOutgoing = true
				pool, err = bt.calicoClient.IPPools().Update(context.TODO(), pool, options2.SetOptions{})
				Expect(err).NotTo(HaveOccurred())

				// Wait for the pool change to take effect
				Eventually(func() string {
					return bpfDumpRoutes(bt.tc.Felixes[0])
				}, "5s", "1s").Should(ContainSubstring("workload in-pool nat-out"))

				bt.cc.ResetExpectations()
				bt.cc.ExpectSNAT(bt.w[0][0], bt.felixIP(0), bt.hostW[1])
				bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
			}
		})
	})

	ItIn(bt.variants().ct(true).alsoLogOff().because("no service, so one CTLB value suffices; only CTLB on has every protocol, family and tunnel"), "connectivity from all workloads via workload 0's main IP", func() {
		var tcpd *tcpdump.TCPDump

		if bt.testOpts.tunnel == "vxlan" {
			tcpd = bt.tc.Felixes[0].AttachTCPDump("eth0")
			tcpd.SetLogEnabled(true)
			tcpd.AddMatcher("eth0-vxlan", regexp.MustCompile("VXLAN,.* vni 4096"))
			tcpd.Start(bt.infra, "-vvv", "udp", "port", "4789")
		}

		bt.cc.ExpectSome(bt.w[0][1], bt.w[0][0])
		bt.cc.ExpectSome(bt.w[1][0], bt.w[0][0])
		bt.cc.ExpectSome(bt.w[1][1], bt.w[0][0])
		bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)

		if bt.testOpts.tunnel == "vxlan" {
			Eventually(func() int { return tcpd.MatchCount("eth0-vxlan") }).Should(BeNumerically(">", 0))
		}
	})

	fragGate := bt.variants().v4().protoFlavour("udp-unconnected").ct(false).dsr(false).
		because("pktgen sends raw fragmented UDP and no service is involved")
	if fragGate.matches() {
		udpProto := numorstring.ProtocolFromString("udp")
		// The connectivity probe port and the pktgen port.
		fragTestPorts := []numorstring.Port{numorstring.SinglePort(8055), numorstring.SinglePort(30444)}

		It("should handle fragmented UDP from a pod", func() {
			if bt.testOpts.tunnel == "vxlan" && !utils.UbuntuReleaseGreater("22.04") {
				Skip("Ubuntu too old to handle frag on vxlan dev properly")
			}

			dev := "eth0"
			switch bt.testOpts.tunnel {
			case "vxlan":
				dev = "vxlan.calico"
			case "ipip":
				dev = "tunl0"
			case "wireguard":
				dev = "wireguard.cali"
			}

			// Fragments without an L4 header must still match a port-restricted rule.
			bt.pol.Spec.Ingress[0].Protocol = &udpProto
			bt.pol.Spec.Ingress[0].Destination.Ports = fragTestPorts
			bt.pol = bt.updatePolicy(bt.pol)

			// pktgen sends once, so wait for policy on both nodes. Probe before
			// tcpdump starts; probes match its filters.
			bt.cc.ExpectSome(bt.w[1][0], bt.w[0][0])
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()

			tcpdump1 := bt.tc.Felixes[1].AttachTCPDump(dev)
			tcpdump1.SetLogEnabled(true)
			tcpdump1.AddMatcher("udp-frags", regexp.MustCompile(
				fmt.Sprintf("%s.* > %s.*", bt.w[1][0].IP, bt.w[0][0].IP)))
			tcpdump1.Start(bt.infra, "-vvv", "src", "host", bt.w[1][0].IP, "and", "dst", "host", bt.w[0][0].IP)

			tcpdump0 := bt.w[0][0].AttachTCPDump()
			tcpdump0.SetLogEnabled(true)
			tcpdump0.AddMatcher("udp-pod-frags", regexp.MustCompile(
				fmt.Sprintf("%s.* > %s.*", bt.w[1][0].IP, bt.w[0][0].IP)))
			tcpdump0.Start(bt.infra, "-vvv", "src", "host", bt.w[1][0].IP, "and", "dst", "host", bt.w[0][0].IP)

			// Send a packet with large payload without the DNF flag
			// 16,000 bytes is the typical limit on the size of a
			// single skb, which in turn is the limit on the size
			// that a BPF program can grow a packet.
			_, err := bt.w[1][0].RunCmd("pktgen", bt.w[1][0].IP, bt.w[0][0].IP, "udp",
				"--port-src", "30444", "--port-dst", "30444", "--ip-dnf=n", "--payload-size=16000", "--udp-sock")
			Expect(err).NotTo(HaveOccurred())

			// Given the MTU, we should see the packet fragmented into
			// 12 fragments on the host interface.
			Eventually(func() int { return tcpdump1.MatchCount("udp-frags") }).Should(Equal(12))
			// We should see the fragments reach the workload.  We reassemble them in the middle but they
			// get fragmented again.
			Eventually(func() int { return tcpdump0.MatchCount("udp-pod-frags") }).Should(Equal(12))
			// Send another set of fragmented packets with the same source and destination ports. This
			// will result in the first fragment hitting the conntrack and bypass mark set. We should
			// still see the fragments reach the destination.
			By("Sending another set of fragmented packets")
			_, err = bt.w[1][0].RunCmd("pktgen", bt.w[1][0].IP, bt.w[0][0].IP, "udp",
				"--port-src", "30444", "--port-dst", "30444", "--ip-dnf=n", "--payload-size=16000", "--udp-sock")
			Expect(err).NotTo(HaveOccurred())
			Eventually(func() int { return tcpdump1.MatchCount("udp-frags") }).Should(Equal(24))
			Eventually(func() int { return tcpdump0.MatchCount("udp-pod-frags") }).Should(Equal(24))
		})

		if fragGate.tunnel("none").because("the external client sends straight to the pod's node, so no tunnel is crossed").matches() {
			It("should handle fragmented UDP from external client", func() {
				// Create policy allowing ingress from external client
				allowIngressFromExtClient := api.NewGlobalNetworkPolicy()
				allowIngressFromExtClient.Namespace = "fv"
				allowIngressFromExtClient.Name = "policy-ext-client"
				allowIngressFromExtClient.Spec.Ingress = []api.Rule{
					{
						Action:   "Allow",
						Protocol: &udpProto,
						Source: api.EntityRule{
							Nets: []string{
								bt.containerIP(bt.externalClient) + "/" + bt.ipMask(),
							},
						},
						Destination: api.EntityRule{Ports: fragTestPorts},
					},
				}

				allowIngressFromExtClientSelector := "all()"
				allowIngressFromExtClient.Spec.Selector = allowIngressFromExtClientSelector
				allowIngressFromExtClient = bt.createPolicy(allowIngressFromExtClient)

				bt.externalClient.Exec("ip", "route", "add", bt.w[0][0].IP, "via", bt.felixIP(0))

				// Wait for the ext-client allow policy to be applied in the BPF datapath.
				bt.cc.ResetExpectations()
				bt.cc.ExpectSome(bt.externalClient, bt.w[0][0])
				bt.cc.CheckConnectivity()

				tcpdump1 := bt.tc.Felixes[0].AttachTCPDump("eth0")
				tcpdump1.SetLogEnabled(true)
				tcpdump1.AddMatcher("udp-frags", regexp.MustCompile(
					fmt.Sprintf("%s.* > %s.*", bt.externalClient.IP, bt.w[0][0].IP)))
				// Exclude packets with the DF flag set so incidental
				// probe traffic (e.g., the connectivity checker) does
				// not pollute the fragment count; pktgen sends with
				// --ip-dnf=n so its fragments have DF=0.
				tcpdump1.Start(bt.infra, "-vvv", "src", "host", bt.externalClient.IP, "and", "dst", "host", bt.w[0][0].IP, "and", "ip[6] & 0x40 = 0")
				defer tcpdump1.Stop()

				tcpdump0 := bt.w[0][0].AttachTCPDump()
				tcpdump0.SetLogEnabled(true)
				tcpdump0.AddMatcher("udp-pod-frags", regexp.MustCompile(
					fmt.Sprintf("%s.* > %s.*", bt.externalClient.IP, bt.w[0][0].IP)))
				tcpdump0.Start(bt.infra, "-vvv", "src", "host", bt.externalClient.IP, "and", "dst", "host", bt.w[0][0].IP, "and", "ip[6] & 0x40 = 0")
				defer tcpdump0.Stop()

				// Wait for the new policy to be programmed and BPF
				// dataplane to settle before sending fragmented traffic.
				// Reset expectations first so CheckConnectivity does not
				// re-fire the ext-client probe from above, which would
				// land on tcpdump1 and inflate the fragment count.
				bt.cc.ResetExpectations()
				bt.cc.Expect(Some, bt.w[0][0], bt.w[1][0])
				bt.cc.CheckConnectivity()
				bt.cc.ResetExpectations()

				// Send a packet with large payload without the DNF flag
				// 16,000 bytes is the typical limit on the size of a
				// single skb, which in turn is the limit on the size
				// that a BPF program can grow a packet.
				bt.externalClient.Exec("pktgen", bt.externalClient.IP, bt.w[0][0].IP, "udp",
					"--port-src", "30444", "--port-dst", "30444", "--ip-dnf=n", "--payload-size=16000", "--udp-sock")

				// Given the MTU, we should see the packet fragmented into
				// 11 fragments on the host interface. (externalClient has
				// large MTU than pod so only 11 fragments are created).
				Eventually(func() int { return tcpdump1.MatchCount("udp-frags") }).Should(Equal(11))
				// We should see the fragments reach the workload.  We reassemble them in the middle but they
				// get fragmented again.
				// Pod has smaller MTU so we get 12 fragments here.
				Eventually(func() int { return tcpdump0.MatchCount("udp-pod-frags") }).Should(Equal(12))
				// Send another set of fragmented packets with the same source and destination ports. This
				// will result in the first fragment hitting the conntrack and bypass mark set. We should
				// still see the fragments reach the destination.
				By("Sending another set of fragmented packets")
				bt.externalClient.Exec("pktgen", bt.externalClient.IP, bt.w[0][0].IP, "udp",
					"--port-src", "30444", "--port-dst", "30444", "--ip-dnf=n", "--payload-size=16000", "--udp-sock")
				Eventually(func() int { return tcpdump1.MatchCount("udp-frags") }).Should(Equal(22))
				Eventually(func() int { return tcpdump0.MatchCount("udp-pod-frags") }).Should(Equal(24))

				Eventually(func() int {
					frgEnts := 0
					dumpBPFMap(bt.tc.Felixes[0], ipfrags.FwdMap(), func(_, _ []byte) {
						frgEnts++
					})
					return frgEnts
				}, "5s", "500ms").Should(Equal(0), "All fragments should be reassembled and map should be empty")
			})
		}
	}

	if bt.variants().v4().protoFlavour("udp-unconnected").ct(true).tunnel("none").because("the spec tests CTLB of a host's unconnected UDP send").matches() {
		It("should deliver fragmented UDP a host sends to a service via CTLB", func() {
			bt.pol.Spec.Ingress = []api.Rule{{Action: "Allow"}}
			bt.pol = bt.updatePolicy(bt.pol)

			testSvc := k8sService("svc-frag", "10.101.0.112", bt.w[0][0], 80, 8055, 0, bt.testOpts.protocol)
			_, err := bt.k8sClient.CoreV1().Services(testSvc.Namespace).Create(context.Background(),
				testSvc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(checkSvcEndpoints(bt.k8sClient, testSvc), "10s").Should(Equal(1),
				"Service endpoints didn't get created. Is controller-manager happy?")

			natK := nat.NewNATKey(net.ParseIP(testSvc.Spec.ClusterIP), 80, bt.numericProto)
			// Check all felixes. In the shared-cgroup FV environment, felix-0's
			// CTLB program intercepts the sendmsg from hostW[1], so felix-0's NAT
			// maps must have the backend too, not only felix-1's.
			for _, f := range bt.tc.Felixes {
				Eventually(func() bool {
					natmaps, be, _ := dumpNATMapsAny(4, f)
					v, ok := natmaps[natK]
					if !ok || v.Count() != 1 {
						return false
					}
					_, ok = be[nat.NewNATBackendKey(v.ID(), 0)]
					return ok
				}, "10s").Should(BeTrue(), "service backend didn't show up on "+f.Name)
			}

			// pktgen sends once, so wait for the allow-all policy on felix 0. Probe
			// before tcpdump starts; probes match its filters.
			bt.cc.ExpectSome(bt.hostW[1], bt.w[0][0])
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()

			tcpdump := bt.w[0][0].AttachTCPDump()
			tcpdump.SetLogEnabled(true)
			tcpdump.AddMatcher("udp-pod-frags", regexp.MustCompile(
				fmt.Sprintf("%s.* > %s.*", bt.felixIP(1), bt.w[0][0].IP)))
			tcpdump.Start(bt.infra, "-vvv", "src", "host", bt.felixIP(1), "and", "dst", "host", bt.w[0][0].IP)

			// A new flow, so whichever program records the first fragment applies CTLB's reverse NAT.
			_, err = bt.hostW[1].RunCmd("pktgen", bt.felixIP(1), testSvc.Spec.ClusterIP, "udp",
				"--port-src", "30445", "--port-dst", "80", "--ip-dnf=n", "--payload-size=16000", "--udp-sock")
			Expect(err).NotTo(HaveOccurred())

			// Reassembled at felix 0 and fragmented again for the pod's smaller MTU.
			Eventually(func() int { return tcpdump.MatchCount("udp-pod-frags") }).Should(Equal(12))
		})
	}

	if bt.variants().protoFlavour("tcp", "udp", "udp-conn-recvmsg").ct(true).tunnel("none").because("CTLB refuses the connect on the client's node, so tunnels add nothing").matches() {
		It("should fail connect if there is no backed or a service", func() {
			var (
				natK   nat.FrontendKeyInterface
				family int
			)

			By("setting up a service without backends")

			clusterIP1 := "10.101.0.111"
			if bt.testOpts.ipv6 {
				clusterIP1 = "dead:beef::abcd:0:0:111"
			}
			testSvc := k8sService("svc-no-backends", clusterIP1, bt.w[0][0], 80, 1234, 0, bt.testOpts.protocol)
			testSvcNamespace := testSvc.Namespace
			testSvc.Spec.Selector = map[string]string{"somelabel": "somevalue"}
			_, err := bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(),
				testSvc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())

			ip := testSvc.Spec.ClusterIP
			port := uint16(testSvc.Spec.Ports[0].Port)
			if bt.testOpts.ipv6 {
				natK = nat.NewNATKeyV6(net.ParseIP(ip), port, bt.numericProto)
				family = 6
			} else {
				natK = nat.NewNATKey(net.ParseIP(ip), port, bt.numericProto)
				family = 4
			}

			Eventually(func() bool {
				natmaps, _, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])
				if _, ok := natmaps[natK]; !ok {
					return false
				}
				return true
			}, "5s").Should(BeTrue(), "service NAT key didn't show up")

			By("starting tcpdump")
			tcpdump := bt.w[0][0].AttachTCPDump()
			tcpdump.SetLogEnabled(true)

			var pattern string
			if bt.testOpts.ipv6 {
				pattern = fmt.Sprintf(`IP6 %s.\d+ > %s\.80`, bt.w[0][0].IP, testSvc.Spec.ClusterIP)
			} else {
				pattern = fmt.Sprintf(`IP %s.\d+ > %s\.80`, bt.w[0][0].IP, testSvc.Spec.ClusterIP)
			}
			tcpdump.AddMatcher("no-backend", regexp.MustCompile(pattern))
			tcpdump.Start(bt.infra)

			By("testing connectivity")

			bt.cc.Expect(None, bt.w[0][0], TargetIP(testSvc.Spec.ClusterIP), ExpectWithPorts(80))
			bt.cc.CheckConnectivity()

			// If connect never succeeded, no packets were sent and
			// therefore we must see none.
			Expect(tcpdump.MatchCount("no-backend")).To(Equal(0))
		})
	}

	spoofGate := bt.variants().proto("tcp").ct(false).dsr(false).v4().
		because("no service involved, so CTLB and DSR add nothing; the spoof routing is IPv4 only")
	if spoofGate.matches() {
		spoofSetup := func() {
			By("Disabling dev RPF")
			setRPF(bt.tc.Felixes, bt.testOpts.tunnel, 0, 0)
			// Make sure the workload is up and has configured its routes.
			By("Having basic connectivity")
			bt.cc.Expect(Some, bt.w[0][0], bt.w[1][0])
			bt.cc.CheckConnectivity()

			// Add a second interface to the workload, this will allow us to adjust the routes
			// inside the workload to move connections from one interface to the other.
			By("Having basic connectivity after setting up the spoof interface")
			bt.w[0][0].AddSpoofInterface()
			// Check that the route manipulation succeeded.
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()
		}

		// Basic single-shot connectivity checks to check that the test infra
		// is basically doing what we want.  I.e. if felix and the workload disagree on
		// interface then new connections get dropped.
		It("should not be able to spoof new TCP connections", func() {
			spoofSetup()

			// Switch routes to use the spoofed interface, should fail.
			By("Workload using spoof0, felix expecting eth0, should fail")
			bt.w[0][0].UseSpoofInterface(true)
			bt.cc.Expect(None, bt.w[0][0], bt.w[1][0])
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()

			By("Workload using spoof0, felix expecting spoof0, should succeed")
			bt.w[0][0].RemoveFromInfra(bt.infra)
			bt.w[0][0].ConfigureInInfraAsSpoofInterface(bt.infra)
			bt.cc.Expect(Some, bt.w[0][0], bt.w[1][0])
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()

			By("Both back to eth0, should succeed")
			bt.w[0][0].RemoveSpoofWEPFromInfra(bt.infra)
			bt.w[0][0].ConfigureInInfra(bt.infra)
			bt.w[0][0].UseSpoofInterface(false)
			bt.cc.Expect(Some, bt.w[0][0], bt.w[1][0])
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()
		})

		// Keep a connection up and move it from one interface to the other using the pod's
		// routes.  To the host this looks like one workload is spoofing the other.
		It("should not be able to spoof existing TCP connections", func() {
			spoofSetup()

			By("Starting permanent connection")
			pc := bt.w[0][0].StartPersistentConnection(bt.w[1][0].IP, 8055, workload.PersistentConnectionOpts{
				MonitorConnectivity: true,
				Timeout:             60 * time.Second,
			})

			expectPongs := func() {
				EventuallyWithOffset(1, pc.SinceLastPong, "5s").Should(
					BeNumerically("<", time.Second),
					"Expected to see pong responses on the connection but didn't receive any")
				log.Info("Pongs received within last 1s")
			}
			expectNoPongs := func() {
				EventuallyWithOffset(1, pc.SinceLastPong, "5s").Should(
					BeNumerically(">", time.Second),
					"Expected to see pong responses stop but continued to receive them")
				log.Info("No pongs received for >1s")
			}

			// Simulate a second WEP for the spoof interface.
			bt.w[0][0].ConfigureOtherWEPInInfraAsSpoofInterface(bt.infra)

			// Should get some pongs to start with...
			By("Should get pongs to start with")
			expectPongs()

			// Switch the route, should start dropping packets.
			bt.w[0][0].UseSpoofInterface(true)
			By("Should no longer get pongs when using the spoof interface")
			expectNoPongs()

			// Switch the route back, should work.
			bt.w[0][0].UseSpoofInterface(false)
			By("Should get pongs again after switching back")
			expectPongs()

			// Switch the route, should start dropping packets.
			bt.w[0][0].UseSpoofInterface(true)
			By("Should no longer get pongs when using the spoof interface")
			expectNoPongs()

			// Switch back to eth0 and stop the persistent connection
			// cleanly before the WEP move.  RemoveFromInfra triggers
			// WorkloadRemoveScannerTCP which marks the CT entry with
			// FlagSendRST, causing BPF to RST the connection and the
			// test-connection tool to exit with Fatal.
			bt.w[0][0].UseSpoofInterface(false)
			expectPongs()
			pc.Stop()

			// Move WEP to spoof interface.  This simulates a pod being
			// removed and a new pod being created on the spoof interface.
			// Verify that new connections work on the new interface.
			bt.w[0][0].UseSpoofInterface(true)
			bt.w[0][0].RemoveFromInfra(bt.infra)
			bt.w[0][0].RemoveSpoofWEPFromInfra(bt.infra)
			bt.w[0][0].ConfigureInInfraAsSpoofInterface(bt.infra)
			By("Should have connectivity via new connections after WEP move to spoof iface")
			bt.cc.Expect(Some, bt.w[0][0], bt.w[1][0])
			bt.cc.CheckConnectivity()
			bt.cc.ResetExpectations()
		})
	}
}

func bpfRPFStrictTests(bt *bpfTestContext) {
	Context("With BPFEnforceRPF=Strict", func() {
		BeforeEach(func() {
			bt.options.ExtraEnvVars["FELIX_BPFEnforceRPF"] = "Strict"
			bt.setupCluster(2)
		})

		if bt.variants().proto("udp").ct(false).dsr(false).because("no service, so CTLB and DSR add nothing").matches() {
			It("should not be able to spoof UDP", func() {
				if !bt.testOpts.ipv6 {
					By("Disabling dev RPF")
					setRPF(bt.tc.Felixes, bt.testOpts.tunnel, 0, 0)
					bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv4.conf."+bt.w[1][0].InterfaceName+".rp_filter=0")
					bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv4.conf."+bt.w[1][1].InterfaceName+".rp_filter=0")
				}

				By("allowing any traffic", func() {
					pol := api.NewGlobalNetworkPolicy()
					pol.Name = "allow-all"
					pol.Spec.Ingress = []api.Rule{{Action: api.Allow}}
					pol.Spec.Egress = []api.Rule{{Action: api.Allow}}
					pol.Spec.Selector = "all()"

					pol = bt.createPolicy(pol)

					bt.cc.ExpectSome(bt.w[1][0], bt.w[0][0])
					bt.cc.ExpectSome(bt.w[1][1], bt.w[0][0])
					bt.cc.CheckConnectivity()
				})

				By("testing that packet sent by another workload is dropped", func() {
					tcpdump := bt.w[0][0].AttachTCPDump()
					tcpdump.SetLogEnabled(true)
					ipVer := "IP"
					if bt.testOpts.ipv6 {
						ipVer = "IP6"
					}

					matcher := fmt.Sprintf("%s %s\\.30444 > %s\\.30444: UDP", ipVer, bt.w[1][0].IP, bt.w[0][0].IP)
					tcpdump.AddMatcher("UDP-30444", regexp.MustCompile(matcher))
					tcpdump.Start(bt.infra, bt.testOpts.protocol, "port", "30444", "or", "port", "30445")

					// send a packet from the correct workload to create a conntrack entry
					_, err := bt.w[1][0].RunCmd("pktgen", bt.w[1][0].IP, bt.w[0][0].IP, "udp",
						"--port-src", "30444", "--port-dst", "30444")
					Expect(err).NotTo(HaveOccurred())

					// We must eventually see the packet at the target
					Eventually(func() int { return tcpdump.MatchCount("UDP-30444") }).
						Should(BeNumerically("==", 1), matcher)

					// Send a spoofed packet from a different pod. Since we hit the
					// conntrack we would not do the WEP only RPF check.
					_, err = bt.w[1][1].RunCmd("pktgen", bt.w[1][0].IP, bt.w[0][0].IP, "udp",
						"--port-src", "30444", "--port-dst", "30444")
					Expect(err).NotTo(HaveOccurred())

					// Since the packet will get dropped, we would not see it at the dest.
					// So we send another good packet from the spoofing workload, that we
					// will see at the dest.
					matcher2 := fmt.Sprintf("%s %s\\.30445 > %s\\.30445: UDP", ipVer, bt.w[1][1].IP, bt.w[0][0].IP)
					tcpdump.AddMatcher("UDP-30445", regexp.MustCompile(matcher2))

					_, err = bt.w[1][1].RunCmd("pktgen", bt.w[1][1].IP, bt.w[0][0].IP, "udp",
						"--port-src", "30445", "--port-dst", "30445")
					Expect(err).NotTo(HaveOccurred())

					// Wait for the good packet from the bad workload
					Eventually(func() int { return tcpdump.MatchCount("UDP-30445") }).
						Should(BeNumerically("==", 1), matcher2)

					// Check that we have not seen the spoofed packet. If there was not
					// packet reordering, which in our setup is guaranteed not to happen,
					// we know that the spoofed packet was dropped.
					Expect(tcpdump.MatchCount("UDP-30444")).To(BeNumerically("==", 1), matcher)
				})

				var (
					eth20, eth30                           *workload.Workload
					eth20IP, eth30IP, ipVer                string
					eth20ExtIP, eth30ExtIP, fakeWorkloadIP string
					eth20Route, eth30Route, mask           string
					family                                 int
				)

				defer func() {
					if eth20 != nil {
						eth20.Stop()
					}
					if eth30 != nil {
						eth30.Stop()
					}
				}()

				// Now, set up a topology that mimics two host NICs by creating one workload per fake NIC.
				// We then move a route between the two NICs to pretend that there's a workload behind
				// one or other of them.
				//
				//      eth20 = workload used as a NIC
				//         - eth20 ------ movable fake workload 10.65.15.15
				//       192.168.20.1
				//       /
				//    10.0.0.20
				// Felix
				//    10.0.0.30
				//       \
				//       192.168.30.1
				//         - eth30 ------ movable fake workload 10.65.15.15
				//      eth30 = workload used as a NIC
				//

				By("setting up node's fake external ifaces", func() {
					// We name the ifaces ethXY since such ifaces are
					// treated by felix as external to the node
					//
					// Using a test-workload creates the namespaces and the
					// interfaces to emulate the host NICs

					if bt.testOpts.ipv6 {
						eth20IP = "fd00::2001"
						eth30IP = "fd00::3001"
						eth20ExtIP = "1000::0020"
						eth30ExtIP = "1000::0030"
						eth20Route = "fd00::2000/120"
						eth30Route = "fd00::3000/120"
						mask = "128"
						ipVer = "IP6"
						fakeWorkloadIP = "dead:beef::15:15"
						family = 6
					} else {
						eth20IP = "192.168.20.1"
						eth30IP = "192.168.30.1"
						eth20ExtIP = "10.0.0.20"
						eth30ExtIP = "10.0.0.30"
						eth20Route = "192.168.20.0/24"
						eth30Route = "192.168.30.0/24"
						mask = "32"
						ipVer = "IP"
						fakeWorkloadIP = "10.65.15.15"
						family = 4
					}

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
						// Add a route to the test workload to the fake external
						// client emulated by the test-workload
						_, err = eth20.RunCmd("ip", "-6", "route", "add", bt.w[1][1].IP+"/"+mask, "via", eth20ExtIP)
						Expect(err).NotTo(HaveOccurred())
					} else {
						bt.tc.Felixes[1].Exec("ip", "route", "add", eth20Route, "dev", "eth20")
						bt.tc.Felixes[1].Exec("ip", "addr", "add", eth20ExtIP+"/"+mask, "dev", "eth20")
						_, err = eth20.RunCmd("ip", "route", "add", eth20ExtIP+"/"+mask, "dev", "eth0")
						Expect(err).NotTo(HaveOccurred())
						// Add a route to the test workload to the fake external
						// client emulated by the test-workload
						_, err = eth20.RunCmd("ip", "route", "add", bt.w[1][1].IP+"/"+mask, "via", eth20ExtIP)
						Expect(err).NotTo(HaveOccurred())
					}

					eth30 = &workload.Workload{
						Name:          "eth30",
						C:             bt.tc.Felixes[1].Container,
						IP:            eth30IP,
						Ports:         "57005", // 0xdead
						Protocol:      bt.testOpts.protocol,
						InterfaceName: "eth30",
						MTU:           1500, // Need to match host MTU or felix will restart.
					}
					err = eth30.Start(bt.infra)
					Expect(err).NotTo(HaveOccurred())

					// assign address to eth30 and add route to the .30 network
					if bt.testOpts.ipv6 {
						bt.tc.Felixes[1].Exec("ip", "-6", "route", "add", eth30Route, "dev", "eth30")
						bt.tc.Felixes[1].Exec("ip", "-6", "addr", "add", eth30ExtIP+"/"+mask, "dev", "eth30")
						_, err = eth30.RunCmd("ip", "-6", "route", "add", eth30ExtIP+"/"+mask, "dev", "eth0")
						Expect(err).NotTo(HaveOccurred())
						// Add a route to the test workload to the fake external
						// client emulated by the test-workload
						_, err = eth30.RunCmd("ip", "-6", "route", "add", bt.w[1][1].IP+"/"+mask, "via", eth30ExtIP)
						Expect(err).NotTo(HaveOccurred())
					} else {
						bt.tc.Felixes[1].Exec("ip", "route", "add", eth30Route, "dev", "eth30")
						bt.tc.Felixes[1].Exec("ip", "addr", "add", eth30ExtIP+"/"+mask, "dev", "eth30")
						_, err = eth30.RunCmd("ip", "route", "add", eth30ExtIP+"/"+mask, "dev", "eth0")
						Expect(err).NotTo(HaveOccurred())
						// Add a route to the test workload to the fake external
						// client emulated by the test-workload
						_, err = eth30.RunCmd("ip", "route", "add", bt.w[1][1].IP+"/"+mask, "via", eth30ExtIP)
						Expect(err).NotTo(HaveOccurred())
					}

					// Make sure Felix adds a BPF program before we run the test, otherwise the conntrack
					// may be crated in the reverse direction.  Since we're pretending to be a host interface
					// Felix doesn't block traffic by default.
					Eventually(bt.tc.Felixes[1].NumTCBPFProgsFn("eth20"), "30s", "200ms").Should(Equal(2))
					Eventually(bt.tc.Felixes[1].NumTCBPFProgsFn("eth30"), "30s", "200ms").Should(Equal(2))

					// Make sure that networking with the .20 and .30 networks works
					bt.cc.ResetExpectations()
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(eth20.IP), 0xdead)
					bt.cc.ExpectSome(bt.w[1][1], TargetIP(eth30.IP), 0xdead)
					bt.cc.CheckConnectivity()
				})

				By("testing that external traffic updates the RPF check if routing changes", func() {
					// set the route to the fake workload to .20 network
					if bt.testOpts.ipv6 {
						bt.tc.Felixes[1].Exec("ip", "-6", "route", "add", fakeWorkloadIP+"/"+mask, "dev", "eth20")
					} else {
						bt.tc.Felixes[1].Exec("ip", "route", "add", fakeWorkloadIP+"/"+mask, "dev", "eth20")
					}

					tcpdump := bt.w[1][1].AttachTCPDump()
					tcpdump.SetLogEnabled(true)
					matcher := fmt.Sprintf("%s %s\\.30446 > %s\\.30446: UDP", ipVer, fakeWorkloadIP, bt.w[1][1].IP)
					tcpdump.AddMatcher("UDP-30446", regexp.MustCompile(matcher))
					tcpdump.Start(bt.infra)

					_, err := eth20.RunCmd("pktgen", fakeWorkloadIP, bt.w[1][1].IP, "udp",
						"--port-src", "30446", "--port-dst", "30446")
					Expect(err).NotTo(HaveOccurred())

					// Expect to receive the packet from the .20 as the routing is correct
					Eventually(func() int { return tcpdump.MatchCount("UDP-30446") }).
						Should(BeNumerically("==", 1), matcher)

					ctBefore := dumpCTMapsAny(family, bt.tc.Felixes[1])

					var k conntrack.KeyInterface
					if bt.testOpts.ipv6 {
						k = conntrack.NewKeyV6(17, net.ParseIP(bt.w[1][1].IP).To16(), 30446,
							net.ParseIP(fakeWorkloadIP).To16(), 30446)
					} else {
						k = conntrack.NewKey(17, net.ParseIP(bt.w[1][1].IP).To4(), 30446,
							net.ParseIP(fakeWorkloadIP).To4(), 30446)
					}
					Expect(ctBefore).To(HaveKey(k))

					// XXX Since the same code is used to do the drop of spoofed
					// packet between pods, we do not repeat it here as it is not 100%
					// bulletproof.
					//
					// We should perhaps compare the iptables counter and see if the
					// packet was dropped by the RPF check.

					// Change the routing to be from the .30
					if bt.testOpts.ipv6 {
						bt.tc.Felixes[1].Exec("ip", "-6", "route", "del", fakeWorkloadIP+"/"+mask, "dev", "eth20")
						bt.tc.Felixes[1].Exec("ip", "-6", "route", "add", fakeWorkloadIP+"/"+mask, "dev", "eth30")
					} else {
						bt.tc.Felixes[1].Exec("ip", "route", "del", fakeWorkloadIP+"/"+mask, "dev", "eth20")
						bt.tc.Felixes[1].Exec("ip", "route", "add", fakeWorkloadIP+"/"+mask, "dev", "eth30")
					}

					_, err = eth30.RunCmd("pktgen", fakeWorkloadIP, bt.w[1][1].IP, "udp",
						"--port-src", "30446", "--port-dst", "30446")
					Expect(err).NotTo(HaveOccurred())

					// Expect the packet from the .30 to make it through as RPF will
					// allow it and we will update the expected interface
					Eventually(func() int { return tcpdump.MatchCount("UDP-30446") }).
						Should(BeNumerically("==", 2), matcher)

					ctAfter := dumpCTMapsAny(family, bt.tc.Felixes[1])
					Expect(ctAfter).To(HaveKey(k))

					// Ifindex must have changed
					// B2A because of IPA > IPB - deterministic
					Expect(ctBefore[k].Data().B2A.Ifindex).NotTo(BeNumerically("==", 0),
						"Expected 'before' conntrack B2A ifindex to be set")
					Expect(ctAfter[k].Data().B2A.Ifindex).NotTo(BeNumerically("==", 0),
						"Expected 'after' conntrack B2A ifindex to be set")
					Expect(ctBefore[k].Data().B2A.Ifindex).
						NotTo(BeNumerically("==", ctAfter[k].Data().B2A.Ifindex))
				})
			})
		}
	})
}

const expectedRouteDump = `10.65.0.0/16: remote in-pool nat-out
10.65.0.2/32: local workload in-pool nat-out idx -
10.65.0.3/32: local workload in-pool nat-out idx -
10.65.1.0/26: remote workload in-pool nat-out nh FELIX_1
111.222.0.1/32: local host
111.222.1.1/32: remote host
FELIX_0/32: local host idx -
FELIX_1/32: remote host`

const expectedRouteDumpV6 = `111:222::1/128: local host
111:222::1:1/128: remote host
FELIX_0/128: local host idx -
FELIX_1/128: remote host
dead:beef::/64: remote in-pool nat-out
dead:beef::1:0/122: remote workload in-pool nat-out nh FELIX_1
dead:beef::2/128: local workload in-pool nat-out idx -
dead:beef::3/128: local workload in-pool nat-out idx -`

const expectedRouteDumpV6DSR = `111:222::1/128: local host
111:222::1:1/128: remote host
FELIX_0/128: local host idx -
FELIX_1/128: remote host
beaf::/64: remote no-dsr
dead:beef::/64: remote in-pool nat-out
dead:beef::1:0/122: remote workload in-pool nat-out nh FELIX_1
dead:beef::2/128: local workload in-pool nat-out idx -
dead:beef::3/128: local workload in-pool nat-out idx -`

const expectedRouteDumpWithTunnelAddr = `10.65.0.0/16: remote in-pool nat-out
10.65.0.2/32: local workload in-pool nat-out idx -
10.65.0.3/32: local workload in-pool nat-out idx -
10.65.1.0/26: remote workload in-pool nat-out tunneled nh FELIX_1
111.222.0.1/32: local host
111.222.1.1/32: remote host
FELIX_0/32: local host idx -
FELIX_1/32: remote host
FELIX_1_TNL/32: remote host in-pool nat-out tunneled`

// expectedRouteDumpWithWireguardTunnelAddr includes a local tunnel route for the
// WireGuard interface IP. Unlike IPIP/VXLAN (where BPF handles encap directly and
// no device IP is needed), WireGuard relies on the kernel module and keeps its
// tunnel IP for SNAT conflict resolution via HOST_TUNNEL_IP.
const expectedRouteDumpWithWireguardTunnelAddr = `10.65.0.0/16: remote in-pool nat-out
10.65.0.2/32: local workload in-pool nat-out idx -
10.65.0.3/32: local workload in-pool nat-out idx -
10.65.1.0/26: remote workload in-pool nat-out tunneled nh FELIX_1
111.222.0.1/32: local host
111.222.1.1/32: remote host
FELIX_0/32: local host idx -
FELIX_0_TNL/32: local host
FELIX_1/32: remote host
FELIX_1_TNL/32: remote host in-pool nat-out tunneled`

const expectedRouteDumpDSR = `10.65.0.0/16: remote in-pool nat-out
10.65.0.2/32: local workload in-pool nat-out idx -
10.65.0.3/32: local workload in-pool nat-out idx -
10.65.1.0/26: remote workload in-pool nat-out nh FELIX_1
111.222.0.1/32: local host
111.222.1.1/32: remote host
245.245.0.0/16: remote no-dsr
FELIX_0/32: local host idx -
FELIX_1/32: remote host`

const expectedRouteDumpWithTunnelAddrDSR = `10.65.0.0/16: remote in-pool nat-out
10.65.0.2/32: local workload in-pool nat-out idx -
10.65.0.3/32: local workload in-pool nat-out idx -
10.65.1.0/26: remote workload in-pool nat-out tunneled nh FELIX_1
111.222.0.1/32: local host
111.222.1.1/32: remote host
245.245.0.0/16: remote no-dsr
FELIX_0/32: local host idx -
FELIX_1/32: remote host
FELIX_1_TNL/32: remote host in-pool nat-out tunneled`

const expectedRouteDumpWithWireguardTunnelAddrDSR = `10.65.0.0/16: remote in-pool nat-out
10.65.0.2/32: local workload in-pool nat-out idx -
10.65.0.3/32: local workload in-pool nat-out idx -
10.65.1.0/26: remote workload in-pool nat-out tunneled nh FELIX_1
111.222.0.1/32: local host
111.222.1.1/32: remote host
245.245.0.0/16: remote no-dsr
FELIX_0/32: local host idx -
FELIX_0_TNL/32: local host
FELIX_1/32: remote host
FELIX_1_TNL/32: remote host in-pool nat-out tunneled`
