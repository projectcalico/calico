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

package networking

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	//nolint:staticcheck // Ignore ST1001: should not use dot imports
	. "github.com/onsi/ginkgo/v2"
	//nolint:staticcheck // Ignore ST1001: should not use dot imports
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/capability"
	"github.com/projectcalico/calico/e2e/pkg/describe"
	"github.com/projectcalico/calico/e2e/pkg/utils"
	"github.com/projectcalico/calico/e2e/pkg/utils/conncheck"
	"github.com/projectcalico/calico/e2e/pkg/utils/images"
	"github.com/projectcalico/calico/e2e/pkg/utils/iperfcheck"
)

// Tests for Calico QoS bandwidth limiting. Verifies that ingress and egress
// bandwidth annotations produce the expected throughput limits on real traffic.
var _ = describe.CalicoDescribe(
	describe.WithTeam(describe.Core),
	describe.Covers(area.QoS),
	describe.RunsAnywhere(),
	"QoS Controls",
	func() {
		f := utils.NewDefaultFramework("calico-qos")

		// Verifies that Calico's QoS bandwidth annotations limit actual throughput.
		// An iperf3 server and client are deployed on separate nodes. We first measure
		// baseline (unlimited) throughput, then apply ingress and egress bandwidth
		// limits via pod annotations and verify the actual throughput matches the
		// configured limits within a tolerance.
		It("should limit bandwidth with QoS annotations", func() {
			By("Getting cluster node names")
			nodesInfo := utils.AwaitReadySchedulableNodesInfo(f, 2, true)
			nodeNames := nodesInfo.GetNames()
			serverNode := nodeNames[0]
			clientNode := nodeNames[1]

			tester := iperfcheck.NewIperfTester(f)
			defer tester.Stop()

			server := iperfcheck.NewPeer("iperf-server", f.Namespace, iperfcheck.WithNodeName(serverNode))
			client := iperfcheck.NewPeer("iperf-client", f.Namespace, iperfcheck.WithNodeName(clientNode))
			tester.AddPeer(server)
			tester.AddPeer(client)

			// Deploy server and client pods on separate nodes.
			By("Deploying iperf3 server and client pods")
			tester.Deploy()

			// Measure baseline throughput without any QoS limit.
			By("Running iperf3 to measure baseline throughput")
			baseline, err := tester.MeasureBandwidth(client, server, iperfcheck.WithRetries(5, 5*time.Second))
			Expect(err).NotTo(HaveOccurred(), "failed to measure baseline throughput")
			logrus.Infof("Baseline throughput (bps): %.0f", baseline.AverageRate)

			// The baseline should be much higher than the 10Mbit limit we'll configure.
			Expect(baseline.AverageRate).To(BeNumerically(">=", 10_000_000.0*5), "baseline throughput too low to meaningfully test bandwidth limiting")

			// Replace the client with a pod annotated for 10Mbit ingress bandwidth.
			By("Replacing iperf3 client with 10Mbit ingress bandwidth limit")
			tester.RemovePeer("iperf-client")
			client = iperfcheck.NewPeer("iperf-client", f.Namespace,
				iperfcheck.WithNodeName(clientNode),
				iperfcheck.WithPeerCustomizer(func(pod *corev1.Pod) {
					pod.Annotations = map[string]string{
						"qos.projectcalico.org/ingressBandwidth": "10M",
					}
				}))
			tester.AddPeer(client)
			tester.Deploy()

			// Measure ingress-limited throughput. Use -R (reverse) so the server sends
			// data to the client, testing the client's ingress limit.
			By("Running iperf3 to measure ingress-limited throughput")
			ingressResult := measureWithRateRetry(tester, client, server, 10_000_000.0*2.0,
				iperfcheck.WithReverse(), iperfcheck.WithRetries(5, 5*time.Second))
			logrus.Infof("Ingress-limited throughput (bps): %.0f", ingressResult.AverageRate)

			// Expect the limited rate to be within 50% of the desired 10Mbit rate.
			// We use a wide tolerance because kind environments can be noisy.
			Expect(ingressResult.AverageRate).To(BeNumerically(">=", 10_000_000.0*0.5), "ingress-limited rate too far below target")
			Expect(ingressResult.AverageRate).To(BeNumerically("<=", 10_000_000.0*2.0), "ingress-limited rate too far above target")

			// Replace the client with a pod annotated for 10Mbit egress bandwidth.
			By("Replacing iperf3 client with 10Mbit egress bandwidth limit")
			tester.RemovePeer("iperf-client")
			client = iperfcheck.NewPeer("iperf-client", f.Namespace,
				iperfcheck.WithNodeName(clientNode),
				iperfcheck.WithPeerCustomizer(func(pod *corev1.Pod) {
					pod.Annotations = map[string]string{
						"qos.projectcalico.org/egressBandwidth": "10M",
					}
				}))
			tester.AddPeer(client)
			tester.Deploy()

			// Measure egress-limited throughput. Normal mode (client sends to server)
			// tests the client's egress limit.
			By("Running iperf3 to measure egress-limited throughput")
			egressResult := measureWithRateRetry(tester, client, server, 10_000_000.0*2.0,
				iperfcheck.WithRetries(5, 5*time.Second))
			logrus.Infof("Egress-limited throughput (bps): %.0f", egressResult.AverageRate)

			Expect(egressResult.AverageRate).To(BeNumerically(">=", 10_000_000.0*0.5), "egress-limited rate too far below target")
			Expect(egressResult.AverageRate).To(BeNumerically("<=", 10_000_000.0*2.0), "egress-limited rate too far above target")

			// Replace the client with a pod annotated for both 10Mbit ingress AND egress bandwidth.
			By("Replacing iperf3 client with both ingress and egress bandwidth limits")
			tester.RemovePeer("iperf-client")
			client = iperfcheck.NewPeer("iperf-client", f.Namespace,
				iperfcheck.WithNodeName(clientNode),
				iperfcheck.WithPeerCustomizer(func(pod *corev1.Pod) {
					pod.Annotations = map[string]string{
						"qos.projectcalico.org/ingressBandwidth": "10M",
						"qos.projectcalico.org/egressBandwidth":  "10M",
					}
				}))
			tester.AddPeer(client)
			tester.Deploy()

			By("Running iperf3 to measure ingress throughput with both limits applied")
			bothIngressResult := measureWithRateRetry(tester, client, server, 10_000_000.0*2.0,
				iperfcheck.WithReverse(),
				iperfcheck.WithRetries(5, 5*time.Second),
			)
			logrus.Infof("Both-limited ingress throughput (bps): %.0f", bothIngressResult.AverageRate)
			Expect(bothIngressResult.AverageRate).To(BeNumerically(">=", 10_000_000.0*0.5), "combined ingress rate too far below target")
			Expect(bothIngressResult.AverageRate).To(BeNumerically("<=", 10_000_000.0*2.0), "combined ingress rate too far above target")

			By("Running iperf3 to measure egress throughput with both limits applied")
			bothEgressResult := measureWithRateRetry(tester, client, server, 10_000_000.0*2.0,
				iperfcheck.WithRetries(5, 5*time.Second))
			logrus.Infof("Both-limited egress throughput (bps): %.0f", bothEgressResult.AverageRate)
			Expect(bothEgressResult.AverageRate).To(BeNumerically(">=", 10_000_000.0*0.5), "combined egress rate too far below target")
			Expect(bothEgressResult.AverageRate).To(BeNumerically("<=", 10_000_000.0*2.0), "combined egress rate too far above target")
		})

		// Verifies that Calico's QoS packet rate annotations limit actual throughput.
		It("should limit packet rate with QoS annotations", func() {
			const (
				// The packet rate the annotations below impose.
				packetRateLimit = 100
				// The datagram payload size iperf3 sends.  The baseline gate
				// below reads iperf3's packet counters directly and so needs no
				// conversion, but the throttled measurements are compared as bit
				// rates; this is what turns the packet rate limit into one.
				packetLengthBytes = 1000
				// How far above the limit the unthrottled baseline has to reach
				// for a throttled measurement to be distinguishable from it.
				baselineHeadroom = 10
			)

			By("Getting cluster node names")
			nodesInfo := utils.AwaitReadySchedulableNodesInfo(f, 2, true)
			nodeNames := nodesInfo.GetNames()
			serverNode := nodeNames[0]
			clientNode := nodeNames[1]

			tester := iperfcheck.NewIperfTester(f)
			defer tester.Stop()

			server := iperfcheck.NewPeer("iperf-server", f.Namespace, iperfcheck.WithNodeName(serverNode))
			clientPeer := iperfcheck.NewPeer("iperf-client", f.Namespace, iperfcheck.WithNodeName(clientNode))
			tester.AddPeer(server)
			tester.AddPeer(clientPeer)

			By("Deploying iperf3 server and client pods")
			tester.Deploy()

			// The baseline and the throttled measurements have to offer the same
			// traffic to be comparable, so they share one set of options.
			udpOpts := []iperfcheck.MeasureOption{
				iperfcheck.WithUDP(),
				iperfcheck.WithPacketLength(packetLengthBytes),
				iperfcheck.WithTargetBandwidth("100M"),
				iperfcheck.WithRetries(5, 5*time.Second),
			}

			// Measure the unthrottled packet rate, so the throttled measurements
			// below have something to be meaningfully lower than.
			By("Running iperf3 to measure the baseline UDP packet rate")
			baseline, err := tester.MeasureBandwidth(clientPeer, server, udpOpts...)
			Expect(err).NotTo(HaveOccurred(), "failed to measure baseline UDP throughput")
			logrus.Infof("Baseline UDP packet rate (pps): %.0f, loss: %.1f%%",
				baseline.DeliveredPacketsPerSecond, baseline.LostPercent)

			// Gate on what this test actually needs -- headroom over the limit --
			// rather than on an absolute throughput figure.  iperf3 UDP does not
			// back off, so a node that cannot absorb the offered load simply drops
			// datagrams; judging the environment on delivered bits then fails runs
			// that had ample headroom to exercise the QoS limit.
			minBaseline := float64(packetRateLimit * baselineHeadroom)
			Expect(baseline.DeliveredPacketsPerSecond).To(BeNumerically(">=", minBaseline),
				"baseline packet rate leaves too little headroom over the %d pps limit under test (%.1f%% of the offered datagrams were lost)",
				packetRateLimit, baseline.LostPercent)

			// --- Ingress packet rate limit ---
			By("Replacing server with ingressPacketRate=100 annotation")
			tester.RemovePeer("iperf-server")
			server = iperfcheck.NewPeer("iperf-server", f.Namespace,
				iperfcheck.WithNodeName(serverNode),
				iperfcheck.WithPeerCustomizer(func(pod *corev1.Pod) {
					pod.Annotations = map[string]string{
						"qos.projectcalico.org/ingressPacketRate": strconv.Itoa(packetRateLimit),
					}
				}))
			tester.AddPeer(server)
			tester.Deploy()

			// 1000 bytes * 8 bits * 100 pps = 800kbps; allow 20% margin -> 960kbps
			maxRate := float64(packetLengthBytes) * 8 * packetRateLimit * 1.2

			By("Running iperf3 to measure ingress-packet-rate-limited throughput")
			ingressResult := measureWithRateRetry(tester, clientPeer, server, maxRate, udpOpts...)
			logrus.Infof("Ingress packet-rate-limited throughput (bps): %.0f, delivered %.0f pps",
				ingressResult.AverageRate, ingressResult.DeliveredPacketsPerSecond)
			Expect(ingressResult.AverageRate).To(BeNumerically("<=", maxRate),
				"ingress packet rate limit not effective: delivered %.0f pps against a %d pps limit",
				ingressResult.DeliveredPacketsPerSecond, packetRateLimit)

			// --- Egress packet rate limit ---
			By("Removing rate-limited server, re-deploying plain server")
			tester.RemovePeer("iperf-server")
			server = iperfcheck.NewPeer("iperf-server", f.Namespace, iperfcheck.WithNodeName(serverNode))
			tester.AddPeer(server)

			By("Replacing client with egressPacketRate=100 annotation")
			tester.RemovePeer("iperf-client")
			clientPeer = iperfcheck.NewPeer("iperf-client", f.Namespace,
				iperfcheck.WithNodeName(clientNode),
				iperfcheck.WithPeerCustomizer(func(pod *corev1.Pod) {
					pod.Annotations = map[string]string{
						"qos.projectcalico.org/egressPacketRate": strconv.Itoa(packetRateLimit),
					}
				}))
			tester.AddPeer(clientPeer)
			tester.Deploy()

			By("Running iperf3 to measure egress-packet-rate-limited throughput")
			egressResult := measureWithRateRetry(tester, clientPeer, server, maxRate, udpOpts...)
			logrus.Infof("Egress packet-rate-limited throughput (bps): %.0f, delivered %.0f pps",
				egressResult.AverageRate, egressResult.DeliveredPacketsPerSecond)
			Expect(egressResult.AverageRate).To(BeNumerically("<=", maxRate),
				"egress packet rate limit not effective: delivered %.0f pps against a %d pps limit",
				egressResult.DeliveredPacketsPerSecond, packetRateLimit)
		})

		// Verifies that the qos.projectcalico.org/ingressMaxConnections annotation
		// caps concurrent TCP connections to a workload, and that closing one frees
		// a slot. Egress uses the same counter and is covered by the FV suite.
		It("should limit concurrent connections with QoS annotations", describe.Requires(capability.ConnectionLimits), func() {
			const (
				connLimitPort = 8080
				maxConns      = 3
			)

			By("Getting cluster node names")
			nodesInfo := utils.AwaitReadySchedulableNodesInfo(f, 2, true)
			nodeNames := nodesInfo.GetNames()
			serverNode := nodeNames[0]
			clientNode := nodeNames[1]

			checker := conncheck.NewConnectionTester(f)
			defer checker.Stop()

			// socat rather than netcat: netshoot's OpenBSD `nc -k` accepts
			// connections sequentially, and this test needs several held at once.
			listenAddr := fmt.Sprintf("TCP-LISTEN:%d,fork,reuseaddr", connLimitPort)
			server := conncheck.NewServer("qos-connlimit-server", f.Namespace,
				conncheck.WithPorts(connLimitPort),
				conncheck.WithAutoCreateService(false),
				conncheck.WithServerPodCustomizer(conncheck.WithNodeName(serverNode)),
				conncheck.WithServerPodCustomizer(func(pod *corev1.Pod) {
					if pod.Annotations == nil {
						pod.Annotations = map[string]string{}
					}
					pod.Annotations["qos.projectcalico.org/ingressMaxConnections"] = strconv.Itoa(maxConns)
					ctr := &pod.Spec.Containers[0]
					ctr.Image = images.Netshoot
					ctr.Command = []string{"socat"}
					ctr.Args = []string{listenAddr, "EXEC:sleep 3600"}
					ctr.ReadinessProbe = nil
				}),
			)

			client := conncheck.NewClient("qos-connlimit-client", f.Namespace,
				conncheck.WithClientCustomizer(conncheck.WithNodeName(clientNode)),
				conncheck.WithClientCustomizer(func(pod *corev1.Pod) {
					pod.Spec.Containers[0].Image = images.Netshoot
				}),
			)

			checker.AddServer(server)
			checker.AddClient(client)

			By("Deploying the connlimit server and client pods")
			checker.Deploy()

			serverIP := server.Pod().Status.PodIP
			Expect(serverIP).NotTo(BeEmpty(), "server pod has no IP after becoming ready")

			probeTarget := conncheck.NewTCPConnectTarget(serverIP, connLimitPort)

			// No standalone reachability probe: its slot lingers until both
			// ends FIN, so the holders below would race it.

			// Each holder bridges to a sleep so neither end closes the socket; it
			// stays ESTABLISHED, occupying a slot until stop() is called.
			By(fmt.Sprintf("Holding %d concurrent connections open", maxConns))
			connectAddr := "TCP:" + net.JoinHostPort(serverIP, strconv.Itoa(connLimitPort))
			var holders []func() error
			defer func() {
				for _, stop := range holders {
					_ = stop()
				}
			}()
			for i := range maxConns {
				stop, err := client.ExecStream(
					context.Background(),
					[]string{"socat", connectAddr, "EXEC:sleep 3600"},
					io.Discard,
				)
				Expect(err).NotTo(HaveOccurred(), "failed to start held connection %d", i)
				holders = append(holders, stop)
			}

			// ExecStream returns when the stream is up, not when socat has
			// connected.
			By("Waiting for the held connections to establish")
			Eventually(func() (int, error) {
				return countEstablished(client, serverIP, connLimitPort)
			}, 30*time.Second, time.Second).Should(Equal(maxConns),
				"the held connections did not all reach ESTABLISHED")

			By("Verifying the (N+1)th connection is refused")
			checker.ResetExpectations()
			checker.ExpectFailure(client, probeTarget)
			checker.Execute()

			By("Freeing one connection and verifying a new one is admitted")
			Expect(holders[len(holders)-1]()).To(Succeed(), "failed to stop a held connection")
			holders = holders[:len(holders)-1]
			checker.ResetExpectations()
			checker.ExpectSuccess(client, probeTarget)
			checker.Execute()
		})
	})

// countEstablished reports how many ESTABLISHED TCP connections the client pod
// holds to ip:port.
func countEstablished(client conncheck.Client, ip string, port int) (int, error) {
	out, err := client.Exec(context.Background(),
		fmt.Sprintf("ss -Htn state established dst %s | wc -l", net.JoinHostPort(ip, strconv.Itoa(port))))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(out))
}

// measureWithRateRetry runs a bandwidth measurement and retries once if the
// measured rate exceeds maxRate. This handles two startup conditions on a
// freshly created pod:
//   - the race where iperf3 starts before Felix has finished programming the
//     QoS rules, and
//   - the token-bucket warm-up burst: bandwidth limits use a TBF qdisc whose
//     bucket starts full (the default burst is 4Gi bits / 512MiB), so the first
//     measurement transmits hundreds of MB at line rate before throttling
//     engages, inflating the average. The retry re-measures on the same pod
//     (no redeploy), so the drained bucket yields a steady-state rate.
func measureWithRateRetry(
	tester *iperfcheck.IperfTester,
	client, server *iperfcheck.Peer,
	maxRate float64,
	opts ...iperfcheck.MeasureOption,
) *iperfcheck.Result {
	result, err := tester.MeasureBandwidth(client, server, opts...)
	Expect(err).NotTo(HaveOccurred(), "failed to measure rate from %s to %s", client.Name(), server.Name())
	if result.AverageRate <= maxRate {
		return result
	}
	logrus.Infof("Rate %.0f bps from %s to %s exceeds limit %.0f bps, retrying once (QoS rules may not be programmed yet, or the token-bucket warm-up burst may not have drained)",
		result.AverageRate, client.Name(), server.Name(), maxRate)
	time.Sleep(5 * time.Second)
	result, err = tester.MeasureBandwidth(client, server, opts...)
	Expect(err).NotTo(HaveOccurred(), "failed to measure rate from %s to %s on retry", client.Name(), server.Name())
	return result
}
