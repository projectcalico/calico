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

package fv_test

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/format"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/bpf/qos"
	linuxqos "github.com/projectcalico/calico/felix/dataplane/linux/qos"
	"github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/utils"
	"github.com/projectcalico/calico/felix/fv/workload"
	"github.com/projectcalico/calico/felix/iptables"
	"github.com/projectcalico/calico/felix/nftables/nftrender"
	"github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	client "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

func init() {
	// Stop Gomega from chopping off diffs in logs.
	format.MaxLength = 0
}

type iperfReport struct {
	Start struct {
		Connected []struct {
			Socket     int    `json:"socket"`
			LocalHost  string `json:"local_host"`
			LocalPort  int    `json:"local_port"`
			RemoteHost string `json:"remote_host"`
			RemotePort int    `json:"remote_port"`
		} `json:"connected"`
		Version    string `json:"version"`
		SystemInfo string `json:"system_info"`
		Timestamp  struct {
			Time     string `json:"time"`
			Timesecs int    `json:"timesecs"`
		} `json:"timestamp"`
		ConnectingTo struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"connecting_to"`
		Cookie        string `json:"cookie"`
		TCPMssDefault int    `json:"tcp_mss_default"`
		SockBufsize   int    `json:"sock_bufsize"`
		SndbufActual  int    `json:"sndbuf_actual"`
		RcvbufActual  int    `json:"rcvbuf_actual"`
		TestStart     struct {
			Protocol   string `json:"protocol"`
			NumStreams int    `json:"num_streams"`
			Blksize    int    `json:"blksize"`
			Omit       int    `json:"omit"`
			Duration   int    `json:"duration"`
			Bytes      int    `json:"bytes"`
			Blocks     int    `json:"blocks"`
			Reverse    int    `json:"reverse"`
			Tos        int    `json:"tos"`
		} `json:"test_start"`
	} `json:"start"`
	Intervals []struct {
		Streams []struct {
			Socket        int     `json:"socket"`
			Start         float64 `json:"start"`
			End           float64 `json:"end"`
			Seconds       float64 `json:"seconds"`
			Bytes         int     `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			Retransmits   int     `json:"retransmits"`
			SndCwnd       int     `json:"snd_cwnd"`
			Rtt           int     `json:"rtt"`
			Rttvar        int     `json:"rttvar"`
			Pmtu          int     `json:"pmtu"`
			Omitted       bool    `json:"omitted"`
			Sender        bool    `json:"sender"`
		} `json:"streams"`
		Sum struct {
			Start         float64 `json:"start"`
			End           float64 `json:"end"`
			Seconds       float64 `json:"seconds"`
			Bytes         int     `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			Retransmits   int     `json:"retransmits"`
			Omitted       bool    `json:"omitted"`
			Sender        bool    `json:"sender"`
		} `json:"sum"`
	} `json:"intervals"`
	End struct {
		Streams []struct {
			Sender struct {
				Socket        int     `json:"socket"`
				Start         float64 `json:"start"`
				End           float64 `json:"end"`
				Seconds       float64 `json:"seconds"`
				Bytes         int64   `json:"bytes"`
				BitsPerSecond float64 `json:"bits_per_second"`
				Retransmits   int     `json:"retransmits"`
				MaxSndCwnd    int     `json:"max_snd_cwnd"`
				MaxRtt        int     `json:"max_rtt"`
				MinRtt        int     `json:"min_rtt"`
				MeanRtt       int     `json:"mean_rtt"`
				Sender        bool    `json:"sender"`
			} `json:"sender"`
			Receiver struct {
				Socket        int     `json:"socket"`
				Start         float64 `json:"start"`
				End           float64 `json:"end"`
				Seconds       float64 `json:"seconds"`
				Bytes         int64   `json:"bytes"`
				BitsPerSecond float64 `json:"bits_per_second"`
				Sender        bool    `json:"sender"`
			} `json:"receiver"`
		} `json:"streams"`
		SumSent struct {
			Start         float64 `json:"start"`
			End           float64 `json:"end"`
			Seconds       float64 `json:"seconds"`
			Bytes         int64   `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			Retransmits   int     `json:"retransmits"`
			Sender        bool    `json:"sender"`
		} `json:"sum_sent"`
		SumReceived struct {
			Start         float64 `json:"start"`
			End           float64 `json:"end"`
			Seconds       float64 `json:"seconds"`
			Bytes         int64   `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			Sender        bool    `json:"sender"`
		} `json:"sum_received"`
		CPUUtilizationPercent struct {
			HostTotal    float64 `json:"host_total"`
			HostUser     float64 `json:"host_user"`
			HostSystem   float64 `json:"host_system"`
			RemoteTotal  float64 `json:"remote_total"`
			RemoteUser   float64 `json:"remote_user"`
			RemoteSystem float64 `json:"remote_system"`
		} `json:"cpu_utilization_percent"`
		SenderTCPCongestion   string `json:"sender_tcp_congestion"`
		ReceiverTCPCongestion string `json:"receiver_tcp_congestion"`
	} `json:"end"`
}

var _ = infrastructure.DatastoreDescribe(
	"_BPF_ _BPF-SAFE_ QoS controls tests",
	[]apiconfig.DatastoreType{apiconfig.Kubernetes, apiconfig.EtcdV3},
	func(getInfra infrastructure.InfraFactory) {
		type testConf struct {
			Encap       string
			BPFLogLevel string
		}
		for _, testConfig := range []testConf{
			{
				Encap:       "none",
				BPFLogLevel: "Debug",
			},
			{
				Encap:       "none",
				BPFLogLevel: "Info",
			},
			{
				Encap:       "ipip",
				BPFLogLevel: "Debug",
			},
			{
				Encap:       "vxlan",
				BPFLogLevel: "Info",
			},
		} {
			encap := testConfig.Encap
			bpfLogLevel := testConfig.BPFLogLevel

			Describe(fmt.Sprintf("encap='%s', bpfLogLevel='%s'", encap, bpfLogLevel), func() {
				var (
					infra        infrastructure.DatastoreInfra
					tc           infrastructure.TopologyContainers
					calicoClient client.Interface
					topt         infrastructure.TopologyOptions
					w            [3]*workload.Workload
					wOpts        [3][]workload.Opt
					cancel       context.CancelFunc
				)

				BeforeEach(func() {
					infra = getInfra(infrastructure.WithBPFLogByteLimit(16 * 1024 * 1024))
					topt = infrastructure.DefaultTopologyOptions()
					wOpts = [3][]workload.Opt{}

					switch encap {
					case "none":
						if !BPFMode() {
							Skip("Skipping QoS control tests on no-encap and iptables/nftables mode.")
						}
						topt.IPIPMode = apiv3.IPIPModeNever
						topt.VXLANMode = apiv3.VXLANModeNever
					case "ipip":
						if !BPFMode() {
							Skip("Skipping QoS control tests on IPIP encap and iptables/nftables mode.")
						}
						topt.VXLANMode = apiv3.VXLANModeNever
						topt.IPIPMode = apiv3.IPIPModeAlways
					case "vxlan":
						topt.IPIPMode = apiv3.IPIPModeNever
						topt.VXLANMode = apiv3.VXLANModeAlways
						topt.VXLANStrategy = infrastructure.NewDefaultTunnelStrategy(topt.IPPoolCIDR, topt.IPv6PoolCIDR)
					}

					topt.DelayFelixStart = true
					topt.TriggerDelayedFelixStart = true
					topt.FelixLogSeverity = "Debug"
					if BPFMode() {
						topt.ExtraEnvVars["FELIX_BPFLogLevel"] = bpfLogLevel
					}

					if _, ok := infra.(*infrastructure.EtcdDatastoreInfra); ok && BPFMode() {
						Skip("Skipping QoS control tests on etcd datastore and BPF mode.")
					}
				})

				// JustBeforeEach runs after all BeforeEach blocks, so nested
				// Describes can mutate topt (e.g. InitialFelixConfiguration)
				// before the topology is created.
				JustBeforeEach(func() {
					tc, calicoClient = infrastructure.StartNNodeTopology(2, topt, infra)

					infra.AddDefaultAllow()

					// w[0] and w[1] are on different felixes (cross-node).
					// w[2] sits on tc.Felixes[0] alongside w[0] so that w[2] -> w[0]
					// traffic exercises the same-node code path (redirect-peer
					// optimisation, etc.).
					wFelix := [3]int{0, 1, 0}
					wIPs := [3]string{"10.65.0.2", "10.65.1.2", "10.65.0.3"}
					for ii := range w {
						wIP := wIPs[ii]
						wName := fmt.Sprintf("w%d", ii)
						infrastructure.AssignIP(wName, wIP, tc.Felixes[wFelix[ii]].Hostname, calicoClient)
						w[ii] = workload.Run(tc.Felixes[wFelix[ii]], wName, "default", wIP, "8055", "tcp", wOpts[ii]...)
						w[ii].ConfigureInInfra(infra)
					}

					if BPFMode() {
						ensureBPFProgramsAttached(tc.Felixes[0])
						ensureBPFProgramsAttached(tc.Felixes[1])
					}

					// Wait until routes are present
					Eventually(tc.Felixes[0].ExecOutputFn("ip", "r", "get", "10.65.0.2"), "20s").Should(ContainSubstring(w[0].InterfaceName))
					Eventually(tc.Felixes[1].ExecOutputFn("ip", "r", "get", "10.65.1.2"), "20s").Should(ContainSubstring(w[1].InterfaceName))
				})

				AfterEach(func() {
					if cancel != nil {
						cancel()
						cancel = nil
					}
				})

				getRules := func(felixId int) func() string {
					return func() string {
						var args []string
						if NFTMode() {
							args = []string{"nft", "list", "ruleset"}
						} else {
							args = []string{"iptables-save", "-c"}
						}
						out, err := tc.Felixes[felixId].ExecOutput(args...)
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("%s output:\n%v", strings.Join(args, " "), out)
						return out
					}
				}

				qosMapName := qos.MapParams.VersionedName()
				qosConnMapName := qos.ConnMapParams.VersionedName()

				ingressFromHook := func(hook string) uint16 {
					switch hook {
					case "ingress":
						return 1
					case "egress":
						return 0
					default:
						Expect(true).To(BeFalse(), "hook must be either 'ingress' or 'egress', '%s' is invalid", hook)
					}
					return 0
				}

				dumpQoSEntry := func(felixId int, mapName string, key qos.Key) string {
					keyStr := bytesToHexString(key.AsBytes())
					args := []string{"bash", "-c", fmt.Sprintf(`bpftool map dump name %s -j | jq '.[].elements[] | select(.key | join(" ") == "%s") | .value | join(" ")'`, mapName, keyStr)}
					out, _ := tc.Felixes[felixId].ExecOutput(args...)
					logrus.Infof("%s output:\n%v", strings.Join(args, " "), out)
					return strings.Trim(strings.TrimSuffix(out, "\n"), "\"")
				}

				getBPFQoSRateValue := func(felixId, wlId int, hook string) *qos.Value {
					key := qos.NewKey(uint32(w[wlId].InterfaceIndex()), ingressFromHook(hook), qos.IPFamilyV4)
					valueStr := dumpQoSEntry(felixId, qosMapName, key)
					if valueStr == "" {
						return nil
					}
					value := qos.ValueFromBytes(hexStringToBytes(valueStr))
					logrus.Infof("rate value: %s", value.String())
					return &value
				}

				getBPFQoSConnValue := func(felixId, wlId int, hook string) *qos.ConnValue {
					key := qos.NewKey(uint32(w[wlId].InterfaceIndex()), ingressFromHook(hook), qos.IPFamilyV4)
					valueStr := dumpQoSEntry(felixId, qosConnMapName, key)
					if valueStr == "" {
						return nil
					}
					value := qos.ConnValueFromBytes(hexStringToBytes(valueStr))
					logrus.Infof("conn value: %s", value.String())
					return &value
				}

				getBPFPacketRateAndBurst := func(felixId, wlId int, hook string) func() string {
					return func() string {
						value := getBPFQoSRateValue(felixId, wlId, hook)
						if value == nil {
							return "0 0"
						}
						return fmt.Sprintf("%d %d", value.PacketRate(), value.PacketBurst())
					}
				}

				// Felix writes the cali_qos entry before it attaches the program
				// that enforces it; until then the old program passes every
				// packet without reading the entry. The enforcing program moves
				// PacketRateTokens off the -1 sentinel on the first packet it
				// handles, so probe from src to dst until it does.
				waitForBPFPacketRateEnforced := func(felixId, wlId int, hook string, src, dst *workload.Workload, rate, burst int) {
					Eventually(func() int16 {
						_, _ = src.SendPacketsTo(dst.IP, 1, 56)
						value := getBPFQoSRateValue(felixId, wlId, hook)
						if value == nil {
							return -1
						}
						return value.PacketRateTokens()
					}, "10s", "200ms").ShouldNot(BeEquivalentTo(-1), "packet rate limit not enforced by the attached BPF program")
					// The enforcing program took a token per probe it saw. Wait as
					// long as an empty bucket needs to refill (burst/rate) so the
					// peak run starts from a full bucket.
					time.Sleep(time.Duration(burst) * time.Second / time.Duration(rate))
				}

				getBPFMaxConnections := func(felixId, wlId int, hook string) func() uint32 {
					return func() uint32 {
						value := getBPFQoSConnValue(felixId, wlId, hook)
						if value == nil {
							return 0
						}
						return value.MaxConnections()
					}
				}

				getBPFCurrentCount := func(felixId, wlId int, hook string) func() uint32 {
					return func() uint32 {
						value := getBPFQoSConnValue(felixId, wlId, hook)
						if value == nil {
							return 0
						}
						return value.CurrentCount()
					}
				}

				// A recount straddling an open or close writes a stale count that
				// stands for a full ScanPeriod (10s).
				const connLimitCountSettle = "20s"

				Context("With bandwidth limits", func() {
					BeforeEach(func() {
						if BPFMode() && BPFAttachType() == "tc" {
							Skip("Skipping QoS control bandwidth tests on BPF TC attach mode.")
						}
					})

					// JustBeforeEach (not BeforeEach) so this runs after the
					// outer JustBeforeEach has refreshed w[] with workloads
					// for the current spec. Putting the iteration in a
					// BeforeEach would dereference stale workload pointers
					// left over from the previous spec, whose K8s pods have
					// already been torn down — the Pod Get inside
					// UpdateInInfra would return 404 and panic.
					JustBeforeEach(func() {
						By("Removing all limits from workloads")
						for i := range len(w) {
							w[i].WorkloadEndpoint.Spec.QoSControls = nil
							w[i].UpdateInInfra(infra)
						}
					})

					getQdisc := func() string {
						out, err := tc.Felixes[1].ExecOutput("tc", "qdisc")
						logrus.Infof("tc qdisc output:\n%v", out)
						Expect(err).NotTo(HaveOccurred())
						return out
					}

					// The 300Mbit burst takes 3s+ to drain at peakrate; it must
					// stay outside the measured window.
					const iperfOmitArg = "-O10"

					It("should limit bandwidth correctly", func() {
						By("Starting iperf3 server on workload 0")
						serverCmd := w[0].ExecCommand("iperf3", "-s")
						err := serverCmd.Start()
						Expect(err).NotTo(HaveOccurred())

						By("Running iperf3 client on workload 1")
						baselineRate, baselinePeakrate, err := retryIperf3Client(w[1], 5, 5*time.Second, "-c", w[0].IP, iperfOmitArg, "-J")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client rate with no bandwidth limit (bps): %v", baselineRate)
						// Expect the baseline rate and peakrate to be much greater (>=10x) than the rate and peakrate limits
						// that we are going to configure just below. In practice we see several Gbps here.
						Expect(baselineRate).To(BeNumerically(">=", 10000000.0*10))
						Expect(baselinePeakrate).To(BeNumerically(">=", 100000000.0*10))

						By("Setting 10Mbps limit and 100Mbps peakrate for ingress on workload 1")
						w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressBandwidth: 10000000,
							IngressBurst:     300000000,
							IngressPeakrate:  100000000,
						}
						w[1].UpdateInInfra(infra)

						By("Waiting for the config to appear in 'tc qdisc'")
						// ingress config should be present
						Eventually(getQdisc, "10s", "1s").Should(MatchRegexp(`qdisc tbf \d+: dev ` + regexp.QuoteMeta(w[1].InterfaceName) + ` root refcnt \d+ rate ` + regexp.QuoteMeta("10Mbit") + `.* peakrate ` + regexp.QuoteMeta("100Mbit")))
						// egress config should not be present
						Consistently(getQdisc, "5s", "1s").ShouldNot(MatchRegexp(`qdisc tbf \d+: dev bwcali.* root refcnt \d+ rate ` + regexp.QuoteMeta("10Mbit")))

						ingressLimitedRate, ingressLimitedPeakrate, err := retryIperf3Client(w[1], 5, 5*time.Second, "-c", w[0].IP, iperfOmitArg, "-J", "-R")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client rate with ingress bandwidth limit (bps): %v", ingressLimitedRate)
						// Expect the limited rate and peakrate to be within 20% of the desired rate and peakrate
						Expect(ingressLimitedRate).To(BeNumerically(">=", 10000000.0*0.8))
						Expect(ingressLimitedRate).To(BeNumerically("<=", 10000000.0*1.2))
						Expect(ingressLimitedPeakrate).To(BeNumerically(">=", 10000000.0))
						Expect(ingressLimitedPeakrate).To(BeNumerically("<=", 100000000.0*1.2))

						By("Setting 10Mbps limit and 100Mbps peakrate for egress on workload 1")
						w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							EgressBandwidth: 10000000,
							EgressBurst:     300000000,
							EgressPeakrate:  100000000,
						}
						w[1].UpdateInInfra(infra)

						By("Waiting for the config to appear in 'tc qdisc'")
						// ingress config should not be present
						Eventually(getQdisc, "10s", "1s").ShouldNot(MatchRegexp(`qdisc tbf \d+: dev ` + regexp.QuoteMeta(w[1].InterfaceName) + ` root refcnt \d+ rate ` + regexp.QuoteMeta("10Mbit")))
						// egress config should be present
						Eventually(getQdisc, "10s", "1s").Should(And(MatchRegexp(`qdisc ingress ffff: dev `+regexp.QuoteMeta(w[1].InterfaceName)+` parent ffff:fff1`), MatchRegexp(`qdisc tbf \d+: dev bwcali.* root refcnt \d+ rate `+regexp.QuoteMeta("10Mbit")+`.* peakrate `+regexp.QuoteMeta("100Mbit"))))

						egressLimitedRate, egressLimitedPeakrate, err := retryIperf3Client(w[1], 5, 5*time.Second, "-c", w[0].IP, iperfOmitArg, "-J")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client rate with egress bandwidth limit (bps): %v", egressLimitedRate)
						// Expect the limited rate and peakrate to be within 20% of the desired rate and peakrate
						Expect(egressLimitedRate).To(BeNumerically(">=", 10000000.0*0.8))
						Expect(egressLimitedRate).To(BeNumerically("<=", 10000000.0*1.2))
						Expect(egressLimitedPeakrate).To(BeNumerically(">=", 10000000.0))
						Expect(egressLimitedPeakrate).To(BeNumerically("<=", 100000000.0*1.2))

						By("Removing all limits from workload 1")
						w[1].WorkloadEndpoint.Spec.QoSControls = nil
						w[1].UpdateInInfra(infra)

						By("Waiting for the config to disappear in 'tc qdisc'")
						// ingress config should not be present
						Consistently(getQdisc, "5s", "1s").ShouldNot(MatchRegexp(`qdisc tbf \d+: dev ` + regexp.QuoteMeta(w[1].InterfaceName) + ` root refcnt \d+ rate ` + regexp.QuoteMeta("10Mbit")))
						// egress config should not be present
						Eventually(getQdisc, "10s", "1s").ShouldNot(MatchRegexp(`qdisc tbf \d+: dev bwcali.* root refcnt \d+ rate ` + regexp.QuoteMeta("10Mbit")))

						By("Killing and cleaning up iperf3 server process")
						err = serverCmd.Process.Kill()
						Expect(err).NotTo(HaveOccurred())
						err = serverCmd.Process.Release()
						Expect(err).NotTo(HaveOccurred())
					})

					It("should correctly apply bandwidth limits when a non-default qdisc exists (handle != 0)", func() {
						By("Replacing the default noqueue qdisc with a non-default qdisc (handle 8001)")
						out, err := tc.Felixes[1].ExecOutput("tc", "qdisc", "replace", "dev", w[1].InterfaceName, "root", "handle", "8001:", "noqueue")
						logrus.Infof("tc qdisc replace output:\n%v", out)
						Expect(err).NotTo(HaveOccurred())

						By("Waiting for the config to appear in 'tc qdisc'")
						Eventually(getQdisc, "10s", "1s").Should(MatchRegexp(`qdisc noqueue 8001: dev ` + regexp.QuoteMeta(w[1].InterfaceName) + ` root refcnt \d+`))

						By("Setting 10Mbps limit and 100Mbps peakrate for ingress on workload 1")
						w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressBandwidth: 10000000,
							IngressBurst:     300000000,
							IngressPeakrate:  100000000,
						}
						w[1].UpdateInInfra(infra)

						By("Waiting for the config to appear in 'tc qdisc'")
						// ingress config should be present
						Eventually(getQdisc, "10s", "1s").Should(MatchRegexp(`qdisc tbf \d+: dev ` + regexp.QuoteMeta(w[1].InterfaceName) + ` root refcnt \d+ rate ` + regexp.QuoteMeta("10Mbit") + `.* peakrate ` + regexp.QuoteMeta("100Mbit")))
					})

					Describe("with an egress limit on workload 1", func() {
						var ifbName string

						getIfbs := func() string {
							out, err := tc.Felixes[1].ExecOutput("ip", "-o", "link", "show", "type", "ifb")
							Expect(err).NotTo(HaveOccurred())
							return out
						}
						getEgressRedirect := func() string {
							out, _ := tc.Felixes[1].ExecOutput("tc", "filter", "show", "dev", w[1].InterfaceName, "parent", "ffff:")
							return out
						}
						whileFelixIsDown := func(action func()) {
							startFelix := tc.Felixes[1].RestartWithDelayedStartup()
							Eventually(func() []int { return tc.Felixes[1].GetPIDs("calico-felix") }, "10s", "100ms").Should(BeEmpty())
							action()
							startFelix()
							tc.Felixes[1].WaitForReady()
						}

						JustBeforeEach(func() {
							ifbName = linuxqos.GetIfbDeviceName(w[1].InterfaceName)
							w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
								EgressBandwidth: 10000000,
								EgressBurst:     300000000,
							}
							w[1].UpdateInInfra(infra)
							Eventually(getEgressRedirect, "10s", "1s").Should(ContainSubstring(ifbName))
						})

						It("should remove the IFB device of a workload deleted while Felix is down", func() {
							whileFelixIsDown(func() {
								w[1].RemoveFromInfra(infra)
								w[1].Stop()
							})

							Eventually(getIfbs, "10s", "1s").ShouldNot(ContainSubstring(ifbName))
						})

						It("should remove the IFB device when the veth disappears after the WorkloadEndpoint", func() {
							whileFelixIsDown(func() { w[1].RemoveFromInfra(infra) })
							Expect(getIfbs()).To(ContainSubstring(ifbName), "veth still exists, so its IFB should be kept")

							w[1].Stop()

							Eventually(getIfbs, "10s", "1s").ShouldNot(ContainSubstring(ifbName))
						})

						It("should restore the egress redirect when the IFB exists without one", func() {
							tc.Felixes[1].Exec("tc", "filter", "del", "dev", w[1].InterfaceName, "parent", "ffff:")
							Expect(getEgressRedirect()).NotTo(ContainSubstring(ifbName))

							tc.Felixes[1].Restart()

							Eventually(getEgressRedirect, "10s", "1s").Should(ContainSubstring(ifbName))
						})
					})
				})

				Context("With packet rate limits", func() {
					It("should limit packet rate correctly", func() {
						By("Starting iperf2 server on workload 0")
						serverCmd := w[0].ExecCommand("iperf", "-s", "-u", "-i1")
						err := serverCmd.Start()
						Expect(err).NotTo(HaveOccurred())

						By("Running iperf2 client on workload 1 with no packet rate limits")
						// The baseline rate is bounded by the per-packet cost in the sender: both
						// FV "nodes" share one kernel, so every BPF program on the path runs in the
						// iperf client's sending context, and with bpfLogLevel=Debug each one does
						// per-packet debug logging (~100us per packet in total). That caps the
						// client below 100Mbit/sec of 1000-byte packets. iperf2's -b20M is
						// 20*2^20 bit/s, about 2600 packets/s (one per ~380us), well within that
						// budget.
						const baselineRateMbps = 20
						baselineRate, err := retryIperf2Client(w[1], 5, 5*time.Second, "-c", w[0].IP, "-u", "-l1000", fmt.Sprintf("-b%dM", baselineRateMbps), "-t10")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client rate with no packet rate limit (bps): %v", baselineRate)
						// Expect the baseline rate to be at least 80% of 20*10^6 bit/s, which is
						// much greater than the bandwidth that we would get with the packet rate
						// limit we are going to configure just below (0.8Mbit/sec sustained,
						// 2.88Mbit/sec peak at most).
						Expect(baselineRate).To(BeNumerically(">=", baselineRateMbps*1e6*0.8))

						By("Setting 100 packets/s limit for ingress on workload 0 (iperf2 server)")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressPacketRate:  100,
							IngressPacketBurst: 200,
						}
						w[0].UpdateInInfra(infra)

						if BPFMode() {
							By("Waiting for the config to appear in the BPF maps on workload 0")
							Eventually(getBPFPacketRateAndBurst(0, 0, "ingress"), "10s", "1s").Should(Equal("100 200"))
							Consistently(getBPFPacketRateAndBurst(0, 0, "egress"), "5s", "1s").Should(Equal("0 0"))
							By("Waiting for the BPF program on workload 0 to enforce the ingress limit")
							waitForBPFPacketRateEnforced(0, 0, "ingress", w[1], w[0], 100, 200)
						} else {
							By("Waiting for the config to appear in 'iptables-save/nft list ruleset' on workload 0")
							if NFTMode() {
								// ingress config should be present
								Eventually(getRules(0), "10s", "1s").Should(MatchRegexp(`(?s)chain filter-cali-tw-` + w[0].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-fw-` + w[0].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
							} else {
								// ingress config should be present
								Eventually(getRules(0), "10s", "1s").Should(And(MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m mark ! --mark 0x\d+\/0x\d+ -j DROP`)))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(Or(MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m mark ! --mark 0x\d+\/0x\d+ -j DROP`)))
							}
						}

						By("Running iperf2 client on workload 1 with packet rate limit for ingress on workload 0")
						ingressLimitedPeakrate, err := retryIperf2Client(w[1], 5, 5*time.Second, "-c", w[0].IP, "-u", "-l1000", "-b10M", "-t1")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client peakrate with ingress packet rate limit on client (bps): %v", ingressLimitedPeakrate)
						// Expect the limited peakrate to be below an estimated desired rate (1000 byte packet * 8 bits/byte * (100 packets/s + 200 packet burst) = 2400000bps), with a 20% margin
						Expect(ingressLimitedPeakrate).To(BeNumerically(">=", 1000*8*100))
						Expect(ingressLimitedPeakrate).To(BeNumerically("<=", 1000*8*300*1.2))

						By("Sleeping for 5 seconds to clear any burst buffer/counters")
						time.Sleep(5 * time.Second)

						ingressLimitedRate, err := retryIperf2Client(w[1], 5, 5*time.Second, "-c", w[0].IP, "-u", "-l1000", "-b10M", "-t10")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client rate with ingress packet rate limit on client (bps): %v", ingressLimitedRate)
						// Expect the limited rate to be below an estimated desired rate (1000 byte packets * 8 bits/byte * 100 packets/s = 800000bps) , with a 20% margin
						Expect(ingressLimitedRate).To(BeNumerically(">=", 1000*8*100*0.8))
						Expect(ingressLimitedRate).To(BeNumerically("<=", 1000*8*100*1.2))

						By("Removing all limits from workload 0")
						w[0].WorkloadEndpoint.Spec.QoSControls = nil
						w[0].UpdateInInfra(infra)

						if BPFMode() {
							By("Waiting for the config to disappear in the BPF maps on workload 0")
							Eventually(getBPFPacketRateAndBurst(0, 0, "ingress"), "10s", "1s").Should(Equal("0 0"))
							Consistently(getBPFPacketRateAndBurst(0, 0, "egress"), "5s", "1s").Should(Equal("0 0"))
						} else {
							By("Waiting for the config to disappear in 'iptables-save/nft list ruleset' on workload 0")
							if NFTMode() {
								// ingress config should not be present
								Eventually(getRules(0), "10s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-tw-` + w[0].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-fw-` + w[0].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
							} else {
								// ingress config should not be present
								Eventually(getRules(0), "10s", "1s").ShouldNot(Or(MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m mark ! --mark 0x\d+\/0x\d+ -j DROP`)))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(Or(MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[0].InterfaceName)+` .*-m mark ! --mark 0x\d+\/0x\d+ -j DROP`)))
							}
						}

						By("Setting 100kpps limit for egress on workload 1 (iperf2 client)")
						w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							EgressPacketRate:  100,
							EgressPacketBurst: 200,
						}
						w[1].UpdateInInfra(infra)

						if BPFMode() {
							By("Waiting for the config to appear in the BPF maps on workload 1")
							Eventually(getBPFPacketRateAndBurst(1, 1, "ingress"), "10s", "1s").Should(Equal("0 0"))
							Eventually(getBPFPacketRateAndBurst(1, 1, "egress"), "10s", "1s").Should(Equal("100 200"))
							By("Waiting for the BPF program on workload 1 to enforce the egress limit")
							waitForBPFPacketRateEnforced(1, 1, "egress", w[1], w[0], 100, 200)
						} else {
							By("Waiting for the config to appear in 'iptables-save/nft list ruleset' on workload 1")
							if NFTMode() {
								// ingress config should not be present
								Eventually(getRules(1), "10s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-tw-` + w[1].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
								// egress config should be present
								Eventually(getRules(1), "10s", "1s").Should(MatchRegexp(`(?s)chain filter-cali-fw-` + w[1].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
							} else {
								// ingress config should not be present
								Eventually(getRules(1), "10s", "1s").ShouldNot(Or(MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m mark ! --mark 0x\d+\/0x\d+ -j DROP`)))
								// egress config should be present
								Eventually(getRules(1), "10s", "1s").Should(And(MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m mark ! --mark 0x\d+\/0x\d+ -j DROP`)))
							}
						}

						By("Running iperf2 client on workload 1 with packet rate limit for egress on workload 1")
						egressLimitedPeakrate, err := retryIperf2Client(w[1], 5, 5*time.Second, "-c", w[0].IP, "-u", "-l1000", "-b10M", "-t1")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client peakrate with egress packet rate limit on client (bps): %v", egressLimitedPeakrate)
						// Expect the limited peakrate to be below an estimated desired rate (1000 byte packet * 8 bits/byte * (100 packets/s + 200 packet burst) = 2400000bps), with a 20% margin
						Expect(egressLimitedPeakrate).To(BeNumerically(">=", 1000*8*100))
						Expect(egressLimitedPeakrate).To(BeNumerically("<=", 1000*8*300*1.2))

						By("Sleeping for 5 seconds to clear any burst buffer/counters")
						time.Sleep(5 * time.Second)

						egressLimitedRate, err := retryIperf2Client(w[1], 5, 5*time.Second, "-c", w[0].IP, "-u", "-l1000", "-b10M", "-t10")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf client rate with egress packet rate limit on client (bps): %v", egressLimitedRate)
						// Expect the limited rate to be below an estimated desired rate (1000 byte packets * 8 bits/byte * 100 packets/s = 800000bps) , with a 20% margin
						Expect(egressLimitedRate).To(BeNumerically(">=", 1000*8*100*0.8))
						Expect(egressLimitedRate).To(BeNumerically("<=", 1000*8*100*1.2))

						By("Removing all limits from workload 1")
						w[1].WorkloadEndpoint.Spec.QoSControls = nil
						w[1].UpdateInInfra(infra)

						if BPFMode() {
							By("Waiting for the config to disappear in the BPF maps on workload 1")
							Consistently(getBPFPacketRateAndBurst(1, 1, "ingress"), "5s", "1s").Should(Equal("0 0"))
							Eventually(getBPFPacketRateAndBurst(1, 1, "egress"), "10s", "1s").Should(Equal("0 0"))
						} else {
							By("Waiting for the config to disappear in 'iptables-save/nft list ruleset' on workload 1")
							if NFTMode() {
								// ingress config should not be present
								Consistently(getRules(1), "5s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-tw-` + w[1].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
								// egress config should not be present
								Eventually(getRules(1), "10s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-fw-` + w[1].InterfaceName + ` {[^}]*limit rate over ` + regexp.QuoteMeta("100") + `/second burst ` + regexp.QuoteMeta("200") + ` packets drop`))
							} else {
								// ingress config should not be present
								Consistently(getRules(1), "5s", "1s").ShouldNot(Or(MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-tw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m mark ! --mark 0x\d+/0x\d+ -j DROP`)))
								// egress config should not be present
								Eventually(getRules(1), "10s", "1s").ShouldNot(Or(MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m limit --limit `+regexp.QuoteMeta("100")+`/sec --limit-burst `+regexp.QuoteMeta("200")+` -j MARK --set-xmark 0x\d+\/0x\d+`), MatchRegexp(`-A cali-fw-`+regexp.QuoteMeta(w[1].InterfaceName)+` .*-m mark ! --mark 0x\d+\/0x\d+ -j DROP`)))
							}
						}

						By("Killing and cleaning up iperf2 server process")
						err = serverCmd.Process.Kill()
						Expect(err).NotTo(HaveOccurred())
						err = serverCmd.Process.Release()
						Expect(err).NotTo(HaveOccurred())
					})
				})

				Context("With packet rate limits and an all-interfaces host endpoint", func() {
					BeforeEach(func() {
						if BPFMode() {
							Skip("The host endpoint forward chains only exist in iptables/nftables mode.")
						}
					})

					It("should limit the packet rate of established flows", func() {
						By("Creating a wildcard host endpoint on each node, with an allow-all policy")
						policy := apiv3.NewGlobalNetworkPolicy()
						policy.Name = "default-allow-heps"
						policy.Spec.Selector = "host-endpoint=='true'"
						policy.Spec.Egress = []apiv3.Rule{{Action: apiv3.Allow}}
						policy.Spec.Ingress = []apiv3.Rule{{Action: apiv3.Allow}}
						_, err := calicoClient.GlobalNetworkPolicies().Create(utils.Ctx, policy, utils.NoOptions)
						Expect(err).NotTo(HaveOccurred())

						for _, f := range tc.Felixes {
							hep := apiv3.NewHostEndpoint()
							hep.Name = "all-interfaces-" + f.Name
							hep.Labels = map[string]string{"host-endpoint": "true"}
							hep.Spec.Node = f.Hostname
							hep.Spec.InterfaceName = "*"
							hep.Spec.ExpectedIPs = []string{f.IP}
							_, err := calicoClient.HostEndpoints().Create(utils.Ctx, hep, options.SetOptions{})
							Expect(err).NotTo(HaveOccurred())
						}

						By("Waiting for the host endpoint chains to be programmed on the destination node")
						hepChain := rules.EndpointChainName("cali-thfw-", "any-interface-at-all", iptables.MaxChainNameLength)
						if NFTMode() {
							hepChain = rules.EndpointChainName("cali-thfw-", "any-interface-at-all", nftrender.MaxChainNameLength)
						}
						Eventually(getRules(0), "20s", "1s").Should(ContainSubstring(hepChain))

						By("Starting iperf3 server on workload 0")
						serverCmd := w[0].ExecCommand("iperf3", "-s")
						Expect(serverCmd.Start()).To(Succeed())
						defer func() {
							Expect(serverCmd.Process.Kill()).To(Succeed())
							Expect(serverCmd.Process.Release()).To(Succeed())
						}()

						// iperf3's UDP server replies to the first datagram, so conntrack
						// marks the flow ESTABLISHED. Established packets must still reach the
						// workload chain's packet rate rule after the host endpoint forward chain.
						By("Running a UDP iperf3 client on workload 1 with no packet rate limit")
						baselineRate, _, err := retryIperf3Client(w[1], 5, 5*time.Second, "-c", w[0].IP, "-u", "-l1000", "-b10M", "-t5", "-J")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf3 UDP rate with no packet rate limit (bps): %v", baselineRate)
						Expect(baselineRate).To(BeNumerically(">=", 1000*8*100*5), "UDP traffic should flow unlimited without a limit")

						By("Setting a 100 packets/s ingress limit on workload 0")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressPacketRate:  100,
							IngressPacketBurst: 200,
						}
						w[0].UpdateInInfra(infra)
						if NFTMode() {
							Eventually(getRules(0), "10s", "1s").Should(MatchRegexp(`(?s)chain filter-cali-tw-` + w[0].InterfaceName + ` {[^}]*limit rate over 100/second burst 200 packets drop`))
						} else {
							Eventually(getRules(0), "10s", "1s").Should(MatchRegexp(`-A cali-tw-` + regexp.QuoteMeta(w[0].InterfaceName) + ` .*-m limit --limit 100/sec --limit-burst 200 -j MARK`))
						}

						By("Running the UDP iperf3 client again and expecting the limit to apply")
						limitedRate, _, err := retryIperf3Client(w[1], 5, 5*time.Second, "-c", w[0].IP, "-u", "-l1000", "-b10M", "-t10", "-J")
						Expect(err).NotTo(HaveOccurred())
						logrus.Infof("iperf3 UDP rate with ingress packet rate limit (bps): %v", limitedRate)

						// 100 packets/s of 1000 bytes is 800kbps, plus the 200 packet burst
						// spread over 10s, with a margin.
						Expect(limitedRate).To(BeNumerically("<=", 1000*8*100*1.5), "ingress packet rate limit was bypassed")
					})
				})

				Context("With connection limits", func() {
					It("should limit connections correctly (connlimit counter)", func() {
						const numConnections = 4
						pcs := make([]*connectivity.PersistentConnection, numConnections)

						By("Starting persistent connections on workload 1")
						for i := range len(pcs) {
							pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
						}

						By("Starting n+1th connection on workload 1, expecting success")
						Eventually(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "10s", "1s").Should(BeTrue())
						logrus.Infof("%dth connection suceeded as expected", numConnections)

						By("Stopping persistent connections")
						for i := range len(pcs) {
							if pcs[i] == nil {
								continue
							}
							pcs[i].Stop()
							pcs[i] = nil
						}

						By("Setting connection limit for ingress on workload 0")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressMaxConnections: int64(numConnections),
						}
						w[0].UpdateInInfra(infra)

						if BPFMode() {
							By("Waiting for ingress connection limit to appear in QoS map")
							Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))
							Consistently(getBPFMaxConnections(0, 0, "egress"), "5s", "1s").Should(Equal(uint32(0)))
						} else {
							By("Waiting for the config to appear in 'iptables-save/nft list ruleset' on workload 0")
							if NFTMode() {
								// ingress config should be present
								Eventually(getRules(0), "10s", "1s").Should(MatchRegexp(`(?s)chain filter-cali-tw-` + w[0].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-fw-` + w[0].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
							} else {
								// ingress config should be present
								Eventually(getRules(0), "10s", "1s").Should(MatchRegexp(`-A cali-tw-` + regexp.QuoteMeta(w[0].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + `.*-j REJECT --reject-with tcp-reset`))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(MatchRegexp(`-A cali-fw-` + regexp.QuoteMeta(w[0].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + ` .*-j REJECT --reject-with tcp-reset`))
							}
						}

						By("Starting persistent connections on workload 1 (one with SendRST)")
						for i := range len(pcs) {
							opts := workload.PersistentConnectionOpts{}
							if i == len(pcs)-1 {
								// Last connection uses SendRST so that Stop()
								// closes with TCP RST instead of graceful FIN.
								opts.SendRST = true
							}
							pc, err := w[1].StartPersistentConnectionMayFail(w[0].IP, 8055, opts)
							Expect(err).NotTo(HaveOccurred())
							pcs[i] = pc
						}
						if BPFMode() {
							Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))
						}

						By("Starting n+1th connection on workload 1, expecting failure")
						Eventually(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "10s", "1s").Should(BeFalse())
						logrus.Infof("%dth connection failed as expected", numConnections)

						// Test RST close path: stop the last connection (SendRST=true)
						// and verify a new connection can be established.
						By("Stopping one persistent connection (with RST) to free up a spot")
						pcs[len(pcs)-1].Stop()
						pcs[len(pcs)-1] = nil

						if BPFMode() {
							// No fast-path decrement. A packet crossing the RST
							// defers the purge to entryDone's 2-minute window.
							By("Waiting for BPF connlimit counter to reflect closed connection")
							Eventually(getBPFCurrentCount(0, 0, "ingress"), "180s", "2s").Should(BeNumerically("<", uint32(numConnections)))
						}

						By("Re-filling the connection slot after RST close")
						Eventually(func() error {
							pc, err := w[1].StartPersistentConnectionMayFail(w[0].IP, 8055, workload.PersistentConnectionOpts{})
							if err == nil {
								pcs[len(pcs)-1] = pc
							}
							return err
						}, "60s", "2s").ShouldNot(HaveOccurred())
						logrus.Infof("Connection after RST close succeeded as expected")

						// Test graceful FIN close path: stop a regular connection
						// (SendRST=false) and verify a new connection can be established.
						By("Stopping one persistent connection (with graceful FIN) to free up a spot")
						pcs[len(pcs)-1].Stop()
						pcs[len(pcs)-1] = nil

						if BPFMode() {
							By("Waiting for BPF connlimit counter to reflect closed connection")
							Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(BeNumerically("<", uint32(numConnections)))
						}

						By("Re-filling the connection slot after FIN close")
						Eventually(func() error {
							pc, err := w[1].StartPersistentConnectionMayFail(w[0].IP, 8055, workload.PersistentConnectionOpts{})
							if err == nil {
								pcs[len(pcs)-1] = pc
							}
							return err
						}, "10s", "1s").ShouldNot(HaveOccurred())
						logrus.Infof("Connection after FIN close succeeded as expected")

						By("Stopping remaining persistent connections")
						for i := range len(pcs) {
							if pcs[i] == nil {
								continue
							}
							pcs[i].Stop()
							pcs[i] = nil
						}

						By("Removing all limits from workload 0")
						w[0].WorkloadEndpoint.Spec.QoSControls = nil
						w[0].UpdateInInfra(infra)

						if BPFMode() {
							By("Waiting for connection limit to be removed from QoS map")
							Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(0)))
						} else {
							By("Waiting for the config to disappear in 'iptables-save/nft list ruleset' on workload 0")
							if NFTMode() {
								// ingress config should be present
								Eventually(getRules(0), "10s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-tw-` + w[0].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-fw-` + w[0].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
							} else {
								// ingress config should be present
								Eventually(getRules(0), "10s", "1s").ShouldNot(MatchRegexp(`-A cali-tw-` + regexp.QuoteMeta(w[0].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + ` .*-j REJECT --reject-with tcp-reset`))
								// egress config should not be present
								Consistently(getRules(0), "5s", "1s").ShouldNot(MatchRegexp(`-A cali-fw-` + regexp.QuoteMeta(w[0].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + ` .*-j REJECT --reject-with tcp-reset`))
							}
						}

						By("Setting connection limit for egress on workload 1 (clients)")
						w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							EgressMaxConnections: int64(numConnections),
						}
						w[1].UpdateInInfra(infra)

						if BPFMode() {
							By("Waiting for egress connection limit to appear in QoS map")
							Consistently(getBPFMaxConnections(1, 1, "ingress"), "5s", "1s").Should(Equal(uint32(0)))
							Eventually(getBPFMaxConnections(1, 1, "egress"), "10s", "1s").Should(Equal(uint32(numConnections)))
						} else {
							By("Waiting for the config to appear in 'iptables-save/nft list ruleset' on workload 1")
							if NFTMode() {
								// ingress config should not be present
								Consistently(getRules(1), "5s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-tw-` + w[1].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
								// egress config should be present
								Eventually(getRules(1), "10s", "1s").Should(MatchRegexp(`(?s)chain filter-cali-fw-` + w[1].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
							} else {
								// ingress config should not be present
								Consistently(getRules(1), "5s", "1s").ShouldNot(MatchRegexp(`-A cali-tw-` + regexp.QuoteMeta(w[1].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + ` .*-j REJECT --reject-with tcp-reset`))
								// egress config should be present
								Eventually(getRules(1), "10s", "1s").Should(MatchRegexp(`-A cali-fw-` + regexp.QuoteMeta(w[1].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + ` .*-j REJECT --reject-with tcp-reset`))
							}
						}

						if BPFMode() {
							// Stale CT entries from the phase-1 (ingress)
							// connections still appear active to the scanner,
							// and with w[1]'s new egress limit now configured
							// the scanner attributes them to w[1]'s egress
							// counter, starting it non-zero. Flush conntrack
							// and wait one scan cycle for the recount to drop
							// to 0 before opening the phase-2 connections.
							By("Flushing conntrack entries until egress count is 0")
							// Poll once per scanner cycle (~12s): each tick flushes
							// conntrack on both nodes, so a 1s interval would fire
							// many expensive Execs before the recount can drop the
							// count.
							Eventually(func() uint32 {
								tc.Felixes[0].Exec("calico-bpf", "conntrack", "clean")
								tc.Felixes[1].Exec("calico-bpf", "conntrack", "clean")
								return getBPFCurrentCount(1, 1, "egress")()
							}, "60s", "12s").Should(Equal(uint32(0)))
						}

						By("Starting persistent connections on workload 1")
						for i := range len(pcs) {
							pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
						}
						if BPFMode() {
							Eventually(getBPFCurrentCount(1, 1, "egress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))
						}

						By("Starting n+1th connection on workload 1, expecting failure")
						Eventually(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "10s", "1s").Should(BeFalse())
						logrus.Infof("%dth connection failed as expected", numConnections)

						By("Stopping persistent connections")
						for i := range len(pcs) {
							if pcs[i] == nil {
								continue
							}
							pcs[i].Stop()
							pcs[i] = nil
						}

						By("Removing all limits from workload 1")
						w[1].WorkloadEndpoint.Spec.QoSControls = nil
						w[1].UpdateInInfra(infra)

						By("Waiting for the config to disappear in 'iptables-save/nft list ruleset' on workload 1")
						if NFTMode() {
							// ingress config should not be present
							Consistently(getRules(1), "5s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-tw-` + w[1].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
							// egress config should not be present
							Eventually(getRules(1), "10s", "1s").ShouldNot(MatchRegexp(`(?s)chain filter-cali-fw-` + w[1].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
						} else {
							// ingress config should not be present
							Consistently(getRules(1), "5s", "1s").ShouldNot(MatchRegexp(`-A cali-tw-` + regexp.QuoteMeta(w[1].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + ` .*-j REJECT --reject-with tcp-reset`))
							// egress config should not be present
							Eventually(getRules(1), "10s", "1s").ShouldNot(MatchRegexp(`-A cali-fw-` + regexp.QuoteMeta(w[1].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + ` .*-j REJECT --reject-with tcp-reset`))
						}

						By("Starting persistent connections on workload 1")
						for i := range len(pcs) {
							pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
						}

						By("Starting n+1th connection on workload 1, expecting success")
						Eventually(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "10s", "1s").Should(BeTrue())
						logrus.Infof("%dth connection suceeded as expected", numConnections)

						By("Stopping persistent connections")
						for i := range len(pcs) {
							if pcs[i] == nil {
								continue
							}
							pcs[i].Stop()
							pcs[i] = nil
						}
					})

					// CORE-13478 Failure.1: a workload forges RSTs for its own live
					// connections, freeing slots it should not get.
					It("should not let a workload forge RSTs to exceed its egress connlimit", func() {
						const (
							numConnections = 3
							basePort       = 15100
							extraBasePort  = 15200
						)

						By("Setting connection limit for egress on workload 1")
						w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							EgressMaxConnections: int64(numConnections),
						}
						w[1].UpdateInInfra(infra)
						defer func() {
							w[1].WorkloadEndpoint.Spec.QoSControls = nil
							w[1].UpdateInInfra(infra)
						}()

						By("Waiting for the egress limit to be programmed")
						if BPFMode() {
							Eventually(getBPFMaxConnections(1, 1, "egress"), "10s", "1s").Should(Equal(uint32(numConnections)))
						} else if NFTMode() {
							Eventually(getRules(1), "10s", "1s").Should(MatchRegexp(`(?s)chain filter-cali-fw-` + w[1].InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
						} else {
							Eventually(getRules(1), "10s", "1s").Should(MatchRegexp(`-A cali-fw-` + regexp.QuoteMeta(w[1].InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + `.*-j REJECT --reject-with tcp-reset`))
						}

						pcs := make([]*connectivity.PersistentConnection, 0, 2*numConnections)
						defer func() {
							for _, pc := range pcs {
								if pc != nil {
									pc.Stop()
								}
							}
						}()

						By("Filling the egress slots with pinned-source-port connections")
						srcPorts := make([]int, numConnections)
						for i := range srcPorts {
							srcPorts[i] = basePort + i
							pcs = append(pcs, w[1].StartPersistentConnection(w[0].IP, 8055,
								workload.PersistentConnectionOpts{
									SourcePort:          srcPorts[i],
									MonitorConnectivity: true,
								}))
						}
						for _, pc := range pcs {
							Eventually(pc.PongCount, "10s").Should(BeNumerically(">", 0))
						}
						// An undercount from a straddling recount would pass for extra connections the RSTs bought.
						if BPFMode() {
							Eventually(getBPFCurrentCount(1, 1, "egress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))
						}

						// See the same-node ingress test for why this is
						// CanConnectTo and not StartPersistentConnectionMayFail.
						By("Confirming the limit refuses another connection")
						Eventually(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "10s", "1s").Should(BeFalse())

						pongsBefore := make([]int, len(pcs))
						for i, pc := range pcs {
							pongsBefore[i] = pc.PongCount()
						}

						// pktgen is the CAP_NET_RAW primitive: a raw socket with
						// IP_HDRINCL, run inside the workload's own netns.
						By("Forging an out-of-window RST for each live connection")
						for _, sp := range srcPorts {
							out, err := w[1].RunCmd("pktgen", w[1].IP, w[0].IP, "tcp",
								"--port-src", fmt.Sprintf("%d", sp),
								"--port-dst", "8055",
								"--tcp-rst", "--tcp-seq-no=123456")
							Expect(err).NotTo(HaveOccurred(), out)
						}

						// Out of window, so both peers discard it and the
						// connection stays up.
						By("Confirming every connection survived the forged RST")
						for i, pc := range pcs {
							Eventually(pc.PongCount, "30s").Should(BeNumerically(">", pongsBefore[i]),
								"connection died, so the RST was not spurious and this proves nothing")
						}

						if BPFMode() {
							logrus.Infof("CORE-13478: egress current_count after %d forged RSTs: %d",
								numConnections, getBPFCurrentCount(1, 1, "egress")())
						}

						By("Measuring how many extra connections the forged RSTs bought")
						extra := 0
						for i := range numConnections {
							pc, err := w[1].StartPersistentConnectionMayFail(w[0].IP, 8055,
								workload.PersistentConnectionOpts{
									SourcePort:          extraBasePort + i,
									MonitorConnectivity: true,
									Timeout:             5 * time.Second,
								})
							if err != nil {
								break
							}
							pcs = append(pcs, pc)
							extra++
						}
						logrus.Infof("CORE-13478: %d extra connections admitted over a limit of %d",
							extra, numConnections)

						if BPFMode() {
							logrus.Infof("CORE-13478: egress current_count with %d live connections: %d",
								numConnections+extra, getBPFCurrentCount(1, 1, "egress")())
						}

						// Observation, not a regression assertion: it only has
						// anything to say while the bypass works.
						if BPFMode() && extra > 0 {
							By("Waiting for the recount to rebase the counter onto the truth")
							Eventually(getBPFCurrentCount(1, 1, "egress"), "60s", "5s").
								Should(Equal(uint32(numConnections + extra)))

							By("Confirming the recount left every excess connection established")
							pongsAfterRecount := make([]int, len(pcs))
							for i, pc := range pcs {
								pongsAfterRecount[i] = pc.PongCount()
							}
							for i, pc := range pcs {
								Eventually(pc.PongCount, "15s").Should(BeNumerically(">", pongsAfterRecount[i]),
									"the recount tore a connection down")
							}
						}

						Expect(extra).To(BeZero(),
							"forged RSTs bought connections the egress limit should have refused")
					})

					// The RST'd entry is reaped only after two minutes with no packet.
					Describe("with forged RSTs on idle connections", func() {
						BeforeEach(func() {
							// Server keepalive probes would refresh the entry, so it would never be reaped.
							wOpts[0] = []workload.Opt{workload.WithoutTCPKeepAlive()}
						})

						// viaNetfilter: the flow crosses iptables, so Linux conntrack
						// carries it and its entry must not be reaped.
						forgeRSTsAndIdle := func(serverIP string, viaNetfilter bool) {
							if !BPFMode() {
								Skip("The reap is BPF conntrack only")
							}

							const (
								numConnections = 3
								basePort       = 15300
								extraBasePort  = 15400
							)

							By("Setting connection limit for egress on workload 1")
							w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
								EgressMaxConnections: int64(numConnections),
							}
							w[1].UpdateInInfra(infra)
							defer func() {
								w[1].WorkloadEndpoint.Spec.QoSControls = nil
								w[1].UpdateInInfra(infra)
							}()
							Eventually(getBPFMaxConnections(1, 1, "egress"), "10s", "1s").Should(Equal(uint32(numConnections)))

							pcs := make([]*connectivity.PersistentConnection, 0, 2*numConnections)
							defer func() {
								// A stopped client cannot drain its loop file.
								_ = w[1].C.ExecMayFail("pkill", "-CONT", "-f", "test-connection")
								for _, pc := range pcs {
									if pc != nil {
										pc.Stop()
									}
								}
							}()

							By("Filling the egress slots with pinned-source-port connections")
							srcPorts := make([]int, numConnections)
							for i := range srcPorts {
								srcPorts[i] = basePort + i
								pcs = append(pcs, w[1].StartPersistentConnection(serverIP, 8055,
									workload.PersistentConnectionOpts{
										SourcePort:          srcPorts[i],
										MonitorConnectivity: true,
										NoKeepAlive:         true,
									}))
							}
							for _, pc := range pcs {
								Eventually(pc.PongCount, "10s").Should(BeNumerically(">", 0))
							}
							Eventually(getBPFCurrentCount(1, 1, "egress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

							By("Confirming the limit refuses another connection")
							Eventually(func() bool {
								return w[1].CanConnectTo(serverIP, "8055", "tcp").HasConnectivity()
							}, "10s", "1s").Should(BeFalse())

							// Before forging, so no ping crosses an RST and defers
							// the reap to entryDone's two-minute window.
							By("Freezing the clients so the connections idle")
							Expect(w[1].C.ExecMayFail("pkill", "-STOP", "-f", "test-connection")).NotTo(HaveOccurred())

							By("Forging an out-of-window RST for each live connection")
							for _, sp := range srcPorts {
								out, err := w[1].RunCmd("pktgen", w[1].IP, serverIP, "tcp",
									"--port-src", fmt.Sprintf("%d", sp),
									"--port-dst", "8055",
									"--tcp-rst", "--tcp-seq-no=123456")
								Expect(err).NotTo(HaveOccurred(), out)
							}

							entriesLeft := func() int {
								out, _ := tc.Felixes[1].ExecCombinedOutput("calico-bpf", "conntrack", "dump")
								n := 0
								for _, sp := range srcPorts {
									if regexp.MustCompile(fmt.Sprintf(`%s:%d\b`, regexp.QuoteMeta(w[1].IP), sp)).MatchString(out) {
										n++
									}
								}
								return n
							}
							if viaNetfilter {
								// Past the two-minute residual window that would reap them.
								By("Confirming BPF conntrack keeps the entries while Linux carries the flows")
								Consistently(entriesLeft, "150s", "10s").Should(Equal(numConnections))
							} else {
								By("Waiting for BPF conntrack to reap the forged-RST entries")
								Eventually(entriesLeft, "180s", "5s").Should(BeZero())
								// Let the recount that follows the reap run.
								time.Sleep(15 * time.Second)
							}
							logrus.Infof("CORE-13478: egress current_count after the reap window: %d",
								getBPFCurrentCount(1, 1, "egress")())

							By("Resuming the clients")
							Expect(w[1].C.ExecMayFail("pkill", "-CONT", "-f", "test-connection")).NotTo(HaveOccurred())
							// A reply that landed as a client froze is read on resume; only later pongs count.
							staleCutoff := time.Now().Add(time.Second)
							survivors := func() int {
								n := 0
								for _, pc := range pcs {
									if pc.LastPongTime().After(staleCutoff) {
										n++
									}
								}
								return n
							}
							if viaNetfilter {
								Eventually(survivors, "10s", "200ms").Should(Equal(numConnections),
									"the connections did not survive the forged RSTs")
							} else {
								Consistently(survivors, "10s", "500ms").Should(BeZero(),
									"a reaped connection survived with no conntrack state")
							}

							By("Measuring how many extra connections the reap bought")
							extra := 0
							for i := range numConnections {
								pc, err := w[1].StartPersistentConnectionMayFail(serverIP, 8055,
									workload.PersistentConnectionOpts{
										SourcePort:          extraBasePort + i,
										MonitorConnectivity: true,
										Timeout:             5 * time.Second,
									})
								if err != nil {
									break
								}
								pcs = append(pcs, pc)
								extra++
							}
							logrus.Infof("CORE-13478: %d extra connections admitted over a limit of %d, egress current_count: %d",
								extra, numConnections, getBPFCurrentCount(1, 1, "egress")())

							if viaNetfilter {
								Expect(extra).To(BeZero(), "a forged RST freed a slot its live connection still holds")
							} else {
								Expect(extra).To(Equal(numConnections), "the reap did not free the dead connections' slots")
							}
						}

						It("should not let a workload forge RSTs and idle to exceed its egress connlimit", func() {
							forgeRSTsAndIdle(w[0].IP, false)
						})

						// Unlike pod-to-pod, a nat-outgoing flow crosses netfilter both
						// ways, so Linux conntrack keeps carrying it after a forged RST.
						Describe("with nat-outgoing to an external server", func() {
							var extServer *workload.Workload

							BeforeEach(func() {
								topt.NATOutgoingEnabled = true
							})

							JustBeforeEach(func() {
								extClient := infrastructure.RunExtClientWithOpts(infra, "ext-server",
									infrastructure.ExtClientOpts{Image: utils.Config.FelixImage})
								extServer = &workload.Workload{
									C:        extClient,
									Name:     "ext-server",
									Ports:    "8055",
									Protocol: "tcp",
									IP:       extClient.IP,
								}
								workload.WithoutTCPKeepAlive()(extServer)
								Expect(extServer.Start(infra)).To(Succeed())
							})

							AfterEach(func() {
								extServer.Stop()
							})

							It("should not let a workload forge RSTs and idle to exceed its egress connlimit", func() {
								forgeRSTsAndIdle(extServer.IP, true)
							})
						})
					})

					// CORE-13478 Failure.2: the rejection RST must reach the
					// client, which must then fail fast rather than retry.
					describeRejectionRST := func(name string, limitedIdx, clientIdx int,
						setLimit func(int), felixIdx, wlIdx int, hook string) {
						It(name, func() {
							const numConnections = 2

							// CORE-13478: under the netkit attach API the RST
							// can only leave via the pod's own device, and the
							// tunnel drops it. Cross-node only; same-node and
							// veth deliver it.
							if BPFMode() && infrastructure.NetkitAttachMode() &&
								encap != "none" && limitedIdx != clientIdx {
								Skip("KNOWN ISSUE (CORE-13478): on netkit with an " +
									"overlay the ingress connlimit rejection RST is " +
									"dropped at the tunnel device, so the client times " +
									"out instead of failing fast")
							}

							// Indexed here, not captured as arguments: the
							// workloads only exist once BeforeEach has run.
							limited, client := w[limitedIdx], w[clientIdx]

							By("Setting the connection limit")
							setLimit(numConnections)
							defer setLimit(0)

							// A connection opened before the rule lands is never
							// counted by nft/iptables, since the rule only sees SYNs.
							By("Waiting for the limit to be programmed")
							if BPFMode() {
								Eventually(getBPFMaxConnections(felixIdx, wlIdx, hook), "10s", "1s").
									Should(Equal(uint32(numConnections)))
							} else {
								chain := "tw"
								if hook == "egress" {
									chain = "fw"
								}
								if NFTMode() {
									Eventually(getRules(felixIdx), "10s", "1s").Should(MatchRegexp(`(?s)chain filter-cali-` + chain + `-` + limited.InterfaceName + ` {[^}]*ct count over ` + fmt.Sprintf("%d", numConnections) + ` reject with tcp reset`))
								} else {
									Eventually(getRules(felixIdx), "10s", "1s").Should(MatchRegexp(`-A cali-` + chain + `-` + regexp.QuoteMeta(limited.InterfaceName) + ` .*-m connlimit .*--connlimit-above ` + fmt.Sprintf("%d", numConnections) + `.*-j REJECT --reject-with tcp-reset`))
								}
							}

							By("Filling the limit")
							pcs := make([]*connectivity.PersistentConnection, numConnections)
							for i := range pcs {
								pcs[i] = client.StartPersistentConnection(w[0].IP, 8055,
									workload.PersistentConnectionOpts{MonitorConnectivity: true})
							}
							defer func() {
								for _, pc := range pcs {
									if pc != nil {
										pc.Stop()
									}
								}
							}()
							for _, pc := range pcs {
								Eventually(pc.PongCount, "10s").Should(BeNumerically(">", 0))
							}
							// A recount straddling the opens can undercount until the next scan.
							if BPFMode() {
								Eventually(getBPFCurrentCount(felixIdx, wlIdx, hook), connLimitCountSettle, "1s").
									Should(Equal(uint32(numConnections)))
							}

							// The RST claims to come from the server in both
							// directions, so one pattern serves both.
							rstPattern := regexp.MustCompile(
								fmt.Sprintf(`%s\.8055 > %s\.\d+: Flags \[R`, w[0].IP, client.IP))

							By("Capturing inside the client's namespace")
							clientDump := client.AttachTCPDump()
							clientDump.SetLogEnabled(true)
							clientDump.AddMatcher("RST", rstPattern)
							clientDump.Start(infra, "tcp", "port", "8055")
							defer clientDump.Stop()

							By("Capturing on the limited workload's own namespace")
							serverDump := limited.AttachTCPDump()
							serverDump.SetLogEnabled(true)
							serverDump.AddMatcher("RST", rstPattern)
							serverDump.Start(infra, "tcp", "port", "8055")
							defer serverDump.Stop()

							// Counts are logged once tcpdump has settled, so a
							// failure still reports what was on the wire.
							defer func() {
								logrus.Infof("CORE-13478: RSTs seen — client=%d limited-workload=%d",
									clientDump.MatchCount("RST"), serverDump.MatchCount("RST"))
							}()

							By("Attempting one more connection, which must be refused")
							Expect(client.CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()).
								To(BeFalse(), "the limit did not refuse the connection")

							By("The client must have seen the rejection RST")
							Eventually(clientDump.MatchCountFn("RST"), "10s", "200ms").
								Should(BeNumerically(">", 0),
									"the rejection RST never reached the client, so it retries until "+
										"tcp_syn_retries expires")

							// CanConnectTo returns nil on failure, discarding the
							// error; only the Checker path keeps it.
							By("The client must fail fast, not time out")
							cc := &connectivity.Checker{}
							cc.Expect(connectivity.None, client, w[0],
								connectivity.ExpectWithPorts(8055),
								connectivity.ExpectNoneWithError("connection refused"))
							cc.CheckConnectivity()
						})
					}

					describeRejectionRST(
						"should deliver the ingress connlimit rejection RST to the client",
						0, 1,
						func(n int) {
							if n == 0 {
								w[0].WorkloadEndpoint.Spec.QoSControls = nil
							} else {
								w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
									IngressMaxConnections: int64(n),
								}
							}
							w[0].UpdateInInfra(infra)
						}, 0, 0, "ingress")

					describeRejectionRST(
						"should deliver the egress connlimit rejection RST to the client",
						1, 1,
						func(n int) {
							if n == 0 {
								w[1].WorkloadEndpoint.Spec.QoSControls = nil
							} else {
								w[1].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
									EgressMaxConnections: int64(n),
								}
							}
							w[1].UpdateInInfra(infra)
						}, 1, 1, "egress")

					// CORE-13478 Failure.7: a packet crossing an RST close cleared
					// the per-leg bits, hiding the close from the reap.
					// CORE-13478 Failure.7 is NOT fixed: an RST is forgeable, so it
					// releases no slot and the entry holds one until it is reaped.
					//
					// The counter therefore inflates under sustained churn, roughly
					// churn rate x TCPResetSeen, and refusals during the loop below
					// are expected rather than a failure. What this asserts is the
					// part that is fixed: a straggler crossing the close no longer
					// hides the entry from reaping, so the count drains afterwards
					// instead of holding to TCPEstablished.
					It("should drain the ingress connlimit counter after RST-close churn", func() {
						const (
							numConnections = 20
							churnCycles    = 30
						)

						By("Setting connection limit for ingress on workload 0")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressMaxConnections: int64(numConnections),
						}
						w[0].UpdateInInfra(infra)
						defer func() {
							w[0].WorkloadEndpoint.Spec.QoSControls = nil
							w[0].UpdateInInfra(infra)
						}()

						if BPFMode() {
							By("Waiting for the ingress limit to appear in the QoS map")
							Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").
								Should(Equal(uint32(numConnections)))
						}

						// MonitorConnectivity only enables pong logging, which
						// PongCount below reads.
						By("Churning RST closes from workload 1")
						refused := 0
						for range churnCycles {
							pc, err := w[1].StartPersistentConnectionMayFail(w[0].IP, 8055,
								workload.PersistentConnectionOpts{
									SendRST:             true,
									MonitorConnectivity: true,
								})
							if err != nil {
								// Expected once the dead entries reach the limit.
								refused++
								continue
							}
							Eventually(pc.PongCount, "10s").Should(BeNumerically(">", 0))
							pc.Stop()
						}
						logrus.Infof("CORE-13478: %d of %d churn connections refused "+
							"while dead entries awaited reaping", refused, churnCycles)

						if BPFMode() {
							logrus.Infof("CORE-13478: ingress current_count after %d RST closes: %d",
								churnCycles, getBPFCurrentCount(0, 0, "ingress")())

							By("Waiting for the counter to drain back below the limit")
							Eventually(getBPFCurrentCount(0, 0, "ingress"), "180s", "2s").
								Should(BeNumerically("<", uint32(numConnections)))
						}

						By("Confirming a legitimate client is still admitted")
						Eventually(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "60s", "2s").Should(BeTrue())
					})

					if BPFMode() {
						It("should decrement ingress connlimit counter when client process is SIGKILLed", func() {
							const numConnections = 3

							By("Setting connection limit for ingress on workload 0")
							w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
								IngressMaxConnections: int64(numConnections),
							}
							w[0].UpdateInInfra(infra)

							By("Waiting for ingress connection limit to appear in QoS map")
							Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))

							By("Starting persistent connections on workload 1 to fill the limit")
							pcs := make([]*connectivity.PersistentConnection, numConnections)
							for i := range pcs {
								pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
							}
							defer func() {
								for i := range pcs {
									if pcs[i] != nil {
										pcs[i].Stop()
									}
								}
							}()

							By("Waiting for ingress counter to reach the limit")
							Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

							By("SIGKILLing all test-connection client processes on workload 1's container")
							// Kernel cleans up sockets on process death and is
							// expected to emit a FIN (or RST) on each one. A FIN
							// exchange decrements on the fast path; an RST waits
							// for the entry purge and the next recount.
							err := w[1].C.ExecMayFail("pkill", "-9", "-f", "test-connection")
							Expect(err).NotTo(HaveOccurred())
							// Mark our local handles as dead so the deferred
							// Stop() does not try to wait on them.
							for i := range pcs {
								pcs[i] = nil
							}

							By("Waiting for ingress counter to drop to 0")
							Eventually(getBPFCurrentCount(0, 0, "ingress"), "90s", "1s").Should(Equal(uint32(0)))

							By("Removing limits from workload 0")
							w[0].WorkloadEndpoint.Spec.QoSControls = nil
							w[0].UpdateInInfra(infra)
						})

						It("should decrement ingress connlimit counter when client workload netns is destroyed", func() {
							const numConnections = 3

							By("Setting connection limit for ingress on workload 0")
							w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
								IngressMaxConnections: int64(numConnections),
							}
							w[0].UpdateInInfra(infra)

							By("Waiting for ingress connection limit to appear in QoS map")
							Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))

							By("Starting persistent connections on workload 1 to fill the limit")
							pcs := make([]*connectivity.PersistentConnection, numConnections)
							for i := range pcs {
								pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
							}
							defer func() {
								for i := range pcs {
									if pcs[i] != nil {
										pcs[i].Stop()
									}
								}
							}()

							By("Waiting for ingress counter to reach the limit")
							Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

							By("Killing client processes attached to w[1] netns so kernel emits FIN/RST through still-attached veth")
							// workload.Stop() tears down kill/veth/netns in parallel,
							// which races: ip link del can delete the veth before
							// the kernel emits close packets, hiding the close
							// from BPF. We bypass that here by killing the client
							// processes first (their sockets live in w[1]'s netns;
							// the namespace path appears in their argv), letting
							// the kernel flush FIN/RST through the still-attached
							// veth, and only then calling Stop() to remove the
							// veth and netns. This matches the production order
							// (kubelet SIGKILL → kernel cleanup → CNI delete).
							nsID := w[1].NamespaceID()
							Expect(w[1].C.ExecMayFail("pkill", "-9", "-f", nsID)).NotTo(HaveOccurred())
							for i := range pcs {
								pcs[i] = nil
							}

							By("Waiting for ingress counter to drop to 0")
							Eventually(getBPFCurrentCount(0, 0, "ingress"), "90s", "1s").Should(Equal(uint32(0)))

							By("Tearing down the workload netns (final cleanup)")
							w[1].Stop()

							By("Removing limits from workload 0")
							w[0].WorkloadEndpoint.Spec.QoSControls = nil
							w[0].UpdateInInfra(infra)
						})

						Describe("with short TCP SYN-SENT timeout (rejected-entry cleanup path)", func() {
							BeforeEach(func() {
								// Age out the rejected SYN's pre-established
								// (SYN-SENT) CT entry quickly so the
								// conntrack_cleanup BPF program runs
								// qos_connlimit_decrement_for_ct over it within
								// the test window. Only TCPSynSent is shortened;
								// TCPEstablished keeps its default (1h) so the
								// live counted connections are not aged out from
								// under the counter.
								tcpSynSent := apiv3.BPFConntrackTimeout("3s")
								fc := apiv3.NewFelixConfiguration()
								fc.SetName("default")
								fc.Spec.BPFConntrackTimeouts = &apiv3.BPFConntrackTimeouts{
									TCPSynSent: &tcpSynSent,
								}
								topt.InitialFelixConfiguration = fc
							})

							// Regression guard for the historical decrement-without-increment
							// bug: in an earlier version, CONNLIMIT_INGRESS was stamped on the
							// CT entry before the limit check ran, so rejected entries carried
							// INGRESS despite never being counted. When such an entry was
							// purged, the cleanup decrement fired with no matching increment
							// and current_count drifted below the live count, admitting an
							// extra connection. Current code stamps INGRESS only after a
							// successful increment (so a rejected entry never carries it), and
							// qos_connlimit_decrement_for_ct additionally skips the ingress
							// decrement when REJECTED is set; this test guards the invariant
							// end-to-end by letting a real rejected entry age out through the
							// cleanup program.
							It("should not under-count after a rejected SYN's CT entry ages out", func() {
								const numConnections = 3

								By("Setting ingress connlimit on w[0]")
								w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
									IngressMaxConnections: int64(numConnections),
								}
								w[0].UpdateInInfra(infra)

								By("Waiting for ingress connlimit to appear in BPF QoS map")
								Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))

								By("Filling the ingress slots")
								pcs := make([]*connectivity.PersistentConnection, numConnections)
								for i := range pcs {
									pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
								}
								defer func() {
									for i := range pcs {
										if pcs[i] != nil {
											pcs[i].Stop()
										}
									}
								}()

								By("Waiting for ingress counter to reach the limit")
								Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

								By("Attempting one more connection (rejected, leaves a REJECTED SYN-SENT CT entry)")
								Eventually(func() bool {
									return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
								}, "10s", "1s").Should(BeFalse())

								By("Verifying the counter does not under-count as the rejected entry ages out and is purged")
								// The rejected SYN's CT entry ages out at TCPSynSent
								// (3s) and is purged by the conntrack_cleanup BPF
								// program on the next cleanup pass (ScanPeriod ~10s,
								// later under CI CPU contention). That purge is where
								// qos_connlimit_decrement_for_ct runs over the entry;
								// it was never counted (it carries
								// CONNLIMIT_INGRESS_REJECTED, never CONNLIMIT_INGRESS),
								// so it must not decrement. A spurious decrement would
								// drop the counter below the live count and stay there
								// until the ConnLimitScanner recount -- downsampled to
								// ~30s (connLimitScannerRunEveryN * ScanPeriod) --
								// re-derives the true count and masks it. So the 45s
								// window is sized to contain the purge under
								// contention, and the 1s sampling catches any dip in
								// the gap before that ~30s recount hides it. The live
								// connections keep their CT entries (no flush), so every
								// recount re-derives 3.
								Consistently(getBPFCurrentCount(0, 0, "ingress"), "45s", "1s").Should(Equal(uint32(numConnections)))

								By("Re-attempting connection -- still expect rejection (counter still at limit)")
								Eventually(func() bool {
									return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
								}, "10s", "1s").Should(BeFalse())

								By("Removing ingress limit from w[0]")
								w[0].WorkloadEndpoint.Spec.QoSControls = nil
								w[0].UpdateInInfra(infra)
							})
						})

						Describe("with short BPF CT timeouts (cleanup-time decrement path)", func() {
							BeforeEach(func() {
								// Set both TCPEstablished and TCPFinsSeen to
								// 5s at Felix startup so BPF CT cleanup ages
								// out idle and half-closed entries quickly.
								// The tests in this block rely on the BPF
								// cleanup program decrementing the connlimit
								// counter when it purges an expired entry —
								// which only fires once entries actually
								// expire.
								tcpEst := apiv3.BPFConntrackTimeout("5s")
								tcpFins := apiv3.BPFConntrackTimeout("5s")
								fc := apiv3.NewFelixConfiguration()
								fc.SetName("default")
								fc.Spec.BPFConntrackTimeouts = &apiv3.BPFConntrackTimeouts{
									TCPEstablished: &tcpEst,
									TCPFinsSeen:    &tcpFins,
								}
								topt.InitialFelixConfiguration = fc
							})

							It("should drop ingress connlimit counter on half-close (server dies, client paused)", func() {
								const numConnections = 3

								By("Setting connection limit for ingress on workload 0")
								w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
									IngressMaxConnections: int64(numConnections),
								}
								w[0].UpdateInInfra(infra)

								By("Waiting for ingress connection limit to appear in QoS map")
								Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))

								By("Starting persistent connections on workload 1 to fill the limit")
								pcs := make([]*connectivity.PersistentConnection, numConnections)
								for i := range pcs {
									pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
								}

								By("Waiting for ingress counter to reach the limit")
								Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

								By("SIGSTOPping client test-connection processes so they cannot send")
								// SIGSTOP keeps client sockets alive but blocks app sends.
								// Without further client packets, the dead-server kernel
								// cannot return RST and the BPF fast-path only sees one
								// FIN — so the packet-path decrement never fires. After
								// TCPFinsSeen (5s here), BPF cleanup purges the entry
								// and decrements the counter at delete time.
								Expect(w[1].C.ExecMayFail("pkill", "-STOP", "-f", "test-connection")).NotTo(HaveOccurred())

								By("Killing the server test-workload process")
								Expect(w[0].C.ExecMayFail("pkill", "-9", "-f", "test-workload")).NotTo(HaveOccurred())
								// pc.Stop() can't drain SIGSTOPped clients, so let them
								// be cleaned up by container teardown.
								for i := range pcs {
									pcs[i] = nil
								}

								By("Waiting for cleanup-time decrement after TCPFinsSeen expiry")
								// Half-closed TCPFinsSeen (5s) then cleaner/scanner cadence
								// (~10s/~30s) drains the counter. Unloaded this is ~12s,
								// but under CI batch contention the cleaner/scanner Go
								// loops are CPU-starved and the drain stretches well past
								// 30s, so use a generous 90s window (verified on a loaded
								// 6.8 VM: 30s flakes, 90s is stable).
								Eventually(getBPFCurrentCount(0, 0, "ingress"), "90s", "1s").Should(Equal(uint32(0)))

								By("Removing limits from workload 0")
								w[0].WorkloadEndpoint.Spec.QoSControls = nil
								w[0].UpdateInInfra(infra)
							})

							It("should drop ingress connlimit counter on idle TCPEstablished timeout (cleanup-time decrement path)", func() {
								const numConnections = 3

								By("Setting connection limit for ingress on workload 0")
								w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
									IngressMaxConnections: int64(numConnections),
								}
								w[0].UpdateInInfra(infra)

								By("Waiting for ingress connection limit to appear in QoS map")
								Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))

								By("Starting persistent connections on workload 1 to fill the limit")
								pcs := make([]*connectivity.PersistentConnection, numConnections)
								for i := range pcs {
									pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
								}

								By("Waiting for ingress counter to reach the limit")
								Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

								By("SIGSTOPping both client and server so connections idle")
								Expect(w[1].C.ExecMayFail("pkill", "-STOP", "-f", "test-connection")).NotTo(HaveOccurred())
								Expect(w[0].C.ExecMayFail("pkill", "-STOP", "-f", "test-workload")).NotTo(HaveOccurred())
								for i := range pcs {
									pcs[i] = nil
								}

								By("Waiting for cleanup-time decrement after TCPEstablished expiry")
								// Idle TCPEstablished (5s) then cleaner/scanner cadence
								// (~10s/~30s) drains the counter. Unloaded this is ~12s,
								// but under CI batch contention the cleaner/scanner Go
								// loops are CPU-starved and the drain stretches well past
								// 30s, so use a generous 90s window (verified on a loaded
								// 6.8 VM: 30s flakes, 90s is stable).
								Eventually(getBPFCurrentCount(0, 0, "ingress"), "90s", "1s").Should(Equal(uint32(0)))

								By("Removing limits from workload 0")
								w[0].WorkloadEndpoint.Spec.QoSControls = nil
								w[0].UpdateInInfra(infra)
							})

							It("should drop ingress connlimit counter after network partition (cleanup-time decrement path)", func() {
								const numConnections = 3

								By("Setting connection limit for ingress on workload 0")
								w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
									IngressMaxConnections: int64(numConnections),
								}
								w[0].UpdateInInfra(infra)

								By("Waiting for ingress connection limit to appear in QoS map")
								Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))

								By("Starting persistent connections on workload 1 to fill the limit")
								pcs := make([]*connectivity.PersistentConnection, numConnections)
								for i := range pcs {
									pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
								}
								defer func() {
									for i := range pcs {
										if pcs[i] != nil {
											pcs[i].Stop()
										}
									}
								}()

								By("Waiting for ingress counter to reach the limit")
								Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

								By("Dropping outbound TCP traffic in client netns to simulate partition")
								// iptables OUTPUT DROP swallows kernel cleanup
								// packets, so no FIN/RST reaches BPF. With
								// TCPEstablished=5s the CT entries age out and
								// the BPF cleanup program decrements at delete.
								_, err := w[1].RunCmd("iptables", "-I", "OUTPUT", "-p", "tcp", "--dport", "8055", "-j", "DROP")
								Expect(err).NotTo(HaveOccurred())
								defer func() {
									_, _ = w[1].RunCmd("iptables", "-D", "OUTPUT", "-p", "tcp", "--dport", "8055", "-j", "DROP")
								}()

								By("Waiting for CT entries to age out and cleanup-time decrement to fire")
								// Idle TCPEstablished (5s) then cleaner/scanner cadence
								// (~10s/~30s) drains the counter. Unloaded this is ~12s,
								// but under CI batch contention the cleaner/scanner Go
								// loops are CPU-starved and the drain stretches well past
								// 30s, so use a generous 90s window (verified on a loaded
								// 6.8 VM: 30s flakes, 90s is stable).
								Eventually(getBPFCurrentCount(0, 0, "ingress"), "90s", "1s").Should(Equal(uint32(0)))

								By("Removing limits from workload 0")
								w[0].WorkloadEndpoint.Spec.QoSControls = nil
								w[0].UpdateInInfra(infra)
							})
						})
					}
				})

				// Connection-limit tests where both endpoints sit on the same
				// Felix node (w[2] -> w[0], both on tc.Felixes[0]). Exercises
				// the bpf_redirect_peer fast path that bypasses the to-wep
				// program for established traffic; verifies the first-SYN
				// connlimit increment and the close-time decrement still
				// work end-to-end in that topology.
				Context("With connection limits, same-node traffic (w[2] -> w[0])", func() {
					if !BPFMode() {
						return
					}

					It("should enforce ingress connlimit for same-node connections", func() {
						const numConnections = 3

						By("Setting ingress connlimit on w[0]")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressMaxConnections: int64(numConnections),
						}
						w[0].UpdateInInfra(infra)

						By("Waiting for ingress limit to appear in BPF QoS map")
						Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").Should(Equal(uint32(numConnections)))

						By("Filling the ingress slots from same-node client w[2]")
						pcs := make([]*connectivity.PersistentConnection, numConnections)
						for i := range pcs {
							pcs[i] = w[2].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
						}
						defer func() {
							for i := range pcs {
								if pcs[i] != nil {
									pcs[i].Stop()
								}
							}
						}()

						By("Waiting for ingress counter to reach the limit")
						Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

						// StartPersistentConnectionMayFail would leak its
						// process here: Start() drops the runCmd on the error path.
						By("Attempting one more connection, expecting failure")
						Eventually(func() bool {
							return w[2].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "10s", "1s").Should(BeFalse())

						By("Closing one connection (graceful FIN) to free a slot")
						pcs[0].Stop()
						pcs[0] = nil

						By("Waiting for ingress counter to drop below the limit (close-time decrement)")
						Eventually(getBPFCurrentCount(0, 0, "ingress"), connLimitCountSettle, "1s").Should(BeNumerically("<", uint32(numConnections)))

						// Flush BPF CT so the closed connection's entry is purged
						// before the new SYN. Without this the new connection's
						// 5-tuple can collide with a stale CT entry (kernel ephemeral
						// port reuse, etc.) and the SYN hangs.
						By("Flushing BPF conntrack on the same-node felix")
						tc.Felixes[0].Exec("calico-bpf", "conntrack", "clean")

						By("Re-opening one connection, expecting success")
						Eventually(func() error {
							pc, err := w[2].StartPersistentConnectionMayFail(w[0].IP, 8055, workload.PersistentConnectionOpts{})
							if err == nil {
								pcs[0] = pc
							}
							return err
						}, "10s", "1s").ShouldNot(HaveOccurred())

						By("Removing ingress limit from w[0]")
						w[0].WorkloadEndpoint.Spec.QoSControls = nil
						w[0].UpdateInInfra(infra)
					})

					It("should enforce egress connlimit for same-node connections", func() {
						const numConnections = 3

						By("Setting egress connlimit on w[2]")
						w[2].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							EgressMaxConnections: int64(numConnections),
						}
						w[2].UpdateInInfra(infra)

						By("Waiting for egress limit to appear in BPF QoS map")
						Eventually(getBPFMaxConnections(0, 2, "egress"), "10s", "1s").Should(Equal(uint32(numConnections)))

						By("Filling the egress slots from same-node client w[2]")
						pcs := make([]*connectivity.PersistentConnection, numConnections)
						for i := range pcs {
							pcs[i] = w[2].StartPersistentConnection(w[0].IP, 8055, workload.PersistentConnectionOpts{})
						}
						defer func() {
							for i := range pcs {
								if pcs[i] != nil {
									pcs[i].Stop()
								}
							}
						}()

						By("Waiting for egress counter to reach the limit")
						Eventually(getBPFCurrentCount(0, 2, "egress"), connLimitCountSettle, "1s").Should(Equal(uint32(numConnections)))

						// See ingress test for why this uses CanConnectTo
						// rather than StartPersistentConnectionMayFail.
						By("Attempting one more connection, expecting failure")
						Eventually(func() bool {
							return w[2].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "10s", "1s").Should(BeFalse())

						By("Closing one connection (graceful FIN) to free a slot")
						pcs[0].Stop()
						pcs[0] = nil

						By("Waiting for egress counter to drop below the limit (close-time decrement)")
						Eventually(getBPFCurrentCount(0, 2, "egress"), connLimitCountSettle, "1s").Should(BeNumerically("<", uint32(numConnections)))

						// Flush BPF CT so the closed connection's entry is purged
						// before the new SYN. Without this the new connection's
						// 5-tuple can collide with a stale CT entry (kernel ephemeral
						// port reuse, etc.) and the SYN hangs.
						By("Flushing BPF conntrack on the same-node felix")
						tc.Felixes[0].Exec("calico-bpf", "conntrack", "clean")

						By("Re-opening one connection, expecting success")
						Eventually(func() error {
							pc, err := w[2].StartPersistentConnectionMayFail(w[0].IP, 8055, workload.PersistentConnectionOpts{})
							if err == nil {
								pcs[0] = pc
							}
							return err
						}, "10s", "1s").ShouldNot(HaveOccurred())

						By("Removing egress limit from w[2]")
						w[2].WorkloadEndpoint.Spec.QoSControls = nil
						w[2].UpdateInInfra(infra)
					})
				})

				// startHostConns opens n connections from the node's own
				// namespace, where NamespacePath is empty.
				startHostConns := func(n int) []*connectivity.PersistentConnection {
					pcs := make([]*connectivity.PersistentConnection, n)
					for i := range pcs {
						pcs[i] = &connectivity.PersistentConnection{
							Name:                fmt.Sprintf("host-pc-%d", i),
							RuntimeName:         tc.Felixes[0].Name,
							Runtime:             tc.Felixes[0],
							Protocol:            "tcp",
							IP:                  w[0].IP,
							Port:                8055,
							MonitorConnectivity: true,
						}
						Expect(pcs[i].Start()).NotTo(HaveOccurred())
					}
					for _, pc := range pcs {
						Eventually(pc.PongCount, "10s", "200ms").Should(BeNumerically(">", 0),
							"host-origin connection never came up")
					}
					return pcs
				}

				stopAll := func(pcs []*connectivity.PersistentConnection) {
					for i := range pcs {
						if pcs[i] != nil {
							pcs[i].Stop()
							pcs[i] = nil
						}
					}
				}

				// The control for Failure.4: the connlimit rule sits in
				// cali-tw-<iface>, which host traffic never reaches.
				Context("With connection limits, host-origin traffic (iptables/nftables, vxlan only)", func() {
					if BPFMode() {
						return
					}

					It("should not let host-origin connections consume the limit", func() {
						const maxConnections = 2

						By("Setting ingress connlimit on w[0]")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressMaxConnections: int64(maxConnections),
						}
						w[0].UpdateInInfra(infra)

						By("Waiting for the connlimit rule to be programmed")
						if NFTMode() {
							Eventually(getRules(0), "10s", "1s").Should(MatchRegexp(
								`(?s)chain filter-cali-tw-` + w[0].InterfaceName +
									` {[^}]*ct count over ` + fmt.Sprintf("%d", maxConnections) +
									` reject with tcp reset`))
						} else {
							Eventually(getRules(0), "10s", "1s").Should(MatchRegexp(
								`-A cali-tw-` + regexp.QuoteMeta(w[0].InterfaceName) +
									` .*-m connlimit .*--connlimit-above ` +
									fmt.Sprintf("%d", maxConnections) +
									`.*-j REJECT --reject-with tcp-reset`))
						}

						By("Opening three host-origin connections, one more than the limit")
						pcs := startHostConns(maxConnections + 1)
						defer stopAll(pcs)

						By("A pod client must still be admitted")
						Consistently(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "15s", "5s").Should(BeTrue(),
							"host-origin traffic consumed the pod's ingress quota")
					})
				})

				// CORE-13478 Failure.4. The to-wep check skips host traffic,
				// but the userspace recount charges it to the pod anyway.
				Context("With connection limits, host-origin traffic (felix-0 -> w[0])", func() {
					if !BPFMode() {
						return
					}

					It("should not let host-origin connections drive the ingress count above the limit", func() {
						const maxConnections = 2

						By("Setting ingress connlimit on w[0]")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressMaxConnections: int64(maxConnections),
						}
						w[0].UpdateInInfra(infra)
						Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").
							Should(Equal(uint32(maxConnections)))

						By("Opening three host-origin connections, one more than the limit")
						pcs := startHostConns(maxConnections + 1)
						defer stopAll(pcs)

						// Admission is the exemption working as designed; log it
						// rather than pin it.
						logrus.Infof("CORE-13478: %d host-origin connections admitted against limit %d",
							len(pcs), maxConnections)

						// IterationEnd never clamps, so the recount can write a
						// count above the configured maximum.
						By("The recount must not charge them to the pod's ingress limit")
						Consistently(getBPFCurrentCount(0, 0, "ingress"), "25s", "2s").
							Should(BeNumerically("<=", uint32(maxConnections)),
								"host-origin connections consumed the pod's ingress quota")
					})

					It("should not lock out a pod client while host-origin connections are held", func() {
						const maxConnections = 2

						By("Setting ingress connlimit on w[0]")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressMaxConnections: int64(maxConnections),
						}
						w[0].UpdateInInfra(infra)
						Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").
							Should(Equal(uint32(maxConnections)))

						By("Filling the limit with host-origin connections")
						pcs := startHostConns(maxConnections)
						defer stopAll(pcs)

						defer func() {
							logrus.Infof("CORE-13478: ingress count with %d host-origin connections held: %d",
								len(pcs), getBPFCurrentCount(0, 0, "ingress")())
						}()

						By("A pod client must still be admitted")
						Consistently(func() bool {
							return w[1].CanConnectTo(w[0].IP, "8055", "tcp").HasConnectivity()
						}, "25s", "5s").Should(BeTrue(),
							"host-origin traffic locked out a pod-network client")
					})

					// Pod-origin, not host-origin: host connections are not
					// counted, so there would be nothing to drain.
					It("should drain the ingress count after pod connections close", func() {
						const (
							maxConnections = 25
							numConnections = 20
						)

						By("Setting a limit high enough that nothing is rejected")
						w[0].WorkloadEndpoint.Spec.QoSControls = &internalapi.QoSControls{
							IngressMaxConnections: int64(maxConnections),
						}
						w[0].UpdateInInfra(infra)
						Eventually(getBPFMaxConnections(0, 0, "ingress"), "10s", "1s").
							Should(Equal(uint32(maxConnections)))

						By("Opening then closing twenty pod connections")
						pcs := make([]*connectivity.PersistentConnection, numConnections)
						for i := range pcs {
							pcs[i] = w[1].StartPersistentConnection(w[0].IP, 8055,
								workload.PersistentConnectionOpts{})
						}
						Eventually(getBPFCurrentCount(0, 0, "ingress"), "30s", "1s").
							Should(Equal(uint32(numConnections)))

						// Clock starts before the close: closing 20 connections
						// outlasts a scan period, which would hide the drain.
						By("Measuring how long the count takes to drain")
						start := time.Now()
						stopAll(pcs)

						// QOS-15 reported ~60s pinned. That was the old
						// connLimitScannerRunEveryN = 3 downsampling.
						Eventually(getBPFCurrentCount(0, 0, "ingress"), "90s", "1s").
							Should(BeZero(), "ingress count never drained after the connections closed")
						logrus.Infof("CORE-13478: closed %d connections, ingress count reached 0 in %v (includes close time)",
							numConnections, time.Since(start))
					})
				})
			})
		}
	})

// parseIperf3JsonOutput parses json output from 'iperf3' and returns
// the whole test duration's rate in bits per second, as well as the
// first interval's rate (in order to verify peakrate configuration)
// and possibly an error.
func parseIperf3JsonOutput(output string) (float64, float64, error) {
	var rate, peakrate float64
	perf := iperfReport{}
	err := json.Unmarshal([]byte(output), &perf)
	if err != nil {
		return 0.0, 0.0, fmt.Errorf("failed to unmarshal iperf data: %w", err)
	}
	// iperf3 reports the result of its 10-second run in perf.End, but it also reports results for every 1-second interval in perf.Intervals[] (even those ignored for the sum calculation with the '-O' argument)
	rate = perf.End.SumReceived.BitsPerSecond
	// Use the first 1-second interval reported rate to verify peakrate controls
	if len(perf.Intervals) > 0 {
		peakrate = perf.Intervals[0].Sum.BitsPerSecond
	}
	logrus.WithFields(logrus.Fields{"rate": rate, "peakrate": peakrate, "perf": perf}).Infof("Finished parseIperf3JsonOutput")
	return rate, peakrate, nil
}

// retryIperf3Client retries running the 'iperf3' client until it successfully can return a rate and a peakrate, or fails if it
// cannot after retryNum tries.
func retryIperf3Client(w *workload.Workload, retryNum int, retryInterval time.Duration, args ...string) (float64, float64, error) {
	var err error
	var rate, peakrate float64
	var out string

	args = append([]string{"iperf3"}, args...)

	for i := range retryNum {
		// Use i+1 when logging to begin counting from 1, not 0
		logrus.Infof("retryIperf3Client: Retry %d of %d", i+1, retryNum)
		out, err = w.ExecOutput(args...)
		if err != nil {
			time.Sleep(retryInterval)
			continue
		}
		rate, peakrate, err = parseIperf3JsonOutput(out)
		if err != nil || rate == 0 || peakrate == 0 {
			time.Sleep(retryInterval)
			continue
		}
		break
	}

	if err != nil {
		return 0.0, 0.0, fmt.Errorf("retryIperf3Client error: %w", err)
	}

	return rate, peakrate, nil
}

// parseIperf2Output parses the output from 'iperf2' and returns
// the whole test duration's rate in bits per second and possibly
// an error.
func parseIperf2Output(output string) (float64, error) {
	var err error
	var rate float64

	logrus.WithFields(logrus.Fields{"output": output}).Infof("Starting parseIperf2Output")

	// Regex to find the bandwidth line under "Server Report"
	re := regexp.MustCompile(`Server Report:\s*\n(?:.*\n){1,2}\[\s*\d+\]\s+[^\n]*?(\d+(?:\.\d+)?\s*[KMG]?bits/sec)`)
	match := re.FindStringSubmatch(output)
	if len(match) == 0 {
		return 0.0, fmt.Errorf("failed to find rate in iperf2 output")
	}
	rateLine := match[1]

	// Regex to extract number and unit from the bandwidth value
	rateRe := regexp.MustCompile(`([\d.]+)\s*([KMG])?bits/sec`)
	rateMatch := rateRe.FindStringSubmatch(rateLine)
	if len(rateMatch) < 2 {
		return 0.0, fmt.Errorf("could not parse rate value")
	}
	num, err := strconv.ParseFloat(rateMatch[1], 64)
	if err != nil {
		return 0.0, fmt.Errorf("error converting rate: %w", err)
	}

	multiplier := 1.0
	if len(rateMatch) >= 3 {
		switch strings.ToUpper(rateMatch[2]) {
		case "K":
			multiplier = 1e3
		case "M":
			multiplier = 1e6
		case "G":
			multiplier = 1e9
		}
	}

	rate = num * multiplier

	logrus.WithFields(logrus.Fields{"rate": rate, "output": output}).Infof("Finished parseIperf2Output")

	return rate, nil
}

// retryIperf2Client retries running the 'iperf2' client until it successfully can return a rate, or fails if it
// cannot after retryNum tries.
func retryIperf2Client(w *workload.Workload, retryNum int, retryInterval time.Duration, args ...string) (float64, error) {
	var err error
	var rate float64
	var out string

	args = append([]string{"iperf"}, args...)

	for i := range retryNum {
		// Use i+1 when logging to begin counting from 1, not 0
		logrus.Infof("retryIperf2Client: Retry %d of %d", i+1, retryNum)
		out, err = w.ExecOutput(args...)
		if err != nil {
			time.Sleep(retryInterval)
			continue
		}
		rate, err = parseIperf2Output(out)
		if err != nil || rate == 0 {
			time.Sleep(retryInterval)
			continue
		}
		break
	}

	if err != nil {
		return 0.0, fmt.Errorf("retryIperf2Client error: %w", err)
	}

	return rate, nil
}

func hexStringToBytes(s string) []byte {
	parts := strings.Fields(s)
	bytes := make([]byte, len(parts))
	for i, part := range parts {
		val, err := strconv.ParseUint(strings.Replace(part, "0x", "", 1), 16, 8)
		Expect(err).NotTo(HaveOccurred())
		bytes[i] = byte(val)
	}
	return bytes
}

func bytesToHexString(bytes []byte) string {
	str := []string{}
	for i := range bytes {
		str = append(str, fmt.Sprintf("0x%02x", bytes[i]))
	}
	return strings.Join(str, " ")
}
