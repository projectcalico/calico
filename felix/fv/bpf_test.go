// Copyright (c) 2021-2026 Tigera, Inc. All rights reserved.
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
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	log "github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/projectcalico/calico/felix/bpf/bpfdefs"
	"github.com/projectcalico/calico/felix/bpf/nat"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/containers"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/utils"
	"github.com/projectcalico/calico/felix/fv/workload"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	client "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
)

// We run with and without connection-time load balancing for a couple of reasons:
//   - We can only test the non-connection time NAT logic (and node ports) with it disabled.
//   - Since the connection time program applies to the whole host, the different felix nodes actually share the
//     connection-time program.  This is a bit of a broken test but it's better than nothing since all felix nodes
//     should be programming the same NAT mappings.
var (
	_ = describeBPFTests(withProto("tcp"), withConnTimeLoadBalancingEnabled(), withNonProtocolDependentTests())
	_ = describeBPFTests(withProto("udp"), withConnTimeLoadBalancingEnabled())
	_ = describeBPFTests(withProto("tcp"), withConnTimeLoadBalancingEnabled(), withNonProtocolDependentTests(), withIPFamily(6))
	_ = describeBPFTests(withProto("udp"), withConnTimeLoadBalancingEnabled(), withIPFamily(6))
	_ = describeBPFTests(withProto("udp"), withConnTimeLoadBalancingEnabled(), withUDPUnConnected())
	_ = describeBPFTests(withProto("tcp"))
	_ = describeBPFTests(withProto("tcp"), withIPFamily(6))
	_ = describeBPFTests(withProto("udp"))
	_ = describeBPFTests(withProto("udp"), withUDPUnConnected())
	_ = describeBPFTests(withProto("udp"), withUDPConnectedRecvMsg(), withConnTimeLoadBalancingEnabled())
	_ = describeBPFTests(withTunnel("ipip"), withProto("tcp"), withConnTimeLoadBalancingEnabled())
	_ = describeBPFTests(withTunnel("ipip"), withProto("udp"), withConnTimeLoadBalancingEnabled())
	_ = describeBPFTests(withTunnel("ipip"), withProto("tcp"))
	_ = describeBPFTests(withTunnel("ipip"), withProto("udp"))
	_ = describeBPFTests(withProto("tcp"), withDSR())
	_ = describeBPFTests(withProto("udp"), withDSR())
	_ = describeBPFTests(withTunnel("ipip"), withProto("tcp"), withDSR())
	_ = describeBPFTests(withTunnel("ipip"), withProto("udp"), withDSR())
	_ = describeBPFTests(withTunnel("wireguard"), withProto("tcp"))
	_ = describeBPFTests(withTunnel("wireguard"), withProto("tcp"), withConnTimeLoadBalancingEnabled())
	_ = describeBPFTests(withTunnel("vxlan"), withProto("tcp"))
	_ = describeBPFTests(withTunnel("vxlan"), withProto("tcp"), withConnTimeLoadBalancingEnabled())
	_ = describeBPFTests(withTunnel("vxlan"), withProto("tcp"), withConnTimeLoadBalancingEnabled(), withIPFamily(6))
)

// Run a stripe of tests with BPF logging disabled since the compiler tends to optimise the code differently
// with debug disabled and that can lead to verifier issues.
var _ = describeBPFTests(withProto("tcp"),
	withConnTimeLoadBalancingEnabled(),
	withBPFLogLevel("off"))

type bpfTestOptions struct {
	connTimeEnabled bool
	protocol        string
	udpUnConnected  bool
	bpfLogLevel     string
	tunnel          string
	dsr             bool
	udpConnRecvMsg  bool
	nonProtoTests   bool
	ipv6            bool
}

type bpfTestOpt func(opts *bpfTestOptions)

func withIPFamily(family int) bpfTestOpt {
	return func(opts *bpfTestOptions) {
		if family == 6 {
			opts.ipv6 = true
		} else {
			opts.ipv6 = false
		}
	}
}

func withProto(proto string) bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.protocol = proto
	}
}

func withConnTimeLoadBalancingEnabled() bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.connTimeEnabled = true
	}
}

func withNonProtocolDependentTests() bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.nonProtoTests = true
	}
}

func withBPFLogLevel(level string) bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.bpfLogLevel = level
	}
}

func withTunnel(tunnel string) bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.tunnel = tunnel
	}
}

func withUDPUnConnected() bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.udpUnConnected = true
	}
}

func withDSR() bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.dsr = true
	}
}

func withUDPConnectedRecvMsg() bpfTestOpt {
	return func(opts *bpfTestOptions) {
		opts.udpConnRecvMsg = true
	}
}

func BPFMode() bool {
	return os.Getenv("FELIX_FV_ENABLE_BPF") == "true"
}

func BPFAttachType() string {
	return strings.ToLower(os.Getenv("FELIX_FV_BPFATTACHTYPE"))
}

// bpfProgPinDir returns the BPF program pin directory for the current
// attach mode.  Netkit-attached workload programs are pinned under
// NetkitPinDir; TCX ones use TcxPinDir.
func bpfProgPinDir() string {
	if infrastructure.NetkitAttachMode() {
		return bpfdefs.NetkitPinDir
	}
	return bpfdefs.TcxPinDir
}

// bpfTestContext is what describeBPFTests' specs share: config fixed per variant, plus per-spec state.
type bpfTestContext struct {
	bpfTestConfig
	*bpfSpecState
}

// bpfTestConfig is set while the spec tree is built and stays fixed for the variant.
type bpfTestConfig struct {
	testOpts                 bpfTestOptions
	testIfTCP                bool
	testIfNotUDPUConnected   bool
	family                   string
	numericProto             uint8
	containerIP              func(c *containers.Container) string
	felixIP                  func(f int) string
	ipMask                   func() string
	createPolicy             func(policy *api.GlobalNetworkPolicy) *api.GlobalNetworkPolicy
	updatePolicy             func(policy *api.GlobalNetworkPolicy) *api.GlobalNetworkPolicy
	clusterIP                string
	extIP                    string
	excludeSvcIP             string
	loIP                     string
	npPort                   uint16
	testSvcExtIP0            string
	testSvcExtIP1            string
	setupCluster             func(numNodes int)
	createPolicyAllowRegular func() *api.GlobalNetworkPolicy
	nodePortTestService      func(extLocal, intLocal bool) *v1.Service
}

// bpfSpecState is reset before every spec so nothing leaks between specs.
type bpfSpecState struct {
	infra          infrastructure.DatastoreInfra
	tc             infrastructure.TopologyContainers
	calicoClient   client.Interface
	cc             *Checker
	externalClient *containers.Container
	deadWorkload   *workload.Workload
	options        infrastructure.TopologyOptions
	w              [][2]*workload.Workload
	hostW          []*workload.Workload
	pol            *api.GlobalNetworkPolicy
	k8sClient      *kubernetes.Clientset
}

func describeBPFTests(opts ...bpfTestOpt) bool {
	if !BPFMode() {
		// Non-BPF run.
		return true
	}

	bt := &bpfTestContext{}

	bt.testOpts = bpfTestOptions{
		bpfLogLevel: "debug",
		tunnel:      "none",
	}
	for _, o := range opts {
		o(&bt.testOpts)
	}

	bt.testIfTCP = bt.testOpts.protocol == "tcp"
	bt.testIfNotUDPUConnected = (!bt.testOpts.udpUnConnected)

	protoExt := ""
	if bt.testOpts.udpUnConnected {
		protoExt = "-unconnected"
	}
	if bt.testOpts.udpConnRecvMsg {
		protoExt = "-conn-recvmsg"
	}

	bt.family = "ipv4"
	if bt.testOpts.ipv6 {
		bt.family = "ipv6"
	}

	desc := fmt.Sprintf("_BPF_ _BPF-SAFE_ BPF tests (%s %s%s, ct=%v, log=%s, tunnel=%s, dsr=%v)",
		bt.family,
		bt.testOpts.protocol, protoExt, bt.testOpts.connTimeEnabled,
		bt.testOpts.bpfLogLevel, bt.testOpts.tunnel, bt.testOpts.dsr,
	)
	return infrastructure.DatastoreDescribe(desc, []apiconfig.DatastoreType{apiconfig.Kubernetes}, func(getInfra infrastructure.InfraFactory) {

		bt.containerIP = func(c *containers.Container) string {
			if bt.testOpts.ipv6 {
				return c.IPv6
			}
			return c.IP
		}

		bt.felixIP = func(f int) string {
			return bt.containerIP(bt.tc.Felixes[f].Container)
		}

		bt.ipMask = func() string {
			if bt.testOpts.ipv6 {
				return "128"
			}
			return "32"
		}

		switch bt.testOpts.protocol {
		case "tcp":
			bt.numericProto = 6
		case "udp":
			bt.numericProto = 17
		default:
			Fail("bad protocol option")
		}

		BeforeEach(func() {
			bt.bpfSpecState = &bpfSpecState{}

			iOpts := []infrastructure.CreateOption{}
			if bt.testOpts.ipv6 {
				iOpts = append(iOpts,
					infrastructure.K8sWithIPv6(),
					infrastructure.K8sWithAPIServerBindAddress("::"),
					infrastructure.K8sWithServiceClusterIPRange("dead:beef::abcd:0:0:0/112"),
				)
			}

			bt.infra = getInfra(iOpts...)

			bt.cc = &Checker{
				CheckSNAT: true,
			}
			bt.cc.Protocol = bt.testOpts.protocol
			if bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected {
				bt.cc.Protocol += "-noconn"
			}
			if bt.testOpts.protocol == "udp" && bt.testOpts.udpConnRecvMsg {
				bt.cc.Protocol += "-recvmsg"
			}

			bt.options = infrastructure.DefaultTopologyOptions()
			bt.options.EnableIPv6 = bt.testOpts.ipv6
			bt.options.FelixLogSeverity = "Debug"
			bt.options.NATOutgoingEnabled = true
			bt.options.AutoHEPsEnabled = true
			// override IPIP being enabled by default
			bt.options.IPIPMode = api.IPIPModeNever
			switch bt.testOpts.tunnel {
			case "none":
				// Felix must program unencap routes.
			case "ipip":
				bt.options.IPIPStrategy = infrastructure.NewDefaultTunnelStrategy(bt.options.IPPoolCIDR, bt.options.IPv6PoolCIDR)
				bt.options.IPIPMode = api.IPIPModeAlways
				if bt.testOpts.ipv6 {
					// SimulateBIRDRoutes makes the topology set
					// FELIX_ProgramClusterRoutes=Disabled for us.
					bt.options.SimulateBIRDRoutes = true
				}
			case "vxlan":
				bt.options.VXLANMode = api.VXLANModeAlways
				bt.options.VXLANStrategy = infrastructure.NewDefaultTunnelStrategy(bt.options.IPPoolCIDR, bt.options.IPv6PoolCIDR)
			case "wireguard":
				if bt.testOpts.ipv6 {
					// Allocate tunnel address for Wireguard.
					bt.options.WireguardEnabledV6 = true
					// Enable Wireguard.
					bt.options.ExtraEnvVars["FELIX_WIREGUARDENABLEDV6"] = "true"
				} else {
					// Allocate tunnel address for Wireguard.
					bt.options.WireguardEnabled = true
					// Enable Wireguard.
					bt.options.ExtraEnvVars["FELIX_WIREGUARDENABLED"] = "true"
				}
			default:
				Fail("bad tunnel option")
			}
			if bt.testOpts.tunnel != "none" {
				// Avoid felix restart mid-test, wait for the node resource to be created before starting Felix.
				bt.options.DelayFelixStart = true
				bt.options.TriggerDelayedFelixStart = true
			}
			bt.options.ExtraEnvVars["FELIX_BPFMapSizeConntrackScaling"] = "Disabled"
			// Exercise the no-tunnel-IP path; the BPF route dump expectations
			// and other assertions in describeBPFTests are written for that mode.
			bt.options.ExtraEnvVars["FELIX_BPFOverlayHostSourceIP"] = "HostAddress"
			bt.options.ExtraEnvVars["FELIX_BPFLogLevel"] = fmt.Sprint(bt.testOpts.bpfLogLevel)
			bt.options.ExtraEnvVars["FELIX_BPFConntrackLogLevel"] = fmt.Sprint(bt.testOpts.bpfLogLevel)
			bt.options.ExtraEnvVars["FELIX_BPFProfiling"] = "Enabled"
			bt.options.ExtraEnvVars["FELIX_PrometheusMetricsEnabled"] = "true"
			bt.options.ExtraEnvVars["FELIX_PrometheusMetricsHost"] = "0.0.0.0"
			if bt.testOpts.dsr {
				bt.options.ExtraEnvVars["FELIX_BPFExternalServiceMode"] = "dsr"
			}
			// ACCEPT is what is set by our manifests and operator by default.
			bt.options.ExtraEnvVars["FELIX_DefaultEndpointToHostAction"] = "ACCEPT"
			bt.options.ExternalIPs = true
			bt.options.ExtraEnvVars["FELIX_BPFExtToServiceConnmark"] = "0x80"
			bt.options.ExtraEnvVars["FELIX_HEALTHENABLED"] = "true"
			bt.options.ExtraEnvVars["FELIX_BPFDSROptoutCIDRs"] = "245.245.0.0/16,beaf::dead/64"
			if !bt.testOpts.ipv6 {
				bt.options.ExtraEnvVars["FELIX_HEALTHHOST"] = "0.0.0.0"
			} else {
				bt.options.ExtraEnvVars["FELIX_IPV6SUPPORT"] = "true"
				bt.options.ExtraEnvVars["FELIX_HEALTHHOST"] = "::"
			}

			felixConfig := api.NewFelixConfiguration()
			felixConfig.SetName("default")
			felixConfig.Spec = api.FelixConfigurationSpec{
				BPFIPFragTimeout: &metav1.Duration{Duration: 2 * time.Second},
			}

			if bt.testOpts.protocol == "tcp" {
				filters := map[string]string{"all": "tcp or (udp port 4789)"}
				tcpResetTimeout := api.BPFConntrackTimeout("5s")
				felixConfig.Spec.BPFLogFilters = &filters
				felixConfig.Spec.BPFConntrackTimeouts = &api.BPFConntrackTimeouts{
					TCPResetSeen: &tcpResetTimeout,
				}
				if bt.testOpts.connTimeEnabled {
					felixConfig.Spec.BPFCTLBLogFilter = "all"
				}
			}
			bt.options.InitialFelixConfiguration = felixConfig

			if !bt.testOpts.connTimeEnabled {
				bt.options.ExtraEnvVars["FELIX_BPFConnectTimeLoadBalancing"] = string(api.BPFConnectTimeLBDisabled)
				bt.options.ExtraEnvVars["FELIX_BPFHostNetworkedNATWithoutCTLB"] = string(api.BPFHostNetworkedNATEnabled)
				if bt.testOpts.protocol == "udp" {
					bt.options.ExtraEnvVars["FELIX_BPFConnectTimeLoadBalancing"] = string(api.BPFConnectTimeLBTCP)
				}
			} else {
				bt.options.ExtraEnvVars["FELIX_BPFConnectTimeLoadBalancing"] = string(api.BPFConnectTimeLBEnabled)
				bt.options.ExtraEnvVars["FELIX_BPFHostNetworkedNATWithoutCTLB"] = string(api.BPFHostNetworkedNATDisabled)
				if bt.testOpts.protocol == "tcp" {
					bt.options.ExtraEnvVars["FELIX_BPFConnectTimeLoadBalancing"] = string(api.BPFConnectTimeLBTCP)
				}
			}
			bt.options.ExtraEnvVars["FELIX_BPFMaglevMaxServices"] = "50"
			bt.options.ExtraEnvVars["FELIX_BPFMaglevMaxEndpointsPerService"] = "20"
		})

		JustAfterEach(func() {
			if CurrentSpecReport().Failed() {
				var (
					currBpfsvcs   []nat.MapMem
					currBpfeps    []nat.BackendMapMem
					currBpfsvcsV6 []nat.MapMemV6
					currBpfepsV6  []nat.BackendMapMemV6
				)

				if bt.testOpts.ipv6 {
					currBpfsvcsV6, currBpfepsV6, _ = dumpNATmapsV6(bt.tc.Felixes)
				} else {
					currBpfsvcs, currBpfeps, _ = dumpNATmaps(bt.tc.Felixes)
				}

				for i, felix := range bt.tc.Felixes {
					felix.Exec("conntrack", "-L")
					felix.Exec("calico-bpf", "policy", "dump", "cali8d1e69e5f89", "all", "--asm")
					if bt.testOpts.ipv6 {
						felix.Exec("conntrack", "-L", "-f", "ipv6")
						felix.Exec("ip6tables-save", "-c")
						felix.Exec("ip", "-6", "link")
						felix.Exec("ip", "-6", "addr")
						felix.Exec("ip", "-6", "rule")
						felix.Exec("ip", "-6", "route")
						felix.Exec("ip", "-6", "route", "show", "table", "1")
						felix.Exec("ip", "-6", "neigh")
						felix.Exec("calico-bpf", "-6", "ipsets", "dump")
						felix.Exec("calico-bpf", "-6", "routes", "dump")
						felix.Exec("calico-bpf", "-6", "nat", "dump")
						felix.Exec("calico-bpf", "-6", "nat", "aff")
						felix.Exec("calico-bpf", "-6", "conntrack", "dump", "--raw")
						felix.Exec("calico-bpf", "-6", "arp", "dump")
					} else {
						if NFTMode() {
							logNFTDiags(felix)
						} else {
							felix.Exec("iptables-save", "-c")
						}
						felix.Exec("ip", "link")
						felix.Exec("ip", "-d", "link", "show", "vxlan.calico")
						felix.Exec("ip", "addr")
						felix.Exec("ip", "rule")
						felix.Exec("ip", "route")
						felix.Exec("ip", "neigh")
						felix.Exec("bridge", "fdb", "show", "dev", "vxlan.calico")
						felix.Exec("arp")
						felix.Exec("calico-bpf", "ipsets", "dump")
						felix.Exec("calico-bpf", "routes", "dump")
						felix.Exec("calico-bpf", "nat", "dump")
						felix.Exec("calico-bpf", "nat", "aff")
						felix.Exec("calico-bpf", "conntrack", "dump", "--raw")
						felix.Exec("calico-bpf", "arp", "dump")
					}
					felix.Exec("calico-bpf", "counters", "dump")
					felix.Exec("calico-bpf", "ifstate", "dump")
					if bt.testOpts.ipv6 {
						log.Infof("[%d]FrontendMapV6: %+v", i, currBpfsvcsV6[i])
						log.Infof("[%d]NATBackendV6: %+v", i, currBpfepsV6[i])
						log.Infof("[%d]SendRecvMapV6: %+v", i, dumpSendRecvMapV6(felix))
					} else {
						log.Infof("[%d]FrontendMap: %+v", i, currBpfsvcs[i])
						log.Infof("[%d]NATBackend: %+v", i, currBpfeps[i])
						log.Infof("[%d]SendRecvMap: %+v", i, dumpSendRecvMap(felix))
					}
				}
				if bt.externalClient != nil {
					bt.externalClient.Exec("ip", "route", "show", "cached")
				}
			}
		})

		bt.createPolicy = func(policy *api.GlobalNetworkPolicy) *api.GlobalNetworkPolicy {
			log.WithField("policy", dumpResource(policy)).Info("Creating policy")
			policy, err := bt.calicoClient.GlobalNetworkPolicies().Create(utils.Ctx, policy, utils.NoOptions)
			Expect(err).NotTo(HaveOccurred())
			return policy
		}

		bt.updatePolicy = func(policy *api.GlobalNetworkPolicy) *api.GlobalNetworkPolicy {
			log.WithField("policy", dumpResource(policy)).Info("Updating policy")
			policy, err := bt.calicoClient.GlobalNetworkPolicies().Update(utils.Ctx, policy, utils.NoOptions)
			Expect(err).NotTo(HaveOccurred())
			return policy
		}

		bpfSingleNodeTests(bt)

		bt.clusterIP = "10.101.0.10"
		bt.extIP = "10.1.2.3"
		bt.excludeSvcIP = "10.101.0.222"
		bt.loIP = "5.6.5.6"

		if bt.testOpts.ipv6 {
			bt.clusterIP = "dead:beef::abcd:0:0:10"
			bt.extIP = "dead:beef::abcd:1:2:3"
			bt.excludeSvcIP = "dead:beef::abcd:0:0:222"
			bt.loIP = "dead:beef::abcd:0:5656:5656"
		}

		bt.npPort = uint16(30333)
		bt.testSvcExtIP0 = "10.123.0.0"
		bt.testSvcExtIP1 = "10.123.0.1"
		if bt.testOpts.ipv6 {
			bt.testSvcExtIP0 = net.ParseIP("dead:beef::123:0:0:0").String()
			bt.testSvcExtIP1 = net.ParseIP("dead:beef::123:0:0:1").String()
		}

		bt.setupCluster = func(numNodes int) {
			bt.w = make([][2]*workload.Workload, numNodes)
			bt.hostW = make([]*workload.Workload, numNodes)
			bt.tc, bt.calicoClient = infrastructure.StartNNodeTopology(numNodes, bt.options, bt.infra)

			addWorkload := func(run bool, ii, wi, port int, labels map[string]string) *workload.Workload {
				if labels == nil {
					labels = make(map[string]string)
				}

				wIP := fmt.Sprintf("10.65.%d.%d", ii, wi+2)
				if bt.testOpts.ipv6 {
					wIP = net.ParseIP(fmt.Sprintf("dead:beef::%d:%d", ii, wi+2)).String()
				}
				wName := fmt.Sprintf("w%d%d", ii, wi)

				if bt.options.UseIPPools {
					infrastructure.AssignIP(wName, wIP, bt.tc.Felixes[ii].Hostname, bt.calicoClient)
				}
				w := workload.New(bt.tc.Felixes[ii], wName, "default",
					wIP, strconv.Itoa(port), bt.testOpts.protocol)

				labels["name"] = w.Name
				labels["workload"] = "regular"

				w.WorkloadEndpoint.Labels = labels
				if run {
					err := w.Start(bt.infra)
					Expect(err).NotTo(HaveOccurred())
					w.ConfigureInInfra(bt.infra)
				}
				return w
			}

			// Start a host networked workload on each host for connectivity checks.
			for ii := range bt.tc.Felixes {
				// We tell each host-networked workload to open:
				// TODO: Copied from another test
				// - its normal (uninteresting) port, 8055
				// - port 2379, which is both an inbound and an outbound failsafe port
				// - port 22, which is an inbound failsafe port.
				// This allows us to test the interaction between do-not-track policy and failsafe
				// ports.
				bt.hostW[ii] = workload.Run(
					bt.tc.Felixes[ii],
					fmt.Sprintf("host%d", ii),
					"default",
					bt.felixIP(ii), // Same IP as felix means "run in the host's namespace"
					"8055",
					bt.testOpts.protocol)

				bt.hostW[ii].WorkloadEndpoint.Labels = map[string]string{"name": bt.hostW[ii].Name}
				bt.hostW[ii].ConfigureInInfra(bt.infra)

				// Two workloads on each host so we can check the same host and other host cases.
				bt.w[ii][0] = addWorkload(true, ii, 0, 8055, map[string]string{"port": "8055"})
				bt.w[ii][1] = addWorkload(true, ii, 1, 8056, nil)
			}

			// Create a workload on node 0 that does not run, but we can use it to set up paths
			bt.deadWorkload = addWorkload(false, 0, 2, 8057, nil)

			// We will use this container to model an external client trying to connect into
			// workloads on a host.  Create a route in the container for the workload CIDR.
			// TODO: Copied from another test
			bt.externalClient = infrastructure.RunExtClientWithOpts(bt.infra, "ext-client", infrastructure.ExtClientOpts{
				IPv6Enabled: bt.testOpts.ipv6,
			})

			err := bt.infra.AddDefaultDeny()
			Expect(err).NotTo(HaveOccurred())
			if !bt.options.TestManagesBPF {
				ensureAllNodesBPFProgramsAttached(bt.tc.Felixes)
				for _, f := range bt.tc.Felixes {
					felixReady := func() int {
						return healthStatus(bt.containerIP(f.Container), "9099", "readiness")
					}
					Eventually(felixReady, "10s", "500ms").Should(BeGood())
				}
			}
		}

		bt.createPolicyAllowRegular = func() *api.GlobalNetworkPolicy {
			pol := api.NewGlobalNetworkPolicy()
			pol.Namespace = "fv"
			pol.Name = "policy-1"
			pol.Spec.Ingress = []api.Rule{
				{
					Action: "Allow",
					Source: api.EntityRule{
						Selector: "workload=='regular'",
					},
				},
			}
			pol.Spec.Egress = []api.Rule{
				{
					Action: "Allow",
					Source: api.EntityRule{
						Selector: "workload=='regular'",
					},
				},
			}
			pol.Spec.Selector = "workload=='regular'"
			return bt.createPolicy(pol)
		}

		bt.nodePortTestService = func(extLocal, intLocal bool) *v1.Service {
			svc := k8sService("test-service", bt.clusterIP, bt.w[0][0], 80, 8055, int32(bt.npPort), bt.testOpts.protocol)
			svc.Spec.ExternalIPs = []string{bt.testSvcExtIP0, bt.testSvcExtIP1}
			if extLocal {
				svc.Spec.ExternalTrafficPolicy = v1.ServiceExternalTrafficPolicyTypeLocal
			}
			if intLocal {
				internalLocal := v1.ServiceInternalTrafficPolicyLocal
				svc.Spec.InternalTrafficPolicy = &internalLocal
			}
			return svc
		}

		Describe("with a 2 node cluster", func() {
			BeforeEach(func() {
				bt.setupCluster(2)
			})

			bpfTwoNodeBasicTests(bt)

			Context("with a policy allowing ingress to w[0][0] from all regular workloads", func() {

				BeforeEach(func() {
					bt.pol = bt.createPolicyAllowRegular()
					bt.k8sClient = bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
				})

				bpfPolicyConnectivityTests(bt)

				bpfLoadBalancerServiceTests(bt)

				bpfClusterIPServiceTests(bt)

				bpfNodePortTests(bt)

				bpfICMPTests(bt)
			})

			bpfHostNetworkedServiceTests(bt)
		})

		bpfThreeNodeTests(bt)

		bpfEnableTests(bt)

		bpfHostInterfaceTests(bt)

		bpfRPFStrictTests(bt)
	})
}
