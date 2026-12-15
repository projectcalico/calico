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
	"context"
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
	options2 "github.com/projectcalico/calico/libcalico-go/lib/options"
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

// bpfTestContext is the per-variant state that describeBPFTests' specs share.
type bpfTestContext struct {
	testOpts                 bpfTestOptions
	testIfTCP                bool
	testIfNotUDPUConnected   bool
	family                   string
	infra                    infrastructure.DatastoreInfra
	tc                       infrastructure.TopologyContainers
	calicoClient             client.Interface
	cc                       *Checker
	externalClient           *containers.Container
	deadWorkload             *workload.Workload
	options                  infrastructure.TopologyOptions
	numericProto             uint8
	containerIP              func(c *containers.Container) string
	felixIP                  func(f int) string
	ipMask                   func() string
	createPolicy             func(policy *api.GlobalNetworkPolicy) *api.GlobalNetworkPolicy
	updatePolicy             func(policy *api.GlobalNetworkPolicy) *api.GlobalNetworkPolicy
	w                        [][2]*workload.Workload
	hostW                    []*workload.Workload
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
	pol                      *api.GlobalNetworkPolicy
	k8sClient                *kubernetes.Clientset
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
				bt.externalClient.Exec("ip", "route", "show", "cached")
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
		_ = bt.updatePolicy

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
			_ = bt.externalClient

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

		bpfHostInterfaceTests(bt)

		bpfRPFStrictTests(bt)
	})
}
