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
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	log "github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"

	"github.com/projectcalico/calico/felix/bpf"
	"github.com/projectcalico/calico/felix/bpf/bpfdefs"
	"github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/conntrack/timeouts"
	"github.com/projectcalico/calico/felix/bpf/ifstate"
	"github.com/projectcalico/calico/felix/bpf/ipfrags"
	"github.com/projectcalico/calico/felix/bpf/ipsets"
	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/nat"
	"github.com/projectcalico/calico/felix/bpf/proxy"
	. "github.com/projectcalico/calico/felix/fv/connectivity"
	"github.com/projectcalico/calico/felix/fv/containers"
	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/felix/fv/tcpdump"
	"github.com/projectcalico/calico/felix/fv/utils"
	"github.com/projectcalico/calico/felix/fv/workload"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	client "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	options2 "github.com/projectcalico/calico/libcalico-go/lib/options"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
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

		Describe("with a single node and an allow-all policy", func() {
			var (
				hostW   *workload.Workload
				w       [2]*workload.Workload
				wepCopy [2]*internalapi.WorkloadEndpoint
			)

			if !bt.testOpts.connTimeEnabled {
				// These tests don't depend on NAT.
				return
			}

			if bt.testOpts.tunnel != "none" {
				// Single node so tunnel doesn't matter.
				return
			}

			JustBeforeEach(func() {
				bt.tc, bt.calicoClient = infrastructure.StartNNodeTopology(1, bt.options, bt.infra)
				hostW = workload.Run(
					bt.tc.Felixes[0],
					"host",
					"default",
					bt.felixIP(0), // Same IP as felix means "run in the host's namespace"
					"8055",
					bt.testOpts.protocol)

				// Start a couple of workloads so we can check workload-to-workload and workload-to-host.
				for i := range 2 {
					wIP := fmt.Sprintf("10.65.0.%d", i+2)
					if bt.testOpts.ipv6 {
						wIP = fmt.Sprintf("dead:beef::%d", i+2)
					}
					w[i] = workload.Run(bt.tc.Felixes[0], fmt.Sprintf("w%d", i), "default", wIP, "8055", bt.testOpts.protocol)
					w[i].WorkloadEndpoint.Labels = map[string]string{"name": w[i].Name}
					// WEP gets clobbered when we add it to the datastore, take a copy so we can re-create the WEP.
					wepCopy[i] = w[i].WorkloadEndpoint
					w[i].ConfigureInInfra(bt.infra)
				}

				err := bt.infra.AddDefaultDeny()
				Expect(err).NotTo(HaveOccurred())

				ensureBPFProgramsAttached(bt.tc.Felixes[0])

				pol := api.NewGlobalNetworkPolicy()
				pol.Namespace = "fv"
				pol.Name = "policy-1"
				if true || bt.testOpts.bpfLogLevel == "info" {
					pol.Spec.Ingress = []api.Rule{{Action: "Log"}, {Action: "Allow"}}
					pol.Spec.Egress = []api.Rule{{Action: "Log"}, {Action: "Allow"}}
				} else {
					pol.Spec.Ingress = []api.Rule{{Action: "Allow"}}
					pol.Spec.Egress = []api.Rule{{Action: "Allow"}}
				}
				pol.Spec.Selector = "all()"

				pol = bt.createPolicy(pol)
				Eventually(func() bool {
					return bpfCheckIfGlobalNetworkPolicyProgrammed(bt.tc.Felixes[0], w[0].InterfaceName, "ingress", "policy-1", "allow", true)
				}, "5s", "200ms").Should(BeTrue())
				Eventually(func() bool {
					return bpfCheckIfGlobalNetworkPolicyProgrammed(bt.tc.Felixes[0], w[0].InterfaceName, "egress", "policy-1", "allow", true)
				}, "5s", "200ms").Should(BeTrue())
				Eventually(func() bool {
					return bpfCheckIfGlobalNetworkPolicyProgrammed(bt.tc.Felixes[0], w[1].InterfaceName, "ingress", "policy-1", "allow", true)
				}, "5s", "200ms").Should(BeTrue())
				Eventually(func() bool {
					return bpfCheckIfGlobalNetworkPolicyProgrammed(bt.tc.Felixes[0], w[1].InterfaceName, "egress", "policy-1", "allow", true)
				}, "5s", "200ms").Should(BeTrue())
			})

			if bt.testOpts.bpfLogLevel == "debug" && bt.testOpts.protocol == "tcp" {
				Describe("with custom IptablesMarkMask", func() {
					BeforeEach(func() {
						// Disable core dumps, we know we're about to cause a panic.
						bt.options.FelixCoreDumpsEnabled = false
					})

					It("0xffff000 not covering BPF bits should panic", func() {
						bt.tc.Felixes[0].PanicExpected = true
						panicC := bt.tc.Felixes[0].WatchStdoutFor(regexp.MustCompile("PANIC.*IptablesMarkMask/NftablesMarkMask doesn't cover bits that are used"))

						fc, err := bt.calicoClient.FelixConfigurations().Get(context.Background(), "default", options2.GetOptions{})
						felixConfigExists := err == nil
						if !felixConfigExists {
							fc = api.NewFelixConfiguration()
						}
						fc.Name = "default"
						mark := int64(0x0ffff000)
						fc.Spec.IptablesMarkMask = &mark
						fc.Spec.NftablesMarkMask = &mark
						if felixConfigExists {
							_, err = bt.calicoClient.FelixConfigurations().Update(context.Background(), fc, options2.SetOptions{})
						} else {
							fc, err = bt.calicoClient.FelixConfigurations().Create(context.Background(), fc, options2.SetOptions{})
						}
						Expect(err).NotTo(HaveOccurred())

						Eventually(panicC, "5s", "100ms").Should(BeClosed())
					})

					It("0xfff00000 only covering BPF bits should panic", func() {
						bt.tc.Felixes[0].PanicExpected = true
						panicC := bt.tc.Felixes[0].WatchStdoutFor(regexp.MustCompile("PANIC.*Not enough mark bits available"))

						fc, err := bt.calicoClient.FelixConfigurations().Get(context.Background(), "default", options2.GetOptions{})
						felixConfigExists := err == nil
						if !felixConfigExists {
							fc = api.NewFelixConfiguration()
						}
						fc.Name = "default"
						mark := int64(0xfff00000)
						fc.Spec.IptablesMarkMask = &mark
						fc.Spec.NftablesMarkMask = &mark
						if felixConfigExists {
							_, err = bt.calicoClient.FelixConfigurations().Update(context.Background(), fc, options2.SetOptions{})
						} else {
							fc, err = bt.calicoClient.FelixConfigurations().Create(context.Background(), fc, options2.SetOptions{})
						}
						Expect(err).NotTo(HaveOccurred())

						Eventually(panicC, "5s", "100ms").Should(BeClosed())
					})
				})
			}

			if bt.testOpts.bpfLogLevel == "debug" && bt.testOpts.protocol == "udp" && !bt.testOpts.ipv6 {
				It("udp should have connectivity after a service is recreated", func() {
					clusterIP := "10.101.123.1"

					tcpdump := w[0].AttachTCPDump()
					tcpdump.SetLogEnabled(true)
					tcpdump.AddMatcher("udp-be",
						regexp.MustCompile(fmt.Sprintf("%s\\.12345 > %s\\.8055: \\[udp sum ok\\] UDP", w[1].IP, w[0].IP)))
					tcpdump.Start(bt.infra, "-vvv", "udp")

					// Just to create the wrong normal entry to the service
					_, err := w[1].RunCmd("pktgen", w[1].IP, clusterIP, "udp",
						"--port-src", "12345", "--port-dst", "80")
					Expect(err).NotTo(HaveOccurred())

					// Make sure we got normal conntrack to service
					ct := dumpCTMapsAny(4, bt.tc.Felixes[0])
					k1 := conntrack.NewKey(17, net.ParseIP(w[1].IP), 12345, net.ParseIP(clusterIP), 80)
					k2 := conntrack.NewKey(17, net.ParseIP(clusterIP), 80, net.ParseIP(w[1].IP), 12345)

					if v, ok := ct[k1]; ok {
						Expect(v.Type() == conntrack.TypeNormal)
					} else if v, ok := ct[k2]; ok {
						Expect(v.Type() == conntrack.TypeNormal)
					} else {
						Fail("No TypeNormal ct entry")
					}

					// Make sure the packet did not reach the backend (yet)
					Consistently(func() int { return tcpdump.MatchCount("udp-be") }, "1s").
						Should(BeNumerically("==", 0))

					testSvc := k8sService("svc-no-backends", clusterIP, w[0], 80, 8055, 0, bt.testOpts.protocol)
					testSvcNamespace := testSvc.Namespace
					k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
					_, err = k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(),
						testSvc, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())

					ip := testSvc.Spec.ClusterIP
					port := uint16(testSvc.Spec.Ports[0].Port)
					natK := nat.NewNATKey(net.ParseIP(ip), port, 17)

					Eventually(func() bool {
						natmaps, _, _ := dumpNATMapsAny(4, bt.tc.Felixes[0])
						if _, ok := natmaps[natK]; !ok {
							return false
						}
						return true
					}, "5s").Should(BeTrue(), "service NAT key didn't show up")

					// Make sure that despite the wrong ct entry to start with,
					// packets eventually go through.
					Eventually(func() int {
						_, err := w[1].RunCmd("pktgen", w[1].IP, clusterIP, "udp",
							"--port-src", "12345", "--port-dst", "80")
						Expect(err).NotTo(HaveOccurred())
						return tcpdump.MatchCount("udp-be")
					}, (timeouts.ScanPeriod + 5*time.Second).String(), "1s").
						Should(BeNumerically(">=", 1)) // tcpdump may not get a packet and then get 2...

					// Check that the service is properly NATted
					ct = dumpCTMapsAny(4, bt.tc.Felixes[0])

					if v, ok := ct[k1]; ok {
						Expect(v.Type() == conntrack.TypeNATForward)
					} else if v, ok := ct[k2]; ok {
						Expect(v.Type() == conntrack.TypeNATForward)
					} else {
						Fail("No TypeNATForward ct entry")
					}

					k1 = conntrack.NewKey(17, net.ParseIP(w[1].IP), 12345, net.ParseIP(w[0].IP), 8055)
					k2 = conntrack.NewKey(17, net.ParseIP(w[0].IP), 8055, net.ParseIP(w[1].IP), 12345)

					if v, ok := ct[k1]; ok {
						Expect(v.Type() == conntrack.TypeNATReverse)
					} else if v, ok := ct[k2]; ok {
						Expect(v.Type() == conntrack.TypeNATReverse)
					} else {
						Fail("No TypeNATReverse ct entry")
					}
				})
			}

			Describe("with DefaultEndpointToHostAction=DROP", func() {
				BeforeEach(func() {
					bt.options.ExtraEnvVars["FELIX_DefaultEndpointToHostAction"] = "DROP"
				})
				It("should only allow traffic from workload to workload", func() {
					bt.cc.ExpectSome(w[0], w[1])
					bt.cc.ExpectSome(w[1], w[0])
					bt.cc.ExpectNone(w[1], hostW)
					bt.cc.ExpectSome(hostW, w[0])
					bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
				})
			})

			Describe("with DefaultEndpointToHostAction=RETURN", func() {
				BeforeEach(func() {
					bt.options.ExtraEnvVars["FELIX_DefaultEndpointToHostAction"] = "RETURN"
					bt.options.AutoHEPsEnabled = false
				})
				It("should allow traffic from workload to host", func() {
					bt.cc.Expect(Some, w[1], hostW)
					bt.cc.Expect(Some, hostW, w[0])
					bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
				})
			})

			Describe("with DefaultEndpointToHostAction=ACCEPT", func() {
				BeforeEach(func() {
					bt.options.ExtraEnvVars["FELIX_DefaultEndpointToHostAction"] = "ACCEPT"
				})

				It("should allow traffic from workload to workload and to/from host", func() {
					bt.cc.ExpectSome(w[0], w[1])
					bt.cc.ExpectSome(w[1], w[0])
					bt.cc.ExpectSome(w[1], hostW)
					bt.cc.ExpectSome(hostW, w[0])
					bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
				})
			})

			if bt.testOpts.protocol == "udp" && bt.testOpts.connTimeEnabled {
				Describe("with BPFHostNetworkedNAT enabled", func() {
					BeforeEach(func() {
						bt.options.ExtraEnvVars["FELIX_BPFHostNetworkedNATWithoutCTLB"] = string(api.BPFHostNetworkedNATEnabled)
						bt.options.ExtraEnvVars["FELIX_BPFConnectTimeLoadBalancing"] = string(api.BPFConnectTimeLBTCP)
					})
					It("should not program non-udp services", func() {
						clusterIP := "10.101.0.201"
						if bt.testOpts.ipv6 {
							clusterIP = "dead:beef::abcd:0:0:201"
						}
						udpsvc := &v1.Service{
							TypeMeta: typeMetaV1("Service"),
							ObjectMeta: metav1.ObjectMeta{
								Name:      "udp-service",
								Namespace: "default",
							},
							Spec: v1.ServiceSpec{
								ClusterIP: clusterIP,
								Type:      v1.ServiceTypeClusterIP,
								Ports: []v1.ServicePort{
									{
										Protocol: v1.ProtocolUDP,
										Port:     1234,
									},
								},
							},
						}

						k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient

						_, err := k8sClient.CoreV1().Services("default").Create(context.Background(),
							udpsvc, metav1.CreateOptions{})
						Expect(err).NotTo(HaveOccurred())

						Eventually(func() bool {
							return checkServiceRoute(bt.tc.Felixes[0], udpsvc.Spec.ClusterIP)
						}, 10*time.Second, 300*time.Millisecond).Should(BeTrue(), "Failed to sync with udp service")

						clusterIP2 := "10.101.0.202"
						if bt.testOpts.ipv6 {
							clusterIP2 = "dead:beef::abcd:0:0:202"
						}
						tcpsvc := &v1.Service{
							TypeMeta: typeMetaV1("Service"),
							ObjectMeta: metav1.ObjectMeta{
								Name:      "tcp-service",
								Namespace: "default",
							},
							Spec: v1.ServiceSpec{
								ClusterIP: clusterIP2,
								Type:      v1.ServiceTypeClusterIP,
								Ports: []v1.ServicePort{
									{
										Protocol: v1.ProtocolTCP,
										Port:     4321,
									},
								},
							},
						}

						_, err = k8sClient.CoreV1().Services("default").Create(context.Background(),
							tcpsvc, metav1.CreateOptions{})
						Expect(err).NotTo(HaveOccurred())

						Consistently(func() bool {
							return checkServiceRoute(bt.tc.Felixes[0], tcpsvc.Spec.ClusterIP)
						}, 1*time.Second, 300*time.Millisecond).Should(BeFalse(), "Unexpected TCP service")

						clusterIP3 := "10.101.0.203"
						if bt.testOpts.ipv6 {
							clusterIP3 = "dead:beef::abcd:0:0:203"
						}
						tcpudpsvc := &v1.Service{
							TypeMeta: typeMetaV1("Service"),
							ObjectMeta: metav1.ObjectMeta{
								Name:      "tcp-udp-service",
								Namespace: "default",
							},
							Spec: v1.ServiceSpec{
								ClusterIP: clusterIP3,
								Type:      v1.ServiceTypeClusterIP,
								Ports: []v1.ServicePort{
									{
										Name:     "udp",
										Protocol: v1.ProtocolUDP,
										Port:     1234,
									},
									{
										Name:     "tcp",
										Protocol: v1.ProtocolTCP,
										Port:     4321,
									},
								},
							},
						}

						_, err = k8sClient.CoreV1().Services("default").Create(context.Background(),
							tcpudpsvc, metav1.CreateOptions{})
						Expect(err).NotTo(HaveOccurred())

						Eventually(func() bool {
							return checkServiceRoute(bt.tc.Felixes[0], tcpudpsvc.Spec.ClusterIP)
						}, 10*time.Second, 300*time.Millisecond).Should(BeTrue(), "Failed to sync with tcpudp service")

						Expect(checkServiceRoute(bt.tc.Felixes[0], tcpsvc.Spec.ClusterIP)).To(BeFalse())
					})
				})
			}

			if bt.testOpts.protocol != "udp" { // No need to run these tests per-protocol.
				It("should recover if the BPF programs are removed", func() {
					// Only legacy TC hangs the programs off a qdisc. Netkit- and
					// TCX-attached workloads are removed by unpinning the link
					// and have no qdisc to delete.
					tcAttached := BPFAttachType() == "tc"

					flapInterface := func() {
						By("Flapping interface")
						bt.tc.Felixes[0].Exec("ip", "link", "set", "down", w[0].InterfaceName)
						bt.tc.Felixes[0].Exec("ip", "link", "set", "up", w[0].InterfaceName)
					}

					recreateWEP := func() {
						By("Recreating WEP.")
						w[0].RemoveFromInfra(bt.infra)
						w[0].WorkloadEndpoint = wepCopy[0]
						w[0].ConfigureInInfra(bt.infra)
					}

					for _, trigger := range []func(){flapInterface, recreateWEP} {
						// Wait for initial programming to complete.
						bt.cc.Expect(Some, w[0], w[1])
						bt.cc.CheckConnectivity()
						bt.cc.ResetExpectations()

						By("handling ingress program removal")
						if tcAttached {
							bt.tc.Felixes[0].Exec("tc", "filter", "del", "ingress", "dev", w[0].InterfaceName)
						} else {
							bt.tc.Felixes[0].Exec("rm", "-rf", path.Join(bpfProgPinDir(), fmt.Sprintf("%s_ingress", w[0].InterfaceName)))
						}

						// Removing the ingress program should break connectivity due to the lack of "seen" mark.
						bt.cc.Expect(None, w[0], w[1])
						bt.cc.CheckConnectivity()
						bt.cc.ResetExpectations()

						// Trigger felix to recover.
						trigger()
						bt.cc.Expect(Some, w[0], w[1])
						bt.cc.CheckConnectivity()

						// Check the program is put back.
						if tcAttached {
							Eventually(func() string {
								out, _ := bt.tc.Felixes[0].ExecOutput("tc", "filter", "show", "ingress", "dev", w[0].InterfaceName)
								return out
							}, "5s", "200ms").Should(ContainSubstring("cali_tc_preambl"),
								fmt.Sprintf("from wep not loaded for %s", w[0].InterfaceName))
						} else {
							Eventually(func() string {
								out, _ := bt.tc.Felixes[0].ExecOutput("stat", path.Join(bpfProgPinDir(), fmt.Sprintf("%s_ingress", w[0].InterfaceName)))
								return out
							}, "5s", "200ms").ShouldNot(ContainSubstring("No such file or directory"),
								fmt.Sprintf("from wep not loaded for %s", w[0].InterfaceName))
						}

						By("handling egress program removal")
						if tcAttached {
							bt.tc.Felixes[0].Exec("tc", "filter", "del", "egress", "dev", w[0].InterfaceName)
						} else {
							bt.tc.Felixes[0].Exec("rm", "-rf", path.Join(bpfProgPinDir(), fmt.Sprintf("%s_egress", w[0].InterfaceName)))
						}
						// Removing the egress program doesn't stop traffic.

						// Trigger felix to recover.
						trigger()

						// Check the program is put back.
						if tcAttached {
							Eventually(func() string {
								out, _ := bt.tc.Felixes[0].ExecOutput("tc", "filter", "show", "egress", "dev", w[0].InterfaceName)
								return out
							}, "5s", "200ms").Should(ContainSubstring("cali_tc_preambl"),
								fmt.Sprintf("to wep not loaded for %s", w[0].InterfaceName))
						} else {
							Eventually(func() string {
								out, _ := bt.tc.Felixes[0].ExecOutput("stat", path.Join(bpfProgPinDir(), fmt.Sprintf("%s_egress", w[0].InterfaceName)))
								return out
							}, "5s", "200ms").ShouldNot(ContainSubstring("No such file or directory"),
								fmt.Sprintf("from wep not loaded for %s", w[0].InterfaceName))
						}
						bt.cc.CheckConnectivity()

						if tcAttached {
							By("Handling qdisc removal")
							bt.tc.Felixes[0].Exec("tc", "qdisc", "delete", "dev", w[0].InterfaceName, "clsact")

							// Trigger felix to recover.
							trigger()

							// Check programs are put back.
							Eventually(func() string {
								out, _ := bt.tc.Felixes[0].ExecOutput("tc", "filter", "show", "ingress", "dev", w[0].InterfaceName)
								return out
							}, "5s", "200ms").Should(ContainSubstring("cali_tc_preambl"),
								fmt.Sprintf("from wep not loaded for %s", w[0].InterfaceName))
							Eventually(func() string {
								out, _ := bt.tc.Felixes[0].ExecOutput("tc", "filter", "show", "egress", "dev", w[0].InterfaceName)
								return out
							}, "5s", "200ms").Should(ContainSubstring("cali_tc_preambl"),
								fmt.Sprintf("to wep not loaded for %s", w[0].InterfaceName))
							bt.cc.CheckConnectivity()
						}
						bt.cc.ResetExpectations()

						// Add a policy to block traffic.
						By("Adding deny policy")
						denyPol := api.NewGlobalNetworkPolicy()
						denyPol.Name = "policy-2"
						var one float64 = 1
						denyPol.Spec.Order = &one
						denyPol.Spec.Ingress = []api.Rule{{Action: "Deny"}}
						denyPol.Spec.Egress = []api.Rule{{Action: "Deny"}}
						denyPol.Spec.Selector = "all()"
						denyPol = bt.createPolicy(denyPol)

						bt.cc.Expect(None, w[0], w[1])
						bt.cc.Expect(None, w[1], w[0])
						bt.cc.CheckConnectivity()
						bt.cc.ResetExpectations()

						By("Removing deny policy")
						_, err := bt.calicoClient.GlobalNetworkPolicies().Delete(context.Background(), "policy-2", options2.DeleteOptions{})
						Expect(err).NotTo(HaveOccurred())

						bt.cc.Expect(Some, w[0], w[1])
						bt.cc.Expect(Some, w[1], w[0])
						bt.cc.CheckConnectivity()
						bt.cc.ResetExpectations()
					}
				})

				It("should respond back to host is the original traffic came from the host", func() {
					if NFTMode() || bt.testOpts.ipv6 {
						return
					}

					By("Setting up istio-like rules that SNAT host as link-local IP")

					bt.tc.Felixes[0].Exec("iptables", "-t", "nat", "-A", "POSTROUTING", "-d", w[0].IP, "-j",
						"SNAT", "--to-source", "169.254.7.127")

					By("Testing connectivity from host to pod")

					bt.cc.Expect(Some, hostW, w[0], ExpectWithSrcIPs("169.254.7.127"))
					bt.cc.CheckConnectivity()
				})
			}

			if bt.testOpts.nonProtoTests {
				// We can only test that felix _sets_ this because the flag is one-way and cannot be unset.
				It("should enable the kernel.unprivileged_bpf_disabled sysctl", func() {
					Eventually(func() string {
						out, err := bt.tc.Felixes[0].ExecOutput("sysctl", "kernel.unprivileged_bpf_disabled")
						if err != nil {
							log.WithError(err).Error("Failed to run sysctl")
						}
						return out
					}).Should(ContainSubstring("kernel.unprivileged_bpf_disabled = 1"))
				})

				It("should remove terminating workload from the NAT backends", func() {
					By("Creating a fake service with fake endpoint")

					clusterIP := "10.101.0.254"
					svcIP1 := "192.168.12.1"
					svcIP2 := "192.168.12.2"
					svcIP3 := "192.168.12.3"
					addrType := discovery.AddressTypeIPv4
					family := 4
					if bt.testOpts.ipv6 {
						clusterIP = "dead:beef::abcd:0:0:254"
						svcIP1 = "dead:beef::192:168:12:1"
						svcIP2 = "dead:beef::192:168:12:2"
						svcIP3 = "dead:beef::192:168:12:3"
						addrType = discovery.AddressTypeIPv6
						family = 6
					}

					fakeSvc := &v1.Service{
						TypeMeta:   typeMetaV1("Service"),
						ObjectMeta: objectMetaV1("fake-service"),
						Spec: v1.ServiceSpec{
							ClusterIP: clusterIP,
							Type:      "ClusterIP",
							Ports: []v1.ServicePort{
								{
									Protocol: v1.ProtocolTCP,
									Port:     int32(11666),
								},
							},
						},
					}

					k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
					_, err := k8sClient.CoreV1().Services("default").Create(context.Background(), fakeSvc, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())

					portName := ""
					portProto := v1.ProtocolTCP
					portPort := int32(11166)
					falsePtr := new(bool)
					*falsePtr = false
					truePtr := new(bool)
					*truePtr = true

					fakeEps := &discovery.EndpointSlice{
						TypeMeta: metav1.TypeMeta{
							Kind:       "EndpointSlice",
							APIVersion: "discovery.k8s.io/v1",
						},
						ObjectMeta: metav1.ObjectMeta{
							Name:      "fake-service-eps",
							Namespace: "default",
							Labels: map[string]string{
								"kubernetes.io/service-name": "fake-service",
							},
						},
						AddressType: addrType,
						Endpoints: []discovery.Endpoint{
							{
								Addresses: []string{svcIP1},
								Conditions: discovery.EndpointConditions{
									Ready:       truePtr,
									Terminating: falsePtr,
								},
							},
							{
								Addresses: []string{svcIP2},
								Conditions: discovery.EndpointConditions{
									Ready:       truePtr,
									Terminating: falsePtr,
								},
							},
							{
								Addresses: []string{svcIP3},
								Conditions: discovery.EndpointConditions{
									Ready:       truePtr,
									Terminating: falsePtr,
								},
							},
						},
						Ports: []discovery.EndpointPort{{
							Name:     &portName,
							Protocol: &portProto,
							Port:     &portPort,
						}},
					}

					_, err = k8sClient.DiscoveryV1().EndpointSlices("default").
						Create(context.Background(), fakeEps, metav1.CreateOptions{})
					Expect(err).NotTo(HaveOccurred())

					var natK nat.FrontendKeyInterface
					if bt.testOpts.ipv6 {
						natK = nat.NewNATKeyV6(net.ParseIP(clusterIP), 11666, 6)
					} else {
						natK = nat.NewNATKey(net.ParseIP(clusterIP), 11666, 6)
					}

					Eventually(func(g Gomega) {
						natmap, natbe, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])
						g.Expect(natmap).To(HaveKey(natK))
						g.Expect(natmap[natK].Count()).To(Equal(uint32(3)))
						svc := natmap[natK]
						bckID := svc.ID()
						g.Expect(natbe).To(HaveKey(nat.NewNATBackendKey(bckID, 0)))
						g.Expect(natbe).To(HaveKey(nat.NewNATBackendKey(bckID, 1)))
						g.Expect(natbe).To(HaveKey(nat.NewNATBackendKey(bckID, 2)))
						g.Expect(natbe).NotTo(HaveKey(nat.NewNATBackendKey(bckID, 3)))
					}, "5s").Should(Succeed(), "service or backedns didn't show up")

					fakeEps.Endpoints[1].Conditions.Ready = falsePtr
					fakeEps.Endpoints[1].Conditions.Terminating = truePtr

					_, err = k8sClient.DiscoveryV1().EndpointSlices("default").
						Update(context.Background(), fakeEps, metav1.UpdateOptions{})
					Expect(err).NotTo(HaveOccurred())

					Eventually(func(g Gomega) {
						natmap, natbe, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])
						g.Expect(natmap).To(HaveKey(natK))
						g.Expect(natmap[natK].Count()).To(Equal(uint32(2)))
						svc := natmap[natK]
						bckID := svc.ID()
						g.Expect(natbe).To(HaveKey(nat.NewNATBackendKey(bckID, 0)))
						g.Expect(natbe).To(HaveKey(nat.NewNATBackendKey(bckID, 1)))
						g.Expect(natbe).NotTo(HaveKey(nat.NewNATBackendKey(bckID, 2)))
					}, "5s").Should(Succeed(), "NAT did not get updated properly")
				})

				It("should cleanup after we disable eBPF", func() {
					By("Waiting for dp to get setup up")

					ensureBPFProgramsAttached(bt.tc.Felixes[0], "bpfout.cali")
					progIDs := set.New[int]()
					mapIDs := set.New[int]()

					// Get the program IDs of the preamble programs that we attach
					// as part of this test. There can be other preamble programs
					// from previous tests and we want to ignore those when checking that programs are cleaned up after disabling BPF.
					getPreambleProgramIDs := func() set.Set[int] {
						// bpftool net show -j puts both TC/TCX and netkit
						// programs under the "tc" key. Older bpftool uses "id"
						// for the program ID while newer versions use "prog_id".
						// Parse both and take whichever is set.
						var bpfnet []struct {
							TC []struct {
								Name   string `json:"name"`
								ID     int    `json:"id"`
								ProgID int    `json:"prog_id"`
							} `json:"tc"`
						}
						out, err := bt.tc.Felixes[0].ExecOutput("bpftool", "net", "show", "-j")
						Expect(err).NotTo(HaveOccurred())
						preambleIDs := set.New[int]()
						err = json.Unmarshal([]byte(out), &bpfnet)
						Expect(err).NotTo(HaveOccurred())
						for _, entry := range bpfnet {
							for _, prog := range entry.TC {
								if strings.Contains(prog.Name, "cali_tc_pream") {
									id := prog.ProgID
									if id == 0 {
										id = prog.ID
									}
									if id != 0 {
										preambleIDs.Add(id)
									}
								}
							}
						}
						return preambleIDs
					}

					var preambleIDsBefore set.Set[int]
					Eventually(func() int {
						preambleIDsBefore = getPreambleProgramIDs()
						return preambleIDsBefore.Len()
					}, "15s", "1s").Should(Equal(10)) // 10 = 2 (ingress+egress) * 5 interfaces (bpfout, lo, eth0, caliXXX x2)

					type bpfProgs []struct {
						ID     int    `json:"id"`
						Name   string `json:"name"`
						MapIDs []int  `json:"map_ids"`
					}
					programs := bpfProgs{}
					out, err := bt.tc.Felixes[0].ExecOutput("bpftool", "prog", "show", "-j")
					Expect(err).NotTo(HaveOccurred())
					err = json.Unmarshal([]byte(out), &programs)
					Expect(err).NotTo(HaveOccurred())

					// Get the program and map IDs of all program that are currently attached.
					for _, prog := range programs {
						if strings.Contains(prog.Name, "cali_tc_pream") && !preambleIDsBefore.Contains(prog.ID) {
							continue
						}
						progIDs.Add(prog.ID)
						mapIDs.AddAll(prog.MapIDs)
					}

					// check for cgroups
					out, err = bt.tc.Felixes[0].ExecOutput("bpftool", "cgroup", "show", "/run/calico/cgroup")
					Expect(err).NotTo(HaveOccurred())
					Expect(out).To(ContainSubstring("calico_connect"))

					By("Changing env and restarting felix")

					bt.tc.Felixes[0].SetEnv(map[string]string{"FELIX_BPFENABLED": "false"})
					bt.tc.Felixes[0].Restart()

					By("Checking that all programs got cleaned up")

					// Check that the preamble programs we attached got cleaned up.
					Eventually(func() int {
						return getPreambleProgramIDs().Len()
					}, "15s", "1s").Should(Equal(0))

					programs = bpfProgs{}
					out, err = bt.tc.Felixes[0].ExecOutput("bpftool", "prog", "show", "-j")
					Expect(err).NotTo(HaveOccurred())
					err = json.Unmarshal([]byte(out), &programs)
					Expect(err).NotTo(HaveOccurred())
					mapIDsAfter := set.New[int]()
					progIDsAfter := set.New[int]()
					for _, prog := range programs {
						progIDsAfter.Add(prog.ID)
					}

					for _, prog := range progIDs.Slice() {
						Expect(progIDsAfter).NotTo(ContainElement(prog))
					}

					var bpfMaps []struct {
						ID int `json:"id"`
					}
					out, err = bt.tc.Felixes[0].ExecOutput("bpftool", "map", "show", "-j")
					Expect(err).NotTo(HaveOccurred())
					err = json.Unmarshal([]byte(out), &bpfMaps)
					Expect(err).NotTo(HaveOccurred())

					for _, m := range bpfMaps {
						mapIDsAfter.Add(m.ID)
					}
					for _, id := range mapIDs.Slice() {
						Expect(mapIDsAfter).NotTo(ContainElement(id))
					}

					out, err = bt.tc.Felixes[0].ExecOutput("bpftool", "cgroup", "show", "/run/calico/cgroup")
					Expect(err).NotTo(HaveOccurred())
					Expect(out).NotTo(ContainSubstring("calico_connect"))

					out, _ = bt.tc.Felixes[0].ExecCombinedOutput("ip", "link", "show", "dev", "bpfin.cali")
					Expect(out).To(Equal("Device \"bpfin.cali\" does not exist.\n"))
					out, _ = bt.tc.Felixes[0].ExecCombinedOutput("ip", "link", "show", "dev", "bpfout.cali")
					Expect(out).To(Equal("Device \"bpfout.cali\" does not exist.\n"))
				})
			}
		})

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

			if bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected {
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

			_ = !bt.testOpts.ipv6 && It("should have correct routes", func() {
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

			It("should only allow traffic from the local host by default", func() {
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

			It("should allow host -> host", func() {
				// XXX as long as there is no HEP policy
				// using hostW as a sink
				bt.cc.Expect(Some, bt.tc.Felixes[0], bt.hostW[0])
				bt.cc.Expect(Some, bt.tc.Felixes[0], bt.hostW[1])
				bt.cc.Expect(Some, bt.tc.Felixes[1], bt.hostW[0])
				bt.cc.CheckConnectivity()
			})

			Context("with a policy allowing ingress to w[0][0] from all regular workloads", func() {

				BeforeEach(func() {
					bt.pol = bt.createPolicyAllowRegular()
					bt.k8sClient = bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
				})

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
					if bt.testOpts.tunnel == "none" && !bt.testOpts.dsr {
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

					It("should handle NAT outgoing", func() {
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

				It("connectivity from all workloads via workload 0's main IP", func() {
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

				if !bt.testOpts.ipv6 && !bt.testOpts.dsr && bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected && !bt.testOpts.connTimeEnabled {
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

					if bt.testOpts.tunnel == "none" {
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

				if !bt.testOpts.ipv6 && bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected &&
					bt.testOpts.connTimeEnabled && bt.testOpts.tunnel == "none" && !bt.testOpts.dsr {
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

				if (bt.testOpts.protocol == "tcp" || (bt.testOpts.protocol == "udp" && !bt.testOpts.udpUnConnected)) &&
					bt.testOpts.connTimeEnabled && !bt.testOpts.dsr {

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

				// Test doesn't use services so ignore the runs with those turned on.
				if bt.testOpts.protocol == "tcp" && !bt.testOpts.connTimeEnabled && !bt.testOpts.dsr {
					spoofSetup := func() {
						if bt.testOpts.ipv6 {
							// XXX the routing needs to be different and may not
							// apply to ipv6
							return
						}

						if !bt.testOpts.ipv6 {
							By("Disabling dev RPF")
							setRPF(bt.tc.Felixes, bt.testOpts.tunnel, 0, 0)
						}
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
						if bt.testOpts.ipv6 {
							return
						}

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
						if bt.testOpts.ipv6 {
							return
						}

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

					It("should police workload 0 reaching itself via a service by its own address", func() {
						if bt.testOpts.connTimeEnabled {
							Skip("CTLB connects the workload to itself directly, never through its own endpoint")
						}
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

								bt.clusterIP = testSvcWithoutExtIP.Spec.ClusterIP
								bt.cc.ExpectSome(bt.w[0][1], TargetIP(bt.clusterIP), port)
								bt.cc.ExpectSome(bt.w[1][0], TargetIP(bt.clusterIP), port)
								bt.cc.ExpectSome(bt.w[1][1], TargetIP(bt.clusterIP), port)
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

								bt.clusterIP = testSvcClusterIP.Spec.ClusterIP

								bt.cc.ExpectSome(bt.w[0][1], TargetIP(bt.clusterIP), port)
								bt.cc.ExpectSome(bt.w[1][0], TargetIP(bt.clusterIP), port)
								bt.cc.ExpectSome(bt.w[1][1], TargetIP(bt.clusterIP), port)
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

								bt.clusterIP = testSvcClusterIP.Spec.ClusterIP
								port := uint16(testSvcClusterIP.Spec.Ports[0].Port)
								bt.cc.ExpectSome(bt.w[0][1], TargetIP(bt.clusterIP), port)
								bt.cc.ExpectSome(bt.w[1][0], TargetIP(bt.clusterIP), port)
								bt.cc.ExpectSome(bt.w[1][1], TargetIP(bt.clusterIP), port)
								bt.cc.CheckConnectivity()
							})
						})
					})
				})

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

					It("should have connectivity after a backend is replaced by a new one", func() {
						if bt.testOpts.protocol == "udp" && bt.testOpts.connTimeEnabled {
							return
						}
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

				nodePortsTest := func(extLocal, intLocal bool) {
					var (
						testSvc          *v1.Service
						testSvcNamespace string
						feKey            nat.FrontendKeyInterface
						family           int
					)

					BeforeEach(func() {
						k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
						testSvc = bt.nodePortTestService(extLocal, intLocal)
						testSvcNamespace = testSvc.Namespace
						_, err := k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
						Expect(err).NotTo(HaveOccurred())
						Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
							"Service endpoints didn't get created? Is controller-manager happy?")
					})

					It("should have connectivity from all workloads via a service to workload 0", func() {
						clusterIP := testSvc.Spec.ClusterIP
						port := uint16(testSvc.Spec.Ports[0].Port)

						exp := Some
						if intLocal {
							exp = None
						}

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

						bt.cc.Expect(Some, bt.w[0][0], TargetIP(clusterIP), w00Expects...)
						bt.cc.Expect(Some, bt.w[0][1], TargetIP(clusterIP), ExpectWithPorts(port))
						bt.cc.Expect(exp, bt.w[1][0], TargetIP(clusterIP), ExpectWithPorts(port))
						bt.cc.Expect(exp, bt.w[1][1], TargetIP(clusterIP), ExpectWithPorts(port))
						bt.cc.CheckConnectivity()
					})

					if intLocal {
						It("should not have connectivity from all workloads via a nodeport to non-local workload 0", func() {
							By("Checking connectivity")

							node0IP := bt.felixIP(0)
							node1IP := bt.felixIP(1)

							// Should work through the nodeport from a pod on the node where the backend is
							bt.cc.ExpectSome(bt.w[0][1], TargetIP(node0IP), bt.npPort)

							// Should not work through the nodeport from a node where the backend is not.
							bt.cc.ExpectNone(bt.w[1][0], TargetIP(node0IP), bt.npPort)
							bt.cc.ExpectNone(bt.w[1][1], TargetIP(node0IP), bt.npPort)
							bt.cc.ExpectNone(bt.w[0][1], TargetIP(node1IP), bt.npPort)
							bt.cc.ExpectNone(bt.w[1][0], TargetIP(node1IP), bt.npPort)
							bt.cc.ExpectNone(bt.w[1][1], TargetIP(node1IP), bt.npPort)

							bt.cc.CheckConnectivity()

							// Enough to test for one protocol
							if bt.testIfTCP {
								By("checking correct NAT entries for remote nodeports")

								ipOK := []string{
									"255.255.255.255", "10.101.0.1", "dead:beef::abcd:0:0:1", /* API server */
									testSvc.Spec.ClusterIP, bt.testSvcExtIP0, bt.testSvcExtIP1,
								}
								for i, f := range bt.tc.Felixes {
									ipOK = append(ipOK, bt.felixIP(i))
									switch bt.testOpts.tunnel {
									case "ipip":
										ipOK = append(ipOK, f.ExpectedIPIPTunnelAddr)
									case "vxlan":
										if bt.testOpts.ipv6 {
											ipOK = append(ipOK, f.ExpectedVXLANV6TunnelAddr)
										} else {
											ipOK = append(ipOK, f.ExpectedVXLANTunnelAddr)
										}
									case "wireguard":
										if bt.testOpts.ipv6 {
											ipOK = append(ipOK, f.ExpectedWireguardV6TunnelAddr)
										} else {
											ipOK = append(ipOK, f.ExpectedWireguardTunnelAddr)
										}
									}
								}

								if bt.testOpts.ipv6 {
									family = 6
									feKey = nat.NewNATKeyV6(net.ParseIP(bt.felixIP(0)), bt.npPort, 6)
								} else {
									family = 4
									feKey = nat.NewNATKey(net.ParseIP(bt.felixIP(0)), bt.npPort, 6)
								}

								for _, felix := range bt.tc.Felixes {
									fe, _, _ := dumpNATMapsAny(family, felix)
									for key := range fe {
										Expect(key.Addr().String()).To(BeElementOf(ipOK))
									}
								}

								// RemoteNodeport on node 0
								fe, _, _ := dumpNATMapsAny(family, bt.tc.Felixes[0])
								Expect(fe).To(HaveKey(feKey))
								be := fe[feKey]
								Expect(be.Count()).To(Equal(uint32(1)))
								Expect(be.LocalCount()).To(Equal(uint32(1)))

								// RemoteNodeport on node 1
								fe, _, _ = dumpNATMapsAny(family, bt.tc.Felixes[1])
								Expect(fe).To(HaveKey(feKey))
								be = fe[feKey]
								Expect(be.Count()).To(Equal(uint32(1)))
								Expect(be.LocalCount()).To(Equal(uint32(0)))
							}
						})
					} else if !extLocal && !intLocal {
						It("should have connectivity from all workloads via a nodeport to workload 0", func() {
							node0IP := bt.felixIP(0)
							node1IP := bt.felixIP(1)

							bt.cc.ExpectSome(bt.w[0][1], TargetIP(node0IP), bt.npPort)
							bt.cc.ExpectSome(bt.w[1][0], TargetIP(node0IP), bt.npPort)
							bt.cc.ExpectSome(bt.w[1][1], TargetIP(node0IP), bt.npPort)

							bt.cc.ExpectSome(bt.w[0][1], TargetIP(node1IP), bt.npPort)
							bt.cc.ExpectSome(bt.w[1][0], TargetIP(node1IP), bt.npPort)
							bt.cc.ExpectSome(bt.w[1][1], TargetIP(node1IP), bt.npPort)

							bt.cc.CheckConnectivity()
						})

						Describe("with policy enabling ingress to w[0][0] from host endpoints", func() {
							BeforeEach(func() {
								bt.pol = api.NewGlobalNetworkPolicy()
								bt.pol.Namespace = "fv"
								bt.pol.Name = "policy-host-eps"
								bt.pol.Spec.Ingress = []api.Rule{
									{
										Action: "Allow",
										Source: api.EntityRule{
											Selector: "ep-type=='host'",
										},
									},
									{
										Action: "Allow",
										Source: api.EntityRule{
											Nets: []string{bt.testSvcExtIP0 + "/" + bt.ipMask(), bt.testSvcExtIP1 + "/" + bt.ipMask()},
										},
									},
								}
								w00Selector := fmt.Sprintf("name=='%s'", bt.w[0][0].Name)
								bt.pol.Spec.Selector = w00Selector

								bt.pol = bt.createPolicy(bt.pol)
							})

							It("should have connectivity from all host-networked workloads to workload 0 via nodeport", func() {
								node0IP := bt.felixIP(0)
								node1IP := bt.felixIP(1)

								hostW0SrcIP := ExpectWithSrcIPs(node0IP)
								hostW1SrcIP := ExpectWithSrcIPs(node1IP)

								if bt.testOpts.ipv6 {
									switch bt.testOpts.tunnel {
									case "wireguard":
										if bt.testOpts.connTimeEnabled {
											hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
										}
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
									}
								} else {
									switch bt.testOpts.tunnel {
									case "wireguard":
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
									}
								}

								ports := ExpectWithPorts(bt.npPort)

								bt.cc.Expect(Some, bt.hostW[0], TargetIP(node0IP), ports, hostW0SrcIP)
								bt.cc.Expect(Some, bt.hostW[0], TargetIP(node1IP), ports, hostW0SrcIP)
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(node0IP), ports, hostW1SrcIP)
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(node1IP), ports, hostW1SrcIP)

								bt.cc.CheckConnectivity()
							})

							It("should have connectivity from all host-networked workloads to workload 0 via ExternalIP", func() {
								if bt.testOpts.connTimeEnabled {
									// not valid for CTLB as it is just and approx.
									return
								}
								// This test is primarily to make sure that the external
								// IPs do not interfere with the workaround and vise
								// versa.
								By("Setting ExternalIPs")
								bt.tc.Felixes[0].Exec("ip", "addr", "add", bt.testSvcExtIP0+"/"+bt.ipMask(), "dev", "eth0")
								bt.tc.Felixes[1].Exec("ip", "addr", "add", bt.testSvcExtIP1+"/"+bt.ipMask(), "dev", "eth0")

								ipRoute := []string{"ip"}
								if bt.testOpts.ipv6 {
									ipRoute = append(ipRoute, "-6")
								}

								// The external IPs must be routable
								By("Setting routes for the ExternalIPs")
								cmd := append(ipRoute[:len(ipRoute):len(ipRoute)],
									"route", "add", bt.testSvcExtIP1+"/"+bt.ipMask(), "via", bt.felixIP(1))
								bt.tc.Felixes[0].Exec(cmd...)
								cmd = append(ipRoute[:len(ipRoute):len(ipRoute)],
									"route", "add", bt.testSvcExtIP0+"/"+bt.ipMask(), "via", bt.felixIP(0))
								bt.tc.Felixes[1].Exec(cmd...)
								cmd = append(ipRoute[:len(ipRoute):len(ipRoute)],
									"route", "add", bt.testSvcExtIP1+"/"+bt.ipMask(), "via", bt.felixIP(1))
								bt.externalClient.Exec(cmd...)
								cmd = append(ipRoute[:len(ipRoute):len(ipRoute)],
									"route", "add", bt.testSvcExtIP0+"/"+bt.ipMask(), "via", bt.felixIP(0))
								bt.externalClient.Exec(cmd...)

								By("Allow ingress from external client", func() {
									bt.pol = api.NewGlobalNetworkPolicy()
									bt.pol.Namespace = "fv"
									bt.pol.Name = "policy-ext-client"
									bt.pol.Spec.Ingress = []api.Rule{
										{
											Action: "Allow",
											Source: api.EntityRule{
												Nets: []string{bt.containerIP(bt.externalClient) + "/" + bt.ipMask()},
											},
										},
									}
									w00Selector := fmt.Sprintf("name=='%s'", bt.w[0][0].Name)
									bt.pol.Spec.Selector = w00Selector

									bt.pol = bt.createPolicy(bt.pol)
								})

								node0IP := bt.felixIP(0)
								node1IP := bt.felixIP(1)

								hostW0SrcIP := ExpectWithSrcIPs(node0IP)
								hostW1SrcIP := ExpectWithSrcIPs(node1IP)
								hostW11SrcIP := ExpectWithSrcIPs(bt.testSvcExtIP1)

								if bt.testOpts.ipv6 {
									switch bt.testOpts.tunnel {
									case "none":
										hostW0SrcIP = ExpectWithSrcIPs(bt.testSvcExtIP0)
										hostW1SrcIP = ExpectWithSrcIPs(bt.testSvcExtIP1)
									case "wireguard":
										hostW0SrcIP = ExpectWithSrcIPs(bt.testSvcExtIP0)
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
										hostW11SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
									}
								} else {
									switch bt.testOpts.tunnel {
									case "wireguard":
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
										hostW11SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
									}
								}

								ports := ExpectWithPorts(80)

								bt.cc.Expect(Some, bt.hostW[0], TargetIP(bt.testSvcExtIP0), ports, ExpectWithSrcIPs(bt.testSvcExtIP0))
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(bt.testSvcExtIP0), ports, hostW1SrcIP)
								bt.cc.Expect(Some, bt.hostW[0], TargetIP(bt.testSvcExtIP1), ports, hostW0SrcIP)
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(bt.testSvcExtIP1), ports, hostW11SrcIP)

								bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.testSvcExtIP0), ports)
								bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.testSvcExtIP1), ports)

								bt.cc.CheckConnectivity()
							})

							_ = bt.testIfNotUDPUConnected && // two app with two sockets cannot conflict
								Context("with conflict from host-networked workloads via clusterIP and directly", func() {
									JustBeforeEach(func() {
										for i, felix := range bt.tc.Felixes {
											f := felix
											idx := i
											Eventually(func() bool {
												return checkServiceRoute(f, testSvc.Spec.ClusterIP)
											}, 10*time.Second, 300*time.Millisecond).Should(BeTrue(),
												fmt.Sprintf("felix %d failed to sync with service", idx))

											if bt.testOpts.ipv6 {
												felix.Exec("ip", "-6", "route")
											} else {
												felix.Exec("ip", "route")
											}
										}
									})
									if !bt.testOpts.connTimeEnabled {
										It("should have connection when via clusterIP starts first", func() {
											node1IP := bt.felixIP(1)

											hostW1SrcIP := ExpectWithSrcIPs(node1IP)

											switch bt.testOpts.tunnel {
											case "wireguard":
												hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
												if bt.testOpts.ipv6 {
													hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
												}
											}

											clusterIP := testSvc.Spec.ClusterIP
											port := uint16(testSvc.Spec.Ports[0].Port)

											By("syncing with service programming")
											ports := ExpectWithPorts(port)
											bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)
											bt.cc.CheckConnectivity()
											bt.cc.ResetExpectations()

											By("starting a persistent connection to cluster IP")
											pc := bt.hostW[1].StartPersistentConnection(clusterIP, int(port),
												workload.PersistentConnectionOpts{
													SourcePort:          12345,
													MonitorConnectivity: true,
												},
											)
											defer pc.Stop()

											bt.cc.Expect(Some, bt.hostW[1], bt.w[0][0], hostW1SrcIP, ExpectWithSrcPort(12345))
											bt.cc.CheckConnectivity()

											prevCount := pc.PongCount()
											Eventually(pc.PongCount, "5s").Should(BeNumerically(">", prevCount),
												"Expected to see pong responses on the connection but didn't receive any")
										})

										It("should have connection when direct starts first", func() {
											node1IP := bt.felixIP(1)

											hostW1SrcIP := ExpectWithSrcIPs(node1IP)

											switch bt.testOpts.tunnel {
											case "wireguard":
												hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
												if bt.testOpts.ipv6 {
													hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
												}
											}

											clusterIP := testSvc.Spec.ClusterIP
											port := uint16(testSvc.Spec.Ports[0].Port)

											By("syncing with service programming")
											ports := ExpectWithPorts(port)
											bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)
											bt.cc.CheckConnectivity()
											bt.cc.ResetExpectations()

											By("starting a persistent connection directly")
											pc := bt.hostW[1].StartPersistentConnection(bt.w[0][0].IP, 8055,
												workload.PersistentConnectionOpts{
													SourcePort:          12345,
													MonitorConnectivity: true,
												},
											)
											defer pc.Stop()

											bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports,
												hostW1SrcIP, ExpectWithSrcPort(12345))
											bt.cc.CheckConnectivity()

											prevCount := pc.PongCount()
											Eventually(pc.PongCount, "5s").Should(BeNumerically(">", prevCount),
												"Expected to see pong responses on the connection but didn't receive any")
										})
									}
								})

							It("should have connectivity from all host-networked workloads to workload 0 via clusterIP", func() {
								node0IP := bt.felixIP(0)
								node1IP := bt.felixIP(1)

								hostW0SrcIP := ExpectWithSrcIPs(node0IP)
								hostW1SrcIP := ExpectWithSrcIPs(node1IP)

								switch bt.testOpts.tunnel {
								case "wireguard":
									if bt.testOpts.ipv6 {
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
										hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
									} else {
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
									}
								}

								clusterIP := testSvc.Spec.ClusterIP
								ports := ExpectWithPorts(uint16(testSvc.Spec.Ports[0].Port))

								bt.tc.Felixes[0].Exec("sysctl", "-w", "net.ipv6.conf.eth0.disable_ipv6=0")
								bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv6.conf.eth0.disable_ipv6=0")

								// Also try host networked pods, both on a local and remote node.
								bt.cc.Expect(Some, bt.hostW[0], TargetIP(clusterIP), ports, hostW0SrcIP)
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)

								if bt.testOpts.protocol == "tcp" && !bt.testOpts.ipv6 {
									// Also excercise ipv4 as ipv6
									bt.cc.Expect(Some, bt.hostW[0], TargetIPv4AsIPv6(clusterIP), ports, hostW0SrcIP)
									bt.cc.Expect(Some, bt.hostW[1], TargetIPv4AsIPv6(clusterIP), ports, hostW1SrcIP)
								}

								bt.cc.CheckConnectivity()
							})

							It("should have connectivity from all host-networked workloads to workload 0 "+
								"via clusterIP with non-routable address set on lo", func() {
								// It only makes sense for turned off CTLB as with CTLB routing
								// picks the right source IP.
								if bt.testOpts.connTimeEnabled {
									return
								}
								By("Configuring ip on lo")
								bt.tc.Felixes[0].Exec("ip", "addr", "add", bt.loIP+"/"+bt.ipMask(), "dev", "lo")
								bt.tc.Felixes[1].Exec("ip", "addr", "add", bt.loIP+"/"+bt.ipMask(), "dev", "lo")

								By("testing connectivity")

								node0IP := bt.felixIP(0)
								node1IP := bt.felixIP(1)
								hostW0SrcIP := ExpectWithSrcIPs(node0IP)
								hostW1SrcIP := ExpectWithSrcIPs(node1IP)

								switch bt.testOpts.tunnel {
								case "wireguard":
									if bt.testOpts.ipv6 {
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardV6TunnelAddr)
									} else {
										hostW1SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[1].ExpectedWireguardTunnelAddr)
									}
								}
								clusterIP := testSvc.Spec.ClusterIP
								ports := ExpectWithPorts(uint16(testSvc.Spec.Ports[0].Port))

								bt.cc.Expect(Some, bt.hostW[0], TargetIP(clusterIP), ports, hostW0SrcIP)
								bt.cc.Expect(Some, bt.hostW[1], TargetIP(clusterIP), ports, hostW1SrcIP)

								bt.cc.CheckConnectivity()
							})
						})
					}

					if intLocal {
						It("workload should have connectivity to self via local and not remote node", func() {
							w00Expects := []ExpectationOption{ExpectWithPorts(bt.npPort)}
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

							bt.cc.Expect(None, bt.w[0][0], TargetIP(bt.felixIP(1)), w00Expects...)
							bt.cc.Expect(Some, bt.w[0][0], TargetIP(bt.felixIP(0)), w00Expects...)
							bt.cc.CheckConnectivity()
						})
					} else {
						It("workload should have connectivity to self via local/remote node", func() {
							w00Expects := []ExpectationOption{ExpectWithPorts(bt.npPort)}
							hostW0SrcIP := ExpectWithSrcIPs(bt.felixIP(0))
							if bt.testOpts.ipv6 {
								switch bt.testOpts.tunnel {
								case "wireguard":
									hostW0SrcIP = ExpectWithSrcIPs(bt.tc.Felixes[0].ExpectedWireguardV6TunnelAddr)
								}
							}

							if !bt.testOpts.connTimeEnabled {
								w00Expects = append(w00Expects, hostW0SrcIP)
							}

							bt.cc.Expect(Some, bt.w[0][0], TargetIP(bt.felixIP(1)), w00Expects...)
							bt.cc.Expect(Some, bt.w[0][0], TargetIP(bt.felixIP(0)), w00Expects...)
							bt.cc.CheckConnectivity()
						})
					}

					It("should not have connectivity from external to w[0] via local/remote node", func() {
						bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
						bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(0)), bt.npPort)
						// Include a check that goes via the local nodeport to make sure the dataplane has converged.
						bt.cc.ExpectSome(bt.w[0][1], TargetIP(bt.felixIP(0)), bt.npPort)
						bt.cc.CheckConnectivity()
					})

					Describe("after updating the policy to allow traffic from externalClient", func() {
						BeforeEach(func() {
							extClIP := bt.externalClient.IP + "/32"
							if bt.testOpts.ipv6 {
								extClIP = bt.externalClient.IPv6 + "/128"
							}
							bt.pol.Spec.Ingress = []api.Rule{
								{
									Action: "Allow",
									Source: api.EntityRule{
										Nets: []string{extClIP},
									},
								},
							}
							bt.pol = bt.updatePolicy(bt.pol)
						})

						if extLocal && !bt.testOpts.connTimeEnabled {
							It("should not have connectivity from external to w[0] via node1->node0 fwd", func() {
								bt.cc.ExpectNone(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
								// Include a check that goes via the nodeport with a local backing pod to make sure the dataplane has converged.
								bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(0)), bt.npPort)
								bt.cc.CheckConnectivity()
							})
						} else if !bt.testOpts.connTimeEnabled && !intLocal /* irrelevant option for extClient */ {
							It("should have connectivity from external to w[0] via node1->node0 fwd", func() {
								By("checking the connectivity and thus populating the  neigh table", func() {
									bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
									bt.cc.CheckConnectivity()
								})

								// The test does not make sense in DSR mode as the neigh
								// table is not used on the return path.
								if !bt.testOpts.dsr {
									var srcMAC, dstMAC string

									By("making sure that neigh table is populated", func() {
										var (
											out string
											err error
										)

										if bt.testOpts.ipv6 {
											out, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "-6", "arp", "dump")
										} else {
											out, err = bt.tc.Felixes[0].ExecOutput("calico-bpf", "arp", "dump")
										}
										Expect(err).NotTo(HaveOccurred())

										arpRegexp := regexp.MustCompile(fmt.Sprintf(".*%s : (.*) -> (.*)", bt.felixIP(1)))

										lines := strings.SplitSeq(out, "\n")
										for l := range lines {
											if strings.Contains(l, bt.felixIP(1)) {
												MACs := arpRegexp.FindStringSubmatch(l)
												Expect(MACs).To(HaveLen(3))
												srcMAC = MACs[1]
												dstMAC = MACs[2]
											}
										}

										Expect(srcMAC).NotTo(Equal(""))
										Expect(dstMAC).NotTo(Equal(""))
									})

									// Since local-host networking ignores L2 addresses, we
									// need to make sure by other means that they are set
									// correctly.
									By("making sure that return VXLAN has the right MACs using tcpdump", func() {
										tcpdump := bt.tc.Felixes[0].AttachTCPDump("eth0")
										tcpdump.SetLogEnabled(true)
										tcpdump.AddMatcher("MACs", regexp.MustCompile(fmt.Sprintf("%s > %s", srcMAC, dstMAC)))
										tcpdump.Start(bt.infra, "-e", "udp", "and", "src", bt.felixIP(0), "and", "port", "4789")

										bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
										bt.cc.CheckConnectivity()

										Eventually(func() int { return tcpdump.MatchCount("MACs") }).
											Should(BeNumerically(">", 0), "MACs do not match")
									})
								}
							})

							// Our unconnected test client cannot handle multiple streams. Two
							// clients cannot use the same local address. The connected case shows
							// that it works in principle.
							_ = bt.testIfNotUDPUConnected && It("should not break connectivity with source port collision", func() {
								By("Synchronizing with policy and services")
								bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(0)), ExpectWithPorts(bt.npPort))
								bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(1)), ExpectWithPorts(bt.npPort))
								bt.cc.CheckConnectivity()

								pc := &PersistentConnection{
									Runtime:             bt.externalClient,
									RuntimeName:         bt.externalClient.Name,
									IP:                  bt.felixIP(0),
									Port:                int(bt.npPort),
									SourcePort:          12345,
									Protocol:            bt.testOpts.protocol,
									MonitorConnectivity: true,
								}

								err := pc.Start()
								Expect(err).NotTo(HaveOccurred())
								defer pc.Stop()

								Eventually(pc.PongCount, "5s").Should(
									BeNumerically(">", 0),
									"Expected to see pong responses on the connection but didn't receive any")
								log.Info("Pongs received within last 1s")

								bt.cc.ResetExpectations()
								bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(1)),
									ExpectWithPorts(bt.npPort), ExpectWithSrcPort(12345))
								bt.cc.CheckConnectivity()

								prevCount := pc.PongCount()

								Eventually(pc.PongCount, "5s").Should(BeNumerically(">", prevCount),
									"Expected to see pong responses on the connection but didn't receive any")
								log.Info("Pongs received within last 1s")
							})

							_ = bt.testIfTCP && It("should survive conntrack cleanup sweep", func() {
								By("checking the connectivity and thus syncing with service creation", func() {
									bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(1)), bt.npPort)
									bt.cc.CheckConnectivity()
								})

								By("monitoring a persistent connection", func() {
									pc := &PersistentConnection{
										Runtime:             bt.externalClient,
										RuntimeName:         bt.externalClient.Name,
										IP:                  bt.felixIP(1),
										Port:                int(bt.npPort),
										Protocol:            bt.testOpts.protocol,
										MonitorConnectivity: true,
									}

									err := pc.Start()
									Expect(err).NotTo(HaveOccurred())
									defer pc.Stop()

									EventuallyWithOffset(1, pc.PongCount, "5s").Should(
										BeNumerically(">", 0),
										"Expected to see pong responses on the connection but didn't receive any")
									log.Info("Pongs received within last 1s")

									// We make sure that at least one iteration of the conntrack
									// cleanup executes and we periodically monitor the connection if
									// it is alive by checking that the number of PONGs keeps
									// increasing.
									start := time.Now()
									prevCount := pc.PongCount()
									for time.Since(start) < 2*timeouts.ScanPeriod {
										time.Sleep(time.Second)
										newCount := pc.PongCount()
										Expect(prevCount).Should(
											BeNumerically("<", newCount),
											"No new pongs since the last iteration. Connection broken?",
										)
										prevCount = newCount
									}
								})
							})

							_ = bt.testIfTCP && !bt.testOpts.ipv6 && bt.testOpts.bpfLogLevel == "debug" && !bt.testOpts.dsr &&
								bt.testOpts.tunnel != "vxlan" &&
								It("tcp should survive spurious RST", func() {
									bt.externalClient.Exec("ip", "route", "add", bt.w[0][0].IP, "via", bt.felixIP(0))
									pc := &PersistentConnection{
										Runtime:             bt.externalClient,
										RuntimeName:         bt.externalClient.Name,
										IP:                  bt.w[0][0].IP,
										Port:                8055,
										SourcePort:          54321,
										Protocol:            bt.testOpts.protocol,
										MonitorConnectivity: true,
										Sleep:               21 * time.Second,
									}
									tcpdump := bt.tc.Felixes[0].AttachTCPDump("eth0")
									tcpdump.SetLogEnabled(true)
									tcpdump.Start(bt.infra, "tcp", "port", "8055")

									err := pc.Start()
									Expect(err).NotTo(HaveOccurred())
									defer pc.Stop()

									EventuallyWithOffset(1, pc.PongCount, "5s").Should(
										BeNumerically(">", 0),
										"Expected to see pong responses on the connection but didn't receive any")
									log.Info("Pongs received within last 1s")

									// Now we send a spurious RST, which would bring the connection
									// down as the pace is a PING every 21s so once a periodic
									// cleanup ticks the entry is older than the TCPResetSeen timer
									// of 5s (40s by default).
									err = bt.externalClient.ExecMayFail("pktgen",
										bt.containerIP(bt.externalClient), bt.w[0][0].IP, "tcp",
										"--port-src", "54321", "--port-dst", "8055", "--tcp-rst", "--tcp-seq-no=123456")
									Expect(err).NotTo(HaveOccurred())

									time.Sleep(200 * time.Millisecond)

									// This is quite a bit artificial. We send a totally random ACK.
									// If the connection was idle for TCPResetSeen timeout, we clean
									// it up no matter what. This random ack kinda mimics that the
									// connection is not idle. (1) our conntrack does not maintain
									// the "in-window" for simplicity so it will say, OK some data
									// still going through, don't rush to clean it up. (2) it
									// triggers a proper ACK from the receiver side and its
									// ACKnowledgement from the sender side as a response, so some
									// real traffic, but no data. It allows us to control things
									// more precisely than say keepalive and minic active
									// connection.
									err = bt.externalClient.ExecMayFail("pktgen", bt.containerIP(bt.externalClient), bt.w[0][0].IP, "tcp",
										"--port-src", "54321", "--port-dst", "8055", "--tcp-ack-no=87238974", "--tcp-seq-no=98793")
									Expect(err).NotTo(HaveOccurred())

									// We make sure that at least two iteration of the conntrack
									// cleanup executes and we periodically monitor the connection if
									// it is alive by checking that the number of PONGs keeps
									// increasing. The ct entry may not be old enough in the first
									// iteration yet.
									time.Sleep(3 * timeouts.ScanPeriod)
									prevCount := pc.PongCount()

									// Try log enough to see a ping-pong
									Eventually(pc.PongCount, "22s", "1s").Should(
										BeNumerically(">", prevCount),
										"No new pongs since the last iteration. Connection broken?")
								})

							if !bt.testOpts.dsr {
								// When DSR is enabled, we need to have away how to pass the
								// original traffic back.
								//
								// felixes[0].Exec("ip", "route", "add", "192.168.20.0/24", "via", felixes[1].IP)
								//
								// This does not work since the other node would treat it as
								// DNAT due to the existing CT entries and NodePort traffix
								// otherwise :-/

								It("should have connectivity from external to w[0] via node1IP2 -> nodeIP1 -> node0 fwd", func() {
									// 192.168.20.1              +----------|---------+
									//      |                    |          |         |
									//      v                    |          |         V
									//    eth20                 eth0        |       eth0
									//  10.0.0.20:30333 --> felixes[1].IP   |   felixes[0].IP
									//                                      |        |
									//                                      |        V
									//                                      |     caliXYZ
									//                                      |    w[0][0].IP:8055
									//                                      |
									//                node1                 |      node0

									var (
										eth20                     *workload.Workload
										eth20IP, mask, eth20Route string
										eth20ExtIP                string
									)

									defer func() {
										if eth20 != nil {
											eth20.Stop()
										}
									}()
									if bt.testOpts.ipv6 {
										eth20IP = "fd00::2001"
										eth20Route = "fd00::2000/120"
										eth20ExtIP = "1000::0020"
										mask = "128"

									} else {
										eth20IP = "192.168.20.1"
										eth20Route = "192.168.20.0/24"
										eth20ExtIP = "10.0.0.20"
										mask = "32"
									}

									By("setting up node's fake external iface", func() {
										// We name the iface eth20 since such ifaces are
										// treated by felix as external to the node
										//
										// Using a test-workload creates the namespaces and the
										// interfaces to emulate the host NICs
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
											// Add a route to felix[1] to be able to reach the nodeport
											_, err = eth20.RunCmd("ip", "-6", "route", "add", bt.felixIP(1)+"/"+mask, "via", eth20ExtIP)
											Expect(err).NotTo(HaveOccurred())
										} else {
											bt.tc.Felixes[1].Exec("ip", "route", "add", eth20Route, "dev", "eth20")
											bt.tc.Felixes[1].Exec("ip", "addr", "add", eth20ExtIP+"/"+mask, "dev", "eth20")
											_, err = eth20.RunCmd("ip", "route", "add", eth20ExtIP+"/"+mask, "dev", "eth0")
											Expect(err).NotTo(HaveOccurred())
											// Add a route to felix[1] to be able to reach the nodeport
											_, err = eth20.RunCmd("ip", "route", "add", bt.felixIP(1)+"/"+mask, "via", eth20ExtIP)
											Expect(err).NotTo(HaveOccurred())
											// This multi-NIC scenario works only if the kernel's RPF check
											// is not strict so we need to override it for the test and must
											// be set properly when product is deployed. We reply on
											// iptables to do require check for us.
											bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv4.conf.eth0.rp_filter=2")
											bt.tc.Felixes[1].Exec("sysctl", "-w", "net.ipv4.conf.eth20.rp_filter=2")
										}
									})

									By("setting up routes to .20 net on dest node to trigger RPF check", func() {
										if bt.testOpts.ipv6 {
											// set up a dummy interface just for the routing purpose
											bt.tc.Felixes[0].Exec("ip", "-6", "link", "add", "dummy1", "type", "dummy")
											bt.tc.Felixes[0].Exec("ip", "-6", "link", "set", "dummy1", "up")
											// set up route to the .20 net through the dummy iface. This
											// makes the .20 a universally reachable external world from the
											// internal/private eth0 network
											bt.tc.Felixes[0].Exec("ip", "-6", "route", "add", eth20Route, "dev", "dummy1")
										} else {
											// set up a dummy interface just for the routing purpose
											bt.tc.Felixes[0].Exec("ip", "link", "add", "dummy1", "type", "dummy")
											bt.tc.Felixes[0].Exec("ip", "link", "set", "dummy1", "up")
											// set up route to the .20 net through the dummy iface. This
											// makes the .20 a universally reachable external world from the
											// internal/private eth0 network
											bt.tc.Felixes[0].Exec("ip", "route", "add", eth20Route, "dev", "dummy1")
											// This multi-NIC scenario works only if the kernel's RPF check
											// is not strict so we need to override it for the test and must
											// be set properly when product is deployed. We reply on
											// iptables to do require check for us.
											bt.tc.Felixes[0].Exec("sysctl", "-w", "net.ipv4.conf.eth0.rp_filter=2")
											bt.tc.Felixes[0].Exec("sysctl", "-w", "net.ipv4.conf.dummy1.rp_filter=2")
										}
									})

									By("Allowing traffic from the eth20 network", func() {
										bt.pol.Spec.Ingress = []api.Rule{
											{
												Action: "Allow",
												Source: api.EntityRule{
													Nets: []string{
														eth20.IP + "/" + bt.ipMask(),
													},
												},
											},
										}
										bt.pol = bt.updatePolicy(bt.pol)
									})

									By("Checking that there is connectivity from eth20 network", func() {
										bt.cc.ExpectSome(eth20, TargetIP(bt.felixIP(1)), bt.npPort)
										bt.cc.CheckConnectivity()
									})
								})
							}

							if bt.testOpts.protocol == "tcp" {

								const (
									hostIfaceMTU = 1500
									podIfaceMTU  = 1450
									sendLen      = hostIfaceMTU
									recvLen      = podIfaceMTU
								)

								Context("with TCP, tx/rx close to MTU size on NP via node1->node0 ", func() {
									It("should not adjust MTU on client side if GRO off on nodes", func() {
										// force non-GSO packets on node ingress
										err := bt.tc.Felixes[1].ExecMayFail("ethtool", "-K", "eth0", "gro", "off")
										Expect(err).NotTo(HaveOccurred())

										bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(1)),
											ExpectWithPorts(bt.npPort),
											ExpectWithSendLen(sendLen),
											ExpectWithRecvLen(recvLen),
											ExpectWithClientAdjustedMTU(hostIfaceMTU, hostIfaceMTU),
										)
										bt.cc.CheckConnectivity()
									})
								})
							}
						}

						if !bt.testOpts.connTimeEnabled {
							It("should have connectivity from external to w[0] via node0", func() {
								log.WithFields(log.Fields{
									"externalClientIP": bt.containerIP(bt.externalClient),
									"nodePortIP":       bt.felixIP(1),
								}).Infof("external->nodeport connection")

								bt.cc.ExpectSome(bt.externalClient, TargetIP(bt.felixIP(0)), bt.npPort)
								bt.cc.CheckConnectivity()
							})
							if !bt.testOpts.ipv6 && !bt.testOpts.dsr &&
								bt.testOpts.protocol == "udp" && bt.testOpts.udpUnConnected {
								It("should have connectivity from external to w[0] via node0 with fragments", func() {
									log.WithFields(log.Fields{
										"externalClientIP": bt.containerIP(bt.externalClient),
										"nodePortIP":       bt.felixIP(1),
									}).Infof("external->nodeport connection")

									bt.cc.Expect(Some, bt.externalClient, TargetIP(bt.felixIP(0)),
										ExpectWithPorts(bt.npPort),
										ExpectWithSendLen(4000))
									bt.cc.CheckConnectivity()

									tcpdumpHost := bt.tc.Felixes[0].AttachTCPDump("eth0")
									tcpdumpHost.SetLogEnabled(true)
									tcpdumpHost.AddMatcher("host-frags", regexp.MustCompile("proto UDP"))
									tcpdumpHost.Start(bt.infra, "-vvv", "src", bt.containerIP(bt.externalClient),
										"and", "dst", string(TargetIP(bt.felixIP(0))), "and", "ip[6:2]", "&", "0x3fff", "!=", "0") // match UDP fragments

									tcpdumpWL := bt.w[0][0].AttachTCPDump()
									tcpdumpWL.SetLogEnabled(true)
									tcpdumpWL.AddMatcher("wl-frags", regexp.MustCompile("proto UDP"))
									tcpdumpWL.Start(bt.infra, "-vvv", "src", bt.containerIP(bt.externalClient),
										"and", "dst", bt.w[0][0].IP, "and", "ip[6:2]", "&", "0x3fff", "!=", "0") // match UDP fragments
									bt.cc.CheckConnectivity()
									Eventually(tcpdumpWL.MatchCountFn("wl-frags"), "5s", "330ms").
										Should(BeNumerically("==", 3), "Expected to see 3 fragments on the wl but didn't")
								})
							}
						}
					})
				}

				Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort)), func() {
					nodePortsTest(false, false)

					if !bt.testOpts.connTimeEnabled && bt.testOpts.tunnel == "none" &&
						bt.testOpts.protocol == "tcp" && !bt.testOpts.dsr {
						Context("with small MTU between remote client and cluster", func() {
							var remoteWL *workload.Workload
							hostNP := uint16(30555)

							BeforeEach(func() {
								remoteWL = &workload.Workload{
									C:             bt.externalClient,
									Name:          "remoteWL",
									InterfaceName: "ethwl",
									Protocol:      bt.testOpts.protocol,
									MTU:           1500,
								}

								remoteWLIP := "192.168.15.15"
								remoteWL.IP = remoteWLIP
								if bt.testOpts.ipv6 {
									remoteWLIP = "dead:beef:1515::1515"
									remoteWL.IP6 = remoteWLIP
								}

								err := remoteWL.Start(bt.infra)
								Expect(err).NotTo(HaveOccurred())

								clusterIP := "10.101.0.211"
								if bt.testOpts.ipv6 {
									clusterIP = "dead:beef::abcd:0:0:211"
								}

								svcHostNP := k8sService("test-host-np", clusterIP, bt.hostW[0], 81, 8055, int32(hostNP), bt.testOpts.protocol)
								testSvcNamespace := svcHostNP.Namespace
								_, err = bt.k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), svcHostNP, metav1.CreateOptions{})
								Expect(err).NotTo(HaveOccurred())
								Eventually(checkSvcEndpoints(bt.k8sClient, svcHostNP), "10s").Should(Equal(1),
									"Service endpoints didn't get created? Is controller-manager happy?")

								if bt.testOpts.ipv6 {
									bt.externalClient.Exec("ip", "-6", "route", "add", remoteWLIP, "dev",
										remoteWL.InterfaceName, "scope", "link")
									bt.externalClient.Exec("ip", "-6", "route", "add", bt.w[0][0].IP, "via", bt.tc.Felixes[0].IPv6, "dev", "eth0")
									bt.externalClient.Exec("ip", "addr", "add", "169.254.169.254", "dev", remoteWL.InterfaceName)
									// Need to change the MTU on the host side of the veth. If
									// we change it on the eth0 of the docker iface, no ICMP
									// is generated.
									bt.externalClient.Exec("ip", "link", "set", "ethwl", "mtu", "1300")
									for _, f := range bt.tc.Felixes {
										f.Exec("ip", "-6", "route", "add", remoteWLIP,
											"via", bt.externalClient.IPv6, "dev", "eth0")
									}
								} else {
									bt.externalClient.Exec("ip", "route", "add", remoteWLIP, "dev",
										remoteWL.InterfaceName, "scope", "link")
									bt.externalClient.Exec("ip", "route", "add", bt.w[0][0].IP, "via", bt.tc.Felixes[0].IP, "dev", "eth0")
									bt.externalClient.Exec("ip", "addr", "add", "169.254.169.254", "dev", remoteWL.InterfaceName)
									// Need to change the MTU on the host side of the veth. If
									// we change it on the eth0 of the docker iface, not ICMP
									// is generated.
									bt.externalClient.Exec("ip", "link", "set", "ethwl", "mtu", "1300")
									for _, f := range bt.tc.Felixes {
										f.Exec("ip", "route", "add", remoteWLIP,
											"via", bt.externalClient.IP, "dev", "eth0")
									}
								}

								bt.pol.Spec.Ingress = []api.Rule{
									{
										Action: "Allow",
										Source: api.EntityRule{
											Nets: []string{remoteWLIP + "/" + bt.ipMask()},
										},
									},
								}
								bt.pol = bt.updatePolicy(bt.pol)
							})

							It("should have connectivity to service backend", func() {
								tcpdump := bt.w[0][0].AttachTCPDump()
								tcpdump.SetLogEnabled(true)
								tcpdump.AddMatcher("mtu-1300", regexp.MustCompile("mtu 1300"))
								tcpdump.Start(bt.infra, "-vvv", "icmp", "or", "icmp6")

								ipRouteFlushCache := []string{"ip", "route", "flush", "cache"}
								if bt.testOpts.ipv6 {
									ipRouteFlushCache = []string{"ip", "-6", "route", "flush", "cache"}
								}

								By("Trying directly to pod")
								bt.w[0][0].Exec(ipRouteFlushCache...)
								bt.cc.Expect(Some, remoteWL, bt.w[0][0], ExpectWithPorts(8055), ExpectWithRecvLen(1350))
								bt.cc.CheckConnectivity()
								Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

								By("Trying directly to node with pod")
								bt.cc.ResetExpectations()
								tcpdump.ResetCount("mtu-1300")
								bt.w[0][0].Exec(ipRouteFlushCache...)
								bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(0)), ExpectWithPorts(bt.npPort), ExpectWithRecvLen(1350))
								bt.cc.CheckConnectivity()
								Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

								By("Trying to node without pod")
								bt.cc.ResetExpectations()
								tcpdump.ResetCount("mtu-1300")
								bt.w[0][0].Exec(ipRouteFlushCache...)
								bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(1)), ExpectWithPorts(bt.npPort), ExpectWithRecvLen(1350))
								bt.cc.CheckConnectivity()
								Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))
							})

							It("should have connectivity to service host-networked backend", func() {
								tcpdump := bt.tc.Felixes[0].AttachTCPDump("eth0")
								tcpdump.SetLogEnabled(true)
								tcpdump.AddMatcher("mtu-1300", regexp.MustCompile("mtu 1300"))
								// we also need to watch for the ICMP forwarded to the host with the backend via VXLAN
								tcpdump.Start(bt.infra, "-vvv", "icmp", "or", "icmp6", "or", "udp", "port", "4789")

								ipRouteFlushCache := []string{"ip", "route", "flush", "cache"}
								if bt.testOpts.ipv6 {
									ipRouteFlushCache = []string{"ip", "-6", "route", "flush", "cache"}
								}

								By("Trying directly to host")
								bt.tc.Felixes[0].Exec(ipRouteFlushCache...)
								bt.cc.Expect(Some, remoteWL, bt.hostW[0], ExpectWithPorts(8055), ExpectWithRecvLen(1350))
								bt.cc.CheckConnectivity()
								Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

								By("Trying directly to node with pod")
								bt.cc.ResetExpectations()
								tcpdump.ResetCount("mtu-1300")
								bt.tc.Felixes[0].Exec(ipRouteFlushCache...)
								bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(0)), ExpectWithPorts(hostNP), ExpectWithRecvLen(1350))
								bt.cc.CheckConnectivity()
								Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))

								By("Trying to node without pod")
								bt.cc.ResetExpectations()
								tcpdump.ResetCount("mtu-1300")
								bt.tc.Felixes[0].Exec(ipRouteFlushCache...)
								bt.cc.Expect(Some, remoteWL, TargetIP(bt.felixIP(1)), ExpectWithPorts(hostNP), ExpectWithRecvLen(1350))
								bt.cc.CheckConnectivity()
								// tpcudmp for some reason does not print content of the vxlan
								// packet when it is over ipv6
								if !bt.testOpts.ipv6 {
									Eventually(tcpdump.MatchCountFn("mtu-1300"), "5s", "330ms").Should(BeNumerically("==", 1))
								}
							})
						})
					}
				})

				// FIXME connect time shares the same NAT table and it is a lottery which one it gets
				if !bt.testOpts.connTimeEnabled {
					Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort))+
						" ExternalTrafficPolicy=local", func() {
						nodePortsTest(true, false)
					})
					Context("with test-service being a nodeport @ "+strconv.Itoa(int(bt.npPort))+
						" InternalTrafficPolicy=local", func() {
						nodePortsTest(false, true)
					})
				}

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
			})

			It("should have connectivity when DNAT redirects to-host traffic to a local pod.", func() {
				protocol := "tcp"
				if bt.testOpts.protocol == "udp" {
					protocol = "udp"
				}

				hostIP0 := TargetIP(bt.felixIP(0))
				hostPort := uint16(8080)
				target := net.JoinHostPort(bt.w[0][0].IP, "8055")

				var (
					tool      string
					nftFamily string
				)
				if bt.testOpts.ipv6 {
					tool = "ip6tables"
					nftFamily = "ip6"
				} else {
					tool = "iptables"
					nftFamily = "ip"
				}

				policy := api.NewNetworkPolicy()
				policy.Name = "allow-all"
				policy.Namespace = "default"
				one := float64(1)
				policy.Spec.Order = &one
				policy.Spec.Ingress = []api.Rule{{Action: api.Allow}}
				policy.Spec.Egress = []api.Rule{{Action: api.Allow}}
				policy.Spec.Selector = "all()"
				_, err := bt.calicoClient.NetworkPolicies().Create(utils.Ctx, policy, utils.NoOptions)
				Expect(err).NotTo(HaveOccurred())

				expectNormalConnectivity := func() {
					bt.cc.ResetExpectations()
					bt.cc.ExpectNone(bt.tc.Felixes[1], hostIP0, hostPort)
					bt.cc.ExpectNone(bt.externalClient, hostIP0, hostPort)
					bt.cc.ExpectNone(bt.w[1][0], hostIP0, hostPort)
					bt.cc.CheckConnectivity()
					bt.cc.ResetExpectations()
				}

				By("checking initial connectivity", func() {
					expectNormalConnectivity()
				})

				By("installing 3rd party DNAT rules", func() {
					// Install a DNAT in first felix
					if NFTMode() {
						bt.tc.Felixes[0].Exec("nft", "create", "table", nftFamily, "destnat")
						bt.tc.Felixes[0].Exec("nft", "add", "chain", nftFamily, "destnat", "prerouting", "{ type nat hook prerouting priority dstnat; }")
						bt.tc.Felixes[0].Exec("nft", "add", "rule", nftFamily, "destnat", "prerouting", protocol, "dport", fmt.Sprintf("%d", hostPort), "dnat", target)
					} else {
						bt.tc.Felixes[0].Exec(
							tool, "-w", "10", "-W", "100000", "-t", "nat", "-A", "PREROUTING", "-p", protocol, "-m", protocol,
							"--dport", fmt.Sprintf("%d", hostPort), "-j", "DNAT", "--to-destination", target)

						bt.cc.ResetExpectations()
						bt.cc.ExpectSome(bt.tc.Felixes[1], hostIP0, hostPort)
						bt.cc.ExpectSome(bt.externalClient, hostIP0, hostPort)
						bt.cc.ExpectSome(bt.w[1][0], hostIP0, hostPort)
						bt.cc.CheckConnectivity()
						bt.cc.ResetExpectations()
					}
				})

				By("removing 3rd party rules and check connectivity is back to normal again", func() {
					if NFTMode() {
						bt.tc.Felixes[0].Exec("nft", "delete", "table", nftFamily, "destnat")
					} else {
						bt.tc.Felixes[0].Exec(
							tool, "-w", "10", "-W", "100000", "-t", "nat", "-D", "PREROUTING", "-p", protocol, "-m", protocol,
							"--dport", fmt.Sprintf("%d", hostPort), "-j", "DNAT", "--to-destination", target)
					}

					expectNormalConnectivity()
				})
			})

			It("should have connectivity from host-networked pods via service to host-networked backend", func() {
				By("Setting up the service")
				testSvc := k8sService("host-svc", bt.clusterIP, bt.hostW[0], 80, 8055, 0, bt.testOpts.protocol)
				testSvcNamespace := testSvc.Namespace
				k8sClient := bt.infra.(*infrastructure.K8sDatastoreInfra).K8sClient
				_, err := k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
				Expect(err).NotTo(HaveOccurred())
				Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(1),
					"Service endpoints didn't get created? Is controller-manager happy?")

				By("Testing connectivity")
				port := uint16(testSvc.Spec.Ports[0].Port)

				hostW0SrcIP := ExpectWithSrcIPs(bt.felixIP(0))
				hostW1SrcIP := ExpectWithSrcIPs(bt.felixIP(1))

				bt.cc.Expect(Some, bt.hostW[0], TargetIP(bt.clusterIP), ExpectWithPorts(port), hostW0SrcIP)
				bt.cc.Expect(Some, bt.hostW[1], TargetIP(bt.clusterIP), ExpectWithPorts(port), hostW1SrcIP)
				bt.cc.CheckConnectivity()
			})
		})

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

		Describe("3rd party CNI", func() {
			// We do not use tunnel in such environments, no need to test.
			if bt.testOpts.tunnel != "none" {
				return
			}

			BeforeEach(func() {
				// To mimic 3rd party CNI, we do not install IPPools and set the source to
				// learn routes to WorkloadIPs as IPAM/CNI is not going to provide either.
				bt.options.UseIPPools = false
				bt.options.SimulateBIRDRoutes = true
				bt.options.ExtraEnvVars["FELIX_ROUTESOURCE"] = "WorkloadIPs"
				bt.setupCluster(2)
			})

			Describe("CNI installs NAT outgoing iptable rules", func() {
				var extWorkload *workload.Workload
				BeforeEach(func() {
					if NFTMode() {
						Skip("NFT does not support third-party rules")
					}

					c := infrastructure.RunExtClient(bt.infra, "ext-workload")
					extWorkload = &workload.Workload{
						C:        c,
						Name:     "ext-workload",
						Ports:    "4321",
						Protocol: bt.testOpts.protocol,
						IP:       bt.containerIP(c),
					}

					err := extWorkload.Start(bt.infra) // FIXME
					Expect(err).NotTo(HaveOccurred())

					tool := "iptables"
					if bt.testOpts.ipv6 {
						tool = "ip6tables"
					}

					for _, felix := range bt.tc.Felixes {
						felix.Exec(tool, "-t", "nat", "-A", "POSTROUTING", "-d", extWorkload.IP, "-j", "MASQUERADE")
					}
				})

				It("should have connectivity to external workload", func() {
					By("allowing any traffic", func() {
						pol := api.NewGlobalNetworkPolicy()
						pol.Namespace = "fv"
						pol.Name = "policy-1"
						pol.Spec.Ingress = []api.Rule{{Action: "Allow"}}
						pol.Spec.Egress = []api.Rule{{Action: "Allow"}}
						pol.Spec.Selector = "all()"

						pol = bt.createPolicy(pol)

						bt.cc.ExpectSome(bt.w[1][0], bt.w[0][0])
						bt.cc.ExpectSome(bt.w[1][1], bt.w[0][0])
						bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
						bt.cc.ResetExpectations()
					})

					By("checking connectivity to the external workload", func() {
						bt.cc.Expect(Some, bt.w[0][0], extWorkload, ExpectWithPorts(4321), ExpectWithSrcIPs(bt.felixIP(0)))
						bt.cc.Expect(Some, bt.w[1][0], extWorkload, ExpectWithPorts(4321), ExpectWithSrcIPs(bt.felixIP(1)))
						bt.cc.CheckConnectivity(conntrackChecks(bt.tc.Felixes)...)
					})
				})

				AfterEach(func() {
					extWorkload.Stop()
				})
			})
		})

		Context("With host interface not managed by calico", func() {
			BeforeEach(func() {
				bt.setupCluster(2)
				poolName := infrastructure.DefaultIPPoolName
				if bt.testOpts.ipv6 {
					poolName = infrastructure.DefaultIPv6PoolName
				}
				pool, err := bt.calicoClient.IPPools().Get(context.TODO(), poolName, options2.GetOptions{})
				Expect(err).NotTo(HaveOccurred())
				pool.Spec.NATOutgoing = false
				pool, err = bt.calicoClient.IPPools().Update(context.TODO(), pool, options2.SetOptions{})
				Expect(err).NotTo(HaveOccurred())

				pol := api.NewGlobalNetworkPolicy()
				pol.Name = "allow-all"
				pol.Spec.Ingress = []api.Rule{{Action: api.Allow}}
				pol.Spec.Egress = []api.Rule{{Action: api.Allow}}
				pol.Spec.Selector = "all()"

				pol = bt.createPolicy(pol)
			})

			if bt.testOpts.protocol == "udp" || bt.testOpts.tunnel == "ipip" || bt.testOpts.ipv6 {
				return
			}
			It("should allow traffic from workload to this host device", func() {
				var (
					test30            *workload.Workload
					test30IP          string
					test30ExtIP       string
					test30Route, mask string
				)
				if bt.testOpts.ipv6 {
					test30IP = "fd00::3001"
					test30ExtIP = "1000::0030"
					test30Route = "fd00::3000/120"
					mask = "128"
				} else {
					test30IP = "192.168.30.1"
					test30ExtIP = "10.0.0.30"
					test30Route = "192.168.30.0/24"
					mask = "32"
				}

				test30 = &workload.Workload{
					Name:          "test30",
					C:             bt.tc.Felixes[1].Container,
					IP:            test30IP,
					Ports:         "57005", // 0xdead
					Protocol:      bt.testOpts.protocol,
					InterfaceName: "test30",
					MTU:           1500, // Need to match host MTU or felix will restart.
				}
				err := test30.Start(bt.infra)
				Expect(err).NotTo(HaveOccurred())
				// assign address to test30 and add route to the .30 network
				if bt.testOpts.ipv6 {
					bt.tc.Felixes[1].Exec("ip", "-6", "route", "add", test30Route, "dev", "test30")
					bt.tc.Felixes[1].Exec("ip", "-6", "addr", "add", test30ExtIP+"/"+mask, "dev", "test30")
					_, err = test30.RunCmd("ip", "-6", "route", "add", test30ExtIP+"/"+mask, "dev", "eth0")
					Expect(err).NotTo(HaveOccurred())
					// Add a route to the test workload to the fake external
					// client emulated by the test-workload
					_, err = test30.RunCmd("ip", "-6", "route", "add", bt.w[1][1].IP+"/"+mask, "via", test30ExtIP)
					Expect(err).NotTo(HaveOccurred())

				} else {
					bt.tc.Felixes[1].Exec("ip", "route", "add", test30Route, "dev", "test30")
					bt.tc.Felixes[1].Exec("ip", "addr", "add", test30ExtIP+"/"+mask, "dev", "test30")
					_, err = test30.RunCmd("ip", "route", "add", test30ExtIP+"/"+mask, "dev", "eth0")
					Expect(err).NotTo(HaveOccurred())
					// Add a route to the test workload to the fake external
					// client emulated by the test-workload
					_, err = test30.RunCmd("ip", "route", "add", bt.w[1][1].IP+"/"+mask, "via", test30ExtIP)
					Expect(err).NotTo(HaveOccurred())

				}

				bt.cc.ResetExpectations()
				bt.cc.ExpectSome(bt.w[1][1], TargetIP(test30.IP), 0xdead)
				bt.cc.CheckConnectivity()
			})
		})

		Context("With BPFEnforceRPF=Strict", func() {
			BeforeEach(func() {
				bt.options.ExtraEnvVars["FELIX_BPFEnforceRPF"] = "Strict"
				bt.setupCluster(2)
			})

			// Test doesn't use services so ignore the runs with those turned on.
			if bt.testOpts.protocol == "udp" && !bt.testOpts.connTimeEnabled && !bt.testOpts.dsr {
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
	})
}

func typeMetaV1(kind string) metav1.TypeMeta {
	return metav1.TypeMeta{
		Kind:       kind,
		APIVersion: "v1",
	}
}

func objectMetaV1(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:        name,
		Namespace:   "default",
		Annotations: make(map[string]string),
	}
}

func dumpNATmaps(felixes []*infrastructure.Felix) ([]nat.MapMem, []nat.BackendMapMem, []nat.MaglevMapMem) {
	bpfsvcs := make([]nat.MapMem, len(felixes))
	bpfeps := make([]nat.BackendMapMem, len(felixes))
	bpfcheps := make([]nat.MaglevMapMem, len(felixes))

	// Felixes are independent, we can dump the maps  concurrently
	var wg sync.WaitGroup

	for i := range felixes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer GinkgoRecover()
			bpfsvcs[i], bpfeps[i], bpfcheps[i] = dumpNATMaps(felixes[i])
		}(i)
	}

	wg.Wait()

	return bpfsvcs, bpfeps, bpfcheps
}

func dumpNATmapsAny(family int, felixes []*infrastructure.Felix) (
	[]map[nat.FrontendKeyInterface]nat.FrontendValue,
	[]map[nat.BackendKey]nat.BackendValueInterface,
	[]map[nat.MaglevBackendKeyInterface]nat.BackendValueInterface,
) {
	bpfsvcs := make([]map[nat.FrontendKeyInterface]nat.FrontendValue, len(felixes))
	bpfeps := make([]map[nat.BackendKey]nat.BackendValueInterface, len(felixes))
	bpfcheps := make([]map[nat.MaglevBackendKeyInterface]nat.BackendValueInterface, len(felixes))

	// Felixes are independent, we can dump the maps  concurrently
	var wg sync.WaitGroup

	for i := range felixes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer GinkgoRecover()
			bpfsvcs[i], bpfeps[i], bpfcheps[i] = dumpNATMapsAny(family, felixes[i])
		}(i)
	}

	wg.Wait()

	return bpfsvcs, bpfeps, bpfcheps
}

func dumpNATmapsV6(felixes []*infrastructure.Felix) ([]nat.MapMemV6, []nat.BackendMapMemV6, []nat.MaglevMapMemV6) {
	bpfsvcs := make([]nat.MapMemV6, len(felixes))
	bpfeps := make([]nat.BackendMapMemV6, len(felixes))
	cheps := make([]nat.MaglevMapMemV6, len(felixes))

	// Felixes are independent, we can dump the maps  concurrently
	var wg sync.WaitGroup

	for i := range felixes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer GinkgoRecover()
			bpfsvcs[i], bpfeps[i], cheps[i] = dumpNATMapsV6(felixes[i])
		}(i)
	}

	wg.Wait()

	return bpfsvcs, bpfeps, cheps
}

func dumpNATMaps(felix *infrastructure.Felix) (nat.MapMem, nat.BackendMapMem, nat.MaglevMapMem) {
	return dumpNATMap(felix), dumpEPMap(felix), dumpMaglevMap(felix)
}

func dumpNATMapsV6(felix *infrastructure.Felix) (nat.MapMemV6, nat.BackendMapMemV6, nat.MaglevMapMemV6) {
	return dumpNATMapV6(felix), dumpEPMapV6(felix), dumpMaglevMapV6(felix)
}

func dumpNATMapsAny(family int, felix *infrastructure.Felix) (
	map[nat.FrontendKeyInterface]nat.FrontendValue,
	map[nat.BackendKey]nat.BackendValueInterface,
	map[nat.MaglevBackendKeyInterface]nat.BackendValueInterface,
) {
	f := make(map[nat.FrontendKeyInterface]nat.FrontendValue)
	b := make(map[nat.BackendKey]nat.BackendValueInterface)
	m := make(map[nat.MaglevBackendKeyInterface]nat.BackendValueInterface)

	if family == 6 {
		f6, b6, m6 := dumpNATMapsV6(felix)
		for k, v := range f6 {
			f[k] = v
		}
		for k, v := range b6 {
			b[k] = v
		}
		for k, v := range m6 {
			m[k] = v
		}
	} else {
		f4, b4, m4 := dumpNATMaps(felix)
		for k, v := range f4 {
			f[k] = v
		}
		for k, v := range b4 {
			b[k] = v
		}
		for k, v := range m4 {
			m[k] = v
		}
	}

	return f, b, m
}

func dumpCTMapsAny(family int, felix *infrastructure.Felix) map[conntrack.KeyInterface]conntrack.ValueInterface {
	m := make(map[conntrack.KeyInterface]conntrack.ValueInterface)

	if family == 4 {
		ctMap := dumpCTMap(felix)
		for k, v := range ctMap {
			m[k] = v
		}
	} else {
		ctMap := dumpCTMapV6(felix)
		for k, v := range ctMap {
			m[k] = v
		}
	}
	return m
}

func dumpBPFMap(felix *infrastructure.Felix, m maps.Map, iter func(k, v []byte)) {
	// Wait for the map to exist before trying to access it.  Otherwise, we
	// might fail a test that was retrying this dump anyway.
	Eventually(func() bool {
		return felix.FileExists(m.Path())
	}, "10s", "300ms").Should(BeTrue(), fmt.Sprintf("dumpBPFMap: map %s didn't show up inside container", m.Path()))
	cmd, err := maps.DumpMapCmd(m)
	Expect(err).NotTo(HaveOccurred(), "Failed to get BPF map dump command: "+m.Path())
	log.WithField("cmd", cmd).Debug("dumpBPFMap")
	out, err := felix.ExecOutput(cmd...)
	Expect(err).NotTo(HaveOccurred(), "Failed to get dump BPF map: "+m.Path())
	if strings.Contains(m.(*maps.PinnedMap).Type, "percpu") {
		err = bpf.IterPerCpuMapCmdOutput([]byte(out), iter)
	} else {
		err = bpf.IterMapCmdOutput([]byte(out), iter)
	}
	Expect(err).NotTo(HaveOccurred(), "Failed to parse BPF map dump: "+m.Path())
}

func dumpNATMap(felix *infrastructure.Felix) nat.MapMem {
	bm := nat.FrontendMap()
	m := make(nat.MapMem)
	dumpBPFMap(felix, bm, nat.MapMemIter(m))
	return m
}

func dumpEPMap(felix *infrastructure.Felix) nat.BackendMapMem {
	bm := nat.BackendMap()
	m := make(nat.BackendMapMem)
	dumpBPFMap(felix, bm, nat.BackendMapMemIter(m))
	return m
}

func dumpMaglevMap(felix *infrastructure.Felix) nat.MaglevMapMem {
	bm := nat.MaglevMap()
	m := make(nat.MaglevMapMem)
	dumpBPFMap(felix, bm, nat.MaglevMapMemIter(m))
	return m
}

func dumpMaglevMapV6(felix *infrastructure.Felix) nat.MaglevMapMemV6 {
	bm := nat.MaglevMapV6()
	m := make(nat.MaglevMapMemV6)
	dumpBPFMap(felix, bm, nat.MaglevMapMemV6Iter(m))
	return m
}

func dumpNATMapV6(felix *infrastructure.Felix) nat.MapMemV6 {
	bm := nat.FrontendMapV6()
	m := make(nat.MapMemV6)
	dumpBPFMap(felix, bm, nat.MapMemV6Iter(m))
	return m
}

func dumpEPMapV6(felix *infrastructure.Felix) nat.BackendMapMemV6 {
	bm := nat.BackendMapV6()
	m := make(nat.BackendMapMemV6)
	dumpBPFMap(felix, bm, nat.BackendMapMemV6Iter(m))
	return m
}

func dumpAffMap(felix *infrastructure.Felix) nat.AffinityMapMem {
	bm := nat.AffinityMap()
	m := make(nat.AffinityMapMem)
	dumpBPFMap(felix, bm, nat.AffinityMapMemIter(m))
	return m
}

func dumpAffMapV6(felix *infrastructure.Felix) nat.AffinityMapMemV6 {
	bm := nat.AffinityMapV6()
	m := make(nat.AffinityMapMemV6)
	dumpBPFMap(felix, bm, nat.AffinityMapMemV6Iter(m))
	return m
}

func dumpCTMap(felix *infrastructure.Felix) conntrack.MapMem {
	bm := conntrack.Map()
	m := make(conntrack.MapMem)
	dumpBPFMap(felix, bm, conntrack.MapMemIter(m))
	return m
}

func dumpCTMapV6(felix *infrastructure.Felix) conntrack.MapMemV6 {
	bm := conntrack.MapV6()
	m := make(conntrack.MapMemV6)
	dumpBPFMap(felix, bm, conntrack.MapMemIterV6(m))
	return m
}

func dumpSendRecvMap(felix *infrastructure.Felix) nat.SendRecvMsgMapMem {
	bm := nat.SendRecvMsgMap()
	m := make(nat.SendRecvMsgMapMem)
	dumpBPFMap(felix, bm, nat.SendRecvMsgMapMemIter(m))
	return m
}

func dumpSendRecvMapV6(felix *infrastructure.Felix) nat.SendRecvMsgMapMemV6 {
	bm := nat.SendRecvMsgMapV6()
	m := make(nat.SendRecvMsgMapMemV6)
	dumpBPFMap(felix, bm, nat.SendRecvMsgMapMemV6Iter(m))
	return m
}

func dumpIfStateMap(felix *infrastructure.Felix) ifstate.MapMem {
	im := ifstate.Map()
	m := make(ifstate.MapMem)
	dumpBPFMap(felix, im, ifstate.MapMemIter(m))
	return m
}

func dumpIPSetsMap(felix *infrastructure.Felix) ipsets.MapMem {
	im := ipsets.Map()
	m := make(ipsets.MapMem)
	dumpBPFMap(felix, im, ipsets.MapMemIter(m))
	return m
}

func dumpIPSets6Map(felix *infrastructure.Felix) ipsets.MapMemV6 {
	im := ipsets.MapV6()
	m := make(ipsets.MapMemV6)
	dumpBPFMap(felix, im, ipsets.MapMemV6Iter(m))
	return m
}

func ensureAllNodesBPFProgramsAttached(felixes []*infrastructure.Felix, ifacesExtra ...string) {
	for _, felix := range felixes {
		ensureBPFProgramsAttachedOffset(2, felix, ifacesExtra...)
	}
}

func ensureBPFProgramsAttached(felix *infrastructure.Felix, ifacesExtra ...string) {
	ensureBPFProgramsAttachedOffset(2, felix, ifacesExtra...)
}

func ensureBPFProgramsAttachedOffset(offset int, felix *infrastructure.Felix, ifacesExtra ...string) {
	expectedIfaces := []string{"eth0"}
	if felix.ExpectedIPIPTunnelAddr != "" {
		expectedIfaces = append(expectedIfaces, "tunl0")
	}
	if felix.ExpectedVXLANTunnelAddr != "" {
		expectedIfaces = append(expectedIfaces, "vxlan.calico")
	}
	if felix.ExpectedWireguardTunnelAddr != "" {
		expectedIfaces = append(expectedIfaces, "wireguard.cali")
	}
	if felix.ExpectedWireguardV6TunnelAddr != "" {
		expectedIfaces = append(expectedIfaces, "wg-v6.cali")
	}

	for _, w := range felix.Workloads {
		if w.Runs() {
			if iface := w.GetInterfaceName(); iface != "" {
				expectedIfaces = append(expectedIfaces, iface)
			}
			if iface := w.GetSpoofInterfaceName(); iface != "" {
				expectedIfaces = append(expectedIfaces, iface)
			}
		}
	}

	expectedIfaces = append(expectedIfaces, ifacesExtra...)
	ensureBPFProgramsAttachedOffsetWithIPVersion(offset+1, felix,
		true, felix.TopologyOptions.EnableIPv6,
		expectedIfaces...)
}

func ensureBPFProgramsAttachedOffsetWithIPVersion(offset int, felix *infrastructure.Felix, v4, v6 bool, ifaces ...string) {
	var expFlgs uint32

	if v4 {
		expFlgs |= ifstate.FlgIPv4Ready
	}
	if v6 {
		expFlgs |= ifstate.FlgIPv6Ready
	}

	EventuallyWithOffset(offset, func() []string {
		prog := []string{}
		m := dumpIfStateMap(felix)
		for _, v := range m {
			flags := v.Flags()
			if (flags & (ifstate.FlgIPv6Ready | ifstate.FlgIPv4Ready)) == expFlgs {
				prog = append(prog, v.IfName())
			}
		}
		return prog
	}, "1m", "1s").Should(ContainElements(ifaces))
}

func k8sService(name, clusterIP string, w *workload.Workload, port,
	tgtPort int, nodePort int32, protocol string,
) *v1.Service {
	k8sProto := v1.ProtocolTCP
	if protocol == "udp" {
		k8sProto = v1.ProtocolUDP
	}

	svcType := v1.ServiceTypeClusterIP
	if nodePort != 0 {
		svcType = v1.ServiceTypeNodePort
	}

	meta := objectMetaV1(name)
	return &v1.Service{
		TypeMeta:   typeMetaV1("Service"),
		ObjectMeta: meta,
		Spec: v1.ServiceSpec{
			ClusterIP: clusterIP,
			Type:      svcType,
			Selector: map[string]string{
				"name": w.Name,
			},
			Ports: []v1.ServicePort{
				{
					Protocol:   k8sProto,
					Port:       int32(port),
					NodePort:   nodePort,
					Name:       fmt.Sprintf("port-%d", tgtPort),
					TargetPort: intstr.FromInt32(int32(tgtPort)),
				},
			},
		},
	}
}

func k8sLBService(name, clusterIP string, wname string, port,
	tgtPort int, protocol string, externalIPs, srcRange []string,
) *v1.Service {
	k8sProto := v1.ProtocolTCP
	if protocol == "udp" {
		k8sProto = v1.ProtocolUDP
	}

	svcType := v1.ServiceTypeLoadBalancer
	return &v1.Service{
		TypeMeta:   typeMetaV1("Service"),
		ObjectMeta: objectMetaV1(name),
		Spec: v1.ServiceSpec{
			ClusterIP:                clusterIP,
			Type:                     svcType,
			LoadBalancerSourceRanges: srcRange,
			ExternalIPs:              externalIPs,
			Selector: map[string]string{
				"name": wname,
			},
			Ports: []v1.ServicePort{
				{
					Protocol:   k8sProto,
					Port:       int32(port),
					Name:       fmt.Sprintf("port-%d", tgtPort),
					TargetPort: intstr.FromInt32(int32(tgtPort)),
				},
			},
		},
	}
}

func k8sServiceWithExtIP(name, clusterIP string, w *workload.Workload, port,
	tgtPort int, nodePort int32, protocol string, externalIPs []string,
) *v1.Service {
	k8sProto := v1.ProtocolTCP
	if protocol == "udp" {
		k8sProto = v1.ProtocolUDP
	}

	svcType := v1.ServiceTypeClusterIP
	if nodePort != 0 {
		svcType = v1.ServiceTypeNodePort
	}
	return &v1.Service{
		TypeMeta:   typeMetaV1("Service"),
		ObjectMeta: objectMetaV1(name),
		Spec: v1.ServiceSpec{
			ClusterIP:   clusterIP,
			Type:        svcType,
			ExternalIPs: externalIPs,
			Selector: map[string]string{
				"name": w.Name,
			},
			Ports: []v1.ServicePort{
				{
					Protocol:   k8sProto,
					Port:       int32(port),
					NodePort:   nodePort,
					Name:       fmt.Sprintf("port-%d", tgtPort),
					TargetPort: intstr.FromInt32(int32(tgtPort)),
				},
			},
		},
	}
}

func k8sGetEpsForService(k8s kubernetes.Interface, svc *v1.Service) []discovery.EndpointSlice {
	eps, err := k8s.DiscoveryV1().
		EndpointSlices(svc.Namespace).
		List(context.Background(), metav1.ListOptions{
			LabelSelector: "kubernetes.io/service-name=" + svc.Name,
		})
	Expect(err).NotTo(HaveOccurred())
	return eps.Items
}

func k8sGetEpsForServiceFunc(k8s kubernetes.Interface, svc *v1.Service) func() []discovery.EndpointSlice {
	return func() []discovery.EndpointSlice {
		return k8sGetEpsForService(k8s, svc)
	}
}

func checkSvcEndpoints(k8s kubernetes.Interface, svc *v1.Service) func() int {
	return func() int {
		epslices := k8sGetEpsForService(k8s, svc)
		totalEps := 0
		for _, eps := range epslices {
			if eps.Endpoints == nil {
				continue
			}
			totalEps += len(eps.Endpoints)
		}
		return totalEps
	}
}

func k8sUpdateService(k8sClient kubernetes.Interface, nameSpace, svcName string, oldsvc, newsvc *v1.Service) {
	svc, err := k8sClient.CoreV1().
		Services(nameSpace).
		Get(context.Background(), svcName, metav1.GetOptions{})
	Expect(err).NotTo(HaveOccurred())
	log.WithField("origSvc", svc).Info("Read original service before updating it")
	newsvc.ResourceVersion = svc.ResourceVersion
	_, err = k8sClient.CoreV1().Services(nameSpace).Update(context.Background(), newsvc, metav1.UpdateOptions{})
	Expect(err).NotTo(HaveOccurred())
	Eventually(checkSvcEndpoints(k8sClient, oldsvc), "10s").Should(Equal(1),
		"Service endpoints didn't get created? Is controller-manager happy?")
	updatedSvc, err := k8sClient.CoreV1().Services(nameSpace).Get(context.Background(), svcName, metav1.GetOptions{})
	Expect(err).NotTo(HaveOccurred())
	log.WithField("updatedSvc", updatedSvc).Info("Read back updated Service")
}

func k8sCreateLBServiceWithEndPoints(k8sClient kubernetes.Interface, name, clusterIP string, w *workload.Workload, port,
	tgtPort int, protocol string, externalIPs, srcRange []string,
) *v1.Service {
	var (
		testSvc          *v1.Service
		testSvcNamespace string
		epslen           int
	)
	if w != nil {
		testSvc = k8sLBService(name, clusterIP, w.Name, port, tgtPort, protocol, externalIPs, srcRange)
		epslen = 1
	} else {
		testSvc = k8sLBService(name, clusterIP, "nobackend", port, tgtPort, protocol, externalIPs, srcRange)
		epslen = 0
	}
	testSvcNamespace = testSvc.Namespace
	_, err := k8sClient.CoreV1().Services(testSvcNamespace).Create(context.Background(), testSvc, metav1.CreateOptions{})
	Expect(err).NotTo(HaveOccurred())
	Eventually(checkSvcEndpoints(k8sClient, testSvc), "10s").Should(Equal(epslen),
		"Service endpoints didn't get created? Is controller-manager happy?")
	return testSvc
}

func checkNodeConntrack(felixes []*infrastructure.Felix) error {
	for i, felix := range felixes {
		conntrackOut, err := felix.ExecOutput("conntrack", "-L")
		ExpectWithOffset(1, err).NotTo(HaveOccurred(), "conntrack -L failed")
		lines := strings.Split(conntrackOut, "\n")
	lineLoop:
		for _, line := range lines {
			line = strings.Trim(line, " ")
			if strings.Contains(line, "src=") {
				// Whether traffic is generated in host namespace, or involves NAT, each
				// conntrack entry should be related to node's address
				if strings.Contains(line, felix.GetIP()) {
					continue lineLoop
				}
				if strings.Contains(line, felix.IPv6) {
					continue lineLoop
				}
				if felix.ExpectedIPIPTunnelAddr != "" && strings.Contains(line, felix.ExpectedIPIPTunnelAddr) {
					continue lineLoop
				}
				if felix.ExpectedVXLANTunnelAddr != "" && strings.Contains(line, felix.ExpectedVXLANTunnelAddr) {
					continue lineLoop
				}
				if felix.ExpectedWireguardTunnelAddr != "" && strings.Contains(line, felix.ExpectedWireguardTunnelAddr) {
					continue lineLoop
				}
				if felix.ExpectedVXLANV6TunnelAddr != "" && strings.Contains(line, felix.ExpectedVXLANV6TunnelAddr) {
					continue lineLoop
				}
				if felix.ExpectedWireguardV6TunnelAddr != "" && strings.Contains(line, felix.ExpectedWireguardV6TunnelAddr) {
					continue lineLoop
				}
				// Ignore DHCP
				if strings.Contains(line, "sport=67 dport=68") {
					continue lineLoop
				}
				// Ignore any flows that come from the host itself.  For example, some programs send
				// broadcast probe packets on all interfaces they can see. (Spotify, for example.)
				myAddrs, err := net.InterfaceAddrs()
				Expect(err).NotTo(HaveOccurred())
				for _, a := range myAddrs {
					if strings.Contains(line, a.String()) {
						continue lineLoop
					}
				}
				return fmt.Errorf("unexpected conntrack not from host (felix[%d]): %s", i, line)
			}
		}
	}

	return nil
}

func conntrackCheck(felixes []*infrastructure.Felix) func() error {
	return func() error {
		return checkNodeConntrack(felixes)
	}
}

func conntrackFlushWorkloadEntries(felixes []*infrastructure.Felix) func() {
	return func() {
		for _, felix := range felixes {
			for _, w := range felix.Workloads {
				wIP := w.GetIP()
				if wIP == felix.GetIP() || wIP == felix.GetIPv6() {
					continue // Skip host-networked workloads.
				}
				for _, dirn := range []string{"--orig-src", "--orig-dst", "--reply-dst", "--reply-src"} {
					err := felix.ExecMayFail("conntrack", "-D", dirn, w.GetIP())
					if err != nil && strings.Contains(err.Error(), "0 flow entries have been deleted") {
						// Expected "error" when there are no matching flows.
						continue
					}
					ExpectWithOffset(1, err).NotTo(HaveOccurred(), "conntrack -D failed")
				}
			}
		}
	}
}

func conntrackChecks(felixes []*infrastructure.Felix) []any {
	if felixes[0].ExpectedIPIPTunnelAddr != "" ||
		felixes[0].ExpectedWireguardTunnelAddr != "" ||
		felixes[0].ExpectedWireguardV6TunnelAddr != "" {
		return nil
	}

	return []any{
		CheckWithInit(conntrackFlushWorkloadEntries(felixes)),
		CheckWithFinalTest(conntrackCheck(felixes)),
		CheckWithBeforeRetry(conntrackFlushWorkloadEntries(felixes)),
	}
}

func setRPF(felixes []*infrastructure.Felix, tunnel string, all, main int) {
	allStr := strconv.Itoa(all)
	mainStr := strconv.Itoa(main)

	var wg sync.WaitGroup

	for _, felix := range felixes {
		wg.Add(1)
		go func(felix *infrastructure.Felix) {
			defer wg.Done()
			Eventually(func() error {
				// N.B. we only support environment with not so strict RPF - can be
				// strict per iface, but not for all.
				if err := felix.ExecMayFail("sysctl", "-w", "net.ipv4.conf.all.rp_filter="+allStr); err != nil {
					return err
				}
				switch tunnel {
				case "none":
					if err := felix.ExecMayFail("sysctl", "-w", "net.ipv4.conf.eth0.rp_filter="+mainStr); err != nil {
						return err
					}
				case "ipip":
					if err := felix.ExecMayFail("sysctl", "-w", "net.ipv4.conf.tunl0.rp_filter="+mainStr); err != nil {
						return err
					}
				case "wireguard":
					if err := felix.ExecMayFail("sysctl", "-w", "net.ipv4.conf.wireguard/cali.rp_filter="+mainStr); err != nil {
						return err
					}
				case "vxlan":
					if err := felix.ExecMayFail("sysctl", "-w", "net.ipv4.conf.vxlan/calico.rp_filter="+mainStr); err != nil {
						return err
					}
				}

				return nil
			}, "5s", "200ms").Should(Succeed())
		}(felix)
	}

	wg.Wait()
}

func checkServiceRoute(felix *infrastructure.Felix, ip string) bool {
	var (
		out string
		err error
	)

	if strings.Contains(ip, ":") && felix.TopologyOptions.EnableIPv6 {
		out, err = felix.ExecOutput("ip", "-6", "route")
	} else {
		out, err = felix.ExecOutput("ip", "route")
	}
	Expect(err).NotTo(HaveOccurred())

	lines := strings.Split(out, "\n")
	rtRE := regexp.MustCompile(ip + " .* dev bpfin.cali")

	return slices.ContainsFunc(lines, rtRE.MatchString)
}

func checkIfPolicyOrRuleProgrammed(felix *infrastructure.Felix, iface, hook, polName, action string, isWorkload bool, polType string, ipFamily proto.IPVersion) bool {
	startStr := ""
	endStr := ""
	if polType != "" {
		startStr = fmt.Sprintf("Start of %s %s", polType, polName)
		endStr = fmt.Sprintf("End of %s %s", polType, polName)
	}
	actionStr := fmt.Sprintf("Start of rule %s action:\"%s\"", polName, action)
	var policyDbg bpf.PolicyDebugInfo
	out, err := felix.ExecOutput("cat", bpf.PolicyDebugJSONFileName(iface, hook, ipFamily))
	if err != nil {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(out)))
	err = dec.Decode(&policyDbg)
	if err != nil {
		return false
	}

	hookStr := "tc ingress"
	if isWorkload {
		if hook == "ingress" {
			hookStr = "tc egress"
		}
	} else {
		if hook == "egress" {
			hookStr = "tc egress"
		}
	}
	if policyDbg.IfaceName != iface || policyDbg.Hook != hookStr || policyDbg.Error != "" {
		return false
	}

	startOfPolicy := false
	endOfPolicy := false
	actionMatch := false

	for _, insn := range policyDbg.PolicyInfo {
		for _, comment := range insn.Comments {
			if strings.Contains(comment, startStr) {
				startOfPolicy = true
			}
			if strings.Contains(comment, actionStr) && startOfPolicy && !endOfPolicy {
				actionMatch = true
			}
			if startOfPolicy && actionMatch && strings.Contains(comment, endStr) {
				endOfPolicy = true
			}
		}
	}

	return (startOfPolicy && endOfPolicy && actionMatch)
}

func bpfCheckIfRuleProgrammed(felix *infrastructure.Felix, iface, hook, polName, action string, isWorkload bool) bool {
	return checkIfPolicyOrRuleProgrammed(felix, iface, hook, polName, action, isWorkload, "", proto.IPVersion_IPV4)
}

func bpfCheckIfNetworkPolicyProgrammed(felix *infrastructure.Felix, iface, hook, polNS, polName, action string, isWorkload bool) bool {
	namespacedName := fmt.Sprintf("%s/%s", polNS, polName)
	return checkIfPolicyOrRuleProgrammed(felix, iface, hook, namespacedName, action, isWorkload, "NetworkPolicy", proto.IPVersion_IPV4)
}

func bpfCheckIfGlobalNetworkPolicyProgrammed(felix *infrastructure.Felix, iface, hook, polName, action string, isWorkload bool) bool {
	return checkIfPolicyOrRuleProgrammed(felix, iface, hook, polName, action, isWorkload, "GlobalNetworkPolicy", proto.IPVersion_IPV4)
}

func bpfCheckIfGlobalNetworkPolicyProgrammedV6(felix *infrastructure.Felix, iface, hook, polName, action string, isWorkload bool) bool {
	return checkIfPolicyOrRuleProgrammed(felix, iface, hook, polName, action, isWorkload, "GlobalNetworkPolicy", proto.IPVersion_IPV6)
}

func bpfDumpPolicy(felix *infrastructure.Felix, iface, hook string) string {
	var (
		out string
		err error
	)

	if felix.TopologyOptions.EnableIPv6 {
		out, err = felix.ExecOutput("calico-bpf", "-6", "policy", "dump", iface, hook)
	} else {
		out, err = felix.ExecOutput("calico-bpf", "policy", "dump", iface, hook)
	}
	Expect(err).NotTo(HaveOccurred())
	return out
}

func bpfDumpPolicyAsm(felix *infrastructure.Felix, iface, hook string) string {
	var (
		out string
		err error
	)

	if felix.TopologyOptions.EnableIPv6 {
		out, err = felix.ExecOutput("calico-bpf", "-6", "policy", "dump", iface, hook, "--asm")
	} else {
		out, err = felix.ExecOutput("calico-bpf", "policy", "dump", iface, hook, "--asm")
	}
	Expect(err).NotTo(HaveOccurred())
	return out
}

// bpfWaitForGlobalNetworkPolicy waits for the given global network policy to appear in BPF policy.
func bpfWaitForGlobalNetworkPolicy(felix *infrastructure.Felix, iface, hook, policyName string) string {
	search := fmt.Sprintf("Policy: GlobalNetworkPolicy %s", policyName)
	return bpfWaitForPolicy(felix, iface, hook, search)
}

// bpfWaitForNetworkPolicy waits for the given network policy in the given namespace to appear in BPF policy.
func bpfWaitForNetworkPolicy(felix *infrastructure.Felix, iface, hook, ns, policyName string) string {
	search := fmt.Sprintf("Policy: NetworkPolicy %s/%s", ns, policyName)
	return bpfWaitForPolicy(felix, iface, hook, search)
}

// bpfWaitForNetworkPolicy waits for the given search string to appear in BPF policy.
func bpfWaitForPolicy(felix *infrastructure.Felix, iface, hook, search string) string {
	out := ""
	EventuallyWithOffset(2, func() string {
		out = bpfDumpPolicy(felix, iface, hook)
		return out
	}, "15s", "200ms").Should(ContainSubstring(search))

	return out
}

func bpfDumpRoutes(felix *infrastructure.Felix) string {
	var (
		out string
		err error
	)

	if felix.TopologyOptions.EnableIPv6 {
		out, err = felix.ExecOutput("calico-bpf", "-6", "routes", "dump")
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
	} else {
		out, err = felix.ExecOutput("calico-bpf", "routes", "dump")
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
	}
	return out
}

func bpfDumpRoutesV4(felix *infrastructure.Felix) string {
	out, err := felix.ExecOutput("calico-bpf", "routes", "dump")
	Expect(err).NotTo(HaveOccurred())
	return out
}

func bpfDumpRoutesV6(felix *infrastructure.Felix) string {
	out, err := felix.ExecOutput("calico-bpf", "-6", "routes", "dump")
	Expect(err).NotTo(HaveOccurred())
	return out
}
