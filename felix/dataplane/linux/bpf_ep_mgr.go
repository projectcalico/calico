//go:build !windows

// Copyright (c) 2020-2026 Tigera, Inc. All rights reserved.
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

package intdataplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"os/exec"
	"path"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"
	googleproto "google.golang.org/protobuf/proto"
	k8sv1 "k8s.io/api/core/v1"

	"github.com/projectcalico/calico/felix/bpf"
	"github.com/projectcalico/calico/felix/bpf/allowsources"
	bpfarp "github.com/projectcalico/calico/felix/bpf/arp"
	"github.com/projectcalico/calico/felix/bpf/asm"
	"github.com/projectcalico/calico/felix/bpf/bpfdefs"
	"github.com/projectcalico/calico/felix/bpf/bpfmap"
	bpfconntrack "github.com/projectcalico/calico/felix/bpf/conntrack"
	"github.com/projectcalico/calico/felix/bpf/counters"
	"github.com/projectcalico/calico/felix/bpf/filter"
	"github.com/projectcalico/calico/felix/bpf/hook"
	"github.com/projectcalico/calico/felix/bpf/ifstate"
	"github.com/projectcalico/calico/felix/bpf/jump"
	"github.com/projectcalico/calico/felix/bpf/legacy"
	"github.com/projectcalico/calico/felix/bpf/libbpf"
	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/polprog"
	"github.com/projectcalico/calico/felix/bpf/qos"
	"github.com/projectcalico/calico/felix/bpf/tc"
	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
	"github.com/projectcalico/calico/felix/bpf/xdp"
	"github.com/projectcalico/calico/felix/cachingmap"
	"github.com/projectcalico/calico/felix/calc"
	"github.com/projectcalico/calico/felix/dataplane/linux/dataplanedefs"
	"github.com/projectcalico/calico/felix/environment"
	"github.com/projectcalico/calico/felix/ethtool"
	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/idalloc"
	"github.com/projectcalico/calico/felix/ifacemonitor"
	"github.com/projectcalico/calico/felix/ip"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/routetable"
	"github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/felix/types"
	"github.com/projectcalico/calico/lib/logrusr"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	"github.com/projectcalico/calico/libcalico-go/lib/health"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

const (
	bpfEPManagerHealthName = "BPFEndpointManager"
	bpfHostIPHealthName    = "BPFHostIP"

	// bpfKernelRequirement states the documented kernel floor and the versions with full feature support.
	bpfKernelRequirement = "Calico eBPF dataplane requires kernel 5.17+ (RHEL: 5.14+); " +
		"all features are supported only on 6.6+, and netkit on 6.7+."
)

var (
	bpfEndpointsGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "felix_bpf_dataplane_endpoints",
		Help: "Number of BPF endpoints managed in the dataplane.",
	})
	bpfDirtyEndpointsGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "felix_bpf_dirty_dataplane_endpoints",
		Help: "Number of BPF endpoints managed in the dataplane that are left dirty after a failure.",
	})
	bpfHappyEndpointsGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "felix_bpf_happy_dataplane_endpoints",
		Help: "Number of BPF endpoints that are successfully programmed.",
	})
	errApplyingPolicy = errors.New("error applying policy")
	errLayoutLookup   = errors.New("error looking up program layout")
	// errIPIPDeviceNotL3 is permanent: the l3 program cannot parse the L2 frames of a pre-5.14 IPIP device.
	errIPIPDeviceNotL3 = errors.New("the kernel's IPIP device is not an L3 device (needs kernel 5.14+ or RHEL 4.18.0-330+)")
)

var (
	jumpMapV4PolicyKey = make([]byte, 4)
	jumpMapV6PolicyKey = make([]byte, 4)
)

type XDPMode int

const (
	XDPModeAll XDPMode = iota
	XDPModeOnly
	XDPModeNone
)

func init() {
	prometheus.MustRegister(bpfEndpointsGauge)
	prometheus.MustRegister(bpfDirtyEndpointsGauge)
	prometheus.MustRegister(bpfHappyEndpointsGauge)

	binary.LittleEndian.PutUint32(jumpMapV4PolicyKey, uint32(tcdefs.ProgIndexPolicy))
	binary.LittleEndian.PutUint32(jumpMapV6PolicyKey, uint32(tcdefs.ProgIndexPolicy))
}

type IfaceType int32

const (
	IfaceTypeData IfaceType = iota
	IfaceTypeWireguard
	IfaceTypeIPIP
	IfaceTypeVXLAN
	IfaceTypeL3
	IfaceTypeBond
	IfaceTypeBondSlave
	IfaceTypeNetkit
	IfaceTypeBridge
	IfaceTypeBridgeSlave
	IfaceTypeUnknown
)

type attachPoint interface {
	IfaceName() string
	IfaceIndex() int
	HookName() hook.Hook
	AttachProgram() error
	DetachProgram() error
	Log() *logrus.Entry
	LogVal() string
	PolicyJmp(proto.IPVersion) int
}

type attachPointWithPolicyJumps interface {
	attachPoint
	PolicyAllowJumpIdx(int) int
	PolicyDenyJumpIdx(int) int
}

type fileDescriptor interface {
	FD() uint32
	Close() error
}

type bpfDataplane interface {
	ensureStarted()
	ensureProgramAttached(attachPoint) error
	ensureProgramLoaded(ap attachPoint, ipFamily proto.IPVersion) error
	ensureProgramLayout(ap *tc.AttachPoint, ipFamily proto.IPVersion) error
	ensureNoProgram(attachPoint) error
	ensureQdisc(iface string) (bool, error)
	ensureBPFDevices() error
	configureBPFDevices() error
	updatePolicyProgram(rules polprog.Rules, polDir string, ap attachPoint, ipFamily proto.IPVersion) error
	removePolicyProgram(ap attachPoint, ipFamily proto.IPVersion) error
	setAcceptLocal(iface string, val bool) error
	setRPFilter(iface string, val int) error
	setRoute(ip.CIDR)
	delRoute(ip.CIDR)
	ruleMatchID(dir rules.RuleDir, action string, owner rules.RuleOwnerType, idx int, id types.IDMaker) polprog.RuleMatchID
	loadDefaultPolicies(hk hook.Hook) error
	loadTCLogFilter(ap *tc.AttachPoint) (fileDescriptor, int, error)
	interfaceByIndex(int) (*net.Interface, error)
	preambleAttached(ap *tc.AttachPoint, h hook.Hook) bool
	getIfaceLink(string) (netlink.Link, error)
	getIfaceLinkByIndex(int) (netlink.Link, error)
	netkitPinned(string) bool
}

type hasLoadPolicyProgram interface {
	loadPolicyProgram(
		progName string,
		ipFamily proto.IPVersion,
		rules polprog.Rules,
		staticProgsMap maps.Map,
		polProgsMap maps.Map,
		attachType uint32,
		opts ...polprog.Option,
	) ([]fileDescriptor, []asm.Insns, error)
}

type bpfInterface struct {
	// info contains the information about the interface sent to us from external sources. For example,
	// the ID of the controlling workload interface and our current expectation of its "oper state".
	// When the info changes, we mark the interface dirty and refresh its dataplane state.
	info bpfInterfaceInfo
	// dpState contains the dataplane state that we've derived locally.  It caches the result of updating
	// the interface (so changes to dpState don't cause the interface to be marked dirty).
	dpState bpfInterfaceState
}

func (i *bpfInterfaceState) clearJumps() {
	i.v4.clearJumps()
	i.v6.clearJumps()
	i.filterIdx = [hook.Count]int{-1, -1, -1}
}

// hasJumps reports whether any jump map index is currently held by this
// interface, i.e. whether netkitJumps names an allocator that owes something.
// Only workload interfaces ever change attach mechanism, and they never hold an
// XDP index — that allocator serves data interfaces — so XDP is not checked.
func (i *bpfInterfaceState) hasJumps() bool {
	for _, h := range []hook.Hook{hook.Ingress, hook.Egress} {
		if i.v4.policyIdx[h] >= 0 || i.v6.policyIdx[h] >= 0 || i.filterIdx[h] >= 0 {
			return true
		}
	}
	return false
}

var zeroIface bpfInterface = func() bpfInterface {
	var i bpfInterface
	i.dpState.clearJumps()
	return i
}()

type bpfIfaceNode struct {
	name        string
	index       int
	masterIndex int
	parentIface *bpfIfaceNode
	children    map[int]*bpfIfaceNode
}

type bpfIfaceTrees map[int]*bpfIfaceNode

type bpfInterfaceInfo struct {
	ifIndex       int
	isUP          bool
	endpointID    *types.WorkloadEndpointID
	ifaceType     IfaceType
	masterIfIndex int
	hasIstioDSCP  bool
}

func (i bpfInterfaceInfo) ifaceIsUp() bool {
	return i.isUP
}

// ifaceIsPresent reports whether the device exists, up or down.
func (i bpfInterfaceInfo) ifaceIsPresent() bool {
	return i.ifIndex != 0
}

// ifaceNeedsPrograms reports whether Felix keeps the device programmed: it is up,
// or down but still holding jump slots from earlier programming.
func ifaceNeedsPrograms(info bpfInterfaceInfo, state bpfInterfaceState) bool {
	return info.ifaceIsPresent() &&
		(info.isUP || state.hasJumps() || state.v4.policyIdx[hook.XDP] >= 0 || state.v6.policyIdx[hook.XDP] >= 0)
}

type ifaceReadiness int

const (
	ifaceNotReady ifaceReadiness = iota
	ifaceIsReady
	// We know it was ready at some point in time and we
	// assume it still is, but we need to reassure ourselves.
	ifaceIsReadyNotAssured
)

type bpfInterfaceState struct {
	v4          bpfInterfaceJumpIndices
	v6          bpfInterfaceJumpIndices
	filterIdx   [hook.Count]int
	v4Readiness ifaceReadiness
	v6Readiness ifaceReadiness
	// netkitJumps records which of the two jump map allocators the indices
	// above came from: netkit-attached interfaces allocate from
	// netkitJumpMapAllocs, everything else from jumpMapAllocs, and an index
	// must go back to the allocator that issued it. The attach mechanism can
	// change under a live interface, so the link type is not a stand-in for
	// this — see useNetkitAttach.
	netkitJumps bool
	// preambleGlobals is what each hook's attached preamble was configured
	// with; zero means unknown.
	preambleGlobals [hook.Count]libbpf.TcGlobalData
}

type bpfInterfaceJumpIndices struct {
	policyIdx [hook.Count]int
}

func (d *bpfInterfaceJumpIndices) clearJumps() {
	d.policyIdx = [hook.Count]int{-1, -1, -1}
}

type hostNetworkedNATMode int

const (
	hostNetworkedNATDisabled = iota
	hostNetworkedNATEnabled
	hostNetworkedNATUDPOnly
)

type bpfEndpointManager struct {
	initAttaches      map[string]bpf.EPAttachInfo
	initUnknownIfaces set.Set[string]

	// Main store of information about interfaces; indexed on interface name.
	ifacesLock  sync.Mutex
	nameToIface map[string]bpfInterface

	allWEPs        map[types.WorkloadEndpointID]*proto.WorkloadEndpoint
	happyWEPs      map[types.WorkloadEndpointID]*proto.WorkloadEndpoint
	happyWEPsDirty bool
	policies       map[types.PolicyID]*proto.Policy
	profiles       map[types.ProfileID]*proto.Profile

	// Indexes
	policiesToWorkloads map[types.PolicyID]set.Set[any]  /* FIXME types.WorkloadEndpointID or string (for a HEP) */
	profilesToWorkloads map[types.ProfileID]set.Set[any] /* FIXME types.WorkloadEndpointID or string (for a HEP) */

	dirtyIfaceNames set.Set[string]

	logFilters  map[string]string
	bpfLogLevel string
	// bpfNoTracePrintk selects the trace-printk-free preamble variants; set
	// when the kernel is running with lockdown=confidentiality (ftrace
	// disabled), where loading a preamble that references bpf_trace_printk
	// spams the kernel log on every attach.
	bpfNoTracePrintk bool
	hostname         string
	dataIfaceRegex   *regexp.Regexp
	// encapIfaces holds Calico's own encapsulating devices, by name.
	encapIfaces             set.Set[string]
	l3IfaceRegex            *regexp.Regexp
	workloadIfaceRegex      *regexp.Regexp
	epToHostAction          string
	vxlanMTU                int
	vxlanPort               uint16
	vxlanSrcPortMin         uint16
	vxlanSrcPortMax         uint16
	wgPort                  uint16
	wg6Port                 uint16
	dsrEnabled              bool
	dsrOptoutCidrs          bool
	bpfExtToServiceConnmark int
	psnatPorts              numorstring.Port
	commonMaps              *bpfmap.CommonMaps
	ifStateMap              *cachingmap.CachingMap[ifstate.Key, ifstate.Value]
	removeOldJumps          bool
	legacyCleanUp           bool
	hostIfaceTrees          bpfIfaceTrees

	jumpMapAllocs        map[hook.Hook]*jumpMapAlloc
	netkitJumpMapAllocs  map[hook.Hook]*jumpMapAlloc
	policyTcAllowFDs     [2]bpf.ProgFD
	policyTcDenyFDs      [2]bpf.ProgFD
	policyNetkitAllowFDs [2]bpf.ProgFD
	policyNetkitDenyFDs  [2]bpf.ProgFD
	netkitPoliciesLoaded bool
	netkitPoliciesMu     sync.Mutex

	ruleRenderer bpfAllowChainRenderer

	startupOnce   sync.Once
	copyDeltaOnce sync.Once

	// onStillAlive is called from loops to reset the watchdog.
	onStillAlive func()

	loadPolicyProgramFn func(
		progName string,
		ipFamily proto.IPVersion,
		rules polprog.Rules,
		staticProgsMap maps.Map,
		polProgsMap maps.Map,
		attachType uint32,
		opts ...polprog.Option,
	) ([]fileDescriptor, []asm.Insns, error)
	updatePolicyProgramFn func(rules polprog.Rules, polDir string, ap attachPoint, ipFamily proto.IPVersion) error

	// HEP processing.
	hostIfaceToEpMap     map[string]*proto.HostEndpoint
	wildcardHostEndpoint *proto.HostEndpoint
	wildcardExists       bool

	// UT-able BPF dataplane interface.
	dp bpfDataplane

	opReporter logrusr.OpRecorder

	// XDP
	xdpModes []bpf.XDPMode

	// IPv6 Support
	ipv6Enabled bool

	// Detected features
	features *environment.Features

	// RPF mode
	rpfEnforceOption string

	// BPF Disable GRO ifaces map
	bpfDisableGROForIfaces *regexp.Regexp

	// Service routes
	hostNetworkedNATMode hostNetworkedNATMode

	bpfPolicyDebugEnabled bool
	bpfOverlayIPOnDevice  bool
	bpfRedirectToPeer     string
	// bpfAttachType is the mechanism used for every attach point that is not
	// netkit-attached; it only ever holds TC or TCX. The netkit option is
	// resolved into netkitAttachAllowed + TCX at startup so that the rest of
	// the manager keeps dealing with a two-valued enum.
	bpfAttachType          apiv3.BPFAttachOption
	netkitAttachAllowed    bool
	policyTrampolineStride atomic.Int32

	routeTableV4       *routetable.ClassView
	routeTableV6       *routetable.ClassView
	services           map[serviceKey][]ip.CIDR
	dirtyServices      set.Set[serviceKey]
	natExcludedCIDRs   *ip.CIDRTrie
	profiling          string
	bpfUDPGSOLinearize bool

	// Maps for policy rule counters
	polNameToMatchIDs map[string]set.Set[polprog.RuleMatchID]
	dirtyRules        set.Set[polprog.RuleMatchID]

	natInIdx    int
	natOutIdx   int
	bpfIfaceMTU int

	overlayTunnelID uint32

	natOutgoingExclusions string

	// Flow logs related fields.
	lookupsCache *calc.LookupsCache

	v4 *bpfEndpointManagerDataplane
	v6 *bpfEndpointManagerDataplane

	healthAggregator        *health.HealthAggregator
	permanentBPFErr         error // set when BPF programs fail to load permanently; prevents retries
	disabledOptionalProgs   set.Typed[hook.SubProg]
	failedOptionalProgsLock sync.Mutex
	failedOptionalProgs     map[string]*hook.OptionalSubProgInfo // keyed by FeatureName; guarded by failedOptionalProgsLock
	updateRateLimitedLog    *logrusr.RateLimitedLogger
	istioDSCP               uint8

	QoSMap     maps.MapWithUpdateWithFlags
	QoSConnMap maps.MapWithUpdateWithFlags

	// connLimitPodInfo maps each connection-limited pod's IP (as a 4- or
	// 16-byte string) to the info the CT scanner needs (ifindex + which
	// directions are limited). Maintained incrementally by the WEP and
	// interface event handlers; read by the scanner via GetConnLimitedPodInfo.
	// The map is mutated only on the main dataplane goroutine, but the
	// scanner reads from a different goroutine, so we guard reads/writes
	// with an RWMutex. connLimitWLToIPs is a secondary index from
	// workload ID to the IP keys it owns in connLimitPodInfo, so we can
	// remove a WEP's entries in O(IPs-per-WEP) without scanning the map.
	connLimitPodInfoMu sync.RWMutex
	connLimitPodInfo   map[string]bpfconntrack.ConnLimitPodInfo
	connLimitWLToIPs   map[types.WorkloadEndpointID][]string

	maglevLUTSize int
	ipFragTimeout uint32

	workloadSourceSpoofing bool
}

type bpfEndpointManagerDataplane struct {
	*bpfmap.IPMaps
	ipFamily proto.IPVersion
	mgr      *bpfEndpointManager

	// lastSeenHostIP is the most recent host IP of this family we have been
	// told about by the calc graph. We keep using it as the source of
	// truth in BPF program globals even after the calc graph stops
	// reporting it (Node deleted, IP patched out, parse failure), so
	// already-established connectivity holds; hostIPPresent /
	// hostIPAbsentSince track the calc-graph signal separately and
	// drive the BPFHostIP readiness reporter.
	lastSeenHostIP    net.IP
	hostIPPresent     bool
	hostIPAbsentSince time.Time

	ifaceToIpMap map[string]net.IP

	// IP of the tunnel / overlay device
	tunnelIP            net.IP
	iptablesFilterTable Table
	ipSetIDAlloc        *idalloc.IDAllocator

	allowedSourcesPerWorkload map[types.WorkloadEndpointID]set.Set[string]
	workloadRemoveChan        chan string
}

type serviceKey struct {
	name      string
	namespace string
}

type bpfAllowChainRenderer interface {
	WorkloadInterfaceAllowChains(endpoints map[types.WorkloadEndpointID]*proto.WorkloadEndpoint) []*generictables.Chain
}

type ManagerWithHEPUpdate interface {
	Manager
	OnHEPUpdate(hostIfaceToEpMap map[string]*proto.HostEndpoint)
}

// getIPFragTimeout returns the IP fragment timeout in seconds.
// If configuredTimeout is 0, it reads the value from the Linux kernel sysctl
// net.ipv4.ipfrag_time. Otherwise, it converts the configured duration to seconds.
func getIPFragTimeout(configuredTimeout time.Duration) uint32 {
	var timeoutSecs int64

	if configuredTimeout == 0 {
		// Try to read from /proc/sys/net/ipv4/ipfrag_time
		data, err := os.ReadFile("/proc/sys/net/ipv4/ipfrag_time")
		if err != nil {
			logrus.WithError(err).Warn("Failed to read net.ipv4.ipfrag_time, using default of 30 seconds")
			return 30
		}

		timeoutStr := strings.TrimSpace(string(data))
		timeout, err := strconv.Atoi(timeoutStr)
		if err != nil {
			logrus.WithError(err).Warn("Failed to parse net.ipv4.ipfrag_time, using default of 30 seconds")
			return 30
		}

		timeoutSecs = int64(timeout)
		logrus.WithField("timeout", timeoutSecs).Info("BPF IP fragment timeout read from net.ipv4.ipfrag_time")
	} else {
		timeoutSecs = int64(configuredTimeout.Seconds())
		logrus.WithField("timeout", timeoutSecs).Info("BPF IP fragment timeout set from configuration")
	}

	if timeoutSecs < 1 {
		logrus.WithField("timeout", timeoutSecs).Warn("IP fragment timeout too low, clamping to 1 second")
		timeoutSecs = 1
	} else if timeoutSecs > int64(^uint32(0)) {
		logrus.WithField("timeout", timeoutSecs).Warn("IP fragment timeout too high, clamping to max uint32")
		timeoutSecs = int64(^uint32(0))
	}

	return uint32(timeoutSecs)
}

func NewBPFEndpointManager(
	dp bpfDataplane,
	config *Config,
	bpfmaps *bpfmap.Maps,
	workloadIfaceRegex *regexp.Regexp,
	ipSetIDAllocV4 *idalloc.IDAllocator,
	ipSetIDAllocV6 *idalloc.IDAllocator,
	iptablesRuleRenderer bpfAllowChainRenderer,
	iptablesFilterTableV4 Table,
	iptablesFilterTableV6 Table,
	livenessCallback func(),
	opReporter logrusr.OpRecorder,
	mainRouteTableV4 routetable.Interface,
	mainRouteTableV6 routetable.Interface,
	lookupsCache *calc.LookupsCache,
	healthAggregator *health.HealthAggregator,
	dataplanefeatures *environment.Features,
	bpfIfaceMTU int,
	workloadRemoveChanV4, workloadRemoveChanV6 chan string,
) (*bpfEndpointManager, error) {
	if livenessCallback == nil {
		livenessCallback = func() {}
	}

	// Under kernel lockdown=confidentiality, ftrace is disabled at boot, so any
	// BPF program that references bpf_trace_printk makes the kernel log "could
	// not enable bpf_trace_printk events" on every load. Load the
	// trace-printk-free preamble variants, and drop debug logging (which cannot
	// work anyway) so the debug programs — which carry the helper — are not
	// loaded either.
	bpfLogLevel := strings.ToLower(config.BPFLogLevel)
	bpfNoTracePrintk := bpf.KernelLockdownConfidentiality()
	if bpfNoTracePrintk && bpfLogLevel == "debug" {
		logrus.Warn("Kernel lockdown=confidentiality detected: BPF debug logging and the " +
			"policy Log action are unavailable on this node (ftrace is disabled); " +
			"forcing BPFLogLevel to off.")
		bpfLogLevel = "off"
	}

	m := &bpfEndpointManager{
		initUnknownIfaces:       set.New[string](),
		dp:                      dp,
		allWEPs:                 map[types.WorkloadEndpointID]*proto.WorkloadEndpoint{},
		happyWEPs:               map[types.WorkloadEndpointID]*proto.WorkloadEndpoint{},
		happyWEPsDirty:          true,
		policies:                map[types.PolicyID]*proto.Policy{},
		profiles:                map[types.ProfileID]*proto.Profile{},
		nameToIface:             map[string]bpfInterface{},
		policiesToWorkloads:     map[types.PolicyID]set.Set[any]{},
		profilesToWorkloads:     map[types.ProfileID]set.Set[any]{},
		dirtyIfaceNames:         set.New[string](),
		encapIfaces:             set.New[string](),
		hostIfaceTrees:          make(bpfIfaceTrees),
		bpfLogLevel:             bpfLogLevel,
		bpfNoTracePrintk:        bpfNoTracePrintk,
		logFilters:              config.BPFLogFilters,
		hostname:                config.Hostname,
		l3IfaceRegex:            config.BPFL3IfacePattern,
		workloadIfaceRegex:      workloadIfaceRegex,
		epToHostAction:          config.RulesConfig.EndpointToHostAction,
		vxlanMTU:                config.VXLANMTU,
		vxlanPort:               uint16(config.VXLANPort),
		vxlanSrcPortMin:         uint16(config.VXLANSrcPortMin),
		vxlanSrcPortMax:         uint16(config.VXLANSrcPortMax),
		overlayTunnelID:         bpfOverlayTunnelID(&config.RulesConfig),
		wgPort:                  uint16(config.Wireguard.ListeningPort),
		wg6Port:                 uint16(config.Wireguard.ListeningPortV6),
		dsrEnabled:              config.BPFNodePortDSREnabled,
		dsrOptoutCidrs:          len(config.BPFDSROptoutCIDRs) > 0,
		bpfExtToServiceConnmark: config.BPFExtToServiceConnmark,
		psnatPorts:              config.BPFPSNATPorts,
		commonMaps:              bpfmaps.CommonMaps,
		ifStateMap: cachingmap.New[ifstate.Key, ifstate.Value](ifstate.MapParams.Name,
			maps.NewTypedMap[ifstate.Key, ifstate.Value](
				bpfmaps.CommonMaps.IfStateMap.(maps.MapWithExistsCheck), ifstate.KeyFromBytes, ifstate.ValueFromBytes,
			)),

		// Note: the allocators only allocate a fraction of the map, the
		// rest is reserved for sub-programs generated if a single program
		// would be too large.
		jumpMapAllocs: map[hook.Hook]*jumpMapAlloc{
			hook.Ingress: newJumpMapAlloc("ingress", jump.TCMaxEntryPoints),
			hook.Egress:  newJumpMapAlloc("egress", jump.TCMaxEntryPoints),
			hook.XDP:     newJumpMapAlloc("xdp", jump.XDPMaxEntryPoints),
		},
		netkitJumpMapAllocs: map[hook.Hook]*jumpMapAlloc{
			hook.Ingress: newJumpMapAlloc("netkit-ingress", jump.TCMaxEntryPoints),
			hook.Egress:  newJumpMapAlloc("netkit-egress", jump.TCMaxEntryPoints),
		},
		ruleRenderer:     iptablesRuleRenderer,
		onStillAlive:     livenessCallback,
		lookupsCache:     lookupsCache,
		hostIfaceToEpMap: map[string]*proto.HostEndpoint{},
		opReporter:       opReporter,
		// ipv6Enabled Should be set to config.Ipv6Enabled, but for now it is better
		// to set it to BPFIpv6Enabled which is a dedicated flag for development of IPv6.
		// TODO: set ipv6Enabled to config.Ipv6Enabled when IPv6 support is complete
		ipv6Enabled:            config.BPFIpv6Enabled,
		rpfEnforceOption:       config.BPFEnforceRPF,
		bpfDisableGROForIfaces: config.BPFDisableGROForIfaces,
		bpfPolicyDebugEnabled:  config.BPFPolicyDebugEnabled,
		bpfOverlayIPOnDevice:   config.BPFOverlayIPOnDevice,
		bpfRedirectToPeer:      config.BPFRedirectToPeer,
		polNameToMatchIDs:      map[string]set.Set[polprog.RuleMatchID]{},
		dirtyRules:             set.New[polprog.RuleMatchID](),

		natOutgoingExclusions: config.RulesConfig.NATOutgoingExclusions,

		healthAggregator:   healthAggregator,
		features:           dataplanefeatures,
		profiling:          config.BPFProfiling,
		bpfUDPGSOLinearize: !dataplanefeatures.KernelHasUDPGSOFix,
		bpfAttachType:      config.BPFAttachType,

		QoSMap:                 bpfmaps.CommonMaps.QoSMap,
		QoSConnMap:             bpfmaps.CommonMaps.QoSConnMap,
		connLimitPodInfo:       map[string]bpfconntrack.ConnLimitPodInfo{},
		connLimitWLToIPs:       map[types.WorkloadEndpointID][]string{},
		maglevLUTSize:          config.BPFMaglevLUTSize,
		ipFragTimeout:          getIPFragTimeout(config.BPFIPFragTimeout),
		workloadSourceSpoofing: config.WorkloadSourceSpoofing,
		failedOptionalProgs:    map[string]*hook.OptionalSubProgInfo{},
	}

	m.disabledOptionalProgs = set.New[hook.SubProg]()
	if !config.BPFIPFragmentReassemblyEnabled {
		m.disabledOptionalProgs.Add(hook.SubProgIPFrag)
	}

	m.policyTrampolineStride.Store(int32(asm.TrampolineStrideDefault))

	specialInterfaces := []string{"egress.calico"}
	if config.RulesConfig.IPIPEnabled {
		specialInterfaces = append(specialInterfaces, dataplanedefs.IPIPIfaceName)
		m.encapIfaces.Add(dataplanedefs.IPIPIfaceName)
	}
	if config.RulesConfig.VXLANEnabled {
		specialInterfaces = append(specialInterfaces, dataplanedefs.VXLANIfaceNameV4)
		m.encapIfaces.Add(dataplanedefs.VXLANIfaceNameV4)
	}
	if config.RulesConfig.VXLANEnabledV6 {
		specialInterfaces = append(specialInterfaces, dataplanedefs.VXLANIfaceNameV6)
		m.encapIfaces.Add(dataplanedefs.VXLANIfaceNameV6)
	}
	if config.RulesConfig.WireguardEnabled {
		specialInterfaces = append(specialInterfaces, config.RulesConfig.WireguardInterfaceName)
		m.encapIfaces.Add(config.RulesConfig.WireguardInterfaceName)
	}
	if config.RulesConfig.WireguardEnabledV6 {
		specialInterfaces = append(specialInterfaces, config.RulesConfig.WireguardInterfaceNameV6)
		m.encapIfaces.Add(config.RulesConfig.WireguardInterfaceNameV6)
	}

	for i, d := range specialInterfaces {
		specialInterfaces[i] = "^" + regexp.QuoteMeta(d) + "$"
	}
	exp := "(" + config.BPFDataIfacePattern.String() + "|" + strings.Join(specialInterfaces, "|") + ")"

	logrus.WithField("dataIfaceRegex", exp).Debug("final dataIfaceRegex")
	m.dataIfaceRegex = regexp.MustCompile(exp)

	if healthAggregator != nil {
		healthAggregator.RegisterReporter(bpfEPManagerHealthName, &health.HealthReport{
			Ready: true,
			Live:  false,
		}, 0)
		healthAggregator.Report(bpfEPManagerHealthName, &health.HealthReport{
			Ready:  false,
			Detail: "Not yet synced.",
		})
		healthAggregator.RegisterReporter(bpfHostIPHealthName, &health.HealthReport{
			Ready: true,
			Live:  false,
		}, 0)
		// Start out not-ready: we have not heard from the calc graph
		// yet, so we don't know whether the local Node has a host IP.
		healthAggregator.Report(bpfHostIPHealthName, &health.HealthReport{
			Ready:  false,
			Detail: "Host IP not yet known.",
		})
	}

	m.updateRateLimitedLog = logrusr.NewRateLimitedLogger(
		logrusr.OptInterval(30*time.Second),
		logrusr.OptBurst(10),
	)

	// Calculate allowed XDP attachment modes.  Note, in BPF mode untracked ingress policy is
	// _only_ implemented by XDP, so we _should_ fall back to XDPGeneric if necessary in order
	// to preserve the semantics of untracked ingress policy.  (Therefore we are also saying
	// here that the GenericXDPEnabled config setting, like XDPEnabled, is only relevant when
	// BPFEnabled is false.)
	m.xdpModes = []bpf.XDPMode{
		bpf.XDPOffload,
		bpf.XDPDriver,
		bpf.XDPGeneric,
	}

	// Normally this endpoint manager uses its own dataplane implementation, but we have an
	// indirection here so that UT can simulate the dataplane and test how it's called.
	if m.dp == nil {
		m.dp = m
	}

	if config.BPFConnTimeLB == string(apiv3.BPFConnectTimeLBTCP) {
		m.hostNetworkedNATMode = hostNetworkedNATUDPOnly
	} else if config.BPFHostNetworkedNAT == string(apiv3.BPFHostNetworkedNATEnabled) {
		m.hostNetworkedNATMode = hostNetworkedNATEnabled
	}

	// Netkit is not a mechanism that can be used on every interface, only on
	// workload interfaces that are netkit devices. Resolve it into "netkit is
	// allowed where it applies, TCX everywhere else" so that bpfAttachType is
	// only ever TC or TCX from here on.
	configuredAttachType := m.bpfAttachType
	m.bpfAttachType, m.netkitAttachAllowed = tc.ResolveAttachType(configuredAttachType)
	if configuredAttachType != apiv3.BPFAttachOptionTC && m.bpfAttachType == apiv3.BPFAttachOptionTC {
		logrus.Infof("tcx is not supported. Falling back to tc")
	}
	m.v4 = newBPFEndpointManagerDataplane(proto.IPVersion_IPV4, bpfmaps.V4, iptablesFilterTableV4, ipSetIDAllocV4, workloadRemoveChanV4, m)

	if m.ipv6Enabled {
		m.v6 = newBPFEndpointManagerDataplane(proto.IPVersion_IPV6, bpfmaps.V6, iptablesFilterTableV6, ipSetIDAllocV6, workloadRemoveChanV6, m)
	}

	if m.hostNetworkedNATMode != hostNetworkedNATDisabled {
		logrus.Infof("HostNetworkedNATMode is %d", m.hostNetworkedNATMode)
		m.routeTableV4 = routetable.NewClassView(routetable.RouteClassBPFSpecial, mainRouteTableV4)
		m.routeTableV6 = routetable.NewClassView(routetable.RouteClassBPFSpecial, mainRouteTableV6)
		m.services = make(map[serviceKey][]ip.CIDR)
		m.dirtyServices = set.New[serviceKey]()
		m.natExcludedCIDRs = ip.NewCIDRTrie()

		excludeCIDRsMatch := 1

		for _, c := range config.BPFExcludeCIDRsFromNAT {
			cidr, err := ip.CIDRFromString(c)
			if err != nil {
				logrus.WithError(err).Warnf("Bad %s CIDR to exclude from NAT", c)
			}

			if (cidr.Version() == 6) != m.ipv6Enabled {
				continue
			}

			m.natExcludedCIDRs.Update(cidr, &excludeCIDRsMatch)
		}

		// Anything else would prevent packets being accepted from the special
		// service veth. It does not create a security hole since BPF does the RPF
		// on its own.
		if m.v4 != nil {
			if err := m.dp.setRPFilter("all", 0); err != nil {
				return nil, fmt.Errorf("setting rp_filter for all: %w", err)
			}
		}

		m.bpfIfaceMTU = bpfIfaceMTU
		if err := m.dp.ensureBPFDevices(); err != nil {
			return nil, fmt.Errorf("ensure BPF devices: %w", err)
		} else {
			logrus.Infof("Created %s:%s veth pair.", dataplanedefs.BPFInDev, dataplanedefs.BPFOutDev)
		}
	}

	if m.bpfPolicyDebugEnabled {
		err := m.commonMaps.RuleCountersMap.Iter(func(k, v []byte) maps.IteratorAction {
			return maps.IterDelete
		})
		if err != nil {
			logrus.WithError(err).Warn("Failed to iterate over policy counters map")
		}
	}

	// If not running in test
	if m.dp == m {
		// Repin jump maps to a different path so that existing programs keep working
		// as if nothing has changed. We keep those maps as long as we have dirty
		// devices.
		//
		// Since we are restarting, we reload programs for all the devices, the
		// generic sets and the preables and then we can just remove the old maps.
		// We never copy from the old maps to the new ones.
		if err := m.repinJumpMaps(); err != nil {
			return nil, err
		}
		m.removeOldJumps = true
		// Make sure that we eventually clean up after previous versions.
		m.legacyCleanUp = true
	}

	m.updatePolicyProgramFn = m.dp.updatePolicyProgram

	if x, ok := m.dp.(hasLoadPolicyProgram); ok {
		m.loadPolicyProgramFn = x.loadPolicyProgram
		m.updatePolicyProgramFn = m.updatePolicyProgram
	}

	if config.BPFJITHardening == "Auto" {
		if v, err := m.getJITHardening(); err == nil && v == 2 {
			err := m.setJITHardening(1)
			if err != nil {
				logrus.WithError(err).Warn("Failed to set jit hardening to 1, continuing with 2 - performance may be degraded")
			}
		}
	}

	if config.RulesConfig.IstioAmbientModeEnabled {
		m.istioDSCP = config.RulesConfig.IstioDSCPMark
	}

	return m, nil
}

// bpfOverlayTunnelID is the tunnel key ID that BPF sets on all overlay devices, so also the VXLAN VNI.
func bpfOverlayTunnelID(rc *rules.Config) uint32 {
	if rc.IPIPEnabled || rc.WireguardEnabled || rc.WireguardEnabledV6 {
		return 1
	}
	return uint32(rc.VXLANVNI)
}

func newBPFEndpointManagerDataplane(
	ipFamily proto.IPVersion,
	ipMaps *bpfmap.IPMaps,
	iptablesFilterTable Table,
	ipSetIDAlloc *idalloc.IDAllocator,
	workloadRemoveChan chan string,
	epMgr *bpfEndpointManager,
) *bpfEndpointManagerDataplane {
	return &bpfEndpointManagerDataplane{
		ipFamily:                  ipFamily,
		ifaceToIpMap:              map[string]net.IP{},
		mgr:                       epMgr,
		IPMaps:                    ipMaps,
		iptablesFilterTable:       iptablesFilterTable,
		ipSetIDAlloc:              ipSetIDAlloc,
		allowedSourcesPerWorkload: map[types.WorkloadEndpointID]set.Set[string]{},
		workloadRemoveChan:        workloadRemoveChan,
	}
}

var _ hasLoadPolicyProgram = (*bpfEndpointManager)(nil)

func (m *bpfEndpointManager) repinJumpMaps() error {
	oldBase := path.Join(bpfdefs.GlobalPinDir, "old_jumps")
	err := os.Mkdir(oldBase, 0o700)
	if err != nil && !os.IsExist(err) {
		return fmt.Errorf("cannot create %s: %w", oldBase, err)
	}

	tmp, err := os.MkdirTemp(oldBase, "")
	if err != nil && !os.IsExist(err) {
		return fmt.Errorf("cannot create temp dir in %s: %w", oldBase, err)
	}

	mps := []maps.Map{
		m.commonMaps.XDPProgramsMap,
		m.commonMaps.XDPJumpMap,
	}

	for _, mp := range m.commonMaps.JumpMaps {
		mps = append(mps, mp)
	}
	for _, mp := range m.commonMaps.NetkitJumpMaps {
		mps = append(mps, mp)
	}
	mps = append(mps, m.commonMaps.ProgramsMaps...)
	mps = append(mps, m.commonMaps.NetkitProgramsMaps...)
	for _, mp := range mps {
		pin := path.Join(tmp, mp.GetName())
		if err := libbpf.ObjPin(int(mp.MapFD()), pin); err != nil {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("failed to repin %s to %s: %w", mp.GetName(), pin, err)
		}
	}

	for _, mp := range mps {
		if err := mp.Close(); err != nil {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("failed to close %s: %w", mp.Path(), err)
		}
		if err := os.Remove(mp.Path()); err != nil {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("failed to remove %s from %s: %w", mp.GetName(), mp.Path(), err)
		}
	}

	for _, mp := range mps {
		if err := mp.EnsureExists(); err != nil {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("failed to recreate %s: %w", mp.Path(), err)
		}
	}

	return nil
}

// withIface handles the bookkeeping for working with a particular bpfInterface value.  It
// * creates the value if needed
// * calls the giving callback with the value so it can be edited
// * if the bpfInterface's info field changes, it marks it as dirty
// * if the bpfInterface is now empty (no info or state), it cleans it up.
func (m *bpfEndpointManager) withIface(ifaceName string, fn func(iface *bpfInterface) (forceDirty bool)) {
	iface, ok := m.nameToIface[ifaceName]
	if !ok {
		iface = zeroIface
	}
	ifaceCopy := iface
	dirty := fn(&iface)
	logCtx := logrus.WithField("name", ifaceName)

	if reflect.DeepEqual(iface, zeroIface) {
		logCtx.Debug("Interface info is now empty.")
		delete(m.nameToIface, ifaceName)
	} else {
		// Always store the result (rather than checking the dirty flag) because dirty only covers the info..
		m.nameToIface[ifaceName] = iface
	}

	dirty = dirty || iface.info != ifaceCopy.info

	if !dirty {
		return
	}

	logCtx.Debug("Marking iface dirty.")
	m.dirtyIfaceNames.Add(ifaceName)
}

// updateOurHostIP records a host IP change for the local Node, received
// via the calc graph. The caller passes the parsed `net.IP` (or `nil`
// to mean "we no longer have a host IP of this family" — Node deleted,
// address patched out, or unparseable input).
//
// The cached `lastSeenHostIP` is updated only on a non-nil change; the
// nil case (host IP unknown) deliberately keeps the last-known value
// so the BPF programs continue running with a usable HOST_IP for the
// few features that need it (VXLAN encap source, RPF link-local
// check). The BPFHostIP readiness reporter is updated either way so
// the missing host IP is visible to operators.
func (m *bpfEndpointManager) updateOurHostIP(ip net.IP, ipFamily int) {
	var d *bpfEndpointManagerDataplane
	if ipFamily == 4 {
		d = m.v4
	} else {
		d = m.v6
	}
	if d == nil {
		return
	}
	// Always refresh the BPFHostIP readiness signal — setHostIPPresence
	// is idempotent when presence hasn't changed, so it's safe to call
	// on every update and ensures readiness flips back to ready when
	// the calc graph re-asserts a previously-cached IP.
	m.setHostIPPresence(ipFamily, ip != nil)
	if ip == nil || d.lastSeenHostIP.Equal(ip) {
		// Either host IP is unknown (keep cached value so pinned BPF
		// programs continue functioning) or the cache already matches
		// the new value (nothing to re-attach). Either way, no dirty
		// mark.
		return
	}
	d.lastSeenHostIP = ip
	m.markEverythingDirty()
}

// markEverythingDirty marks every interface and service known to the BPF
// endpoint manager as dirty, forcing the next apply pass to rebuild the
// attach points and service routes. Used when a change (e.g. a new host
// IP) invalidates the program globals or the service source-IP.
func (m *bpfEndpointManager) markEverythingDirty() {
	// Should be safe without the lock since there shouldn't be any active background threads
	// but taking it now makes us robust to refactoring.
	m.ifacesLock.Lock()
	for ifaceName := range m.nameToIface {
		m.withIface(ifaceName, func(iface *bpfInterface) (forceDirty bool) {
			iface.dpState.v4Readiness = ifaceNotReady
			iface.dpState.v6Readiness = ifaceNotReady
			return true
		})
	}
	m.ifacesLock.Unlock()
	// We use host IP as the source when routing service for the ctlb workaround. We
	// need to update those routes, so make them all dirty.
	for svc := range m.services {
		m.dirtyServices.Add(svc)
	}
}

// parseHostIP parses a host IP address string (CIDR or bare IP). Returns
// nil for empty strings and for unparseable inputs; parse failures are
// logged. The caller treats both as "host IP unknown for this family".
func parseHostIP(ipAddr string, ipFamily int) net.IP {
	if ipAddr == "" {
		return nil
	}
	ip, _, err := cnet.ParseCIDROrIP(ipAddr)
	if err != nil {
		logrus.WithError(err).WithFields(logrus.Fields{
			"ipAddr":   ipAddr,
			"ipFamily": ipFamily,
		}).Warn("Cannot parse host IP; treating as unknown")
		return nil
	}
	return ip.IP
}

func (m *bpfEndpointManager) OnUpdate(msg any) {
	switch msg := msg.(type) {
	// Updates from the dataplane:

	// Interface updates.
	case *ifaceStateUpdate:
		m.onInterfaceUpdate(msg)
	case *ifaceAddrsUpdate:
		m.onInterfaceAddrsUpdate(msg)
	// Updates from the datamodel:

	// Workloads.
	case *proto.WorkloadEndpointUpdate:
		m.onWorkloadEndpointUpdate(msg)
	case *proto.WorkloadEndpointRemove:
		m.onWorkloadEndpointRemove(msg)
	// Policies.
	case *proto.ActivePolicyUpdate:
		m.onPolicyUpdate(msg)
	case *proto.ActivePolicyRemove:
		m.onPolicyRemove(msg)
	// Profiles.
	case *proto.ActiveProfileUpdate:
		m.onProfileUpdate(msg)
	case *proto.ActiveProfileRemove:
		m.onProfileRemove(msg)

	case *proto.HostMetadataUpdate:
		if msg.Hostname != m.hostname {
			break
		}
		if m.v4 != nil {
			logrus.WithField("HostMetadataUpdate", msg).Infof("Host IP changed: %s", msg.Ipv4Addr)
			m.updateOurHostIP(parseHostIP(msg.Ipv4Addr, 4), 4)
		}
		if m.v6 != nil {
			logrus.WithField("HostMetadataUpdate", msg).Infof("Host IPv6 changed: %s", msg.Ipv6Addr)
			m.updateOurHostIP(parseHostIP(msg.Ipv6Addr, 6), 6)
		}
	case *proto.HostMetadataRemove:
		if msg.Hostname != m.hostname {
			break
		}
		// Local Node metadata has gone away (Node deleted, or BGP spec
		// removed). Treated identically to the empty-IP case in
		// HostMetadataUpdate: updateOurHostIP keeps the cached
		// last-known host IP so pinned BPF programs continue running,
		// and the BPFHostIP readiness reporter goes degraded so the
		// missing Node is visible to operators.
		logrus.WithField("hostname", msg.Hostname).Info(
			"Local host metadata removed; keeping last-known host IP in BPF programs, marking readiness degraded.")
		if m.v4 != nil {
			m.updateOurHostIP(nil, 4)
		}
		if m.v6 != nil {
			m.updateOurHostIP(nil, 6)
		}
	case *proto.ServiceUpdate:
		m.onServiceUpdate(msg)
	case *proto.ServiceRemove:
		m.onServiceRemove(msg)
	case *proto.RouteUpdate:
		m.onRouteUpdate(msg)
	}
}

func (m *bpfEndpointManager) onRouteUpdate(update *proto.RouteUpdate) {
	if update.Types&proto.RouteType_LOCAL_TUNNEL == proto.RouteType_LOCAL_TUNNEL {
		// By default, only set the host tunnel IP for WireGuard tunnels.
		// WireGuard needs HOST_TUNNEL_IP in BPF globals for SNAT conflict
		// resolution when host-networked traffic to remote tunneled workloads
		// conflicts with existing conntrack entries. For IPIP/VXLAN in BPF
		// mode, BPF handles encap directly and setting HOST_TUNNEL_IP would
		// incorrectly SNAT host-networked traffic source from the node IP to
		// the tunnel IP.
		//
		// When BPFOverlayIPOnDevice is enabled, we also set HOST_TUNNEL_IP
		// for IPIP/VXLAN tunnels to restore the legacy behavior where the
		// overlay device IP is used as the encapsulation source.
		isWireguard := update.TunnelType != nil && update.TunnelType.Wireguard
		if !isWireguard && !m.bpfOverlayIPOnDevice {
			return
		}
		ip, _, err := net.ParseCIDR(update.Dst)
		if err != nil {
			logrus.WithField("local tunnel cidr", update.Dst).WithError(err).Warn("not parsable")
			return
		}
		if m.v6 != nil {
			if ip.To4() == nil {
				m.v6.tunnelIP = ip
			}
		}
		if m.v4 != nil {
			if ip.To4() != nil {
				m.v4.tunnelIP = ip
			}
		}
		logrus.WithField("ip", update.Dst).Info("host tunnel")
		m.dirtyIfaceNames.Add(dataplanedefs.BPFOutDev)
	}
}

func (m *bpfEndpointManager) onInterfaceAddrsUpdate(update *ifaceAddrsUpdate) {
	m.ifacesLock.Lock()
	defer m.ifacesLock.Unlock()

	var v6AddrsUpdate, v4AddrsUpdate bool
	if m.v4 != nil {
		v4AddrsUpdate = m.v4.updateIfaceIP(update)
	}
	if m.v6 != nil {
		v6AddrsUpdate = m.v6.updateIfaceIP(update)
	}
	if v4AddrsUpdate || v6AddrsUpdate {
		m.dirtyIfaceNames.Add(update.Name)
	}
}

func (d *bpfEndpointManagerDataplane) updateIfaceIP(update *ifaceAddrsUpdate) bool {
	var ipAddrs []net.IP
	isDirty := false
	if update.Addrs != nil && update.Addrs.Len() > 0 {
		logrus.Debugf("Interface %+v received address update %+v", update.Name, update.Addrs)
		for item := range update.Addrs.All() {
			ip := net.ParseIP(item)
			if d.ipFamily == proto.IPVersion_IPV6 {
				if ip.To4() == nil && !ip.IsLinkLocalUnicast() {
					ipAddrs = append(ipAddrs, ip)
				}
			} else if ip.To4() != nil {
				ipAddrs = append(ipAddrs, ip)
			}
		}
		sort.Slice(ipAddrs, func(i, j int) bool {
			return bytes.Compare(ipAddrs[i], ipAddrs[j]) < 0
		})
		if len(ipAddrs) > 0 {
			ip, ok := d.ifaceToIpMap[update.Name]
			if !ok || !ip.Equal(ipAddrs[0]) {
				d.ifaceToIpMap[update.Name] = ipAddrs[0]
				isDirty = true
			}
		}
	} else {
		_, ok := d.ifaceToIpMap[update.Name]
		if ok {
			delete(d.ifaceToIpMap, update.Name)
			isDirty = true
		}
	}
	return isDirty
}

func (m *bpfEndpointManager) reclaimPolicyIdx(name string, ipFamily int, state *bpfInterfaceState) {
	idx := &state.v4
	if ipFamily == 6 {
		idx = &state.v6
	}
	isNetkit := state.netkitJumps
	for _, attachHook := range []hook.Hook{hook.XDP, hook.Ingress, hook.Egress} {
		// XDP is never netkit-attached; only ingress/egress use netkit jump maps.
		useNetkit := isNetkit && attachHook != hook.XDP
		if err := m.jumpMapDelete(attachHook, idx.policyIdx[attachHook], useNetkit); err != nil {
			logrus.WithError(err).Warn("Policy program may leak.")
		}
		allocs := m.jumpMapAllocs
		if useNetkit {
			allocs = m.netkitJumpMapAllocs
		}
		if err := allocs[attachHook].Put(idx.policyIdx[attachHook], name); err != nil {
			logrus.WithError(err).Errorf("Policy family %d, hook %s", ipFamily, attachHook)
		}
	}
}

func (m *bpfEndpointManager) reclaimFilterIdx(name string, state *bpfInterfaceState) {
	isNetkit := state.netkitJumps
	allocs := m.jumpMapAllocs
	if isNetkit {
		allocs = m.netkitJumpMapAllocs
	}
	for _, attachHook := range []hook.Hook{hook.Ingress, hook.Egress} {
		if err := m.jumpMapDelete(attachHook, state.filterIdx[attachHook], isNetkit); err != nil {
			logrus.WithError(err).Warn("Filter program may leak.")
		}
		if err := allocs[attachHook].Put(state.filterIdx[attachHook], name); err != nil {
			logrus.WithError(err).Errorf("Filter hook %s", attachHook)
		}
		state.filterIdx[attachHook] = -1
	}
}

func (m *bpfEndpointManager) getIfTypeFlags(name string, ifaceType IfaceType) uint32 {
	flags := uint32(0)
	if m.isWorkloadIface(name) {
		flags |= ifstate.FlgWEP
	} else {
		switch ifaceType {
		case IfaceTypeData:
			flags |= ifstate.FlgHEP
		case IfaceTypeBond:
			flags |= ifstate.FlgBond
		case IfaceTypeBondSlave:
			flags |= ifstate.FlgBondSlave
		case IfaceTypeL3:
			flags |= ifstate.FlgL3
		case IfaceTypeWireguard:
			flags |= ifstate.FlgWireguard
		case IfaceTypeVXLAN:
			flags |= ifstate.FlgVxlan
		case IfaceTypeIPIP:
			flags |= ifstate.FlgIPIP
		}
	}
	return flags
}

func (m *bpfEndpointManager) addIgnoredHostIfaceToIfState(name string, ifIndex int) {
	k := ifstate.NewKey(uint32(ifIndex))
	flags := ifstate.FlgNotManaged
	v := ifstate.NewValue(flags, name, -1, -1, -1, -1, -1, -1, -1, -1)
	m.ifStateMap.Desired().Set(k, v)
}

func (m *bpfEndpointManager) deleteIgnoredHostIfaceFromIfState(ifIndex int) {
	k := ifstate.NewKey(uint32(ifIndex))
	m.ifStateMap.Desired().Delete(k)
}

func (m *bpfEndpointManager) updateIfaceStateMap(name string, iface *bpfInterface) {
	if iface.info.ifIndex != 0 {
		// A present device keeps its entry while down; its attached programs still need it.
		k := ifstate.NewKey(uint32(iface.info.ifIndex))
		flags := m.getIfTypeFlags(name, iface.info.ifaceType)
		if iface.dpState.v4Readiness != ifaceNotReady {
			flags |= ifstate.FlgIPv4Ready
		}
		if iface.dpState.v6Readiness != ifaceNotReady {
			flags |= ifstate.FlgIPv6Ready
		}

		v := ifstate.NewValue(flags, name,
			iface.dpState.v4.policyIdx[hook.XDP],
			iface.dpState.v4.policyIdx[hook.Ingress],
			iface.dpState.v4.policyIdx[hook.Egress],
			iface.dpState.v6.policyIdx[hook.XDP],
			iface.dpState.v6.policyIdx[hook.Ingress],
			iface.dpState.v6.policyIdx[hook.Egress],
			iface.dpState.filterIdx[hook.Ingress],
			iface.dpState.filterIdx[hook.Egress],
		)
		m.ifStateMap.Desired().Set(k, v)
	} else {
		m.removeIfaceState(name, iface)
	}
}

func (m *bpfEndpointManager) removeIfaceState(name string, iface *bpfInterface) {
	if m.v4 != nil {
		m.reclaimPolicyIdx(name, 4, &iface.dpState)
	}
	if m.v6 != nil {
		m.reclaimPolicyIdx(name, 6, &iface.dpState)
	}
	m.reclaimFilterIdx(name, &iface.dpState)
	m.ifStateMap.Desired().Delete(ifstate.NewKey(uint32(iface.info.ifIndex)))
	iface.dpState.clearJumps()
}

func (m *bpfEndpointManager) deleteIfaceCounters(name string, ifindex int) {
	err := m.commonMaps.CountersMap.Delete(counters.NewKey(ifindex, hook.Ingress).AsBytes())
	if err != nil && !maps.IsNotExists(err) {
		logrus.WithError(err).Warnf("Failed to remove  ingress counters for dev %s ifindex %d.", name, ifindex)
	}
	err = m.commonMaps.CountersMap.Delete(counters.NewKey(ifindex, hook.Egress).AsBytes())
	if err != nil && !maps.IsNotExists(err) {
		logrus.WithError(err).Warnf("Failed to remove  egress counters for dev %s ifindex %d.", name, ifindex)
	}
	err = m.commonMaps.CountersMap.Delete(counters.NewKey(ifindex, hook.XDP).AsBytes())
	if err != nil && !maps.IsNotExists(err) {
		logrus.WithError(err).Warnf("Failed to remove  XDP counters for dev %s ifindex %d.", name, ifindex)
	}
	logrus.Debugf("Deleted counters for dev %s ifindex %d.", name, ifindex)
}

func (m *bpfEndpointManager) cleanupOldXDPAttach(iface string) error {
	ap := xdp.AttachPoint{
		AttachPoint: bpf.AttachPoint{
			Iface: iface,
			Hook:  hook.XDP,
		},
		Modes: []bpf.XDPMode{bpf.XDPGeneric, bpf.XDPDriver, bpf.XDPOffload},
	}
	if err := m.dp.ensureNoProgram(&ap); err != nil {
		return fmt.Errorf("xdp: %w", err)
	}
	return nil
}

func cleanupTcxPins(iface string) {
	for _, attachHook := range []hook.Hook{hook.Ingress, hook.Egress} {
		ap := tc.AttachPoint{
			AttachPoint: bpf.AttachPoint{
				Iface: iface,
				Hook:  attachHook,
			},
		}
		os.Remove(ap.ProgPinPath())
	}
}

func cleanupNetkitPins(iface string) {
	for _, attachHook := range []hook.Hook{hook.Ingress, hook.Egress} {
		ap := tc.AttachPoint{
			AttachPoint: bpf.AttachPoint{
				Iface: iface,
				Hook:  attachHook,
			},
		}
		os.Remove(ap.NetkitProgPinPath())
	}
}

// netkitPinned reports whether a netkit link is pinned for this interface. The
// pin is the record of which mechanism the previous Felix used, which is what
// start-of-day resync needs; the interface being a netkit *device* says nothing
// about how it was attached (see useNetkitAttach).
func netkitPinned(iface string) bool {
	for _, attachHook := range []hook.Hook{hook.Ingress, hook.Egress} {
		ap := tc.AttachPoint{
			AttachPoint: bpf.AttachPoint{
				Iface: iface,
				Hook:  attachHook,
			},
		}
		if _, err := os.Stat(ap.NetkitProgPinPath()); err == nil {
			return true
		}
	}
	return false
}

func (m *bpfEndpointManager) cleanupOldTcAttach(iface string) error {
	ap := tc.AttachPoint{
		AttachPoint: bpf.AttachPoint{
			Iface: iface,
		},
	}

	for _, attachHook := range []hook.Hook{hook.Ingress, hook.Egress} {
		ap.Hook = attachHook
		if err := m.dp.ensureNoProgram(&ap); err != nil {
			return fmt.Errorf("tc %s: %w", attachHook, err)
		}
	}
	return nil
}

func (m *bpfEndpointManager) cleanupOldAttach(iface string, ai bpf.EPAttachInfo) error {
	if ai.XDP != 0 {
		return m.cleanupOldXDPAttach(iface)
	}
	if ai.Ingress != 0 || ai.Egress != 0 {
		return m.cleanupOldTcAttach(iface)
	}

	return nil
}

func (m *bpfEndpointManager) onInterfaceUpdate(update *ifaceStateUpdate) {
	logrus.Debugf("Interface update for %v, state %v", update.Name, update.State)

	if update.Name == tc.NetkitProbeIface {
		// Felix's own feature probe, not an endpoint; it is gone before we could configure it.
		return
	}

	if !m.isDataIface(update.Name) && !m.isWorkloadIface(update.Name) && !m.isL3Iface(update.Name) {
		if update.State == ifacemonitor.StateUp {
			if ai, ok := m.initAttaches[update.Name]; ok {
				if err := m.cleanupOldAttach(update.Name, ai); err != nil {
					logrus.WithError(err).Warnf("Failed to detach old programs from now unused device '%s'", update.Name)
				} else {
					delete(m.initAttaches, update.Name)
				}
			}
			if update.Name == dataplanedefs.BPFInDev {
				m.ifacesLock.Lock()
				if err := m.reconcileBPFDevices(dataplanedefs.BPFInDev); err != nil {
					logrus.WithError(err).Fatal("Failed to configure BPF devices")
				}
				m.ifacesLock.Unlock()
			}
		}

		// Add host interface not managed by calico to the ifstate map,
		// so that packets from workload are not dropped.
		if update.Name != dataplanedefs.BPFInDev {
			if update.State == ifacemonitor.StateNotPresent {
				m.deleteIgnoredHostIfaceFromIfState(update.Index)
			} else {
				m.addIgnoredHostIfaceToIfState(update.Name, update.Index)
			}
		}

		if m.initUnknownIfaces != nil {
			m.initUnknownIfaces.Add(update.Name)
		}
		logrus.WithField("update", update).Debug("Ignoring interface that's neither data nor workload nor L3.")
		return
	}

	if update.State == ifacemonitor.StateNotPresent {
		// Delete tcx/netkit pins if the interface is gone.
		// Check if the interface still exists, as we might get events out of order.
		_, err := m.dp.getIfaceLink(update.Name)
		if err != nil {
			cleanupTcxPins(update.Name)
			cleanupNetkitPins(update.Name)
		}
	}
	// Should be safe without the lock since there shouldn't be any active background threads
	// but taking it now makes us robust to refactoring.
	m.ifacesLock.Lock()
	defer m.ifacesLock.Unlock()
	masterIfIndex := 0
	curIfaceType := IfaceTypeUnknown
	if !m.isWorkloadIface(update.Name) {
		if update.State != ifacemonitor.StateNotPresent {
			// Determine the type of interface.
			// These include host, bond, slave, ipip, wireguard, l3.
			// update the ifaceType, master ifindex if bond slave.
			link, err := m.dp.getIfaceLink(update.Name)
			if err != nil {
				logrus.WithError(err).Errorf("Failed to get interface information via netlink '%s'", update.Name)
				curIfaceType = IfaceTypeL3
				if m.isDataIface(update.Name) {
					curIfaceType = IfaceTypeData
				}
			} else {
				m.hostIfaceTrees.addIface(link)
				curIfaceType = m.getIfaceTypeFromLink(link)
				masterIfIndex = link.Attrs().MasterIndex
				// Mark all the interfaces in the tree dirty, so that program can be attached/removed.
				m.dirtyIfaceNames.AddSet(m.getAllIfacesInTree(update.Name))
			}
		} else {
			allIfaces := m.getAllIfacesInTree(update.Name)
			// Mark all the interfaces in the tree dirty, so that program can be attached/removed.
			allIfaces.Discard(update.Name)
			m.hostIfaceTrees.deleteIface(update.Name)
			m.dirtyIfaceNames.AddSet(allIfaces)
		}
	} else if update.State != ifacemonitor.StateNotPresent {
		// For workload interfaces, detect netkit devices so Felix can use
		// native BPF attachment instead of TC/TCX.
		if link, err := m.dp.getIfaceLink(update.Name); err == nil {
			curIfaceType = m.getIfaceTypeFromLink(link)
		}
	}

	// Captured inside the withIface callback; used after it returns to
	// refresh the connlimit pod info snapshot for the bound WEP (if any).
	var (
		ifaceEndpointID *types.WorkloadEndpointID
		ifaceIfIndex    uint32
	)

	m.withIface(update.Name, func(iface *bpfInterface) (forceDirty bool) {
		if update.State == ifacemonitor.StateNotPresent && update.Index != 0 &&
			iface.info.ifIndex != 0 && update.Index != iface.info.ifIndex {
			// A late removal of an ifindex this name no longer uses; leave the live device alone.
			m.deleteIfaceCounters(update.Name, update.Index)
			m.ifStateMap.Desired().Delete(ifstate.NewKey(uint32(update.Index)))
			return false
		}
		ifaceIsUp := update.State == ifacemonitor.StateUp
		iface.info.masterIfIndex = masterIfIndex
		// Only update ifaceType when we successfully determined it;
		// IfaceTypeUnknown means getIfaceLink failed (e.g. device
		// already removed), so preserve the previous type for correct
		// jump map cleanup.
		if curIfaceType != IfaceTypeUnknown {
			iface.info.ifaceType = curIfaceType
		}
		if update.State != ifacemonitor.StateNotPresent {
			if iface.info.ifIndex != 0 && iface.info.ifIndex != update.Index {
				// The device was replaced; drop what belonged to its old ifindex.
				m.deleteIfaceCounters(update.Name, iface.info.ifIndex)
				m.removeIfaceState(update.Name, iface)
				iface.dpState = zeroIface.dpState
			}
			// Note, only need to handle the mapping and unmapping of the host-* endpoint here.
			// For specific host endpoints OnHEPUpdate doesn't depend on iface state, and has
			// already stored and mapped as needed.
			if _, hostEpConfigured := m.hostIfaceToEpMap[update.Name]; m.wildcardExists && !hostEpConfigured {
				logrus.Debugf("Map host-* endpoint for %v", update.Name)
				m.addHEPToIndexes(update.Name, m.wildcardHostEndpoint)
				m.hostIfaceToEpMap[update.Name] = m.wildcardHostEndpoint
			}
		}
		if ifaceIsUp {
			delete(m.initAttaches, update.Name)
			// We require host interfaces to be in non-strict RPF mode so that
			// packets can return straight to host for services bypassing CTLB.
			switch update.Name {
			case dataplanedefs.BPFOutDev:
				if err := m.reconcileBPFDevices(update.Name); err != nil {
					logrus.WithError(err).Fatal("Failed to configure BPF devices")
				}
			default:
				if m.v4 != nil {
					rpFilter := 2
					if !m.bpfOverlayIPOnDevice &&
						(iface.info.ifaceType == IfaceTypeIPIP || iface.info.ifaceType == IfaceTypeVXLAN) {
						// In BPFOverlayHostSourceIP=HostAddress mode the overlay
						// device has no IP address, and the kernel drops packets
						// arriving on an address-less device unless their source
						// routes back via that device, even in loose RPF mode.
						// Replies of host-networked connections to remote service
						// backends are reverse-NATted here on tunnel ingress, so
						// their source is the service IP, routed via bpfin.cali.
						// Turn kernel RPF off like on the bpfin/bpfout devices;
						// BPF does the RPF on its own.
						rpFilter = 0
					}
					if err := m.dp.setRPFilter(update.Name, rpFilter); err != nil {
						logrus.WithError(err).Warnf("Failed to set rp_filter for %s.", update.Name)
					}
				}
			}

			if m.v4 != nil {
				_ = m.dp.setAcceptLocal(update.Name, true)
			}

			iface.info.ifIndex = update.Index
			iface.info.isUP = true
			m.updateIfaceStateMap(update.Name, iface)
		} else if update.State == ifacemonitor.StateDown {
			// Attached programs need this state; the link may return while Felix is not running.
			iface.info.ifIndex = update.Index
			iface.info.isUP = false
			m.updateIfaceStateMap(update.Name, iface)
		} else {
			if m.wildcardExists && googleproto.Equal(m.hostIfaceToEpMap[update.Name], m.wildcardHostEndpoint) {
				logrus.Debugf("Unmap host-* endpoint for %v", update.Name)
				m.removeHEPFromIndexes(update.Name, m.wildcardHostEndpoint)
				delete(m.hostIfaceToEpMap, update.Name)
			}
			m.deleteIfaceCounters(update.Name, iface.info.ifIndex)
			iface.dpState.v4Readiness = ifaceNotReady
			iface.dpState.v6Readiness = ifaceNotReady
			iface.info.isUP = false
			m.removeIfaceState(update.Name, iface)
			iface.info.ifIndex = 0
			iface.info.masterIfIndex = 0
			iface.info.ifaceType = 0
			// The interface is gone, so every scrap of state we derived from
			// it is stale; drop it wholesale rather than field by field.
			// withIface only forgets an interface once its bpfInterface is
			// back to the zero value, so a field left set here would leak the
			// entry for the lifetime of the process.
			iface.dpState = zeroIface.dpState
		}
		// Capture the WEP binding + (possibly zero) ifIndex so we can
		// refresh the connlimit pod info snapshot after the withIface
		// callback returns. On iface up this picks up a WEP that arrived
		// before the interface; on iface removal it clears the entries.
		if iface.info.endpointID != nil {
			ifaceEndpointID = iface.info.endpointID
			ifaceIfIndex = uint32(iface.info.ifIndex)
		}
		return true // Force interface to be marked dirty in case we missed a transition during a resync.
	})

	if ifaceEndpointID != nil {
		m.updateConnLimitForWEP(*ifaceEndpointID, m.allWEPs[*ifaceEndpointID], ifaceIfIndex)
	}
}

// onWorkloadEndpointUpdate adds/updates the workload in the cache along with the index from active policy to
// workloads using that policy.
func (m *bpfEndpointManager) onWorkloadEndpointUpdate(msg *proto.WorkloadEndpointUpdate) {
	logrus.WithField("wep", msg.Endpoint).Debug("Workload endpoint update")
	wlID := types.ProtoToWorkloadEndpointID(msg.GetId())
	oldWEP := m.allWEPs[wlID]
	m.removeWEPFromIndexes(wlID, oldWEP)

	wl := msg.Endpoint
	m.allWEPs[wlID] = wl
	m.addWEPToIndexes(wlID, wl)
	m.withIface(wl.Name, func(iface *bpfInterface) bool {
		iface.info.endpointID = &wlID
		iface.info.hasIstioDSCP = wl.IsIstioAmbient
		return true // Force interface to be marked dirty in case policies changed.
	})

	m.updateAllowSourceSets(wlID, wl)

	// Refresh the connlimit pod info snapshot for the CT scanner. If the
	// interface hasn't come up yet (ifIndex == 0), updateConnLimitForWEP
	// will defer; the onInterfaceUpdate hook resolves it when the ifindex
	// is delivered.
	m.updateConnLimitForWEP(wlID, wl, uint32(m.nameToIface[wl.Name].info.ifIndex))
}

// onWorkloadEndpointRemove removes the workload from the cache and the index, which maps from policy to workload.
func (m *bpfEndpointManager) onWorkloadEndpointRemove(msg *proto.WorkloadEndpointRemove) {
	wlID := types.ProtoToWorkloadEndpointID(msg.GetId())
	logrus.WithField("id", wlID).Debug("Workload endpoint removed")
	oldWEP := m.allWEPs[wlID]
	m.removeWEPFromIndexes(wlID, oldWEP)
	delete(m.allWEPs, wlID)

	// Drop any connlimit pod info entries owned by this WEP.
	m.clearConnLimitForWEP(wlID)

	if m.happyWEPs[wlID] != nil {
		delete(m.happyWEPs, wlID)
		m.happyWEPsDirty = true
	}

	m.withIface(oldWEP.Name, func(iface *bpfInterface) bool {
		// Clear everything we learned from the endpoint, not just its ID:
		// withIface only forgets an interface once its bpfInterface is back
		// to the zero value.
		iface.info.endpointID = nil
		iface.info.hasIstioDSCP = false
		return false
	})
	// Remove policy debug info if any
	m.removeIfaceAllPolicyDebugInfo(oldWEP.Name)
	m.cleanAllowSourceSetPerWorkload(wlID, oldWEP)

	if m.v4 != nil && m.v4.workloadRemoveChan != nil {
		for _, addr := range oldWEP.GetIpv4Nets() {
			addr = strings.SplitN(addr, "/", 2)[0]
			m.v4.workloadRemoveChan <- addr
		}
	}
	if m.v6 != nil && m.v6.workloadRemoveChan != nil {
		for _, addr := range oldWEP.GetIpv6Nets() {
			addr = strings.SplitN(addr, "/", 2)[0]
			m.v6.workloadRemoveChan <- addr
		}
	}
}

// onPolicyUpdate stores the policy in the cache and marks any endpoints using it dirty.
func (m *bpfEndpointManager) onPolicyUpdate(msg *proto.ActivePolicyUpdate) {
	polID := types.ProtoToPolicyID(msg.GetId())
	logrus.WithField("id", polID).Debug("Policy update")
	m.policies[polID] = msg.Policy
	// Note, polID includes the tier name as well as the policy name.
	m.markEndpointsDirty(m.policiesToWorkloads[polID], "policy")
	if m.bpfPolicyDebugEnabled {
		m.updatePolicyCache(polID, m.policies[polID].InboundRules, m.policies[polID].OutboundRules)
	}
}

// onPolicyRemove removes the policy from the cache and marks any endpoints using it dirty.
// The latter should be a no-op due to the ordering guarantees of the calc graph.
func (m *bpfEndpointManager) onPolicyRemove(msg *proto.ActivePolicyRemove) {
	polID := types.ProtoToPolicyID(msg.GetId())
	logrus.WithField("id", polID).Debug("Policy removed")
	// Note, polID includes the tier name as well as the policy name.
	m.markEndpointsDirty(m.policiesToWorkloads[polID], "policy")
	delete(m.policies, polID)
	delete(m.policiesToWorkloads, polID)
	if m.bpfPolicyDebugEnabled {
		m.dirtyRules.AddSet(m.polNameToMatchIDs[polID.ID()])
		delete(m.polNameToMatchIDs, polID.ID())
	}
}

// onProfileUpdate stores the profile in the cache and marks any endpoints that use it as dirty.
func (m *bpfEndpointManager) onProfileUpdate(msg *proto.ActiveProfileUpdate) {
	profID := types.ProtoToProfileID(msg.GetId())
	logrus.WithField("id", profID).Debug("Profile update")
	m.profiles[profID] = msg.Profile
	m.markEndpointsDirty(m.profilesToWorkloads[profID], "profile")
	if m.bpfPolicyDebugEnabled {
		m.updatePolicyCacheProfile(profID, m.profiles[profID].InboundRules, m.profiles[profID].OutboundRules)
	}
}

// onProfileRemove removes the profile from the cache and marks any endpoints that were using it as dirty.
// The latter should be a no-op due to the ordering guarantees of the calc graph.
func (m *bpfEndpointManager) onProfileRemove(msg *proto.ActiveProfileRemove) {
	profID := types.ProtoToProfileID(msg.GetId())
	logrus.WithField("id", profID).Debug("Profile removed")
	m.markEndpointsDirty(m.profilesToWorkloads[profID], "profile")
	delete(m.profiles, profID)
	delete(m.profilesToWorkloads, profID)
	if m.bpfPolicyDebugEnabled {
		m.dirtyRules.AddSet(m.polNameToMatchIDs[profID.ID()])
		delete(m.polNameToMatchIDs, profID.ID())
	}
}

func (m *bpfEndpointManager) removeDirtyPolicies() {
	b := make([]byte, 8)
	for item := range m.dirtyRules.All() {
		binary.LittleEndian.PutUint64(b, item)
		logrus.WithField("ruleId", item).Debug("deleting entry")
		err := m.commonMaps.RuleCountersMap.Delete(b)
		if err != nil && !maps.IsNotExists(err) {
			logrus.WithField("ruleId", item).Info("error deleting entry")
		}

		m.dirtyRules.Discard(item)
	}
}

func (m *bpfEndpointManager) markEndpointsDirty(ids set.Set[any], kind string) {
	if ids == nil {
		// Hear about the policy/profile before the endpoint.
		return
	}
	for item := range ids.All() {
		switch id := item.(type) {
		case types.WorkloadEndpointID:
			m.markExistingWEPDirty(id, kind)
		case string:
			if id == allInterfaces {
				for ifaceName := range m.nameToIface {
					if m.isWorkloadIface(ifaceName) {
						logrus.Debugf("Mark WEP iface dirty, for host-* endpoint %v change", kind)
						m.dirtyIfaceNames.Add(ifaceName)
					}
				}
			} else {
				logrus.Debugf("Mark host iface dirty %v, for host %v change", id, kind)
				m.dirtyIfaceNames.Add(id)
				m.dirtyIfaceNames.AddAll(m.hostIfaceTrees.getPhyDevices(id))
			}
		}
	}
}

func (m *bpfEndpointManager) markExistingWEPDirty(wlID types.WorkloadEndpointID, mapping string) {
	wep := m.allWEPs[wlID]
	if wep == nil {
		logrus.WithField("wlID", wlID).Panicf(
			"BUG: %s mapping points to unknown workload.", mapping)
	} else {
		m.dirtyIfaceNames.Add(wep.Name)
	}
}

func jumpMapDeleteSubProgs(m maps.Map, idx, stride int) error {
	for subProg := range jump.MaxSubPrograms {
		if err := m.Delete(jump.Key(polprog.SubProgramJumpIdx(idx, subProg, stride))); err != nil {
			if maps.IsNotExists(err) {
				if subProg == 0 {
					logrus.WithField("idx", idx).Debug(
						"First policy program already gone from map.")
				} else {
					logrus.WithField("idx", idx).Debug(
						"Policy sub-program not present, stopping loop early.")
				}
				return nil
			}

			logrus.WithError(err).Warn("Failed to delete policy program from map; policy program may leak.")
			return err
		}
	}

	return nil
}

func (m *bpfEndpointManager) interfaceByIndex(ifindex int) (*net.Interface, error) {
	return net.InterfaceByIndex(ifindex)
}

func (m *bpfEndpointManager) syncIfStateMap() {
	m.ifacesLock.Lock()
	defer m.ifacesLock.Unlock()

	m.ifStateMap.Dataplane().Iter(func(k ifstate.Key, v ifstate.Value) {
		ifindex := int(k.IfIndex())
		netiface, err := m.dp.interfaceByIndex(ifindex)
		if err != nil {
			// "net" does not export the strings or err types :(
			if strings.Contains(err.Error(), "no such network interface") {
				// Device does not exist anymore so delete all associated policies we know
				// about as we will not hear about that device again.
				for _, fn := range []func() int{
					v.XDPPolicyV4,
					v.XDPPolicyV6,
				} {
					if idx := fn(); idx != -1 {
						_ = jumpMapDeleteSubProgs(m.commonMaps.XDPJumpMap, idx, jump.XDPMaxEntryPoints)
					}
				}
				for _, fn := range []func() int{
					v.IngressPolicyV4,
					v.IngressPolicyV6,
					v.TcIngressFilter,
				} {
					if idx := fn(); idx != -1 {
						_ = jumpMapDeleteSubProgs(m.commonMaps.JumpMaps[hook.Ingress], idx, jump.TCMaxEntryPoints)
						_ = jumpMapDeleteSubProgs(m.commonMaps.NetkitJumpMaps[hook.Ingress], idx, jump.TCMaxEntryPoints)
					}
				}
				for _, fn := range []func() int{
					v.EgressPolicyV4,
					v.EgressPolicyV6,
					v.TcEgressFilter,
				} {
					if idx := fn(); idx != -1 {
						_ = jumpMapDeleteSubProgs(m.commonMaps.JumpMaps[hook.Egress], idx, jump.TCMaxEntryPoints)
						_ = jumpMapDeleteSubProgs(m.commonMaps.NetkitJumpMaps[hook.Egress], idx, jump.TCMaxEntryPoints)
					}
				}
			} else {
				// It will get deleted by the first CompleteDeferredWork() if we
				// do not get any state update on that interface.
				logrus.WithError(err).Warnf("Failed to sync ifstate for iface %d, deferring it.", ifindex)
			}
		} else if m.isDataIface(netiface.Name) || m.isWorkloadIface(netiface.Name) || m.isL3Iface(netiface.Name) {
			// We only add iface that we still manage as configuration could have changed.
			m.withIface(netiface.Name, func(iface *bpfInterface) bool {
				iface.info.ifIndex = netiface.Index
				iface.info.isUP = netiface.Flags&net.FlagUp != 0
				if v.Flags()&ifstate.FlgIPv4Ready != 0 {
					iface.dpState.v4Readiness = ifaceIsReadyNotAssured
				}
				if v.Flags()&ifstate.FlgIPv6Ready != 0 {
					iface.dpState.v6Readiness = ifaceIsReadyNotAssured
				}
				// Netkit-attached workload interfaces allocate their jump map
				// indices from netkitJumpMapAllocs rather than jumpMapAllocs (see
				// allocJumpIndicesForWEP / wepStateFillJumps), so each persisted
				// index has to be reclaimed by the allocator that issued it. If a
				// netkit WEP's index were reclaimed into the regular allocator, the
				// netkit allocator would believe that index is free and later hand
				// it to another WEP, leaving two endpoints sharing one jump map
				// slot and corrupting one of their policy programs.
				//
				// What the previous Felix attached is recorded by the netkit link
				// pin, not by the device type: BPFAttachType may have changed to
				// TC/TCX across the restart, in which case a netkit device now
				// carries — and from here on allocates — TC/TCX state.
				isNetkit := false
				if m.isWorkloadIface(netiface.Name) {
					if link, err := m.dp.getIfaceLink(netiface.Name); err == nil {
						if t := m.getIfaceTypeFromLink(link); t != IfaceTypeUnknown {
							iface.info.ifaceType = t
						}
					}
					isNetkit = m.dp.netkitPinned(netiface.Name)
					iface.dpState.netkitJumps = isNetkit
				}
				checkAndReclaimIdx := func(idx int, h hook.Hook, indexMap []int) {
					if idx < 0 {
						return
					}
					allocs := m.jumpMapAllocs
					if isNetkit && h != hook.XDP {
						allocs = m.netkitJumpMapAllocs
					}
					if err := allocs[h].Assign(idx, netiface.Name); err != nil {
						// Conflict with another program; need to alloc a new index.
						logrus.WithError(err).Error("Start of day resync found invalid jump map index, " +
							"allocate a fresh one.")
						idx = -1
					}
					indexMap[h] = idx
				}

				if m.v4 != nil {
					checkAndReclaimIdx(v.IngressPolicyV4(), hook.Ingress, iface.dpState.v4.policyIdx[:])
					checkAndReclaimIdx(v.EgressPolicyV4(), hook.Egress, iface.dpState.v4.policyIdx[:])
					if !m.isWorkloadIface(netiface.Name) {
						// We don't use XDP for WEPs so any ID we read back must be a mistake.
						checkAndReclaimIdx(v.XDPPolicyV4(), hook.XDP, iface.dpState.v4.policyIdx[:])
					}
				}
				if m.v6 != nil {
					checkAndReclaimIdx(v.IngressPolicyV6(), hook.Ingress, iface.dpState.v6.policyIdx[:])
					checkAndReclaimIdx(v.EgressPolicyV6(), hook.Egress, iface.dpState.v6.policyIdx[:])
					if !m.isWorkloadIface(netiface.Name) {
						checkAndReclaimIdx(v.XDPPolicyV6(), hook.XDP, iface.dpState.v6.policyIdx[:])
					}
				}
				checkAndReclaimIdx(v.TcIngressFilter(), hook.Ingress, iface.dpState.filterIdx[:])
				checkAndReclaimIdx(v.TcEgressFilter(), hook.Egress, iface.dpState.filterIdx[:])

				// Mark all interfaces that we knew about, that we still manage and
				// that exist as dirty. Since they exist, we either have to deal
				// with them sooner or later or they will disappear and we get
				// notified about that. Either way they won't be dirty anymore.
				//
				// The first time we see that we have no dirty ifaces, we can
				// release old jump maps because we know that all the ifaces now use
				// the new jump maps!
				return true
			})
		}
	})
}

func (m *bpfEndpointManager) syncIfaceProperties() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("cannot list interfaces: %w", err)
	}

	// Update Generic Receive Offload [GRO] if configured.
	if m.bpfDisableGROForIfaces != nil {
		expr := m.bpfDisableGROForIfaces.String()
		if len(expr) > 0 {
			config := map[string]bool{
				ethtool.EthtoolRxGRO: false,
			}

			for _, entry := range ifaces {
				iface := entry.Name
				if m.bpfDisableGROForIfaces.MatchString(iface) {
					logrus.WithField(expr, iface).Debug("BPF Disable GRO iface match")
					err = ethtool.EthtoolChangeImpl(iface, config)
					if err == nil {
						logrus.WithField(iface, config).Debug("ethtool.Change() succeeded")
					}
				}
			}
		}
	}

	exists := set.New[int]()
	for i := range ifaces {
		exists.Add(ifaces[i].Index)
	}

	err = m.commonMaps.CountersMap.Iter(func(k, v []byte) maps.IteratorAction {
		var key counters.Key
		copy(key[:], k)

		if !exists.Contains(key.IfIndex()) {
			return maps.IterDelete
		}

		return maps.IterNone
	})
	if err != nil {
		return fmt.Errorf("iterating over counters map failed")
	}

	return nil
}

// loadDefaultPolicies loads the default allow and deny policy programs for the given hook.
func (m *bpfEndpointManager) loadDefaultPolicies(hk hook.Hook) error {
	allowFD, denyFD, err := m.loadDefaultPolicyPrograms(hk, string(m.bpfAttachType), nil)
	if err != nil {
		return err
	}
	m.policyTcAllowFDs[hk] = allowFD
	m.policyTcDenyFDs[hk] = denyFD
	return nil
}

// ensureNetkitDefaultPolicies lazily loads netkit default policy programs on first use.
func (m *bpfEndpointManager) ensureNetkitDefaultPolicies() error {
	m.netkitPoliciesMu.Lock()
	defer m.netkitPoliciesMu.Unlock()

	if m.netkitPoliciesLoaded {
		return nil
	}

	for _, hk := range []hook.Hook{hook.Ingress, hook.Egress} {
		var pinOverrides map[string]string
		if hk == hook.Ingress {
			pinOverrides = hook.NetkitPinOverridesIngress()
		} else {
			pinOverrides = hook.NetkitPinOverridesEgress()
		}
		allowFD, denyFD, err := m.loadDefaultPolicyPrograms(hk, tc.AttachOptionNetkit, pinOverrides)
		if err != nil {
			return fmt.Errorf("loading netkit default policies for %s: %w", hk, err)
		}
		m.policyNetkitAllowFDs[hk] = allowFD
		m.policyNetkitDenyFDs[hk] = denyFD
	}

	m.netkitPoliciesLoaded = true
	return nil
}

// loadDefaultPolicyPrograms loads the default allow/deny policy programs for the
// given hook and attach type. mapPinOverrides allows redirecting prog_array maps
// to alternate pin paths (used for netkit).
func (m *bpfEndpointManager) loadDefaultPolicyPrograms(
	hk hook.Hook,
	progAttachType string,
	mapPinOverrides map[string]string,
) (allowFD, denyFD bpf.ProgFD, err error) {
	file := path.Join(bpfdefs.ObjectDir, fmt.Sprintf("policy_default_%s.o", hk))
	obj, err := libbpf.OpenObject(file)
	if err != nil {
		return 0, 0, fmt.Errorf("file %s: %w", file, err)
	}

	for mp, err := obj.FirstMap(); mp != nil && err == nil; mp, err = mp.NextMap() {
		mapName := mp.Name()
		if strings.HasPrefix(mapName, ".rodata") {
			continue
		}
		if size := maps.Size(mapName); size != 0 {
			if err := mp.SetSize(size); err != nil {
				return 0, 0, fmt.Errorf("error resizing map %s: %w", mapName, err)
			}
		}
		pinPath := path.Join(bpfdefs.GlobalPinDir, mapName)
		if override, ok := mapPinOverrides[mapName]; ok {
			pinPath = override
		}
		if err := mp.SetPinPath(pinPath); err != nil {
			return 0, 0, fmt.Errorf("error pinning map %s: %w", mapName, err)
		}
	}

	if attachType, ok := linkAttachTypeForHook(progAttachType, hk); ok {
		for p, err := obj.FirstProgram(); p != nil && err == nil; p, err = p.NextProgram() {
			if err := obj.SetAttachType(p.Name(), attachType); err != nil {
				return 0, 0, fmt.Errorf("error setting %s attach type for program %s: %w", progAttachType, p.Name(), err)
			}
		}
	}

	if err := obj.Load(); err != nil {
		return 0, 0, fmt.Errorf("default policies (%s): %w", progAttachType, err)
	}

	fd, err := obj.ProgramFD("calico_tc_deny")
	if err != nil {
		return 0, 0, fmt.Errorf("failed to load default deny policy program: %w", err)
	}
	denyFD = bpf.ProgFD(fd)

	fd, err = obj.ProgramFD("calico_tc_allow")
	if err != nil {
		return 0, 0, fmt.Errorf("failed to load default allow policy program: %w", err)
	}
	allowFD = bpf.ProgFD(fd)

	return allowFD, denyFD, nil
}

// linkAttachTypeForHook returns the libbpf attach type for the given
// link-based attachment mode and hook direction. The bool is false for
// modes that don't use libbpf-link attachment (e.g. classic TC).
func linkAttachTypeForHook(progAttachType string, hk hook.Hook) (uint32, bool) {
	switch progAttachType {
	case string(apiv3.BPFAttachOptionTCX):
		if hk == hook.Ingress {
			return libbpf.AttachTypeTcxIngress, true
		}
		return libbpf.AttachTypeTcxEgress, true
	case tc.AttachOptionNetkit:
		// Map TC hook direction to netkit attach type:
		// hook.Ingress (traffic from pod) -> BPF_NETKIT_PEER (peer transmits)
		// hook.Egress (traffic to pod) -> BPF_NETKIT_PRIMARY (primary transmits)
		if hk == hook.Ingress {
			return libbpf.AttachTypeNetkitPeer, true
		}
		return libbpf.AttachTypeNetkitPrimary, true
	}
	return 0, false
}

func (m *bpfEndpointManager) CompleteDeferredWork() error {
	defer func() {
		logrus.Debug("CompleteDeferredWork done.")
	}()

	// Do one-off initialisation.
	m.startupOnce.Do(func() {
		m.dp.ensureStarted()

		if err := m.ifStateMap.LoadCacheFromDataplane(); err != nil {
			logrus.WithError(err).Fatal("Cannot load interface state map - essential for consistent operation.")
		}

		for iface := range m.initUnknownIfaces.All() {
			if ai, ok := m.initAttaches[iface]; ok {
				if err := m.cleanupOldAttach(iface, ai); err != nil {
					logrus.WithError(err).Warnf("Failed to detach old programs from now unused device '%s'", iface)
				} else {
					delete(m.initAttaches, iface)
					m.initUnknownIfaces.Discard(iface)
				}
			}
		}

		// Makes sure that we delete entries for non-existing devices and preserve entries
		// for those that exists until we can make sure that they did (not) change.
		m.syncIfStateMap()
		logrus.Info("BPF Interface state map synced.")

		for _, hk := range []hook.Hook{hook.Ingress, hook.Egress} {
			if err := m.dp.loadDefaultPolicies(hk); err != nil {
				if hook.IsPermanentLoadFailure(err) {
					m.permanentBPFErr = fmt.Errorf("%w: %w", hook.ErrPermanentLoadFailure, err)
					logrus.WithError(err).Error(
						"Failed to load default BPF policies (kernel BPF verifier rejected the program). " +
							bpfKernelRequirement)
					break
				}
				logrus.WithError(err).Warn("Failed to load default policies, some programs may default to DENY.")
			}
		}
		if m.permanentBPFErr == nil {
			logrus.Info("Default BPF policy programs loaded.")
		}

		m.initUnknownIfaces = nil

		if err := m.syncIfaceProperties(); err != nil {
			logrus.WithError(err).Warn("Failed to sync counters map with existing interfaces - some counters may have leaked.")
		}
		logrus.Info("BPF counters synced.")
	})

	m.applyProgramsToDirtyDataInterfaces()
	m.updateWEPsInDataplane()
	if m.bpfPolicyDebugEnabled {
		m.removeDirtyPolicies()
	}

	bpfEndpointsGauge.Set(float64(len(m.nameToIface)))
	bpfDirtyEndpointsGauge.Set(float64(m.dirtyIfaceNames.Len()))

	if m.hostNetworkedNATMode != hostNetworkedNATDisabled {
		// Update all existing IPs of dirty services
		for svc := range m.dirtyServices.All() {
			for _, ip := range m.services[svc] {
				m.dp.setRoute(ip)
			}
			m.dirtyServices.Discard(svc)
		}
	}

	if err := m.ifStateMap.ApplyAllChanges(); err != nil {
		logrus.WithError(err).Warn("Failed to write updates to ifstate BPF map.")
		m.reportHealth(false, "Failed to update interface state map.")
		return err
	}

	if m.happyWEPsDirty {
		chains := m.ruleRenderer.WorkloadInterfaceAllowChains(m.happyWEPs)
		if m.v4 != nil {
			m.v4.iptablesFilterTable.UpdateChains(chains)
		}
		if m.v6 != nil {
			m.v6.iptablesFilterTable.UpdateChains(chains)
		}
		m.happyWEPsDirty = false
	}
	bpfHappyEndpointsGauge.Set(float64(len(m.happyWEPs)))
	// Copy data from old map to the new map
	m.copyDeltaOnce.Do(func() {
		logrus.Info("Copy delta entries from old map to the new map")
		var err error
		if m.v6 != nil {
			err = m.v6.CtMap.CopyDeltaFromOldMap()
		}
		if m.v4 != nil {
			err = m.v4.CtMap.CopyDeltaFromOldMap()
		}
		if err != nil {
			logrus.WithError(err).Debugf("Failed to copy data from old conntrack map %s", err)
		}
	})

	if errors.Is(m.permanentBPFErr, errIPIPDeviceNotL3) {
		m.reportHealth(false,
			"IPIP is not supported by the eBPF dataplane on this kernel: "+errIPIPDeviceNotL3.Error()+
				". Use VXLAN encapsulation or upgrade the kernel.")
	} else if m.permanentBPFErr != nil {
		m.reportHealth(false,
			"BPF program load failed: program rejected by kernel BPF verifier. "+
				bpfKernelRequirement+" See Felix logs for details.")
	} else if names := m.failedOptionalProgFeatureNames(); len(names) > 0 {
		m.reportHealth(false,
			fmt.Sprintf("Optional BPF program(s) failed to load: %s. "+
				"Disable the feature(s) in FelixConfiguration or upgrade the kernel. "+
				"See Felix logs for details.", strings.Join(names, ", ")))
	} else if m.dirtyIfaceNames.Len() == 0 {
		if m.removeOldJumps {
			oldBase := path.Join(bpfdefs.GlobalPinDir, "old_jumps")
			if err := os.RemoveAll(oldBase); err != nil && os.IsNotExist(err) {
				m.reportHealth(false, "Failed to clean up old jump maps.")
				return fmt.Errorf("failed to remove %s: %w", oldBase, err)
			}
			m.removeOldJumps = false
		}
		if m.legacyCleanUp {
			legacy.CleanUpMaps()
			m.legacyCleanUp = false
		}
		m.reportHealth(true, "")
	} else {
		for iface := range m.dirtyIfaceNames.All() {
			m.updateRateLimitedLog.WithField("name", iface).Info("Interface remains dirty.")
		}
		m.reportHealth(false, "Failed to configure some interfaces.")
	}

	// The connlimit pod info snapshot used by the CT scanner is maintained
	// incrementally by onWorkloadEndpointUpdate / onWorkloadEndpointRemove /
	// onInterfaceUpdate. No rebuild needed here.

	return nil
}

func (m *bpfEndpointManager) reportHealth(ready bool, detail string) {
	if m.healthAggregator == nil {
		return
	}
	m.healthAggregator.Report(bpfEPManagerHealthName, &health.HealthReport{
		Ready:  ready,
		Detail: detail,
	})
}

// setHostIPPresence records whether the calc graph currently reports a host
// IP of the given family. It updates the BPFHostIP readiness signal but
// does not touch the cached d.lastSeenHostIP that the dataplane uses to program
// BPF globals — the two are deliberately decoupled so that the dataplane
// can keep using the last-known host IP after Node deletion while
// readiness reflects the missing Node.
func (m *bpfEndpointManager) setHostIPPresence(ipFamily int, present bool) {
	var d *bpfEndpointManagerDataplane
	if ipFamily == 4 {
		d = m.v4
	} else {
		d = m.v6
	}
	if d == nil {
		return
	}
	if d.hostIPPresent == present {
		return
	}
	d.hostIPPresent = present
	if present {
		d.hostIPAbsentSince = time.Time{}
	} else {
		d.hostIPAbsentSince = time.Now()
	}
	m.reportHostIPHealth()
}

// reportHostIPHealth computes the BPFHostIP readiness signal from the
// current per-family presence state. The rule:
//   - IPv6 disabled: require an IPv4 host IP.
//   - IPv6 enabled (always implies IPv4 also enabled): require at least
//     one of IPv4 or IPv6.
//
// If a configured family is missing, Detail names it and records when
// it went absent (RFC3339 UTC) so operators can correlate with their
// own change history.
func (m *bpfEndpointManager) reportHostIPHealth() {
	if m.healthAggregator == nil {
		return
	}
	v4Present := m.v4 != nil && m.v4.hostIPPresent
	v6Present := m.v6 != nil && m.v6.hostIPPresent

	var ready bool
	if m.v6 == nil {
		ready = v4Present
	} else {
		ready = v4Present || v6Present
	}

	var detail string
	if !ready {
		var parts []string
		if m.v4 != nil && !m.v4.hostIPPresent {
			parts = append(parts, hostIPAbsenceDetail("IPv4", m.v4.hostIPAbsentSince))
		}
		if m.v6 != nil && !m.v6.hostIPPresent {
			parts = append(parts, hostIPAbsenceDetail("IPv6", m.v6.hostIPAbsentSince))
		}
		detail = "Host IP unknown: " + strings.Join(parts, "; ") +
			" (BPF programs continue running with last-known host IP if any)."
	}
	m.healthAggregator.Report(bpfHostIPHealthName, &health.HealthReport{
		Ready:  ready,
		Detail: detail,
	})
}

func hostIPAbsenceDetail(family string, since time.Time) string {
	if since.IsZero() {
		return family + " not yet known"
	}
	return family + " unknown since " + since.UTC().Format(time.RFC3339)
}

func (m *bpfEndpointManager) doApplyPolicyToDataIface(iface, masterIface string, xdpMode XDPMode) (bpfInterfaceState, error) {
	var (
		err       error
		needsProg bool
		ifIndex   int
		ifaceType IfaceType
		state     bpfInterfaceState
	)

	m.ifacesLock.Lock()
	m.withIface(iface, func(iface *bpfInterface) bool {
		needsProg = ifaceNeedsPrograms(iface.info, iface.dpState)
		ifIndex = iface.info.ifIndex
		ifaceType = iface.info.ifaceType
		state = iface.dpState
		return false
	})
	m.ifacesLock.Unlock()
	if !needsProg {
		logrus.WithField("iface", iface).Debug("Ignoring interface that is not present or never programmed")
		return state, nil
	}
	if ifaceType == IfaceTypeIPIP && !m.features.IPIPDeviceIsL3 {
		return state, errIPIPDeviceNotL3
	}

	hepIface := iface
	if xdpMode != XDPModeOnly {
		_, err = m.dp.ensureQdisc(iface)
		if err != nil {
			return state, err
		}
	} else {
		hepIface = masterIface
	}

	var hepPtr *proto.HostEndpoint
	if hep, hepExists := m.hostIfaceToEpMap[hepIface]; hepExists {
		hepPtr = hep
	}

	var parallelWG sync.WaitGroup
	var ingressErr, xdpErr, err4, err6 error
	var ingressAP4, egressAP4 *tc.AttachPoint
	var ingressAP6, egressAP6 *tc.AttachPoint
	var xdpAP4, xdpAP6 *xdp.AttachPoint

	tcAttachPoint := m.calculateTCAttachPoint(iface)
	if err := m.dataIfaceStateFillJumps(tcAttachPoint, xdpMode, &state); err != nil {
		return state, err
	}
	tcAttachPoint.IfIndex = ifIndex

	xdpAttachPoint := &xdp.AttachPoint{
		AttachPoint: bpf.AttachPoint{
			IfIndex:       ifIndex,
			Hook:          hook.XDP,
			Iface:         iface,
			LogLevel:      m.bpfLogLevel,
			NoTracePrintk: m.bpfNoTracePrintk,
		},
		Modes: m.xdpModes,
	}

	if m.v6 != nil {
		parallelWG.Go(func() {
			ingressAP6, egressAP6, xdpAP6, err6 = m.v6.applyPolicyToDataIface(iface, hepPtr, &state,
				tcAttachPoint, xdpAttachPoint, xdpMode)
		})
	}
	if m.v4 != nil {
		ingressAP4, egressAP4, xdpAP4, err4 = m.v4.applyPolicyToDataIface(iface, hepPtr, &state,
			tcAttachPoint, xdpAttachPoint, xdpMode)
	}

	parallelWG.Wait()

	// Attach ingress program.
	parallelWG.Go(func() {
		ingressAP := mergeAttachPoints(ingressAP4, ingressAP6)
		if ingressAP != nil {
			m.loadFilterProgram(ingressAP)
			ingressErr = m.dp.ensureProgramAttached(ingressAP)
		}
	})

	// Attach xdp program.
	parallelWG.Go(func() {
		xdpAP := mergeAttachPoints(xdpAP4, xdpAP6)
		if xdpAP != nil {
			if hepPtr != nil && len(hepPtr.UntrackedTiers) == 1 {
				xdpErr = m.dp.ensureProgramAttached(xdpAP)
			} else {
				xdpErr = m.dp.ensureNoProgram(xdpAP)
			}
		}
	})

	// Attach egress program.
	egressAP := mergeAttachPoints(egressAP4, egressAP6)
	if egressAP != nil {
		m.loadFilterProgram(egressAP)
		err = m.dp.ensureProgramAttached(egressAP)
	}

	parallelWG.Wait()
	if err != nil {
		return state, err
	}
	if ingressErr != nil {
		return state, ingressErr
	}
	if xdpErr != nil {
		return state, xdpErr
	}

	if m.v6 != nil && err6 == nil {
		state.v6Readiness = ifaceIsReady
	}
	if m.v4 != nil && err4 == nil {
		state.v4Readiness = ifaceIsReady
	}

	return state, errors.Join(err4, err6)
}

func (m *bpfEndpointManager) applyProgramsToDirtyDataInterfaces() {
	var mutex sync.Mutex
	errs := map[string]error{}
	var wg sync.WaitGroup
	for iface := range m.dirtyIfaceNames.All() {
		if !m.isDataIface(iface) && !m.isL3Iface(iface) {
			logrus.WithField("iface", iface).Debug(
				"Ignoring interface that doesn't match the host data/l3 interface regex")
			if !m.isWorkloadIface(iface) {
				logrus.WithField("iface", iface).Debug(
					"Removing interface that doesn't match the host data/l3 interface and is not workload interface")
				m.dirtyIfaceNames.Discard(iface)
			}
			continue
		}
		xdpMode := XDPModeAll
		attachTc := true
		masterName := ""

		/* If the interface is not found either in netlink or the host iface tree, attach Tc and XDP.
		 * If the interface is a root interface, and not a leaf interface, attach only Tc and cleanup XDP.
		 * If the interface is both a root and leaf interface, attach both Tc and XDP.
		 * If the interface is a leaf interface, attach only XDP and cleanup Tc.
		 * If the interface is neither a root nor a leaf, cleanup both Tc and XDP.
		 */
		link, err := m.dp.getIfaceLink(iface)
		if err != nil {
			logrus.WithField("iface", iface).Debug(
				"Error getting link")
		} else {
			hostIf := m.hostIfaceTrees.findIfaceByIndex(link.Attrs().Index)
			if hostIf == nil {
				logrus.WithField("iface", iface).Debug(
					"Host Iface not found in tree")
			} else {
				isRoot := isRootIface(hostIf)
				isLeaf := isLeafIface(hostIf)
				if isRoot {
					// Root interface and not a leaf. Attach only Tc.
					// set xdp mode to None and remove any previously attached
					// xdp programs.
					if !isLeaf {
						xdpMode = XDPModeNone
					}
					// Root and leaf. Single interface tree. Attach both Tc and XDP.
				} else if isLeaf {
					masterIfa := getRootInterface(hostIf)
					if err != nil {
						logrus.Warnf("Failed to get master interface details for '%s'. Continuing to attach program", iface)
					} else {
						masterName = masterIfa.name
						if !m.isDataIface(masterName) {
							logrus.Warnf("Master interface '%s' ignored. Add it to the bpfDataIfacePattern config", masterName)
						} else {
							logrus.WithField("iface", iface).Debug(
								"Attaching xdp only")
							xdpMode = XDPModeOnly
							attachTc = false
						}
					}
				} else {
					xdpMode = XDPModeNone
					attachTc = false
				}
			}
		}

		if !attachTc {
			// Remove any previously attached Tc program.
			err := m.cleanupOldTcAttach(iface)
			if err != nil {
				logrus.Warnf("error removing old Tc program from '%s'.", iface)
			}
		}

		if xdpMode == XDPModeNone {
			logrus.Debugf("Attaching only Tc programs to %s", iface)
			// Remove any previously attached XDP program.
			err = m.cleanupOldXDPAttach(iface)
			if err != nil {
				logrus.Warnf("error removing old xdp program from '%s'.", iface)
			}
		}

		m.opReporter.RecordOperation("update-data-iface")

		wg.Add(1)
		go func(ifaceName string) {
			var state bpfInterfaceState
			var err error
			defer wg.Done()
			if xdpMode != XDPModeNone || attachTc {
				state, err = m.doApplyPolicyToDataIface(ifaceName, masterName, xdpMode)
				m.ifacesLock.Lock()
				m.withIface(ifaceName, func(bpfIface *bpfInterface) bool {
					bpfIface.dpState = state
					return false
				})
				m.ifacesLock.Unlock()
			}
			if err == nil {
				// This is required to allow NodePort forwarding with
				// encapsulation with the host's IP as the source address
				if m.v4 != nil {
					_ = m.dp.setAcceptLocal(iface, true)
				}
			}
			mutex.Lock()
			errs[iface] = err
			mutex.Unlock()
		}(iface)
	}
	wg.Wait()

	// We can hold the lock for the whole iteration below because nothing else
	// is running now. We hold it pretty much to make race detector happy.
	m.ifacesLock.Lock()
	defer m.ifacesLock.Unlock()

	for iface, err := range errs {
		m.withIface(iface, func(i *bpfInterface) bool {
			m.updateIfaceStateMap(iface, i)
			return false // no need to enforce dirty
		})
		if err == nil {
			logrus.WithField("id", iface).Info("Applied program to host interface")
			m.dirtyIfaceNames.Discard(iface)
		} else {
			if errors.Is(err, hook.ErrPermanentLoadFailure) {
				logrus.WithField("iface", iface).WithError(err).Error(
					"BPF program load failed permanently (kernel BPF verifier rejected the program). " +
						bpfKernelRequirement + " See logs above for verifier output.")
				m.permanentBPFErr = err
				m.dirtyIfaceNames.Discard(iface)
			} else if errors.Is(err, errIPIPDeviceNotL3) {
				logrus.WithField("iface", iface).WithError(err).Error(
					"Not attaching BPF programs to the IPIP device. Use VXLAN encapsulation or upgrade the kernel.")
				m.permanentBPFErr = err
				m.dirtyIfaceNames.Discard(iface)
			} else if isLinkNotFoundError(err) {
				logrus.WithField("iface", iface).Debug(
					"Tried to apply BPF program to interface but the interface wasn't present.  " +
						"Will retry if it shows up.")
				m.dirtyIfaceNames.Discard(iface)
			} else {
				logrus.WithField("iface", iface).WithError(err).Warn("Failed to apply policy to interface, will retry")
			}
		}
	}
}

func (m *bpfEndpointManager) updateWEPsInDataplane() {
	var mutex sync.Mutex
	errs := map[string]error{}
	var wg sync.WaitGroup

	// Limit the number of parallel workers.  Without this, all the workers vie for CPU and complete slowly.
	// On a constrained system, we can end up taking too long and going non-ready.
	maxWorkers := runtime.GOMAXPROCS(0)
	sem := semaphore.NewWeighted(int64(maxWorkers))

	for ifaceName := range m.dirtyIfaceNames.All() {
		if !m.isWorkloadIface(ifaceName) {
			continue
		}

		m.opReporter.RecordOperation("update-workload-iface")

		if err := sem.Acquire(context.Background(), 1); err != nil {
			// Should only happen if the context finishes.
			logrus.WithError(err).Panic("Failed to acquire semaphore")
		}
		m.onStillAlive()

		wg.Add(1)
		go func(ifaceName string) {
			defer wg.Done()
			defer sem.Release(1)
			err := m.applyPolicy(ifaceName)
			if err == nil {
				if m.v4 != nil {
					_ = m.dp.setAcceptLocal(ifaceName, true)
				}
			}
			mutex.Lock()
			errs[ifaceName] = err
			mutex.Unlock()
		}(ifaceName)
	}
	wg.Wait()

	for ifaceName, err := range errs {
		var wlID *types.WorkloadEndpointID

		m.withIface(ifaceName, func(iface *bpfInterface) bool {
			wlID = iface.info.endpointID
			m.updateIfaceStateMap(ifaceName, iface)
			return false // no need to enforce dirty
		})

		if err == nil {
			logrus.WithField("iface", ifaceName).Info("Updated workload interface.")
			if wlID != nil && m.allWEPs[*wlID] != nil {
				if m.happyWEPs[*wlID] == nil {
					logrus.WithFields(logrus.Fields{
						"id":    wlID,
						"iface": ifaceName,
					}).Info("Adding workload interface to iptables allow list.")
				}
				m.happyWEPs[*wlID] = m.allWEPs[*wlID]
				m.happyWEPsDirty = true
			}
			m.dirtyIfaceNames.Discard(ifaceName)
		} else {
			if wlID != nil && m.happyWEPs[*wlID] != nil {
				if !isLinkNotFoundError(err) {
					logrus.WithField("id", *wlID).WithError(err).Warning(
						"Failed to add policy to workload, removing from iptables allow list")
				}
				delete(m.happyWEPs, *wlID)
				m.happyWEPsDirty = true
			}

			if errors.Is(err, hook.ErrPermanentLoadFailure) {
				logrus.WithField("wep", wlID).WithError(err).Error(
					"BPF program load failed permanently (kernel BPF verifier rejected the program). " +
						bpfKernelRequirement + " See logs above for verifier output.")
				m.permanentBPFErr = err
				m.dirtyIfaceNames.Discard(ifaceName)
			} else if isLinkNotFoundError(err) {
				logrus.WithField("wep", wlID).Debug(
					"Tried to apply BPF program to interface but the interface wasn't present.  " +
						"Will retry if it shows up.")
				m.dirtyIfaceNames.Discard(ifaceName)
			} else {
				logrus.WithError(err).WithFields(logrus.Fields{
					"wepID": wlID,
					"name":  ifaceName,
				}).Warn("Failed to apply policy to endpoint, leaving it dirty")
			}
		}
	}
}

func (m *bpfEndpointManager) allocJumpIndicesForWEP(ifaceName string, isNetkit bool, idx *bpfInterfaceJumpIndices) error {
	allocs := m.jumpMapAllocs
	if isNetkit {
		allocs = m.netkitJumpMapAllocs
	}
	for _, h := range []hook.Hook{hook.Ingress, hook.Egress} {
		if idx.policyIdx[h] == -1 {
			var err error
			idx.policyIdx[h], err = allocs[h].Get(ifaceName)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (m *bpfEndpointManager) allocJumpIndicesForDataIface(ifaceName string, xdpMode XDPMode, idx *bpfInterfaceJumpIndices) error {
	if xdpMode != XDPModeOnly {
		for _, h := range []hook.Hook{hook.Ingress, hook.Egress} {
			if idx.policyIdx[h] == -1 {
				var err error
				idx.policyIdx[h], err = m.jumpMapAllocs[h].Get(ifaceName)
				if err != nil {
					return err
				}
			}
		}
	}

	if xdpMode != XDPModeNone && idx.policyIdx[hook.XDP] == -1 {
		var err error
		idx.policyIdx[hook.XDP], err = m.jumpMapAllocs[hook.XDP].Get(ifaceName)
		if err != nil {
			return err
		}
	}

	return nil
}

func (m *bpfEndpointManager) wepStateFillJumps(ap *tc.AttachPoint, state *bpfInterfaceState) error {
	var err error

	isNetkit := ap.IsNetkit()

	// The attach mechanism changed under this interface, so the indices we hold
	// were issued by the other allocator. Hand them back before allocating
	// replacements; keeping them would leave both allocators believing they own
	// the same slot, and two endpoints would end up sharing a jump map entry.
	if isNetkit != state.netkitJumps {
		if state.hasJumps() {
			logrus.WithFields(logrus.Fields{
				"iface":  ap.IfaceName(),
				"netkit": isNetkit,
			}).Info("Attach mechanism changed, reallocating jump map indices.")
			if m.v4 != nil {
				m.reclaimPolicyIdx(ap.IfaceName(), 4, state)
			}
			if m.v6 != nil {
				m.reclaimPolicyIdx(ap.IfaceName(), 6, state)
			}
			m.reclaimFilterIdx(ap.IfaceName(), state)
			state.clearJumps()
		}
		state.netkitJumps = isNetkit
	}

	// Allocate indices for IPv4
	if m.v4 != nil {
		err = m.allocJumpIndicesForWEP(ap.IfaceName(), isNetkit, &state.v4)
		if err != nil {
			return err
		}
	}

	// Allocate indices for IPv6
	if m.v6 != nil {
		err = m.allocJumpIndicesForWEP(ap.IfaceName(), isNetkit, &state.v6)
		if err != nil {
			return err
		}
	}

	filterAllocs := m.jumpMapAllocs
	if isNetkit {
		filterAllocs = m.netkitJumpMapAllocs
	}
	if ap.LogLevel == "debug" {
		for _, h := range []hook.Hook{hook.Ingress, hook.Egress} {
			if state.filterIdx[h] == -1 {
				state.filterIdx[h], err = filterAllocs[h].Get(ap.IfaceName())
				if err != nil {
					return err
				}
			}
		}
	} else {
		for _, attachHook := range []hook.Hook{hook.Ingress, hook.Egress} {
			if err := m.jumpMapDelete(attachHook, state.filterIdx[attachHook], isNetkit); err != nil {
				logrus.WithError(err).Warn("Filter program may leak.")
			}
			if err := filterAllocs[attachHook].Put(state.filterIdx[attachHook], ap.IfaceName()); err != nil {
				logrus.WithError(err).Errorf("Filter hook %s", attachHook)
			}
			state.filterIdx[attachHook] = -1
		}
	}

	return nil
}

func (m *bpfEndpointManager) dataIfaceStateFillJumps(ap *tc.AttachPoint, xdpMode XDPMode, state *bpfInterfaceState) error {
	var err error
	if m.v4 != nil {
		err = m.allocJumpIndicesForDataIface(ap.IfaceName(), xdpMode, &state.v4)
		if err != nil {
			return err
		}
	}

	if m.v6 != nil {
		err = m.allocJumpIndicesForDataIface(ap.IfaceName(), xdpMode, &state.v6)
		if err != nil {
			return err
		}
	}

	if ap.LogLevel == "debug" {
		for _, h := range []hook.Hook{hook.Ingress, hook.Egress} {
			if state.filterIdx[h] == -1 {
				state.filterIdx[h], err = m.jumpMapAllocs[h].Get(ap.IfaceName())
				if err != nil {
					return err
				}
			}
		}
	} else {
		for _, attachHook := range []hook.Hook{hook.Ingress, hook.Egress} {
			if err := m.jumpMapDelete(attachHook, state.filterIdx[attachHook], false); err != nil {
				logrus.WithError(err).Warn("Filter program may leak.")
			}
			if err := m.jumpMapAllocs[attachHook].Put(state.filterIdx[attachHook], ap.IfaceName()); err != nil {
				logrus.WithError(err).Errorf("Filter hook %s", attachHook)
			}
			state.filterIdx[attachHook] = -1
		}
	}
	return nil
}

func (m *bpfEndpointManager) preambleAttached(ap *tc.AttachPoint, h hook.Hook) bool {
	attached, err := ap.PreambleAttached(h)
	if err != nil {
		fields := logrus.Fields{"iface": ap.Iface, "hook": h}
		// A device deleted under us; the attach that follows handles it.
		if errors.Is(err, unix.ENODEV) || errors.As(err, &netlink.LinkNotFoundError{}) {
			logrus.WithError(err).WithFields(fields).Debug("Device gone while querying the preamble.")
		} else {
			m.updateRateLimitedLog.WithError(err).WithFields(fields).Warn("Failed to query the preamble, re-attaching it.")
		}
	}
	return attached
}

// useNetkitAttach reports whether this interface should be driven through the
// netkit attach API rather than TC/TCX. Only workload interfaces are ours to
// manage that way — other netkit devices (host/data interfaces) are not ours.
// Selecting TC or TCX explicitly opts a node out, which is how an existing
// netkit device is migrated onto TC/TCX without recreating its pod.
func (m *bpfEndpointManager) useNetkitAttach(ifaceName string, ifaceType IfaceType) bool {
	return m.netkitAttachAllowed &&
		ifaceType == IfaceTypeNetkit &&
		m.isWorkloadIface(ifaceName) &&
		tc.IsNetkitSupported()
}

func (m *bpfEndpointManager) doApplyPolicy(ifaceName string) (bpfInterfaceState, error) {
	startTime := time.Now()

	var (
		state        bpfInterfaceState
		endpointID   *types.WorkloadEndpointID
		needsProg    bool
		ifindex      int
		ifaceType    IfaceType
		hasIstioDSCP bool
	)

	// Other threads might be filling in jump map FDs in the map so take the lock.
	m.ifacesLock.Lock()
	m.withIface(ifaceName, func(iface *bpfInterface) (forceDirty bool) {
		needsProg = ifaceNeedsPrograms(iface.info, iface.dpState)
		ifindex = iface.info.ifIndex
		endpointID = iface.info.endpointID
		state = iface.dpState
		ifaceType = iface.info.ifaceType
		hasIstioDSCP = iface.info.hasIstioDSCP
		return false
	})
	m.ifacesLock.Unlock()

	if !needsProg {
		// Interface is gone, or down and never programmed.
		logrus.WithField("ifaceName", ifaceName).Debug(
			"Ignoring request to program interface that is not present or never programmed.")
		return state, nil
	}

	// Otherwise, the interface appears to be present but we may or may not have an endpoint from the
	// datastore.  If we don't have an endpoint then we'll attach a program to block traffic and we'll
	// get the jump map ready to insert the policy if the endpoint shows up.

	netkitAttach := m.useNetkitAttach(ifaceName, ifaceType)

	// Switching an interface between netkit and TC/TCX changes both the programs
	// that must be attached and the jump map they index into, so nothing we
	// carried over from the previous mechanism can be reused. Drop back to a
	// full attach; wepStateFillJumps then reallocates the indices.
	if netkitAttach != state.netkitJumps && state.hasJumps() {
		state.v4Readiness = ifaceNotReady
		state.v6Readiness = ifaceNotReady
	}

	// Netkit-attached devices don't need a qdisc — only legacy TC does. A netkit
	// device that we drive with TC/TCX still needs one.
	if !netkitAttach {
		// Attach the qdisc first; it is shared between the directions.
		existed, err := m.dp.ensureQdisc(ifaceName)
		if err != nil {
			if isLinkNotFoundError(err) {
				// Interface is gone, nothing to do.
				logrus.WithField("ifaceName", ifaceName).Debug(
					"Ignoring request to program interface that is not present.")
				return state, nil
			}
			return state, err
		}
		if !existed {
			// Cannot be ready if the qdisc is not there so no program can be
			// attached. Do the full attach!
			state.v4Readiness = ifaceNotReady
			state.v6Readiness = ifaceNotReady
			state.preambleGlobals = [hook.Count]libbpf.TcGlobalData{}
		}
	}

	var (
		ingressErr, egressErr error
		err4, err6            error
		ingressAP4, egressAP4 *tc.AttachPoint
		ingressAP6, egressAP6 *tc.AttachPoint
		wg                    sync.WaitGroup
		wep                   *proto.WorkloadEndpoint
	)

	if endpointID != nil {
		wep = m.allWEPs[*endpointID]
	}

	v4Readiness := state.v4Readiness
	v6Readiness := state.v6Readiness

	ap := m.calculateTCAttachPoint(ifaceName)
	ap.IfIndex = ifindex

	// For workload netkit devices, override the attachment mechanism to use native
	// netkit BPF attachment instead of TC/TCX.
	if netkitAttach {
		ap.Netkit = true
		// Netkit programs have a different expected_attach_type and cannot
		// share prog_array maps with TC/TCX programs. Use separate maps.
		// Note: the AP is copied for both directions in applyPolicyToWeps,
		// so we set overrides for both ingress and egress here. The ProgramsMap
		// is set per-direction in wepApplyPolicyToDirection.
		ap.MapPinOverrides = hook.NetkitPinOverridesBoth()
		// bpf_redirect_peer requires a TC ingress context (skb_at_tc_ingress),
		// but netkit programs run in xmit context. Disable redirect_peer so the
		// FIB path uses plain bpf_redirect instead.
		ap.RedirectPeer = false
	}

	if v4Readiness == ifaceIsReady || v6Readiness == ifaceIsReady {
		if !m.dp.preambleAttached(ap, hook.Ingress) || !m.dp.preambleAttached(ap, hook.Egress) {
			v4Readiness = ifaceNotReady
			v6Readiness = ifaceNotReady
			state.preambleGlobals = [hook.Count]libbpf.TcGlobalData{}
		}
	}

	if wep != nil && wep.QosControls != nil {
		// QoSControls are present, update state

		if wep.QosControls.EgressBandwidth > 0 {
			ap.SkipEgressRedirect = true
		}

		// Handle ingress QoS. Packet-rate and connection-limit live in
		// separate maps (cali_qos and cali_qos_conn) so the two field
		// groups never share a value — see qos.h for the rationale.
		hasIngressPR := wep.QosControls.IngressPacketRate > 0
		hasIngressCL := wep.QosControls.IngressMaxConnections > 0
		if hasIngressPR {
			ap.IngressPacketRateConfigured = true
		}
		if hasIngressCL {
			ap.IngressConnLimitConfigured = true
		}

		// One entry per IP family — v4 and v6 traffic count against
		// independent counters, matching iptables/nftables.
		for _, family := range m.qosFamilies() {
			qosKey := qos.NewKey(uint32(ifindex), 1, family) // ingress=1
			if err := m.writeQoSRateEntry(qosKey, hasIngressPR,
				int16(wep.QosControls.IngressPacketRate),
				int16(wep.QosControls.IngressPacketBurst)); err != nil {
				logrus.WithField("ifindex", ifindex).WithField("family", family).WithError(err).Debug("Error updating ingress packet-rate entry.")
				return state, err
			}
			if err := m.writeQoSConnEntry(qosKey, hasIngressCL,
				uint32(wep.QosControls.IngressMaxConnections)); err != nil {
				logrus.WithField("ifindex", ifindex).WithField("family", family).WithError(err).Debug("Error updating ingress connlimit entry.")
				return state, err
			}
		}

		// Handle egress QoS. Same shape as ingress, two separate maps.
		hasEgressPR := wep.QosControls.EgressPacketRate > 0
		hasEgressCL := wep.QosControls.EgressMaxConnections > 0
		if hasEgressPR {
			ap.EgressPacketRateConfigured = true
		}
		if hasEgressCL {
			ap.EgressConnLimitConfigured = true
		}

		for _, family := range m.qosFamilies() {
			qosKey := qos.NewKey(uint32(ifindex), 0, family) // egress=0
			if err := m.writeQoSRateEntry(qosKey, hasEgressPR,
				int16(wep.QosControls.EgressPacketRate),
				int16(wep.QosControls.EgressPacketBurst)); err != nil {
				logrus.WithField("ifindex", ifindex).WithField("family", family).WithError(err).Debug("Error updating egress packet-rate entry.")
				return state, err
			}
			if err := m.writeQoSConnEntry(qosKey, hasEgressCL,
				uint32(wep.QosControls.EgressMaxConnections)); err != nil {
				logrus.WithField("ifindex", ifindex).WithField("family", family).WithError(err).Debug("Error updating egress connlimit entry.")
				return state, err
			}
		}
	} else {
		// Either the workload endpoint or QoSControls were removed, clean up
		// both ingress and egress state from both maps.
		for _, family := range m.qosFamilies() {
			qosIngressKey := qos.NewKey(uint32(ifindex), 1, family) // ingress=1
			if err := m.deleteQoSEntry(qosIngressKey); err != nil {
				logrus.WithField("ifindex", ifindex).WithField("family", family).WithError(err).Debug("Error removing ingress QoS entries.")
				return state, err
			}
			qosEgressKey := qos.NewKey(uint32(ifindex), 0, family) // egress=0
			if err := m.deleteQoSEntry(qosEgressKey); err != nil {
				logrus.WithField("ifindex", ifindex).WithField("family", family).WithError(err).Debug("Error removing egress QoS entries.")
				return state, err
			}
		}
	}

	ap.DSCP = -1
	if wep != nil && len(wep.QosPolicies) > 0 {
		// Only one QoS policy is supported at the moment.
		dscp := int8(wep.QosPolicies[0].Dscp)
		if dscp < 0 || dscp > 63 {
			logrus.WithField("wep", wep.Name).Errorf("Invalid DSCP value %v - Skipping.", dscp)
		} else {
			ap.DSCP = dscp
		}
	}

	ap.IstioDSCP = -1
	if hasIstioDSCP {
		ap.IstioDSCP = int8(m.istioDSCP)
	}

	if err := m.wepStateFillJumps(ap, &state); err != nil {
		return state, err
	}

	if m.v6 != nil {
		wg.Go(func() {
			ingressAP6, egressAP6, err6 = m.v6.applyPolicyToWeps(v6Readiness, ifaceName, &state, wep, ap)
		})
	}

	if m.v4 != nil {
		ingressAP4, egressAP4, err4 = m.v4.applyPolicyToWeps(v4Readiness, ifaceName, &state, wep, ap)
	}

	wg.Wait()

	// Without its layout a ready family would drop out of the preamble, so keep
	// the attached preamble and fully reload that family next time.
	if errors.Is(err4, errLayoutLookup) || errors.Is(err6, errLayoutLookup) {
		if errors.Is(err4, errLayoutLookup) {
			state.v4Readiness = ifaceNotReady
		}
		if errors.Is(err6, errLayoutLookup) {
			state.v6Readiness = ifaceNotReady
		}
		return state, errors.Join(err4, err6)
	}

	globals := wepPreambleGlobals(ingressAP4, ingressAP6, egressAP4, egressAP6)
	wg.Go(func() {
		ingressErr = m.ensureWepPreamble(&state, globals, ingressAP4, ingressAP6)
	})
	egressErr = m.ensureWepPreamble(&state, globals, egressAP4, egressAP6)
	wg.Wait()

	if ingressErr != nil {
		return state, ingressErr
	}

	if egressErr != nil {
		return state, egressErr
	}

	if m.v6 != nil && err6 == nil {
		state.v6Readiness = ifaceIsReady
	}
	if m.v4 != nil && err4 == nil {
		state.v4Readiness = ifaceIsReady
	}

	if errors.Join(err4, err6) != nil {
		return state, errors.Join(err4, err6)
	}

	applyTime := time.Since(startTime)
	logrus.WithFields(logrus.Fields{"timeTaken": applyTime, "ifaceName": ifaceName}).
		Info("Finished applying BPF programs for workload")
	return state, nil
}

func (m *bpfEndpointManager) ensureProgramAttached(ap attachPoint) error {
	if err := counters.EnsureExists(m.commonMaps.CountersMap, ap.IfaceIndex(), ap.HookName()); err != nil {
		return err
	}

	return ap.AttachProgram()
}

// applyPolicy actually applies the policy to the given workload.
func (m *bpfEndpointManager) applyPolicy(ifaceName string) error {
	state, err := m.doApplyPolicy(ifaceName)

	m.ifacesLock.Lock()
	m.withIface(ifaceName, func(iface *bpfInterface) (forceDirty bool) {
		iface.dpState = state
		return false // already dirty
	})
	m.ifacesLock.Unlock()

	return err
}

// writeQoSRateEntry updates the cali_qos packet-rate map entry for one
// (ifindex, direction, family) triple.
//
//   - If hasRate is false: the entry is deleted.
//   - If the entry exists and (packetRate, packetBurst) match: no write.
//     The BPF dataplane owns packet_rate_tokens and
//     packet_rate_last_update; rewriting them from a userspace snapshot
//     would race with packet-rate updates and re-introduce the same
//     class of lost-update bug the cali_qos / cali_qos_conn split was
//     introduced to fix.
//   - Otherwise (fresh entry, or config changed): write the new config
//     with the token-bucket state reset to the sentinel so the BPF
//     dataplane re-initialises from burst on the next packet.
func (m *bpfEndpointManager) writeQoSRateEntry(qosKey qos.Key, hasRate bool, packetRate, packetBurst int16) error {
	if !hasRate {
		if err := m.QoSMap.Delete(qosKey.AsBytes()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	existingBytes, getErr := m.QoSMap.Get(qosKey.AsBytes())
	if getErr != nil && !errors.Is(getErr, os.ErrNotExist) {
		return getErr
	}
	if getErr == nil {
		existing := qos.ValueFromBytes(existingBytes)
		if existing.PacketRate() == packetRate && existing.PacketBurst() == packetBurst {
			// Config unchanged — leave the dataplane's running state alone.
			return nil
		}
	}
	val := qos.NewValue(packetRate, packetBurst, int16(-1), 0)
	if err := m.QoSMap.UpdateWithFlags(qosKey.AsBytes(), val.AsBytes(), unix.BPF_F_LOCK); err != nil {
		return fmt.Errorf("failed to update cali_qos map: %w", err)
	}
	return nil
}

// writeQoSConnEntry updates the cali_qos_conn connlimit map entry for one
// (ifindex, direction, family) triple.
//
//   - If hasLimit is false: the entry is deleted.
//   - If the entry exists and max_connections matches: no write. The
//     BPF dataplane (SYN / FIN/RST / cleanup) and the Go scanner both
//     write current_count concurrently; rewriting it from a userspace
//     snapshot would race with both.
//   - Otherwise (fresh entry, or config changed): write the new
//     max_connections, preserving current_count from the snapshot when
//     present. The race here is bounded to the rare config-change event
//     and the Go scanner reconciles drift within ~30s.
func (m *bpfEndpointManager) writeQoSConnEntry(qosKey qos.Key, hasLimit bool, maxConnections uint32) error {
	if !hasLimit {
		if err := m.QoSConnMap.Delete(qosKey.AsBytes()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	existingBytes, getErr := m.QoSConnMap.Get(qosKey.AsBytes())
	if getErr != nil && !errors.Is(getErr, os.ErrNotExist) {
		return getErr
	}
	var currentCount uint32
	if getErr == nil {
		existing := qos.ConnValueFromBytes(existingBytes)
		if existing.MaxConnections() == maxConnections {
			// Config unchanged — leave current_count to the dataplane and the scanner.
			return nil
		}
		currentCount = existing.CurrentCount()
	}
	val := qos.NewConnValue(maxConnections, currentCount)
	if err := m.QoSConnMap.UpdateWithFlags(qosKey.AsBytes(), val.AsBytes(), unix.BPF_F_LOCK); err != nil {
		return fmt.Errorf("failed to update cali_qos_conn map: %w", err)
	}
	return nil
}

// deleteQoSEntry deletes the entry for one (ifindex, direction, family)
// from both the packet-rate and the connlimit map.
func (m *bpfEndpointManager) deleteQoSEntry(qosKey qos.Key) error {
	if err := m.QoSMap.Delete(qosKey.AsBytes()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := m.QoSConnMap.Delete(qosKey.AsBytes()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func mergeAttachPoints(ap4, ap6 attachPoint) attachPoint {
	if aptcV4, v4ok := ap4.(*tc.AttachPoint); v4ok {
		if aptcV6, v6ok := ap6.(*tc.AttachPoint); v6ok {
			if aptcV4 != nil && aptcV6 == nil {
				return aptcV4
			} else if aptcV6 != nil && aptcV4 == nil {
				return aptcV6
			} else if aptcV4 != nil && aptcV6 != nil {
				aptcV4.HostIPv6 = aptcV6.HostIPv6
				aptcV4.IntfIPv6 = aptcV6.IntfIPv6
				aptcV4.HostTunnelIPv6 = aptcV6.HostTunnelIPv6
				aptcV4.HookLayoutV6 = aptcV6.HookLayoutV6
				aptcV4.PolicyIdxV6 = aptcV6.PolicyIdxV6
				return aptcV4
			}
		}
	} else if apxdpV4, v4ok := ap4.(*xdp.AttachPoint); v4ok {
		apxdpV6, _ := ap6.(*xdp.AttachPoint)
		if apxdpV4 != nil && apxdpV6 == nil {
			return apxdpV4
		} else if apxdpV6 != nil && apxdpV4 == nil {
			return apxdpV6
		} else if apxdpV6 != nil && apxdpV4 != nil {
			apxdpV4.PolicyIdxV6 = apxdpV6.PolicyIdxV6
			apxdpV4.HookLayoutV6 = apxdpV6.HookLayoutV6
			return apxdpV4
		}
	}
	return nil
}

func isLinkNotFoundError(err error) bool {
	if errors.Is(err, tc.ErrDeviceNotFound) { // From the tc package.
		return true
	}
	if err.Error() == "Link not found" { // From netlink and friends.
		return true
	}
	return false
}

var calicoRouterIP = net.IPv4(169, 254, 1, 1).To4()

func (d *bpfEndpointManagerDataplane) wepTCAttachPoint(ap *tc.AttachPoint, policyIdx, filterIdx int,
	polDirection PolDirection,
) *tc.AttachPoint {
	ap = d.configureTCAttachPoint(polDirection, ap, false)
	ifaceName := ap.IfaceName()
	if d.ipFamily == proto.IPVersion_IPV6 {
		ip, err := d.getInterfaceIP(ifaceName)
		if err != nil {
			logrus.Debugf("Error getting IP for interface %+v: %+v", ifaceName, err)
			ap.IntfIPv6 = d.lastSeenHostIP
		} else {
			ap.IntfIPv6 = *ip
		}
		ap.HostIPv6 = d.lastSeenHostIP
		ap.PolicyIdxV6 = policyIdx
	} else {
		ap.IntfIPv4 = calicoRouterIP
		ap.HostIPv4 = d.lastSeenHostIP
		ap.PolicyIdxV4 = policyIdx
	}
	ap.LogFilterIdx = filterIdx

	return ap
}

func (d *bpfEndpointManagerDataplane) wepApplyPolicyToDirection(readiness ifaceReadiness, state *bpfInterfaceState,
	endpoint *proto.WorkloadEndpoint, polDirection PolDirection, ap *tc.AttachPoint,
) (*tc.AttachPoint, error) {
	var policyIdx, filterIdx int
	// d.lastSeenHostIP may be nil if Felix has never been told a host IP
	// for this family (e.g. the local Node resource has no address yet
	// at startup). The attach pipeline handles a nil HostIPv*:
	// globalData.HostIPv* stays at zero, and the BPF datapath drops the
	// few features that need HOST_IP (VXLAN encap source) with
	// CALI_REASON_NO_HOST_IP. Once a host IP arrives via
	// updateOurHostIP, all interfaces are marked dirty and re-attach.
	// Note: when the calc graph later signals the host IP is gone
	// (Node deleted, BGP address patched out), we deliberately keep
	// d.lastSeenHostIP cached — see updateOurHostIP.

	indices := state.v4
	if d.ipFamily == proto.IPVersion_IPV6 {
		indices = state.v6
	}

	attachHook := hook.Ingress
	if polDirection == PolDirnIngress {
		attachHook = hook.Egress
	}
	policyIdx = indices.policyIdx[attachHook]
	filterIdx = state.filterIdx[attachHook]

	ap = d.wepTCAttachPoint(ap, policyIdx, filterIdx, polDirection)

	logrus.WithField("iface", ap.IfaceName()).Debugf("readiness: %d", readiness)
	if readiness != ifaceIsReady {
		err := d.mgr.loadPrograms(ap, d.ipFamily)
		if err != nil {
			return nil, fmt.Errorf("attaching program to wep: %w", err)
		}
		ap.Log().Info("Attached programs to the WEP")
	} else if err := d.mgr.dp.ensureProgramLayout(ap, d.ipFamily); err != nil {
		// The preamble may be re-attached, and needs this family's jump tables.
		return nil, fmt.Errorf("%w: %w", errLayoutLookup, err)
	}

	if err := d.wepApplyPolicy(ap, endpoint, polDirection); err != nil {
		return ap, errApplyingPolicy
	}

	return ap, nil
}

// ensureWepPreamble re-attaches one hook's preamble when the globals it carries,
// jump tables included, differ from what the kernel has.
func (m *bpfEndpointManager) ensureWepPreamble(
	state *bpfInterfaceState,
	globals [hook.Count]libbpf.TcGlobalData,
	ap4, ap6 *tc.AttachPoint,
) error {
	ap := mergeAttachPoints(ap4, ap6)
	if ap == nil {
		return nil
	}
	h := ap.HookName()
	if globals[h] == state.preambleGlobals[h] {
		return nil
	}
	m.loadFilterProgram(ap)
	if err := m.dp.ensureProgramAttached(ap); err != nil {
		// The hook may hold the old or the new preamble.
		state.preambleGlobals[h] = libbpf.TcGlobalData{}
		return err
	}
	state.preambleGlobals[h] = globals[h]
	return nil
}

// wepPreambleGlobals returns the globals each hook's preamble would be
// attached with. A family that failed to load contributes nothing.
func wepPreambleGlobals(ingressAP4, ingressAP6, egressAP4, egressAP6 *tc.AttachPoint) [hook.Count]libbpf.TcGlobalData {
	var globals [hook.Count]libbpf.TcGlobalData
	for _, aps := range [][2]*tc.AttachPoint{{ingressAP4, ingressAP6}, {egressAP4, egressAP6}} {
		merged := mergeAttachPoints(copyAttachPoint(aps[0]), copyAttachPoint(aps[1]))
		if merged == nil {
			continue
		}
		globals[merged.HookName()] = *merged.(*tc.AttachPoint).Configure()
	}
	return globals
}

// copyAttachPoint protects the caller's attach point, since mergeAttachPoints
// writes into its v4 argument.
func copyAttachPoint(ap *tc.AttachPoint) *tc.AttachPoint {
	if ap == nil {
		return nil
	}
	c := *ap
	return &c
}

func (m *bpfEndpointManager) loadPrograms(ap *tc.AttachPoint, ipFamily proto.IPVersion) error {
	err := m.dp.ensureProgramLoaded(ap, ipFamily)
	if err != nil {
		return err
	}
	return nil
}

func (m *bpfEndpointManager) loadFilterProgram(ap attachPoint) {
	if ap.LogVal() == "debug" {
		if err := m.updateLogFilter(ap); err != nil {
			ap.Log().WithError(err).Warn("Failed to update logging filter, logging may be incorrect.")
		}
	}
}

func (d *bpfEndpointManagerDataplane) wepApplyPolicy(ap *tc.AttachPoint,
	endpoint *proto.WorkloadEndpoint, polDirection PolDirection,
) error {
	var profileIDs []string
	var tiers []*proto.TierInfo
	if endpoint != nil {
		profileIDs = endpoint.ProfileIds
		tiers = endpoint.Tiers
	} else {
		logrus.WithField("name", ap.IfaceName()).Debug(
			"Workload interface with no endpoint in datastore, installing default-drop program.")
	}

	m := d.mgr
	// If tier or profileIDs is nil, this will return an empty set of rules but updatePolicyProgram appends a
	// drop rule, giving us default drop behaviour in that case.
	rules := m.extractRules(tiers, profileIDs, polDirection)

	// If host-* endpoint is configured, add in its policy.
	if m.wildcardExists {
		m.addHostPolicy(&rules, d.mgr.wildcardHostEndpoint, polDirection.Inverse())
	}

	// Intentionally leaving this code here until the *-hep takes precedence.
	wildcardEPPolicyAppliesToWEPs := false
	if wildcardEPPolicyAppliesToWEPs {
		// If workload egress and DefaultEndpointToHostAction is ACCEPT or DROP, suppress the normal
		// host-* endpoint policy. If it does not exist, suppress it as well, not to
		// create deny due to the fact that there are not profiles or tiers etc.
		if polDirection == PolDirnEgress && (m.epToHostAction != "RETURN" || !m.wildcardExists) {
			rules.SuppressNormalHostPolicy = true
		}
	} else {
		rules.SuppressNormalHostPolicy = true
	}

	// If host -> workload, always suppress the normal host-* endpoint policy.
	if polDirection == PolDirnIngress {
		rules.SuppressNormalHostPolicy = true
	}

	return m.updatePolicyProgramFn(rules, polDirection.RuleDir().String(), ap, d.ipFamily)
}

func (m *bpfEndpointManager) addHostPolicy(rules *polprog.Rules, hostEndpoint *proto.HostEndpoint, polDirection PolDirection) {
	// When there is applicable pre-DNAT policy that does not explicitly Allow or Deny traffic,
	// we continue on to subsequent tiers and normal or AoF policy.
	rules.HostPreDnatTiers = m.extractTiers(hostEndpoint.PreDnatTiers, polDirection, NoEndTierDrop)

	// When there is applicable apply-on-forward policy that does not explicitly Allow or Deny
	// traffic, traffic is dropped.
	rules.HostForwardTiers = m.extractTiers(hostEndpoint.ForwardTiers, polDirection, EndTierDrop)

	// When there is applicable normal policy that does not explicitly Allow or Deny traffic,
	// traffic is dropped.
	rules.HostNormalTiers = m.extractTiers(hostEndpoint.Tiers, polDirection, EndTierDrop)
	rules.HostProfiles = m.extractProfiles(hostEndpoint.ProfileIds, polDirection)
}

func (d *bpfEndpointManagerDataplane) applyPolicyToWeps(
	readiness ifaceReadiness,
	ifaceName string,
	state *bpfInterfaceState,
	endpoint *proto.WorkloadEndpoint,
	ap *tc.AttachPoint,
) (*tc.AttachPoint, *tc.AttachPoint, error) {
	ingressAttachPoint := *ap
	egressAttachPoint := *ap

	var parallelWG sync.WaitGroup
	var ingressAP *tc.AttachPoint
	var ingressErr error

	parallelWG.Go(func() {
		ingressAP, ingressErr = d.wepApplyPolicyToDirection(readiness,
			state, endpoint, PolDirnIngress, &ingressAttachPoint)
	})

	egressAP, egressErr := d.wepApplyPolicyToDirection(readiness,
		state, endpoint, PolDirnEgress, &egressAttachPoint)
	parallelWG.Wait()

	return ingressAP, egressAP, errors.Join(ingressErr, egressErr)
}

func (d *bpfEndpointManagerDataplane) applyPolicyToDataIface(
	ifaceName string,
	ep *proto.HostEndpoint,
	state *bpfInterfaceState,
	ap *tc.AttachPoint,
	apxdp *xdp.AttachPoint,
	xdpMode XDPMode,
) (*tc.AttachPoint, *tc.AttachPoint, *xdp.AttachPoint, error) {
	ingressAttachPoint := *ap
	egressAttachPoint := *ap
	xdpAttachPoint := *apxdp

	var parallelWG sync.WaitGroup
	var ingressAP, egressAP *tc.AttachPoint
	var xdpAP *xdp.AttachPoint
	var ingressErr, egressErr, xdpErr error

	if xdpMode != XDPModeNone {
		parallelWG.Go(func() {
			xdpAP, xdpErr = d.attachXDPProgram(&xdpAttachPoint, ep, state)
		})
	}

	if xdpMode != XDPModeOnly {
		parallelWG.Go(func() {
			ingressAP, ingressErr = d.attachDataIfaceProgram(ifaceName, ep, PolDirnIngress, state, &ingressAttachPoint)
		})

		egressAP, egressErr = d.attachDataIfaceProgram(ifaceName, ep, PolDirnEgress, state, &egressAttachPoint)
	}
	parallelWG.Wait()
	return ingressAP, egressAP, xdpAP, errors.Join(ingressErr, egressErr, xdpErr)
}

func (d *bpfEndpointManagerDataplane) attachDataIfaceProgram(
	ifaceName string,
	ep *proto.HostEndpoint,
	polDirection PolDirection,
	state *bpfInterfaceState,
	ap *tc.AttachPoint,
) (*tc.AttachPoint, error) {
	// See wepApplyPolicyToDirection for why nil hostIP is allowed here.
	ap = d.configureTCAttachPoint(polDirection, ap, true)

	ip, err := d.getInterfaceIP(ifaceName)
	if err != nil {
		logrus.Debugf("Error getting IP for interface %+v: %+v", ifaceName, err)
	}

	indices := state.v4
	if d.ipFamily == proto.IPVersion_IPV6 {
		indices = state.v6
	}

	attachHook := hook.Ingress
	if polDirection == PolDirnEgress {
		attachHook = hook.Egress
	}

	policyIdx := indices.policyIdx[attachHook]
	filterIdx := state.filterIdx[attachHook]

	if d.ipFamily == proto.IPVersion_IPV6 {
		ap.HostIPv6 = d.lastSeenHostIP
		if ip != nil {
			ap.IntfIPv6 = *ip
		} else {
			ap.IntfIPv6 = d.lastSeenHostIP
		}
		ap.PolicyIdxV6 = policyIdx
	} else {
		ap.HostIPv4 = d.lastSeenHostIP
		if ip != nil {
			ap.IntfIPv4 = *ip
		} else {
			ap.IntfIPv4 = d.lastSeenHostIP
		}
		ap.PolicyIdxV4 = policyIdx
	}
	ap.LogFilterIdx = filterIdx

	m := d.mgr

	if err := m.loadPrograms(ap, d.ipFamily); err != nil {
		return nil, err
	}

	ap.DSCP = -1
	if ep != nil && len(ep.QosPolicies) > 0 {
		// Only one QoS policy is supported at the moment.
		dscp := int8(ep.QosPolicies[0].Dscp)
		if dscp < 0 || dscp > 63 {
			logrus.WithField("hep", ep.Name).Errorf("Invalid DSCP value %v - Skipping.", dscp)
		} else {
			ap.DSCP = dscp
		}
	}

	if ep != nil {
		rules := polprog.Rules{
			ForHostInterface: true,
		}
		m.addHostPolicy(&rules, ep, polDirection)
		if err := m.updatePolicyProgramFn(rules, polDirection.RuleDir().String(), ap, d.ipFamily); err != nil {
			return ap, err
		}
	} else {
		if err := m.dp.removePolicyProgram(ap, d.ipFamily); err != nil {
			return ap, err
		}
	}
	return ap, nil
}

func (d *bpfEndpointManagerDataplane) attachXDPProgram(ap *xdp.AttachPoint, ep *proto.HostEndpoint, state *bpfInterfaceState) (*xdp.AttachPoint, error) {
	if d.ipFamily == proto.IPVersion_IPV6 {
		ap.PolicyIdxV6 = state.v6.policyIdx[hook.XDP]
	} else {
		ap.PolicyIdxV4 = state.v4.policyIdx[hook.XDP]
	}

	m := d.mgr
	if ep != nil && len(ep.UntrackedTiers) == 1 {
		err := m.dp.ensureProgramLoaded(ap, d.ipFamily)
		if err != nil {
			return nil, err
		}

		ap.Log().Infof("Building program for untracked policy hep=%v, family=%v", ep.Name, d.ipFamily)
		rules := polprog.Rules{
			ForHostInterface: true,
			HostNormalTiers:  m.extractTiers(ep.UntrackedTiers, PolDirnIngress, false),
			ForXDP:           true,
		}
		ap.Log().Infof("Rules: %v", rules)
		err = m.updatePolicyProgramFn(rules, "xdp", ap, d.ipFamily)
		ap.Log().WithError(err).Debugf("Applied untracked policy hep=%v", ep.Name)
		return ap, err
	}
	return ap, nil
}

// PolDirection is the Calico datamodel direction of policy.  On a host endpoint, ingress is towards the host.
// On a workload endpoint, ingress is towards the workload.
type PolDirection int

const (
	PolDirnIngress PolDirection = iota
	PolDirnEgress
)

func (polDirection PolDirection) RuleDir() rules.RuleDir {
	if polDirection == PolDirnIngress {
		return rules.RuleDirIngress
	}
	return rules.RuleDirEgress
}

func (polDirection PolDirection) Inverse() PolDirection {
	if polDirection == PolDirnIngress {
		return PolDirnEgress
	}
	return PolDirnIngress
}

func (m *bpfEndpointManager) apLogFilter(ap *tc.AttachPoint, iface string) (string, string) {
	if len(m.logFilters) == 0 {
		return m.bpfLogLevel, ""
	}

	if m.bpfLogLevel != "debug" {
		return m.bpfLogLevel, ""
	}

	exp, ok := m.logFilters[iface]
	if !ok {
		if ap.Type == tcdefs.EpTypeWorkload {
			if exp, ok := m.logFilters["weps"]; ok {
				logrus.WithField("iface", iface).Debugf("Log filter for weps: %s", exp)
				return m.bpfLogLevel, exp
			}
		}
		if ap.Type == tcdefs.EpTypeHost {
			if exp, ok := m.logFilters["heps"]; ok {
				logrus.WithField("iface", iface).Debugf("Log filter for heps: %s", exp)
				return m.bpfLogLevel, exp
			}
		}
		if exp, ok := m.logFilters["all"]; ok {
			logrus.WithField("iface", iface).Debugf("Log filter for all: %s", exp)
			return m.bpfLogLevel, exp
		}

		logrus.WithField("iface", iface).Debug("No log filter")
		return "off", ""
	}

	logrus.WithField("iface", iface).Debugf("Log filter:  %s", exp)
	return m.bpfLogLevel, exp
}

func (m *bpfEndpointManager) getEndpointType(ifaceName string) tcdefs.EndpointType {
	if m.isWorkloadIface(ifaceName) {
		return tcdefs.EpTypeWorkload
	}
	m.ifacesLock.Lock()
	ifaceType := m.nameToIface[ifaceName].info.ifaceType
	m.ifacesLock.Unlock()
	switch ifaceType {
	case IfaceTypeData, IfaceTypeVXLAN, IfaceTypeBond, IfaceTypeBondSlave, IfaceTypeNetkit, IfaceTypeBridge, IfaceTypeBridgeSlave:
		if ifaceName == "lo" {
			return tcdefs.EpTypeLO
		}
		if ifaceName == dataplanedefs.BPFInDev || ifaceName == dataplanedefs.BPFOutDev {
			return tcdefs.EpTypeNAT
		}
		return tcdefs.EpTypeHost
	case IfaceTypeWireguard, IfaceTypeL3, IfaceTypeIPIP:
		return tcdefs.EpTypeL3Device
	default:
		logrus.Panicf("Unsupported ifaceName %v", ifaceName)
	}
	return tcdefs.EpTypeHost
}

// ifaceEncaps reports whether this is one of Calico's own encapsulating
// devices. The endpoint type cannot answer it: wireguard and a plain
// L3-classified NIC both compile as EpTypeL3Device.
func (m *bpfEndpointManager) ifaceEncaps(ifaceName string) bool {
	return m.encapIfaces.Contains(ifaceName)
}

func (m *bpfEndpointManager) calculateTCAttachPoint(ifaceName string) *tc.AttachPoint {
	ap := &tc.AttachPoint{
		AttachPoint: bpf.AttachPoint{
			Iface:         ifaceName,
			NoTracePrintk: m.bpfNoTracePrintk,
		},
		MaglevLUTSize: uint32(m.maglevLUTSize),
	}

	ap.Type = m.getEndpointType(ifaceName)
	ap.IfaceEncaps = m.ifaceEncaps(ifaceName)

	if ap.Type == tcdefs.EpTypeLO && m.hostNetworkedNATMode == hostNetworkedNATUDPOnly {
		ap.UDPOnly = true
	}
	if ap.Type != tcdefs.EpTypeWorkload {
		ap.WgPort = m.wgPort
		ap.Wg6Port = m.wg6Port
		ap.NATin = uint32(m.natInIdx)
		ap.NATout = uint32(m.natOutIdx)

	} else {
		ap.ExtToServiceConnmark = uint32(m.bpfExtToServiceConnmark)
	}

	if m.natOutgoingExclusions == string(apiv3.NATOutgoingExclusionsIPPoolsAndHostIPs) {
		ap.NATOutgoingExcludeHosts = true
	}

	ap.ToHostDrop = (m.epToHostAction == "DROP")
	// ProgFilename gives EpTypeHost a DSR variant; an overlay device has no
	// DSR return path and must not get one.
	ap.DSR = m.dsrEnabled && !ap.IfaceEncaps
	ap.DSROptoutCIDRs = m.dsrOptoutCidrs
	ap.LogLevel, ap.LogFilter = m.apLogFilter(ap, ifaceName)
	ap.VXLANPort = m.vxlanPort
	ap.VXLANSrcPortMin = m.vxlanSrcPortMin
	ap.VXLANSrcPortMax = m.vxlanSrcPortMax
	ap.PSNATStart = m.psnatPorts.MinPort
	ap.PSNATEnd = m.psnatPorts.MaxPort
	ap.TunnelMTU = uint16(m.vxlanMTU)
	ap.Profiling = m.profiling
	ap.UDPGSOLinearize = m.bpfUDPGSOLinearize
	ap.OverlayTunnelID = m.overlayTunnelID
	ap.AttachType = m.bpfAttachType
	ap.IPFragTimeout = m.ipFragTimeout
	ap.RedirectPeer = true
	ap.WorkloadSrcSpoofingConfigured = m.workloadSourceSpoofing
	if m.bpfRedirectToPeer == "Disabled" {
		ap.RedirectPeer = false
	} else if ap.Type == tcdefs.EpTypeL3Device && m.bpfRedirectToPeer == "L2Only" {
		ap.RedirectPeer = false
	}

	switch m.rpfEnforceOption {
	case "Strict":
		ap.RPFEnforceOption = tcdefs.RPFEnforceOptionStrict
	case "Loose":
		ap.RPFEnforceOption = tcdefs.RPFEnforceOptionLoose
	default:
		ap.RPFEnforceOption = tcdefs.RPFEnforceOptionDisabled
	}
	return ap
}

func (d *bpfEndpointManagerDataplane) configureTCAttachPoint(policyDirection PolDirection, ap *tc.AttachPoint, isDataIface bool) *tc.AttachPoint {
	if ap.Type == tcdefs.EpTypeLO || ap.Type == tcdefs.EpTypeNAT || isDataIface {
		if d.ipFamily == proto.IPVersion_IPV6 {
			ap.HostTunnelIPv6 = d.tunnelIP
		} else {
			ap.HostTunnelIPv4 = d.tunnelIP
		}
		logrus.Debugf("Setting tunnel ip %s on ap %s", d.tunnelIP, ap.IfaceName())
	}

	if ap.Type == tcdefs.EpTypeWorkload {
		// Policy direction is relative to the workload so, from the host namespace it's flipped.
		if policyDirection == PolDirnIngress {
			ap.Hook = hook.Egress
		} else {
			ap.Hook = hook.Ingress
		}
	} else {
		// Host endpoints have the natural relationship between policy direction and hook.
		if policyDirection == PolDirnIngress {
			ap.Hook = hook.Ingress
		} else {
			ap.Hook = hook.Egress
		}
	}

	if ap.IsNetkit() {
		ap.ProgramsMap = d.mgr.commonMaps.NetkitProgramsMaps[ap.Hook]
	} else {
		ap.ProgramsMap = d.mgr.commonMaps.ProgramsMaps[ap.Hook]
	}

	if d.mgr.FlowLogsEnabled() {
		ap.FlowLogsEnabled = true
	}

	var toOrFrom tcdefs.ToOrFromEp
	if ap.Hook == hook.Ingress {
		toOrFrom = tcdefs.FromEp
	} else {
		toOrFrom = tcdefs.ToEp
	}

	ap.ToOrFrom = toOrFrom
	return ap
}

const (
	EndTierDrop   = true
	NoEndTierDrop = false
)

// Given a slice of TierInfo - as present on workload and host endpoints - that actually consists
// only of tier and policy NAMEs, build and return a slice of tier data that includes all of the
// implied policy rules as well.
func (m *bpfEndpointManager) extractTiers(tiers []*proto.TierInfo, direction PolDirection, endTierDrop bool) (rTiers []polprog.Tier) {
	dir := direction.RuleDir()
	for _, tier := range tiers {
		directionalPols := tier.IngressPolicies
		if direction == PolDirnEgress {
			directionalPols = tier.EgressPolicies
		}

		if len(directionalPols) > 0 {
			stagedOnly := true

			polTier := polprog.Tier{
				Name:     tier.Name,
				Policies: make([]polprog.Policy, len(directionalPols)),
			}

			for i, polID := range directionalPols {
				if model.KindIsStaged(polID.Kind) {
					logrus.Debugf("Skipping staged policy %v", polID)
					continue
				}
				stagedOnly = false

				pol := m.policies[types.ProtoToPolicyID(polID)]
				if pol == nil {
					logrus.WithField("tier", tier).Warn("Tier refers to unknown policy!")
					continue
				}
				var prules []*proto.Rule
				if direction == PolDirnIngress {
					prules = pol.InboundRules
				} else {
					prules = pol.OutboundRules
				}
				policy := polprog.Policy{
					Name:      polID.Name,
					Namespace: polID.Namespace,
					Kind:      polID.Kind,
					Rules:     make([]polprog.Rule, len(prules)),
				}

				for ri, r := range prules {
					policy.Rules[ri] = polprog.Rule{
						Rule:    r,
						MatchID: m.ruleMatchID(dir, r.Action, rules.RuleOwnerTypePolicy, ri, types.ProtoToPolicyID(polID)),
					}
				}

				polTier.Policies[i] = policy
			}

			if endTierDrop && !stagedOnly && tier.DefaultAction != string(apiv3.Pass) {
				polTier.EndRuleID = m.endOfTierDropID(dir, tier.Name)
				polTier.EndAction = polprog.TierEndDeny
			} else {
				polTier.EndRuleID = m.endOfTierPassID(dir, tier.Name)
				polTier.EndAction = polprog.TierEndPass
			}

			rTiers = append(rTiers, polTier)
		}
	}
	return
}

func (m *bpfEndpointManager) extractProfiles(profileNames []string, direction PolDirection) (rProfiles []polprog.Profile) {
	dir := direction.RuleDir()
	if count := len(profileNames); count > 0 {
		rProfiles = make([]polprog.Profile, count)

		for i, profName := range profileNames {
			prof := m.profiles[types.ProfileID{Name: profName}]
			var prules []*proto.Rule
			if direction == PolDirnIngress {
				prules = prof.InboundRules
			} else {
				prules = prof.OutboundRules
			}
			profile := polprog.Profile{
				Name:  profName,
				Rules: make([]polprog.Rule, len(prules)),
			}

			for ri, r := range prules {
				profile.Rules[ri] = polprog.Rule{
					Rule:    r,
					MatchID: m.ruleMatchID(dir, r.Action, rules.RuleOwnerTypeProfile, ri, &types.ProfileID{Name: profName}),
				}
			}

			rProfiles[i] = profile
		}
	}
	return
}

func (m *bpfEndpointManager) extractRules(tiers []*proto.TierInfo, profileNames []string, direction PolDirection) polprog.Rules {
	var r polprog.Rules
	// When there is applicable normal policy that does not explicitly Allow or Deny traffic,
	// traffic is dropped.
	r.Tiers = m.extractTiers(tiers, direction, EndTierDrop)
	r.Profiles = m.extractProfiles(profileNames, direction)
	return r
}

func strToByte64(s string) [64]byte {
	var bytes [64]byte
	copy(bytes[:], []byte(s))
	return bytes
}

func (m *bpfEndpointManager) ruleMatchIDFromNFLOGPrefix(nflogPrefix string) polprog.RuleMatchID {
	if m.FlowLogsEnabled() {
		return m.lookupsCache.GetID64FromNFLOGPrefix(strToByte64(nflogPrefix))
	}
	// Lookup cache is not available, so generate an ID out of provided prefix.
	h := fnv.New64a()
	h.Write([]byte(nflogPrefix))
	return h.Sum64()
}

func (m *bpfEndpointManager) endOfTierPassID(dir rules.RuleDir, tier string) polprog.RuleMatchID {
	return m.ruleMatchIDFromNFLOGPrefix(rules.CalculateEndOfTierPassNFLOGPrefixStr(dir, tier))
}

func (m *bpfEndpointManager) endOfTierDropID(dir rules.RuleDir, tier string) polprog.RuleMatchID {
	return m.ruleMatchIDFromNFLOGPrefix(rules.CalculateEndOfTierDropNFLOGPrefixStr(dir, tier))
}

func (m *bpfEndpointManager) isWorkloadIface(iface string) bool {
	return m.workloadIfaceRegex.MatchString(iface)
}

func (m *bpfEndpointManager) isDataIface(iface string) bool {
	return m.dataIfaceRegex.MatchString(iface) ||
		(m.hostNetworkedNATMode != hostNetworkedNATDisabled && (iface == dataplanedefs.BPFOutDev || iface == "lo"))
}

func (m *bpfEndpointManager) FlowLogsEnabled() bool {
	return m.lookupsCache != nil
}

func (m *bpfEndpointManager) isL3Iface(iface string) bool {
	if m.l3IfaceRegex == nil {
		return false
	}
	return m.l3IfaceRegex.MatchString(iface)
}

func (m *bpfEndpointManager) addWEPToIndexes(wlID types.WorkloadEndpointID, wl *proto.WorkloadEndpoint) {
	for _, t := range wl.Tiers {
		m.addPolicyToEPMappings(t.Name, t.IngressPolicies, wlID)
		m.addPolicyToEPMappings(t.Name, t.EgressPolicies, wlID)
	}
	m.addProfileToEPMappings(wl.ProfileIds, wlID)
}

func (m *bpfEndpointManager) addPolicyToEPMappings(tier string, policies []*proto.PolicyID, id any) {
	for _, p := range policies {
		polID := types.ProtoToPolicyID(p)
		if m.policiesToWorkloads[polID] == nil {
			m.policiesToWorkloads[polID] = set.New[any]()
		}
		m.policiesToWorkloads[polID].Add(id)
	}
}

func (m *bpfEndpointManager) addProfileToEPMappings(profileIds []string, id any) {
	for _, profName := range profileIds {
		profID := types.ProfileID{Name: profName}
		profSet := m.profilesToWorkloads[profID]
		if profSet == nil {
			profSet = set.New[any]()
			m.profilesToWorkloads[profID] = profSet
		}
		profSet.Add(id)
	}
}

func (m *bpfEndpointManager) removeWEPFromIndexes(wlID types.WorkloadEndpointID, wep *proto.WorkloadEndpoint) {
	if wep == nil {
		return
	}

	for _, t := range wep.Tiers {
		m.removePolicyToEPMappings(t.Name, t.IngressPolicies, wlID)
		m.removePolicyToEPMappings(t.Name, t.EgressPolicies, wlID)
	}

	m.removeProfileToEPMappings(wep.ProfileIds, wlID)

	m.withIface(wep.Name, func(iface *bpfInterface) bool {
		iface.info.endpointID = nil
		return false
	})
}

func (m *bpfEndpointManager) removePolicyToEPMappings(tier string, policies []*proto.PolicyID, id any) {
	for _, pol := range policies {
		polID := types.ProtoToPolicyID(pol)
		polSet := m.policiesToWorkloads[polID]
		if polSet == nil {
			continue
		}
		polSet.Discard(id)
		if polSet.Len() == 0 {
			// Defensive; we also clean up when the profile is removed.
			delete(m.policiesToWorkloads, polID)
		}
	}
}

func (m *bpfEndpointManager) removeProfileToEPMappings(profileIds []string, id any) {
	for _, profName := range profileIds {
		profID := types.ProfileID{Name: profName}
		profSet := m.profilesToWorkloads[profID]
		if profSet == nil {
			continue
		}
		profSet.Discard(id)
		if profSet.Len() == 0 {
			// Defensive; we also clean up when the policy is removed.
			delete(m.profilesToWorkloads, profID)
		}
	}
}

func (m *bpfEndpointManager) OnHEPUpdate(hostIfaceToEpMap map[string]*proto.HostEndpoint) {
	if m == nil {
		return
	}

	logrus.Debugf("HEP update from generic endpoint manager: %v", hostIfaceToEpMap)

	// Pre-process the map for the host-* endpoint: if there is a host-* endpoint, any host
	// interface without its own HEP should use the host-* endpoint's policy.
	wildcardHostEndpoint, wildcardExists := hostIfaceToEpMap[allInterfaces]
	if wildcardExists {
		logrus.Info("Host-* endpoint is configured")
		for ifaceName := range m.nameToIface {
			if _, specificExists := hostIfaceToEpMap[ifaceName]; (m.isDataIface(ifaceName) || m.isL3Iface(ifaceName)) && !specificExists {
				logrus.Infof("Use host-* endpoint policy for %v", ifaceName)
				hostIfaceToEpMap[ifaceName] = wildcardHostEndpoint
			}
		}
		delete(hostIfaceToEpMap, allInterfaces)
	}

	// If there are parts of proto.HostEndpoint that do not affect us, we could mask those out
	// here so that they can't cause spurious updates - at the cost of having different
	// proto.HostEndpoint data here than elsewhere.  For example, the ExpectedIpv4Addrs and
	// ExpectedIpv6Addrs fields.  But currently there are no fields that are sufficiently likely
	// to change as to make this worthwhile.

	// If the host-* endpoint is changing, mark all workload interfaces as dirty.
	if (wildcardExists != m.wildcardExists) || !googleproto.Equal(wildcardHostEndpoint, m.wildcardHostEndpoint) {
		logrus.Infof("Host-* endpoint is changing; was %v, now %v", m.wildcardHostEndpoint, wildcardHostEndpoint)
		m.removeHEPFromIndexes(allInterfaces, m.wildcardHostEndpoint)
		m.wildcardHostEndpoint = wildcardHostEndpoint
		m.wildcardExists = wildcardExists
		m.addHEPToIndexes(allInterfaces, wildcardHostEndpoint)
		for ifaceName := range m.nameToIface {
			if m.isWorkloadIface(ifaceName) {
				logrus.Info("Mark WEP iface dirty, for host-* endpoint change")
				m.dirtyIfaceNames.Add(ifaceName)
			}
		}
	}

	// Loop through existing host endpoints, in case they are changing or disappearing.
	for ifaceName, existingEp := range m.hostIfaceToEpMap {
		newEp, stillExists := hostIfaceToEpMap[ifaceName]
		if stillExists && googleproto.Equal(newEp, existingEp) {
			logrus.Debugf("No change to host endpoint for ifaceName=%v", ifaceName)
		} else {
			m.removeHEPFromIndexes(ifaceName, existingEp)
			if stillExists {
				logrus.Infof("Host endpoint changing for ifaceName=%v", ifaceName)
				m.addHEPToIndexes(ifaceName, newEp)
				m.hostIfaceToEpMap[ifaceName] = newEp
			} else {
				logrus.Infof("Host endpoint deleted for ifaceName=%v", ifaceName)
				delete(m.hostIfaceToEpMap, ifaceName)
			}
			m.dirtyIfaceNames.Add(ifaceName)
			m.dirtyIfaceNames.AddAll(m.hostIfaceTrees.getPhyDevices(ifaceName))
		}
		delete(hostIfaceToEpMap, ifaceName)
	}

	// Now anything remaining in hostIfaceToEpMap must be a new host endpoint.
	for ifaceName, newEp := range hostIfaceToEpMap {
		if !m.isDataIface(ifaceName) && !m.isL3Iface(ifaceName) {
			logrus.Warningf("Host endpoint configured for ifaceName=%v, but that doesn't match BPFDataIfacePattern/BPFL3IfacePattern; ignoring", ifaceName)
			continue
		}
		logrus.Infof("Host endpoint added for ifaceName=%v", ifaceName)
		m.addHEPToIndexes(ifaceName, newEp)
		m.hostIfaceToEpMap[ifaceName] = newEp
		m.dirtyIfaceNames.Add(ifaceName)
		m.dirtyIfaceNames.AddAll(m.hostIfaceTrees.getPhyDevices(ifaceName))
	}
}

func (m *bpfEndpointManager) addHEPToIndexes(ifaceName string, ep *proto.HostEndpoint) {
	if ep == nil {
		return
	}
	for _, tiers := range [][]*proto.TierInfo{ep.Tiers, ep.UntrackedTiers, ep.PreDnatTiers, ep.ForwardTiers} {
		for _, t := range tiers {
			m.addPolicyToEPMappings(t.Name, t.IngressPolicies, ifaceName)
			m.addPolicyToEPMappings(t.Name, t.EgressPolicies, ifaceName)
		}
	}
	m.addProfileToEPMappings(ep.ProfileIds, ifaceName)
}

func (m *bpfEndpointManager) removeHEPFromIndexes(ifaceName string, ep *proto.HostEndpoint) {
	if ep == nil {
		return
	}
	for _, tiers := range [][]*proto.TierInfo{ep.Tiers, ep.UntrackedTiers, ep.PreDnatTiers, ep.ForwardTiers} {
		for _, t := range tiers {
			m.removePolicyToEPMappings(t.Name, t.IngressPolicies, ifaceName)
			m.removePolicyToEPMappings(t.Name, t.EgressPolicies, ifaceName)
		}
	}

	m.removeProfileToEPMappings(ep.GetProfileIds(), ifaceName)
}

// Dataplane code.
//
// We don't yet have an enforced dividing line between the "manager" and "dataplane" parts of the
// BPF endpoint manager.  But we do have an indirection (the `dp` field) that allows us to UT the
// "manager" logic on its own, and it's useful to keep a separation in mind so that we can continue
// to UT in that way.
//
// As a small help for that, all of the "dataplane" code comes after this point in the file, and all
// of the "manager" code above.

func (m *bpfEndpointManager) setAcceptLocal(iface string, val bool) error {
	numval := "0"
	if val {
		numval = "1"
	}

	path := fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/accept_local", iface)
	err := writeProcSys(path, numval)
	if err != nil {
		if _, errif := net.InterfaceByName(iface); errif == nil {
			logrus.WithField("err", err).Errorf("Failed to set %s to %s", path, numval)
			return err
		}
		logrus.Debugf("%s not set to %s - iface does not exist.", path, numval)
		return nil
	}

	logrus.Infof("%s set to %s", path, numval)
	return nil
}

func (m *bpfEndpointManager) setRPFilter(iface string, val int) error {
	// We only support IPv4 for now.
	path := fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", iface)
	numval := strconv.Itoa(val)
	if err := writeProcSys(path, numval); err != nil {
		return err
	}

	logrus.Infof("%s set to %s", path, numval)
	return nil
}

const jitHardenPath = "/proc/sys/net/core/bpf_jit_harden"

func (m *bpfEndpointManager) setJITHardening(val int) error {
	numval := strconv.Itoa(val)
	err := writeProcSys(jitHardenPath, numval)
	if err != nil {
		logrus.WithField("err", err).Errorf("Failed to set %s to %s", jitHardenPath, numval)
		return err
	}

	logrus.Infof("%s set to %s", jitHardenPath, numval)
	return nil
}

func (m *bpfEndpointManager) getJITHardening() (int, error) {
	data, err := os.ReadFile(jitHardenPath)
	if err != nil {
		return 0, err
	}
	val, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, err
	}
	return val, nil
}

func (m *bpfEndpointManager) ensureStarted() {
	logrus.Info("Starting map cleanup runner.")

	var err error

	m.initAttaches, err = bpf.ListCalicoAttached()
	if err != nil {
		logrus.WithError(err).Warn("Failed to list previously attached programs. We may not clean up some.")
	}
}

func (m *bpfEndpointManager) reconcileBPFDevices(iface string) error {
	if m.hostNetworkedNATMode == hostNetworkedNATDisabled {
		return nil
	}

	vethPeer := dataplanedefs.BPFInDev
	if iface == dataplanedefs.BPFInDev {
		vethPeer = dataplanedefs.BPFOutDev
	}

	// Wait for both bpfin.cali and bpfout.cali to become oper UP
	// before configuring arp and rp_filter.
	intf, ok := m.nameToIface[vethPeer]
	if !ok || !intf.info.ifaceIsUp() {
		return nil
	}
	return m.dp.configureBPFDevices()
}

func (m *bpfEndpointManager) configureBPFDevices() error {
	bpfin, err := netlink.LinkByName(dataplanedefs.BPFInDev)
	if err != nil {
		return fmt.Errorf("missing %s after add: %w", dataplanedefs.BPFInDev, err)
	}

	bpfout, err := netlink.LinkByName(dataplanedefs.BPFOutDev)
	if err != nil {
		return fmt.Errorf("missing %s after add: %w", dataplanedefs.BPFOutDev, err)
	}

	if m.v6 != nil {
		anyV6, _ := ip.CIDRFromString("::/128")
		err = m.v6.ArpMap.Update(
			bpfarp.NewKeyV6(anyV6.Addr().AsNetIP(), uint32(m.natInIdx)).AsBytes(),
			bpfarp.NewValue(bpfin.Attrs().HardwareAddr, bpfout.Attrs().HardwareAddr).AsBytes(),
		)
	}
	if m.v4 != nil {
		anyV4, _ := ip.CIDRFromString("0.0.0.0/0")
		err = m.v4.ArpMap.Update(
			bpfarp.NewKey(anyV4.Addr().AsNetIP(), uint32(m.natInIdx)).AsBytes(),
			bpfarp.NewValue(bpfin.Attrs().HardwareAddr, bpfout.Attrs().HardwareAddr).AsBytes(),
		)
	}

	if err != nil {
		return fmt.Errorf("failed to program arp for natif: %w", err)
	}

	// Add a permanent ARP entry to point to the other side of the veth to avoid
	// ARP requests that would not be proxied if .all.rp_filter == 1
	arp := &netlink.Neigh{
		State:        netlink.NUD_PERMANENT,
		HardwareAddr: bpfout.Attrs().HardwareAddr,
		LinkIndex:    bpfin.Attrs().Index,
	}

	ipFamilies := []int{}
	if m.v4 != nil {
		ipFamilies = append(ipFamilies, netlink.FAMILY_V4)
	}
	if m.v6 != nil {
		ipFamilies = append(ipFamilies, netlink.FAMILY_V6)
	}

	for _, ipFamily := range ipFamilies {
		arp.Family = ipFamily
		arp.IP = bpfnatGW
		if ipFamily == netlink.FAMILY_V6 {
			arp.IP = bpfnatGWv6
		}
		retries := 10
		i := retries
		for {
			if err := netlink.NeighAdd(arp); err != nil && err != syscall.EEXIST {
				logrus.WithError(err).Warnf("Failed to update neigh for %s (arp %#v), retrying.", dataplanedefs.BPFOutDev, arp)
				i--
				if i > 0 {
					time.Sleep(250 * time.Millisecond)
					continue
				} else {
					return fmt.Errorf("failed to update neigh for %s (arp %#v) after %d tries: %w",
						dataplanedefs.BPFOutDev, arp, retries, err)
				}
			}
			break
		}
	}
	logrus.Infof("Updated neigh for %s (arp %v)", dataplanedefs.BPFOutDev, arp)

	if m.v4 != nil {
		if err := configureProcSysForInterface(dataplanedefs.BPFInDev, 4, "0", writeProcSys); err != nil {
			return fmt.Errorf("failed to configure %s parameters: %w", dataplanedefs.BPFInDev, err)
		}
		if err := configureProcSysForInterface(dataplanedefs.BPFOutDev, 4, "0", writeProcSys); err != nil {
			return fmt.Errorf("failed to configure %s parameters: %w", dataplanedefs.BPFOutDev, err)
		}
	}

	return nil
}

func (m *bpfEndpointManager) ensureBPFDevices() error {
	if m.hostNetworkedNATMode == hostNetworkedNATDisabled {
		return nil
	}

	var bpfout, bpfin netlink.Link

	bpfin, err := netlink.LinkByName(dataplanedefs.BPFInDev)
	if err != nil {
		la := netlink.NewLinkAttrs()
		la.Name = dataplanedefs.BPFInDev
		la.MTU = m.bpfIfaceMTU
		nat := &netlink.Veth{
			LinkAttrs: la,
			PeerName:  dataplanedefs.BPFOutDev,
		}
		if err := netlink.LinkAdd(nat); err != nil {
			return fmt.Errorf("failed to add %s: %w", dataplanedefs.BPFInDev, err)
		}
		bpfin, err = netlink.LinkByName(dataplanedefs.BPFInDev)
		if err != nil {
			return fmt.Errorf("missing %s after add: %w", dataplanedefs.BPFInDev, err)
		}
	}

	if state := bpfin.Attrs().OperState; state != netlink.OperUp {
		logrus.WithField("state", state).Info(dataplanedefs.BPFInDev)
		if err := netlink.LinkSetUp(bpfin); err != nil {
			return fmt.Errorf("failed to set %s up: %w", dataplanedefs.BPFInDev, err)
		}
	}

	bpfout, err = netlink.LinkByName(dataplanedefs.BPFOutDev)
	if err != nil {
		return fmt.Errorf("missing %s after add: %w", dataplanedefs.BPFOutDev, err)
	}
	if state := bpfout.Attrs().OperState; state != netlink.OperUp {
		logrus.WithField("state", state).Info(dataplanedefs.BPFOutDev)
		if err := netlink.LinkSetUp(bpfout); err != nil {
			return fmt.Errorf("failed to set %s up: %w", dataplanedefs.BPFOutDev, err)
		}
	}

	err = netlink.LinkSetMTU(bpfin, m.bpfIfaceMTU)
	if err != nil {
		return fmt.Errorf("failed to set MTU to %d on %s: %w", m.bpfIfaceMTU, dataplanedefs.BPFInDev, err)
	}

	err = netlink.LinkSetMTU(bpfout, m.bpfIfaceMTU)
	if err != nil {
		return fmt.Errorf("failed to set MTU to %d on %s: %w", m.bpfIfaceMTU, dataplanedefs.BPFOutDev, err)
	}

	m.natInIdx = bpfin.Attrs().Index
	m.natOutIdx = bpfout.Attrs().Index

	_, err = m.ensureQdisc(dataplanedefs.BPFInDev)
	if err != nil {
		return fmt.Errorf("failed to set qdisc on %s: %w", dataplanedefs.BPFOutDev, err)
	}

	_, err = m.ensureQdisc("lo")
	if err != nil {
		logrus.WithError(err).Fatalf("Failed to set qdisc on lo.")
	}

	// Setup a link local route to a nonexistent link local address that would
	// serve as a gateway to route services via bpfnat veth rather than having
	// link local routes for each service that would trigger ARP queries.
	if m.v4 != nil {
		m.routeTableV4.RouteUpdate(dataplanedefs.BPFInDev, routetable.Target{
			Type: routetable.TargetTypeLinkLocalUnicast,
			RouteKey: routetable.RouteKey{
				CIDR: bpfnatGWCIDR,
			},
		})
	}
	if m.v6 != nil {
		m.routeTableV6.RouteUpdate(dataplanedefs.BPFInDev, routetable.Target{
			Type: routetable.TargetTypeLinkLocalUnicast,
			RouteKey: routetable.RouteKey{
				CIDR: bpfnatGWCIDRv6,
			},
		})
	}

	return nil
}

func (m *bpfEndpointManager) ensureQdisc(iface string) (bool, error) {
	if m.bpfAttachType == apiv3.BPFAttachOptionTCX {
		return true, nil
	}
	return tc.EnsureQdisc(iface)
}

func (m *bpfEndpointManager) loadTCObj(at hook.AttachType, pm *hook.ProgramsMap, progAttachType string) (hook.Layout, error) {
	result, err := pm.LoadObj(at, progAttachType, m.disabledOptionalProgs)
	if err != nil {
		return nil, err
	}
	m.recordSkippedOptional(result.SkippedOptional)

	if at.LogLevel != "debug" {
		return result.Layout, nil
	}

	at.LogLevel = "off"
	resultNoDebug, err := pm.LoadObj(at, progAttachType, m.disabledOptionalProgs)
	if err != nil {
		return nil, err
	}
	m.recordSkippedOptional(resultNoDebug.SkippedOptional)

	return hook.MergeLayouts(resultNoDebug.Layout, result.Layout), nil
}

func (m *bpfEndpointManager) recordSkippedOptional(skipped []hook.OptionalSubProgInfo) {
	if len(skipped) == 0 {
		return
	}
	m.failedOptionalProgsLock.Lock()
	defer m.failedOptionalProgsLock.Unlock()
	for i := range skipped {
		info := &skipped[i]
		m.failedOptionalProgs[info.FeatureName] = info
	}
}

// failedOptionalProgFeatureNames returns a snapshot of the failed optional
// program feature names, safe to use outside the lock.
func (m *bpfEndpointManager) failedOptionalProgFeatureNames() []string {
	m.failedOptionalProgsLock.Lock()
	defer m.failedOptionalProgsLock.Unlock()
	names := make([]string, 0, len(m.failedOptionalProgs))
	for _, info := range m.failedOptionalProgs {
		names = append(names, info.FeatureName)
	}
	sort.Strings(names)
	return names
}

// Ensure TC/XDP program is attached to the specified interface.
// ensureProgramLayout fills in ap's jump tables for ipFamily, loading the
// generic programs only if they are not loaded yet.
func (m *bpfEndpointManager) ensureProgramLayout(ap *tc.AttachPoint, ipFamily proto.IPVersion) error {
	// Derive the program attach type from the attach point. For netkit
	// devices this will be "Netkit", otherwise it comes from the global config.
	progAttachType := string(ap.AttachType)
	if ap.IsNetkit() {
		progAttachType = tc.AttachOptionNetkit
	}

	layout, err := m.loadTCObj(tcHookAttachType(ap, ipFamily), ap.ProgramsMap.(*hook.ProgramsMap), progAttachType)
	if err != nil {
		return fmt.Errorf("loading generic v%d tc hook program: %w", ipFamily, err)
	}
	if ipFamily == proto.IPVersion_IPV6 {
		ap.HookLayoutV6 = layout
	} else {
		ap.HookLayoutV4 = layout
	}
	return nil
}

func tcHookAttachType(ap *tc.AttachPoint, ipFamily proto.IPVersion) hook.AttachType {
	return hook.AttachType{
		Hook:       ap.HookName(),
		Family:     int(ipFamily),
		Type:       ap.Type,
		LogLevel:   ap.LogLevel,
		ToHostDrop: ap.ToHostDrop,
		DSR:        ap.DSR,
	}
}

func (m *bpfEndpointManager) ensureProgramLoaded(ap attachPoint, ipFamily proto.IPVersion) error {
	var err error

	if aptc, ok := ap.(*tc.AttachPoint); ok {
		at := tcHookAttachType(aptc, ipFamily)

		policyIdx := aptc.PolicyIdxV4
		ap.Log().Debugf("ensureProgramLoaded %d", ipFamily)
		if err := m.ensureProgramLayout(aptc, ipFamily); err != nil {
			return err
		}
		if ipFamily == proto.IPVersion_IPV6 {
			policyIdx = aptc.PolicyIdxV6
		}

		jmpMap := m.commonMaps.JumpMaps[aptc.Hook]
		allowFDs := m.policyTcAllowFDs
		denyFDs := m.policyTcDenyFDs
		if aptc.IsNetkit() {
			jmpMap = m.commonMaps.NetkitJumpMaps[aptc.Hook]
			if err := m.ensureNetkitDefaultPolicies(); err != nil {
				return err
			}
			allowFDs = m.policyNetkitAllowFDs
			denyFDs = m.policyNetkitDenyFDs
		}
		// Load default policy before the real policy is created and loaded.
		switch at.DefaultPolicy(aptc.IfaceEncaps) {
		case hook.DefPolicyAllow:
			err = maps.UpdateMapEntry(jmpMap.MapFD(),
				jump.Key(policyIdx), jump.Value(allowFDs[aptc.Hook].FD()))
		case hook.DefPolicyDeny:
			err = maps.UpdateMapEntry(jmpMap.MapFD(),
				jump.Key(policyIdx), jump.Value(denyFDs[aptc.Hook].FD()))
		}

		if err != nil {
			return fmt.Errorf("failed to set default policy: %w", err)
		}
	} else if apxdp, ok := ap.(*xdp.AttachPoint); ok {
		at := hook.AttachType{
			Hook:     hook.XDP,
			LogLevel: apxdp.LogLevel,
		}

		at.Family = int(ipFamily)
		pm := m.commonMaps.XDPProgramsMap.(*hook.ProgramsMap)
		if ipFamily == proto.IPVersion_IPV6 {
			result, loadErr := pm.LoadObj(at, "", m.disabledOptionalProgs)
			if loadErr != nil {
				return fmt.Errorf("loading generic xdp hook program: %w", loadErr)
			}
			apxdp.HookLayoutV6 = result.Layout
			m.recordSkippedOptional(result.SkippedOptional)
		} else {
			result, loadErr := pm.LoadObj(at, "", m.disabledOptionalProgs)
			if loadErr != nil {
				return fmt.Errorf("loading generic xdp hook program: %w", loadErr)
			}
			apxdp.HookLayoutV4 = result.Layout
			m.recordSkippedOptional(result.SkippedOptional)
		}
	} else {
		return fmt.Errorf("unknown attach type")
	}
	return nil
}

// Ensure that the specified attach point does not have our program.
func (m *bpfEndpointManager) ensureNoProgram(ap attachPoint) error {
	// Ensure interface does not have our program attached.
	err := ap.DetachProgram()
	var state bpfInterfaceState
	m.ifacesLock.Lock()
	m.withIface(ap.IfaceName(), func(iface *bpfInterface) bool {
		state = iface.dpState
		return false
	})
	m.ifacesLock.Unlock()

	isNetkit := false
	if tcAP, ok := ap.(*tc.AttachPoint); ok {
		isNetkit = tcAP.IsNetkit()
	}
	if m.v4 != nil {
		if err := m.jumpMapDelete(ap.HookName(), state.v4.policyIdx[ap.HookName()], isNetkit); err != nil {
			logrus.WithError(err).Warn("Policy program may leak.")
		}
		m.removePolicyDebugInfo(ap.IfaceName(), 4, ap.HookName())
	}
	// Forget the policy debug info
	if m.v6 != nil {
		if err := m.jumpMapDelete(ap.HookName(), state.v6.policyIdx[ap.HookName()], isNetkit); err != nil {
			logrus.WithError(err).Warn("Policy program may leak.")
		}
		m.removePolicyDebugInfo(ap.IfaceName(), 6, ap.HookName())
	}

	// Clean up QoS maps: one entry per (direction, family) combination in
	// each of cali_qos (packet-rate) and cali_qos_conn (connlimit).
	for _, family := range m.qosFamilies() {
		qosIngressKey := qos.NewKey(uint32(ap.IfaceIndex()), 1, family) // ingress=1
		if qosErr := m.deleteQoSEntry(qosIngressKey); qosErr != nil {
			err = qosErr
			logrus.WithField("family", family).WithError(err).Warn("QoS maps may leak.")
		}
		qosEgressKey := qos.NewKey(uint32(ap.IfaceIndex()), 0, family) // egress=0
		if qosErr := m.deleteQoSEntry(qosEgressKey); qosErr != nil {
			err = qosErr
			logrus.WithField("family", family).WithError(err).Warn("QoS maps may leak.")
		}
	}

	return err
}

func (m *bpfEndpointManager) removeIfaceAllPolicyDebugInfo(ifaceName string) {
	for _, ipFamily := range []proto.IPVersion{proto.IPVersion_IPV4, proto.IPVersion_IPV6} {
		for _, hook := range hook.All {
			m.removePolicyDebugInfo(ifaceName, ipFamily, hook)
		}
	}
}

func (m *bpfEndpointManager) removePolicyDebugInfo(ifaceName string, ipFamily proto.IPVersion, hook hook.Hook) {
	if !m.bpfPolicyDebugEnabled {
		return
	}
	filename := bpf.PolicyDebugJSONFileName(ifaceName, hook.String(), ipFamily)
	err := os.Remove(filename)
	if err != nil {
		logrus.WithError(err).Debugf("Failed to remove the policy debug file %v. Ignoring", filename)
	}
}

func (m *bpfEndpointManager) writePolicyDebugInfo(insns []asm.Insns, ifaceName string, ipFamily proto.IPVersion, polDir string, h hook.Hook, polErr error) error {
	if !m.bpfPolicyDebugEnabled {
		return nil
	}
	if err := os.MkdirAll(bpf.RuntimePolDir, 0o600); err != nil {
		return err
	}

	errStr := ""
	if polErr != nil {
		errStr = polErr.Error()
	}

	// We may have >1 sub-program; it seems to work reasonably well to just
	// concatenate the instructions.  The policy program builder writes
	// comments that delineate the programs.
	var combinedInsns asm.Insns
	if len(insns) > 0 {
		combinedInsns = insns[0]
		for _, ins := range insns[1:] {
			combinedInsns = append(combinedInsns, ins...)
		}
	}
	policyDebugInfo := bpf.PolicyDebugInfo{
		IfaceName:  ifaceName,
		Hook:       "tc " + h.String(),
		PolicyInfo: combinedInsns,
		Error:      errStr,
	}

	filename := bpf.PolicyDebugJSONFileName(ifaceName, strings.ToLower(polDir), ipFamily)
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	err := encoder.Encode(policyDebugInfo)
	if err != nil {
		return err
	}

	if err := os.WriteFile(filename, buffer.Bytes(), 0o600); err != nil {
		return err
	}
	logrus.Debugf("Policy iface %s hook %s written to %s", ifaceName, h, filename)
	return nil
}

func (m *bpfEndpointManager) updatePolicyProgram(rules polprog.Rules, polDir string, ap attachPoint, ipFamily proto.IPVersion) error {
	progName := policyProgramName(ap.IfaceName(), polDir, proto.IPVersion(ipFamily))

	var opts []polprog.Option
	if apj, ok := ap.(attachPointWithPolicyJumps); ok {
		allow := apj.PolicyAllowJumpIdx(int(ipFamily))
		if allow == -1 {
			return fmt.Errorf("no allow jump index")
		}

		deny := apj.PolicyDenyJumpIdx(int(ipFamily))
		if deny == -1 {
			return fmt.Errorf("no deny jump index")
		}
		opts = append(opts, polprog.WithAllowDenyJumps(allow, deny))
	}
	insns, err := m.doUpdatePolicyProgram(
		ap,
		ap.HookName(),
		progName,
		ap.PolicyJmp(ipFamily),
		rules,
		ipFamily,
		opts...,
	)
	perr := m.writePolicyDebugInfo(insns, ap.IfaceName(), ipFamily, polDir, ap.HookName(), err)
	if perr != nil {
		logrus.WithError(perr).Warn("error writing policy debug information")
	}
	if err != nil {
		return fmt.Errorf("failed to update policy program v%d: %w", ipFamily, err)
	}

	return nil
}

func (m *bpfEndpointManager) loadTCLogFilter(ap *tc.AttachPoint) (fileDescriptor, int, error) {
	programsMapFD := ap.ProgramsMap.MapFD()
	logFilter, err := filter.New(ap.Type, 64, ap.LogFilter, programsMapFD, m.commonMaps.StateMap.MapFD())
	if err != nil {
		return nil, 0, err
	}

	attachType := uint32(0)
	if ap.IsNetkit() {
		attachType = libbpf.AttachTypeNetkitPrimary
		if ap.Hook == hook.Ingress {
			attachType = libbpf.AttachTypeNetkitPeer
		}
	} else if m.bpfAttachType == apiv3.BPFAttachOptionTCX {
		attachType = libbpf.AttachTypeTcxIngress
		if ap.Hook == hook.Egress {
			attachType = libbpf.AttachTypeTcxEgress
		}
	}
	fd, err := bpf.LoadBPFProgramFromInsnsWithAttachType(logFilter, "calico_log_filter",
		"Apache-2.0", uint32(unix.BPF_PROG_TYPE_SCHED_CLS), attachType)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to load BPF log filter program: %w", err)
	}

	return fd, ap.LogFilterIdx, nil
}

func (m *bpfEndpointManager) updateLogFilter(ap attachPoint) error {
	switch t := ap.(type) {
	case *tc.AttachPoint:
		fd, idx, err := m.dp.loadTCLogFilter(t)
		if err != nil {
			return err
		}
		defer fd.Close()
		jmpMap := m.commonMaps.JumpMaps[t.Hook]
		if t.IsNetkit() {
			jmpMap = m.commonMaps.NetkitJumpMaps[t.Hook]
		}
		if err := jmpMap.Update(jump.Key(idx), jump.Value(fd.FD())); err != nil {
			return fmt.Errorf("failed to update %s policy jump map [%d]=%d: %w", ap.HookName(), idx, fd.FD(), err)
		}

		ap.Log().Debugf("Loaded filter at %d", idx)
	default:
		return fmt.Errorf("log filters not supported for %T attach points", ap)
	}

	return nil
}

func policyProgramName(iface, polDir string, ipFamily proto.IPVersion) string {
	version := "4"
	if ipFamily == proto.IPVersion_IPV6 {
		version = "6"
	}

	return fmt.Sprintf("p%v%c_%s", version, polDir[0], iface)
}

func (m *bpfEndpointManager) loadPolicyProgram(
	progName string,
	ipFamily proto.IPVersion,
	rules polprog.Rules,
	staticProgsMap maps.Map,
	polProgsMap maps.Map,
	attachType uint32,
	opts ...polprog.Option,
) (
	fd []fileDescriptor, insns []asm.Insns, err error,
) {
	logrus.WithFields(logrus.Fields{
		"progName": progName,
		"ipFamily": ipFamily,
	}).Debug("Generating policy program...")

	ipsetsMapFD := m.v4.IpsetsMap.MapFD()
	ipSetIDAlloc := m.v4.ipSetIDAlloc
	if ipFamily == proto.IPVersion_IPV6 {
		opts = append(opts, polprog.WithIPv6())
		ipsetsMapFD = m.v6.IpsetsMap.MapFD()
		ipSetIDAlloc = m.v6.ipSetIDAlloc
	}

	if m.FlowLogsEnabled() {
		opts = append(opts, polprog.WithFlowLogs())
	}

	pg := polprog.NewBuilder(
		ipSetIDAlloc,
		ipsetsMapFD,
		m.commonMaps.StateMap.MapFD(),
		staticProgsMap.MapFD(),
		polProgsMap.MapFD(),
		opts...,
	)
	programs, err := pg.Instructions(rules)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate policy bytecode v%v: %w", ipFamily, err)
	}
	progType := unix.BPF_PROG_TYPE_SCHED_CLS
	if rules.ForXDP {
		progType = unix.BPF_PROG_TYPE_XDP
	}

	progFDs := make([]fileDescriptor, 0, len(programs))
	success := false
	defer func() {
		if success {
			return
		}
		for _, progFD := range progFDs {
			if err := progFD.Close(); err != nil {
				logrus.WithError(err).Panic("Failed to close program FD.")
			}
		}
	}()
	for i, p := range programs {
		subProgName := progName
		if i > 0 {
			if len(subProgName) > 12 {
				subProgName = subProgName[:12]
			}
			subProgName = fmt.Sprintf("%s_%d", subProgName, i)
		}
		progFD, err := bpf.LoadBPFProgramFromInsnsWithAttachType(p, subProgName, "Apache-2.0", uint32(progType), attachType)
		if err != nil {
			logrus.WithError(err).WithFields(logrus.Fields{
				"name":       subProgName,
				"subProgram": i,
			}).Error("Failed to load BPF policy program")
			return nil, nil, fmt.Errorf("failed to load BPF policy program %v: %w", ipFamily, err)
		}
		progFDs = append(progFDs, progFD)
	}
	success = true
	return progFDs, programs, nil
}

func (m *bpfEndpointManager) doUpdatePolicyProgram(
	ap attachPoint,
	hk hook.Hook,
	progName string,
	polJumpMapIdx int,
	rules polprog.Rules,
	ipFamily proto.IPVersion,
	opts ...polprog.Option,
) ([]asm.Insns, error) {
	logCtx := logrus.WithFields(logrus.Fields{
		"iface":    ap.IfaceName(),
		"hook":     hk,
		"progName": progName,
		"mapIndex": polJumpMapIdx,
		"ipFamily": ipFamily,
	})
	logCtx.Debug("Updating policy program...")
	if m.bpfPolicyDebugEnabled {
		opts = append(opts, polprog.WithPolicyDebugEnabled())
	}

	staticProgsMap := m.commonMaps.XDPProgramsMap
	polProgsMap := m.commonMaps.XDPJumpMap
	attachType := uint32(0)
	if apTc, ok := ap.(*tc.AttachPoint); ok {
		staticProgsMap = apTc.ProgramsMap
		polProgsMap = m.commonMaps.JumpMaps[apTc.Hook]
		if apTc.IsNetkit() {
			polProgsMap = m.commonMaps.NetkitJumpMaps[apTc.Hook]
			attachType = libbpf.AttachTypeNetkitPrimary
			if apTc.Hook == hook.Ingress {
				attachType = libbpf.AttachTypeNetkitPeer
			}
		} else if m.bpfAttachType == apiv3.BPFAttachOptionTCX {
			attachType = libbpf.AttachTypeTcxIngress
			if apTc.Hook == hook.Egress {
				attachType = libbpf.AttachTypeTcxEgress
			}
		}
	}

	// If we have to break a program up into sub-programs to please the
	// verifier then we store the sub-programs at
	// polJumpMapIdx + subProgNo * stride.
	stride := jump.TCMaxEntryPoints
	if hk == hook.XDP {
		polProgsMap = m.commonMaps.XDPJumpMap
		stride = jump.XDPMaxEntryPoints
		attachType = libbpf.AttachTypeXDP
	}
	opts = append(opts, polprog.WithPolicyMapIndexAndStride(polJumpMapIdx, stride))

	tstrideOrig := int(m.policyTrampolineStride.Load())
	tstride := tstrideOrig

	var (
		progFDs []fileDescriptor
		insns   []asm.Insns
	)

	for {
		var err error

		options := append(opts, polprog.WithTrampolineStride(tstride))
		progFDs, insns, err = m.loadPolicyProgramFn(
			progName,
			ipFamily,
			rules,
			staticProgsMap,
			polProgsMap,
			attachType,
			options...,
		)
		if err != nil {
			if errors.Is(err, unix.ERANGE) {
				if tstride >= 1000 {
					tstride -= tstride / 4
					tmp := m.policyTrampolineStride.Load()
					if tmp < int32(tstride) {
						tstride = int(tmp)
					}
					logCtx.Debugf("Reducing trampoline stride to %d and retrying", tstride)
					continue
				} else {
					return nil, fmt.Errorf("reducing trampoline stride below 1000 not practical")
				}
			} else {
				return nil, err
			}
		} else {
			break
		}
	}

	for tstride < tstrideOrig {
		if m.policyTrampolineStride.CompareAndSwap(int32(tstrideOrig), int32(tstride)) {
			logCtx.Warnf("Reducing policy program trampoline stride to %d", tstride)
		} else {
			tstrideOrig = int(m.policyTrampolineStride.Load())
		}
	}

	defer func() {
		for _, progFD := range progFDs {
			// Once we've put the programs in the map, we don't need their FDs.
			if err := progFD.Close(); err != nil {
				logCtx.WithError(err).Panic("Failed to close program FD.")
			}
		}
	}()

	for i, progFD := range progFDs {
		subProgIdx := polprog.SubProgramJumpIdx(polJumpMapIdx, i, stride)
		logCtx.Debugf("Putting sub-program %d at position %d in map %s", i, subProgIdx, polProgsMap.GetName())
		if err := polProgsMap.Update(jump.Key(subProgIdx), jump.Value(progFD.FD())); err != nil {
			return nil, fmt.Errorf("failed to update %s policy jump map [%d]=%d: %w", hk, subProgIdx, progFD, err)
		}
	}
	for i := len(progFDs); i < jump.MaxSubPrograms; i++ {
		subProgIdx := polprog.SubProgramJumpIdx(polJumpMapIdx, i, stride)
		logCtx.Debugf("Clearing sub-program %d at position %d in map %s", i, subProgIdx, polProgsMap.GetName())
		if err := polProgsMap.Delete(jump.Key(subProgIdx)); err != nil {
			if os.IsNotExist(err) {
				break
			}
			logCtx.WithError(err).Warn("Unexpected error while trying to clean up old policy programs.")
		}
	}

	return insns, nil
}

func (m *bpfEndpointManager) jumpMapDelete(h hook.Hook, idx int, isNetkit bool) error {
	if idx < 0 {
		return nil
	}
	logrus.WithFields(logrus.Fields{"hook": h, "index": idx, "netkit": isNetkit}).Debug("Deleting jump map entry")
	jumpMap := m.commonMaps.XDPJumpMap
	stride := jump.XDPMaxEntryPoints
	if h != hook.XDP {
		if isNetkit {
			jumpMap = m.commonMaps.NetkitJumpMaps[h]
		} else {
			jumpMap = m.commonMaps.JumpMaps[h]
		}
		stride = jump.TCMaxEntryPoints
	}

	return jumpMapDeleteSubProgs(jumpMap, idx, stride)
}

func (m *bpfEndpointManager) removePolicyProgram(ap attachPoint, ipFamily proto.IPVersion) error {
	idx := ap.PolicyJmp(ipFamily)
	if idx == -1 {
		return fmt.Errorf("invalid policy jump map idx %d", idx)
	}

	var pm maps.Map
	var stride int
	if ap.HookName() == hook.XDP {
		stride = jump.XDPMaxEntryPoints
		pm = m.commonMaps.XDPJumpMap
	} else {
		stride = jump.TCMaxEntryPoints
		isNetkit := false
		if tcAP, ok := ap.(*tc.AttachPoint); ok {
			isNetkit = tcAP.IsNetkit()
		}
		if isNetkit {
			pm = m.commonMaps.NetkitJumpMaps[ap.HookName()]
		} else {
			pm = m.commonMaps.JumpMaps[ap.HookName()]
		}
	}

	if err := jumpMapDeleteSubProgs(pm, idx, stride); err != nil {
		return fmt.Errorf("removing policy iface %s hook %s: %w", ap.IfaceName(), ap.HookName(), err)
	}

	m.removePolicyDebugInfo(ap.IfaceName(), ipFamily, ap.HookName())
	return nil
}

func FindJumpMap(progID int, ifaceName string) (mapFD maps.FD, err error) {
	logCtx := logrus.WithField("progID", progID).WithField("iface", ifaceName)
	logCtx.Debugf("Looking up jump map")
	bpftool := exec.Command("bpftool", "prog", "show", "id",
		fmt.Sprintf("%d", progID), "--json")
	output, err := bpftool.Output()
	if err != nil {
		// We can hit this case if the interface was deleted underneath us; check that it's still there.
		if _, err := os.Stat(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s", ifaceName)); os.IsNotExist(err) {
			return 0, tc.ErrDeviceNotFound
		}
		return 0, fmt.Errorf("failed to get map metadata: %w out=\n%v", err, string(output))
	}
	var prog struct {
		MapIDs []int `json:"map_ids"`
	}
	err = json.Unmarshal(output, &prog)
	if err != nil {
		return 0, fmt.Errorf("failed to parse bpftool output: %w", err)
	}

	for _, mapID := range prog.MapIDs {
		mapFD, err := maps.GetMapFDByID(mapID)
		if err != nil {
			return 0, fmt.Errorf("failed to get map FD from ID: %w", err)
		}
		mapInfo, err := maps.GetMapInfo(mapFD)
		if err != nil {
			err = mapFD.Close()
			if err != nil {
				logrus.WithError(err).Panic("Failed to close FD.")
			}
			return 0, fmt.Errorf("failed to get map info: %w", err)
		}
		if mapInfo.Type == unix.BPF_MAP_TYPE_PROG_ARRAY {
			logCtx.WithField("fd", mapFD).Debug("Found jump map")
			return mapFD, nil
		}
		err = mapFD.Close()
		if err != nil {
			logrus.WithError(err).Panic("Failed to close FD.")
		}
	}

	return 0, fmt.Errorf("failed to find jump map for iface=%s progID=%d", ifaceName, progID)
}

func (d *bpfEndpointManagerDataplane) getInterfaceIP(ifaceName string) (*net.IP, error) {
	var ipAddrs []net.IP
	if ip, ok := d.ifaceToIpMap[ifaceName]; ok {
		return &ip, nil
	}
	intf, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	addrs, err := intf.Addrs()
	if err != nil {
		return nil, err
	}
	logrus.Debugf("Addrs for dev %s : %v", ifaceName, addrs)
	for _, addr := range addrs {
		switch t := addr.(type) {
		case *net.IPNet:
			ipAddrs = append(ipAddrs, t.IP)
		}
	}
	sort.Slice(ipAddrs, func(i, j int) bool {
		return bytes.Compare(ipAddrs[i], ipAddrs[j]) < 0
	})
	if len(ipAddrs) > 0 {
		return &ipAddrs[0], nil
	}
	return nil, errors.New("interface ip address not found")
}

func (m *bpfEndpointManager) onServiceUpdate(update *proto.ServiceUpdate) {
	if m.hostNetworkedNATMode == hostNetworkedNATDisabled {
		return
	}

	if m.hostNetworkedNATMode == hostNetworkedNATUDPOnly {
		hasUDP := false

		for _, port := range update.Ports {
			if port.Protocol == "UDP" {
				hasUDP = true
				break
			}
		}

		if !hasUDP {
			return // skip services that do not have UDP ports
		}
	}

	logrus.WithFields(logrus.Fields{
		"Name":      update.Name,
		"Namespace": update.Namespace,
	}).Info("Service Update")

	ipstr := make([]string, 0, 2)
	if len(update.ClusterIps) > 0 {
		ipstr = append(ipstr, update.ClusterIps...)
	}
	if update.LoadbalancerIp != "" {
		ipstr = append(ipstr, update.LoadbalancerIp)
	}

	key := serviceKey{name: update.Name, namespace: update.Namespace}

	ips := make([]ip.CIDR, 0, len(ipstr))
	for _, i := range ipstr {
		if i == k8sv1.ClusterIPNone {
			// Headless services have an explicit "None" value for ClusterIPs.
			continue
		}
		cidr, err := ip.ParseCIDROrIP(i)
		if err != nil {
			logrus.WithFields(logrus.Fields{"service": key, "ip": i}).Warn("Not a valid CIDR.")
		} else {
			_, v := m.natExcludedCIDRs.LPM(cidr)
			if v != nil {
				continue
			}
			if m.v6 != nil {
				if _, ok := cidr.(ip.V6CIDR); ok {
					ips = append(ips, cidr)
				}
			}
			if m.v4 != nil {
				if _, ok := cidr.(ip.V4CIDR); ok {
					ips = append(ips, cidr)
				}
			}
		}
	}

	// Check which IPs have been removed (no-op if we haven't seen it yet)
	for _, old := range m.services[key] {
		exists := slices.Contains(ips, old)
		if !exists {
			m.dp.delRoute(old)
		}
	}

	m.services[key] = ips
	m.dirtyServices.Add(key)
}

func (m *bpfEndpointManager) onServiceRemove(update *proto.ServiceRemove) {
	if m.hostNetworkedNATMode == hostNetworkedNATDisabled {
		return
	}

	logrus.WithFields(logrus.Fields{
		"Name":      update.Name,
		"Namespace": update.Namespace,
	}).Info("Service Remove")

	key := serviceKey{name: update.Name, namespace: update.Namespace}

	for _, svcIP := range m.services[key] {
		m.dp.delRoute(svcIP)
	}

	delete(m.services, key)
}

var (
	bpfnatGW       = net.ParseIP("169.254.1.1")
	bpfnatGWIP     = ip.FromNetIP(bpfnatGW)
	bpfnatGWCIDR   = ip.CIDRFromAddrAndPrefix(bpfnatGWIP, 32)
	bpfnatGWv6     = net.ParseIP("2001:db8::1")
	bpfnatGWIPv6   = ip.FromNetIP(bpfnatGWv6)
	bpfnatGWCIDRv6 = ip.CIDRFromAddrAndPrefix(bpfnatGWIPv6, 128)
)

func (m *bpfEndpointManager) setRoute(cidr ip.CIDR) {
	target := routetable.Target{
		Type: routetable.TargetTypeGlobalUnicast,
		RouteKey: routetable.RouteKey{
			CIDR: cidr,
		},
	}

	if cidr.Version() == 6 {
		if m.v6 != nil && m.v6.lastSeenHostIP != nil {
			target.GW = bpfnatGWIPv6
			target.Src = ip.FromNetIP(m.v6.lastSeenHostIP)
			m.routeTableV6.RouteUpdate(dataplanedefs.BPFInDev, target)
		}
	} else if m.v4 != nil && m.v4.lastSeenHostIP != nil {
		target.GW = bpfnatGWIP
		target.Src = ip.FromNetIP(m.v4.lastSeenHostIP)
		m.routeTableV4.RouteUpdate(dataplanedefs.BPFInDev, target)
	}

	logrus.WithFields(logrus.Fields{
		"cidr": cidr,
	}).Debug("setRoute")
}

func (m *bpfEndpointManager) delRoute(cidr ip.CIDR) {
	if m.v6 != nil && cidr.Version() == 6 {
		m.routeTableV6.RouteRemove(dataplanedefs.BPFInDev, routetable.RouteKey{CIDR: cidr})
	}
	if m.v4 != nil && cidr.Version() == 4 {
		m.routeTableV4.RouteRemove(dataplanedefs.BPFInDev, routetable.RouteKey{CIDR: cidr})
	}
	logrus.WithFields(logrus.Fields{
		"cidr": cidr,
	}).Debug("delRoute")
}

func (m *bpfEndpointManager) updatePolicyCacheProfile(id types.ProfileID, inboundRules, outboundRules []*proto.Rule) {
	m.updateCache(id, id.Name, "Profile", inboundRules, outboundRules)
}

// updatePolicyCache modifies entries in the cache, adding new entries and marking old entries dirty.
func (m *bpfEndpointManager) updatePolicyCache(id types.PolicyID, inboundRules, outboundRules []*proto.Rule) {
	// Build a unique string name for the policy
	name := id.String()
	m.updateCache(id, name, "Policy", inboundRules, outboundRules)
}

func (m *bpfEndpointManager) updateCache(id types.IDMaker, name, owner string, inboundRules, outboundRules []*proto.Rule) {
	ruleIds := set.New[polprog.RuleMatchID]()
	if val, ok := m.polNameToMatchIDs[id.ID()]; ok {
		// If the policy name exists, it means the policy is updated. There are cases where both inbound,
		// outbound rules are updated or any one.
		// Mark all the entries as dirty.
		m.dirtyRules.AddSet(val)
	}
	// Now iterate through all the rules and if the ruleIds are already in the cache, it means the rule has not
	// changed as part of the update. Remove the dirty flag and add this entry back as non-dirty.
	for idx, rule := range inboundRules {
		ruleIds.Add(m.addRuleInfo(id, rule, idx, owner, PolDirnIngress, name))
	}
	for idx, rule := range outboundRules {
		ruleIds.Add(m.addRuleInfo(id, rule, idx, owner, PolDirnEgress, name))
	}
	m.polNameToMatchIDs[id.ID()] = ruleIds
}

func (m *bpfEndpointManager) addRuleInfo(id types.IDMaker, rule *proto.Rule, idx int, owner string, direction PolDirection, polName string) polprog.RuleMatchID {
	ruleOwner := rules.RuleOwnerTypePolicy
	if owner == "Profile" {
		ruleOwner = rules.RuleOwnerTypeProfile
	}
	matchID := m.dp.ruleMatchID(direction.RuleDir(), rule.Action, ruleOwner, idx, id)
	m.dirtyRules.Discard(matchID)

	return matchID
}

func (m *bpfEndpointManager) ruleMatchID(
	dir rules.RuleDir,
	action string,
	owner rules.RuleOwnerType,
	idx int,
	id types.IDMaker,
) polprog.RuleMatchID {
	var a rules.RuleAction
	switch action {
	case "", "allow":
		a = rules.RuleActionAllow
	case "next-tier", "pass":
		a = rules.RuleActionPass
	case "deny":
		a = rules.RuleActionDeny
	case "log":
		// If we get it here, we dont know what to do about that, 0 means
		// invalid, but does not break anything.
		return 0
	default:
		logrus.WithField("action", action).Panic("Unknown rule action")
	}

	return m.ruleMatchIDFromNFLOGPrefix(rules.CalculateNFLOGPrefixStr(a, owner, dir, idx, id))
}

func (m *bpfEndpointManager) getIfaceLink(name string) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, err
	}
	return link, nil
}

func (m *bpfEndpointManager) getIfaceLinkByIndex(index int) (netlink.Link, error) {
	return netlink.LinkByIndex(index)
}

func (m *bpfEndpointManager) netkitPinned(name string) bool {
	return netkitPinned(name)
}

func (m *bpfEndpointManager) getNumEPs() int {
	return len(m.nameToIface)
}

func (m *bpfEndpointManager) getIfaceTypeFromLink(link netlink.Link) IfaceType {
	attrs := link.Attrs()
	if attrs.Slave != nil && attrs.Slave.SlaveType() == "bond" {
		return IfaceTypeBondSlave
	}

	if attrs.MasterIndex != 0 {
		if master, err := m.dp.getIfaceLinkByIndex(attrs.MasterIndex); err == nil && master.Type() == "bridge" {
			return IfaceTypeBridgeSlave
		}
	}

	switch link.Type() {
	case "netkit":
		return IfaceTypeNetkit
	case "ipip":
		return IfaceTypeIPIP
	case "wireguard":
		return IfaceTypeWireguard
	case "vxlan":
		return IfaceTypeVXLAN
	case "bond":
		return IfaceTypeBond
	case "bridge":
		return IfaceTypeBridge
	case "tuntap":
		if link.(*netlink.Tuntap).Mode == netlink.TUNTAP_MODE_TUN {
			return IfaceTypeL3
		}
	default:
		// Loopback device.
		if attrs.Flags&net.FlagLoopback > 0 {
			return IfaceTypeData
		}

		ifa, err := net.InterfaceByName(attrs.Name)
		if err == nil {
			addrs, err := ifa.Addrs()
			if err == nil {
				if len(attrs.HardwareAddr) == 0 && len(addrs) > 0 {
					return IfaceTypeL3
				}
			}
		}
		if m.isL3Iface(attrs.Name) {
			return IfaceTypeL3
		}
	}
	return IfaceTypeData
}

func (m *bpfEndpointManager) updateAllowSourceSets(wlID types.WorkloadEndpointID, wl *proto.WorkloadEndpoint) {
	var oldPrefixes set.Set[string]
	oldPrefixes, exists := m.getAllowedSourcesPerWorkload(wlID)
	if !exists {
		logrus.WithField("wep", wl).Debug("no existing annotations found for this workload")
		oldPrefixes = set.New[string]()
	}

	for _, newPrefix := range wl.AllowSpoofedSourcePrefixes {
		if !oldPrefixes.Contains(newPrefix) {
			// add new annotation to bookkeeping map AND eBPF map
			m.addAllowSourcePrefix(wlID, wl, newPrefix)
		}
	}

	for existingPrefix := range oldPrefixes.All() {
		if !slices.Contains(wl.AllowSpoofedSourcePrefixes, existingPrefix) {
			// remove stale annotations from bookkeeping map AND eBPF map
			m.removeAllowSourceSets(wlID, wl, existingPrefix)
		}
	}
}

func (m *bpfEndpointManager) addAllowSourcePrefix(wlID types.WorkloadEndpointID, wl *proto.WorkloadEndpoint, prefix string) {
	bpfInterface, exists := m.nameToIface[wl.Name]
	if !exists {
		logrus.WithField("iface", wl.Name).Warn("Interface for workload endpoint not found, cannot add allowed source CIDRs")
		return
	}

	ifindex := bpfInterface.info.ifIndex
	if ifindex <= 0 {
		return // if not an actual interface, don't add it to the map
	}

	mapAddError := m.changeAllowedSource(prefix, ifindex, true)
	if mapAddError != nil {
		logrus.WithField("wep", wlID).WithField("cidr", prefix).WithError(mapAddError).Error("Failed to add allowed source CIDR")
		return
	}
	m.setAllowedSourcesPerWorkload(wlID, prefix)
	logrus.WithField("wep", wlID).WithField("cidr", prefix).Debug("Successfully added allowed source CIDR")
}

func (m *bpfEndpointManager) cleanAllowSourceSetPerWorkload(wlID types.WorkloadEndpointID, wl *proto.WorkloadEndpoint) {
	wlPrefixes, exists := m.getAllowedSourcesPerWorkload(wlID)
	if !exists {
		return
	}
	for wlPrefix := range wlPrefixes.All() {
		m.removeAllowSourceSets(wlID, wl, wlPrefix)
	}
}

func (m *bpfEndpointManager) removeAllowSourceSets(wlID types.WorkloadEndpointID, wl *proto.WorkloadEndpoint, prefix string) {
	bpfInterface, exists := m.nameToIface[wl.Name]
	if !exists {
		logrus.WithField("wep", wlID).WithField("iface", wl.Name).Warn("Interface for workload endpoint not found, cannot remove allowed source CIDRs")
		return
	}

	ifindex := bpfInterface.info.ifIndex
	if ifindex <= 0 {
		return // if not an actual interface, don't add it to the map
	}

	mapDelError := m.changeAllowedSource(prefix, ifindex, false)
	if mapDelError != nil {
		logrus.WithField("wep", wlID).WithField("cidr", prefix).WithError(mapDelError).Warn("Failed to remove allowed source CIDR")
		return
	}
	m.discardFromAllowedSourcesPerWorkload(wlID, prefix)
	logrus.WithField("wep", wlID).WithField("cidr", prefix).Debug("Successfully removed allowed source CIDR")
}

func (m *bpfEndpointManager) changeAllowedSource(prefix string, ifindex int, isAdd bool) error {
	var managerDataplane *bpfEndpointManagerDataplane
	var entry allowsources.AllowSourcesEntryInterface
	var err error

	cidr, err := ip.CIDRFromString(prefix)
	if err != nil {
		return err
	}

	if cidr.Version() == 4 {
		if m.v4 == nil {
			return fmt.Errorf("ipv4 dataplane not initialized")
		}
		entry = allowsources.NewKey(cidr, ifindex)
		managerDataplane = m.v4
	} else if cidr.Version() == 6 {
		if m.v6 == nil {
			return fmt.Errorf("ipv6 dataplane not initialized")
		}
		entry = allowsources.NewKeyV6(cidr, ifindex)
		managerDataplane = m.v6
	}

	if isAdd {
		err = managerDataplane.AllowSourcesMap.Update(entry.AsBytes(), allowsources.DummyValue)
	} else {
		err = managerDataplane.AllowSourcesMap.Delete(entry.AsBytes())
	}
	return err
}

func (m *bpfEndpointManager) getAllowedSourcesPerWorkload(wlID types.WorkloadEndpointID) (set.Set[string], bool) {
	if m.ipv6Enabled && m.v4 != nil {
		// dual-stack
		allAllowedSources := set.New[string]()
		v4Sources, v4Exists := m.v4.allowedSourcesPerWorkload[wlID]
		v6Sources, v6Exists := m.v6.allowedSourcesPerWorkload[wlID]

		if v4Exists {
			allAllowedSources.AddSet(v4Sources)
		}

		if v6Exists {
			allAllowedSources.AddSet(v6Sources)
		}
		return allAllowedSources, (v4Exists || v6Exists)
	} else if m.ipv6Enabled {
		// only ipv6
		v6Sources, exists := m.v6.allowedSourcesPerWorkload[wlID]
		return v6Sources, exists
	} else {
		// only ipv4
		v4Sources, exists := m.v4.allowedSourcesPerWorkload[wlID]
		return v4Sources, exists
	}
}

func (m *bpfEndpointManager) setAllowedSourcesPerWorkload(wlID types.WorkloadEndpointID, prefix string) {
	cidr, err := ip.CIDRFromString(prefix)
	if err != nil {
		logrus.WithField("wep", wlID).WithField("cidr", prefix).WithError(err).Warn("Failed to parse CIDR")
		return
	}

	if m.ipv6Enabled && m.v4 != nil {
		// dual-stack
		if cidr.Version() == 4 {
			_, exists := m.v4.allowedSourcesPerWorkload[wlID]
			if !exists {
				m.v4.allowedSourcesPerWorkload[wlID] = set.New[string]()
			}
			m.v4.allowedSourcesPerWorkload[wlID].Add(prefix)
		} else if cidr.Version() == 6 {
			_, exists := m.v6.allowedSourcesPerWorkload[wlID]
			if !exists {
				m.v6.allowedSourcesPerWorkload[wlID] = set.New[string]()
			}
			m.v6.allowedSourcesPerWorkload[wlID].Add(prefix)
		}
	} else if m.ipv6Enabled {
		// only ipv6
		_, exists := m.v6.allowedSourcesPerWorkload[wlID]
		if !exists {
			m.v6.allowedSourcesPerWorkload[wlID] = set.New[string]()
		}
		m.v6.allowedSourcesPerWorkload[wlID].Add(prefix)
	} else {
		// only ipv4
		_, exists := m.v4.allowedSourcesPerWorkload[wlID]
		if !exists {
			m.v4.allowedSourcesPerWorkload[wlID] = set.New[string]()
		}
		m.v4.allowedSourcesPerWorkload[wlID].Add(prefix)
	}
}

func (m *bpfEndpointManager) discardFromAllowedSourcesPerWorkload(wlID types.WorkloadEndpointID, prefix string) {
	cidr, err := ip.CIDRFromString(prefix)
	if err != nil {
		logrus.WithField("wep", wlID).WithField("cidr", prefix).WithError(err).Warn("Failed to parse CIDR")
		return
	}

	if m.ipv6Enabled && m.v4 != nil {
		// dual-stack
		if cidr.Version() == 4 {
			m.v4.allowedSourcesPerWorkload[wlID].Discard(prefix)
		} else if cidr.Version() == 6 {
			m.v6.allowedSourcesPerWorkload[wlID].Discard(prefix)
		}
	} else if m.ipv6Enabled {
		// only ipv6
		m.v6.allowedSourcesPerWorkload[wlID].Discard(prefix)
	} else {
		// only ipv4
		m.v4.allowedSourcesPerWorkload[wlID].Discard(prefix)
	}
}

func (trees bpfIfaceTrees) getPhyDevices(masterIfName string) []string {
	hostIf := trees.findIfaceByName(masterIfName)
	if hostIf == nil {
		logrus.Errorf("error finding interface %s", masterIfName)
		return []string{}
	}

	if len(hostIf.children) > 0 {
		return getLeafNodes(hostIf)
	}
	return []string{}
}

func (trees bpfIfaceTrees) addIfaceStandAlone(intf *bpfIfaceNode) {
	// Check if the interface already exists in the tree.
	val := trees.findIfaceByIndex(intf.index)
	if val != nil {
		// If the interface had a master and now it has an update
		// as a standalone interface, it means the interface is moving
		// away, e.g. out of bond. Delete the interface, and add the interface
		// as a standalone one.
		if val.masterIndex != 0 {
			trees.deleteIface(intf.name)
		} else {
			// We might have created this interface.
			// Hence just update the name of the interface, without overwriting the
			// child information. Since we add the parent interface to the tree when
			// adding the child to the tree, its important that we don't overwrite the
			// child information.
			val.name = intf.name
			return
		}
	}
	trees[intf.index] = intf
}

// addIfaceWithMaster handles adding slave interface to the tree.
func (trees bpfIfaceTrees) addIfaceWithMaster(intf *bpfIfaceNode, masterIndex int) {
	masterIface := trees.findIfaceByIndex(masterIndex)

	// Already a child of this master: nothing to move.
	if masterIface != nil {
		if _, ok := masterIface.children[intf.index]; ok {
			return
		}
	}

	// Reuse the node already in the tree so its subtree comes along; detach it
	// from wherever it currently sits.
	node := intf
	if val := trees.findIfaceByIndex(intf.index); val != nil {
		if val.parentIface != nil {
			delete(val.parentIface.children, val.index) // unlink from old parent
		} else {
			delete(trees, val.index) // was a root: drop only the root entry
		}
		val.name = intf.name
		val.masterIndex = masterIndex
		node = val // val still holds the bond0 -> eth0 subtree
	}

	// Master not seen yet: add it as a placeholder root that its own update
	// later fills in (name) without clobbering these children.
	if masterIface == nil {
		masterIface = &bpfIfaceNode{index: masterIndex, children: make(map[int]*bpfIfaceNode)}
		trees[masterIndex] = masterIface
	}

	node.parentIface = masterIface
	masterIface.children[node.index] = node
}

func (trees bpfIfaceTrees) addIfaceWithChild(intf *bpfIfaceNode, childIdx int) {
	// Resolve/detach the child (bond0) first, while the forest is still intact —
	// detaching self below would hide it from the lookup. It ends up a child of
	// self (not a root), so it must be unlinked from wherever it currently sits:
	// an old parent's children, or the root map.
	child := trees.findIfaceByIndex(childIdx)
	if child != nil {
		if child.parentIface != nil {
			delete(child.parentIface.children, child.index)
		} else {
			delete(trees, child.index)
		}
	} else {
		child = &bpfIfaceNode{index: childIdx, children: make(map[int]*bpfIfaceNode)}
	}

	// Reuse self (bond0.100) if it already exists — e.g. it was a bridge member
	// and just had its master unset, so its node is still under br0. Reusing
	// keeps its subtree and leaves no stale duplicate. Only unlink it here if it
	// is currently a child; if it is a root, the final rooting re-writes the
	// same entry, so no delete is needed.
	node := intf
	if val := trees.findIfaceByIndex(intf.index); val != nil {
		if val.parentIface != nil {
			delete(val.parentIface.children, val.index)
		}
		val.name = intf.name
		val.masterIndex = intf.masterIndex
		node = val
	}
	node.parentIface = nil

	// Hang the child (bond0) under self (bond0.100); a VLAN tops its own stack.
	child.parentIface = node
	node.children[child.index] = child
	trees[node.index] = node
}

// addHostIface adds host interface to hostIfaceTrees tree.
func (trees bpfIfaceTrees) addIface(link netlink.Link) {
	attrs := link.Attrs()
	intf := &bpfIfaceNode{
		name:        attrs.Name,
		index:       attrs.Index,
		masterIndex: attrs.MasterIndex,
		children:    make(map[int]*bpfIfaceNode),
	}

	// Veth and netkit devices use ParentIndex to reference their peer, not a
	// real parent in a device hierarchy (bond/bridge). Ignore ParentIndex
	// for these types, but still respect MasterIndex — a veth can be
	// genuinely enslaved to a bond or bridge.
	isVethLike := false
	switch link.Type() {
	case "veth", "netkit":
		isVethLike = true
	}

	if attrs.MasterIndex != 0 {
		// A device can be both a VLAN sub-device (ParentIndex — its lower
		// device) and enslaved (MasterIndex — a bridge/bond). Wire the
		// lower-device subtree first so self becomes a root carrying it, then
		// move that whole stack under the master; addIfaceWithMaster reuses the
		// node, so the subtree travels with it. Without this, a VLAN that first
		// appears already bridged (e.g. its update arrives last) loses its stack.
		if attrs.ParentIndex != 0 && !isVethLike {
			trees.addIfaceWithChild(intf, attrs.ParentIndex)
		}
		trees.addIfaceWithMaster(intf, attrs.MasterIndex)
	} else if attrs.ParentIndex != 0 && !isVethLike {
		trees.addIfaceWithChild(intf, attrs.ParentIndex)
	} else {
		trees.addIfaceStandAlone(intf)
	}
}

func (trees bpfIfaceTrees) deleteIface(name string) {
	node := trees.findIfaceByName(name)
	if node == nil {
		return
	}

	// Unlink the node from wherever it sits: its parent's children map (a child
	// or middle node) or the top-level root map. A middle node must NOT delete
	// its parent — the parent (e.g. a bridge) still exists.
	if node.parentIface != nil {
		delete(node.parentIface.children, node.index)
	} else {
		delete(trees, node.index)
	}

	// Promote each child to the root of its own surviving tree.
	for _, child := range node.children {
		child.parentIface = nil
		trees[child.index] = child
	}
}

// findIfaceByIndex returns the bpfIfaceNode if present matching the index.
func (trees bpfIfaceTrees) findIfaceByIndex(index int) *bpfIfaceNode {
	for _, tree := range trees {
		if node := tree.findIfaceByIndex(index); node != nil {
			return node
		}
	}
	return nil
}

// findIfaceByName returns the bpfIfaceNode if present matching the name.
func (trees bpfIfaceTrees) findIfaceByName(name string) *bpfIfaceNode {
	for _, tree := range trees {
		if node := tree.findIfaceByName(name); node != nil {
			return node
		}
	}
	return nil
}

func (n *bpfIfaceNode) findIfaceByIndex(index int) *bpfIfaceNode {
	if n.index == index {
		return n
	}
	for _, child := range n.children {
		if child.index == index {
			return child
		}
		if node := child.findIfaceByIndex(index); node != nil {
			return node
		}
	}
	return nil
}

func (n *bpfIfaceNode) findIfaceByName(name string) *bpfIfaceNode {
	if n.name == name {
		return n
	}
	for _, child := range n.children {
		if child.name == name {
			return child
		}
		if node := child.findIfaceByName(name); node != nil {
			return node
		}
	}
	return nil
}

func (n *bpfIfaceNode) getIfacesInTree() []string {
	nodes := []string{n.name}
	for _, child := range n.children {
		nodes = append(nodes, child.getIfacesInTree()...)
	}
	return nodes
}

func getRootInterface(hostIf *bpfIfaceNode) *bpfIfaceNode {
	temp := hostIf
	for {
		if temp.parentIface == nil {
			return temp
		}
		temp = temp.parentIface
	}
}

// getAllIfacesInTree returns all the interface names in the tree as a slice.
func (m *bpfEndpointManager) getAllIfacesInTree(name string) set.Set[string] {
	allIfaces := set.New[string]()
	hostIf := m.hostIfaceTrees.findIfaceByName(name)
	if hostIf == nil {
		return allIfaces
	}
	root := getRootInterface(hostIf)
	if root == nil {
		return allIfaces
	}
	allIfaces.AddAll(root.getIfacesInTree())
	return allIfaces
}

// isLeafIface returns if the interface does not have a valid child.
// This can be as simple as return len(hostIf.children) == 0.
// However, the main interfaces may have a parent in a different namespace, like a veth,
// and we are not going to see and update from that parent.
func isLeafIface(hostIf *bpfIfaceNode) bool {
	for _, child := range hostIf.children {
		if child.name != "" {
			return false
		}
	}
	return true
}

// isRootIface returns if the interface is root or not.
func isRootIface(hostIf *bpfIfaceNode) bool {
	return hostIf.parentIface == nil
}

// getLeafNodes returns the list of leaf nodes, given
// any node in the tree.
func getLeafNodes(intf *bpfIfaceNode) []string {
	leaves := []string{}
	if intf == nil {
		return leaves
	}

	if len(intf.children) == 0 {
		leaves = append(leaves, intf.name)
	}
	for _, child := range intf.children {
		leaves = append(leaves, getLeafNodes(child)...)
	}
	return leaves
}

func newJumpMapAlloc(name string, entryPoints int) *jumpMapAlloc {
	a := &jumpMapAlloc{
		name:      name,
		logCtx:    logrus.WithField("jumpMapAllocName", name),
		max:       entryPoints,
		free:      set.New[int](),
		freeStack: make([]int, entryPoints),
		inUse:     map[int]string{},
	}
	for i := range entryPoints {
		a.free.Add(i)
		a.freeStack[entryPoints-1-i] = i
	}
	return a
}

type jumpMapAlloc struct {
	name   string
	logCtx *logrus.Entry

	lock      sync.Mutex
	max       int
	free      set.Set[int]
	freeStack []int
	inUse     map[int]string
}

func (pa *jumpMapAlloc) Get(owner string) (int, error) {
	pa.lock.Lock()
	defer pa.lock.Unlock()

	if len(pa.freeStack) == 0 {
		return -1, errors.New("jumpMapAlloc: ran out of policy map indexes")
	}
	idx := pa.freeStack[len(pa.freeStack)-1]
	pa.freeStack = pa.freeStack[:len(pa.freeStack)-1]
	pa.free.Discard(idx)
	pa.inUse[idx] = owner

	pa.logCtx.WithFields(logrus.Fields{"owner": owner, "index": idx}).Debug("Allocated jump map index")
	pa.checkFreeLockHeld(idx)
	return idx, nil
}

// Assign explicitly assigns ownership of a specific free index to the given
// owner.  Used at start-of-day to re-establish existing ownerships.
func (pa *jumpMapAlloc) Assign(idx int, owner string) error {
	if idx < 0 || idx >= pa.max {
		return fmt.Errorf("index %d out of jump map range", idx)
	}

	pa.lock.Lock()
	defer pa.lock.Unlock()

	if recordedOwner, ok := pa.inUse[idx]; ok {
		err := fmt.Errorf("jumpMapAlloc: trying to set owner of %d to %q but it is owned by %q", idx, owner, recordedOwner)
		return err
	}

	pa.free.Discard(idx)
	pa.inUse[idx] = owner
	// Iterate backwards because it's most likely that the previously-used
	// item came from the lower indexes (which start life at the end of
	// the stack slice).
	for i := len(pa.freeStack) - 1; i >= 0; i-- {
		if pa.freeStack[i] == idx {
			pa.freeStack[i] = pa.freeStack[len(pa.freeStack)-1]
			pa.freeStack = pa.freeStack[:len(pa.freeStack)-1]
			break
		}
	}
	pa.checkFreeLockHeld(idx)
	return nil
}

// Put puts an index into the free pool.  The recorded owner must match the
// given owner.
func (pa *jumpMapAlloc) Put(idx int, owner string) error {
	if idx < 0 || idx >= pa.max {
		return nil // ignore, especially if an index is -1 aka unused
	}

	pa.lock.Lock()
	defer pa.lock.Unlock()

	if recordedOwner, ok := pa.inUse[idx]; !ok || recordedOwner != owner {
		err := fmt.Errorf("jumpMapAlloc: %q trying to free index %d but it is owned by %q", owner, idx, recordedOwner)
		return err
	}
	pa.logCtx.WithFields(logrus.Fields{"owner": owner, "index": idx}).Debug("Released policy map index")
	delete(pa.inUse, idx)
	pa.free.Add(idx)
	pa.freeStack = append(pa.freeStack, idx)
	pa.checkFreeLockHeld(idx)
	return nil
}

func (pa *jumpMapAlloc) checkFreeLockHeld(idx int) {
	if len(pa.freeStack) != pa.free.Len() {
		pa.logCtx.WithFields(logrus.Fields{
			"assigning": idx,
			"set":       pa.free,
			"stack":     pa.freeStack,
		}).Panic("Free set and free stack got out of sync")
	}
}

// qosFamilies returns the IP families for which we program QoS map entries,
// matching the set of enabled BPF dataplane programs. v4 is always present;
// v6 is added when BPF IPv6 is enabled. The cali_qos map key carries the
// family so v4 and v6 traffic count against independent connlimit (and
// packet-rate) budgets, mirroring iptables/nftables per-family rules.
func (m *bpfEndpointManager) qosFamilies() []uint16 {
	if m.ipv6Enabled {
		return []uint16{qos.IPFamilyV4, qos.IPFamilyV6}
	}
	return []uint16{qos.IPFamilyV4}
}

// GetConnLimitedPodInfo returns a snapshot of pod IPs to their connection
// limit info. Safe to call from any goroutine — takes a brief read lock and
// returns a shallow copy so callers can iterate without holding the lock.
func (m *bpfEndpointManager) GetConnLimitedPodInfo() map[string]bpfconntrack.ConnLimitPodInfo {
	m.connLimitPodInfoMu.RLock()
	defer m.connLimitPodInfoMu.RUnlock()
	if len(m.connLimitPodInfo) == 0 {
		return nil
	}
	out := make(map[string]bpfconntrack.ConnLimitPodInfo, len(m.connLimitPodInfo))
	for k, v := range m.connLimitPodInfo {
		out[k] = v
	}
	return out
}

// updateConnLimitForWEP refreshes the connLimitPodInfo entries for the given
// workload endpoint. Called from the dataplane goroutine after a WEP update
// or after the workload's interface ifindex transitions. Removing the WEP's
// existing entries first handles IP changes, limit changes, and the
// "shouldn't be in the map any more" case (e.g., limit removed, iface went
// down) in one path.
func (m *bpfEndpointManager) updateConnLimitForWEP(
	wlID types.WorkloadEndpointID,
	wep *proto.WorkloadEndpoint,
	ifIndex uint32,
) {
	m.connLimitPodInfoMu.Lock()
	defer m.connLimitPodInfoMu.Unlock()

	for _, key := range m.connLimitWLToIPs[wlID] {
		delete(m.connLimitPodInfo, key)
	}
	delete(m.connLimitWLToIPs, wlID)

	if wep == nil || wep.QosControls == nil {
		return
	}
	hasIngress := wep.QosControls.IngressMaxConnections > 0
	hasEgress := wep.QosControls.EgressMaxConnections > 0
	if !hasIngress && !hasEgress {
		return
	}
	if ifIndex == 0 {
		// Defer: the next onInterfaceUpdate that delivers a non-zero
		// ifindex for this WEP's iface will reattempt the add.
		return
	}

	info := bpfconntrack.ConnLimitPodInfo{
		IfIndex:         ifIndex,
		HasIngressLimit: hasIngress,
		HasEgressLimit:  hasEgress,
	}
	var keys []string
	for _, ipNet := range wep.Ipv4Nets {
		ip, _, err := net.ParseCIDR(ipNet)
		if err != nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			k := string(ip4)
			m.connLimitPodInfo[k] = info
			keys = append(keys, k)
		}
	}
	for _, ipNet := range wep.Ipv6Nets {
		ip, _, err := net.ParseCIDR(ipNet)
		if err != nil {
			continue
		}
		if ip16 := ip.To16(); ip16 != nil {
			k := string(ip16)
			m.connLimitPodInfo[k] = info
			keys = append(keys, k)
		}
	}
	if len(keys) > 0 {
		m.connLimitWLToIPs[wlID] = keys
	}
}

// clearConnLimitForWEP removes every connLimitPodInfo entry that belongs to
// the given workload endpoint. Called from the dataplane goroutine when a
// WEP is removed.
func (m *bpfEndpointManager) clearConnLimitForWEP(wlID types.WorkloadEndpointID) {
	m.connLimitPodInfoMu.Lock()
	defer m.connLimitPodInfoMu.Unlock()
	for _, key := range m.connLimitWLToIPs[wlID] {
		delete(m.connLimitPodInfo, key)
	}
	delete(m.connLimitWLToIPs, wlID)
}
