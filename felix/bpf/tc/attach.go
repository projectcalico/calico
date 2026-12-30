// Copyright (c) 2020-2025 Tigera, Inc. All rights reserved.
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

package tc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"slices"
	"strings"
	"sync"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	log "github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/projectcalico/calico/felix/bpf"
	"github.com/projectcalico/calico/felix/bpf/bpfdefs"
	"github.com/projectcalico/calico/felix/bpf/hook"
	"github.com/projectcalico/calico/felix/bpf/libbpf"
	"github.com/projectcalico/calico/felix/bpf/maps"
	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
	bpfutils "github.com/projectcalico/calico/felix/bpf/utils"
	"github.com/projectcalico/calico/felix/dataplane/linux/qos"
)

type AttachPoint struct {
	bpf.AttachPoint

	LogFilter                     string
	LogFilterIdx                  int
	Type                          tcdefs.EndpointType
	ToOrFrom                      tcdefs.ToOrFromEp
	HookLayoutV4                  hook.Layout
	HookLayoutV6                  hook.Layout
	HostIPv4                      net.IP
	HostIPv6                      net.IP
	HostTunnelIPv4                net.IP
	HostTunnelIPv6                net.IP
	IntfIPv4                      net.IP
	IntfIPv6                      net.IP
	ToHostDrop                    bool
	DSR                           bool
	DSROptoutCIDRs                bool
	NPCrossSubnetEncap            bool
	SkipEgressRedirect            bool
	TunnelMTU                     uint16
	VXLANPort                     uint16
	VXLANSrcPortMin               uint16
	VXLANSrcPortMax               uint16
	WgPort                        uint16
	Wg6Port                       uint16
	ExtToServiceConnmark          uint32
	PSNATStart                    uint16
	PSNATEnd                      uint16
	RPFEnforceOption              uint8
	NATin                         uint32
	NATout                        uint32
	NATOutgoingExcludeHosts       bool
	UDPOnly                       bool
	RedirectPeer                  bool
	IfaceEncaps                   bool
	FlowLogsEnabled               bool
	OverlayTunnelID               uint32
	AttachType                    apiv3.BPFAttachOption
	IngressPacketRateConfigured   bool
	EgressPacketRateConfigured    bool
	IngressConnLimitConfigured    bool
	EgressConnLimitConfigured     bool
	WorkloadSrcSpoofingConfigured bool
	UDPGSOLinearize               bool
	DSCP                          int8
	IstioDSCP                     int8
	MaglevLUTSize                 uint32
	IPFragTimeout                 uint32
	ProgramsMap                   maps.Map
	MapPinOverrides               map[string]string // prog_array pin path overrides for netkit
	// Netkit is an internal signal set by Felix when it auto-detects a netkit
	// workload interface. It is intentionally separate from AttachType (which
	// holds the user-facing TC/TCX enum) to avoid conflating an internal
	// override with a validated API type.
	Netkit bool
}

// AttachOptionNetkit is the program-attach-type string used by the hook loader
// to select netkit-specific BPF object variants. It is not part of the public
// API — Felix sets Netkit=true on the AttachPoint when it detects a netkit
// device and derives this string from that flag.
const AttachOptionNetkit = "Netkit"

// preambleProgName is the preamble's program name as the kernel truncates it.
const preambleProgName = "cali_tc_preambl"

// IsNetkit reports whether this attach point targets a netkit device.
func (ap *AttachPoint) IsNetkit() bool {
	return ap.Netkit
}

var ErrDeviceNotFound = errors.New("device not found")
var ErrInterrupted = errors.New("dump interrupted")

func (ap *AttachPoint) Log() *log.Entry {
	return log.WithFields(log.Fields{
		"iface": ap.Iface,
		"type":  ap.Type,
		"hook":  ap.Hook,
	})
}

func (ap *AttachPoint) loadObject(file string, configurator bpf.ObjectConfigurator) (*libbpf.Obj, error) {
	obj, err := bpf.LoadObjectWithPinOverrides(file, ap.Configure(), configurator, ap.MapPinOverrides)
	if err != nil {
		return nil, fmt.Errorf("error loading %s: %w", file, err)
	}
	return obj, nil
}

// tryUpdateExistingLink attempts to update a previously-pinned BPF link.
// Returns needsReattach=true when the caller should create a fresh attachment
// (pin absent or link severed). Returns err!=nil on hard failures.
func (ap *AttachPoint) tryUpdateExistingLink(obj *libbpf.Obj, progPinPath string) (needsReattach bool, err error) {
	if _, err := os.Stat(progPinPath); err != nil {
		if os.IsNotExist(err) {
			// Pin does not exist; caller must attach anew.
			return true, nil
		}
		return false, fmt.Errorf("error stating link pin %s: %w", progPinPath, err)
	}
	link, err := libbpf.OpenLink(progPinPath)
	if err != nil {
		return false, fmt.Errorf("error opening link %s: %w", progPinPath, err)
	}
	defer link.Close()
	if err := link.Update(obj, "cali_tc_preamble"); err != nil {
		if errors.Is(err, unix.ENOLINK) {
			// The link was severed from the interface; remove the stale pin
			// and let the caller re-attach.
			ap.Log().Debug("Link severed from interface, re-attaching")
			os.Remove(progPinPath)
			return true, nil
		}
		return false, fmt.Errorf("error updating program %s: %w", progPinPath, err)
	}
	return false, nil
}

// attachLinkProgram loads, configures, and attaches the BPF preamble using
// libbpf-link-based attachment (TCX or netkit). The differences between the
// two are captured by the per-mode setAttachType / attach closures and the
// pin path.
func (ap *AttachPoint) attachLinkProgram(
	binaryToLoad, pinPath string,
	setAttachType func(*libbpf.Obj) error,
	attach func(*libbpf.Obj) (*libbpf.Link, error),
) error {
	obj, err := ap.loadObject(binaryToLoad, setAttachType)
	if err != nil {
		ap.Log().Warn("Failed to load program")
		return fmt.Errorf("object %w", err)
	}
	defer obj.Close()

	needsReattach, err := ap.tryUpdateExistingLink(obj, pinPath)
	if err != nil {
		return err
	}
	if !needsReattach {
		return nil
	}

	link, err := attach(obj)
	if err != nil {
		return err
	}
	defer link.Close()
	if err := link.Pin(pinPath); err != nil {
		return fmt.Errorf("error pinning link %s: %w", pinPath, err)
	}
	return nil
}

func (ap *AttachPoint) attachTCXProgram(binaryToLoad string) error {
	return ap.attachLinkProgram(
		binaryToLoad,
		ap.ProgPinPath(),
		func(obj *libbpf.Obj) error {
			attachType := libbpf.AttachTypeTcxEgress
			if ap.Hook == hook.Ingress {
				attachType = libbpf.AttachTypeTcxIngress
			}
			return obj.SetAttachType("cali_tc_preamble", attachType)
		},
		func(obj *libbpf.Obj) (*libbpf.Link, error) {
			return obj.AttachTCX("cali_tc_preamble", ap.Iface)
		},
	)
}

// AttachProgram attaches a BPF program from a file to the TC attach point
func (ap *AttachPoint) AttachProgram() error {
	logCxt := log.WithField("attachPoint", ap)
	// By now the attach type specific generic set of programs is loaded and we
	// only need to load and configure the preamble that will pass the
	// configuration further to the selected set of programs.

	preambleName := fmt.Sprintf("tc_preamble_%s", ap.Hook)
	if ap.NoTracePrintk {
		preambleName += "_notrace"
	}
	binaryToLoad := path.Join(bpfdefs.ObjectDir, preambleName+".o")
	if ap.IsNetkit() {
		err := ap.attachNetkitProgram(binaryToLoad)
		if err != nil {
			return fmt.Errorf("error attaching netkit program %s:%s: %w", ap.Iface, ap.Hook, err)
		}
		// Clean up legacy TC and TCX attachments from previous runs.
		_ = RemoveQdisc(ap.Iface)
		if _, err := os.Stat(ap.ProgPinPath()); err == nil {
			_ = ap.detachTcxProgram()
		}
		logCxt.Info("Program attached to netkit.")
		return nil
	}
	if ap.AttachType == apiv3.BPFAttachOptionTCX {
		err := ap.attachTCXProgram(binaryToLoad)
		if err != nil {
			return fmt.Errorf("error attaching tcx program %s:%s:%w", ap.Iface, ap.Hook, err)
		}
		// Remove the clsact qdisc so that it removes any existing tc programs from the previous runs.
		err = RemoveQdisc(ap.Iface)
		if err != nil {
			log.Errorf("error removing qdisc from %s:%s", ap.Iface, err)
		}
		// A netkit device driven by TC/TCX still runs whatever netkit program is
		// attached to it, so leaving one behind would mean two dataplanes on one
		// device, each with its own policy and conntrack state.
		ap.cleanUpNetkitAttach()
		logCxt.Info("Program attached to tcx.")
		return nil
	}

	/* XXX we should remember the tag of the program and skip the rest if the tag is
	 * still the same */
	progsAttached, err := ListAttachedPrograms(ap.Iface, ap.Hook.String(), true)
	if err != nil {
		return err
	}

	prio, handle := findFilterPriority(progsAttached)
	obj, err := ap.loadObject(binaryToLoad, nil)
	if err != nil {
		logCxt.Warn("Failed to load program")
		return fmt.Errorf("object %w", err)
	}
	defer obj.Close()

	err = obj.AttachClassifier("cali_tc_preamble", ap.Iface, ap.Hook == hook.Ingress, prio, handle)
	if err != nil {
		logCxt.Warnf("Failed to attach to TC section cali_tc_preamble")
		return err
	}
	logCxt.Info("Program attached to tc.")
	// Remove any tcx program.
	if _, err := os.Stat(ap.ProgPinPath()); err == nil {
		logCxt.Info("Removing any existing tcx program")
		err = ap.detachTcxProgram()
		if err != nil {
			logCxt.Warnf("error removing tcx program from %s", err)
		}
	}
	ap.cleanUpNetkitAttach()
	return nil
}

// cleanUpNetkitAttach removes a netkit attachment left over from an earlier run
// that used the netkit mechanism on this interface. It is a no-op on the vast
// majority of interfaces, which never had one.
func (ap *AttachPoint) cleanUpNetkitAttach() {
	if _, err := os.Stat(ap.NetkitProgPinPath()); err != nil {
		return
	}
	ap.Log().Info("Removing existing netkit program")
	if err := ap.detachNetkitProgram(); err != nil {
		ap.Log().Warnf("error removing netkit program: %s", err)
	}
}

func (ap *AttachPoint) ProgPinPath() string {
	return path.Join(bpfdefs.TcxPinDir, fmt.Sprintf("%s_%s", strings.ReplaceAll(ap.Iface, ".", ""), ap.Hook))
}

func (ap *AttachPoint) NetkitProgPinPath() string {
	return path.Join(bpfdefs.NetkitPinDir, fmt.Sprintf("%s_%s", strings.ReplaceAll(ap.Iface, ".", ""), ap.Hook))
}

func (ap *AttachPoint) attachNetkitProgram(binaryToLoad string) error {
	return ap.attachLinkProgram(
		binaryToLoad,
		ap.NetkitProgPinPath(),
		func(obj *libbpf.Obj) error {
			// Map TC hook direction to netkit attach type:
			// hook.Ingress (traffic from pod) -> BPF_NETKIT_PEER (peer transmits)
			// hook.Egress (traffic to pod) -> BPF_NETKIT_PRIMARY (primary transmits)
			attachType := libbpf.AttachTypeNetkitPrimary
			if ap.Hook == hook.Ingress {
				attachType = libbpf.AttachTypeNetkitPeer
			}
			return obj.SetAttachType("cali_tc_preamble", attachType)
		},
		func(obj *libbpf.Obj) (*libbpf.Link, error) {
			return obj.AttachNetkit("cali_tc_preamble", ap.Iface)
		},
	)
}

func (ap *AttachPoint) detachNetkitProgram() error {
	progPinPath := ap.NetkitProgPinPath()
	defer os.Remove(progPinPath)
	link, err := libbpf.OpenLink(progPinPath)
	if err != nil {
		return fmt.Errorf("error opening netkit link %s: %w", progPinPath, err)
	}
	defer link.Close()
	err = link.Detach()
	if err != nil {
		return fmt.Errorf("error detaching netkit link %s: %w", progPinPath, err)
	}
	return nil
}

func (ap *AttachPoint) detachTcxProgram() error {
	progPinPath := ap.ProgPinPath()
	defer os.Remove(progPinPath)
	link, err := libbpf.OpenLink(progPinPath)
	if err != nil {
		return fmt.Errorf("error opening link %s:%w", progPinPath, err)
	}
	defer link.Close()
	err = link.Detach()
	if err != nil {
		return fmt.Errorf("error detaching link %s:%w", progPinPath, err)
	}
	return nil
}

func (ap *AttachPoint) detachTcProgram() error {
	progsToClean, err := ListAttachedPrograms(ap.Iface, ap.Hook.String(), true)
	if err != nil {
		return err
	}
	return ap.detachPrograms(progsToClean)
}

func (ap *AttachPoint) DetachProgram() error {
	if _, err := os.Stat(ap.NetkitProgPinPath()); err == nil {
		if err := ap.detachNetkitProgram(); err != nil {
			log.Warnf("error detaching netkit program from %s hook %s : %s", ap.Iface, ap.Hook, err)
		}
	}
	if _, err := os.Stat(ap.ProgPinPath()); err == nil {
		if err := ap.detachTcxProgram(); err != nil {
			log.Warnf("error detaching tcx program from %s hook %s : %s", ap.Iface, ap.Hook, err)
		}
	}
	err := ap.detachTcProgram()
	if err != nil {
		log.Warnf("error detaching tc program from %s hook %s : %s", ap.Iface, ap.Hook, err)
	}
	return nil
}

func (ap *AttachPoint) detachPrograms(progsToClean []attachedProg) error {
	var progErrs []error
	for _, p := range progsToClean {
		log.WithField("prog", p).Debug("Cleaning up old calico program")
		attemptCleanup := func() error {
			if p.Filter == nil {
				return fmt.Errorf("calico program %+v: Filter is 'nil'", p)
			}
			err := netlink.FilterDel(*p.Filter)
			return err
		}
		err := attemptCleanup()
		if errors.Is(err, ErrInterrupted) {
			// This happens if the interface is deleted in the middle of deleting the filter.
			log.Debug("First cleanup hit 'Dump was interrupted', retrying (once).")
			err = attemptCleanup()
		}
		if errors.Is(err, ErrDeviceNotFound) {
			continue
		}
		if err != nil {
			log.WithError(err).WithField("prog", p).Warn("Failed to clean up old calico program.")
			progErrs = append(progErrs, err)
		}
	}

	if len(progErrs) != 0 {
		return fmt.Errorf("failed to clean up one or more old calico programs: %v", progErrs)
	}

	return nil
}

type attachedProg struct {
	Pref   int
	Handle uint32
	Filter *netlink.Filter
}

func ListAttachedTcxPrograms(iface, attachHook string) ([]string, error) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return nil, fmt.Errorf("error getting link for %s:%w", iface, err)
	}
	progId, _, progCnt, err := libbpf.ProgQueryTcx(link.Attrs().Index, attachHook == hook.Ingress.String())
	if err != nil {
		return nil, fmt.Errorf("error querying program for %s:%s:%w", iface, attachHook, err)
	}
	return progNames(progId, progCnt), nil
}

// PreambleAttached reports whether the preamble is attached to hook h,
// querying the mechanism AttachProgram uses.
func (ap *AttachPoint) PreambleAttached(h hook.Hook) (bool, error) {
	ingress := h == hook.Ingress
	query := libbpf.ProgQueryTcx
	switch {
	case ap.IsNetkit():
		query = libbpf.ProgQueryNetkit // Ingress is the peer side.
	case ap.AttachType != apiv3.BPFAttachOptionTCX:
		progs, err := ListAttachedPrograms(ap.Iface, h.String(), false)
		return len(progs) > 0, err
	}
	progId, _, progCnt, err := query(ap.IfIndex, ingress)
	if err != nil {
		return false, fmt.Errorf("error querying programs for %s:%s: %w", ap.Iface, h, err)
	}
	return slices.ContainsFunc(progNames(progId, progCnt), func(name string) bool {
		return strings.Contains(name, preambleProgName)
	}), nil
}

func progNames(progId [64]uint32, progCnt uint32) []string {
	progNames := []string{}
	for i := range progCnt {
		name, err := libbpf.ProgName(progId[i])
		if err != nil {
			continue
		}
		progNames = append(progNames, name)
	}
	return progNames
}

func ListAttachedPrograms(iface, hook string, includeLegacy bool) ([]attachedProg, error) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return nil, fmt.Errorf("failed to get host device %s: %w", iface, err)
	}
	var parent uint32
	switch hook {
	case "ingress":
		parent = netlink.HANDLE_MIN_INGRESS
	case "egress":
		parent = netlink.HANDLE_MIN_EGRESS
	default:
		return nil, fmt.Errorf("failed to parse hook '%s'", hook)
	}
	filters, err := netlink.FilterList(link, parent)
	if err != nil {
		return nil, fmt.Errorf("failed to list filters on dev %s: %w", iface, err)
	}
	var progsAttached []attachedProg
	for _, filter := range filters {
		bpfFilter, ok := filter.(*netlink.BpfFilter)
		if !ok {
			continue
		}
		if strings.Contains(bpfFilter.Name, preambleProgName) || (includeLegacy && strings.Contains(bpfFilter.Name, "calico")) {
			p := attachedProg{
				Pref:   int(bpfFilter.Attrs().Priority),
				Handle: bpfFilter.Attrs().Handle,
				Filter: &filter,
			}
			log.WithField("prog", p).Debug("Found old calico program")
			progsAttached = append(progsAttached, p)
		}
	}

	return progsAttached, nil
}

// ProgramName returns the name of the program associated with this AttachPoint
func (ap *AttachPoint) ProgramName() string {
	return tcdefs.SectionName(ap.Type, ap.ToOrFrom)
}

// EnsureQdisc makes sure that qdisc is attached to the given interface
func EnsureQdisc(ifaceName string) (bool, error) {
	hasQdisc, err := HasQdisc(ifaceName)
	if err != nil {
		return false, err
	}
	if hasQdisc {
		log.WithField("iface", ifaceName).Debug("Already have a clsact qdisc on this interface")
		return true, nil
	}

	// Clean up QoS config as it is currently not suppored by the BPF dataplane
	// and should be removed when transitioning from iptables or nftables to BPF.
	var errs []error
	err = qos.RemoveIngressQdisc(ifaceName)
	if err != nil {
		errs = append(errs, fmt.Errorf("error removing QoS ingress qdisc from interface %s: %w", ifaceName, err))
	}
	err = qos.RemoveEgressQdisc(ifaceName)
	if err != nil {
		errs = append(errs, fmt.Errorf("error removing QoS egress qdisc from interface %s: %w", ifaceName, err))
	}

	err = libbpf.CreateQDisc(ifaceName)
	if err != nil {
		errs = append(errs, fmt.Errorf("error creating qdisc on interface %s: %w", ifaceName, err))
	}

	return false, errors.Join(errs...)
}

func HasQdisc(ifaceName string) (bool, error) {
	link, err := netlink.LinkByName(ifaceName)
	if err != nil {
		return false, fmt.Errorf("failed to get link for interface '%s': %w", ifaceName, err)
	}

	qdiscs, err := netlink.QdiscList(link)
	if err != nil {
		return false, fmt.Errorf("failed to list qdiscs for interface '%s': %w", ifaceName, err)
	}

	for _, qdisc := range qdiscs {
		_, isClsact := qdisc.(*netlink.Clsact)
		if isClsact {
			return true, nil
		}
	}

	return false, nil
}

// RemoveQdisc makes sure that there is no qdisc attached to the given interface
func RemoveQdisc(ifaceName string) error {
	hasQdisc, err := HasQdisc(ifaceName)
	if err != nil {
		return err
	}
	if !hasQdisc {
		return nil
	}
	return libbpf.RemoveQDisc(ifaceName)
}

func findFilterPriority(progsToClean []attachedProg) (int, uint32) {
	prio := 0
	handle := uint32(0)
	for _, p := range progsToClean {
		if p.Pref > prio {
			prio = p.Pref
			handle = p.Handle
		}
	}
	return prio, handle
}

func (ap *AttachPoint) Config() string {
	return fmt.Sprintf("%+v", ap)
}

func (ap *AttachPoint) Configure() *libbpf.TcGlobalData {
	globalData := &libbpf.TcGlobalData{
		ExtToSvcMark:    ap.ExtToServiceConnmark,
		VxlanPort:       ap.VXLANPort,
		VxlanSrcPortMin: ap.VXLANSrcPortMin,
		VxlanSrcPortMax: ap.VXLANSrcPortMax,
		Tmtu:            ap.TunnelMTU,
		PSNatStart:      ap.PSNATStart,
		PSNatLen:        ap.PSNATEnd,
		WgPort:          ap.WgPort,
		Wg6Port:         ap.Wg6Port,
		NatIn:           ap.NATin,
		NatOut:          ap.NATout,
		LogFilterJmp:    uint32(ap.LogFilterIdx),
		DSCP:            ap.DSCP,
		IstioDSCP:       ap.IstioDSCP,
		MaglevLUTSize:   ap.MaglevLUTSize,
		IPFragTimeout:   ap.IPFragTimeout,
	}

	// Only set HostIfindex for netkit interfaces. For netkit, skb->ifindex
	// is the peer's ifindex which differs from the primary that maps are
	// keyed by. For TC/TCX, skb->ifindex already matches the host-side
	// interface, so we leave HostIfindex as 0 to use the skb->ifindex fallback.
	if ap.IsNetkit() {
		globalData.HostIfindex = uint32(ap.IfIndex)
	}

	if ap.Profiling == "Enabled" {
		globalData.Profiling = 1
	}

	copy(globalData.HostIPv4[0:4], ap.HostIPv4.To4())
	copy(globalData.HostIPv6[:], ap.HostIPv6.To16())

	copy(globalData.IntfIPv4[0:4], ap.IntfIPv4.To4())
	copy(globalData.IntfIPv6[:], ap.IntfIPv6.To16())

	if globalData.VxlanPort == 0 {
		globalData.VxlanPort = 4789
	}

	if ap.DSROptoutCIDRs {
		globalData.Flags |= libbpf.GlobalsNoDSRCidrs
	}

	if ap.NPCrossSubnetEncap {
		globalData.Flags |= libbpf.GlobalsNPCrossSubnetEncap
	}

	if ap.SkipEgressRedirect {
		globalData.Flags |= libbpf.GlobalsSkipEgressRedirect
	}

	if ap.IngressPacketRateConfigured {
		globalData.Flags |= libbpf.GlobalsIngressPacketRateConfigured
	}

	if ap.EgressPacketRateConfigured {
		globalData.Flags |= libbpf.GlobalsEgressPacketRateConfigured
	}

	if ap.IngressConnLimitConfigured {
		globalData.Flags |= libbpf.GlobalsIngressConnLimitConfigured
	}

	if ap.EgressConnLimitConfigured {
		globalData.Flags |= libbpf.GlobalsEgressConnLimitConfigured
	}

	switch ap.RPFEnforceOption {
	case tcdefs.RPFEnforceOptionStrict:
		globalData.Flags |= libbpf.GlobalsRPFOptionEnabled
		globalData.Flags |= libbpf.GlobalsRPFOptionStrict
	case tcdefs.RPFEnforceOptionLoose:
		globalData.Flags |= libbpf.GlobalsRPFOptionEnabled
	}

	if ap.UDPOnly {
		globalData.Flags |= libbpf.GlobalsLoUDPOnly
	}

	if ap.RedirectPeer {
		globalData.Flags |= libbpf.GlobalsRedirectPeer
	}

	if ap.IfaceEncaps {
		globalData.Flags |= libbpf.GlobalsIfaceEncaps
	}

	if ap.FlowLogsEnabled {
		globalData.Flags |= libbpf.GlobalsFlowLogsEnabled
	}

	if ap.NATOutgoingExcludeHosts {
		globalData.Flags |= libbpf.GlobalsNATOutgoingExcludeHosts
	}

	if ap.WorkloadSrcSpoofingConfigured {
		globalData.Flags |= libbpf.GlobalsWorkloadSrcSpoofingConfigured
	}

	if ap.UDPGSOLinearize {
		globalData.Flags |= libbpf.GlobalsUDPGSOLinearize
	}

	if ap.HostTunnelIPv4 != nil {
		copy(globalData.HostTunnelIPv4[0:4], ap.HostTunnelIPv4.To4())
	}
	if ap.HostTunnelIPv6 != nil {
		copy(globalData.HostTunnelIPv6[:], ap.HostTunnelIPv6.To16())
	}

	for i := range len(globalData.Jumps) {
		globalData.Jumps[i] = 0xffffffff   /* uint32(-1) */
		globalData.JumpsV6[i] = 0xffffffff /* uint32(-1) */
	}

	if ap.HookLayoutV4 != nil {
		log.WithField("HookLayout", ap.HookLayoutV4).Debugf("Configure")
		for p, i := range ap.HookLayoutV4 {
			globalData.Jumps[p] = uint32(i)
		}
		globalData.Jumps[tcdefs.ProgIndexPolicy] = uint32(ap.PolicyIdxV4)
	}

	if ap.HookLayoutV6 != nil {
		log.WithField("HookLayout", ap.HookLayoutV6).Debugf("Configure")
		for p, i := range ap.HookLayoutV6 {
			globalData.JumpsV6[p] = uint32(i)
		}
		globalData.JumpsV6[tcdefs.ProgIndexPolicy] = uint32(ap.PolicyIdxV6)
	}

	logIface := ap.Iface
	if ap.Type != tcdefs.EpTypeWorkload {
		if prefix := bpfutils.FVLogPrefix(); prefix != "" {
			logIface = prefix + logIface
		}
	}
	in := []byte("---------------")
	copy(in, logIface)
	globalData.IfaceName = string(in)

	globalData.OverlayTunnelID = ap.OverlayTunnelID

	return globalData
}

// ResolveAttachType maps a configured BPFAttachType onto the mechanism used for
// attach points that are not netkit-attached, and reports whether netkit
// attachment may be used at all. Netkit is not a mechanism that applies to every
// device, only to workload netkit devices, so it resolves to TCX for everything
// else; TCX in turn falls back to TC on kernels without it. Callers that only
// care about the mechanism can therefore treat the result as a two-valued enum.
func ResolveAttachType(attachType apiv3.BPFAttachOption) (mechanism apiv3.BPFAttachOption, netkitAllowed bool) {
	mechanism = attachType
	if mechanism == apiv3.BPFAttachOptionNetkit {
		netkitAllowed = true
		mechanism = apiv3.BPFAttachOptionTCX
	}
	if mechanism == apiv3.BPFAttachOptionTCX && !IsTcxSupported() {
		mechanism = apiv3.BPFAttachOptionTC
	}
	return mechanism, netkitAllowed
}

var IsTcxSupported = sync.OnceValue(func() bool {
	name := "testTcx"
	la := netlink.NewLinkAttrs()
	la.Name = name
	la.Flags = net.FlagUp
	var veth netlink.Link = &netlink.Veth{
		LinkAttrs: la,
		PeerName:  name + "b",
	}
	err := netlink.LinkAdd(veth)
	if err != nil {
		return false
	}

	defer func() {
		if err := netlink.LinkDel(veth); err != nil {
			log.Warnf("failed delete veth interface testTcx %s", err)
		}
	}()

	binaryToLoad := path.Join(bpfdefs.ObjectDir, "tcx_test.o")
	obj, err := bpf.LoadObject(binaryToLoad, &libbpf.TcGlobalData{})
	if err != nil {
		return false
	}
	defer obj.Close()
	_, err = obj.AttachTCX("cali_tcx_test", name)
	return err == nil
})

// NetkitProbeIface is the short-lived device that IsNetkitSupported creates.
const NetkitProbeIface = "cali_nk_probe"

var IsNetkitSupported = sync.OnceValue(func() bool {
	name := NetkitProbeIface
	// Clean up a stale probe device that may have been left behind by a
	// previous crash before the deferred cleanup could run.
	if old, err := netlink.LinkByName(name); err == nil {
		_ = netlink.LinkDel(old)
	}
	la := netlink.NewLinkAttrs()
	la.Name = name
	la.Flags = net.FlagUp
	nk := &netlink.Netkit{
		LinkAttrs: la,
		Mode:      netlink.NETKIT_MODE_L2,
	}
	err := netlink.LinkAdd(nk)
	if err != nil {
		log.WithError(err).Debug("Netkit not supported on this kernel")
		return false
	}

	defer func() {
		if err := netlink.LinkDel(nk); err != nil {
			log.Warnf("failed to delete netkit interface %s: %s", name, err)
		}
	}()

	// Use LoadObjectWithOptions with a configurator to set the netkit attach
	// type before loading. bpf.LoadObject calls Load() internally, so we
	// must set the attach type in the configurator callback.
	binaryToLoad := path.Join(bpfdefs.ObjectDir, "tcx_test.o")
	obj, err := bpf.LoadObjectWithOptions(binaryToLoad, &libbpf.TcGlobalData{}, func(obj *libbpf.Obj) error {
		return obj.SetAttachType("cali_tcx_test", libbpf.AttachTypeNetkitPrimary)
	})
	if err != nil {
		log.WithError(err).Debug("Failed to load test object for netkit probe")
		return false
	}
	defer obj.Close()
	link, err := obj.AttachNetkit("cali_tcx_test", name)
	if err != nil {
		log.WithError(err).Debug("Netkit BPF attachment not supported")
		return false
	}
	link.Close()
	return true
})
