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

package intdataplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/ip"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/types"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam/vmipam"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

const etherTypeRARP = layers.EthernetType(0x8035)

// Values of the "outcome" label on countLiveMigrationCompletions.
const (
	liveMigrationOutcomeCompletedWithGARP = "completed_with_garp"
	liveMigrationOutcomeCompletedNoGARP   = "completed_no_garp"
	liveMigrationOutcomeAborted           = "aborted"
)

var (
	histogramLiveMigrationRouteProgramming = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "felix_live_migration_route_programming_seconds",
		Help: "Time from Felix detecting a migrated VM's GARP/RARP on the destination host to Felix " +
			"writing the VM's elevated-priority route into the kernel.  One observation per route.",
		// Healthy migrations take tens of milliseconds; the tail of interest is around 1-5s.
		Buckets: []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 3, 5, 10},
	})
	countLiveMigrationCompletions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "felix_live_migration_completions_total",
		Help: "Number of live migrations to this host that have finished, by outcome: " +
			"completed_with_garp (Felix saw the VM's GARP/RARP), completed_no_garp (the migration " +
			"completed without Felix seeing a GARP/RARP), or aborted (the workload was deleted " +
			"before the migration completed).",
	}, []string{"outcome"})
)

func init() {
	prometheus.MustRegister(histogramLiveMigrationRouteProgramming)
	prometheus.MustRegister(countLiveMigrationCompletions)
}

// garpHandle abstracts an AF_PACKET handle for GARP/RARP detection.
// Production code uses *pcapgo.EthernetHandle; tests inject fakes.
type garpHandle interface {
	io.Closer
	gopacket.PacketDataSource
}

// liveMigrationWEPData is the live-migration-related data that we track for each current local
// WEP.
type liveMigrationWEPData struct {
	// Data derived directly from the proto.WorkloadEndpoint.
	role      proto.LiveMigrationRole
	ifaceName string

	// vmiName and ips keep their last non-empty values when an update doesn't carry them.
	vmiName string
	ips     []cnet.IP
}

// liveMigrationMonitor tracks per-workload live migration state that cannot be inferred
// statelessly from the datastore.  It sees WorkloadEndpoint updates, extracts the live migration
// role, and drives a per-workload FSM, telling the endpoint managers how each state should modify
// the WEP's route programming.
//
// There is one endpoint manager per IP version, and each keeps its own route modifiers, so every
// update must go to all of them: with only the IPv4 manager registered, IPv6 workload routes would
// be left unsuppressed and unelevated.
type liveMigrationMonitor struct {
	wepData map[types.WorkloadEndpointID]liveMigrationWEPData

	fsms map[types.WorkloadEndpointID]*liveMigrationFSM

	// Latest route modifier for each WEP whose FSM has changed state in this batch; nil means
	// remove the WEP's modifier.
	pendingUpdates map[types.WorkloadEndpointID]*wepLiveMigrationUpdate

	listeners       []wepLiveMigrationListener
	timerC          chan types.WorkloadEndpointID
	garpC           chan types.WorkloadEndpointID
	newGARPHandle   func(string) (garpHandle, error)
	convergenceTime time.Duration

	// The following fields relate to IPAM reconciliation for local KubeVirt VM WEPs.  The happy
	// path is to reconcile IPAM attributes for a migrated VM's IPs as soon as that VM becomes
	// active on its new node (i.e. where this Felix is running).  But it's possible for
	// reconciliation to fail transiently, and so need retrying, or to be interrupted by a Felix
	// restart - which means we lose the context of a migration having just happened.  Hence we
	// check and reconcile IPAM for all local KubeVirt VM WEPs that are _not_ still migration
	// targets, as well as for those that we know have just become active.  This tracking is
	// independent of live migration FSM state because it needs to continue after FSM state has
	// been deleted, or when FSM state was lost by a Felix restart.
	ipamReviewNeeded         set.Set[types.WorkloadEndpointID]
	ipamClient               ipam.Interface
	ensureActiveVMOwnerAttrs func(
		ctx context.Context,
		ipamClient ipam.Interface,
		ips []cnet.IP,
		namespace string,
		vmiName string,
		targetPodName string,
		requireActiveEmpty bool,
	) (bool, error)
	initialBackoff time.Duration
	maxBackoff     time.Duration
	callTimeout    time.Duration
	ipamReqLock    sync.Mutex
	ipamReqs       map[types.WorkloadEndpointID]*ipamRequirement
	generation     int
	kickC          chan struct{}
	startOnce      sync.Once

	// ipamStopped, guarded by ipamReqLock, stops the reconciliation goroutine starting after
	// stopIPAMReconciliation, so that ipamLoopWG.Add never races with its Wait.
	ipamStopped bool
	ipamStopC   chan struct{}
	ipamLoopWG  sync.WaitGroup
}

type ipamRequirement struct {
	vmiName        string
	namespace      string
	podName        string
	ips            []cnet.IP
	targetGARPSeen bool

	generation  int
	due         time.Time
	nextBackoff time.Duration
}

func newLiveMigrationMonitor(convergenceTime time.Duration, ipamClient ipam.Interface) *liveMigrationMonitor {
	return &liveMigrationMonitor{
		wepData:        make(map[types.WorkloadEndpointID]liveMigrationWEPData),
		fsms:           make(map[types.WorkloadEndpointID]*liveMigrationFSM),
		pendingUpdates: make(map[types.WorkloadEndpointID]*wepLiveMigrationUpdate),
		timerC:         make(chan types.WorkloadEndpointID),
		garpC:          make(chan types.WorkloadEndpointID),
		newGARPHandle: func(ifaceName string) (garpHandle, error) {
			return pcapgo.NewEthernetHandle(ifaceName)
		},
		convergenceTime: convergenceTime,

		ipamReviewNeeded:         set.New[types.WorkloadEndpointID](),
		ipamClient:               ipamClient,
		ensureActiveVMOwnerAttrs: vmipam.EnsureActiveVMOwnerAttrs,
		initialBackoff:           100 * time.Millisecond,
		maxBackoff:               30 * time.Second,
		callTimeout:              30 * time.Second,
		ipamReqs:                 map[types.WorkloadEndpointID]*ipamRequirement{},
		kickC:                    make(chan struct{}, 1),
		ipamStopC:                make(chan struct{}),
	}
}

// registerLiveMigrationListener adds a listener - in production, one endpoint manager per IP
// version - that needs to know when a WEP is involved in live migration in order to adjust its
// programming for that WEP.
func (m *liveMigrationMonitor) registerLiveMigrationListener(l wepLiveMigrationListener) {
	m.listeners = append(m.listeners, l)
}

type wepLiveMigrationListener interface {
	OnLiveMigrationUpdate(id types.WorkloadEndpointID, mod *wepLiveMigrationUpdate)
}

// Live migration can cause a WEP's usual local route to be suppressed, or for the route to be
// programmed at higher than usual priority.
type wepRouteMode int

const (
	wepRouteModeNormal wepRouteMode = iota
	wepRouteModeSuppressed
	wepRouteModeElevated
)

func (m wepRouteMode) String() string {
	switch m {
	case wepRouteModeNormal:
		return "Normal"
	case wepRouteModeSuppressed:
		return "Suppressed"
	case wepRouteModeElevated:
		return "Elevated"
	default:
		return fmt.Sprintf("wepRouteMode(%d)", int(m))
	}
}

type wepLiveMigrationUpdate struct {
	routeMode wepRouteMode

	// onRouteProgrammed, when non-nil, is called after each elevated route is written to the kernel.
	// (And hence is only relevant when routeMode is wepRouteModeElevated.)
	onRouteProgrammed func(ip.CIDR)
}

// ResolveUpdateBatch drains the pending route modifier updates and forwards them to each
// registered listener.  This runs before CompleteDeferredWork, so the endpoint managers see the
// updates before they program the dataplane.
func (m *liveMigrationMonitor) ResolveUpdateBatch() error {
	for id, routeModifier := range m.pendingUpdates {
		for _, l := range m.listeners {
			l.OnLiveMigrationUpdate(id, routeModifier)
		}
	}
	clear(m.pendingUpdates)
	return nil
}

// parseWEPIPs returns the endpoint's /32 and /128 addresses without their prefix lengths.
func parseWEPIPs(ep *proto.WorkloadEndpoint) []cnet.IP {
	var ips []cnet.IP
	for _, s := range slices.Concat(ep.Ipv4Nets, ep.Ipv6Nets) {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			continue
		}
		if ones, bits := ipNet.Mask.Size(); ones != bits {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		ips = append(ips, cnet.IP{IP: ip})
	}
	return ips
}

func (m *liveMigrationMonitor) OnUpdate(protoBufMsg any) {
	switch msg := protoBufMsg.(type) {
	case *proto.WorkloadEndpointUpdate:
		id := types.ProtoToWorkloadEndpointID(msg.GetId())
		wepData := m.wepData[id]
		wepData.ifaceName = msg.Endpoint.Name
		if vmiName := msg.Endpoint.LiveMigrationVmiName; vmiName != "" {
			if vmiName != wepData.vmiName {
				// VMI name changing.
				wepData.vmiName = vmiName
				m.ipamReviewNeeded.Add(id)
			}
		}
		if ips := parseWEPIPs(msg.Endpoint); len(ips) > 0 {
			if !slices.EqualFunc(ips, wepData.ips, func(a, b cnet.IP) bool {
				return a.Equal(b.IP)
			}) {
				// IPS changing.
				wepData.ips = ips
				m.ipamReviewNeeded.Add(id)
			}
		}
		oldRole := wepData.role
		wepData.role = msg.Endpoint.LiveMigrationRole
		if wepData.role != oldRole {
			// Live migration role changing.
			m.ipamReviewNeeded.Add(id)
		}
		m.wepData[id] = wepData
		m.checkForMigrationUIDChange(id, wepData.role, msg.Endpoint.LiveMigrationUid)
		if wepData.role != oldRole {
			switch wepData.role {
			case proto.LiveMigrationRole_NO_ROLE:
				m.executeFSM(id, liveMigrationInputNoRole, "")
			case proto.LiveMigrationRole_SOURCE:
				m.executeFSM(id, liveMigrationInputSource, "")
			case proto.LiveMigrationRole_TARGET:
				m.executeFSM(id, liveMigrationInputTarget, msg.Endpoint.LiveMigrationUid)
			}
		}
	case *proto.WorkloadEndpointRemove:
		id := types.ProtoToWorkloadEndpointID(msg.GetId())
		delete(m.wepData, id)
		m.ipamReviewNeeded.Add(id)
		m.executeFSM(id, liveMigrationInputDeleted, "")
	}
}

// checkForMigrationUIDChange logs if the target-role LiveMigration for a workload with an FSM has a
// different UID from the last one seen.  We don't expect that, because it means the LiveMigration
// was replaced mid-migration.  The FSM carries on, and keeps logging the UID that it started with,
// so that all of its logs can be correlated.
func (m *liveMigrationMonitor) checkForMigrationUIDChange(
	id types.WorkloadEndpointID,
	role proto.LiveMigrationRole,
	uid string,
) {
	fsm := m.fsms[id]
	if fsm == nil || role != proto.LiveMigrationRole_TARGET ||
		uid == "" || uid == fsm.latestMigrationUID {
		// A source-role UID belongs to a different migration, out of this host, and an empty
		// UID means the LiveMigration has been deleted.
		return
	}
	fsm.logCtx.WithField("newMigrationUID", uid).Info("LiveMigration UID changed")
	fsm.latestMigrationUID = uid
}

// newFSM creates the FSM for a workload that is becoming the target of a live migration.  The FSM
// is discarded when it returns to the Base state, so it normally lives for one migration, and the
// migration's UID can be fixed in its log context.  That way the UID is still logged after the
// LiveMigration resource has been deleted, which clears it from the workload.
func (m *liveMigrationMonitor) newFSM(id types.WorkloadEndpointID, migrationUID string) *liveMigrationFSM {
	return &liveMigrationFSM{
		logCtx: logrus.WithFields(logrus.Fields{
			"id":           id,
			"migrationUID": migrationUID,
		}),
		id:                 id,
		monitor:            m,
		currentState:       liveMigrationStateBase,
		latestMigrationUID: migrationUID,
	}
}

// executeFSM delivers an input to the workload's FSM.  No FSM means the Base state, where only a
// Target input does anything, so only a Target input creates an FSM, with the given migrationUID.
// For any other input, migrationUID is ignored.
func (m *liveMigrationMonitor) executeFSM(
	id types.WorkloadEndpointID,
	input liveMigrationInput,
	migrationUID string,
) {
	fsm, exists := m.fsms[id]
	if !exists {
		if input != liveMigrationInputTarget {
			logrus.WithFields(logrus.Fields{
				"id":    id,
				"input": input,
			}).Debug("Ignoring live migration input for workload with no FSM")
			return
		}
		fsm = m.newFSM(id, migrationUID)
		m.fsms[id] = fsm
	}
	fsm.handleInput(input)
	if fsm.currentState == liveMigrationStateBase {
		delete(m.fsms, id)
	}
}

// liveMigrationInput represents an input event to the per-workload FSM.
type liveMigrationInput int

const (
	liveMigrationInputNoRole liveMigrationInput = iota
	liveMigrationInputSource
	liveMigrationInputTarget
	liveMigrationInputGARPDetected
	liveMigrationInputTimerPop
	liveMigrationInputDeleted
)

func (i liveMigrationInput) String() string {
	switch i {
	case liveMigrationInputNoRole:
		return "NoRole"
	case liveMigrationInputSource:
		return "Source"
	case liveMigrationInputTarget:
		return "Target"
	case liveMigrationInputGARPDetected:
		return "GARPDetected"
	case liveMigrationInputTimerPop:
		return "TimerPop"
	case liveMigrationInputDeleted:
		return "Deleted"
	default:
		return fmt.Sprintf("Unknown(%d)", int(i))
	}
}

// liveMigrationState represents the current state of the per-workload FSM.
//
// FSM table (rows = inputs, columns = current state, cells = next state, empty = no-op):
//
//    |              | Base   | Target   | Live     | TimeWait |
//    |--------------|--------|----------|----------|----------|
//    | Target       | Target |          |          |          |
//    | GARPDetected |        | Live     |          |          |
//    | NoRole       |        | TimeWait | TimeWait |          |
//    | TimerPop     |        |          |          | Base     |
//    | Source       |        | Base     | Base     | Base     |
//    | Deleted      |        | Base     | Base     | Base     |

type liveMigrationState int

const (
	liveMigrationStateBase liveMigrationState = iota
	liveMigrationStateTarget
	liveMigrationStateLive
	liveMigrationStateTimeWait
)

func (s liveMigrationState) String() string {
	switch s {
	case liveMigrationStateBase:
		return "Base"
	case liveMigrationStateTarget:
		return "Target"
	case liveMigrationStateLive:
		return "Live"
	case liveMigrationStateTimeWait:
		return "TimeWait"
	default:
		return fmt.Sprintf("Unknown(%d)", int(s))
	}
}

type liveMigrationFSM struct {
	logCtx       *logrus.Entry
	id           types.WorkloadEndpointID
	monitor      *liveMigrationMonitor
	currentState liveMigrationState

	// latestMigrationUID starts as the UID in logCtx, and changes only if the LiveMigration is
	// replaced.
	latestMigrationUID string

	timerStopC chan struct{}
	timerWG    sync.WaitGroup
	pcapHandle garpHandle
	garpStopC  chan struct{}
	garpWG     sync.WaitGroup

	// garpDetectedAt is when the GARP detection goroutine saw a GARP/RARP, or zero if it hasn't.
	// That goroutine writes it before exiting, so it is safe to read once stopGARPDetection has
	// waited for the goroutine.  It is recorded even when the main loop never gets to process
	// the GARP, because the end of the migration overtakes it.
	garpDetectedAt time.Time

	// routeReporter exists in the Live and TimeWait states.
	routeReporter *liveMigrationRouteReporter
}

func (f *liveMigrationFSM) handleInput(input liveMigrationInput) {
	logCtx := f.logCtx.WithField("input", input)
	logCtx.Debug("Handle FSM input")

	next := f.currentState
	switch f.currentState {
	case liveMigrationStateBase:
		switch input {
		case liveMigrationInputTarget:
			next = liveMigrationStateTarget
		}
	case liveMigrationStateTarget:
		switch input {
		case liveMigrationInputGARPDetected:
			next = liveMigrationStateLive
		case liveMigrationInputNoRole:
			// Live migration completed but we missed the GARP.  Go straight to
			// TimeWait to allow routing to settle before reverting to normal.
			next = liveMigrationStateTimeWait
		case liveMigrationInputSource:
			next = liveMigrationStateBase
		case liveMigrationInputDeleted:
			next = liveMigrationStateBase
		}
	case liveMigrationStateLive:
		switch input {
		case liveMigrationInputNoRole:
			// Live migration complete.  Start the timer to allow routing to
			// settle everywhere before reverting to normal routing.
			next = liveMigrationStateTimeWait
		case liveMigrationInputSource:
			// Re-migration: this WEP is now the source of a new live migration.
			next = liveMigrationStateBase
		case liveMigrationInputDeleted:
			next = liveMigrationStateBase
		}
	case liveMigrationStateTimeWait:
		switch input {
		case liveMigrationInputNoRole:
			// Already in TimeWait; no-op (timer is already running).
		case liveMigrationInputTimerPop:
			next = liveMigrationStateBase
		case liveMigrationInputSource:
			// Re-migration: this WEP is now the source of a new live migration.
			next = liveMigrationStateBase
		case liveMigrationInputDeleted:
			next = liveMigrationStateBase
		}
	}

	if next != f.currentState {
		logCtx.WithFields(logrus.Fields{
			"from": f.currentState,
			"to":   next,
		}).Info("Live migration state transition")

		// Do actions that we should always do when leaving a state.
		switch f.currentState {
		case liveMigrationStateTarget:
			f.stopGARPDetection()
			f.recordCompletion(input, next)
		case liveMigrationStateTimeWait:
			f.stopElevatedRoutingTimer()
		}

		// Do actions that we should always do when entering a state.
		switch next {
		case liveMigrationStateBase:
			f.routeReporter = nil
		case liveMigrationStateTarget:
			f.startGARPDetection()
		case liveMigrationStateLive:
			f.monitor.reviewIPAMRequirement(f.id, true)
		case liveMigrationStateTimeWait:
			f.startElevatedRoutingTimer()
		}

		// Update state.
		f.currentState = next
		f.notifyStateChange(next)
	} else {
		logCtx.Debug("FSM state unchanged")
	}
}

// recordCompletion is called when the FSM leaves the Target state, i.e. when the migration of
// the workload to this host has either completed or been aborted.  It counts the outcome and, if
// the workload's routes are to be elevated, creates the reporter that the endpoint managers call
// as they write them.
func (f *liveMigrationFSM) recordCompletion(input liveMigrationInput, next liveMigrationState) {
	// The outcome depends on the input, not on the next state.  A Source input also leads to Base,
	// with no route elevation, but it still means that the migration to this host succeeded: a
	// workload only becomes a migration source when the VM is running in it, whereas after a
	// failed migration the target workload is deleted.
	switch {
	case input == liveMigrationInputDeleted:
		countLiveMigrationCompletions.WithLabelValues(liveMigrationOutcomeAborted).Inc()
		return
	case f.garpDetectedAt.IsZero():
		countLiveMigrationCompletions.WithLabelValues(liveMigrationOutcomeCompletedNoGARP).Inc()
	default:
		countLiveMigrationCompletions.WithLabelValues(liveMigrationOutcomeCompletedWithGARP).Inc()
	}
	if next != liveMigrationStateBase {
		f.routeReporter = newLiveMigrationRouteReporter(f.logCtx, f.garpDetectedAt)
	}
}

func (f *liveMigrationFSM) notifyStateChange(next liveMigrationState) {
	// When the live migration state changes, we need to tell the endpoint managers how/if to
	// modify their route programming for the WEP concerned.  The update prepared here will be
	// dispatched in ResolveUpdateBatch.
	var update *wepLiveMigrationUpdate
	switch next {
	case liveMigrationStateTarget:
		update = &wepLiveMigrationUpdate{routeMode: wepRouteModeSuppressed}
	case liveMigrationStateLive, liveMigrationStateTimeWait:
		update = &wepLiveMigrationUpdate{routeMode: wepRouteModeElevated}
		if f.routeReporter != nil {
			update.onRouteProgrammed = f.routeReporter.onRouteProgrammed
		}
	}
	f.monitor.pendingUpdates[f.id] = update
}

func (f *liveMigrationFSM) startGARPDetection() {
	f.garpDetectedAt = time.Time{}
	ifaceName := f.monitor.wepData[f.id].ifaceName
	if ifaceName == "" {
		f.logCtx.Warn("No interface name for workload, skipping GARP detection")
		return
	}
	handle, err := f.monitor.newGARPHandle(ifaceName)
	if err != nil {
		f.logCtx.WithError(err).Warn("Failed to open packet capture for GARP detection")
		return
	}
	f.pcapHandle = handle
	f.garpStopC = make(chan struct{})
	f.garpWG.Add(1)
	go func() {
		defer f.garpWG.Done()
		f.detectGARP(handle, f.garpStopC)
	}()
}

func (f *liveMigrationFSM) stopGARPDetection() {
	if f.pcapHandle != nil {
		if err := f.pcapHandle.Close(); err != nil {
			f.logCtx.WithError(err).Debug("Error closing GARP detection handle")
		}
		// Closing garpStopC aborts any in-progress send to garpC.  This is
		// essential to avoid a deadlock: garpC's only reader is the dataplane
		// main loop, and stopGARPDetection itself runs on the main loop (via
		// OnUpdate) when the FSM leaves the Target state.  If a GARP arrived
		// just before the workload update that ends the Target state - e.g. a
		// cutover RARP racing with the migration-complete update - then
		// detectGARP would be blocked mid-send with no reader, and the Wait()
		// below would block the main loop forever.
		close(f.garpStopC)
		// Wait for the detectGARP goroutine to exit.  Closing the handle causes
		// packetSource.Packets() to return, so this should complete almost immediately.
		f.garpWG.Wait()
		f.pcapHandle = nil
		f.garpStopC = nil
	}
}

func (f *liveMigrationFSM) startElevatedRoutingTimer() {
	f.logCtx.WithField("duration", f.monitor.convergenceTime).Debug("Starting elevated routing timer")
	id := f.id

	if f.timerStopC != nil {
		// This shouldn't happen: the FSM never enters TimeWait twice without leaving it in
		// between.  But an overwritten stop channel would leave the previous goroutine
		// unstoppable and wedge a later Wait(), so stop the old one properly rather than
		// leak it.
		f.logCtx.Warn("Elevated routing timer already running; stopping it before restart")
		f.stopElevatedRoutingTimer()
	}

	// Deliver the pop from a goroutine whose send stopElevatedRoutingTimer() can
	// cancel and reap, so that a stale pop can never be delivered after TimeWait
	// is exited and misattributed to a later TimeWait episode (see OnTimerPop).
	stopC := make(chan struct{})
	f.timerStopC = stopC
	f.timerWG.Add(1)
	go func() {
		defer f.timerWG.Done()
		fireC := time.After(f.monitor.convergenceTime)

		// The send case is disabled (nil channel) until the timer fires.
		var popC chan<- types.WorkloadEndpointID
		for {
			select {
			case <-fireC:
				popC = f.monitor.timerC
			case popC <- id:
				return
			case <-stopC:
				return
			}
		}
	}()
}

func (f *liveMigrationFSM) stopElevatedRoutingTimer() {
	if f.timerStopC != nil {
		f.logCtx.Debug("Stopping elevated routing timer")
		close(f.timerStopC)

		// Must wait for the goroutine to exit, to stop a just-cancelled timer from
		// delivering a stale pop: with both stopC and a pop receiver ready, select
		// picks at random.  Waiting here is what closes that race - we run on the
		// main loop, timerC's only reader, so no receiver exists until we return.
		f.timerWG.Wait()
		f.timerStopC = nil
	}
}

// OnGARPDetected is called by the main loop when a GARP/RARP packet is
// detected on a workload's interface.
func (m *liveMigrationMonitor) OnGARPDetected(id types.WorkloadEndpointID) {
	m.executeFSM(id, liveMigrationInputGARPDetected, "")
}

// OnTimerPop is called by the main loop when a timer fires for a workload.  Stale deliveries are
// prevented at source: stopElevatedRoutingTimer() waits for the timer goroutine to exit before
// returning, so a pop that does get through here was sent by a timer that had not been stopped.
// The state check here is kept as cheap defence in depth.
func (m *liveMigrationMonitor) OnTimerPop(id types.WorkloadEndpointID) {
	fsm, exists := m.fsms[id]
	if !exists || fsm.currentState != liveMigrationStateTimeWait {
		logrus.WithField("id", id).Debug("Ignoring stale timer pop for workload not in TimeWait")
		return
	}
	m.executeFSM(id, liveMigrationInputTimerPop, "")
}

// detectGARP reads packets from the given handle, and records the time and sends the workload ID
// to garpC when a GARP or RARP packet is detected.  It is a one-shot goroutine: it returns after
// the first detection, when the handle is closed, or when stopC is closed.
func (f *liveMigrationFSM) detectGARP(handle garpHandle, stopC <-chan struct{}) {
	// Note: handle is NOT defer-closed here. The FSM owns the handle lifecycle via
	// stopGARPDetection(), which closes the handle and causes packetSource.Packets() to return,
	// ending this goroutine.
	packetSource := gopacket.NewPacketSource(handle, layers.LayerTypeEthernet)
	for packet := range packetSource.Packets() {
		if isGARPOrRARP(packet) {
			// Timestamp before the send to garpC, which can wait for as long as the main loop is
			// busy.
			f.garpDetectedAt = time.Now()
			f.logCtx.Info("Detected GARP/RARP packet on workload interface")
			// garpC is unbuffered and its only reader is the dataplane main
			// loop, which may currently be inside stopGARPDetection() waiting
			// for this goroutine to exit; stopC guarantees this send cannot
			// block forever in that case.
			select {
			case f.monitor.garpC <- f.id:
			case <-stopC:
				f.logCtx.Debug("GARP detection stopped while reporting detection")
			}
			return
		}
	}
}

// isGARPOrRARP returns true if the packet is a RARP (EtherType 0x8035)
// or a gratuitous ARP (sender IP == target IP).
func isGARPOrRARP(packet gopacket.Packet) bool {
	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return false
	}
	eth := ethLayer.(*layers.Ethernet)

	if eth.EthernetType == etherTypeRARP {
		return true
	}

	if eth.EthernetType == layers.EthernetTypeARP {
		arpLayer := packet.Layer(layers.LayerTypeARP)
		if arpLayer != nil {
			arp := arpLayer.(*layers.ARP)
			if bytes.Equal(arp.SourceProtAddress, arp.DstProtAddress) {
				return true
			}
		}
	}

	return false
}

func (m *liveMigrationMonitor) CompleteDeferredWork() error {
	// Review WEPs that have changed in the current update cycle.
	for id := range m.ipamReviewNeeded.All() {
		m.reviewIPAMRequirement(id, false)
	}
	m.ipamReviewNeeded.Clear()
	return nil
}

func (m *liveMigrationMonitor) reviewIPAMRequirement(id types.WorkloadEndpointID, targetGARPSeen bool) {
	m.ipamReqLock.Lock()
	defer m.ipamReqLock.Unlock()

	// No IPAM reconciliation is needed for a WEP that isn't a KubeVirt VM or has no IPs.  A
	// removed WEP has no wepData, so it lands here too, and must drop any requirement it had:
	// otherwise the worker could promote a pod that no longer exists.
	wepData, exists := m.wepData[id]
	if !exists || wepData.vmiName == "" || len(wepData.ips) == 0 {
		delete(m.ipamReqs, id)
		return
	}

	namespace, podName, ok := strings.Cut(id.WorkloadId, "/")
	if !ok {
		logrus.Warnf("Can't parse workload ID %q of VM pod", id.WorkloadId)
		delete(m.ipamReqs, id)
		return
	}

	currentLiveMigrationRole := wepData.role
	existingReq := m.ipamReqs[id]
	if existingReq == nil {
		if currentLiveMigrationRole == proto.LiveMigrationRole_TARGET && !targetGARPSeen {
			// No existing requirement, and WEP is still a target; nothing needed.
			return
		}

		// We should reconcile IPAM for this WEP.
		m.ipamReqs[id] = &ipamRequirement{
			vmiName:        wepData.vmiName,
			namespace:      namespace,
			podName:        podName,
			ips:            wepData.ips,
			targetGARPSeen: targetGARPSeen,
		}
		m.resetLocked(m.ipamReqs[id])
	} else if currentLiveMigrationRole == proto.LiveMigrationRole_TARGET && !(targetGARPSeen || existingReq.targetGARPSeen) {
		// Existing requirement isn't needed, remove it.
		delete(m.ipamReqs, id)
	} else {
		// Might need to update the existing requirement.
		updated := false

		if targetGARPSeen && !existingReq.targetGARPSeen {
			// Not sure this case can occur, because it requires a VM WEP that is now a target
			// but was previously not a target.  But it's easy enough to say what should happen:
			// the WEP is now live on this node, so its IPAM attributes should be reconciled
			// asap.
			existingReq.targetGARPSeen = true
			updated = true
		}

		if existingReq.vmiName != wepData.vmiName {
			existingReq.vmiName = wepData.vmiName
			updated = true
		}

		if !slices.EqualFunc(existingReq.ips, wepData.ips, func(a, b cnet.IP) bool {
			return a.Equal(b.IP)
		}) {
			existingReq.ips = wepData.ips
			updated = true
		}

		if updated {
			m.resetLocked(existingReq)
		}
	}
}

func (m *liveMigrationMonitor) resetLocked(ipamReq *ipamRequirement) {
	m.generation++
	ipamReq.generation = m.generation
	ipamReq.due = time.Now()
	ipamReq.nextBackoff = m.initialBackoff
	if !m.ipamStopped {
		m.startOnce.Do(func() {
			m.ipamLoopWG.Add(1)
			go m.ipamReconciliationLoop()
		})
	}
	select {
	case m.kickC <- struct{}{}:
	default:
	}
}

// ipamReconciliationLoop runs on its own goroutine, so that IPAM calls never block the dataplane
// main loop.  It reconciles one due requirement at a time, choosing afresh each time, so that a
// requirement that becomes due mid-pass, such as a promotion after a GARP, doesn't wait for the
// rest of the pass.
func (m *liveMigrationMonitor) ipamReconciliationLoop() {
	defer m.ipamLoopWG.Done()
	for {
		select {
		case <-m.ipamStopC:
			return
		default:
		}

		if id, req, ok := m.nextDueIPAMRequirement(); ok {
			m.tryIPAMReconciliation(id, &req)
			continue
		}

		var timer *time.Timer
		var timerC <-chan time.Time
		if wait, ok := m.getIPAMReconciliationWait(); ok {
			timer = time.NewTimer(wait)
			timerC = timer.C
		}
		select {
		case <-m.ipamStopC:
		case <-m.kickC:
		case <-timerC:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// nextDueIPAMRequirement returns a copy of the most urgent due requirement, if any.  A promotion
// after a GARP comes first, because routing to the migrated VM is waiting for it; otherwise the
// requirement that has been due longest.  The copy decouples the worker from changes made on the
// main loop while it calls IPAM without the lock.
func (m *liveMigrationMonitor) nextDueIPAMRequirement() (types.WorkloadEndpointID, ipamRequirement, bool) {
	now := time.Now()

	m.ipamReqLock.Lock()
	defer m.ipamReqLock.Unlock()

	var bestID types.WorkloadEndpointID
	var best *ipamRequirement
	for id, req := range m.ipamReqs {
		if req.due.After(now) {
			continue
		}
		if best == nil ||
			(req.targetGARPSeen && !best.targetGARPSeen) ||
			(req.targetGARPSeen == best.targetGARPSeen && req.due.Before(best.due)) {
			bestID, best = id, req
		}
	}
	if best == nil {
		return types.WorkloadEndpointID{}, ipamRequirement{}, false
	}
	return bestID, *best, true
}

// stopIPAMReconciliation stops the reconciliation goroutine, if it started, and waits for it to
// exit.  Felix doesn't call it, because the monitor lives as long as the dataplane; tests do, so
// that no goroutine outlives its test.
func (m *liveMigrationMonitor) stopIPAMReconciliation() {
	m.ipamReqLock.Lock()
	if !m.ipamStopped {
		m.ipamStopped = true
		close(m.ipamStopC)
	}
	m.ipamReqLock.Unlock()
	m.ipamLoopWG.Wait()
}

func (m *liveMigrationMonitor) tryIPAMReconciliation(id types.WorkloadEndpointID, req *ipamRequirement) {
	logCtx := logrus.WithFields(logrus.Fields{
		"id":        id,
		"vmiName":   req.vmiName,
		"namespace": req.namespace,
		"podName":   req.podName,
	})
	logCtx.Debug("Attempt IPAM reconciliation")

	ctx, cancel := context.WithTimeout(context.Background(), m.callTimeout)
	defer cancel()

	promoted, err := m.ensureActiveVMOwnerAttrs(ctx, m.ipamClient, req.ips, req.namespace, req.vmiName, req.podName, !req.targetGARPSeen)

	m.handleReconciliationResult(logCtx, id, req, promoted, err)
}

func (m *liveMigrationMonitor) handleReconciliationResult(logCtx *logrus.Entry, id types.WorkloadEndpointID, req *ipamRequirement, promoted bool, err error) {
	m.ipamReqLock.Lock()
	defer m.ipamReqLock.Unlock()

	reqNow := m.ipamReqs[id]
	if reqNow == nil {
		logCtx.Debug("IPAM requirement has been deleted")
		return
	}

	if reqNow.generation != req.generation {
		logCtx.Debug("IPAM requirement has been updated")
		return
	}

	switch {
	case err == nil:
		if promoted && req.targetGARPSeen {
			logCtx.Info("Promoted live-migrated VM pod to active IPAM owner")
		} else if promoted {
			logCtx.Info("Promoted VM pod to active IPAM owner after a missed live migration completion")
		} else {
			logCtx.Debug("VM pod is already the active IPAM owner")
		}
		delete(m.ipamReqs, id)
	case errors.Is(err, vmipam.ErrActiveOwnerPresent):
		// Expected until the source pod's CNI DEL has cleared the active owner.
		logCtx.WithError(err).Debug("VM pod is waiting for the active IPAM owner to be cleared")
		m.backoffLocked(reqNow)
	case errors.Is(err, vmipam.ErrAlternateOwnerMismatch):
		if req.targetGARPSeen {
			logCtx.WithError(err).Warn("Cannot promote live-migrated VM pod to active IPAM owner")
		} else {
			// The pod is neither active nor alternate owner, and another pod of the same VM is
			// the alternate owner.  For a pod that isn't a migration target, that is unusual -
			// for example, a re-migration away began before a missed completion was seen - and
			// leaves the VM's address owned by a pod it may not be running in.
			logCtx.WithError(err).Info("VM pod is not an IPAM owner to promote")
		}
		delete(m.ipamReqs, id)
	default:
		logCtx.WithError(err).WithField("retryIn", req.nextBackoff).Warn(
			"Failed to update IPAM owner of VM pod, will retry")
		m.backoffLocked(reqNow)
	}
}

func (m *liveMigrationMonitor) backoffLocked(req *ipamRequirement) {
	req.due = time.Now().Add(req.nextBackoff)
	req.nextBackoff = min(2*req.nextBackoff, m.maxBackoff)
}

func (m *liveMigrationMonitor) getIPAMReconciliationWait() (time.Duration, bool) {
	m.ipamReqLock.Lock()
	defer m.ipamReqLock.Unlock()

	var next time.Time
	for _, ipamReq := range m.ipamReqs {
		if next.IsZero() || ipamReq.due.Before(next) {
			next = ipamReq.due
		}
	}
	if next.IsZero() {
		return 0, false
	}

	return max(time.Until(next), 0), true
}

// liveMigrationRouteReporter logs, and records in the route programming histogram, when each of a
// migrated workload's elevated-priority routes is first written into the kernel on this host.
// There can be several such routes - for each IP version, and for floating IPs - and each is
// reported once per migration, even if a later resync has to rewrite it.
//
// onRouteProgrammed is called from RouteTable apply goroutines, which run concurrently with the
// dataplane main loop and with each other (IPv4 and IPv6), hence the lock.
type liveMigrationRouteReporter struct {
	logCtx         *logrus.Entry
	garpDetectedAt time.Time

	lock     sync.Mutex
	reported set.Set[ip.CIDR]
}

func newLiveMigrationRouteReporter(logCtx *logrus.Entry, garpDetectedAt time.Time) *liveMigrationRouteReporter {
	return &liveMigrationRouteReporter{
		logCtx:         logCtx,
		garpDetectedAt: garpDetectedAt,
		reported:       set.New[ip.CIDR](),
	}
}

func (r *liveMigrationRouteReporter) onRouteProgrammed(cidr ip.CIDR) {
	programmedAt := time.Now()

	r.lock.Lock()
	alreadyReported := r.reported.Contains(cidr)
	r.reported.Add(cidr)
	r.lock.Unlock()
	if alreadyReported {
		return
	}

	logCtx := r.logCtx.WithField("cidr", cidr)
	if r.garpDetectedAt.IsZero() {
		logCtx.Info("Live migration route programmed (no GARP/RARP was detected)")
		return
	}
	sinceGARP := programmedAt.Sub(r.garpDetectedAt)
	histogramLiveMigrationRouteProgramming.Observe(sinceGARP.Seconds())
	logCtx.WithField("sinceGARP", sinceGARP.Round(time.Microsecond)).Info("Live migration route programmed")
}
