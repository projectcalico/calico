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

package node

import (
	"context"
	"fmt"
	"iter"
	"math/big"
	"net"
	"strings"
	"time"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	v1lister "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	kubevirtv1 "kubevirt.io/api/core/v1"

	"github.com/projectcalico/calico/kube-controllers/pkg/config"
	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/flannelmigration"
	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/utils"
	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	bapi "github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/k8s/conversion"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	client "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam/accounting"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam/vmipam"
	"github.com/projectcalico/calico/libcalico-go/lib/kubevirt"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

var (
	// Multidimensional metrics, with a vector for each pool to allow resets by pool when handling pool deletion and
	// refreshing metrics. See https://github.com/prometheus/client_golang/issues/834, option 3.
	inUseAllocationGauges    map[string]*prometheus.GaugeVec
	borrowedAllocationGauges map[string]*prometheus.GaugeVec
	blocksGauges             map[string]*prometheus.GaugeVec
	gcCandidateGauges        map[string]*prometheus.GaugeVec
	gcReclamationCounters    map[string]*prometheus.CounterVec

	// Single dimension metrics. Legacy metrics are replaced by multidimensional equivalents above. Retain for
	// backwards compatibility.
	poolSizeGauge          *prometheus.GaugeVec
	poolReservedGauge      *prometheus.GaugeVec
	legacyAllocationsGauge *prometheus.GaugeVec
	legacyBlocksGauge      *prometheus.GaugeVec
	legacyBorrowedGauge    *prometheus.GaugeVec
)

const (
	// Used to label an allocation that does not have its node attribute set.
	unknownNodeLabel = "unknown_node"

	// Labels a block that no IP pool owns.
	unknownPoolLabel = "no_ippool"

	// stoppedVMNode files stopped VMs' addresses, which no node holds. The spaces keep it from colliding with a real
	// node name, and it is never written to the datastore.
	stoppedVMNode = "stopped VMs (virtual node)"

	// key for ratelimited sync retries.
	retryKey = "ipamSyncRetry"

	// defaultVMRecreationGracePeriod is the time window to allow VM recreation
	// (e.g., restart, live migration) before treating the allocation as a leak.
	// This is separate from the configurable LeakGracePeriod which applies to
	// pod IP allocations.
	defaultVMRecreationGracePeriod = 5 * time.Minute
)

func init() {
	// Pool vectors will be registered and unregistered dynamically as pools are managed.
	inUseAllocationGauges = make(map[string]*prometheus.GaugeVec)
	borrowedAllocationGauges = make(map[string]*prometheus.GaugeVec)
	blocksGauges = make(map[string]*prometheus.GaugeVec)
	gcCandidateGauges = make(map[string]*prometheus.GaugeVec)
	gcReclamationCounters = make(map[string]*prometheus.CounterVec)

	// Register the unknown pool explicitly.
	registerMetricVectorsForPool(unknownPoolLabel)

	poolSizeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipam_ippool_size",
		Help: "Total number of addresses in the IP Pool",
	}, []string{"ippool"})
	prometheus.MustRegister(poolSizeGauge)

	poolReservedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipam_ippool_reserved",
		// Careful: the metrics FV asserts on substrings of this output, so naming
		// another metric here would make its absence checks match this help text.
		Help: "Number of addresses in the IP Pool that an IPReservation covers, and so cannot be assigned.",
	}, []string{"ippool"})
	prometheus.MustRegister(poolReservedGauge)

	// Total IP allocations.
	legacyAllocationsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipam_allocations_per_node",
		Help: "Number of IPs allocated",
	}, []string{"node"})
	prometheus.MustRegister(legacyAllocationsGauge)

	// Borrowed IPs.
	legacyBorrowedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipam_allocations_borrowed_per_node",
		Help: "Number of allocated IPs that are from non-affine blocks.",
	}, []string{"node"})
	prometheus.MustRegister(legacyBorrowedGauge)

	// Blocks per-node.
	legacyBlocksGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipam_blocks_per_node",
		Help: "Number of blocks in IPAM",
	}, []string{"node"})
	prometheus.MustRegister(legacyBlocksGauge)
}

type rateLimiterItemKey struct {
	Type string
	Name string
}

func NewIPAMController(
	cfg config.NodeControllerConfig,
	c client.Interface,
	cs kubernetes.Interface,
	pi, ni cache.Indexer,
	deferredInformers *kubevirt.DeferredInformers,
	tracker *accounting.Tracker,
) *IPAMController {
	var leakGracePeriod *time.Duration
	if cfg.LeakGracePeriod != nil {
		leakGracePeriod = &cfg.LeakGracePeriod.Duration
	}

	syncChan := make(chan any, 1)

	// Create a rate limited that compares two distinct limiters and uses the max. This rate limiter is used
	// only to control the retry rate of whole IPAM sync executions.
	rl := workqueue.NewTypedMaxOfRateLimiter(
		// Exponential backoff, starting at 5ms and max of 30s.
		workqueue.NewTypedItemExponentialFailureRateLimiter[any](5*time.Millisecond, 30*time.Second),
		// A bucket limiter, bursting to 100 with a limit of 10 per second.
		&workqueue.TypedBucketRateLimiter[any]{Limiter: rate.NewLimiter(rate.Limit(10), 100)},
	)

	// Retry controller takes the rate limiter as input and schedules events to the channel
	// when the desired duration has passed.
	retryController := utils.NewRetryController(
		// Use the ratelimiter above to calculate when retries should occur.
		func() time.Duration { return rl.When(retryKey) },
		// Kick the sync channel when the retry timer pops.
		func() { kick(syncChan) },
		// Clear the ratelimiter on success.
		func() { rl.Forget(retryKey) },
	)

	return &IPAMController{
		client:            c,
		clientset:         cs,
		config:            cfg,
		deferredInformers: deferredInformers,
		tracker:           tracker,

		syncChan: syncChan,

		podLister:  v1lister.NewPodLister(pi),
		nodeLister: v1lister.NewNodeLister(ni),

		nodeDeletionChan: make(chan struct{}, utils.BatchUpdateSize),
		podDeletionChan:  make(chan *v1.Pod, utils.BatchUpdateSize),

		// Buffered channels for potentially bursty channels.
		syncerUpdates: make(chan any, utils.BatchUpdateSize),

		allBlocks:                   make(map[string]model.KVPair),
		allocationsByBlock:          make(map[string]map[string]*allocation),
		allocationState:             newAllocationState(),
		handleTracker:               newHandleTracker(),
		kubernetesNodesByCalicoName: make(map[string]string),
		confirmedLeaks:              make(map[string]*allocation),
		nodesByBlock:                make(map[string]string),
		blocksByNode:                make(map[string]map[string]bool),
		emptyBlocks:                 make(map[string]string),
		coldBlocks:                  make(map[string]metav1.Time),
		pools:                       set.New[string](),
		datastoreReady:              true,
		consolidationWindow:         1 * time.Second,
		vmRecreationGracePeriod:     defaultVMRecreationGracePeriod,

		// Track blocks which we might want to release.
		blockReleaseTracker: newBlockReleaseTracker(leakGracePeriod),

		// For unit testing purposes.
		pauseRequestChannel: make(chan pauseRequest),

		// Retries.
		retryController: retryController,
	}
}

type IPAMController struct {
	client     client.Interface
	clientset  kubernetes.Interface
	podLister  v1lister.PodLister
	nodeLister v1lister.NodeLister
	config     config.NodeControllerConfig

	// deferredInformers provides thread-safe access to KubeVirt VM/VMI cache
	// indexers. The indexers may be populated lazily after startup if KubeVirt
	// is installed after kube-controllers.
	deferredInformers *kubevirt.DeferredInformers

	syncStatus bapi.SyncStatus

	// kubernetesNodesByCalicoName is a local cache that maps Calico nodes to their Kubernetes node name.
	kubernetesNodesByCalicoName map[string]string

	// syncChan triggers processing in response to an update.
	syncChan chan any

	// For update / deletion events from the syncer.
	syncerUpdates chan any

	// Raw block storage, keyed by CIDR.
	allBlocks map[string]model.KVPair

	// tracker is the process's shared IPAM accounting, kept current by the data feed.
	tracker *accounting.Tracker

	// allocationState is the primary in-memory representation of IPAM allocations used by the garbage collector.
	allocationState *allocationState

	// allocationsByBlock maps a block CIDR to a map of allocations keyed by a unique identifier.
	// It's used as a helper to efficiently update allocationState, as well as for populating metrics.
	allocationsByBlock map[string]map[string]*allocation

	// handleTracker is used to track which handles are in use, which are potentially leaked, and which are confirmed as leaks.
	handleTracker *handleTracker

	// confirmedLeaks indexes allocations that are confirmed to be leaks and are awaiting cleanup.
	confirmedLeaks map[string]*allocation

	// nodesByBlock and blocksByNode are used together to decide when block affinities are redundant and safe to release.
	nodesByBlock map[string]string
	blocksByNode map[string]map[string]bool

	// blockReleaseTracker is used to track blocks that are candidates for GC due to both redundancy and inactivity.
	blockReleaseTracker *blockReleaseTracker

	emptyBlocks map[string]string

	// coldBlocks tracks blocks that have at least one IP in cooldown, mapping the
	// block CIDR to the earliest ReleasedAt among its cooldown IPs. The cold-IP GC
	// backstop only needs to visit these blocks, and only once their cooldown has
	// elapsed, rather than walking every block on every sync.
	coldBlocks map[string]metav1.Time

	// pools names the IP pools this controller publishes metrics for, Terminating ones included.
	pools set.Set[string]

	// Cache datastoreReady to avoid too much API queries.
	datastoreReady bool

	// Channel for indicating that Kubernetes nodes have been deleted.
	nodeDeletionChan chan struct{}
	podDeletionChan  chan *v1.Pod

	// consolidationWindow is the time to wait for additional updates after receiving one before processing the updates
	// received. This is to allow for multiple node deletion events to be consolidated into a single event.
	consolidationWindow time.Duration

	// vmRecreationGracePeriod is the time window to allow VM recreation before treating the allocation as a leak.
	vmRecreationGracePeriod time.Duration

	// For unit testing purposes.
	pauseRequestChannel chan pauseRequest

	// fullSyncRequired marks whether or not a full scan of IPAM data is required on the next sync.
	fullSyncRequired bool

	// retryController manages retries and backoff of full IPAM syncs.
	retryController *utils.RetryController
}

// assignAllocation registers a new allocation in all internal tracking maps.
// This is the counterpart to releaseAllocation — both must be kept in sync
// so that every map updated on assign is also cleaned up on release.
func (c *IPAMController) assignAllocation(blockCIDR string, a *allocation) {
	if _, ok := c.allocationsByBlock[blockCIDR]; !ok {
		c.allocationsByBlock[blockCIDR] = map[string]*allocation{}
	}
	c.allocationsByBlock[blockCIDR][a.id()] = a
	if a.node() != "" {
		c.allocationState.allocate(a)
	}
	c.handleTracker.setAllocation(a)
}

// releaseAllocation removes an allocation from all internal tracking maps.
// Every code path that removes an allocation should call this to ensure
// consistent cleanup and avoid leaking entries in any map.
func (c *IPAMController) releaseAllocation(a *allocation) {
	c.handleTracker.removeAllocation(a)
	delete(c.confirmedLeaks, a.id())
	if a.node() != "" {
		c.allocationState.release(a)
	}

	// A deleted node waits on addresses in its blocks that it doesn't own, so recheck the block's node once one goes.
	if n := c.nodesByBlock[a.block]; n != "" && n != a.node() {
		c.allocationState.markDirty(n, "address owned elsewhere released from its block")
	}

	// Remove from allocationsByBlock. The block-level map entry itself is
	// cleaned up by callers when the entire block is deleted.
	if allocs, ok := c.allocationsByBlock[a.block]; ok {
		delete(allocs, a.id())
	}
}

func (c *IPAMController) Start(stop chan struct{}) {
	go c.acceptScheduleRequests(stop)
}

func (c *IPAMController) RegisterWith(f *utils.DataFeed) {
	f.RegisterForNotification(model.BlockKey{}, c.onUpdate)
	f.RegisterForNotification(model.ResourceKey{}, c.onUpdate)
	f.RegisterForSyncStatus(c.onStatusUpdate)
}

func (c *IPAMController) onStatusUpdate(s bapi.SyncStatus) {
	c.syncerUpdates <- s
}

func (c *IPAMController) onUpdate(update bapi.Update) {
	switch update.Key.(type) {
	case model.ResourceKey:
		switch update.KVPair.Key.(model.ResourceKey).Kind {
		case internalapi.KindNode, apiv3.KindIPPool, apiv3.KindIPReservation, apiv3.KindClusterInformation:
			c.syncerUpdates <- update.KVPair
		}
	case model.BlockKey:
		c.syncerUpdates <- update.KVPair
	}
}

func (c *IPAMController) OnKubernetesNodeDeleted(n *v1.Node) {
	log.WithField("node", n.Name).Debug("Kubernetes node deletion event")
	c.nodeDeletionChan <- struct{}{}
}

func (c *IPAMController) OnKubernetesPodDeleted(p *v1.Pod) {
	log.WithField("pod", p.Name).Debug("Kubernetes pod deletion event")
	c.podDeletionChan <- p
}

// fullScanNextSync marks the IPAMController for a full resync on the next syncIPAM call.
func (c *IPAMController) fullScanNextSync(reason string) {
	if c.fullSyncRequired {
		log.WithField("reason", reason).Debug("Full resync already pending")
		return
	}
	c.fullSyncRequired = true
	log.WithField("reason", reason).Info("Marking IPAM for full resync")
}

// acceptScheduleRequests is the main worker routine of the IPAM controller. It monitors
// the updates channel and triggers syncs.
func (c *IPAMController) acceptScheduleRequests(stopCh <-chan struct{}) {
	// Periodic sync ticker.
	period := 5 * time.Minute
	if c.config.LeakGracePeriod != nil {
		if c.config.LeakGracePeriod.Duration > 0 {
			period = c.config.LeakGracePeriod.Duration / 2
		}
	}
	t := time.NewTicker(period)
	log.Infof("Will run periodic IPAM sync every %s", period)

	for {
		// Wait until something wakes us up, or we are stopped.
		select {
		case <-c.nodeDeletionChan:
			logEntry := log.WithFields(log.Fields{"controller": "ipam", "type": "nodeDeletion"})
			utils.ProcessBatch(c.nodeDeletionChan, struct{}{}, nil, logEntry)

			// When one or more nodes are deleted, trigger a full sync to ensure that we release
			// their affinities.
			c.fullScanNextSync("Batch node deletion")
			kick(c.syncChan)
		case pod := <-c.podDeletionChan:
			logEntry := log.WithFields(log.Fields{"controller": "ipam", "type": "podDeletion"})
			utils.ProcessBatch(c.podDeletionChan, pod, c.allocationState.markDirtyPodDeleted, logEntry)
			kick(c.syncChan)
		case upd := <-c.syncerUpdates:
			logEntry := log.WithFields(log.Fields{"controller": "ipam", "type": "syncerUpdate"})
			utils.ProcessBatch(c.syncerUpdates, upd, c.handleUpdate, logEntry)
			kick(c.syncChan)
		case <-t.C:
			// Periodic IPAM sync, queue a full scan of the IPAM data.
			c.fullScanNextSync("periodic sync")

			log.Debug("Periodic IPAM sync")
			err := c.syncIPAM()
			if err != nil {
				log.WithError(err).Warn("Periodic IPAM sync failed")
			}
			log.Debug("Periodic IPAM sync complete")
		case <-c.syncChan:
			// Triggered IPAM sync.
			log.Debug("Triggered IPAM sync")
			err := c.syncIPAM()
			if err != nil {
				// For errors, tell the retry controller to schedule a retry. It will ensure at most
				// one retry is queued at a time, and also manage backoff.
				log.WithError(err).Warn("error syncing IPAM data")
				c.retryController.ScheduleRetry()
			} else {
				// Mark sync as a success.
				c.retryController.Success()
			}

			// Update prometheus metrics.
			c.updateMetrics()
			log.Debug("Triggered IPAM sync complete")
		case req := <-c.pauseRequestChannel:
			// For testing purposes - allow the tests to pause the main processing loop.
			log.Warn("Pausing main loop so tests can read state")
			req.pauseConfirmed <- struct{}{}
			<-req.doneChan
		case <-stopCh:
			return
		}
	}
}

// handleUpdate fans out proper handling of the update depending on the
// information in the update.
func (c *IPAMController) handleUpdate(upd any) {
	switch upd := upd.(type) {
	case bapi.SyncStatus:
		c.syncStatus = upd
		switch upd {
		case bapi.InSync:
			log.WithField("status", upd).Info("Syncer is InSync, kicking sync channel")
			kick(c.syncChan)
		}
		return
	case model.KVPair:
		switch upd.Key.(type) {
		case model.ResourceKey:
			switch upd.Key.(model.ResourceKey).Kind {
			case internalapi.KindNode:
				c.handleNodeUpdate(upd)
				return
			case apiv3.KindIPPool:
				c.handlePoolUpdate(upd)
				return
			case apiv3.KindIPReservation:
				// The shared tracker holds reservations. The update only has to trigger the sync that refreshes the metrics.
				return
			case apiv3.KindClusterInformation:
				c.handleClusterInformationUpdate(upd)
				return
			}
		case model.BlockKey:
			c.handleBlockUpdate(upd)
			return
		}
	}
	log.WithField("update", upd).Warn("Unexpected update received")
}

// handleBlockUpdate wraps up the logic to execute when receiving a block update.
func (c *IPAMController) handleBlockUpdate(kvp model.KVPair) {
	if kvp.Value != nil {
		c.onBlockUpdated(kvp)
	} else {
		c.onBlockDeleted(kvp.Key.(model.BlockKey))
	}
}

// handleNodeUpdate wraps up the logic to execute when receiving a node update.
func (c *IPAMController) handleNodeUpdate(kvp model.KVPair) {
	if kvp.Value != nil {
		n := kvp.Value.(*internalapi.Node)
		kn, err := getK8sNodeName(*n)
		if err != nil {
			log.WithError(err).Info("Unable to get corresponding k8s node name")
		}

		// Maintain mapping of Calico node to Kubernetes node. Ensure all Calico nodes have an entry in the map by
		// assigning a value of "" for nodes that are not orchestrated by Kubernetes.
		if current, ok := c.kubernetesNodesByCalicoName[n.Name]; !ok {
			log.Debugf("Add mapping calico node -> k8s node. %s -> %s", n.Name, kn)
			c.kubernetesNodesByCalicoName[n.Name] = kn
		} else if current != kn {
			log.Warnf("Update mapping calico node -> k8s node. %s -> %s (previously %s)", n.Name, kn, current)
			c.kubernetesNodesByCalicoName[n.Name] = kn
		}
	} else {
		cnode := kvp.Key.(model.ResourceKey).Name
		if _, ok := c.kubernetesNodesByCalicoName[cnode]; ok {
			log.Debugf("Remove mapping for calico node %s", cnode)
			delete(c.kubernetesNodesByCalicoName, cnode)
		}
	}
}

func (c *IPAMController) handlePoolUpdate(kvp model.KVPair) {
	key, ok := kvp.Key.(model.ResourceKey)
	if !ok {
		log.WithField("key", kvp.Key).Warn("Ignoring IP pool update with unexpected key type")
		return
	}
	poolName := key.Name
	if kvp.Value == nil {
		c.onPoolDeleted(poolName)
		return
	}

	// A Terminating pool keeps its metrics until it is gone, since the tracker keeps its blocks with it until then.
	c.onPoolUpdated(poolName)
}

// handleClusterInformationUpdate wraps the logic to execute when receiving a clusterinformation update.
func (c *IPAMController) handleClusterInformationUpdate(kvp model.KVPair) {
	if kvp.Value != nil {
		ci := kvp.Value.(*apiv3.ClusterInformation)
		if ci.Spec.DatastoreReady != nil {
			c.datastoreReady = *ci.Spec.DatastoreReady
		}
	} else {
		c.datastoreReady = false
	}
}

func (c *IPAMController) onBlockUpdated(kvp model.KVPair) {
	blockCIDR := kvp.Key.(model.BlockKey).CIDR.String()
	log.WithField("block", blockCIDR).Debug("Received block update")
	b := kvp.Value.(*model.AllocationBlock)

	// Include affinity if it exists. We want to track nodes even
	// if there are no IPs actually assigned to that node so that we can
	// release their affinity if needed.
	var n string
	if b.Affinity != nil {
		if after, ok := strings.CutPrefix(*b.Affinity, "host:"); ok {
			n = after
			c.nodesByBlock[blockCIDR] = n
			if _, ok := c.blocksByNode[n]; !ok {
				c.blocksByNode[n] = map[string]bool{}
			}
			c.blocksByNode[n][blockCIDR] = true
		}
	} else {
		// Affinity may have been removed.
		if n, ok := c.nodesByBlock[blockCIDR]; ok {
			delete(c.nodesByBlock, blockCIDR)
			delete(c.blocksByNode[n], blockCIDR)
			if len(c.blocksByNode[n]) == 0 {
				delete(c.blocksByNode, n)
			}
		}
	}

	// Update allocations contributed from this block.
	numAllocationsInBlock := 0
	currentAllocations := map[string]bool{}
	var earliestReleasedAt *metav1.Time
	for ord, idx := range b.Allocations {
		if idx == nil {
			// Not allocated.
			continue
		}
		numAllocationsInBlock++
		attr := b.Attributes[*idx]

		// Track the oldest cooldown IP in the block so the GC backstop knows when
		// this block becomes a candidate for deallocation.
		if attr.ReleasedAt != nil && (earliestReleasedAt == nil || attr.ReleasedAt.Before(earliestReleasedAt)) {
			earliestReleasedAt = attr.ReleasedAt
		}

		// If there is no handle, then skip this IP. We need the handle
		// in order to release the IP below.
		if attr.HandleID == nil {
			continue
		}
		handle := *attr.HandleID

		alloc := allocation{
			ip:             ordinalToIP(b, ord).String(),
			handle:         handle,
			attrs:          attr.ActiveOwnerAttrs,
			sequenceNumber: b.GetSequenceNumberForOrdinal(ord),
			block:          blockCIDR,
		}

		currentAllocations[alloc.id()] = true

		// Check if we already know about this allocation.
		if existing, ok := c.allocationsByBlock[blockCIDR][alloc.id()]; ok {
			if existing.sequenceNumber == alloc.sequenceNumber {
				continue
			}

			// The address was reallocated or changed owner. A new owner can be on another node, so re-register the
			// allocation rather than updating it in place; it starts out valid.
			c.releaseAllocation(existing)
		}

		// This is a new allocation.
		c.assignAllocation(blockCIDR, &alloc)
		log.WithFields(alloc.fields()).Debug("New IP allocation")
	}

	// Check if the block is empty and schedule it for GC if needed.
	// Skip blocks without an affinity, since these will be cleaned up when their last address is freed and
	// thus we don't need to do any explicit GC.
	delete(c.emptyBlocks, blockCIDR)
	if n != "" && numAllocationsInBlock == 0 {
		// The block is empty and affine to a node - add it to the emptyBlocks map. We'll check these blocks
		// later to see if they can be cleaned up.
		c.emptyBlocks[blockCIDR] = n
	} else if n != "" {
		// The block is assigned to a node and not empty - mark it as in-use, clearing any previous empty
		// status if it had been marked empty before.
		c.blockReleaseTracker.markInUse(blockCIDR)
	}

	// Remove any previously assigned allocations that have since been released.
	for id, alloc := range c.allocationsByBlock[blockCIDR] {
		if _, ok := currentAllocations[id]; !ok {
			c.releaseAllocation(alloc)
		}
	}

	// Track whether this block has IPs in cooldown so the GC backstop can skip
	// blocks that don't.
	if earliestReleasedAt != nil {
		c.coldBlocks[blockCIDR] = *earliestReleasedAt
	} else {
		delete(c.coldBlocks, blockCIDR)
	}

	// Finally, update the raw storage.
	c.allBlocks[blockCIDR] = kvp
}

func (c *IPAMController) onBlockDeleted(key model.BlockKey) {
	blockCIDR := key.CIDR.String()
	log.WithField("block", blockCIDR).Info("Received block delete")
	c.forgetBlock(blockCIDR)
}

// forgetBlock removes all cached state for a block. Every path that stops tracking a
// block - a block delete from the datastore, or an affinity release of an empty block
// in releaseUnusedBlocks - must funnel through here so the cache maps can't drift out
// of sync.
func (c *IPAMController) forgetBlock(blockCIDR string) {
	// Release any allocations the block contributed.
	for _, alloc := range c.allocationsByBlock[blockCIDR] {
		c.releaseAllocation(alloc)
	}
	delete(c.allocationsByBlock, blockCIDR)

	// Drop the block from its node, removing the node entry if it has no blocks left.
	if n := c.nodesByBlock[blockCIDR]; n != "" {
		delete(c.blocksByNode[n], blockCIDR)
		if len(c.blocksByNode[n]) == 0 {
			delete(c.blocksByNode, n)
		}
	}
	delete(c.allBlocks, blockCIDR)
	delete(c.nodesByBlock, blockCIDR)
	delete(c.emptyBlocks, blockCIDR)
	delete(c.coldBlocks, blockCIDR)

	c.blockReleaseTracker.onBlockDeleted(blockCIDR)
}

func (c *IPAMController) onPoolUpdated(poolName string) {
	if !c.pools.Contains(poolName) {
		registerMetricVectorsForPool(poolName)
		c.pools.Add(poolName)
	}
}

func (c *IPAMController) onPoolDeleted(poolName string) {
	unregisterMetricVectorsForPool(poolName)
	clearPoolMetrics(poolName)
	c.pools.Discard(poolName)
}

func (c *IPAMController) updateMetrics() {
	if !c.datastoreReady {
		log.Warn("datastore is locked, skipping metrics sync")
		return
	}

	// Skip if not currently InSync.
	if c.syncStatus != bapi.InSync {
		log.WithField("status", c.syncStatus).Debug("Syncer not currently InSync, skipping metrics sync.")
		return
	}

	log.Debug("Gathering latest IPAM state for metrics")

	// Keep track of various counts so that we can report them as metrics. These counts track legacy metrics by node.
	legacyBlocksByNode := map[string]int{}
	legacyBorrowedIPsByNode := map[string]int{}

	// The tracker decides which pool owns each block. A pool this controller has yet to see is skipped until it does.
	countsByPool := map[string]*accounting.Counts{unknownPoolLabel: c.tracker.SummarizeNoPool()}
	for poolName := range c.pools.All() {
		counts, ok := c.tracker.Summarize(poolName)
		if !ok {
			// The tracker has applied a delete still queued here, so the pool has nothing left to report.
			counts = &accounting.Counts{}
		}
		countsByPool[poolName] = counts
	}
	gcCandidatesByPool := c.countGCCandidatesByPool()

	for poolName, counts := range countsByPool {
		// These counts track pool-based gauges by node for the current pool.
		inUseAllocationsByNode := c.createZeroedMapForNodeValues(poolName)
		borrowedAllocationsByNode := c.createZeroedMapForNodeValues(poolName)
		gcCandidatesByNode := c.createZeroedMapForNodeValues(poolName)
		blocksByNode := map[string]int{}

		for node, n := range counts.BlocksByNode {
			blocksByNode[node] = n
		}
		if n := counts.NoAffinity + counts.VirtualAffinity; n > 0 {
			blocksByNode["no_affinity"] = n
		}
		for node, n := range blocksByNode {
			legacyBlocksByNode[node] += n
		}
		for node, n := range counts.AssignedByNode {
			if node == "" {
				node = unknownNodeLabel
			}
			inUseAllocationsByNode[node] += n
		}
		for node, n := range counts.BorrowedByNode {
			borrowedAllocationsByNode[node] += n
			legacyBorrowedIPsByNode[node] += n
		}
		for node, n := range gcCandidatesByPool[poolName] {
			gcCandidatesByNode[node] += n
		}

		// Update gauge values, resetting the values for the current pool
		updatePoolGaugeWithNodeValues(inUseAllocationGauges, poolName, inUseAllocationsByNode)
		updatePoolGaugeWithNodeValues(borrowedAllocationGauges, poolName, borrowedAllocationsByNode)
		updatePoolGaugeWithNodeValues(blocksGauges, poolName, blocksByNode)
		updatePoolGaugeWithNodeValues(gcCandidateGauges, poolName, gcCandidatesByNode)
	}

	// Update legacy gauges
	legacyAllocationsGauge.Reset()
	c.allocationState.iter(func(node string, allocations map[string]*allocation) {
		legacyAllocationsGauge.WithLabelValues(node).Set(float64(len(allocations)))
	})
	legacyBlocksGauge.Reset()
	for node, num := range legacyBlocksByNode {
		legacyBlocksGauge.WithLabelValues(node).Set(float64(num))
	}
	legacyBorrowedGauge.Reset()
	for node, num := range legacyBorrowedIPsByNode {
		legacyBorrowedGauge.WithLabelValues(node).Set(float64(num))
	}

	c.updatePoolMetrics()

	log.Debug("IPAM metrics updated")
}

// countGCCandidatesByPool counts candidate and confirmed leaks by pool label and node. Confirmed leaks are included in
// case something keeps them from being reclaimed as usual.
func (c *IPAMController) countGCCandidatesByPool() map[string]map[string]int {
	out := map[string]map[string]int{}
	c.allocationState.iter(func(_ string, allocations map[string]*allocation) {
		for _, a := range allocations {
			if !a.isCandidateLeak() && !a.isConfirmedLeak() {
				continue
			}
			node := a.node()
			if node == "" {
				node = unknownNodeLabel
			}
			pool := c.poolLabel(a.block)
			if out[pool] == nil {
				out[pool] = map[string]int{}
			}
			out[pool][node]++
		}
	})
	return out
}

// updatePoolMetrics publishes each pool's size and how much of it an IPReservation covers, including pool space no
// block has been carved from. The tracker's counts are the ones `calicoctl ipam show` reports.
func (c *IPAMController) updatePoolMetrics() {
	for poolName := range c.pools.All() {
		counts, ok := c.tracker.Summarize(poolName)
		if !ok {
			// Its CIDR is unparseable, or the tracker has applied a delete still queued here.
			continue
		}
		size, _ := new(big.Float).SetInt(counts.Total).Float64()
		poolSizeGauge.With(prometheus.Labels{"ippool": poolName}).Set(size)
		reserved, _ := new(big.Float).SetInt(counts.Reserved).Float64()
		poolReservedGauge.With(prometheus.Labels{"ippool": poolName}).Set(reserved)
	}
}

// releaseUnusedBlocks looks at known empty blocks, and releases their affinity
// if appropriate. A block is a candidate for having its affinity released if:
//
// - The block is empty.
// - The block's node has at least one other affine block.
// - The node is not currently undergoing a migration from Flannel
//
// A block will only be released if it has been in this state for longer than the configured
// grace period, which defaults to 15m.
func (c *IPAMController) releaseUnusedBlocks() error {
	for blockCIDR, node := range c.emptyBlocks {
		logc := log.WithFields(log.Fields{"blockCIDR": blockCIDR, "node": node})
		nodeBlocks := c.blocksByNode[node]
		if len(nodeBlocks) <= 1 {
			continue
		}

		// During a Flannel migration, we can only migrate blocks affined to nodes that have already undergone the migration
		migrating, err := c.nodeIsBeingMigrated(node)
		if err != nil {
			logc.WithError(err).Warn("Failed to check if node is being migrated from Flannel, skipping affinity release")
			c.blockReleaseTracker.markInUse(blockCIDR)
			continue
		}
		if migrating {
			logc.Info("Node affined to block is currently undergoing a migration from Flannel, skipping affinity release")
			c.blockReleaseTracker.markInUse(blockCIDR)
			continue
		}

		// Block is a candidate for GC. We don't want to release it immediately after it is created, since there is a
		// small but valid window when allocating an IP that can result in an empty block. Make sure this block is empty
		// for the duration of the grace period before deletion.
		if !c.blockReleaseTracker.markEmpty(blockCIDR) {
			logc.Debug("Block is empty, but still within grace period")
			continue
		}

		// Find the actual block object.
		block, ok := c.allBlocks[blockCIDR]
		if !ok {
			logc.Warn("Couldn't find empty block in cache, skipping affinity release")
			continue
		}

		// We can release the empty one.
		logc.Infof("Releasing affinity for empty block (node has %d total blocks)", len(nodeBlocks))
		err = c.client.IPAM().ReleaseBlockAffinity(context.TODO(), block.Value.(*model.AllocationBlock), true)
		if err != nil {
			logc.WithError(err).Warn("unable or unwilling to release affinity for block")
			continue
		}

		// Update internal state. We released affinity on an empty block, and so it will
		// have been deleted. Forgetting the block updates blocksByNode, which matters in
		// case there are other empty blocks affine to the node, so that we don't
		// accidentally release all of the node's blocks.
		c.forgetBlock(blockCIDR)
	}
	return nil
}

// checkAllocations scans Calico IPAM and determines if any IPs appear to be leaks, and if any nodes should have their
// block affinities released.
//
// An IP allocation is a candidate for GC when:
// - The referenced pod does not exist in the k8s API.
// - The referenced pod exists, but has a mismatched IP.
//
// An IP allocation is confirmed for GC when:
// - It has been a leak candidate for >= the grace period.
// - It is a leak candidate and it's node has been deleted.
//
// A node's affinities should be released when:
// - The node no longer exists in the Kubernetes API, AND
// - There are no longer any IP allocations on the node, OR
// - The remaining IP allocations on the node are all determined to be leaked IP addresses.
func (c *IPAMController) checkAllocations() ([]string, error) {
	defer logIfSlow(time.Now(), "Allocation scan complete")

	// For each node present in IPAM, if it doesn't exist in the Kubernetes API then we
	// should consider it a candidate for cleanup.
	nodesToCheck := map[string]map[string]*allocation{}

	if c.fullSyncRequired {
		// If a full sync is required, we need to consider all nodes in the IPAM cache - not just the ones that
		// have changed since the last sync. This is a more expensive operation, so we only do it periodically.
		log.Info("Performing a full scan of IPAM allocations to check for leaks and redundant affinities")

		for _, node := range c.nodesByBlock {
			// For each affine block, add an entry. This makes sure we consider them even
			// if they have no allocations.
			nodesToCheck[node] = nil
		}

		// Add in allocations for any nodes that have them.
		c.allocationState.iter(func(node string, allocations map[string]*allocation) {
			nodesToCheck[node] = allocations
		})

		// Clear the full sync flag.
		c.fullSyncRequired = false
	} else {
		log.Debug("Checking dirty nodes for leaks and redundant affinities")

		// Collect allocation state for all nodes that have changed since the last sync.
		c.allocationState.iterDirty(func(node string, allocations map[string]*allocation) {
			log.WithField("node", node).Debug("Node is dirty, checking for leaks")
			nodesToCheck[node] = allocations
		})
	}

	// nodesToRelease tracks nodes that exist in Calico IPAM, but do not exist in the Kubernetes API.
	// These nodes should have all of their block affinities released.
	nodesToRelease := []string{}

	for cnode, allocations := range nodesToCheck {
		if cnode == stoppedVMNode {
			c.checkStoppedVMAllocations(allocations)
			c.allocationState.markClean(cnode, "stopped VM addresses checked")
			continue
		}

		// Lookup the corresponding Kubernetes node for each Calico node we found in IPAM.
		// In KDD mode, these are identical. However, in etcd mode its possible that the Calico node has a
		// different name from the Kubernetes node.
		// In KDD mode, if the Node has been deleted from the Kubernetes API, this may be an empty string.
		knode, err := c.kubernetesNodeForCalico(cnode)
		if err != nil {
			if _, ok := err.(*ErrorNotKubernetes); !ok {
				log.Debug("Skipping non-kubernetes node")
			} else {
				log.WithError(err).Warnf("Failed to lookup corresponding node, skipping %s", cnode)
			}
			c.allocationState.markClean(cnode, "node lookup skipped")
			continue
		}
		logc := log.WithFields(log.Fields{"calicoNode": cnode, "k8sNode": knode})

		// If we found a corresponding k8s node name, check to make sure it is gone. If we
		// found no corresponding node, then we're good to clean up any allocations.
		// We'll check each allocation to make sure it comes from Kubernetes (or is a tunnel address)
		// before cleaning it up below.
		kubernetesNodeExists := false
		if knode != "" && c.nodeExists(knode) {
			logc.Debug("Node still exists")
			kubernetesNodeExists = true
		}
		logc.Debug("Checking node")

		// Tunnel addresses are special - they should only be marked as a leak if the node itself
		// is deleted, and there are no other valid allocations on the node. Keep track of them
		// in this slice so we can mark them for GC when we decide if the node should be cleaned up
		// or not.
		tunnelAddresses := []*allocation{}

		// To increase our confidence, go through each IP address and
		// check to see if the pod it references exists. If all the pods on that node are gone,
		// we can delete it. If any pod still exists, we skip this node. We want to be
		// extra sure that the node is gone before we clean it up.
		canDelete := true
		for _, a := range allocations {
			// Set the Kubernetes node field now that we know the kubernetes node name
			// for this allocation.
			a.knode = knode

			logc = log.WithFields(a.fields())
			if a.isWindowsReserved() {
				// Windows reserved IPs don't need garbage collection. They get released automatically when
				// the block is released.
				logc.Debug("Skipping Windows reserved IP address")
				continue
			}

			if !a.isPodIP() && !a.isTunnelAddress() && !a.isVMAllocation() {
				// Skip any allocations which are not a Kubernetes pod, a KubeVirt VM, or a node's
				// IPIP, VXLAN or Wireguard address. In practice, we don't expect these, but they might exist.
				// When they do, they will need to be released outside of this controller in order for
				// the block to be cleaned up.
				logc.Info("IP allocation on node is from an unknown source. Will be unable to cleanup block until it is removed.")
				canDelete = false
				continue
			}

			if a.isTunnelAddress() {
				// Handle tunnel addresses below.
				tunnelAddresses = append(tunnelAddresses, a)
				continue
			}

			verdict := c.judgeAllocation(a, true)
			if verdict == allocationInUse {
				// Allocation is still valid. We can't cleanup the node yet, even
				// if it appears to be deleted, because the allocation's validity breaks
				// our confidence.
				canDelete = false
				a.markValid()
				continue
			} else if !kubernetesNodeExists && verdict == allocationOwnerGone {
				// The allocation is NOT valid, we can skip the candidacy stage.
				// We know this with confidence because:
				// - The node the allocation belongs to no longer exists.
				// - The pod owning this allocation no longer exists.
				a.markConfirmedLeak()
			} else if a.isVMAllocation() {
				// VM/VMI allocation with no backing VM or standalone VMI.
				a.markLeak(c.vmGracePeriod())
			} else if c.config.LeakGracePeriod != nil {
				// The allocation is NOT valid, but the Kubernetes node still exists, so our confidence is lower.
				// Mark as a candidate leak. If this state remains, it will switch
				// to confirmed after the grace period.
				a.markLeak(c.config.LeakGracePeriod.Duration)
			}

			if !kubernetesNodeExists && !a.isConfirmedLeak() {
				// The owner still exists, so this leak waits out the grace period in case the
				// node lookup missed a live node. The node's affinities wait with it.
				canDelete = false
			}
			c.indexConfirmedLeak(a)
		}

		if !kubernetesNodeExists {
			if !canDelete {
				// There are still valid allocations on the node.
				logc.Infof("Can't cleanup node yet - IPs still in use on this node")
				c.allocationState.markClean(cnode, "allocations still in use")
				continue
			}

			// A stopped VM's address and an address borrowed by another node's pod outlive the
			// node, and releasing affinity fails while they remain. Wait until they are freed.
			if a := c.addressOwnedElsewhereInBlocksOf(cnode); a != nil {
				log.WithField("calicoNode", cnode).WithFields(a.fields()).Info("Can't cleanup node yet - its blocks hold an address it doesn't own")
				c.allocationState.markClean(cnode, "blocks hold addresses owned elsewhere")
				continue
			}

			// Mark the node's tunnel addresses as confirmed leaks for GC.
			for _, a := range tunnelAddresses {
				a.markConfirmedLeak()
				c.confirmedLeaks[a.id()] = a
			}

			// The node is ready to have its IPAM affinities released. It exists in Calico IPAM, but
			// not in the Kubernetes API. Additionally, we've checked that there are no
			// outstanding valid allocations on the node. Leave the node dirty — it will be
			// marked clean by releaseNodes once cleanup succeeds.
			nodesToRelease = append(nodesToRelease, cnode)
		} else {
			// Node still exists in Kubernetes, we've finished checking it.
			c.allocationState.markClean(cnode, "node still exists in Kubernetes")
		}
	}
	return nodesToRelease, nil
}

// addressOwnedElsewhereInBlocksOf returns an address in one of the node's affine blocks that the node doesn't own, or
// nil when there is none. A stopped VM's address and an address another node borrowed are both filed away from the
// block's node, and the block can't lose its affinity while either is allocated. Windows reserved addresses don't
// count, since releasing the block's affinity frees them.
func (c *IPAMController) addressOwnedElsewhereInBlocksOf(node string) *allocation {
	for block := range c.blocksByNode[node] {
		for _, a := range c.allocationsByBlock[block] {
			if a.node() != node && !a.isWindowsReserved() {
				return a
			}
		}
	}
	return nil
}

// checkStoppedVMAllocations checks the addresses of stopped VMs, which no node holds. Each is kept while its VM or a
// standalone VMI exists, and released after the VM grace period once neither does. With no node behind them, a node
// deletion doesn't cut that grace period short, though the deleted node keeps its block affinities until they go.
func (c *IPAMController) checkStoppedVMAllocations(allocations map[string]*allocation) {
	for _, a := range allocations {
		if c.allocationIsValid(a, true) {
			a.markValid()
		} else {
			a.markLeak(c.vmGracePeriod())
		}
		c.indexConfirmedLeak(a)
	}
}

// vmGracePeriod is how long a VM allocation with no backing VM or standalone VMI waits before it's a confirmed leak.
// It tolerates the gap while a VM restarts, migrates or is recreated, and a longer LeakGracePeriod still wins.
func (c *IPAMController) vmGracePeriod() time.Duration {
	if c.config.LeakGracePeriod != nil && c.config.LeakGracePeriod.Duration > c.vmRecreationGracePeriod {
		return c.config.LeakGracePeriod.Duration
	}
	return c.vmRecreationGracePeriod
}

// indexConfirmedLeak keeps confirmedLeaks in step with the allocation's state after a check.
func (c *IPAMController) indexConfirmedLeak(a *allocation) {
	if a.isConfirmedLeak() {
		c.confirmedLeaks[a.id()] = a
	} else if _, ok := c.confirmedLeaks[a.id()]; ok {
		log.WithFields(a.fields()).Info("Leaked IP has been resurrected")
		delete(c.confirmedLeaks, a.id())
	}
}

// allocationVerdict is the IPAM GC's judgment of whether an allocation is still in use.
type allocationVerdict int

const (
	// allocationInUse means the allocation's owner still uses it, or that can't be ruled out.
	allocationInUse allocationVerdict = iota

	// allocationOwnerGone means the pod or VM the allocation was made for doesn't exist.
	allocationOwnerGone

	// allocationUnused means the owner exists but doesn't use the allocation.
	allocationUnused
)

// allocationIsValid returns true if the allocation is still in use, and false if the allocation
// appears to be leaked.
func (c *IPAMController) allocationIsValid(a *allocation, preferCache bool) bool {
	return c.judgeAllocation(a, preferCache) == allocationInUse
}

// judgeAllocation decides whether the allocation is still in use and, if it isn't, whether its
// owner is gone. The distinction matters on a node that can't be found: only an allocation whose
// owner is gone can skip the leak grace period there, since a node lookup can miss a live node.
func (c *IPAMController) judgeAllocation(a *allocation, preferCache bool) allocationVerdict {
	ns := a.attrs[ipam.AttributeNamespace]
	pod := a.attrs[ipam.AttributePod]
	logc := log.WithFields(a.fields())

	if a.isTunnelAddress() {
		// Tunnel addresses are only valid if the hosting node still exists.
		if a.knode != "" {
			return allocationInUse
		}
		return allocationOwnerGone
	}

	// Handle VMI-based allocations
	if a.isVMAllocation() {
		if c.isVMAllocationValid(a) {
			return allocationInUse
		}
		return allocationOwnerGone
	}

	if ns == "" || pod == "" {
		// Allocation is either not a pod address, or it pre-dates the use of these
		// attributes. Assume it's a valid allocation since we can't perform our
		// confidence checks below.
		logc.Debug("IP allocation is missing metadata, cannot confirm or deny validity. Assume valid.")
		return allocationInUse
	}

	// Query the pod referenced by this allocation. If preferCache is true, then check the cache first.
	var err error
	var p *v1.Pod
	if preferCache {
		logc.Debug("Checking cache for pod")
		p, err = c.podLister.Pods(ns).Get(pod)
	} else {
		logc.Debug("Querying Kubernetes API for pod")
		p, err = c.clientset.CoreV1().Pods(ns).Get(context.Background(), pod, metav1.GetOptions{})
	}
	if err != nil {
		if !errors.IsNotFound(err) {
			log.WithError(err).Warn("Failed to query pod, assume it exists and allocation is valid")
			return allocationInUse
		}
		// Pod not found. Assume this is a leak.
		logc.Debug("Pod not found, assume it's a leak")
		return allocationOwnerGone
	}

	// Kubelet tears down every sandbox of a pod in a terminal phase, so none of its
	// allocations can still be in use.
	if p.Status.Phase == v1.PodSucceeded || p.Status.Phase == v1.PodFailed {
		logc.WithField("phase", p.Status.Phase).Debug("Pod has terminated. Allocation no longer valid")
		return allocationUnused
	}

	// Check to see if the pod actually has the IP in question. Gate based on the presence of the
	// status field, which is populated by kubelet.
	if p.Status.PodIP == "" || len(p.Status.PodIPs) == 0 {
		// A pod whose sandboxes keep failing never reports an IP but collects an allocation per
		// attempt. The containerID annotation is trusted only here, since a slow ADD from an
		// abandoned sandbox can overwrite it.
		if !fromReplacedSandbox(a, p) {
			log.Debugf("Pod IP has not yet been reported, consider allocation valid")
			return allocationInUse
		}

		// The CNI plugin carries an endpoint's addresses across sandboxes, so a replaced
		// sandbox's address stays in use while the pod's IP annotations list it.
		logc.Debug("Allocation belongs to a replaced sandbox, checking the pod's annotated IPs")
	}

	// Convert the pod to a workload endpoint. This takes advantage of the IP
	// gathering logic already implemented in the converter, and handles exceptional cases like
	// additional WEPs attached to Multus networks.
	conv := conversion.NewConverter()
	kvps, err := conv.PodToWorkloadEndpoints(p)
	if err != nil {
		log.WithError(err).Warn("Failed to parse pod into WEP, consider allocation valid.")
		return allocationInUse
	}

	for _, kvp := range kvps {
		if kvp == nil || kvp.Value == nil {
			// Shouldn't hit this branch, but better safe than sorry.
			logc.Warn("Pod converted to nil WorkloadEndpoint")
			continue
		}
		wep := kvp.Value.(*internalapi.WorkloadEndpoint)
		for _, nw := range wep.Spec.IPNetworks {
			ip, _, err := net.ParseCIDR(nw)
			if err != nil {
				logc.WithError(err).Error("Failed to parse WEP IP, assume allocation is valid")
				return allocationInUse
			}
			allocIP := net.ParseIP(a.ip)
			if allocIP == nil {
				logc.WithField("ip", a.ip).Error("Failed to parse IP, assume allocation is valid")
				return allocationInUse
			}

			if allocIP.Equal(ip) {
				// Found a match.
				logc.Debugf("Pod has matching IP, allocation is valid")
				return allocationInUse
			}
		}
	}

	logc.Debugf("Allocated IP no longer in-use by pod")
	return allocationUnused
}

// fromReplacedSandbox reports whether the allocation was made for a sandbox other than the
// pod's current one. The CNI plugin records the current sandbox's container ID on the pod at
// every ADD and leaves it in place on DEL, so an allocation whose handle names a different
// container ID belongs to a sandbox kubelet has replaced.
func fromReplacedSandbox(a *allocation, p *v1.Pod) bool {
	current := p.Annotations[conversion.AnnotationContainerID]
	if current == "" {
		return false
	}
	sandbox, ok := ipam.ParsePodHandleIDAnyNetwork(a.handle)
	return ok && sandbox.ContainerID != current
}

// isVMAllocationValid checks whether the backing VM or standalone VMI for
// a VMI-type IP allocation still exists. Returns true on any error or missing
// data to avoid incorrectly releasing in-use IPs.
func (c *IPAMController) isVMAllocationValid(a *allocation) bool {
	logc := log.WithFields(a.fields())

	vmIndexer := c.deferredInformers.VMIndexer()
	vmiIndexer := c.deferredInformers.VMInstanceIndexer()
	if vmIndexer == nil || vmiIndexer == nil {
		logc.Debug("KubeVirt informers not available, assuming VM allocation is valid")
		return true
	}

	if !a.hasOwner() {
		// A stopped VM's address has no owner, so its handle is all that names the VM.
		for key := range vmKeysForHandle(a.handle, vmIndexer, vmiIndexer) {
			if vmBacksKey(logc, key, vmIndexer, vmiIndexer) {
				return true
			}
		}
		logc.Debug("No VM or standalone VMI matches the allocation's handle")
		return false
	}

	// If we can't reason about it, don't GC it.
	// (We can tighten this later once attrs are guaranteed.)
	ns := a.attrs[ipam.AttributeNamespace]
	vmiName := a.attrs[ipam.AttributeVMIName]
	if ns == "" || vmiName == "" {
		logc.Debug("Insufficient data to validate VMI allocation, assuming valid")
		return true
	}
	return vmBacksKey(logc, cache.NewObjectName(ns, vmiName).String(), vmIndexer, vmiIndexer)
}

// vmKeysForHandle yields the cache key of each VM or VMI that CNI could have given the handle. Usually the
// namespace and name can be read back out of it. A long pair is hashed into the handle instead, so that form is
// matched by rebuilding the handle of every VM and VMI in the caches.
func vmKeysForHandle(handle string, indexers ...cache.Indexer) iter.Seq[string] {
	return func(yield func(string) bool) {
		for network := range vmipam.VMHandleNetworks(handle) {
			suffix := handle[len(network)+len(vmipam.VMHandleInfix):]

			// A namespace has no dots, so the first one ends it.
			if ns, name, ok := strings.Cut(suffix, "."); ok {
				if vmipam.CreateVMHandleID(network, ns, name) == handle && !yield(cache.NewObjectName(ns, name).String()) {
					return
				}
				continue
			}

			for _, indexer := range indexers {
				for _, key := range indexer.ListKeys() {
					ns, name, err := cache.SplitMetaNamespaceKey(key)
					if err != nil {
						log.WithError(err).WithField("key", key).Warn("Unable to parse KubeVirt cache key")
						continue
					}
					if vmipam.CreateVMHandleID(network, ns, name) == handle && !yield(key) {
						return
					}
				}
			}
		}
	}
}

// vmBacksKey is whether a VirtualMachine, or a VMI no VirtualMachine owns, exists in the caches under the key.
// A VMI whose VirtualMachine is gone is only awaiting deletion, so it doesn't count. A failed lookup counts as
// existing, so an in-use address is never released on a cache error.
func vmBacksKey(logc *log.Entry, key string, vmIndexer, vmiIndexer cache.Indexer) bool {
	logc = logc.WithField("vm", key)

	// Check if the VM exists in the informer cache.
	_, vmExists, err := vmIndexer.GetByKey(key)
	if err != nil {
		logc.WithError(err).Error("Failed to look up VM in cache, assuming allocation is valid")
		return true
	}
	if vmExists {
		logc.Debug("VM found, allocation is valid")
		return true
	}

	// VM not found — check if a standalone VMI (not owned by a VM) exists.
	// If the VMI has a VM ownerReference but the VM is already gone, the VMI
	// is just awaiting garbage collection and is not evidence of a valid allocation.
	obj, vmiExists, err := vmiIndexer.GetByKey(key)
	if err != nil {
		logc.WithError(err).Warn("Failed to look up VMI in cache, assuming allocation is valid")
		return true
	}
	if vmiExists {
		vmi, ok := obj.(*kubevirtv1.VirtualMachineInstance)
		if !ok {
			logc.Warn("Unexpected object type in VMI cache, assuming allocation is valid")
			return true
		}
		if !hasVMOwner(vmi) {
			logc.Debug("Standalone VMI found, allocation is valid")
			return true
		}
		logc.Debug("VMI found but owned by a deleted VM, not treating as valid")
	}

	logc.Debug("Neither VM nor standalone VMI found")
	return false
}

// hasVMOwner returns true if the VMI has an ownerReference pointing to a VirtualMachine.
func hasVMOwner(vmi *kubevirtv1.VirtualMachineInstance) bool {
	for i := range vmi.OwnerReferences {
		if vmi.OwnerReferences[i].Kind == "VirtualMachine" {
			return true
		}
	}
	return false
}

func (c *IPAMController) syncIPAM() error {
	defer logIfSlow(time.Now(), "IPAM sync complete")

	if !c.datastoreReady {
		log.Warn("datastore is locked, skipping ipam sync")
		return nil
	}

	// Skip if not currently InSync.
	if c.syncStatus != bapi.InSync {
		log.WithField("status", c.syncStatus).Debug("Syncer not currently InSync, skipping IPAM sync.")
		return nil
	}

	log.Debug("Synchronizing IPAM data")

	// Scan known allocations, determining if there are any IP address leaks
	// or nodes that should have their block affinities released. Each node is
	// individually marked clean in the dirty set as it is processed, so an early
	// return here only leaves unprocessed nodes dirty for retry.
	nodesToRelease, err := c.checkAllocations()
	if err != nil {
		return err
	}

	// Release all confirmed leaks. Leaks are confirmed in checkAllocations() above.
	err = c.garbageCollectKnownLeaks()
	if err != nil {
		return err
	}

	// Run GC on all known blocks to deallocate IPs that have been released more than
	// MinIPReclaimAgeSeconds ago.
	err = c.garbageCollectColdIPs()
	if err != nil {
		return err
	}

	// Release any block affinities for empty blocks that are no longer needed.
	// This ensures Nodes don't hold on to blocks that are no longer in use, allowing them to
	// to be claimed elsewhere.
	err = c.releaseUnusedBlocks()
	if err != nil {
		return err
	}

	// Delete any nodes that we determined can be removed in checkAllocations. These
	// nodes are no longer in the Kubernetes API, and have no valid allocations, so can be cleaned up entirely
	// from Calico IPAM. Successfully released nodes are marked clean inside releaseNodes;
	// failed nodes remain dirty and will be retried on the next sync.
	failedNodes := c.releaseNodes(nodesToRelease)
	log.Debug("IPAM sync completed")

	// If there is remaining work, return an error so the retry controller schedules
	// the next sync with exponential backoff, avoiding tight-loop retries.
	if len(failedNodes) > 0 || len(c.confirmedLeaks) > 0 {
		return fmt.Errorf("work remaining: %d nodes, %d confirmed leaks", len(failedNodes), len(c.confirmedLeaks))
	}
	return nil
}

// leakToRelease is a confirmed leak with its pool label taken before release. Releasing a block's last address deletes
// the block, and the tracker can drop it before the metric is counted.
type leakToRelease struct {
	alloc *allocation
	pool  string
}

// garbageCollectKnownLeaks checks all known allocations and garbage collects any confirmed leaks.
func (c *IPAMController) garbageCollectKnownLeaks() error {
	defer logIfSlow(time.Now(), "Leak GC complete")

	// limit the number of concurrent IPs we attempt to release at once.
	maxBatchSize := 10000

	var opts []ipam.ReleaseOptions
	leaks := map[string]leakToRelease{}
	for id, a := range c.confirmedLeaks {
		logc := log.WithFields(a.fields())

		// Final check that the allocation is leaked. We prefer the cache when the hosting node has been
		// deleted, as we're reasonably confident this is a leak. Otherwise, we go to the API server directly for extra confidence
		// that the Pod is actually gone.
		if c.allocationIsValid(a, a.knode == "") {
			logc.Info("Leaked IP has been resurrected after querying latest state")
			delete(c.confirmedLeaks, id)
			a.markValid()
			continue
		}

		// Ensure that all of the IPs with this handle are in fact leaked.
		if !c.handleTracker.isConfirmedLeak(a.handle) {
			logc.Debug("Some IPs with this handle are still valid, skipping")
			continue
		}

		opts = append(opts, a.ReleaseOptions())
		leaks[a.ReleaseOptions().Address] = leakToRelease{alloc: a, pool: c.poolLabel(a.block)}

		if len(opts) >= maxBatchSize {
			break
		}
	}

	if len(opts) == 0 {
		// Nothing to do.
		return nil
	}

	// By releasing multiple IPs at once, we can reduce the number of API calls the underlying IPAM code needs to make
	// in order to release the IPs. This is especially apparent when there are multple IP addresses from the same block
	// that must be released, as they can all be released in a single API call to update the block.
	log.WithField("num", len(opts)).Info("Garbage collecting leaked IP addresses")
	_, releasedOpts, err := c.client.IPAM().ReleaseIPs(context.TODO(), opts...)

	// First, go through the returned options and update allocation state. These are the IPs that were successfully
	// released, or were unallocated to begin with. In either case, we can mark them as released.
	for _, opt := range releasedOpts {
		// Find the allocation that matches these release options.
		leak, ok := leaks[opt.Address]
		if !ok {
			log.WithField("opt", opt).Fatalf("BUG: unable to find allocation for release options: %+v", leaks)
		}
		a := leak.alloc
		logc := log.WithFields(a.fields())

		// No longer a leak. Update in-memory allocation tracking so we're not dependent on
		// receiving the update from the syncer (which we will do eventually; this is just cleaner).
		c.releaseAllocation(a)
		incrementReclamationMetric(leak.pool, a.node())

		logc.Info("Successfully garbage collected leaked IP address")
		delete(leaks, opt.Address)
	}

	// Note any leaks that we couldn't release.
	for _, leak := range leaks {
		logc := log.WithFields(leak.alloc.fields())
		logc.Warn("Leaked IP address was not successfully garbage collected")
	}

	// Check the error.
	if err != nil {
		if _, ok := err.(cerrors.ErrorResourceDoesNotExist); !ok {
			log.WithError(err).Warn("Failed to garbage collect one or more leaked IP addresses")
			return err
		}
	}
	return nil
}

// garbageCollectColdIPs deallocates IPs whose cooldown has elapsed, writing back any
// block that was modified. It is a backstop for blocks that see no further allocation
// activity, since read-time GC only persists on write paths. Only blocks with IPs in
// cooldown are visited, and only once their oldest cooldown IP has finished cooling
// down, so the common case where nothing is cooling down does no work.
func (c *IPAMController) garbageCollectColdIPs() error {
	if len(c.coldBlocks) == 0 {
		return nil
	}
	defer logIfSlow(time.Now(), "Block GC complete")

	ctx, cancelCtx := context.WithTimeout(context.TODO(), 10*time.Second)
	defer cancelCtx()

	ipamConfig, err := c.client.IPAM().GetIPAMConfig(ctx)
	if err != nil {
		return err
	}

	cooldown := time.Duration(ipamConfig.IPCooldownSeconds) * time.Second
	now := time.Now()
	for cidr, earliestReleasedAt := range c.coldBlocks {
		if earliestReleasedAt.Add(cooldown).After(now) {
			// The oldest cooldown IP in this block hasn't finished cooling down yet.
			log.WithField("block", cidr).Debug("Block has IPs in cooldown but none are ready to deallocate yet")
			continue
		}
		kvp, ok := c.allBlocks[cidr]
		if !ok {
			// coldBlocks should always be a subset of allBlocks; see assertConsistentState.
			log.WithField("block", cidr).Warn("Block tracked as having cooldown IPs is missing from the block cache")
			continue
		}
		if err := c.client.IPAM().GarbageCollectColdIPs(ctx, ipamConfig, &kvp); err != nil {
			switch err.(type) {
			case cerrors.ErrorResourceUpdateConflict, cerrors.ErrorResourceDoesNotExist:
				// Our cached copy of the block is stale. Don't fail the whole sync;
				// the syncer will deliver the fresh state and the block will be GC'd on a subsequent sync.
				log.WithError(err).WithField("block", cidr).Debug("Skipping cold IP GC for stale block")
				continue
			}
			return err
		}
	}
	return nil
}

// releaseNodes attempts to release IPAM affinities for the given nodes. Returns the
// list of nodes that failed cleanup so they can be retried on the next sync.
func (c *IPAMController) releaseNodes(nodes []string) []string {
	if len(nodes) == 0 {
		return nil
	}

	log.WithField("num", len(nodes)).Info("Found a batch of nodes to release")
	var failedNodes []string
	for _, cnode := range nodes {
		logc := log.WithField("node", cnode)
		logc.Info("Cleaning up IPAM affinities for deleted node")
		if err := c.cleanupNode(cnode); err != nil {
			logc.WithError(err).Warnf("Error cleaning up node, will retry on next sync")
			failedNodes = append(failedNodes, cnode)
		} else {
			c.allocationState.markClean(cnode, "node released successfully")
		}
	}
	return failedNodes
}

func (c *IPAMController) cleanupNode(cnode string) error {
	// At this point, we've verified that the node isn't in Kubernetes and that all the allocations
	// are tied to pods which don't exist anymore. Clean up any allocations which may still be laying around.
	logc := log.WithField("calicoNode", cnode)

	affinityCfg := ipam.AffinityConfig{
		AffinityType: ipam.AffinityTypeHost,
		Host:         cnode,
	}

	if err := c.client.IPAM().ReleaseHostAffinities(context.TODO(), affinityCfg, true); err != nil {
		logc.WithError(err).Errorf("Failed to release block affinities for node")
		return err
	}

	clearReclaimedIPCountForNode(cnode)

	logc.Debug("Released all affinities for node")
	return nil
}

// nodeExists returns true if the given node still exists in the Kubernetes API.
func (c *IPAMController) nodeExists(knode string) bool {
	_, err := c.nodeLister.Get(knode)
	if err != nil {
		if errors.IsNotFound(err) {
			return false
		}
		log.WithError(err).Warn("Failed to query node, assume it exists")
	}
	return true
}

// nodeIsBeingMigrated looks up a Kubernetes node for a Calico node and checks,
// if it is marked by the flannel-migration controller to undergo migration.
func (c *IPAMController) nodeIsBeingMigrated(name string) (bool, error) {
	// Find the Kubernetes node referenced by the Calico node
	kname, err := c.kubernetesNodeForCalico(name)
	if err != nil {
		return false, err
	}
	// Get node to inspect labels
	node, err := c.nodeLister.Get(kname)
	if err != nil {
		if errors.IsNotFound(err) { // Node doesn't exist, so isn't being migrated.
			return false, nil
		}
		return false, fmt.Errorf("failed to check node for migration status: %w", err)
	}

	for labelName, labelVal := range node.Labels {
		// Check against labels used by the migration controller
		for migrationLabelName, migrationLabelValue := range flannelmigration.NodeNetworkCalico {
			// Only the label value "calico" specifies a migrated node where we can release the affinity
			if labelName == migrationLabelName && labelVal != migrationLabelValue {
				return true, nil
			}
		}
	}

	return false, nil
}

// kubernetesNodeForCalico returns the name of the Kubernetes node that corresponds to this Calico node.
// This function returns an empty string if no corresponding node could be found.
// Returns ErrorNotKubernetes if the given Calico node is not a Kubernetes node.
func (c *IPAMController) kubernetesNodeForCalico(cnode string) (string, error) {
	// Check if we have the node name cached.
	if kn, ok := c.kubernetesNodesByCalicoName[cnode]; ok && kn != "" {
		return kn, nil
	}
	log.WithField("cnode", cnode).Debug("Node not in cache, look it up in the API")

	// If we can't find a matching Kubernetes node, try looking up the Calico node explicitly,
	// since it's theoretically possible the kubernetesNodesByCalicoName is just running behind the actual state of the
	// data store.
	calicoNode, err := c.client.Nodes().Get(context.TODO(), cnode, options.GetOptions{})
	if err != nil {
		if _, ok := err.(cerrors.ErrorResourceDoesNotExist); ok {
			log.WithError(err).Info("Calico Node referenced in IPAM data does not exist")
			return "", nil
		}
		log.WithError(err).Warn("failed to query Calico Node referenced in IPAM data")
		return "", err
	}

	// Try to pull the k8s name from the retrieved Calico node object. If there is no match,
	// this will return an ErrorNotKubernetes, indicating the node should be ignored.
	return getK8sNodeName(*calicoNode)
}

func incrementReclamationMetric(pool, node string) {
	if node == "" {
		node = unknownNodeLabel
	}
	gcReclamationsCounter := gcReclamationCounters[pool]
	if gcReclamationsCounter == nil {
		log.Warnf("Reclamation count metric vector used for pool %s was not created, skipping publishing", pool)
		return
	}
	gcReclamationsCounter.With(prometheus.Labels{"node": node}).Inc()
}

// poolLabel is the pool metric label for a block: the pool that owns it, or unknownPoolLabel when no pool this
// controller publishes metrics for does.
func (c *IPAMController) poolLabel(blockCIDR string) string {
	_, cidr, err := cnet.ParseCIDR(blockCIDR)
	if err != nil {
		log.WithError(err).Warnf("Unable to parse block %s for its pool label", blockCIDR)
		return unknownPoolLabel
	}
	if pool, ok := c.tracker.BlockPool(*cidr); ok && c.pools.Contains(pool) {
		return pool
	}
	return unknownPoolLabel
}

func registerMetricVectorsForPool(poolName string) {
	inUseAllocationGauges[poolName] = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name:        "ipam_allocations_in_use",
		Help:        "IPs currently allocated in IPAM to a workload or tunnel endpoint.",
		ConstLabels: prometheus.Labels{"ippool": poolName},
	}, []string{"node"})
	prometheus.MustRegister(inUseAllocationGauges[poolName])

	borrowedAllocationGauges[poolName] = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipam_allocations_borrowed",
		Help: "IPs currently allocated in IPAM to a workload or tunnel endpoint, where the allocation was borrowed " +
			"from a block affine to another node.",
		ConstLabels: prometheus.Labels{"ippool": poolName},
	}, []string{"node"})
	prometheus.MustRegister(borrowedAllocationGauges[poolName])

	blocksGauges[poolName] = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name:        "ipam_blocks",
		Help:        "IPAM blocks currently allocated for the IP pool.",
		ConstLabels: prometheus.Labels{"ippool": poolName},
	}, []string{"node"})
	prometheus.MustRegister(blocksGauges[poolName])

	gcCandidateGauges[poolName] = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipam_allocations_gc_candidates",
		Help: "Allocations that are currently marked by the garbage collector as potential candidates to " +
			"reclaim. Under normal operation, this metric should return to zero after the garbage collector " +
			"confirms that this allocation can be reclaimed and reclaims it, or the allocation is confirmed as valid.",
		ConstLabels: prometheus.Labels{"ippool": poolName},
	}, []string{"node"})
	prometheus.MustRegister(gcCandidateGauges[poolName])

	gcReclamationCounters[poolName] = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ipam_allocations_gc_reclamations",
		Help: "The total allocations that have been reclaimed by the garbage collector over time. Under normal " +
			"operation, this counter should increase, and increases of this counter should align to a return to zero " +
			"for the candidate gauge.",
		ConstLabels: prometheus.Labels{"ippool": poolName},
	}, []string{"node"})
	prometheus.MustRegister(gcReclamationCounters[poolName])
}

func unregisterMetricVectorsForPool(poolName string) {
	if _, ok := inUseAllocationGauges[poolName]; ok {
		prometheus.Unregister(inUseAllocationGauges[poolName])
		delete(inUseAllocationGauges, poolName)
	}

	if _, ok := borrowedAllocationGauges[poolName]; ok {
		prometheus.Unregister(borrowedAllocationGauges[poolName])
		delete(borrowedAllocationGauges, poolName)
	}

	if _, ok := blocksGauges[poolName]; ok {
		prometheus.Unregister(blocksGauges[poolName])
		delete(blocksGauges, poolName)
	}

	if _, ok := gcCandidateGauges[poolName]; ok {
		prometheus.Unregister(gcCandidateGauges[poolName])
		delete(gcCandidateGauges, poolName)
	}

	if _, ok := gcReclamationCounters[poolName]; ok {
		prometheus.Unregister(gcReclamationCounters[poolName])
		delete(gcReclamationCounters, poolName)
	}
}

// Creates map used to index gauge values by node, and seeds with zeroes to create explicit zero values rather than
// absence of data for a node. This enables users to construct utilization expressions that return 0 when the numerator
// is zero, rather than no data. If the pool is the 'unknown' pool, the map is not seeded.
func (c *IPAMController) createZeroedMapForNodeValues(poolName string) map[string]int {
	valuesByNode := map[string]int{}

	if poolName != unknownPoolLabel {
		for cnode := range c.kubernetesNodesByCalicoName {
			valuesByNode[cnode] = 0
		}
	}

	return valuesByNode
}

func updatePoolGaugeWithNodeValues(gaugesByPool map[string]*prometheus.GaugeVec, pool string, nodeValues map[string]int) {
	poolGauge := gaugesByPool[pool]
	if poolGauge == nil {
		log.Warnf("Gauge metric vector used for pool %s was not created, skipping publishing", pool)
		return
	}

	poolGauge.Reset()
	for node, value := range nodeValues {
		poolGauge.With(prometheus.Labels{"node": node}).Set(float64(value))
	}
}

func clearPoolMetrics(poolName string) {
	poolSizeGauge.Delete(prometheus.Labels{"ippool": poolName})
	poolReservedGauge.Delete(prometheus.Labels{"ippool": poolName})
}

// When we stop tracking a node, clear counters to prevent accumulation of stale metrics.
func clearReclaimedIPCountForNode(node string) {
	for _, reclamationCounter := range gcReclamationCounters {
		reclamationCounter.Delete(prometheus.Labels{"node": node})
	}
}

func ordinalToIP(b *model.AllocationBlock, ord int) net.IP {
	return b.OrdinalToIP(ord).IP
}

// pauseRequest is used internally for testing.
type pauseRequest struct {
	// pauseConfirmed is sent a signal when the main loop is paused.
	pauseConfirmed chan struct{}

	// doneChan can be used to resume the main loop.
	doneChan chan struct{}
}

// pause pauses the controller's main loop until the returned function is called.
// this function is for TESTING PURPOSES ONLY, allowing the tests to safely access
// the controller's data caches without races.
func (c *IPAMController) pause() func() {
	doneChan := make(chan struct{})
	pauseConfirmed := make(chan struct{})
	c.pauseRequestChannel <- pauseRequest{doneChan: doneChan, pauseConfirmed: pauseConfirmed}
	<-pauseConfirmed
	return func() {
		doneChan <- struct{}{}
	}
}

func logIfSlow(start time.Time, msg string) {
	if dur := time.Since(start); dur > 5*time.Second {
		log.WithField("duration", dur).Info(msg)
	}
}
