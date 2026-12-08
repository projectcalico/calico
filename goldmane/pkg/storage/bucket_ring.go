// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.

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

package storage

import (
	"errors"
	"fmt"
	"iter"
	"maps"
	"sort"
	"unique"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/goldmane/pkg/internal/flowcache"
	"github.com/projectcalico/calico/goldmane/pkg/types"
	"github.com/projectcalico/calico/goldmane/proto"
	"github.com/projectcalico/calico/lib/std/time"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

var ErrStopBucketIteration = errors.New("stop bucket iteration")

type BucketRing struct {
	// buckets is a ring buffer of aggregation buckets for efficient rollover.
	buckets   []*AggregationBucket
	headIndex int
	interval  int

	// nowFunc allows overriding the current time, used in tests.
	nowFunc func() time.Time

	// indices allow for quick handling of flow queries sorted by various methods.
	indices map[proto.SortBy]Index[string]

	// defaultIndex is the default index to use when no sort order is specified.
	defaultIndex *RingIndex

	// diachronics stores a quick lookup of flow identifer to the DiachronicFlow object which
	// contains the bucketed statistics for that flow. This is the primary data structure
	// for storing per-Flow statistics over time.
	diachronics map[types.FlowKey]*DiachronicFlow

	// spareFlows is an empty flow set kept from the last rollover. Each rollover gives it to the
	// bucket it resets and keeps that bucket's old set, so neither set has to be allocated or grown.
	spareFlows set.Set[*DiachronicFlow]

	// streams receives flows from the bucket ring on rollover in order to
	// satisfy stream requests.
	streams Receiver

	// pushAfter is the number of buckets from the head to wait before including
	// a bucket in an aggregated flow for emission. We only push
	// buckets after several rollovers have occurred, to ensure that we have
	// a complete view of the flows in the bucket before emitting them.
	//
	// Increasing this value will increase the latency of the emitted flows. Decreasing it too much
	// will cause the emitter to emit incomplete flows.
	//
	// Latency-to-emit is roughly (pushAfter * rolloverTime).
	pushAfter int

	// bucketsToAggregate is the number of internal buckets to aggregate when pushing flows to the sink.
	// This can be used to reduce the number of distinct flows that are sent to the sink, at the expense of
	// delaying the emission of flows.
	// 20 buckets of 15s provides a 5 minute aggregation.
	bucketsToAggregate int

	// nextID is used to assign unique IDs to DiachronicFlows as they are created.
	nextID int64

	// nodeIDs assigns each reporting node a small identifier, so per-bucket dedup state
	// can key on an integer rather than on an address string.
	nodeIDs    map[string]uint32
	nextNodeID uint32

	// dedupBuckets is how many buckets back from the head keep their dedup state.
	dedupBuckets int
}

func NewBucketRing(n, interval int, now int64, opts ...BucketRingOption) *BucketRing {
	if n >= windowSlots {
		// Each live window needs its own bit in the per-IP window bitmap.
		panic(fmt.Sprintf("NewBucketRing: %d buckets exceeds the IP window bitmap (max %d)", n, windowSlots-1))
	}
	ring := &BucketRing{
		buckets:     make([]*AggregationBucket, n),
		headIndex:   0,
		interval:    interval,
		diachronics: make(map[types.FlowKey]*DiachronicFlow),
		nodeIDs:     make(map[string]uint32),
		indices: map[proto.SortBy]Index[string]{
			proto.SortBy_DestName:        NewIndex(func(k *types.FlowKey) string { return k.DestName() }),
			proto.SortBy_DestNamespace:   NewIndex(func(k *types.FlowKey) string { return k.DestNamespace() }),
			proto.SortBy_SourceName:      NewIndex(func(k *types.FlowKey) string { return k.SourceName() }),
			proto.SortBy_SourceNamespace: NewIndex(func(k *types.FlowKey) string { return k.SourceNamespace() }),
		},
	}
	// Use a time-based Ring index by default.
	ring.defaultIndex = NewRingIndex(ring)
	ring.dedupBuckets = dedupWindowBuckets(interval, n)

	for _, opt := range opts {
		opt(ring)
	}

	logrus.WithFields(logrus.Fields{
		"num":        n,
		"bucketSize": time.Duration(interval) * time.Second,
	}).Debug("Initializing aggregation buckets")

	// Determine the latest bucket start time. To account for some amount of time drift,
	// we'll extend the ring one interval into the future. This helps ensure that we don't miss any
	// flows that come from nodes with a time that's slightly ahead of ours.
	newestBucketStart := now + int64(interval)

	// Initialize an empty bucket into each slot in the ring.
	for i := range n {
		ring.buckets[i] = NewAggregationBucket(time.Unix(0, 0), time.Unix(0, 0))
	}

	// Seed the buckets with the correct state. To do this, we'll initialize the first bucket
	// to be the oldest bucket and then roll over the buckets until we have populated the entire ring. This
	// is an easy way to ensure that the buckets are in the correct state.
	oldestBucketStart := time.Unix(newestBucketStart-int64(interval*n), 0)
	oldestBucketEnd := time.Unix(oldestBucketStart.Unix()+int64(interval), 0)
	ring.buckets[0] = NewAggregationBucket(oldestBucketStart, oldestBucketEnd)
	for range n {
		ring.rollover(nil, false)
	}

	// Tell each bucket its absolute index.
	for i := range ring.buckets {
		ring.buckets[i].index = i
	}

	logrus.WithFields(logrus.Fields{
		"headIndex": ring.headIndex,
		"start":     ring.BeginningOfHistory(),
		"end":       ring.EndOfHistory(),
		"now":       now,
	}).Debug("Initialized bucket ring")
	return ring
}

func (r *BucketRing) ID(key types.FlowKey) int64 {
	if d, ok := r.diachronics[key]; ok {
		return d.ID
	}
	return -1
}

func (r *BucketRing) Size() int64 {
	return int64(len(r.diachronics))
}

// TODO: Should we not be using proto types here?
func (r *BucketRing) List(req *proto.FlowListRequest) ([]*types.Flow, *types.ListMeta, error) {
	// If a sort order was requested, use the corresponding index to find the matching flows.
	if len(req.SortBy) > 0 && req.SortBy[0].SortBy != proto.SortBy_Time {
		if idx, ok := r.indices[req.SortBy[0].SortBy]; ok {
			// If a sort order was requested, use the corresponding index to find the matching flows.
			// We need to convert the FlowKey to a string for the index lookup.
			flows, meta := idx.List(IndexFindOpts{
				startTimeGt: req.StartTimeGte,
				startTimeLt: req.StartTimeLt,
				pageSize:    req.PageSize,
				page:        req.Page,
				filter:      req.Filter,
			})
			return flows, &meta, nil
		} else {
			return nil, nil, fmt.Errorf("unsupported sort order: %s", req.SortBy[0].SortBy)
		}
	}

	// Default to time-sorted flow data.
	var flows []*types.Flow
	flows, meta := r.defaultIndex.List(IndexFindOpts{
		startTimeGt: req.StartTimeGte,
		startTimeLt: req.StartTimeLt,
		pageSize:    req.PageSize,
		page:        req.Page,
		filter:      req.Filter,
	})
	return flows, &meta, nil
}

// extractPolicyFields is a convenience function to extract policy fields from a flow key's policy trace. The given
// function is run over all policy hits (enforced and pending) to get all of the values.
func extractPolicyFields(getField func(*proto.PolicyHit) string) policyValueFunc {
	return func(policies unique.Handle[string]) []string {
		var values []string

		policyTrace := types.CachedPolicyTrace(policies)
		for _, policyList := range [][]*proto.PolicyHit{policyTrace.EnforcedPolicies, policyTrace.PendingPolicies} {
			for _, p := range policyList {
				// Skip Profiles in hints, as these aren't a real kind in Kubernetes clusters - these are
				// logically equivalent to "default allow" or "no policies matched".
				if p.Kind == proto.PolicyKind_Profile {
					continue
				}

				val := getField(p)
				if p.Trigger != nil {
					// EndOfTier policies store the tier in the trigger.
					val = getField(p.Trigger)
				}

				values = append(values, val)
			}
		}

		return values
	}
}

// eitherSideValues returns a value function that emits the source value, the destination value, or
// both, depending on which sides of the flow match the filter's either entries.
func eitherSideValues(filter *proto.Filter, source, dest func(*types.FlowKey) string) flowKeyValueFunc {
	return func(key *types.FlowKey) []string {
		var values []string
		matchSource, matchDest := types.MatchingSides(filter, key)
		if matchSource {
			values = append(values, source(key))
		}
		if matchDest {
			values = append(values, dest(key))
		}
		return values
	}
}

func (r *BucketRing) FilterHints(req *proto.FilterHintsRequest) ([]string, *types.ListMeta, error) {
	var sortBy proto.SortBy
	var source hintValueSource
	switch req.Type {
	case proto.FilterType_FilterTypeDestName:
		sortBy = proto.SortBy_DestName
	case proto.FilterType_FilterTypeDestNamespace:
		sortBy = proto.SortBy_DestNamespace
	case proto.FilterType_FilterTypeSourceName:
		sortBy = proto.SortBy_SourceName
	case proto.FilterType_FilterTypeSourceNamespace:
		sortBy = proto.SortBy_SourceNamespace
	case proto.FilterType_FilterTypePolicyTier:
		source.fromPolicies = extractPolicyFields(
			func(p *proto.PolicyHit) string {
				return p.Tier
			},
		)
	case proto.FilterType_FilterTypePolicyName:
		source.fromPolicies = extractPolicyFields(
			func(p *proto.PolicyHit) string {
				return p.Name
			},
		)
	case proto.FilterType_FilterTypePolicyKind:
		source.fromPolicies = extractPolicyFields(
			func(p *proto.PolicyHit) string {
				return p.Kind.String()
			},
		)
	case proto.FilterType_FilterTypePolicyNamespace:
		source.fromPolicies = extractPolicyFields(
			func(p *proto.PolicyHit) string {
				return p.Namespace
			},
		)
	case proto.FilterType_FilterTypeNamespace:
		source.fromFlowKey = eitherSideValues(req.Filter, (*types.FlowKey).SourceNamespace, (*types.FlowKey).DestNamespace)
	case proto.FilterType_FilterTypeName:
		source.fromFlowKey = eitherSideValues(req.Filter, (*types.FlowKey).SourceName, (*types.FlowKey).DestName)
	default:
		return nil, nil, fmt.Errorf("unsupported filter type '%s'", req.Type.String())
	}

	var values []string
	var meta types.ListMeta
	// If a sort order was requested, use the corresponding index to find the matching flows.
	if idx, ok := r.indices[sortBy]; ok {
		values, meta = idx.SortValueSet(IndexFindOpts{
			startTimeGt: req.StartTimeGte,
			startTimeLt: req.StartTimeLt,
			pageSize:    req.PageSize,
			page:        req.Page,
			filter:      req.Filter,
		})
	} else if source.fromPolicies != nil || source.fromFlowKey != nil {
		values, meta = r.defaultIndex.FilterValueSet(source, IndexFindOpts{
			startTimeGt: req.StartTimeGte,
			startTimeLt: req.StartTimeLt,
			pageSize:    req.PageSize,
			page:        req.Page,
			filter:      req.Filter,
		})
	} else {
		return nil, nil, fmt.Errorf("unsupported sort order")
	}
	return values, &meta, nil
}

// Rollover moves the head index to the next bucket, resetting to 0 if we've reached the end.
// It also clears data from the bucket that is now the head. The start time of the newest bucket
// is returned, as well as a set of DiachronicFlow objects that were in the now obsolete bucket.
func (r *BucketRing) Rollover(sink Sink) int64 {
	return r.rollover(sink, true)
}

// rollover is Rollover with control over streaming. Seeding rolls over without streaming, since the
// seed buckets are empty.
func (r *BucketRing) rollover(sink Sink, stream bool) int64 {
	start := r.nowFunc()
	defer func() {
		if r.nowFunc().Sub(start) > 1*time.Second {
			logrus.WithField("duration", r.nowFunc().Sub(start)).Warn("Rollover took >1s")
		}
	}()

	// Capture the new bucket's start time - this is the end time of the previous bucket.
	startTime := r.buckets[r.headIndex].EndTime
	endTime := startTime + int64(r.interval)

	// Send flows to the stream manager.
	if stream {
		r.flushToStreams()
	}

	// Move the head index to the next bucket.
	r.headIndex = r.nextBucketIndex(r.headIndex)

	// Clear the head bucket for the interval after the previous bucket. Taking its flow set, rather
	// than copying it, leaves the flows to roll over below.
	spare := r.spareFlows
	if spare == nil {
		// The first rollover has no spare set yet, so it makes one.
		spare = set.New[*DiachronicFlow]()
	}
	flows := r.buckets[r.headIndex].resetTakingFlows(startTime, endTime, spare)

	// No client will replay this far back, so the bucket that just aged out of the window
	// can drop its dedup state.
	r.buckets[r.bucketIndexBehind(r.dedupBuckets)].forgetEmissions()

	// Update DiachronicFlows. We need to remove any windows from the DiachronicFlows that have expired.
	// Find the oldest bucket's start time and remove any data from the DiachronicFlows that is older than that.
	for d := range flows.All() {
		// Rollover the DiachronicFlow. This will remove any expired data from it.
		if d.Rollover(r.BeginningOfHistory()) {
			// If the DiachronicFlow is empty, we can remove it. This means it hasn't received any
			// flow updates in a long time.
			if logrus.IsLevelEnabled(logrus.DebugLevel) {
				logrus.WithFields(d.Key.Fields()).Debug("Removing empty DiachronicFlow")
			}
			for _, idx := range r.indices {
				idx.Remove(d)
			}
			delete(r.diachronics, d.Key)
		}
	}

	// Keep the expired set, emptied, as the spare for the next rollover.
	flows.Clear()
	r.spareFlows = flows

	// Emit flows to the sink.
	if sink != nil {
		r.EmitFlowCollections(sink)
	}

	return startTime
}

// FlowFromNode pairs a flow with the node that reported it. The node is not part of the
// FlowKey, so it has to be carried alongside.
type FlowFromNode struct {
	Flow *types.Flow
	Node string
}

// AddFlow indexes one flow, reporting whether it was skipped because the node that sent it
// had already reported it into the same bucket.
func (r *BucketRing) AddFlow(f FlowFromNode) bool {
	flow := f.Flow

	// Find the bucket for this flow's timestamp. This determines the time window for
	// the DiachronicFlow as well, so we only need one lookup.
	_, bucket := r.findBucket(flow.StartTime)
	if bucket == nil {
		logrus.WithFields(logrus.Fields{
			"start":  flow.StartTime,
			"oldest": r.BeginningOfHistory(),
			"newest": r.EndOfHistory(),
		}).WithFields(flow.Key.Fields()).
			Warn("Unable to sort flow into a bucket")
		return false
	}

	// Check if we are tracking a DiachronicFlow for this FlowKey, and create one if not.
	// Then, add this Flow to the DiachronicFlow.
	d, ok := r.diachronics[*flow.Key]
	if !ok {
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			// Unpacking the key is a bit expensive, so only do it in debug mode.
			logrus.WithFields(flow.Key.Fields()).Debug("Creating new DiachronicFlow for flow")
		}
		r.nextID++
		d = NewDiachronicFlow(flow.Key, r.nextID)
		r.diachronics[*flow.Key] = d

		// Add the DiachronicFlow to all indices.
		for _, idx := range r.indices {
			idx.Add(d)
		}
	}

	// A flow with no reporting node keeps node ID 0, which the bucket never deduplicates, so
	// callers that do not name one accumulate the way they always have.
	var node uint32
	if f.Node != "" {
		node = r.nodeID(f.Node)
	}

	if logrus.IsLevelEnabled(logrus.DebugLevel) {
		logrus.WithFields(bucket.Fields()).WithField("flowStart", flow.StartTime).WithField("head", r.headIndex).Debug("Adding flow to bucket")
	}
	return bucket.AddFlow(d, flow, node)
}

// nodeID returns this node's identifier, assigning one if it is the first flow from it.
func (r *BucketRing) nodeID(node string) uint32 {
	if id, ok := r.nodeIDs[node]; ok {
		return id
	}
	r.nextNodeID++
	r.nodeIDs[node] = r.nextNodeID
	return r.nextNodeID
}

// dedupWindowBuckets is how many buckets have to keep dedup state, taken from the length of
// the flow cache a client replays after a reconnect. A short aggregation window can make
// that exceed the ring, and dropping state that far back would wrap onto a live bucket.
func dedupWindowBuckets(interval, numBuckets int) int {
	if interval <= 0 || numBuckets <= 1 {
		return 1
	}
	// The two spare buckets cover the partial bucket at each end of the replay window,
	// which also absorbs whatever this division truncates.
	want := int(flowcache.Expiry.Seconds())/interval + 2
	if want < numBuckets {
		return want
	}
	logrus.WithFields(logrus.Fields{
		"aggregationWindow": interval,
		"numBuckets":        numBuckets,
	}).Warn("Ring holds less history than clients replay, so some duplicate flows will be counted twice")
	return numBuckets - 1
}

// Flows yields every flow with data in [startGt, startLt) exactly once, plus a size hint. It may
// also yield flows with none, so callers check each one. A flow sits in every bucket it has a
// window in, so reading the range's buckets costs a step per flow per bucket, while reading the
// ring's flow map costs a step per flow, including flows outside the range.
func (r *BucketRing) Flows(startGt, startLt int64) (iter.Seq[*DiachronicFlow], int) {
	var inRange []*AggregationBucket
	numEntries, largestBucketLen := 0, 0
	for _, b := range r.buckets {
		if (startGt == 0 || b.StartTime >= startGt) &&
			(startLt == 0 || b.StartTime <= startLt) {
			inRange = append(inRange, b)
			numEntries += b.Flows.Len()
			largestBucketLen = max(largestBucketLen, b.Flows.Len())
		}
	}

	// A wide range holds each flow in many buckets, so the map is cheaper. Without this branch a
	// full-ring List in BenchmarkMainLoopQuery takes two to eight times as long. Narrow ranges need
	// the buckets.
	if numEntries >= 2*len(r.diachronics) {
		return maps.Values(r.diachronics), len(r.diachronics)
	}

	// The largest bucket is a lower bound on the flows yielded, unlike the entry total, which counts
	// a flow once per bucket.
	return flowsOnce(inRange, largestBucketLen), largestBucketLen
}

// flowsOnce yields each flow in the buckets once, remembering the flows it has yielded in a set
// sized for sizeHint of them.
func flowsOnce(buckets []*AggregationBucket, sizeHint int) iter.Seq[*DiachronicFlow] {
	return func(yield func(*DiachronicFlow) bool) {
		seen := make(map[*DiachronicFlow]struct{}, sizeHint)
		for _, b := range buckets {
			for d := range b.Flows.All() {
				if _, ok := seen[d]; ok {
					continue
				}
				seen[d] = struct{}{}
				if !yield(d) {
					return
				}
			}
		}
	}
}

// BeginningOfHistory returns the start time of the oldest bucket in the ring.
func (r *BucketRing) BeginningOfHistory() int64 {
	// Since the head index points to the newest bucket, and we increment
	// the headIndex on rollover, the oldest bucket is the one right after it (i.e.,
	// the next bucket to be rolled over).
	return r.buckets[r.nextBucketIndex(r.headIndex)].StartTime
}

func (r *BucketRing) EndOfHistory() int64 {
	return r.buckets[r.headIndex].EndTime
}

// bucketIndexBehind returns the index of the bucket n rollovers behind the head.
func (r *BucketRing) bucketIndexBehind(n int) int {
	return ((r.headIndex-n)%len(r.buckets) + len(r.buckets)) % len(r.buckets)
}

// nextBucketIndex returns the next bucket index, wrapping around if necessary.
func (r *BucketRing) nextBucketIndex(idx int) int {
	return r.indexAdd(idx, 1)
}

// indexSubtract subtracts n from idx, wrapping around if necessary.
func (r *BucketRing) indexSubtract(idx, n int) int {
	return (idx - n + len(r.buckets)) % len(r.buckets)
}

// indexAdd adds n to idx, wrapping around if necessary.
func (r *BucketRing) indexAdd(idx, n int) int {
	return (idx + n) % len(r.buckets)
}

func (r *BucketRing) findBucket(t int64) (int, *AggregationBucket) {
	// Compute the bucket index directly from the timestamp. Each bucket covers exactly
	// r.interval seconds, so we can calculate how many buckets back from the head this
	// timestamp falls and map that to a ring index. We use (EndTime - 1) as the reference
	// point so that integer division rounds correctly for timestamps within the head bucket
	// itself (where head.StartTime - t would be negative and truncate toward zero).
	head := r.buckets[r.headIndex]
	if t >= head.EndTime || t < r.BeginningOfHistory() {
		return -1, nil
	}
	bucketsBack := int((head.EndTime - 1 - t) / int64(r.interval))
	idx := r.indexSubtract(r.headIndex, bucketsBack)
	b := r.buckets[idx]
	if t >= b.StartTime && t < b.EndTime {
		return idx, b
	}

	// Shouldn't happen if the ring is consistent, but fall back to linear scan.
	logrus.WithFields(logrus.Fields{
		"time":        t,
		"computed":    idx,
		"bucketsBack": bucketsBack,
		"headStart":   head.StartTime,
	}).Warn("Computed bucket index miss, falling back to scan")
	i := r.headIndex
	for {
		b := r.buckets[i]
		if t >= b.StartTime && t < b.EndTime {
			return i, b
		}
		i = r.indexSubtract(i, 1)
		if i == r.headIndex {
			break
		}
	}
	return -1, nil
}

// nowIndex returns the index of the bucket that represents the current time.
// This is different from the head index, which is actually one bucket into the future.
func (r *BucketRing) nowIndex() int {
	return r.indexSubtract(r.headIndex, 1)
}

func (r *BucketRing) indexBetween(start, end, target int) bool {
	if start == end {
		// No range to check.
		return false
	}

	if start < end {
		// The range is non-wrapping.
		return target > start && target < end
	}
	// The range wraps around.
	return target > start || target < end
}

func (r *BucketRing) EmitFlowCollections(sink Sink) {
	if sink == nil {
		logrus.Debug("No sink configured, skip flow emission")
		return
	}

	// Determine the newest bucket in the aggregation - this is always pushAfter buckets back from "now".
	endIndex := r.indexSubtract(r.nowIndex(), r.pushAfter)
	startIndex := r.indexSubtract(endIndex, r.bucketsToAggregate)

	// We need to go back through time until we find a flow collection that has already been published.
	collections := []*FlowCollection{}
	for {
		c := r.maybeBuildFlowCollection(startIndex, endIndex)
		if c == nil {
			logrus.WithFields(logrus.Fields{
				"startIndex": startIndex,
				"endIndex":   endIndex,
				"startTime":  r.buckets[startIndex].StartTime,
				"endTime":    r.buckets[endIndex].StartTime,
			}).Debug("Reached an already emitted bucket")
			break
		}
		collections = append(collections, c)

		// Update the start and end index for the next collection.
		// Since we're going backwards in time, the end time of the next collection is the start time
		// of the current collection and the start time is another bucketsToAggregate earlier.
		endIndex = startIndex
		startIndex = r.indexSubtract(startIndex, r.bucketsToAggregate)

		// Terminate the loop if we've gone through all the buckets.
		if r.indexBetween(startIndex, endIndex, r.headIndex) {
			break
		}
	}

	// Emit the collections to the sink.
	for i := len(collections) - 1; i >= 0; i-- {
		c := collections[i]
		if len(c.Flows) > 0 {
			logrus.WithFields(logrus.Fields{
				"start": c.StartTime,
				"end":   c.EndTime,
				"num":   len(c.Flows),
			}).Debug("Emitting flow collection")
			sink.Receive(c)
			c.Complete()
		}
	}
}

// maybeBuildFlowCollection returns a collection of flows to emit, or nil if the flow collection has already been emitted.
func (r *BucketRing) maybeBuildFlowCollection(startIndex, endIndex int) *FlowCollection {
	logrus.WithFields(logrus.Fields{
		"startIndex": startIndex,
		"endIndex":   endIndex,
		"startTime":  r.buckets[startIndex].StartTime,
		"endTime":    r.buckets[endIndex].StartTime,
	}).Debug("Checking if bucket range should be emitted")

	// Check if we're ready to emit. Wait until the oldest bucket in the window has not yet
	// been pushed, as any newer buckets will not have been pushed either.
	if r.buckets[startIndex].pushed {
		logrus.WithFields(r.buckets[startIndex].Fields()).Debug("Bucket has already been published, waiting for next bucket")
		return nil
	}
	logrus.WithFields(r.buckets[startIndex].Fields()).Debug("Bucket is ready to emit")
	startTime := r.buckets[startIndex].StartTime
	endTime := r.buckets[endIndex].StartTime

	flows := NewFlowCollection(startTime, endTime)

	// Go through each bucket in the window and build the set of flows to emit.
	keys := set.New[*DiachronicFlow]()
	r.iterBuckets(startIndex, endIndex, func(i int) error {
		logrus.WithFields(r.buckets[i].Fields()).Debug("Gathering flows from bucket")
		keys.AddAll(r.buckets[i].Flows.Slice())

		// Add a pointer to the bucket to the FlowCollection. This allows us to mark the bucket as pushed
		// once emitted.
		flows.buckets = append(flows.buckets, r.buckets[i])
		return nil
	})

	// Use the DiachronicFlow data to build the aggregated flows.
	for d := range keys.All() {
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithFields(d.Key.Fields()).WithFields(logrus.Fields{
				"start": startTime,
				"end":   endTime,
			}).Debug("Building aggregated flow for emission")
		}
		if f := d.Aggregate(startTime, endTime); f != nil {
			flows.Flows = append(flows.Flows, *f)
		}
	}

	// The next bucket that will trigger an emission is the one after the end of the current window.
	// Log this for debugging purposes.
	nextBucket := r.buckets[r.nextBucketIndex(endIndex)]
	logrus.WithFields(nextBucket.Fields()).Debug("Next bucket to emit")

	if len(flows.Flows) == 0 {
		logrus.WithFields(logrus.Fields{
			"start": startTime,
			"end":   endTime,
		}).Debug("No flows to emit in window")
	}
	return flows
}

// Statistics returns the policy statistics for the request's time range, one result per policy
// or policy rule, sorted by policy and then direction.
func (r *BucketRing) Statistics(req *proto.StatisticsRequest) ([]*proto.StatisticsResult, error) {
	results := map[StatisticsKey]*proto.StatisticsResult{}

	err := r.iterBucketsTime(req.StartTimeGte, req.StartTimeLt, func(b *AggregationBucket) error {
		stats := b.QueryStatistics(req)
		if len(stats) > 0 {
			logrus.WithFields(b.Fields()).WithField("num", len(stats)).Debug("Bucket provided statistics")
		}

		for k, v := range stats {
			// Look the result up once per key, initializing it the first time a bucket has the key.
			res, ok := results[k]
			if !ok {
				res = &proto.StatisticsResult{
					Policy:    types.PolicyHitToProto(k.ToHit()),
					Direction: k.RuleDirection(),
					GroupBy:   req.GroupBy,
					Type:      req.Type,
				}
				results[k] = res
			}

			// A time series request gets one point per bucket; otherwise each series is one total.
			if req.TimeSeries {
				// Add the statistics to the result object as a new entry.
				res.AllowedIn = append(res.AllowedIn, v.AllowedIn)
				res.DeniedIn = append(res.DeniedIn, v.DeniedIn)
				res.AllowedOut = append(res.AllowedOut, v.AllowedOut)
				res.DeniedOut = append(res.DeniedOut, v.DeniedOut)
				res.PassedIn = append(res.PassedIn, v.PassedIn)
				res.PassedOut = append(res.PassedOut, v.PassedOut)

				// X axis is the start time of the bucket that the statistics are for.
				res.X = append(res.X, b.StartTime)
				continue
			}

			// Check whether this is the first bucket with this key. If so, start each total at zero.
			if len(res.AllowedIn) == 0 {
				res.AllowedIn = []int64{0}
				res.DeniedIn = []int64{0}
				res.AllowedOut = []int64{0}
				res.DeniedOut = []int64{0}
				res.PassedIn = []int64{0}
				res.PassedOut = []int64{0}
			}

			// Add this bucket's counts to the totals across the time range.
			res.AllowedIn[0] += v.AllowedIn
			res.DeniedIn[0] += v.DeniedIn
			res.AllowedOut[0] += v.AllowedOut
			res.DeniedOut[0] += v.DeniedOut
			res.PassedIn[0] += v.PassedIn
			res.PassedOut[0] += v.PassedOut
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return sortStatisticsResults(results), nil
}

// statisticsSortKey is a statistics result with the strings it sorts by, rendered once per result
// instead of on every comparison.
type statisticsSortKey struct {
	result *proto.StatisticsResult

	// text is the policy hit in protobuf text form, which is equal only for the same hit.
	text string

	// name is the policy hit's key string, the order results sort in. It is empty, and nameErr
	// set, for a hit that cannot be rendered as one.
	name    string
	nameErr error
}

// sortStatisticsResults returns the results sorted for determinism: by policy hit (via its key
// string), then by direction, which is a key field only on the Statistics API for rule grouping.
func sortStatisticsResults(results map[StatisticsKey]*proto.StatisticsResult) []*proto.StatisticsResult {
	// With no policy statistics in the range, return a nil list rather than an empty one.
	if len(results) == 0 {
		return nil
	}

	// Render each result's sort strings once, logging a policy hit that has no key string.
	keys := make([]statisticsSortKey, 0, len(results))
	for _, res := range results {
		name, err := res.Policy.ToString()
		if err != nil {
			logrus.WithError(err).Error("Invalid policy hit, statistics sorting may be off")
		}
		keys = append(keys, statisticsSortKey{result: res, text: res.Policy.String(), name: name, nameErr: err})
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := &keys[i], &keys[j]

		// Rule grouping gives the same policy hit one result per direction, ordered by direction.
		if a.text == b.text {
			return a.result.Direction < b.result.Direction
		}

		// A hit with no key string has no place in the order, so it compares as unordered.
		if a.nameErr != nil || b.nameErr != nil {
			return false
		}
		return a.name < b.name
	})

	sorted := make([]*proto.StatisticsResult, len(keys))
	for i := range keys {
		sorted[i] = keys[i].result
	}
	return sorted
}

// flushToStreams sends the flows in the current streaming bucket to the stream receiver.
func (r *BucketRing) flushToStreams() {
	start := time.Now()

	if r.streams == nil {
		logrus.Warn("No stream receiver configured, not sending flows to streams")
		return
	}

	// Collect the set of flows to emit to the stream manager. Each rollover, we emit
	// a single bucket of flows to the stream manager.
	bucket := r.streamingBucket()
	logrus.WithFields(bucket.Fields()).Debug("Flushing bucket to stream manager")
	r.streamBucket(bucket, r.streams)

	if time.Since(start) > 1*time.Second {
		logrus.WithFields(logrus.Fields{
			"duration":    time.Since(start),
			"numInBucket": bucket.Flows.Len(),
		}).Info("Flushing streams > 1s")
	}
}

func (r *BucketRing) streamBucket(b *AggregationBucket, s Receiver) {
	s.Receive(newBucketInterval(b), "")
}

// streamingBucket returns the bucket currently slated to be sent to the stream manager.
func (r *BucketRing) streamingBucket() *AggregationBucket {
	// The head index is always one bucket into the future, and the bucket before
	// is the currently filling one. So start two back from the head.
	idx := r.indexSubtract(r.headIndex, 2)
	return r.buckets[idx]
}

// BackfillEndTime returns the time that backfill should complete at. This ensures that backfill doesn't
// go past the end of the next bucket to be emitted on rollover, which would otherwise result in
// duplicate and incomplete flows being streamed.
func (r *BucketRing) BackfillEndTime() int64 {
	return r.streamingBucket().StartTime
}

// iterBuckets iterates over the buckets in the ring, from the starting index until the ending index.
// i.e., i := start; i < end; i++ (but handles wraparound)
func (r *BucketRing) iterBuckets(start, end int, f func(i int) error) {
	idx := start
	for idx != end {
		if err := f(idx); err != nil {
			if errors.Is(err, ErrStopBucketIteration) {
				return
			}
		}
		idx = r.nextBucketIndex(idx)
	}
}

// iterBucketsTime iterates over the buckets in the ring, from the starting time until the ending time.
// If either time is not found, an error is returned.
// If the start time is zero, it will start from the beginning of the ring.
// If the end time is zero, it will iterate until the current time.
func (r *BucketRing) iterBucketsTime(start, end int64, f func(b *AggregationBucket) error) error {
	// Find the buckets that contains the given times, if given.
	startIdx := r.indexAdd(r.headIndex, 1)
	if start != 0 {
		startIdx, _ = r.findBucket(start)
	}
	endIdx := r.headIndex
	if end != 0 {
		endIdx, _ = r.findBucket(end)
	}
	if endIdx == -1 || startIdx == -1 {
		return fmt.Errorf("failed to find bucket for time range %d:%d", start, end)
	}
	r.iterBuckets(startIdx, endIdx, func(i int) error {
		return f(r.buckets[i])
	})
	return nil
}

func (r *BucketRing) NumFlows(start, end int64) int {
	var count int
	_ = r.iterBucketsTime(start, end, func(b *AggregationBucket) error {
		count += b.Flows.Len()
		return nil
	})
	return count
}

// Backfill sends recv the buckets from start up to BackfillEndTime, tagged with the stream ID.
// A start older than the ring backfills from its oldest bucket. A start at or after
// BackfillEndTime has nothing to backfill, because the following rollovers stream those buckets
// as they complete.
func (r *BucketRing) Backfill(recv Receiver, id string, start int64) {
	start = max(start, r.BeginningOfHistory())
	end := r.BackfillEndTime()
	if start >= end {
		// Otherwise iterBuckets would wrap the whole ring from start round to end.
		return
	}
	err := r.iterBucketsTime(start, end, func(b *AggregationBucket) error {
		recv.Receive(newBucketInterval(b), id)
		return nil
	})
	if err != nil {
		logrus.WithError(err).WithField("id", id).Warn("Failed to backfill stream")
	}
}

// IterFlows iterates through all of the Flows in the given time range.
func (r *BucketRing) IterFlows(start, end int64, f func(d *DiachronicFlow, s, e int64) error) error {
	// Iterate all of the buckets in the given range.
	_ = r.iterBucketsTime(start, end, func(b *AggregationBucket) error {
		stopBucketIteration := false

		// Iterate through all of the flows in the bucket.
		for d := range b.Flows.All() {
			if err := f(d, b.StartTime, b.EndTime); errors.Is(err, ErrStopBucketIteration) {
				stopBucketIteration = true
				break
			}
		}

		if stopBucketIteration {
			// If the inner function indicates to stop iterating, return a StopBucketIteration error
			// to skip any remaining buckets.
			return ErrStopBucketIteration
		}
		return nil
	})
	return nil
}
