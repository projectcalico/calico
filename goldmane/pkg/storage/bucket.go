// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package storage

import (
	"math"
	"sync"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/goldmane/pkg/types"
	"github.com/projectcalico/calico/goldmane/proto"
	"github.com/projectcalico/calico/lib/std/time"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

// An aggregation bucket represents a bucket of aggregated flows across a time range.
type AggregationBucket struct {
	// The mutex is used to protect access to the bucket's Flows set, which may be
	// modified and accessed by multiple goroutines concurrently.
	sync.RWMutex

	// index is the index of the bucket in the ring.
	index int

	// The start and end time of the bucket.
	StartTime int64
	EndTime   int64

	// pushed indicates whether this bucket has been pushed to the emitter.
	pushed bool

	// Flows contains an indication of the flows that are part of this bucket.
	Flows set.Set[*DiachronicFlow]

	// Tracker for statistics within this bucket.
	stats *statisticsIndex

	// emissions records what each node has already reported into this bucket, so a
	// replayed cache is not counted twice. Nil once no client can replay this far back.
	emissions map[emissionKey]struct{}
}

// AddFlow records flow, the latest report for d from the given node, in this bucket and in d's
// window for it. It reports whether the flow was skipped because the node had already reported
// this emission here; node 0 means none was named, so the flow is never skipped. The dedup claim
// and both updates share one bucket lock, so ingest takes the lock once per flow.
func (b *AggregationBucket) AddFlow(d *DiachronicFlow, flow *types.Flow, node uint32) bool {
	b.Lock()
	defer b.Unlock()

	if b.pushed {
		logrus.WithField("flow", flow).Warn("Adding flow to already published bucket")
	}

	// Skip a flow the node already reported into this bucket, as happens when Felix replays its
	// flow cache after reconnecting.
	if !b.claimEmission(d.ID, flow, node) {
		return true
	}

	// Add the flow's statistics to d's window for this bucket.
	d.AddFlow(flow, b.StartTime, b.EndTime)

	// Mark this Flow as part of this bucket.
	b.Flows.Add(d)

	// Track policy stats.
	b.stats.AddFlow(flow)
	return false
}

func NewAggregationBucket(start, end time.Time) *AggregationBucket {
	return &AggregationBucket{
		StartTime: start.Unix(),
		EndTime:   end.Unix(),
		Flows:     set.New[*DiachronicFlow](),
		stats:     newStatisticsIndex(),
		emissions: map[emissionKey]struct{}{},
	}
}

// emissionKey identifies one Felix flow log within a bucket. Felix emits on its own window,
// which does not align with the bucket, so a bucket can hold several emissions of one flow. A
// bucket keeps one per flow per node for as long as a client could replay into it (about 22
// buckets by default), so times are stored relative to the bucket to fit the key in 16 bytes.
type emissionKey struct {
	flowID int64
	node   uint32

	// startOffset is the emission's start, in seconds after the bucket's start.
	startOffset uint16

	// duration is the emission's length in seconds.
	duration uint16
}

// claimEmission records that the node reported flow, an update to the DiachronicFlow with the
// given ID, and reports whether it had not been seen before. Node 0 means none was named, and an
// emission whose times do not fit in an emissionKey cannot be told apart from others, so neither
// is ever treated as seen. Callers must hold the bucket lock.
func (b *AggregationBucket) claimEmission(flowID int64, flow *types.Flow, node uint32) bool {
	// With no node there is nothing to scope a claim to, and a bucket with no dedup state is too
	// old for any client to replay into, so either way the flow counts.
	if node == 0 || b.emissions == nil {
		return true
	}

	// The ring sorts a flow into the bucket its start falls in, so the offset only overflows for
	// an aggregation window over 18 hours. The duration overflows only for a Felix flush interval
	// that long.
	offset, duration := flow.StartTime-b.StartTime, flow.EndTime-flow.StartTime
	if offset < 0 || offset > math.MaxUint16 || duration < 0 || duration > math.MaxUint16 {
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithFields(flow.Key.Fields()).WithFields(b.Fields()).Debug("Emission times do not fit a dedup key, not deduplicating")
		}
		return true
	}

	// Check whether this node already reported this emission. If it did, this is a replay.
	k := emissionKey{flowID: flowID, node: node, startOffset: uint16(offset), duration: uint16(duration)}
	if _, seen := b.emissions[k]; seen {
		return false
	}
	b.emissions[k] = struct{}{}
	return true
}

// forgetEmissions drops the dedup state for a bucket old enough that no client will replay
// into it.
func (b *AggregationBucket) forgetEmissions() {
	b.Lock()
	defer b.Unlock()
	b.emissions = nil
}

func (b *AggregationBucket) Fields() logrus.Fields {
	return logrus.Fields{
		"start_time": b.StartTime,
		"end_time":   b.EndTime,
		"index":      b.index,
	}
}

// Reset empties the bucket and reuses it for the interval [start, end).
func (b *AggregationBucket) Reset(start, end int64) {
	b.Lock()
	defer b.Unlock()

	b.resetInterval(start, end)
	if b.Flows == nil {
		b.Flows = set.New[*DiachronicFlow]()
	} else {
		b.Flows.Clear()
	}
}

// resetTakingFlows is Reset for the ring's rollover, which needs the flows the bucket held. It
// returns the bucket's flow set instead of clearing it, and gives the bucket spare, which must be
// empty, in its place.
func (b *AggregationBucket) resetTakingFlows(start, end int64, spare set.Set[*DiachronicFlow]) set.Set[*DiachronicFlow] {
	b.Lock()
	defer b.Unlock()

	b.resetInterval(start, end)
	flows := b.Flows
	if flows == nil {
		// A bucket built without a set held no flows; return an empty one so the ring always has a
		// set to keep as its next spare.
		flows = set.New[*DiachronicFlow]()
	}
	b.Flows = spare
	return flows
}

// resetInterval clears everything but the flow set and moves the bucket to [start, end). Callers
// must hold the bucket lock.
func (b *AggregationBucket) resetInterval(start, end int64) {
	b.StartTime = start
	b.EndTime = end
	b.pushed = false
	b.stats = newStatisticsIndex()
	b.emissions = map[emissionKey]struct{}{}
}

// bucketInterval is the FlowProvider the ring queues for streams. A slow stream can still hold
// it after the ring reuses the bucket, so it remembers which interval it was queued for.
type bucketInterval struct {
	bucket *AggregationBucket
	start  int64
}

var _ FlowProvider = bucketInterval{}

// newBucketInterval returns a provider for the interval b currently covers. Only the main loop
// may call it, since that is the only goroutine that resets buckets.
func newBucketInterval(b *AggregationBucket) bucketInterval {
	return bucketInterval{bucket: b, start: b.StartTime}
}

// Iter calls fn with a builder for each flow in the queued interval that matches filter, stopping
// when fn returns true. A nil filter matches every flow. Matching and fn both run without the
// bucket lock, so neither a slow consumer nor the match pass blocks AddFlow.
func (i bucketInterval) Iter(filter *proto.Filter, fn func(FlowBuilder) bool) {
	flows, start, end := i.snapshot()
	for _, d := range flows {
		// The key is immutable, so matching it needs no lock.
		if !types.Matches(filter, &d.Key) {
			continue
		}
		if fn(NewDeferredFlowBuilder(d, start, end)) {
			return
		}
	}
}

// snapshot copies the bucket's flows and time range under the read lock, or returns nothing once
// the ring has reset the bucket for a later interval. Reset always moves StartTime forward, so a
// matching start means the contents are the ones that were queued.
func (i bucketInterval) snapshot() ([]*DiachronicFlow, int64, int64) {
	b := i.bucket
	b.RLock()
	defer b.RUnlock()

	if b.StartTime != i.start {
		logrus.WithFields(b.Fields()).WithField("queued_start", i.start).Info("Skipping bucket that has since been reused")
		return nil, 0, 0
	}

	flows := make([]*DiachronicFlow, 0, b.Flows.Len())
	for d := range b.Flows.All() {
		flows = append(flows, d)
	}
	return flows, b.StartTime, b.EndTime
}

func (b *AggregationBucket) QueryStatistics(q *proto.StatisticsRequest) map[StatisticsKey]*counts {
	return b.stats.QueryStatistics(q)
}
