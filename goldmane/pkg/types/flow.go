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

package types

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"unique"
	"unsafe"

	"github.com/sirupsen/logrus"
	goproto "google.golang.org/protobuf/proto"

	"github.com/projectcalico/calico/goldmane/proto"
)

type FlowKeySource struct {
	SourceName      string
	SourceNamespace string
	SourceType      proto.EndpointType
}

type FlowKeyDestination struct {
	DestName             string
	DestNamespace        string
	DestType             proto.EndpointType
	DestPort             int64
	DestServiceName      string
	DestServiceNamespace string
	DestServicePortName  string
	DestServicePort      int64
}

type FlowKeyMeta struct {
	Proto    string
	Reporter proto.Reporter
	Action   proto.Action
}

func NewFlowKey(source *FlowKeySource, dst *FlowKeyDestination, meta *FlowKeyMeta, policies *proto.PolicyTrace) *FlowKey {
	return &FlowKey{
		source:   unique.Make(*source),
		dest:     unique.Make(*dst),
		meta:     unique.Make(*meta),
		policies: ProtoToFlowLogPolicy(policies),
	}
}

// FlowKey is a unique key for a flow. It matches the protobuf API exactly. Unfortunately,
// we cannot use the protobuf API structures as map keys due to private fields that are inserted
// by the protobuf Go code generation. So we need a copy of the struct here.
//
// This struct should encapsulate the full set of fields avaialble on proto.FlowKey structure, but without the private fields.
type FlowKey struct {
	source   unique.Handle[FlowKeySource]
	dest     unique.Handle[FlowKeyDestination]
	meta     unique.Handle[FlowKeyMeta]
	policies unique.Handle[string]
}

func (k *FlowKey) Fields() logrus.Fields {
	return logrus.Fields{
		"source":      k.source.Value(),
		"destination": k.dest.Value(),
		"meta":        k.meta.Value(),
		"policies":    k.policies.Value(),
	}
}

func (k *FlowKey) Policies() unique.Handle[string] {
	return k.policies
}

func (k *FlowKey) Action() proto.Action {
	return k.meta.Value().Action
}

func (k *FlowKey) Reporter() proto.Reporter {
	return k.meta.Value().Reporter
}

func (k *FlowKey) Proto() string {
	return k.meta.Value().Proto
}

func (k *FlowKey) SourceType() proto.EndpointType {
	return k.source.Value().SourceType
}

func (k *FlowKey) SourceName() string {
	return k.source.Value().SourceName
}

func (k *FlowKey) SourceNamespace() string {
	return k.source.Value().SourceNamespace
}

func (k *FlowKey) DestType() proto.EndpointType {
	return k.dest.Value().DestType
}

func (k *FlowKey) DestName() string {
	return k.dest.Value().DestName
}

func (k *FlowKey) DestNamespace() string {
	return k.dest.Value().DestNamespace
}

func (k *FlowKey) DestPort() int64 {
	return k.dest.Value().DestPort
}

func (k *FlowKey) DestServiceName() string {
	return k.dest.Value().DestServiceName
}

func (k *FlowKey) DestServiceNamespace() string {
	return k.dest.Value().DestServiceNamespace
}

func (k *FlowKey) DestServicePortName() string {
	return k.dest.Value().DestServicePortName
}

func (k *FlowKey) DestServicePort() int64 {
	return k.dest.Value().DestServicePort
}

// This struct should be an exact copy of the proto.Flow structure, but without the private fields.
type Flow struct {
	Key                     *FlowKey
	StartTime               int64
	EndTime                 int64
	SourceLabels            unique.Handle[string]
	DestLabels              unique.Handle[string]
	SourceIps               []string
	DestIps                 []string
	PacketsIn               int64
	PacketsOut              int64
	BytesIn                 int64
	BytesOut                int64
	NumConnectionsStarted   int64
	NumConnectionsCompleted int64
	NumConnectionsLive      int64
}

type PolicyTrace struct {
	EnforcedPolicies string
	PendingPolicies  string
}

type PolicyHit struct {
	Kind        proto.PolicyKind
	Namespace   string
	Name        string
	Tier        string
	Action      proto.Action
	PolicyIndex int64
	RuleIndex   int64
}

func ProtoToPolicyHit(p *proto.PolicyHit) *PolicyHit {
	return &PolicyHit{
		Kind:        p.Kind,
		Namespace:   p.Namespace,
		Name:        p.Name,
		Tier:        p.Tier,
		Action:      p.Action,
		PolicyIndex: p.PolicyIndex,
		RuleIndex:   p.RuleIndex,
	}
}

func PolicyHitToProto(p *PolicyHit) *proto.PolicyHit {
	return &proto.PolicyHit{
		Kind:        p.Kind,
		Namespace:   p.Namespace,
		Name:        p.Name,
		Tier:        p.Tier,
		Action:      p.Action,
		PolicyIndex: p.PolicyIndex,
		RuleIndex:   p.RuleIndex,
	}
}

func ProtoToFlow(p *proto.Flow) *Flow {
	return &Flow{
		Key:                     ProtoToFlowKey(p.Key),
		StartTime:               p.StartTime,
		EndTime:                 p.EndTime,
		SourceLabels:            toHandles(p.SourceLabels),
		DestLabels:              toHandles(p.DestLabels),
		SourceIps:               p.SourceIps,
		DestIps:                 p.DestIps,
		PacketsIn:               p.PacketsIn,
		PacketsOut:              p.PacketsOut,
		BytesIn:                 p.BytesIn,
		BytesOut:                p.BytesOut,
		NumConnectionsStarted:   p.NumConnectionsStarted,
		NumConnectionsCompleted: p.NumConnectionsCompleted,
		NumConnectionsLive:      p.NumConnectionsLive,
	}
}

func ProtoToFlowKey(p *proto.FlowKey) *FlowKey {
	if p == nil {
		return nil
	}
	return NewFlowKey(
		&FlowKeySource{
			SourceName:      p.SourceName,
			SourceNamespace: p.SourceNamespace,
			SourceType:      p.SourceType,
		},
		&FlowKeyDestination{
			DestName:             p.DestName,
			DestNamespace:        p.DestNamespace,
			DestType:             p.DestType,
			DestPort:             p.DestPort,
			DestServiceName:      p.DestServiceName,
			DestServiceNamespace: p.DestServiceNamespace,
			DestServicePortName:  p.DestServicePortName,
			DestServicePort:      p.DestServicePort,
		},
		&FlowKeyMeta{
			Proto:    p.Proto,
			Reporter: p.Reporter,
			Action:   p.Action,
		},
		p.Policies,
	)
}

// traceBuffers holds marshal buffers for ProtoToFlowLogPolicy, which runs once per received flow
// on every collector connection's goroutine.
var traceBuffers = sync.Pool{New: func() any { return new([]byte) }}

// ProtoToFlowLogPolicy returns the interned, marshaled form of a policy trace, which is how a
// FlowKey stores it. The trace is marshaled into a pooled buffer, so a trace that is already
// interned costs no allocation.
func ProtoToFlowLogPolicy(p *proto.PolicyTrace) unique.Handle[string] {
	// The pool only ever holds *[]byte, so a failed assertion is a bug; marshal into a new buffer.
	buf, ok := traceBuffers.Get().(*[]byte)
	if !ok {
		logrus.Error("BUG: policy trace buffer pool returned an unexpected type")
		buf = new([]byte)
	}
	defer traceBuffers.Put(buf)

	b, err := goproto.MarshalOptions{}.MarshalAppend((*buf)[:0], p)
	if err != nil {
		logrus.WithError(err).Error("Failed to marshal policy trace")
		return unique.Make("")
	}
	*buf = b

	// unique.Make copies a string before interning it and only reads it to look it up, so it can
	// be handed a view of the buffer instead of a copy.
	return unique.Make(unsafe.String(unsafe.SliceData(b), len(b)))
}

// FlowIntoProto unpacks the memory optimized types.Flow object into the given proto.Flow object
// for use on the wire. Callers can re-use the same memory for the proto.Flow object across
// messages to reduce allocations. pf.Key.Policies is shared with other callers, so it must
// not be modified.
func FlowIntoProto(f *Flow, pf *proto.Flow) {
	flowIntoProto(f, pf, CachedPolicyTrace)
}

// FlowIntoProtoUncached is FlowIntoProto without the process-wide trace cache: it decodes the
// policy trace afresh on every call. Processes other than Goldmane, such as Felix sending flows
// to it, use this so they don't hold a cluster-sized cache.
func FlowIntoProtoUncached(f *Flow, pf *proto.Flow) {
	flowIntoProto(f, pf, FlowLogPolicyToProto)
}

func flowIntoProto(f *Flow, pf *proto.Flow, decode func(unique.Handle[string]) *proto.PolicyTrace) {
	if pf == nil {
		logrus.Panic("FlowIntoProto called with nil proto")
	}

	// Reset so no field carries over from the previous flow, but keep the key and label buffers.
	key, srcLabels, dstLabels := pf.Key, pf.SourceLabels[:0], pf.DestLabels[:0]
	goproto.Reset(pf)
	if key == nil {
		key = &proto.FlowKey{}
	} else {
		goproto.Reset(key)
	}
	pf.Key = key

	flowKeyIntoProto(f.Key, pf.Key, decode)
	pf.StartTime = f.StartTime
	pf.EndTime = f.EndTime
	pf.SourceLabels = splitHandleInto(srcLabels, f.SourceLabels)
	pf.DestLabels = splitHandleInto(dstLabels, f.DestLabels)
	pf.SourceIps = f.SourceIps
	pf.DestIps = f.DestIps
	pf.PacketsIn = f.PacketsIn
	pf.PacketsOut = f.PacketsOut
	pf.BytesIn = f.BytesIn
	pf.BytesOut = f.BytesOut
	pf.NumConnectionsStarted = f.NumConnectionsStarted
	pf.NumConnectionsCompleted = f.NumConnectionsCompleted
	pf.NumConnectionsLive = f.NumConnectionsLive
}

func flowKeyIntoProto(k *FlowKey, pfk *proto.FlowKey, decode func(unique.Handle[string]) *proto.PolicyTrace) {
	if pfk == nil {
		logrus.Panic("flowKeyIntoProto called with nil proto")
	}

	source := k.source.Value()
	destination := k.dest.Value()
	meta := k.meta.Value()
	pfk.SourceName = source.SourceName
	pfk.SourceNamespace = source.SourceNamespace
	pfk.SourceType = source.SourceType
	pfk.DestName = destination.DestName
	pfk.DestNamespace = destination.DestNamespace
	pfk.DestType = destination.DestType
	pfk.DestPort = destination.DestPort
	pfk.DestServiceName = destination.DestServiceName
	pfk.DestServiceNamespace = destination.DestServiceNamespace
	pfk.DestServicePortName = destination.DestServicePortName
	pfk.DestServicePort = destination.DestServicePort
	pfk.Proto = meta.Proto
	pfk.Reporter = meta.Reporter
	pfk.Action = meta.Action
	pfk.Policies = decode(k.Policies())
}

// splitHandleInto appends the comma-separated elements of h to dst. An empty h returns dst
// unchanged, so a reused buffer survives flows without labels.
func splitHandleInto(dst []string, h unique.Handle[string]) []string {
	v := h.Value()
	if v == "" {
		return dst
	}
	for {
		i := strings.IndexByte(v, ',')
		if i < 0 {
			return append(dst, v)
		}
		dst = append(dst, v[:i])
		v = v[i+1:]
	}
}

func FlowToProto(f *Flow) *proto.Flow {
	return &proto.Flow{
		Key:                     flowKeyToProto(f.Key),
		StartTime:               f.StartTime,
		EndTime:                 f.EndTime,
		SourceLabels:            fromHandles(f.SourceLabels),
		DestLabels:              fromHandles(f.DestLabels),
		SourceIps:               f.SourceIps,
		DestIps:                 f.DestIps,
		PacketsIn:               f.PacketsIn,
		PacketsOut:              f.PacketsOut,
		BytesIn:                 f.BytesIn,
		BytesOut:                f.BytesOut,
		NumConnectionsStarted:   f.NumConnectionsStarted,
		NumConnectionsCompleted: f.NumConnectionsCompleted,
		NumConnectionsLive:      f.NumConnectionsLive,
	}
}

func flowKeyToProto(f *FlowKey) *proto.FlowKey {
	if f == nil {
		return nil
	}
	source := f.source.Value()
	destination := f.dest.Value()
	meta := f.meta.Value()
	return &proto.FlowKey{
		SourceName:           source.SourceName,
		SourceNamespace:      source.SourceNamespace,
		SourceType:           source.SourceType,
		DestName:             destination.DestName,
		DestNamespace:        destination.DestNamespace,
		DestType:             destination.DestType,
		DestPort:             destination.DestPort,
		DestServiceName:      destination.DestServiceName,
		DestServiceNamespace: destination.DestServiceNamespace,
		DestServicePortName:  destination.DestServicePortName,
		DestServicePort:      destination.DestServicePort,
		Proto:                meta.Proto,
		Reporter:             meta.Reporter,
		Action:               meta.Action,
		Policies:             FlowLogPolicyToProto(f.Policies()),
	}
}

func FlowLogPolicyToProto(h unique.Handle[string]) *proto.PolicyTrace {
	f := h.Value()
	var p proto.PolicyTrace
	if f != "" {
		if err := goproto.Unmarshal([]byte(f), &p); err != nil {
			logrus.WithError(err).Error("Failed to unmarshal policy trace")
		}
	}
	sortPolicyHits(p.EnforcedPolicies)
	sortPolicyHits(p.PendingPolicies)
	return &p
}

func sortPolicyHits(hits []*proto.PolicyHit) {
	slices.SortFunc(hits, func(a, b *proto.PolicyHit) int {
		return cmp.Compare(a.PolicyIndex, b.PolicyIndex)
	})
}

func toHandles(labels []string) unique.Handle[string] {
	slices.Sort(labels)
	return unique.Make(strings.Join(labels, ","))
}

func fromHandles(handles unique.Handle[string]) []string {
	if handles.Value() == "" {
		return nil
	}
	return strings.Split(handles.Value(), ",")
}
