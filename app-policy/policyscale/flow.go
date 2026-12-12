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

package policyscale

import (
	"fmt"
	"math/rand"
	"net"
	"net/netip"
)

// The addresses and ports the denied flows use. TEST-NET addresses: generated IP set members and
// rule CIDRs all come from 10.0.0.0/8, so no rule matches them on address and the walk covers the
// whole policy set.
const (
	SourceIP     = "192.0.2.10"
	DeniedDestIP = "198.51.100.20"
	// UnlistedIP is in no generated set and no rule CIDR, and unlike the two above it is not in
	// the sentinel set either.
	UnlistedIP = "203.0.113.1"

	DefaultSourcePort = 45000
	// BaselineDestPort is the denied ingress flow's destination port; no baseline rule uses it.
	BaselineDestPort = 8080

	ProtocolICMP    = 1
	ProtocolTCP     = 6
	ProtocolUDP     = 17
	ProtocolICMPv6  = 58
	ProtocolSCTP    = 132
	ProtocolUDPLite = 136
)

// Flow is an L4 flow with no L7 attributes, as the collector presents flows to the engine.
type Flow struct {
	SrcIP, DstIP     net.IP
	SrcPort, DstPort int
	Protocol         int
}

func (f *Flow) GetSourceIP() net.IP                { return f.SrcIP }
func (f *Flow) GetDestIP() net.IP                  { return f.DstIP }
func (f *Flow) GetSourcePort() int                 { return f.SrcPort }
func (f *Flow) GetDestPort() int                   { return f.DstPort }
func (f *Flow) GetProtocol() int                   { return f.Protocol }
func (f *Flow) GetHttpMethod() *string             { return nil }
func (f *Flow) GetHttpPath() *string               { return nil }
func (f *Flow) GetSourcePrincipal() *string        { return nil }
func (f *Flow) GetDestPrincipal() *string          { return nil }
func (f *Flow) GetSourceLabels() map[string]string { return nil }
func (f *Flow) GetDestLabels() map[string]string   { return nil }

func (f *Flow) String() string {
	return fmt.Sprintf("%d %s:%d->%s:%d", f.Protocol, f.SrcIP, f.SrcPort, f.DstIP, f.DstPort)
}

// ICMPTypeCode returns the ICMP type and code an ICMP flow carries, in the high and low byte of
// its destination port, which is where the flow-log collector keeps them.
func ICMPTypeCode(f *Flow) (typ, code int) {
	return f.DstPort >> 8 & 0xff, f.DstPort & 0xff
}

// NewFlow builds a TCP flow.
func NewFlow(srcIP string, srcPort int, dstIP string, dstPort int) *Flow {
	return &Flow{
		SrcIP:    net.ParseIP(srcIP),
		DstIP:    net.ParseIP(dstIP),
		SrcPort:  srcPort,
		DstPort:  dstPort,
		Protocol: ProtocolTCP,
	}
}

// DeniedFlow returns a flow that no rule in the given direction matches, so an evaluation walks
// the whole policy set and ends in the tier default deny. In the egress direction it uses the most
// popular port, so that the address criteria of every rule sharing that port are evaluated too.
func (fx *Fixture) DeniedFlow(dir Direction) *Flow {
	port := BaselineDestPort
	if dir == Egress && fx.Spec.Egress != nil && len(fx.Spec.Egress.PortWeights) > 0 {
		port = int(fx.Spec.Egress.PortWeights[0].Port)
	}
	return NewFlow(SourceIP, DefaultSourcePort, DeniedDestIP, port)
}

// MatchingFlow returns a flow aimed at the rule at the given position of the walk in a direction:
// one that satisfies that rule's criteria. An earlier rule with overlapping criteria may match it
// first; Expect gives the actual verdict. In the baseline preset that is the common case: a flow
// aimed at a rule with no IP set reference uses BaselineGuardPort, so the first such rule in the
// walk matches it. A flow aimed at a rule that cannot match (an empty IP set, or a rule whose
// position is out of range) is a denied flow.
func (fx *Fixture) MatchingFlow(dir Direction, ordinal int) *Flow {
	f := fx.DeniedFlow(dir)
	_, r, ok := fx.ruleAt(dir, ordinal)
	if !ok {
		return f
	}
	if r.shape != nil {
		for _, sf := range r.shape.Flows {
			if sf.Hit && len(sf.Differences) == 0 {
				c := *sf.Flow
				return &c
			}
		}
		return f
	}
	if len(r.dstPorts) > 0 {
		f.DstPort = int(r.dstPorts[0])
	}
	switch {
	case r.dstNet.IsValid():
		f.DstIP = net.ParseIP(r.dstNet.Addr().Next().Next().String())
	case r.dstSet != "":
		f.DstIP = fx.addrMatching(r.dstSet)
	case r.srcSet != "":
		f.SrcIP = fx.addrMatching(r.srcSet)
	}
	return f
}

// addrMatching returns an address that satisfies a positive reference to the set: its first
// member, or, for a set the store does not hold (the engine skips those), an address outside the
// sentinel set. Nil when the set is present but empty, which no address satisfies.
func (fx *Fixture) addrMatching(setID string) net.IP {
	s := fx.sets[setID]
	if s.missing {
		return net.ParseIP(UnlistedIP)
	}
	if len(s.members) == 0 {
		return nil
	}
	ip, _, err := net.ParseCIDR(s.members[0])
	if err != nil {
		panic(err)
	}
	return ip
}

// FlowModel describes the mix of flows a Sampler produces.
type FlowModel struct {
	Direction Direction
	// MissFraction is the fraction of new flows that match no rule and walk the whole set.
	MissFraction float64
	// RepeatFraction is the fraction of flows that repeat an earlier flow's addresses and
	// destination port with a new source port, the way clients reconnect. It decides whether a
	// verdict cache keyed without the source port can help.
	RepeatFraction float64
	// RecentWindow is how many distinct flows repeats are drawn from. Default 1024.
	RecentWindow int
}

// Sampler produces flows following a FlowModel: each matching flow is aimed at a rule chosen
// uniformly from the walk. In the baseline preset, a flow aimed at a rule with no IP set reference
// stops at the first such rule (see MatchingFlow), so with the default spec most matching flows end
// early in the walk and only the misses (MissFraction) walk all of it.
type Sampler struct {
	fx     *Fixture
	rng    *rand.Rand
	model  FlowModel
	recent []*Flow
}

// NewSampler returns a deterministic sampler for the fixture.
func (fx *Fixture) NewSampler(seed int64, model FlowModel) *Sampler {
	if model.RecentWindow <= 0 {
		model.RecentWindow = 1024
	}
	return &Sampler{fx: fx, rng: rand.New(rand.NewSource(seed)), model: model}
}

// Next returns the next flow. The returned flow is the caller's to keep.
func (s *Sampler) Next() *Flow {
	if len(s.recent) > 0 && s.rng.Float64() < s.model.RepeatFraction {
		f := *s.recent[s.rng.Intn(len(s.recent))]
		f.SrcPort = s.ephemeralPort()
		return &f
	}
	// The sampler keeps its own copy for later repeats, so a caller may change the flow it gets.
	var f *Flow
	if rules := s.fx.Rules(s.model.Direction); rules == 0 || s.rng.Float64() < s.model.MissFraction {
		f = s.fx.DeniedFlow(s.model.Direction)
	} else {
		f = s.fx.MatchingFlow(s.model.Direction, s.rng.Intn(rules))
	}
	f.SrcPort = s.ephemeralPort()
	kept := *f
	if len(s.recent) < s.model.RecentWindow {
		s.recent = append(s.recent, &kept)
	} else {
		s.recent[s.rng.Intn(len(s.recent))] = &kept
	}
	return f
}

func (s *Sampler) ephemeralPort() int {
	return 32768 + s.rng.Intn(28232)
}

// Prefixes returns the address ranges the fixture's flows and rules use. A sink that answers the
// generated destinations needs routes for them, and an ingress run that sends from the generated
// sources must be allowed to use them.
func (fx *Fixture) Prefixes() []netip.Prefix {
	var out []netip.Prefix
	if fx.Spec.Baseline != nil || fx.Spec.Egress != nil {
		// Rule CIDRs and set members, then the TEST-NETs the denied and spread flows use.
		out = append(out, netip.MustParsePrefix("10.0.0.0/8"))
	}
	if p := fx.Spec.Shapes; p != nil {
		out = append(out, netip.PrefixFrom(p.LocalIPv4, 32), p.PeerIPv4, netip.PrefixFrom(p.LocalIPv6, 128), p.PeerIPv6)
	}
	for _, a := range []string{SourceIP, DeniedDestIP, UnlistedIP} {
		out = append(out, netip.PrefixFrom(netip.MustParseAddr(a), 24).Masked())
	}
	return out
}
