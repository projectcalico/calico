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
	"net"
	"net/netip"
	"slices"
	"strings"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
)

// Verdict is one entry of the rule trace the engine is expected to report: a Pass on the way, or
// the final Allow or Deny, with the fields that identify the rule in a flow log.
type Verdict struct {
	Kind   string // GlobalNetworkPolicy, or Profile for the profile's allow and the no-profile deny.
	Tier   string
	Policy string
	Index  int    // Rule index in the policy; TierDefaultIndex for a tier default; 0 for a profile.
	Action string // allow, deny or pass.
}

const (
	// TierDefaultIndex is the index reported for a tier's default action.
	TierDefaultIndex = -1
	// ProfileName is the tier a profile's verdict is reported under.
	ProfileName = "__PROFILE__"
	// NoMatchName is the name the dataplane reports for the deny when no profile matches, or the
	// endpoint has none.
	NoMatchName = "__NO_MATCH__"
)

func (v Verdict) String() string {
	return fmt.Sprintf("%s/%s/%s[%d]=%s", v.Kind, v.Tier, v.Policy, v.Index, v.Action)
}

// Expect returns the trace the engine must report for the flow in the given direction, computed
// from the generator's own model of each rule rather than from the proto the engine reads, so that
// the two are independent. It follows what the dataplanes enforce: policies of a tier in order,
// first matching rule decides; Allow or Deny ends the evaluation; Pass moves to the next tier; a
// tier none of whose policies matched applies its default action, reported against the tier's last
// policy, with anything but Pass denying; and a flow that gets past every tier ends in the
// endpoint's profile, which allows, or with none, in the deny iptables and nftables report when no
// profile matches. A set the store doesn't hold, which no dataplane ever lacks, is handled as the
// evaluator handles it.
func (fx *Fixture) Expect(dir Direction, f *Flow) []Verdict {
	var trace []Verdict
	for _, t := range fx.tiers {
		policies := t.policies[dir]
		if len(policies) == 0 {
			continue
		}
		matched := false
	Tier:
		for _, p := range policies {
			for i, r := range p.rules {
				if !fx.ruleMatches(r, f) {
					continue
				}
				matched = true
				trace = append(trace, Verdict{Kind: v3.KindGlobalNetworkPolicy, Tier: t.name, Policy: p.name, Index: i, Action: r.action})
				if r.action == "pass" {
					break Tier
				}
				return trace
			}
		}
		if !matched {
			action := "deny"
			if t.defaultAction == string(v3.Pass) {
				action = "pass"
			}
			last := policies[len(policies)-1]
			trace = append(trace, Verdict{Kind: v3.KindGlobalNetworkPolicy, Tier: t.name, Policy: last.name, Index: TierDefaultIndex, Action: action})
			if action != "pass" {
				return trace
			}
		}
	}
	if fx.Spec.Profile != "" {
		return append(trace, Verdict{Kind: v3.KindProfile, Tier: ProfileName, Policy: fx.Spec.Profile, Index: 0, Action: "allow"})
	}
	return append(trace, Verdict{Kind: v3.KindProfile, Tier: ProfileName, Policy: NoMatchName, Index: 0, Action: "deny"})
}

// ruleMatches evaluates a rule's criteria against the flow, the way the dataplanes render them:
//   - a protocol outside 1..255 matches no policy rule (the profile still allows it);
//   - a positive IP set reference requires the address to be a member; a negated one requires it
//     not to be;
//   - a reference to a set the store doesn't hold, which a node never sees, is skipped, as the
//     engine skips it;
//   - an address that is not an IP (nil) is a member of no set and inside no CIDR.
func (fx *Fixture) ruleMatches(r *ruleModel, f *Flow) bool {
	if f.Protocol < 1 || f.Protocol > 255 {
		return false
	}
	if r.protocol != nil && f.Protocol != r.protocol.num() {
		return false
	}
	if len(r.dstPorts) > 0 && !slices.Contains(r.dstPorts, int32(f.DstPort)) {
		return false
	}
	if r.dstNet.IsValid() {
		if a, ok := toAddr(f.DstIP); !ok || !r.dstNet.Contains(a) {
			return false
		}
	}
	return fx.setAllows(r.srcSet, f.SrcIP, true) &&
		fx.setAllows(r.notSrcSet, f.SrcIP, false) &&
		fx.setAllows(r.dstSet, f.DstIP, true) &&
		fx.setAllows(r.notDstSet, f.DstIP, false)
}

// setAllows reports whether a (possibly negated) reference to a set lets the address through.
func (fx *Fixture) setAllows(setID string, ip net.IP, positive bool) bool {
	if setID == "" {
		return true
	}
	s := fx.sets[setID]
	if s.missing {
		return true
	}
	a, ok := toAddr(ip)
	if !ok {
		return !positive
	}
	_, member := s.addrs[a]
	return member == positive
}

func (p *protocolModel) num() int {
	return protocolNumbers[strings.ToLower(p.name)]
}

var protocolNumbers = map[string]int{"tcp": ProtocolTCP}

func toAddr(ip net.IP) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(ip)
	return a.Unmap(), ok
}
