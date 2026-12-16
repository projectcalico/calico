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
	"os"
	"strconv"
)

// Direction of the rules a policy carries, and of an evaluation.
type Direction int

const (
	Ingress Direction = iota
	Egress
)

func (d Direction) String() string {
	if d == Egress {
		return "egress"
	}
	return "ingress"
}

// Spec describes a synthetic policy set applied to one endpoint. A nil preset is left out.
type Spec struct {
	// Seed drives every random choice. Two Specs that are equal build identical fixtures.
	Seed     int64
	Baseline *BaselineParams
	Egress   *EgressParams
	Shapes   *ShapesParams
	// Profile names a profile on the endpoint that allows everything, as the namespace profile
	// kns.<namespace> of every Kubernetes pod does; a flow that gets past every tier ends there.
	// Empty leaves the endpoint with no profile.
	Profile string
}

// DefaultProfile is the presets' profile: that of a pod in the default namespace.
const DefaultProfile = "kns.default"

// DefaultSeed is the seed the presets use; engine numbers are comparable across runs only with
// the same seed.
const DefaultSeed = 20200

// SizeBucket is one bucket of an IP set size histogram: Sets sets of between MinSize and MaxSize
// members each.
type SizeBucket struct {
	Sets, MinSize, MaxSize int
}

// BaselineParams describes a policy store dominated by "baseline" policies: every policy applies
// to the endpoint, and almost every rule is a Pass. The rules are ingress rules.
type BaselineParams struct {
	Tier           string
	Policies       int
	RulesPerPolicy int
	// DenyRules and AllowRules are spread at random over the rule slots; every other rule is a Pass.
	DenyRules  int
	AllowRules int
	// IPSetRefFraction is the fraction of rules that reference an IP set. A rule whose set is left
	// out of the store pairs the reference with a negated reference to the sentinel set (which
	// holds the denied flow's addresses), so that it still misses when the engine skips the absent
	// set. A rule whose set is present needs no such guard, and has none: Felix would fold it into
	// the positive reference, leaving one set lookup per rule. Rules with no reference are guarded
	// by a destination port that denied flows never use (BaselineGuardPort).
	IPSetRefFraction float64
	// MissingIPSets is how many referenced sets to leave out of the store, reproducing the
	// "IPSet not found" warning storm seen when the store is out of sync.
	MissingIPSets int
	// SizeHistogram is the IP set size distribution. Members are unique /32s from 10.0.0.0/9.
	SizeHistogram []SizeBucket
}

// PortWeight is the fraction of egress rules whose destination ports include Port.
type PortWeight struct {
	Port     int32
	Fraction float64
}

// PortCount is one entry of the spread of port counts. A rule tries the entries in order, each
// coming up with its Fraction, and the first that comes up gives it Count ports, topped up from
// the tail. A rule no entry comes up for keeps its popular ports, or one tail port if it has none.
type PortCount struct {
	Count    int
	Fraction float64
}

// EgressParams describes a single-tier destination allow-list: every policy applies to the
// endpoint, every rule is a Pass matching a destination address plus a handful of destination
// ports, and a flow that matches nothing meets the tier default deny.
type EgressParams struct {
	Tier           string
	Policies       int
	RulesPerPolicy int
	// IPSetRuleFraction is the fraction of rules whose destination is an IP set, which is what a
	// selector becomes by the time it reaches the engine; the rest carry a CIDR. CIDRs are handed
	// out sequentially from 10.0.0.0/9 so that no two rules share one.
	IPSetRuleFraction float64
	// IPSets and MembersPerSet size the destination sets. Members are unique /32s from
	// 10.128.0.0/9, disjoint from the rule CIDRs.
	IPSets        int
	MembersPerSet int
	// PortWeights is the head of the destination port distribution; PortsPerRule the spread of
	// port counts per rule. Rules top up from a long tail of otherwise-unique ports.
	PortWeights  []PortWeight
	PortsPerRule []PortCount
	// TargetDepth, when positive, turns the rule at this fraction of the walk into an Allow with a
	// CIDR and a port of its own, so that a flow aimed at it matches nothing earlier and measures a
	// match at a known depth; see Fixture.EgressTarget.
	TargetDepth float64
}

// DefaultBaseline returns the anonymised per-node scale measured in a large production
// deployment: 294 policies of 68 rules, ~24% referencing one of 3,708 IP sets, dominated by tiny
// sets with a long tail of large ones. The measured sets held ~256k members in total; drawn
// uniformly within each bucket the histogram gives about 1M, which the tests pin.
func DefaultBaseline() BaselineParams {
	return BaselineParams{
		Tier:             "perimeter",
		Policies:         294,
		RulesPerPolicy:   68,
		DenyRules:        10,
		AllowRules:       1,
		IPSetRefFraction: 0.242, // ~4,838 IP set references across 294*68 rules.
		SizeHistogram: []SizeBucket{
			{4, 0, 0},
			{3035, 1, 9},
			{446, 10, 99},
			{64, 100, 999},
			{158, 1000, 9999},
			{1, 54566, 54566},
		},
	}
}

// DefaultEgress returns the second rule-set shape measured in production: 301 policies of 62
// egress rules (18,662 in all), 4,644 of 18,675 measured rules with a selector destination, and
// the measured port distribution (443 on 18% of rules, 11001 and 27054 on 12% each, 80 on 8%;
// median 2 ports per rule, mean ~5). Drawn as PortCount describes, the preset's rules carry fewer
// ports than measured: median 1, mean about 2. The target sits at 65% of the walk.
func DefaultEgress() EgressParams {
	return EgressParams{
		Tier:              "perimeter",
		Policies:          301,
		RulesPerPolicy:    62,
		IPSetRuleFraction: 0.25,
		IPSets:            3862,
		MembersPerSet:     3,
		PortWeights: []PortWeight{
			{443, 0.182},
			{11001, 0.123},
			{27054, 0.122},
			{80, 0.081},
		},
		PortsPerRule: []PortCount{
			{1, 0.25},
			{2, 0.45},
			{3, 0.15},
			{8, 0.10},
			{20, 0.05},
		},
		TargetDepth: 0.65,
	}
}

// Baseline is the baseline preset on its own.
func Baseline() Spec {
	p := DefaultBaseline()
	return Spec{Seed: DefaultSeed, Baseline: &p, Profile: DefaultProfile}
}

// EgressAllowList is the egress allow-list preset on its own.
func EgressAllowList() Spec {
	p := DefaultEgress()
	return Spec{Seed: DefaultSeed, Egress: &p, Profile: DefaultProfile}
}

// Validate reports a Spec that Build can't turn into a faithful policy set: a negative count, more
// deny and allow rules than baseline rules, rules that reference IP sets when there are none, a
// policy with more rules than the API takes, an egress target with no popular port or at the end
// of the walk, or more egress CIDRs than the range they draw from holds, which would make later
// rules repeat earlier rules' destinations.
func (s Spec) Validate() error {
	if b := s.Baseline; b != nil {
		if b.RulesPerPolicy > maxRulesPerPolicy {
			return fmt.Errorf("policyscale: %d rules per baseline policy, more than the API's %d", b.RulesPerPolicy, maxRulesPerPolicy)
		}
		if min(b.Policies, b.RulesPerPolicy, b.DenyRules, b.AllowRules, b.MissingIPSets) < 0 {
			return fmt.Errorf("policyscale: negative baseline count")
		}
		if n := b.Policies * b.RulesPerPolicy; b.DenyRules+b.AllowRules > n {
			return fmt.Errorf("policyscale: %d deny and allow rules, more than the %d baseline rules", b.DenyRules+b.AllowRules, n)
		}
		sets := 0
		for _, bk := range b.SizeHistogram {
			if bk.Sets < 0 || bk.MinSize < 0 || bk.MaxSize < bk.MinSize {
				return fmt.Errorf("policyscale: bad size bucket %+v", bk)
			}
			sets += bk.Sets
		}
		if b.IPSetRefFraction > 0 && sets == 0 {
			return fmt.Errorf("policyscale: baseline rules reference IP sets but the histogram has none")
		}
	}
	if e := s.Egress; e != nil {
		if e.RulesPerPolicy > maxRulesPerPolicy {
			return fmt.Errorf("policyscale: %d rules per egress policy, more than the API's %d", e.RulesPerPolicy, maxRulesPerPolicy)
		}
		if min(e.Policies, e.RulesPerPolicy, e.IPSets, e.MembersPerSet) < 0 {
			return fmt.Errorf("policyscale: negative egress count")
		}
		if e.IPSetRuleFraction > 0 && e.IPSets == 0 {
			return fmt.Errorf("policyscale: egress rules reference IP sets but there are none")
		}
		n := e.Policies * e.RulesPerPolicy
		if e.TargetDepth > 0 {
			if e.TargetDepth >= 1 || len(e.PortWeights) == 0 {
				return fmt.Errorf("policyscale: an egress target needs a depth below 1 and a popular port")
			}
			// The target takes a CIDR of its own on top of the one its slot may have drawn.
			n++
		}
		if n > egressCIDRPool {
			return fmt.Errorf("policyscale: %d egress CIDRs, more than the %d distinct ones they draw from", n, egressCIDRPool)
		}
	}
	return nil
}

const (
	// maxRulesPerPolicy is the most rules the API takes in one direction of a policy.
	maxRulesPerPolicy = 1024
	// egressCIDRPool is the number of /28s in 10.0.0.0/9, from which egress rules draw their
	// destination CIDRs once there are too many for /24s.
	egressCIDRPool = 1 << 19
)

// ScaleFromEnv returns spec with its egress dimensions overridden by the POLICYSCALE_POLICIES,
// POLICYSCALE_RULES_PER_POLICY and POLICYSCALE_IPSETS environment variables where set, so that
// the benchmarks and the policyscale command can be pointed at a larger set than the presets
// without a code change. Unset or unparsable variables leave the preset value alone.
func ScaleFromEnv(spec Spec) Spec {
	if spec.Egress == nil {
		return spec
	}
	e := *spec.Egress
	override := func(name string, dst *int) {
		if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
			*dst = v
		}
	}
	override("POLICYSCALE_POLICIES", &e.Policies)
	override("POLICYSCALE_RULES_PER_POLICY", &e.RulesPerPolicy)
	override("POLICYSCALE_IPSETS", &e.IPSets)
	spec.Egress = &e
	return spec
}

// Composite applies both presets to one endpoint: the baseline set governs its ingress
// evaluations and the allow-list its egress evaluations.
func Composite() Spec {
	b, e := DefaultBaseline(), DefaultEgress()
	return Spec{Seed: DefaultSeed, Baseline: &b, Egress: &e, Profile: DefaultProfile}
}
