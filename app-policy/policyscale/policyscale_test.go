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

package policyscale_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	googleproto "google.golang.org/protobuf/proto"

	. "github.com/projectcalico/calico/app-policy/policyscale"
)

func TestPresetScale(t *testing.T) {
	cases := []struct {
		name                       string
		spec                       Spec
		ingressRules, egressRules  int
		ingressPolicies, egressPol int
		sets                       int
	}{
		{"baseline", Baseline(), 294 * 68, 0, 294, 0, 3708},
		{"egress", EgressAllowList(), 0, 301 * 62, 0, 301, 3862},
		{"composite", Composite(), 294 * 68, 301 * 62, 294, 301, 3708 + 3862},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := map[string]*Fixture{"baseline": BaselineFixture(), "egress": EgressFixture(), "composite": CompositeFixture()}[c.name]
			if got := fx.Rules(Ingress); got != c.ingressRules {
				t.Errorf("ingress rules: got %d, want %d", got, c.ingressRules)
			}
			if got := fx.Rules(Egress); got != c.egressRules {
				t.Errorf("egress rules: got %d, want %d", got, c.egressRules)
			}
			if got := fx.Policies(Ingress); got != c.ingressPolicies {
				t.Errorf("ingress policies: got %d, want %d", got, c.ingressPolicies)
			}
			if got := fx.Policies(Egress); got != c.egressPol {
				t.Errorf("egress policies: got %d, want %d", got, c.egressPol)
			}
			if got := fx.IPSets(); got != c.sets {
				t.Errorf("IP sets: got %d, want %d", got, c.sets)
			}
			if got := fx.Tiers(); len(got) != 1 || got[0] != "perimeter" {
				t.Errorf("tiers: got %v, want [perimeter]", got)
			}
			store := fx.NewStore()
			if got := len(store.PolicyByID); got != c.ingressPolicies+c.egressPol {
				t.Errorf("store policies: got %d", got)
			}
			if got := len(store.IPSetByID); got != c.sets {
				t.Errorf("store IP sets: got %d, want %d", got, c.sets)
			}
			// The sets, the policies, and the endpoint's profile.
			if got := len(fx.Updates()); got != c.sets+c.ingressPolicies+c.egressPol+1 {
				t.Errorf("updates: got %d", got)
			}
			if got := len(store.ProfileByID); got != 1 {
				t.Errorf("store profiles: got %d", got)
			}
		})
	}
}

func TestBaselineMembersMatchMeasurement(t *testing.T) {
	fx := BaselineFixture()
	// The histogram sums to 3,708 sets. Sizes are drawn uniformly within each bucket, so the
	// 1,000-9,999 bucket alone contributes ~870k members and the set holds about 1M in all, four
	// times the measured ~256k; the measured distribution was skewed towards the small end of each
	// bucket. Pin the generated total so that a change to it is deliberate.
	if got := fx.IPSetMembers(); got < 950_000 || got > 1_100_000 {
		t.Errorf("baseline members: got %d, want about 1M", got)
	}
}

func TestMissingSets(t *testing.T) {
	spec := Baseline()
	spec.Baseline.MissingIPSets = 8
	fx := Build(spec)
	if got := fx.MissingIPSets(); got != 8 {
		t.Fatalf("missing sets: got %d, want 8", got)
	}
	if fx.MissingSetReferences() < 8 {
		t.Errorf("missing references: got %d, want at least one per missing set", fx.MissingSetReferences())
	}
	if got := len(fx.NewStore().IPSetByID); got != 3709-8 {
		t.Errorf("store sets: got %d, want %d", got, 3709-8)
	}
}

func TestDeterministic(t *testing.T) {
	same := func(a, b *Fixture) bool {
		ua, ub := a.Updates(), b.Updates()
		if len(ua) != len(ub) {
			return false
		}
		for i := range ua {
			if !googleproto.Equal(ua[i], ub[i]) {
				return false
			}
		}
		return true
	}
	a := Build(smallComposite())
	if !same(a, Build(smallComposite())) {
		t.Fatal("two builds of the same spec differ")
	}
	other := smallComposite()
	other.Seed++
	if same(a, Build(other)) {
		t.Fatal("a different seed built the same policy set")
	}
}

func TestEgressTargetAndOracle(t *testing.T) {
	fx := EgressFixture()
	tgt := fx.EgressTarget()
	if tgt == nil {
		t.Fatal("no egress target")
	}
	numRules := 301 * 62
	if tgt.Ordinal != int(0.65*float64(numRules)) || tgt.RulesWalked != tgt.Ordinal+1 {
		t.Errorf("target position: %+v", tgt)
	}
	want := []Verdict{{Kind: v3.KindGlobalNetworkPolicy, Tier: "perimeter", Policy: tgt.Policy, Index: tgt.RuleIndex, Action: "allow"}}
	for name, f := range map[string]*Flow{
		"tail port":    NewFlow(SourceIP, DefaultSourcePort, tgt.AddrInCIDR, int(tgt.TailPort)),
		"popular port": NewFlow(SourceIP, DefaultSourcePort, tgt.AddrInCIDR, int(tgt.PopularPort)),
		"aimed":        fx.MatchingFlow(Egress, tgt.Ordinal),
	} {
		if got := fx.Expect(Egress, f); !equalVerdicts(got, want) {
			t.Errorf("%s flow %v: got %v, want %v", name, f, got, want)
		}
	}

	denied := fx.Expect(Egress, fx.DeniedFlow(Egress))
	wantDenied := []Verdict{{Kind: v3.KindGlobalNetworkPolicy, Tier: "perimeter", Policy: "egress-300", Index: TierDefaultIndex, Action: "deny"}}
	if !equalVerdicts(denied, wantDenied) {
		t.Errorf("denied flow: got %v, want %v", denied, wantDenied)
	}

	// The rules carry the protocol the API requires with ports, so a UDP copy of the aimed flow
	// meets the tier default, on a cluster as in the store.
	udp := *fx.MatchingFlow(Egress, tgt.Ordinal)
	udp.Protocol = ProtocolUDP
	if got := fx.Expect(Egress, &udp); !equalVerdicts(got, wantDenied) {
		t.Errorf("UDP copy of the aimed flow: got %v, want %v", got, wantDenied)
	}

	// A flow aimed at any rule is matched by that rule or an earlier one, never a later one.
	for _, ordinal := range []int{0, 1, 4000, 18661} {
		f := fx.MatchingFlow(Egress, ordinal)
		got := fx.Expect(Egress, f)
		if len(got) == 0 || got[0].Index == TierDefaultIndex {
			t.Errorf("flow aimed at rule %d was denied: %v", ordinal, got)
			continue
		}
		if pos := egressOrdinal(got[0]); pos > ordinal {
			t.Errorf("flow aimed at rule %d matched later rule %d (%v)", ordinal, pos, got[0])
		}
	}
}

func TestBaselineOracle(t *testing.T) {
	fx := BaselineFixture()
	denied := fx.Expect(Ingress, fx.DeniedFlow(Ingress))
	wantDenied := []Verdict{{Kind: v3.KindGlobalNetworkPolicy, Tier: "perimeter", Policy: "policy-293", Index: TierDefaultIndex, Action: "deny"}}
	if !equalVerdicts(denied, wantDenied) {
		t.Errorf("denied flow: got %v, want %v", denied, wantDenied)
	}

	// The set-guarded rules match a flow drawn from their set; the port-guarded ones never do,
	// so a flow aimed at one of those is matched by the first port-guarded rule instead.
	passes, finals := 0, 0
	for ordinal := 0; ordinal < fx.Rules(Ingress); ordinal += 97 {
		f := fx.MatchingFlow(Ingress, ordinal)
		got := fx.Expect(Ingress, f)
		if len(got) == 0 {
			t.Fatalf("empty trace for %v", f)
		}
		if got[0].Index == TierDefaultIndex {
			t.Errorf("flow aimed at rule %d was denied: %v", ordinal, got)
			continue
		}
		if pos := baselineOrdinal(got[0]); pos > ordinal {
			t.Errorf("flow aimed at rule %d matched later rule %d (%v)", ordinal, pos, got[0])
		}
		// A protocol outside 1..255 matches no rule, the set-guarded ones with no protocol
		// included.
		invalid := *f
		invalid.Protocol = 0
		if got := fx.Expect(Ingress, &invalid); !equalVerdicts(got, wantDenied) {
			t.Errorf("protocol 0 copy of the flow aimed at rule %d: got %v, want %v", ordinal, got, wantDenied)
		}
		switch got[0].Action {
		case "pass":
			passes++
			// A pass with no further tier ends in the endpoint's profile, which allows, as the
			// namespace profile of a Kubernetes pod does.
			want := Verdict{Kind: v3.KindProfile, Tier: ProfileName, Policy: DefaultProfile, Index: 0, Action: "allow"}
			if len(got) != 2 || got[1] != want {
				t.Errorf("pass trace for rule %d: %v", ordinal, got)
			}
		default:
			finals++
			if len(got) != 1 {
				t.Errorf("final trace for rule %d: %v", ordinal, got)
			}
		}
	}
	if passes == 0 {
		t.Error("no aimed flow reached a pass rule")
	}
}

func TestSampler(t *testing.T) {
	fx := EgressFixture()
	s := fx.NewSampler(1, FlowModel{Direction: Egress, MissFraction: 0.2, RepeatFraction: 0.3})
	seen := map[string]int{}
	denied := 0
	for i := 0; i < 500; i++ {
		f := s.Next()
		if f.Protocol != ProtocolTCP || f.SrcPort < 32768 {
			t.Fatalf("unexpected flow %v", f)
		}
		key := fmt.Sprintf("%s>%s:%d", f.SrcIP, f.DstIP, f.DstPort)
		seen[key]++
		if v := fx.Expect(Egress, f); v[0].Index == TierDefaultIndex {
			denied++
		}
	}
	if denied < 50 || denied > 250 {
		t.Errorf("denied flows: %d of 500, want roughly 20%% plus their repeats", denied)
	}
	repeats := 0
	for _, n := range seen {
		repeats += n - 1
	}
	if repeats < 75 {
		t.Errorf("repeated flows: %d of 500, want roughly 30%%", repeats)
	}
}

// Past the /24 pool the builder hands out /28s; every rule CIDR must still be unique, and the
// reference presets keep their /24s.
func TestWideCIDRPool(t *testing.T) {
	ruleNets := func(fx *Fixture) []string {
		var nets []string
		for _, u := range fx.Updates() {
			if p := u.GetActivePolicyUpdate(); p != nil {
				for _, r := range p.Policy.OutboundRules {
					nets = append(nets, r.DstNet...)
				}
			}
		}
		return nets
	}

	e := DefaultEgress()
	e.Policies, e.RulesPerPolicy, e.IPSets = 2000, 20, 500 // 40,000 rules: past the 32,768 /24s
	fx := Build(Spec{Seed: DefaultSeed, Egress: &e})
	seen := map[string]bool{}
	for _, n := range ruleNets(fx) {
		if !strings.HasSuffix(n, "/28") {
			t.Fatalf("rule CIDR %s is not a /28", n)
		}
		if seen[n] {
			t.Fatalf("rule CIDR %s handed out twice", n)
		}
		seen[n] = true
	}
	if len(seen) < 25000 {
		t.Fatalf("only %d CIDR rules; expected ~30,000 of 40,000", len(seen))
	}
	// The target's address must sit inside its own rule's /28.
	tg := fx.EgressTarget()
	if tg == nil {
		t.Fatal("no egress target")
	}
	if got := fx.Expect(Egress, NewFlow(SourceIP, DefaultSourcePort, tg.AddrInCIDR, int(tg.TailPort))); len(got) == 0 || got[0].Action != "allow" {
		t.Fatalf("target flow verdict %v, want allow", got)
	}

	// The reference preset stays on /24s.
	for _, n := range ruleNets(EgressFixture())[:50] {
		if !strings.HasSuffix(n, "/24") {
			t.Fatalf("reference preset CIDR changed to %s", n)
		}
	}
}

// smallComposite is the composite at a fraction of its size: the same code paths, quick to build.
func smallComposite() Spec {
	spec := Composite()
	spec.Baseline.Policies, spec.Baseline.DenyRules = 20, 3
	spec.Baseline.SizeHistogram = []SizeBucket{{40, 1, 9}, {5, 10, 99}, {1, 1000, 1000}}
	spec.Egress.Policies, spec.Egress.IPSets = 20, 50
	return spec
}

func equalVerdicts(a, b []Verdict) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// egressOrdinal and baselineOrdinal recover a rule's position in the walk from its verdict, using
// the presets' policy naming and rule counts.
func egressOrdinal(v Verdict) int {
	return policyNumber(v.Policy, "egress-")*62 + v.Index
}

func baselineOrdinal(v Verdict) int {
	return policyNumber(v.Policy, "policy-")*68 + v.Index
}

func policyNumber(name, prefix string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(name, prefix))
	if err != nil {
		panic(fmt.Sprintf("policy %q isn't named %sN", name, prefix))
	}
	return n
}

// With no profile on the endpoint, the walk ends as the dataplane reports it: a deny by no profile
// at all, index 0.
func TestExpectWithNoProfile(t *testing.T) {
	spec := Baseline()
	spec.Profile = ""
	fx := Build(spec)
	if ep := fx.Endpoint(); len(ep.ProfileIds) != 0 {
		t.Fatalf("endpoint profiles %v", ep.ProfileIds)
	}
	for ordinal := 0; ordinal < fx.Rules(Ingress); ordinal += 97 {
		got := fx.Expect(Ingress, fx.MatchingFlow(Ingress, ordinal))
		if got[0].Action != "pass" {
			continue
		}
		want := Verdict{Kind: v3.KindProfile, Tier: ProfileName, Policy: NoMatchName, Index: 0, Action: "deny"}
		if len(got) != 2 || got[1] != want {
			t.Fatalf("pass trace for rule %d: %v, want it to end in %v", ordinal, got, want)
		}
		return
	}
	t.Fatal("no aimed flow reached a pass rule")
}

// Each variable scales its own dimension of the egress allow-list, and leaves the rest of the
// preset alone; one that doesn't parse changes nothing.
func TestScaleFromEnv(t *testing.T) {
	t.Setenv("POLICYSCALE_POLICIES", "1000")
	t.Setenv("POLICYSCALE_RULES_PER_POLICY", "20")
	t.Setenv("POLICYSCALE_IPSETS", "nonsense")
	spec := ScaleFromEnv(Composite())
	e, d := spec.Egress, DefaultEgress()
	if e.Policies != 1000 || e.RulesPerPolicy != 20 || e.IPSets != d.IPSets || e.MembersPerSet != d.MembersPerSet ||
		spec.Baseline.Policies != DefaultBaseline().Policies {
		t.Errorf("scaled spec: egress %+v, baseline policies %d", *e, spec.Baseline.Policies)
	}
	if got := ScaleFromEnv(Baseline()); got.Egress != nil || got.Baseline.Policies != DefaultBaseline().Policies {
		t.Errorf("a spec with no egress allow-list changed: %+v", got)
	}
}

// A Spec Build can't make faithful is refused: too many rules for one policy, or for the CIDRs the
// egress rules draw from.
func TestValidate(t *testing.T) {
	for _, c := range []struct {
		name  string
		scale func(*Spec)
		ok    bool
	}{
		{"presets", func(*Spec) {}, true},
		{"10,000 policies of 52 rules", func(s *Spec) { s.Egress.Policies, s.Egress.RulesPerPolicy = 10000, 52 }, true},
		{"10,000 policies of 120 rules", func(s *Spec) { s.Egress.Policies, s.Egress.RulesPerPolicy = 10000, 120 }, false},
		{"1,025 egress rules in a policy", func(s *Spec) { s.Egress.Policies, s.Egress.RulesPerPolicy = 10, 1025 }, false},
		{"1,025 baseline rules in a policy", func(s *Spec) { s.Baseline.RulesPerPolicy = 1025 }, false},
	} {
		spec := Composite()
		c.scale(&spec)
		if err := spec.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: Validate() = %v", c.name, err)
		}
	}
}
