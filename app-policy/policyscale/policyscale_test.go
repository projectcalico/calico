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
	"bytes"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	googleproto "google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/projectcalico/calico/app-policy/checker"
	. "github.com/projectcalico/calico/app-policy/policyscale"
	"github.com/projectcalico/calico/felix/proto"
	validator "github.com/projectcalico/calico/libcalico-go/lib/validator/v3"
)

// A Flow is handed to the engine as it is.
var _ checker.Flow = (*Flow)(nil)

func TestPresetScale(t *testing.T) {
	cases := []struct {
		name                       string
		fixture                    func() *Fixture
		ingressRules, egressRules  int
		ingressPolicies, egressPol int
		sets                       int
	}{
		{"baseline", BaselineFixture, 294 * 68, 0, 294, 0, 3708},
		{"egress", EgressFixture, 0, 301 * 62, 0, 301, 3862},
		{"composite", CompositeFixture, 294 * 68, 301 * 62, 294, 301, 3708 + 3862},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := c.fixture()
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

func TestBaselineMemberTotal(t *testing.T) {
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
	// The behaviour doesn't depend on scale, so a small baseline keeps the race run short.
	spec := smallComposite()
	spec.Egress = nil
	spec.Baseline.MissingIPSets = 8
	fx := Build(spec)
	if got := fx.MissingIPSets(); got != 8 {
		t.Fatalf("missing sets: got %d, want 8", got)
	}
	if fx.MissingSetReferences() < 8 {
		t.Errorf("missing references: got %d, want at least one per missing set", fx.MissingSetReferences())
	}
	store := fx.NewStore()
	if got := len(store.IPSetByID); got != fx.IPSets()-8 {
		t.Errorf("store sets: got %d, want %d", got, fx.IPSets()-8)
	}

	// Count the references to the absent sets in the proto the engine reads, and aim a flow at
	// each rule that has one: the engine skips the absent set, so that rule (or an earlier one with
	// an absent set) matches it, while the sentinel keeps the denied flow walking the whole set.
	refs, ordinal := 0, 0
	for _, u := range fx.Updates() {
		p := u.GetActivePolicyUpdate()
		if p == nil {
			continue
		}
		for _, r := range p.Policy.InboundRules {
			missing := false
			for _, id := range append(append([]string{}, r.SrcIpSetIds...), r.DstIpSetIds...) {
				if _, ok := store.IPSetByID[id]; !ok {
					refs++
					missing = true
				}
			}
			if missing {
				got := fx.Expect(Ingress, fx.MatchingFlow(Ingress, ordinal))
				if got[0].Index == TierDefaultIndex || baselineOrdinal(got[0]) > ordinal {
					t.Errorf("flow aimed at rule %d, whose set is absent: %v", ordinal, got)
				}
			}
			ordinal++
		}
	}
	if got := fx.MissingSetReferences(); got != refs {
		t.Errorf("missing references: got %d, want %d", got, refs)
	}
	wantDenied := []Verdict{{Kind: v3.KindGlobalNetworkPolicy, Tier: "perimeter", Policy: "policy-019", Index: TierDefaultIndex, Action: "deny"}}
	if got := fx.Expect(Ingress, fx.DeniedFlow(Ingress)); !equalVerdicts(got, wantDenied) {
		t.Errorf("denied flow with absent sets: got %v, want %v", got, wantDenied)
	}
	// Every set is still rendered, the absent ones included: a cluster never lacks a set. None of
	// these is big enough to be split over several network sets.
	if got := countKind(fx.Resources(ResourceOptions{}), v3.KindGlobalNetworkSet); got != fx.IPSets() {
		t.Errorf("rendered sets: got %d, want %d", got, fx.IPSets())
	}
}

// The endpoint names every policy in walk order under the tier's default action, and carries the
// profile, which allows; Updates sends the IP sets before the policies that reference them.
func TestEndpointAndUpdates(t *testing.T) {
	fx := CompositeFixture()
	ep := fx.Endpoint()
	if len(ep.ProfileIds) != 1 || ep.ProfileIds[0] != DefaultProfile {
		t.Errorf("endpoint profiles %v, want [%s]", ep.ProfileIds, DefaultProfile)
	}
	if len(ep.Tiers) != 1 || ep.Tiers[0].Name != "perimeter" || ep.Tiers[0].DefaultAction != "Deny" {
		t.Fatalf("endpoint tiers: %v", ep.Tiers)
	}
	for _, c := range []struct {
		ids    []string
		prefix string
		n      int
	}{
		{policyNames(ep.Tiers[0].IngressPolicies), "policy-", 294},
		{policyNames(ep.Tiers[0].EgressPolicies), "egress-", 301},
	} {
		if len(c.ids) != c.n {
			t.Errorf("%s policies on the endpoint: got %d, want %d", c.prefix, len(c.ids), c.n)
		}
		for i, name := range c.ids {
			if name != fmt.Sprintf("%s%03d", c.prefix, i) {
				t.Errorf("endpoint policy %d is %s", i, name)
				break
			}
		}
	}

	policySeen := false
	for _, u := range fx.Updates() {
		switch {
		case u.GetIpsetUpdate() != nil && policySeen:
			t.Fatalf("IP set %s sent after a policy", u.GetIpsetUpdate().Id)
		case u.GetActivePolicyUpdate() != nil:
			policySeen = true
		case u.GetActiveProfileUpdate() != nil:
			p := u.GetActiveProfileUpdate().Profile
			for _, rules := range [][]*proto.Rule{p.InboundRules, p.OutboundRules} {
				if len(rules) != 1 || rules[0].Action != "allow" {
					t.Errorf("profile rules: %v", rules)
				}
			}
		}
	}
}

func policyNames(ids []*proto.PolicyID) []string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id.Name
	}
	return names
}

// The rule mix of the measured shapes, as the engine receives it. Like the member count, a change
// to it should be deliberate.
func TestPresetRuleMix(t *testing.T) {
	actions := map[string]int{}
	inSets, outSets, upperProto := 0, 0, 0
	for _, u := range CompositeFixture().Updates() {
		p := u.GetActivePolicyUpdate()
		if p == nil {
			continue
		}
		for dir, rules := range map[string][]*proto.Rule{"in": p.Policy.InboundRules, "out": p.Policy.OutboundRules} {
			for _, r := range rules {
				actions[dir+" "+r.Action]++
				if len(r.SrcIpSetIds)+len(r.DstIpSetIds) > 0 {
					if dir == "in" {
						inSets++
					} else {
						outSets++
					}
				}
				if r.Protocol != nil && r.Protocol.GetName() != "tcp" {
					upperProto++
				}
			}
		}
	}
	want := map[string]int{"in deny": 10, "in allow": 1, "in next-tier": 294*68 - 11, "out allow": 1, "out next-tier": 301*62 - 1}
	if fmt.Sprint(actions) != fmt.Sprint(want) {
		t.Errorf("rule actions: got %v, want %v", actions, want)
	}
	// 24.2% of 19,992 ingress rules and 25% of 18,662 egress rules, give or take.
	if inSets < 4600 || inSets > 5100 || outSets < 4400 || outSets > 4950 {
		t.Errorf("rules with an IP set: %d ingress, %d egress", inSets, outSets)
	}
	if upperProto != 0 {
		t.Errorf("%d rules with a protocol name other than tcp", upperProto)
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
	// The composite at a fraction of its size, with the rule shapes: every preset's code paths,
	// without rendering tens of megabytes three times.
	small := func() Spec {
		spec := smallComposite()
		shapes := DefaultShapes()
		spec.Shapes = &shapes
		return spec
	}
	a := Build(small())
	if !same(a, Build(small())) {
		t.Fatal("two builds of the same spec differ")
	}
	if !bytes.Equal(render(t, a), render(t, Build(small()))) {
		t.Fatal("two builds of the same spec rendered differently")
	}
	other := small()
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
	// meets the tier default.
	udp := *fx.MatchingFlow(Egress, tgt.Ordinal)
	udp.Protocol = ProtocolUDP
	if got := fx.Expect(Egress, &udp); !equalVerdicts(got, wantDenied) {
		t.Errorf("UDP copy of the aimed flow: got %v, want %v", got, wantDenied)
	}

	// An address that is not an IP is inside no CIDR and in no set.
	nilDst := *fx.MatchingFlow(Egress, tgt.Ordinal)
	nilDst.DstIP = nil
	if got := fx.Expect(Egress, &nilDst); !equalVerdicts(got, wantDenied) {
		t.Errorf("aimed flow with no destination IP: got %v, want %v", got, wantDenied)
	}
	if f := fx.DeniedFlow(Egress); f.DstPort != int(tgt.PopularPort) {
		t.Errorf("denied flow port %d, want the popular port %d", f.DstPort, tgt.PopularPort)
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

	nilSrc := fx.DeniedFlow(Ingress)
	nilSrc.SrcIP = nil
	if got := fx.Expect(Ingress, nilSrc); !equalVerdicts(got, wantDenied) {
		t.Errorf("denied flow with no source IP: got %v, want %v", got, wantDenied)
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
		v := fx.Expect(Egress, f)
		// The sampler keeps its own copy, so a caller may reuse the flow it gets.
		*f = Flow{}
		if v[0].Index == TierDefaultIndex {
			// Every miss has the same addresses and port, so only matching flows show repeats.
			denied++
			continue
		}
		seen[key]++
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

func TestResourcesValidateAndRoundTrip(t *testing.T) {
	fx := CompositeFixture()
	opts := ResourceOptions{Selector: "policyscale.projectcalico.org/target == 'true'", Enforced: true}
	objs := fx.Resources(opts)
	if got := countKind(objs, v3.KindTier); got != 1 {
		t.Errorf("tiers: %d", got)
	}
	if got := countKind(objs, v3.KindGlobalNetworkPolicy); got != 294+301 {
		t.Errorf("policies: %d", got)
	}
	if got := countKind(objs, v3.KindGlobalNetworkSet); got != 3708+3862+5 { // The largest set is split in six.
		t.Errorf("sets: %d", got)
	}

	// Validate a sample through the API validator: the tier, the first policies of each direction,
	// the target policy, and a few sets including the largest.
	validated := 0
	for _, obj := range objs {
		validate := false
		switch o := obj.(type) {
		case *v3.Tier:
			validate = true
		case *v3.GlobalNetworkPolicy:
			validate = strings.HasSuffix(o.Name, "-000") || strings.HasSuffix(o.Name, "-001") || o.Name == fx.EgressTarget().Policy
		case *v3.GlobalNetworkSet:
			// The first of the network sets the largest set is split into is one of the biggest.
			validate = strings.HasSuffix(o.Name, "-0000") || o.Name == "policyscale-base-3707"
		}
		if !validate {
			continue
		}
		if err := validator.Validate(obj); err != nil {
			t.Errorf("%T %s: %v", obj, obj.(interface{ GetName() string }).GetName(), err)
		}
		validated++
	}
	if validated < 8 {
		t.Errorf("validated only %d objects", validated)
	}

	// Rendering the composite's 26 MB of YAML is slow under the race detector; the small composite
	// renders through the same code.
	small := Build(smallComposite())
	docs := bytes.Split(render(t, small, opts), []byte("\n---\n"))
	if want := len(small.Resources(opts)); len(docs) != want {
		t.Fatalf("yaml documents: got %d, want %d", len(docs), want)
	}
	var gnp v3.GlobalNetworkPolicy
	if err := yaml.Unmarshal(docs[1], &gnp); err != nil {
		t.Fatal(err)
	}
	if gnp.Name != "policy-000" || gnp.Spec.Tier != "perimeter" || gnp.Spec.Selector != opts.Selector {
		t.Errorf("first policy: %+v", gnp.ObjectMeta)
	}
	if len(gnp.Spec.Types) != 1 || gnp.Spec.Types[0] != v3.PolicyTypeIngress || len(gnp.Spec.Ingress) != 68 {
		t.Errorf("first policy rules: types=%v ingress=%d", gnp.Spec.Types, len(gnp.Spec.Ingress))
	}
	for i, r := range gnp.Spec.Ingress {
		if len(r.Destination.Ports) > 0 && (r.Protocol == nil || r.Protocol.String() != "TCP") {
			t.Errorf("rule %d has ports but protocol %v", i, r.Protocol)
		}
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

// Staged rendering is what a cluster run applies: the same policies, evaluated for the pending
// verdict but programming no enforcement rules.
func TestStagedResources(t *testing.T) {
	fx := CompositeFixture()
	objs := fx.Resources(ResourceOptions{})
	if got := countKind(objs, v3.KindStagedGlobalNetworkPolicy); got != 294+301 {
		t.Errorf("staged policies: %d, want %d", got, 294+301)
	}
	if got := countKind(objs, v3.KindGlobalNetworkPolicy); got != 0 {
		t.Errorf("enforced policies rendered alongside staged: %d", got)
	}
	// Tiers and sets are the same either way.
	if got := countKind(objs, v3.KindTier); got != 1 {
		t.Errorf("tiers: %d", got)
	}
	if got := countKind(objs, v3.KindGlobalNetworkSet); got != 3708+3862+5 { // The largest set is split in six.
		t.Errorf("sets: %d", got)
	}
	staged := 0
	for _, o := range objs {
		p, ok := o.(*v3.StagedGlobalNetworkPolicy)
		if !ok {
			continue
		}
		staged++
		if p.Spec.StagedAction != v3.StagedActionSet {
			t.Fatalf("%s: stagedAction %q, want Set", p.Name, p.Spec.StagedAction)
		}
		if len(p.Spec.Ingress)+len(p.Spec.Egress) == 0 {
			t.Fatalf("%s: no rules", p.Name)
		}
		if err := validator.Validate(p); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		if staged >= 4 {
			break
		}
	}

	// The enforced and staged renderings differ only in kind and stagedAction.
	enforced := fx.Resources(ResourceOptions{Enforced: true})
	if len(enforced) != len(objs) {
		t.Fatalf("object counts differ: %d enforced, %d staged", len(enforced), len(objs))
	}
	for i := range objs {
		e, eok := enforced[i].(*v3.GlobalNetworkPolicy)
		s, sok := objs[i].(*v3.StagedGlobalNetworkPolicy)
		if !eok || !sok {
			continue
		}
		if e.Name != s.Name || e.Spec.Tier != s.Spec.Tier || e.Spec.Selector != s.Spec.Selector ||
			len(e.Spec.Ingress) != len(s.Spec.Ingress) || len(e.Spec.Egress) != len(s.Spec.Egress) {
			t.Fatalf("%s: staged rendering differs beyond kind", e.Name)
		}
	}

	// A cluster reports the policies under the kind they are rendered with; the profile keeps its.
	trace := []Verdict{
		{Kind: v3.KindGlobalNetworkPolicy, Tier: "perimeter", Policy: "policy-000", Index: 3, Action: "pass"},
		{Kind: v3.KindProfile, Tier: ProfileName, Policy: DefaultProfile, Action: "allow"},
	}
	got := AsStaged(trace)
	if got[0].Kind != v3.KindStagedGlobalNetworkPolicy || got[1].Kind != v3.KindProfile || trace[0].Kind != v3.KindGlobalNetworkPolicy {
		t.Errorf("staged trace: %v from %v", got, trace)
	}
}

// smallComposite is the composite at a fraction of its size: the same code paths, quick to build
// and render.
func smallComposite() Spec {
	spec := Composite()
	spec.Baseline.Policies, spec.Baseline.DenyRules = 20, 3
	spec.Baseline.SizeHistogram = []SizeBucket{{40, 1, 9}, {5, 10, 99}, {1, 1000, 1000}}
	spec.Egress.Policies, spec.Egress.IPSets = 20, 50
	return spec
}

func render(t *testing.T, fx *Fixture, opts ...ResourceOptions) []byte {
	t.Helper()
	var o ResourceOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	var buf bytes.Buffer
	if err := fx.WriteYAML(&buf, o); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func countKind(objs []runtime.Object, kind string) int {
	n := 0
	for _, o := range objs {
		if o.GetObjectKind().GroupVersionKind().Kind == kind {
			n++
		}
	}
	return n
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
	spec := smallComposite()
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
	t.Setenv("POLICYSCALE_IPSETS", "100")
	if got := ScaleFromEnv(Composite()); got.Egress.IPSets != 100 {
		t.Errorf("scaled IP sets: got %d, want 100", got.Egress.IPSets)
	}
	if got := ScaleFromEnv(Baseline()); got.Egress != nil || got.Baseline.Policies != DefaultBaseline().Policies {
		t.Errorf("a spec with no egress allow-list changed: %+v", got)
	}
}

// A Spec Build can't make faithful is refused, and so is one it would hang or panic on.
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
		{"more deny and allow rules than rules", func(s *Spec) { s.Baseline.Policies, s.Baseline.RulesPerPolicy = 1, 5 }, false},
		{"negative missing sets", func(s *Spec) { s.Baseline.MissingIPSets = -1 }, false},
		{"negative egress sets", func(s *Spec) { s.Egress.IPSets = -1 }, false},
		{"size bucket upside down", func(s *Spec) { s.Baseline.SizeHistogram = []SizeBucket{{10, 9, 1}} }, false},
		{"baseline references with no sets", func(s *Spec) { s.Baseline.SizeHistogram = nil }, false},
		{"egress references with no sets", func(s *Spec) { s.Egress.IPSets = 0 }, false},
		{"egress with no sets or references", func(s *Spec) { s.Egress.IPSets, s.Egress.IPSetRuleFraction = 0, 0 }, true},
		{"target at the end of the walk", func(s *Spec) { s.Egress.TargetDepth = 1 }, false},
		{"target with no popular port", func(s *Spec) { s.Egress.PortWeights = nil }, false},
		// The target's own CIDR comes on top of one per rule.
		{"every CIDR given to a rule", func(s *Spec) { s.Egress.Policies, s.Egress.RulesPerPolicy = 512, 1024 }, false},
		{"one CIDR left for the target", func(s *Spec) { s.Egress.Policies, s.Egress.RulesPerPolicy = 511, 1024 }, true},
	} {
		spec := Composite()
		c.scale(&spec)
		if err := spec.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: Validate() = %v", c.name, err)
		}
	}
}

// A flow aimed at a rule no address can satisfy, or at no rule at all, is the denied flow. An
// empty set has no member to use, and a nil address would pass the guard of a rule whose set is
// left out of the store.
func TestMatchingFlowWithNothingToAimAt(t *testing.T) {
	spec := smallComposite()
	spec.Egress = nil
	spec.Baseline.SizeHistogram = append([]SizeBucket{{4, 0, 0}}, spec.Baseline.SizeHistogram...)
	spec.Baseline.MissingIPSets = 8
	fx := Build(spec)
	denied := fx.DeniedFlow(Ingress).String()
	empty := 0
	for ordinal := 0; ordinal < fx.Rules(Ingress); ordinal++ {
		f := fx.MatchingFlow(Ingress, ordinal)
		if f.SrcIP == nil || f.DstIP == nil {
			t.Fatalf("flow aimed at rule %d has no address: %v", ordinal, f)
		}
		if f.String() == denied {
			empty++
		}
	}
	if empty == 0 {
		t.Error("no rule references an empty set; the test needs one")
	}
	for _, ordinal := range []int{-1, fx.Rules(Ingress)} {
		if got := fx.MatchingFlow(Ingress, ordinal).String(); got != denied {
			t.Errorf("flow aimed at rule %d: %s, want the denied flow %s", ordinal, got, denied)
		}
	}
}

// A fixture keeps the Spec it was built from, whatever the caller does with its own afterwards.
func TestBuildKeepsItsSpec(t *testing.T) {
	spec := smallComposite()
	fx := Build(spec)
	spec.Baseline.Policies = 10
	spec.Egress.PortWeights[0].Port = 1
	if fx.Spec.Baseline.Policies != 20 || fx.Spec.Egress.PortWeights[0].Port != 443 {
		t.Errorf("fixture spec changed with the caller's: %+v %+v", *fx.Spec.Baseline, *fx.Spec.Egress)
	}
	if got := fx.DeniedFlow(Egress).DstPort; got != 443 {
		t.Errorf("denied flow port %d, want 443", got)
	}

	shapes := DefaultShapes()
	shapes.LeaveOut = LeaveOutAt(Nftables)
	want := slices.Clone(shapes.LeaveOut)
	if len(want) == 0 {
		t.Fatal("nothing left out for nftables")
	}
	sfx := Build(Spec{Seed: DefaultSeed, Shapes: &shapes})
	shapes.Staged = true
	shapes.LeaveOut[0] = "changed"
	if sfx.Spec.Shapes.Staged || !slices.Equal(sfx.Spec.Shapes.LeaveOut, want) {
		t.Errorf("fixture shapes changed with the caller's: %+v", *sfx.Spec.Shapes)
	}
}

// The sampler's flows are the caller's to change, addresses included: two samplers with the same
// seed give the same flows even when the caller scribbles over one's addresses.
func TestSamplerFlowsAreTheCallers(t *testing.T) {
	fx := EgressFixture()
	model := FlowModel{Direction: Egress, MissFraction: 0.2, RepeatFraction: 0.5, RecentWindow: 16}
	a, b := fx.NewSampler(3, model), fx.NewSampler(3, model)
	for i := 0; i < 500; i++ {
		fa, fb := a.Next(), b.Next()
		if fa.String() != fb.String() {
			t.Fatalf("flow %d: %v from the sampler whose flows were changed, %v from the other", i, fa, fb)
		}
		for _, ip := range []net.IP{fa.SrcIP, fa.DstIP} {
			for j := range ip {
				ip[j] = 0xff
			}
		}
	}
}
