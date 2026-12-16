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
	"slices"
	"testing"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
)

// A set rendered with the zero options is safe on a live cluster: every policy is staged, and
// applies only to endpoints labelled for it.
func TestDefaultRenderingIsStagedAndTargeted(t *testing.T) {
	for _, fx := range []*Fixture{compositeFixture(), Build(RuleShapes())} {
		for _, obj := range fx.Resources(ResourceOptions{}) {
			switch p := obj.(type) {
			case *v3.GlobalNetworkPolicy:
				t.Errorf("%s rendered enforced", p.Name)
			case *v3.StagedGlobalNetworkPolicy:
				if p.Spec.Selector != TargetSelector {
					t.Errorf("%s selects %q", p.Name, p.Spec.Selector)
				}
			}
		}
	}
}

// A network set big enough to pass the API server's request limit once server-side apply records
// its fields is split into several, which the rules still pick by one label: together they hold
// exactly the set's members.
func TestLargeSetsAreSplit(t *testing.T) {
	fx := baselineFixture()
	byLabel := map[string][]string{}
	largest := 0
	for _, obj := range fx.Resources(ResourceOptions{}) {
		gns, ok := obj.(*v3.GlobalNetworkSet)
		if !ok {
			continue
		}
		largest = max(largest, len(gns.Spec.Nets))
		id := gns.Labels[defaultSetLabelKey]
		byLabel[id] = append(byLabel[id], gns.Spec.Nets...)
	}
	if largest > maxNetsPerNetworkSet {
		t.Errorf("largest network set has %d nets, more than %d", largest, maxNetsPerNetworkSet)
	}
	for _, id := range fx.setOrder {
		if !slices.Equal(byLabel[id], fx.sets[id].members) {
			t.Errorf("set %s: the network sets labelled for it hold %d nets, the set %d", id, len(byLabel[id]), len(fx.sets[id].members))
		}
	}
	if len(fx.sets[fx.setOrder[len(fx.setOrder)-1]].members) <= maxNetsPerNetworkSet {
		t.Fatal("the baseline's largest set no longer needs splitting; the test checks nothing")
	}
}

// A cluster walks the policies in the fixture's order: tiers are ordered from TierOrder up, and
// the policies of each tier in walk order. Staged or not, they carry the given selector.
func TestRenderedOrderAndSelector(t *testing.T) {
	staged := DefaultShapes()
	staged.Staged = true
	for _, fx := range []*Fixture{compositeFixture(), Build(Spec{Seed: DefaultSeed, Shapes: &staged})} {
		const selector = "app == 'policyscale'"
		var walk []string
		for _, tm := range fx.tiers {
			for _, policies := range tm.policies {
				for _, p := range policies {
					walk = append(walk, p.name)
				}
			}
		}
		for _, enforced := range []bool{true, false} {
			var names []string
			tiers := 0
			last := map[string]float64{}
			check := func(name, tier, sel string, order *float64) {
				names = append(names, name)
				if sel != selector {
					t.Errorf("enforced=%v: %s selects %q", enforced, name, sel)
				}
				if prev, ok := last[tier]; ok && *order <= prev {
					t.Errorf("enforced=%v: %s has order %v, after %v", enforced, name, *order, prev)
				}
				last[tier] = *order
			}
			for _, obj := range fx.Resources(ResourceOptions{Selector: selector, TierOrder: 50, Enforced: enforced}) {
				switch o := obj.(type) {
				case *v3.Tier:
					if want := 50 + float64(tiers); *o.Spec.Order != want {
						t.Errorf("tier %s has order %v, want %v", o.Name, *o.Spec.Order, want)
					}
					tiers++
				case *v3.GlobalNetworkPolicy:
					check(o.Name, o.Spec.Tier, o.Spec.Selector, o.Spec.Order)
				case *v3.StagedGlobalNetworkPolicy:
					check(o.Name, o.Spec.Tier, o.Spec.Selector, o.Spec.Order)
				}
			}
			if tiers != len(fx.tiers) || !slices.Equal(names, walk) {
				t.Errorf("enforced=%v: %d tiers and %d policies rendered out of walk order", enforced, tiers, len(names))
			}
		}
	}
}
