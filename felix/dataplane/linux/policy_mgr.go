// Copyright (c) 2016-2026 Tigera, Inc. All rights reserved.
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

package intdataplane

import (
	"slices"
	"strings"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	log "github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/proto"
	"github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/felix/types"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

// policyManager simply renders policy/profile updates into generictables.Chain objects and sends
// them to the dataplane layer.
type policyManager struct {
	rawTable      Table
	mangleTable   Table
	filterTable   Table
	ruleRenderer  policyRenderer
	ipVersion     uint8
	rawEgressOnly bool

	// filterDenyAction is the action the renderer puts on deny rules. nonFilterDenyAction replaces
	// it in the raw and mangle copies of each chain, because REJECT is only valid in filter.
	filterDenyAction    generictables.Action
	nonFilterDenyAction generictables.Action

	// ipSetFilterDirty is only used in "raw only" mode.
	ipSetFilterDirty bool
	neededIPSets     map[types.PolicyID]set.Set[string]
	ipSetsCallback   func(neededIPSets set.Set[string])
	nftablesEnabled  bool
}

// policyRenderer renders policy and profile chains for the filter table. It also names the deny
// actions the policy manager swaps to adapt those chains for the raw and mangle tables.
type policyRenderer interface {
	PolicyToIptablesChains(policyID *types.PolicyID, policy *proto.Policy, ipVersion uint8) []*generictables.Chain
	ProfileToIptablesChains(profileID *types.ProfileID, policy *proto.Profile, ipVersion uint8) (inbound, outbound *generictables.Chain)
	IptablesFilterDenyAction() generictables.Action
	NonFilterDenyAction() generictables.Action
}

// newPolicyManager returns a manager that programs policy and profile chains into all three
// tables. The raw and mangle copies deny with the renderer's NonFilterDenyAction.
func newPolicyManager(rawTable, mangleTable, filterTable Table, ruleRenderer policyRenderer, ipVersion uint8, nft bool) *policyManager {
	return &policyManager{
		rawTable:            rawTable,
		mangleTable:         mangleTable,
		filterTable:         filterTable,
		ruleRenderer:        ruleRenderer,
		filterDenyAction:    ruleRenderer.IptablesFilterDenyAction(),
		nonFilterDenyAction: ruleRenderer.NonFilterDenyAction(),
		ipVersion:           ipVersion,
		nftablesEnabled:     nft,
	}
}

// newRawEgressPolicyManager returns a manager that programs only untracked egress policy, into
// the raw table.
func newRawEgressPolicyManager(rawTable Table, ruleRenderer policyRenderer, ipVersion uint8,
	ipSetsCallback func(neededIPSets set.Set[string]),
	nft bool,
) *policyManager {
	return &policyManager{
		rawTable:            rawTable,
		mangleTable:         generictables.NewNoopTable(),
		filterTable:         generictables.NewNoopTable(),
		ruleRenderer:        ruleRenderer,
		filterDenyAction:    ruleRenderer.IptablesFilterDenyAction(),
		nonFilterDenyAction: ruleRenderer.NonFilterDenyAction(),
		ipVersion:           ipVersion,
		rawEgressOnly:       true,
		// Make sure we set the filter at start-of-day, even if there are no policies.
		ipSetFilterDirty: true,
		neededIPSets:     make(map[types.PolicyID]set.Set[string]),
		ipSetsCallback:   ipSetsCallback,
		nftablesEnabled:  nft,
	}
}

func (m *policyManager) OnUpdate(msg any) {
	switch msg := msg.(type) {
	case *proto.ActivePolicyUpdate:
		id := types.ProtoToPolicyID(msg.GetId())
		if m.rawEgressOnly && !msg.Policy.Untracked {
			log.WithField("id", msg.Id).Debug("Clean up non-untracked policy.")
			m.cleanUpPolicy(&id)
			return
		}
		log.WithField("id", msg.Id).Debug("Updating policy chains")
		chains := m.ruleRenderer.PolicyToIptablesChains(&id, msg.Policy, m.ipVersion)
		if m.rawEgressOnly {
			neededIPSets := set.New[string]()
			filteredChains := []*generictables.Chain(nil)
			for _, chain := range chains {
				if strings.Contains(chain.Name, string(rules.PolicyOutboundPfx)) {
					filteredChains = append(filteredChains, chain)
					neededIPSets.AddAll(chain.IPSetNames())
				}
			}
			chains = filteredChains
			m.updateNeededIPSets(&id, neededIPSets)
		}
		// We can't easily tell whether the policy is in use in a particular table, and, if the policy
		// type gets changed it may move between tables.  Hence, we put the policy into all tables.
		// The iptables layer will avoid programming it if it is not actually used.
		nonFilterChains := m.nonFilterChains(chains)
		m.rawTable.UpdateChains(nonFilterChains)
		m.mangleTable.UpdateChains(nonFilterChains)

		if slices.Contains(msg.Policy.PerfHints, string(v3.PerfHintAssumeNeededOnEveryNode)) {
			// For the filter table only (since it is the mainline), treat the
			// AssumeNeededOnEveryNode hint as a trigger to program the policy
			// even if it's not referenced yet.
			var chainsCopy []*generictables.Chain
			for _, chain := range chains {
				chainCopy := *chain
				chainCopy.ForceProgramming = true
				chainsCopy = append(chainsCopy, &chainCopy)
			}
			log.WithField("id", msg.Id).Debug("Forcing programming of policy chains due to AssumeNeededOnEveryNode hint")
			chains = chainsCopy
		}
		m.filterTable.UpdateChains(chains)
	case *proto.ActivePolicyRemove:
		log.WithField("id", msg.Id).Debug("Removing policy chains")
		id := types.ProtoToPolicyID(msg.GetId())
		m.cleanUpPolicy(&id)
	case *proto.ActiveProfileUpdate:
		id := types.ProtoToProfileID(msg.GetId())
		if m.rawEgressOnly {
			log.WithField("id", msg.Id).Debug("Ignore non-untracked profile")
			return
		}
		log.WithField("id", msg.Id).Debug("Updating profile chains")
		inbound, outbound := m.ruleRenderer.ProfileToIptablesChains(&id, msg.Profile, m.ipVersion)
		m.filterTable.UpdateChains([]*generictables.Chain{inbound, outbound})
		m.mangleTable.UpdateChains(m.nonFilterChains([]*generictables.Chain{outbound}))
	case *proto.ActiveProfileRemove:
		log.WithField("id", msg.Id).Debug("Removing profile chains")
		id := types.ProtoToProfileID(msg.GetId())
		inName := rules.ProfileChainName(rules.ProfileInboundPfx, &id, m.nftablesEnabled)
		outName := rules.ProfileChainName(rules.ProfileOutboundPfx, &id, m.nftablesEnabled)
		m.filterTable.RemoveChainByName(inName)
		m.filterTable.RemoveChainByName(outName)
		m.mangleTable.RemoveChainByName(outName)
	}
}

// nonFilterChains adapts chains rendered for the filter table to the raw and mangle tables, where
// REJECT is not a valid target. A chain with no deny rule is returned as is, so every table shares
// it. A chain with a deny rule is shallow-copied with its deny actions swapped, leaving the filter
// table's chain untouched.
func (m *policyManager) nonFilterChains(chains []*generictables.Chain) []*generictables.Chain {
	// With a DROP deny action the filter chains are already valid in every table.
	if m.filterDenyAction == m.nonFilterDenyAction {
		return chains
	}
	isDeny := func(r generictables.Rule) bool { return r.Action == m.filterDenyAction }
	out := make([]*generictables.Chain, len(chains))
	for i, c := range chains {
		// Share chains that never deny, such as allow-only policies.
		if !slices.ContainsFunc(c.Rules, isDeny) {
			out[i] = c
			continue
		}

		// Clone the rule slice before swapping, because the filter table keeps the original chain.
		cp := *c
		cp.Rules = slices.Clone(c.Rules)
		for j := range cp.Rules {
			if isDeny(cp.Rules[j]) {
				cp.Rules[j].Action = m.nonFilterDenyAction
			}
		}
		out[i] = &cp
	}
	return out
}

func (m *policyManager) cleanUpPolicy(id *types.PolicyID) {
	if m.rawEgressOnly {
		m.updateNeededIPSets(id, nil)
	}
	inName := rules.PolicyChainName(rules.PolicyInboundPfx, id, m.nftablesEnabled)
	outName := rules.PolicyChainName(rules.PolicyOutboundPfx, id, m.nftablesEnabled)
	// As above, we need to clean up in all the tables.
	m.filterTable.RemoveChainByName(inName)
	m.filterTable.RemoveChainByName(outName)
	m.mangleTable.RemoveChainByName(inName)
	m.mangleTable.RemoveChainByName(outName)
	m.rawTable.RemoveChainByName(inName)
	m.rawTable.RemoveChainByName(outName)
}

func (m *policyManager) updateNeededIPSets(id *types.PolicyID, neededIPSets set.Set[string]) {
	if neededIPSets != nil {
		m.neededIPSets[*id] = neededIPSets
	} else {
		delete(m.neededIPSets, *id)
	}
	m.ipSetFilterDirty = true
}

func (m *policyManager) CompleteDeferredWork() error {
	if !m.rawEgressOnly {
		return nil
	}
	if !m.ipSetFilterDirty {
		return nil
	}
	m.ipSetFilterDirty = false

	merged := set.New[string]()
	for _, ipSets := range m.neededIPSets {
		for item := range ipSets.All() {
			merged.Add(item)
		}
	}
	m.ipSetsCallback(merged)
	return nil
}
