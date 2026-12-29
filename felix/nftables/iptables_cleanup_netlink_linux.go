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

package nftables

import (
	"fmt"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/xt"
	"github.com/sirupsen/logrus"
	"sigs.k8s.io/knftables"
)

// readTableViaNetlink reads back the named table, or returns nil if it doesn't exist.
//
// We use netlink rather than the nft binary because of the rule comment: the kernel hands back
// iptables' comment payload, which is how iptables-nft-save recovers it, but every nft renderer
// drops it.
func readTableViaNetlink(family knftables.Family, name string, onStillAlive func()) (*iptablesTableState, error) {
	netlinkFamily := nftables.TableFamilyIPv4
	if family == knftables.IPv6Family {
		netlinkFamily = nftables.TableFamilyIPv6
	}

	// One socket for the whole pass; the default is one per call, and we make a call per chain.
	conn, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return nil, fmt.Errorf("open netlink connection: %w", err)
	}
	defer func() {
		if err := conn.CloseLasting(); err != nil {
			logrus.WithError(err).Debug("Failed to close nftables netlink connection")
		}
	}()

	return readTableFrom(conn, netlinkFamily, name, onStillAlive)
}

// nftReader is the part of the netlink client the read needs; tests inject a fake.
type nftReader interface {
	ListTablesOfFamily(nftables.TableFamily) ([]*nftables.Table, error)
	ListChainsOfTableFamily(nftables.TableFamily) ([]*nftables.Chain, error)
	GetRules(*nftables.Table, *nftables.Chain) ([]*nftables.Rule, error)
}

func readTableFrom(conn nftReader, netlinkFamily nftables.TableFamily, name string, onStillAlive func()) (*iptablesTableState, error) {
	tables, err := conn.ListTablesOfFamily(netlinkFamily)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	i := slices.IndexFunc(tables, func(t *nftables.Table) bool { return t.Name == name })
	if i < 0 {
		return nil, nil
	}
	table := tables[i]

	// Netlink can't filter by table, so this lists the whole family's chains.
	chains, err := conn.ListChainsOfTableFamily(netlinkFamily)
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}

	state := &iptablesTableState{}
	for _, chain := range chains {
		if chain.Table == nil || chain.Table.Name != name {
			continue
		}

		// The kernel reports a hook for base chains only, whoever created them.
		base := chain.Hooknum != nil
		state.Chains = append(state.Chains, iptablesChain{Name: chain.Name, Base: base})

		// Rules come back per chain, and a kube-proxy node has thousands of them. We only need
		// the base chains: our own chains go wholesale, and Felix inserted nowhere else.
		if !base {
			continue
		}

		// One dump per base chain, and the whole read blocks the apply loop.
		onStillAlive()

		rules, err := conn.GetRules(table, chain)
		if err != nil {
			// A partial view could miss a rule of ours, so give up on the table.
			return nil, fmt.Errorf("list rules in chain %s: %w", chain.Name, err)
		}
		for _, rule := range rules {
			state.Rules = append(state.Rules, iptablesRule{
				Chain:      chain.Name,
				Handle:     rule.Handle,
				Comment:    ruleComment(rule),
				JumpTarget: ruleJumpTarget(rule),
			})
		}
	}
	return state, nil
}

// ruleComment returns the rule's first iptables comment, or "". Our rules put the hash first.
func ruleComment(rule *nftables.Rule) string {
	for _, e := range rule.Exprs {
		match, ok := e.(*expr.Match)
		if !ok || match.Name != "comment" {
			continue
		}

		comment, ok := match.Info.(*xt.Comment)
		if !ok {
			continue
		}
		return string(*comment)
	}
	return ""
}

// ruleJumpTarget returns the chain this rule jumps or gotos to, or "".
func ruleJumpTarget(rule *nftables.Rule) string {
	for _, e := range rule.Exprs {
		if verdict, ok := e.(*expr.Verdict); ok && verdict.Chain != "" {
			return verdict.Chain
		}
	}
	return ""
}
