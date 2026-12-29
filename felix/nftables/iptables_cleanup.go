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
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"sigs.k8s.io/knftables"

	"github.com/projectcalico/calico/felix/environment"
	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/iptables"
	"github.com/projectcalico/calico/felix/iptables/cmdshim"
	"github.com/projectcalico/calico/felix/rules/rulesdefs"
	"github.com/projectcalico/calico/lib/logrusr"
)

// defaultSweepInterval paces the sweep when the refresh interval is disabled; it walks every chain
// in the family, so it can't run on every dataplane apply.
const defaultSweepInterval = 180 * time.Second

// defaultPostWriteInterval is how soon we first re-check rules we've written.
const defaultPostWriteInterval = 5 * time.Second

// IPTablesNFTTable keeps only the rules given to InsertOrAppendRules in the nftables copy of one
// shared table. With none, it's a sweep.
//
// We read it over netlink rather than with iptables-nft-save, which refuses to read a table
// holding anything iptables can't express and so crash-looped Felix next to Tailscale (#13263).
type IPTablesNFTTable struct {
	name      string
	ipVersion uint8
	family    knftables.Family

	// chainPrefixes are the prefixes Felix has used for its chain names.
	chainPrefixes []string

	// baseChainRules are the rules we want in the table's base chains, by chain.
	baseChainRules  map[string][]generictables.Rule
	appendMode      bool
	render          iptables.IptablesRenderer
	featureDetector environment.FeatureDetectorIface
	newCmd          cmdshim.CmdFactory
	lookPath        func(file string) (string, error)

	newDataplane NewNftablesDataplaneFn

	// readTable reads back the table, or returns nil if it doesn't exist; tests inject a fake.
	readTable func(family knftables.Family, name string, onStillAlive func()) (*iptablesTableState, error)

	refreshInterval time.Duration
	nextApply       time.Time

	// recheckInterval starts at postWriteInterval after a write or a first failure, and doubles up to
	// refreshInterval.
	postWriteInterval time.Duration
	recheckInterval   time.Duration

	// failing is set if the last pass failed.
	failing bool

	timeNow      func() time.Time
	onStillAlive func()
	opReporter   logrusr.OpRecorder
}

// NewIPTablesNFTTable returns a syncer for the nftables copy of the named shared table.
func NewIPTablesNFTTable(
	name string,
	ipVersion uint8,
	chainPrefixes []string,
	featureDetector environment.FeatureDetectorIface,
	options TableOptions,
) *IPTablesNFTTable {
	family := knftables.IPv4Family
	if ipVersion == 6 {
		family = knftables.IPv6Family
	}

	newDataplane := options.NewDataplane
	if newDataplane == nil {
		newDataplane = knftables.New
	}

	timeNow := options.NowOverride
	if timeNow == nil {
		timeNow = time.Now
	}

	onStillAlive := options.OnStillAlive
	if onStillAlive == nil {
		onStillAlive = func() {}
	}

	refreshInterval := options.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultSweepInterval
	}

	postWriteInterval := options.PostWriteInterval
	if postWriteInterval <= 0 {
		postWriteInterval = defaultPostWriteInterval
	}

	newCmd := options.NewCmdOverride
	if newCmd == nil {
		newCmd = cmdshim.NewRealCmd
	}

	return &IPTablesNFTTable{
		name:              name,
		ipVersion:         ipVersion,
		family:            family,
		chainPrefixes:     chainPrefixes,
		baseChainRules:    map[string][]generictables.Rule{},
		appendMode:        options.InsertMode == "append",
		render:            iptables.NewIptablesRenderer(rulesdefs.RuleHashPrefix),
		featureDetector:   featureDetector,
		newCmd:            newCmd,
		lookPath:          options.LookPathOverride,
		newDataplane:      newDataplane,
		readTable:         readTableViaNetlink,
		refreshInterval:   refreshInterval,
		postWriteInterval: postWriteInterval,
		recheckInterval:   postWriteInterval,
		timeNow:           timeNow,
		onStillAlive:      onStillAlive,
		opReporter:        options.OpRecorder,
	}
}

// InsertOrAppendRules sets the rules to keep in one of the table's base chains, if the host has it.
func (t *IPTablesNFTTable) InsertOrAppendRules(chainName string, rules []generictables.Rule) {
	t.baseChainRules[chainName] = rules
}

func (t *IPTablesNFTTable) Name() string {
	return t.name
}

func (t *IPTablesNFTTable) IPVersion() uint8 {
	return t.ipVersion
}

// CleanUp implements generictables.CleanupTable. With no rules to keep, an apply only removes ours.
func (t *IPTablesNFTTable) CleanUp() time.Duration {
	return t.Apply()
}

// Apply makes one pass over the table per refresh interval, or sooner after we've programmed rules
// or failed to.
func (t *IPTablesNFTTable) Apply() (rescheduleAfter time.Duration) {
	now := t.timeNow()
	if now.Before(t.nextApply) {
		return t.nextApply.Sub(now)
	}

	wrote, err := t.sync()
	if err != nil {
		logrus.WithError(err).WithFields(logrus.Fields{
			"family": t.family,
			"table":  t.name,
		}).Warn("Failed to sync the host's iptables-nft table; will retry")
	}
	if firstFailure := err != nil && !t.failing; firstFailure || (err == nil && wrote) {
		t.recheckInterval = t.postWriteInterval
	}
	t.failing = err != nil

	delay := t.refreshInterval
	if len(t.baseChainRules) > 0 && t.recheckInterval < t.refreshInterval {
		delay = t.recheckInterval
		t.recheckInterval *= 2
	}
	t.nextApply = now.Add(delay)
	return delay
}

// sync makes the table's rules of ours match baseChainRules, and returns whether it added any.
func (t *IPTablesNFTTable) sync() (wrote bool, err error) {
	state, err := t.readTable(t.family, t.name, t.onStillAlive)
	if err != nil {
		return false, fmt.Errorf("read table: %w", err)
	}
	if state == nil {
		// The table doesn't exist, so no iptables-nft Felix ever wrote there.
		logrus.WithFields(logrus.Fields{"family": t.family, "table": t.name}).Debug("Shared table not present")
		return false, nil
	}
	t.onStillAlive()

	// Add before removing, so traffic is never without an accept.
	ourChains, ourRules := t.ourState(state)
	stale, wrote, addErr := t.programRules(state, ourRules)
	if addErr != nil {
		addErr = fmt.Errorf("add rules: %w", addErr)
	}
	return wrote, errors.Join(addErr, t.removeState(ourChains, stale))
}

// programRules adds missing or misplaced baseChainRules. It returns our stale rules' handles, by
// chain, and whether it added any.
func (t *IPTablesNFTTable) programRules(
	state *iptablesTableState, ourRules map[string][]uint64,
) (stale map[string][]uint64, wrote bool, err error) {
	stale = maps.Clone(ourRules)
	staleIfNotWritten := map[string][]uint64{}

	features := t.featureDetector.GetFeatures()
	buf := &iptables.RestoreInputBuilder{}
	buf.StartTransaction(t.name)
	for _, chain := range state.Chains {
		rules := t.baseChainRules[chain.Name]
		if !chain.Base || len(rules) == 0 {
			continue
		}
		hashes := t.render.RuleHashes(&generictables.Chain{Name: chain.Name, Rules: rules}, features)

		if inPlace := t.rulesInPlace(state, chain.Name, hashes); inPlace != nil {
			setOrDelete(stale, chain.Name, without(stale[chain.Name], inPlace))
			continue
		}

		// Until the new rules are in, a rule with a hash we want is better than none.
		var wanted []uint64
		for _, r := range state.Rules {
			if r.Chain == chain.Name && slices.Contains(hashes, ruleHash(r)) {
				wanted = append(wanted, r.Handle)
			}
		}
		staleIfNotWritten[chain.Name] = without(stale[chain.Name], wanted)

		if t.appendMode {
			for i := range rules {
				buf.WriteLine(t.render.RenderAppend(&rules[i], chain.Name, hashes[i], features))
			}
		} else {
			// Each insert goes to the top of the chain, so the last rule goes first.
			for i := len(rules) - 1; i >= 0; i-- {
				buf.WriteLine(t.render.RenderInsert(&rules[i], chain.Name, hashes[i], features))
			}
		}
	}
	buf.EndTransaction()

	if buf.Empty() {
		return stale, false, nil
	}
	if t.opReporter != nil {
		t.opReporter.RecordOperation(fmt.Sprintf("update-iptables-nft-%s-v%d", t.name, t.ipVersion))
	}
	if err := t.restore(buf.GetBytesAndReset()); err != nil {
		for chain, handles := range staleIfNotWritten {
			setOrDelete(stale, chain, handles)
		}
		return stale, false, err
	}
	return stale, true, nil
}

// rulesInPlace returns the handles of the rules with these hashes, or nil unless they're in order at
// the right end of the chain.
func (t *IPTablesNFTTable) rulesInPlace(state *iptablesTableState, chain string, hashes []string) []uint64 {
	var candidates []iptablesRule
	for _, r := range state.Rules {
		// Skip jumps without a hash: kube-proxy can keep re-adding those we sweep.
		if r.Chain == chain && (!t.isOurRule(r) || ruleHash(r) != "") {
			candidates = append(candidates, r)
		}
	}
	if len(candidates) < len(hashes) {
		return nil
	}
	if t.appendMode {
		candidates = candidates[len(candidates)-len(hashes):]
	}

	var handles []uint64
	for i, hash := range hashes {
		if ruleHash(candidates[i]) != hash {
			return nil
		}
		handles = append(handles, candidates[i].Handle)
	}
	return handles
}

func without(handles, remove []uint64) []uint64 {
	return slices.DeleteFunc(slices.Clone(handles), func(h uint64) bool { return slices.Contains(remove, h) })
}

func setOrDelete(m map[string][]uint64, chain string, handles []uint64) {
	if len(handles) == 0 {
		delete(m, chain)
		return
	}
	m[chain] = handles
}

// restore feeds input to iptables-nft-restore. Unlike iptables-nft-save, it works on a table that
// holds rules iptables can't express.
func (t *IPTablesNFTTable) restore(input []byte) error {
	// Without the nft binaries, FindBestBinary could give us iptables-legacy.
	if !environment.BackendBinariesPresent(t.lookPath, t.ipVersion, environment.IPTablesBackendNFT) {
		return errors.New("iptables-nft binaries not found")
	}
	binary := environment.FindBestBinary(t.lookPath, t.ipVersion, environment.IPTablesBackendNFT, "restore")

	var output bytes.Buffer
	cmd := t.newCmd(binary, "--noflush")
	cmd.SetStdin(bytes.NewReader(input))
	cmd.SetStdout(&output)
	cmd.SetStderr(&output)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", binary, err, strings.TrimSpace(output.String()))
	}
	return nil
}

// removeState removes the given chains and rules of ours from the table.
func (t *IPTablesNFTTable) removeState(ourChains []string, ourRuleHandles map[string][]uint64) error {
	if len(ourChains) == 0 && len(ourRuleHandles) == 0 {
		return nil
	}

	nft, err := t.newDataplane(t.family, t.name)
	if err != nil {
		return fmt.Errorf("create nft client: %w", err)
	}

	if t.opReporter != nil {
		t.opReporter.RecordOperation(fmt.Sprintf("cleanup-iptables-nft-%s-v%d", t.name, t.ipVersion))
	}

	// Rules first, then empty our chains. Nothing of ours affects traffic after this, even if the
	// deletes below can't go through.
	tx := nft.NewTransaction()
	for chain, handles := range ourRuleHandles {
		for _, h := range handles {
			handle := int(h)
			tx.Delete(&knftables.Rule{Chain: chain, Handle: &handle})
		}
	}
	for _, name := range ourChains {
		tx.Flush(&knftables.Chain{Name: name})
	}
	if err := t.runTransaction(nft, tx); err != nil {
		return fmt.Errorf("remove rules: %w", err)
	}

	if len(ourChains) > 0 {
		t.deleteChains(nft, ourChains)
	}

	logrus.WithFields(logrus.Fields{
		"family": t.family,
		"table":  t.name,
		"chains": len(ourChains),
	}).Info("Cleaned up rules left behind by a previous iptables-nft Felix")

	return nil
}

// deleteChains removes our chains, falling back to one transaction each. nftables refuses to delete
// a chain something still jumps to, and one of those would otherwise take the whole batch with it.
func (t *IPTablesNFTTable) deleteChains(nft knftables.Interface, chains []string) {
	tx := nft.NewTransaction()
	for _, name := range chains {
		tx.Delete(&knftables.Chain{Name: name})
	}
	if err := t.runTransaction(nft, tx); err == nil {
		return
	}

	var referenced []string
	for _, name := range chains {
		t.onStillAlive()

		tx := nft.NewTransaction()
		tx.Delete(&knftables.Chain{Name: name})
		if err := t.runTransaction(nft, tx); err != nil {
			referenced = append(referenced, name)
		}
	}
	if len(referenced) > 0 {
		logrus.WithFields(logrus.Fields{
			"family": t.family,
			"table":  t.name,
			"chains": referenced,
		}).Warn("Left empty chains behind; something outside the base chains still jumps to them")
	}
}

func (t *IPTablesNFTTable) runTransaction(nft knftables.Interface, tx *knftables.Transaction) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()
	return nft.Run(ctx, tx)
}

// ourState picks out the chains and rules a previous iptables-nft Felix wrote: chains by name,
// rules by the hash comment iptables puts on every rule Felix manages.
func (t *IPTablesNFTTable) ourState(state *iptablesTableState) ([]string, map[string][]uint64) {
	ourChains := []string{}
	isOurChain := map[string]bool{}
	for _, ch := range state.Chains {
		if hasAnyPrefix(ch.Name, t.chainPrefixes) {
			ourChains = append(ourChains, ch.Name)
			isOurChain[ch.Name] = true
		}
	}

	handles := map[string][]uint64{}
	for _, r := range state.Rules {
		if isOurChain[r.Chain] {
			// Goes when the chain does.
			continue
		}
		if t.isOurRule(r) {
			handles[r.Chain] = append(handles[r.Chain], r.Handle)
		}
	}
	return ourChains, handles
}

func (t *IPTablesNFTTable) isOurRule(r iptablesRule) bool {
	return strings.HasPrefix(r.Comment, rulesdefs.RuleHashPrefix) || hasAnyPrefix(r.JumpTarget, t.chainPrefixes)
}

// ruleHash returns the hash Felix wrote on a rule, or "".
func ruleHash(r iptablesRule) string {
	hash, _ := strings.CutPrefix(r.Comment, rulesdefs.RuleHashPrefix)
	if hash == r.Comment {
		return ""
	}
	return hash
}

// iptablesTableState is one table as we read it back. Exported fields so tests can load captured
// state from testdata.
type iptablesTableState struct {
	Chains []iptablesChain `json:"chains"`
	Rules  []iptablesRule  `json:"rules"`
}

type iptablesChain struct {
	Name string `json:"name"`

	// Base is set for a chain attached to a netfilter hook. Felix only ever inserted rules into
	// those, so they're the only chains we need to read rules from.
	Base bool `json:"base,omitempty"`
}

type iptablesRule struct {
	Chain  string `json:"chain"`
	Handle uint64 `json:"handle"`

	// Comment holds the rule hash for our rules.
	Comment string `json:"comment,omitempty"`

	// JumpTarget is the chain this rule jumps or gotos to, or "".
	JumpTarget string `json:"jumpTarget,omitempty"`
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
