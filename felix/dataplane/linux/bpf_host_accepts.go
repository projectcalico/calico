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

package intdataplane

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"sigs.k8s.io/knftables"

	tcdefs "github.com/projectcalico/calico/felix/bpf/tc/defs"
	"github.com/projectcalico/calico/felix/dataplane/linux/dataplanedefs"
	"github.com/projectcalico/calico/felix/environment"
	"github.com/projectcalico/calico/felix/rules"
)

const (
	// Not "cali:", so neither iptables sweep treats these rules as stale Felix state.
	hostAcceptCommentPrefix = "calico-host-accept:"

	defaultHostAcceptInterval  = 90 * time.Second
	hostAcceptRetryInterval    = 10 * time.Second
	hostAcceptInactiveAttempts = 3
)

var (
	hostAcceptCommentRegexp = regexp.MustCompile(`--comment "?` + hostAcceptCommentPrefix + `([a-z0-9-]+)"?`)
	errHostTableUnreadable  = errors.New("iptables-nft can't read the filter table; it holds rules only nft can express")
)

type hostAcceptRule struct {
	name string
	id   string
	args []string
}

func newHostAcceptRule(name string, args ...string) hostAcceptRule {
	h := fnv.New32a()
	h.Write([]byte(strings.Join(args, " ")))
	return hostAcceptRule{name: name, id: fmt.Sprintf("%s-%08x", name, h.Sum32()), args: args}
}

// bpfHostFilterAccepts keeps the BPF-mode accepts in the host's iptables filter table while Felix
// programs nftables. Every base chain on a hook has to accept a packet, so the accepts Felix puts in
// its own nftables table can't override a DROP policy that Docker or a hardening guide set on the
// iptables FORWARD or INPUT chain.
//
// Active, the dataplane calls Reconcile on every apply. Inactive, it's a CleanupTable that only
// removes rules an earlier Felix inserted.
//
// It drives the iptables CLI one chain at a time instead of iptables-save/restore: iptables-nft-save
// refuses a whole table that holds a rule it can't express (#13263), and the host owns this table.
type bpfHostFilterAccepts struct {
	ipVersion uint8
	desired   map[string][]hostAcceptRule
	appendTo  bool

	run          func(name string, args ...string) ([]byte, error)
	lookPath     func(string) (string, error)
	hostChains   func(backend string, ipVersion uint8) (map[string]bool, error)
	timeNow      func() time.Time
	interval     time.Duration
	nextPass     time.Time
	attempts     int
	cleaned      bool
	onStillAlive func()
}

func newBPFHostFilterAccepts(
	ipVersion uint8,
	active bool,
	desired map[string][]hostAcceptRule,
	insertMode string,
	refreshInterval time.Duration,
	lookPath func(string) (string, error),
	onStillAlive func(),
) *bpfHostFilterAccepts {
	if refreshInterval <= 0 {
		refreshInterval = defaultHostAcceptInterval
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if onStillAlive == nil {
		onStillAlive = func() {}
	}
	if !active {
		desired = nil
	}
	return &bpfHostFilterAccepts{
		ipVersion: ipVersion,
		desired:   desired,
		appendTo:  strings.EqualFold(insertMode, "append"),
		run: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput()
		},
		lookPath:     lookPath,
		hostChains:   newHostFilterChains(),
		timeNow:      time.Now,
		interval:     refreshInterval,
		onStillAlive: onStillAlive,
	}
}

func (h *bpfHostFilterAccepts) Name() string {
	return "bpf-host-accepts"
}

func (h *bpfHostFilterAccepts) IPVersion() uint8 {
	return h.ipVersion
}

// Reconcile adds missing accepts and removes stale ones, at most once per interval.
func (h *bpfHostFilterAccepts) Reconcile() time.Duration {
	now := h.timeNow()
	if now.Before(h.nextPass) {
		return h.nextPass.Sub(now)
	}
	wait := h.interval
	if err := h.reconcile(); err != nil {
		log.WithError(err).WithField("ipVersion", h.ipVersion).Warn(
			"Failed to update the BPF accept rules in the host's iptables filter table; will retry")
		if !onlyUnreadable(err) {
			wait = hostAcceptRetryInterval
		}
	}
	h.nextPass = now.Add(wait)
	return wait
}

// CleanUp removes the accepts. It stops after one clean pass, or after a few failed ones: it runs in
// every mode but BPF with nftables, on hosts where these rules were most likely never added.
func (h *bpfHostFilterAccepts) CleanUp() time.Duration {
	if h.cleaned {
		return 0
	}
	now := h.timeNow()
	// The first removal waits for an apply, so a mode that has its own accepts writes them first.
	if h.nextPass.IsZero() {
		h.nextPass = now.Add(hostAcceptRetryInterval)
		return hostAcceptRetryInterval
	}
	if now.Before(h.nextPass) {
		return h.nextPass.Sub(now)
	}
	err := h.reconcile()
	h.attempts++
	if err == nil || h.attempts >= hostAcceptInactiveAttempts {
		if err != nil {
			log.WithError(err).WithField("ipVersion", h.ipVersion).Info(
				"Couldn't check the host's iptables filter table for BPF accept rules to remove; giving up")
		}
		h.cleaned = true
		return 0
	}
	h.nextPass = now.Add(hostAcceptRetryInterval)
	return hostAcceptRetryInterval
}

func (h *bpfHostFilterAccepts) reconcile() error {
	var errs []error
	for _, backend := range []string{environment.IPTablesBackendNFT, environment.IPTablesBackendLegacy} {
		h.onStillAlive()
		if err := h.reconcileBackend(backend); err != nil {
			errs = append(errs, fmt.Errorf("iptables-%s: %w", backend, err))
		}
	}
	return errors.Join(errs...)
}

// onlyUnreadable reports whether every error in err is errHostTableUnreadable.
func onlyUnreadable(err error) bool {
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if !onlyUnreadable(inner) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return onlyUnreadable(e.Unwrap())
	}
	return err == errHostTableUnreadable
}

func (h *bpfHostFilterAccepts) reconcileBackend(backend string) error {
	chains, err := h.hostChains(backend, h.ipVersion)
	if err != nil {
		return err
	}
	if len(chains) == 0 {
		return nil
	}
	binary, ok := h.binary(backend)
	if !ok {
		log.WithField("backend", backend).Debug("No iptables binary for this backend")
		return nil
	}
	var errs []error
	for _, chain := range []string{"FORWARD", "INPUT"} {
		if !chains[chain] {
			continue
		}
		if err := h.reconcileChain(binary, chain, h.desired[chain]); err != nil {
			errs = append(errs, fmt.Errorf("chain %s: %w", chain, err))
		}
	}
	return errors.Join(errs...)
}

func (h *bpfHostFilterAccepts) reconcileChain(binary, chain string, want []hostAcceptRule) error {
	out, err := h.run(binary, "-w", "5", "-S", chain)
	// iptables-nft can't list rules or base chains only nft can express (#13263), with exit 1 or 0.
	if s := string(out); strings.Contains(s, "incompatible") && strings.Contains(s, "'nft' tool") {
		return errHostTableUnreadable
	}
	if err != nil {
		return fmt.Errorf("list rules: %w: %s", err, strings.TrimSpace(string(out)))
	}

	wanted := map[string]bool{}
	for _, r := range want {
		wanted[r.id] = true
	}

	// Matched by ID only: iptables normalises what it lists, and a mismatch would delete and re-add
	// an accept on every pass. A rule that changes gets a new ID, as the ID hashes its match.
	present := map[string]bool{}
	var stale []string
	for _, line := range strings.Split(string(out), "\n") {
		m := hostAcceptCommentRegexp.FindStringSubmatch(line)
		if m == nil || !strings.HasPrefix(line, "-A "+chain+" ") {
			continue
		}
		if id := m[1]; wanted[id] && !present[id] {
			present[id] = true
			continue
		}
		stale = append(stale, line)
	}

	// Add before deleting, so a replaced accept never leaves a gap.
	for _, r := range want {
		if present[r.id] {
			continue
		}
		args := []string{"-w", "5", "-I", chain, "1"}
		if h.appendTo {
			args = []string{"-w", "5", "-A", chain}
		}
		args = append(args, r.render()...)
		if out, err := h.run(binary, args...); err != nil {
			return fmt.Errorf("add %s: %w: %s", r.id, err, strings.TrimSpace(string(out)))
		}
		log.WithFields(log.Fields{"binary": binary, "chain": chain, "rule": r.id}).Info(
			"Added a BPF accept rule to the host's filter table")
	}

	for _, line := range stale {
		del := append([]string{"-w", "5", "-D", chain}, listedRuleArgs(line, chain)...)
		if out, err := h.run(binary, del...); err != nil {
			return fmt.Errorf("delete %q: %w: %s", line, err, strings.TrimSpace(string(out)))
		}
		log.WithFields(log.Fields{"binary": binary, "rule": line}).Info("Removed a BPF accept rule from the host's filter table")
	}
	return nil
}

// listedRuleArgs splits a rule from iptables -S back into its arguments. iptables quotes our
// comment because it holds ':'; it holds no spaces or quotes, so stripping the quotes is enough.
func listedRuleArgs(line, chain string) []string {
	args := strings.Fields(strings.TrimPrefix(line, "-A "+chain+" "))
	for i, a := range args {
		if len(a) >= 2 && a[0] == '"' && a[len(a)-1] == '"' {
			args[i] = a[1 : len(a)-1]
		}
	}
	return args
}

func (r hostAcceptRule) render() []string {
	return append(append([]string{}, r.args...), "-m", "comment", "--comment", hostAcceptCommentPrefix+r.id, "-j", "ACCEPT")
}

func (h *bpfHostFilterAccepts) binary(backend string) (string, bool) {
	name := "iptables-" + backend
	if h.ipVersion == 6 {
		name = "ip6tables-" + backend
	}
	if _, err := h.lookPath(name); err != nil {
		return "", false
	}
	return name, true
}

// newHostFilterChains returns a function that lists the FORWARD/INPUT chains of the host's filter
// table on one backend. It never creates the table, and it reads legacy only when its modules are
// already loaded.
func newHostFilterChains() func(backend string, ipVersion uint8) (map[string]bool, error) {
	var nft knftables.Interface
	return func(backend string, ipVersion uint8) (map[string]bool, error) {
		if backend == environment.IPTablesBackendLegacy {
			return legacyHostFilterChains(ipVersion)
		}
		if nft == nil {
			family := knftables.IPv4Family
			if ipVersion == 6 {
				family = knftables.IPv6Family
			}
			n, err := knftables.New(family, "filter")
			if err != nil {
				return nil, err
			}
			nft = n
		}
		return nftHostFilterChains(nft)
	}
}

func legacyHostFilterChains(ipVersion uint8) (map[string]bool, error) {
	if !environment.LegacyIPTablesModulesLoaded(ipVersion) {
		return nil, nil
	}
	names := "/proc/net/ip_tables_names"
	if ipVersion == 6 {
		names = "/proc/net/ip6_tables_names"
	}
	data, err := os.ReadFile(names)
	if err != nil {
		return nil, err
	}
	for _, t := range strings.Fields(string(data)) {
		if t == "filter" {
			return map[string]bool{"FORWARD": true, "INPUT": true}, nil
		}
	}
	return nil, nil
}

func nftHostFilterChains(nft knftables.Interface) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	names, err := nft.List(ctx, "chains")
	if knftables.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	chains := map[string]bool{}
	for _, n := range names {
		chains[n] = true
	}
	return chains, nil
}

// bpfHostAcceptRules are the accepts setUpIptablesBPF programs, minus its drops and marks, which
// stay in Calico's nftables table: a drop there is final whatever the iptables chains say.
func bpfHostAcceptRules(ipVersion uint8, bpfIPv6 bool, rc rules.Config) map[string][]hostAcceptRule {
	if ipVersion == 6 && !bpfIPv6 {
		return nil
	}
	mark := func(m, mask uint32) []string {
		return []string{"-m", "mark", "--mark", fmt.Sprintf("%#x/%#x", m, mask)}
	}
	fallThroughEstablished := append(mark(tcdefs.MarkSeenFallThrough, tcdefs.MarkSeenFallThroughMask),
		"-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED")

	fwd := []hostAcceptRule{
		newHostAcceptRule("fwd-bypass", mark(tcdefs.MarkSeenBypass, tcdefs.MarkSeenBypassMask)...),
		newHostAcceptRule("fwd-bpfout", "-i", dataplanedefs.BPFOutDev),
		newHostAcceptRule("fwd-pre-bpf-flow", fallThroughEstablished...),
	}
	in := []hostAcceptRule{
		newHostAcceptRule("in-pre-bpf-flow", fallThroughEstablished...),
	}
	for _, prefix := range rc.WorkloadIfacePrefixes {
		p := hostAcceptID(prefix)
		fwd = append(fwd,
			newHostAcceptRule("fwd-to-wl-"+p, "-o", prefix+"+"),
			newHostAcceptRule("fwd-from-wl-"+p, "-i", prefix+"+"),
		)
		if rc.EndpointToHostAction == "ACCEPT" {
			in = append(in, newHostAcceptRule("in-from-wl-"+p,
				append([]string{"-i", prefix + "+"}, mark(tcdefs.MarkSeen, tcdefs.MarkSeenMask)...)...))
		}
	}
	if rc.EndpointToHostAction != "ACCEPT" {
		port := 0
		if ipVersion == 4 && rc.WireguardEnabled {
			port = rc.WireguardListeningPort
		}
		if ipVersion == 6 && rc.WireguardEnabledV6 {
			port = rc.WireguardListeningPortV6
		}
		if port != 0 {
			in = append(in, newHostAcceptRule("in-wireguard",
				"-p", "udp", "-m", "udp", "--dport", strconv.Itoa(port), "-m", "addrtype", "--dst-type", "LOCAL"))
		}
	}
	return map[string][]hostAcceptRule{"FORWARD": fwd, "INPUT": in}
}

func hostAcceptID(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteRune(c)
		} else {
			b.WriteRune('-')
		}
	}
	return b.String()
}
