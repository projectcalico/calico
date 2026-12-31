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
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/environment"
	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/iptables"
	"github.com/projectcalico/calico/felix/rules"
)

// fakeHostIptables keeps the rules of one host's filter chains per binary, as iptables -S lists them.
type fakeHostIptables struct {
	chains   map[string]map[string][]string
	calls    []string
	listErr  error
	delErr   error
	lists    map[string]fakeList
	addFails map[string]fakeList
	binaries map[string]bool
}

// fakeList replaces what iptables -S prints for one "binary chain".
type fakeList struct {
	out string
	err error
}

const (
	incompatibleRule      = "iptables v1.8.10 (nf_tables): chain `FORWARD' in table `filter' is incompatible, use 'nft' tool.\n"
	incompatibleBaseChain = "# Table `filter' contains incompatible base-chains, use 'nft' tool to list them.\n-P FORWARD DROP\n"
	chainAddUnsupported   = "iptables v1.8.10 (nf_tables):  CHAIN_ADD failed (Operation not supported): chain FORWARD\n"
)

func newFakeHostIptables() *fakeHostIptables {
	return &fakeHostIptables{
		chains:   map[string]map[string][]string{},
		lists:    map[string]fakeList{},
		addFails: map[string]fakeList{},
		binaries: map[string]bool{"iptables-nft": true, "iptables-legacy": true, "ip6tables-nft": true},
	}
}

func (f *fakeHostIptables) lookPath(name string) (string, error) {
	if f.binaries[name] {
		return "/usr/sbin/" + name, nil
	}
	return "", errors.New("not found")
}

func (f *fakeHostIptables) rules(binary, chain string) []string {
	if f.chains[binary] == nil {
		f.chains[binary] = map[string][]string{}
	}
	return f.chains[binary][chain]
}

func (f *fakeHostIptables) setRules(binary, chain string, rules []string) {
	f.rules(binary, chain)
	f.chains[binary][chain] = rules
}

func (f *fakeHostIptables) run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	Expect(args[:2]).To(Equal([]string{"-w", "5"}))
	op, chain, rest := args[2], args[3], args[4:]
	if l, ok := f.addFails[name+" "+chain]; ok && (op == "-I" || op == "-A") {
		return []byte(l.out), l.err
	}
	switch op {
	case "-S":
		if f.listErr != nil {
			return []byte("Bad chain"), f.listErr
		}
		if l, ok := f.lists[name+" "+chain]; ok {
			return []byte(l.out), l.err
		}
		out := "-P " + chain + " DROP\n"
		for _, r := range f.rules(name, chain) {
			out += r + "\n"
		}
		return []byte(out), nil
	case "-I":
		Expect(rest[0]).To(Equal("1"))
		f.setRules(name, chain, append([]string{listed(chain, rest[1:])}, f.rules(name, chain)...))
	case "-A":
		f.setRules(name, chain, append(f.rules(name, chain), listed(chain, rest)))
	case "-D":
		if f.delErr != nil {
			return []byte("Bad rule"), f.delErr
		}
		want := listed(chain, rest)
		rs := f.rules(name, chain)
		i := slices.Index(rs, want)
		if i < 0 {
			return []byte("Bad rule"), fmt.Errorf("no rule %q", want)
		}
		f.setRules(name, chain, slices.Delete(rs, i, i+1))
	default:
		Fail("unexpected iptables op " + op)
	}
	return nil, nil
}

func (f *fakeHostIptables) writes() []string {
	var w []string
	for _, c := range f.calls {
		if !strings.Contains(c, " -S ") {
			w = append(w, c)
		}
	}
	return w
}

// recordingTable keeps the rules setUpIptablesBPF inserts.
type recordingTable struct {
	generictables.NoopTable
	ipVersion uint8
	rules     map[string][]generictables.Rule
}

func (t *recordingTable) IPVersion() uint8 { return t.ipVersion }

func (t *recordingTable) InsertOrAppendRules(chain string, rs []generictables.Rule) {
	t.rules[chain] = append(t.rules[chain], rs...)
}

// calicoAccepts renders, as iptables mode would, the filter rules setUpIptablesBPF accepts with, and
// the jump to the workload dispatch chain, which the host copy accepts instead.
func calicoAccepts(ipVersion uint8, rc rules.Config) map[string][]string {
	t := &recordingTable{ipVersion: ipVersion, rules: map[string][]generictables.Rule{}}
	d := &InternalDataplane{
		config:       Config{RulesConfig: rc, BPFIpv6Enabled: true},
		ruleRenderer: rules.NewRenderer(rc, false),
		actions:      iptables.Actions(),
		newMatch:     iptables.Match,
		filterTables: []generictables.Table{t},
	}
	d.setUpIptablesBPF()
	out := map[string][]string{}
	for _, chain := range []string{"FORWARD", "INPUT"} {
		for _, r := range t.rules[chain] {
			switch a := r.Action.(type) {
			case iptables.AcceptAction:
			case iptables.JumpAction:
				if a.Target != rules.ChainToWorkloadDispatch {
					continue
				}
			default:
				continue
			}
			out[chain] = append(out[chain], r.Match.Render())
		}
	}
	return out
}

// listed renders a rule as iptables -S does, which quotes a comment holding anything but
// [A-Za-z0-9_-] (xtables_save_string).
func listed(chain string, args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = a
		if i > 0 && args[i-1] == "--comment" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
			out[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `'`, `\'`).Replace(a) + `"`
		}
	}
	return "-A " + chain + " " + strings.Join(out, " ")
}

var _ = Describe("BPF host filter accepts", func() {
	var (
		fake   *fakeHostIptables
		now    time.Time
		chains map[string]map[string]bool
		rc     rules.Config
		newSUT func(active bool, insertMode string) *bpfHostFilterAccepts
		// ourRule is the rule we'd program for name, or a rule of ours with an ID we no longer use.
		ourRule = func(chain, name string) string {
			for _, r := range bpfHostAcceptRules(4, false, rc)[chain] {
				if r.name == name {
					return listed(chain, r.render())
				}
			}
			return listed(chain, []string{"-i", "cali+", "-m", "comment", "--comment", hostAcceptCommentPrefix + name, "-j", "ACCEPT"})
		}
	)

	BeforeEach(func() {
		fake = newFakeHostIptables()
		now = time.Unix(1000, 0)
		chains = map[string]map[string]bool{
			environment.IPTablesBackendNFT: {"FORWARD": true, "INPUT": true, "OUTPUT": true},
		}
		rc = rules.Config{WorkloadIfacePrefixes: []string{"cali"}, EndpointToHostAction: "DROP"}
		newSUT = func(active bool, insertMode string) *bpfHostFilterAccepts {
			h := newBPFHostFilterAccepts(4, active, bpfHostAcceptRules(4, false, rc), insertMode, 90*time.Second, fake.lookPath, nil)
			h.run = fake.run
			h.timeNow = func() time.Time { return now }
			h.hostChains = func(backend string, ipVersion uint8) (map[string]bool, error) {
				return chains[backend], nil
			}
			return h
		}
	})

	It("adds the accepts to the existing chains of the host's filter table", func() {
		h := newSUT(true, "insert")
		Expect(h.Reconcile()).To(Equal(90 * time.Second))

		fwd := fake.rules("iptables-nft", "FORWARD")
		Expect(fwd).To(HaveLen(5))
		Expect(fwd).To(ContainElement(MatchRegexp(
			`^-A FORWARD -m mark --mark 0x5000000/0x5000000 -m conntrack --ctstate ESTABLISHED,RELATED ` +
				`-m comment --comment "calico-host-accept:fwd-pre-bpf-flow-[0-9a-f]{8}" -j ACCEPT$`)))
		Expect(fwd).To(ContainElement(ourRule("FORWARD", "fwd-to-wl")))
		Expect(fake.rules("iptables-nft", "INPUT")).To(HaveLen(1))
		Expect(fake.chains).NotTo(HaveKey("iptables-legacy"), "legacy has no filter table here")
		for _, c := range fake.writes() {
			Expect(c).To(HaveSuffix("-j ACCEPT"))
		}
	})

	It("leaves rules that are already there alone", func() {
		h := newSUT(true, "insert")
		h.Reconcile()
		fake.calls = nil

		now = now.Add(30 * time.Second)
		Expect(h.Reconcile()).To(Equal(60 * time.Second))
		Expect(fake.calls).To(BeEmpty(), "rate limited")

		now = now.Add(60 * time.Second)
		h.Reconcile()
		Expect(fake.calls).NotTo(BeEmpty())
		Expect(fake.writes()).To(BeEmpty(), "no delete and re-add")
	})

	It("matches by ID, so the way iptables lists a rule doesn't cause churn", func() {
		fake.setRules("iptables-nft", "FORWARD", []string{
			ourRule("FORWARD", "fwd-from-wl"),
		})
		newSUT(true, "insert").Reconcile()
		Expect(fake.writes()).NotTo(ContainElement(ContainSubstring("-D FORWARD")))
		Expect(fake.writes()).NotTo(ContainElement(ContainSubstring("fwd-from-wl")))
	})

	It("removes our stale and duplicate rules but not anyone else's", func() {
		foreign := "-A FORWARD -j DOCKER-USER"
		fake.setRules("iptables-nft", "FORWARD", []string{
			foreign,
			ourRule("FORWARD", "fwd-from-wl"),
			ourRule("FORWARD", "fwd-from-wl"),
			ourRule("FORWARD", "fwd-old-rule"),
		})
		newSUT(true, "insert").Reconcile()

		fwd := fake.rules("iptables-nft", "FORWARD")
		Expect(fwd).To(ContainElement(foreign))
		Expect(fwd).To(HaveLen(6))
		Expect(fwd).NotTo(ContainElement(ContainSubstring("fwd-old-rule")))
	})

	It("replaces a rule whose match changed", func() {
		rc.WireguardEnabled, rc.WireguardListeningPort = true, 51820
		old := ourRule("INPUT", "in-wireguard")
		fake.setRules("iptables-nft", "INPUT", []string{old})
		rc.WireguardListeningPort = 51821
		newSUT(true, "insert").Reconcile()

		in := fake.rules("iptables-nft", "INPUT")
		Expect(in).NotTo(ContainElement(old))
		Expect(in).To(ContainElement(ourRule("INPUT", "in-wireguard")))
		Expect(in).To(ContainElement(ContainSubstring("--destination-ports 51821")))
	})

	It("still updates INPUT when FORWARD fails", func() {
		fake.setRules("iptables-nft", "FORWARD", []string{ourRule("FORWARD", "fwd-old-rule")})
		fake.delErr = errors.New("exit status 1")
		Expect(newSUT(true, "insert").Reconcile()).To(Equal(hostAcceptRetryInterval))
		Expect(fake.rules("iptables-nft", "INPUT")).To(ConsistOf(ourRule("INPUT", "in-pre-bpf-flow")))
	})

	It("adds before it deletes", func() {
		fake.setRules("iptables-nft", "FORWARD", []string{ourRule("FORWARD", "fwd-old-rule")})
		newSUT(true, "insert").Reconcile()
		w := fake.writes()
		lastAdd := slices.IndexFunc(w, func(c string) bool { return strings.Contains(c, " -I FORWARD ") })
		del := slices.IndexFunc(w, func(c string) bool { return strings.Contains(c, " -D FORWARD ") })
		Expect(lastAdd).To(BeNumerically(">=", 0))
		Expect(del).To(BeNumerically(">", lastAdd))
	})

	It("appends in append mode", func() {
		newSUT(true, "Append").Reconcile()
		Expect(fake.writes()).To(HaveEach(ContainSubstring(" -A ")))
	})

	It("touches no backend whose filter table doesn't exist", func() {
		chains = map[string]map[string]bool{}
		newSUT(true, "insert").Reconcile()
		Expect(fake.calls).To(BeEmpty())
	})

	It("doesn't create a chain the host doesn't have", func() {
		chains[environment.IPTablesBackendNFT] = map[string]bool{"FORWARD": true}
		newSUT(true, "insert").Reconcile()
		Expect(fake.calls).NotTo(ContainElement(ContainSubstring("INPUT")))
	})

	It("retries sooner after a failure", func() {
		fake.listErr = errors.New("exit status 1")
		Expect(newSUT(true, "insert").Reconcile()).To(Equal(hostAcceptRetryInterval))
	})

	DescribeTable("writes nothing to a chain iptables-nft can't use",
		func(l fakeList, add fakeList) {
			fake.lists["iptables-nft FORWARD"] = l
			fake.lists["iptables-nft INPUT"] = l
			if add.err != nil {
				fake.addFails["iptables-nft FORWARD"] = add
				fake.addFails["iptables-nft INPUT"] = add
			}
			Expect(newSUT(true, "insert").Reconcile()).To(Equal(90*time.Second), "no fast retry; it won't fix itself")
			Expect(fake.rules("iptables-nft", "FORWARD")).To(BeEmpty())
			Expect(fake.rules("iptables-nft", "INPUT")).To(BeEmpty())
		},
		Entry("a rule only nft can express", fakeList{out: incompatibleRule, err: errors.New("exit status 1")}, fakeList{}),
		Entry("a base chain only nft can express",
			fakeList{out: "# Table `filter' contains incompatible base-chains, use 'nft' tool to list them.\n-P FORWARD ACCEPT\n"},
			fakeList{out: chainAddUnsupported, err: errors.New("exit status 4")}),
	)

	It("still uses a chain when only another base chain is incompatible", func() {
		fake.lists["iptables-nft FORWARD"] = fakeList{out: incompatibleBaseChain}
		Expect(newSUT(true, "insert").Reconcile()).To(Equal(90 * time.Second))
		Expect(fake.rules("iptables-nft", "FORWARD")).To(HaveLen(5))
	})

	It("still retries sooner when another chain failed for another reason", func() {
		chains[environment.IPTablesBackendLegacy] = map[string]bool{"FORWARD": true}
		fake.lists["iptables-nft FORWARD"] = fakeList{out: incompatibleRule, err: errors.New("exit status 1")}
		fake.lists["iptables-legacy FORWARD"] = fakeList{out: "Another app is currently holding the xtables lock", err: errors.New("exit status 4")}
		Expect(newSUT(true, "insert").Reconcile()).To(Equal(hostAcceptRetryInterval))
	})

	It("moves the rules when the insert mode changes", func() {
		foreign := "-A FORWARD -j DOCKER-USER"
		fake.setRules("iptables-nft", "FORWARD", []string{foreign})
		newSUT(true, "Append").Reconcile()
		Expect(fake.rules("iptables-nft", "FORWARD")[0]).To(Equal(foreign))

		fake.calls = nil
		newSUT(true, "insert").Reconcile()
		fwd := fake.rules("iptables-nft", "FORWARD")
		Expect(fwd).To(HaveLen(6))
		Expect(fwd[5]).To(Equal(foreign), "every accept is now above the host's rules")
		Expect(fake.writes()).To(ContainElement(ContainSubstring(" -D FORWARD ")))
	})

	Describe("inactive", func() {
		It("removes our rules on the first pass and keeps others", func() {
			foreign := "-A FORWARD -j DOCKER-USER"
			fake.setRules("iptables-nft", "FORWARD", []string{foreign, ourRule("FORWARD", "fwd-from-wl")})
			fake.setRules("iptables-nft", "INPUT", []string{ourRule("INPUT", "in-pre-bpf-flow")})

			Expect(newSUT(false, "Append").Reconcile()).To(Equal(90 * time.Second))
			Expect(fake.rules("iptables-nft", "FORWARD")).To(Equal([]string{foreign}))
			Expect(fake.rules("iptables-nft", "INPUT")).To(BeEmpty())
			Expect(fake.writes()).To(HaveEach(ContainSubstring(" -D ")))
		})

		It("removes rules that come back later", func() {
			h := newSUT(false, "insert")
			h.Reconcile()
			fake.setRules("iptables-nft", "FORWARD", []string{ourRule("FORWARD", "fwd-from-wl")})

			now = now.Add(90 * time.Second)
			Expect(h.Reconcile()).To(Equal(90 * time.Second))
			Expect(fake.rules("iptables-nft", "FORWARD")).To(BeEmpty())
		})

		It("keeps retrying failed passes", func() {
			fake.setRules("iptables-nft", "FORWARD", []string{ourRule("FORWARD", "fwd-from-wl")})
			fake.listErr = errors.New("exit status 1")
			h := newSUT(false, "insert")
			for range 5 {
				Expect(h.Reconcile()).To(Equal(hostAcceptRetryInterval))
				now = now.Add(hostAcceptRetryInterval)
			}
			fake.listErr = nil
			Expect(h.Reconcile()).To(Equal(90 * time.Second))
			Expect(fake.rules("iptables-nft", "FORWARD")).To(BeEmpty())
		})
	})
})

var _ = Describe("BPF host accept rules", func() {
	ids := func(rs []hostAcceptRule) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.name)
		}
		return out
	}

	It("has no IPv6 rules when BPF runs IPv4 only", func() {
		Expect(bpfHostAcceptRules(6, false, rules.Config{WorkloadIfacePrefixes: []string{"cali"}})).To(BeNil())
		Expect(bpfHostAcceptRules(6, true, rules.Config{WorkloadIfacePrefixes: []string{"cali"}})).NotTo(BeNil())
	})

	It("accepts workload-to-host traffic only when the endpoint-to-host action is ACCEPT", func() {
		rc := rules.Config{WorkloadIfacePrefixes: []string{"cali", "tap"}, EndpointToHostAction: "ACCEPT",
			WireguardEnabled: true, WireguardListeningPort: 51820}
		r := bpfHostAcceptRules(4, false, rc)
		Expect(ids(r["INPUT"])).To(Equal([]string{"in-pre-bpf-flow", "in-from-wl", "in-from-wl"}))
		Expect(ids(r["FORWARD"])).To(ConsistOf("fwd-bypass", "fwd-bpfout", "fwd-pre-bpf-flow",
			"fwd-to-wl", "fwd-from-wl", "fwd-to-wl", "fwd-from-wl"))
	})

	It("accepts WireGuard to the host otherwise", func() {
		rc := rules.Config{WorkloadIfacePrefixes: []string{"cali"}, EndpointToHostAction: "DROP",
			WireguardEnabled: true, WireguardListeningPort: 51820}
		in := bpfHostAcceptRules(4, false, rc)["INPUT"]
		Expect(ids(in)).To(Equal([]string{"in-pre-bpf-flow", "in-wireguard"}))
		Expect(in[1].render()).To(Equal([]string{"-p", "17", "-m", "multiport", "--destination-ports", "51820", "-m", "addrtype",
			"--dst-type", "LOCAL", "-m", "comment", "--comment", "calico-host-accept:" + in[1].id, "-j", "ACCEPT"}))
	})

	It("gives a rule a new ID when its match changes", func() {
		rc := rules.Config{WorkloadIfacePrefixes: []string{"tap_", "tap."}, EndpointToHostAction: "DROP",
			WireguardEnabled: true, WireguardListeningPort: 51820}
		wg := func(port int) string {
			rc.WireguardListeningPort = port
			return bpfHostAcceptRules(4, false, rc)["INPUT"][1].id
		}
		Expect(wg(51820)).NotTo(Equal(wg(51821)))
		Expect(wg(51820)).To(Equal(wg(51820)))

		fwd := bpfHostAcceptRules(4, false, rc)["FORWARD"]
		seen := map[string]bool{}
		for _, r := range fwd {
			Expect(seen).NotTo(HaveKey(r.id), "rules that share a name get distinct IDs")
			seen[r.id] = true
		}
	})

	DescribeTable("copies every accept setUpIptablesBPF writes",
		func(ipVersion uint8, e2h string) {
			rc := rules.Config{
				WorkloadIfacePrefixes: []string{"cali", "tap"},
				EndpointToHostAction:  e2h,
				MarkAccept:            0x10, MarkPass: 0x20, MarkDrop: 0x40, MarkScratch0: 0x80, MarkScratch1: 0x100, MarkEndpoint: 0xf000,
				WireguardEnabled: true, WireguardListeningPort: 51820,
				WireguardEnabledV6: true, WireguardListeningPortV6: 51821,
			}
			host := map[string][]string{}
			for chain, rs := range bpfHostAcceptRules(ipVersion, true, rc) {
				for _, r := range rs {
					host[chain] = append(host[chain], strings.Join(r.args, " "))
				}
			}
			want := calicoAccepts(ipVersion, rc)
			Expect(want["FORWARD"]).NotTo(BeEmpty())
			Expect(host["FORWARD"]).To(ConsistOf(want["FORWARD"]))
			Expect(host["INPUT"]).To(ConsistOf(want["INPUT"]))
		},
		Entry("IPv4, endpoint to host DROP", uint8(4), "DROP"),
		Entry("IPv4, endpoint to host ACCEPT", uint8(4), "ACCEPT"),
		Entry("IPv6, endpoint to host DROP", uint8(6), "DROP"),
		Entry("IPv6, endpoint to host ACCEPT", uint8(6), "ACCEPT"),
	)

	It("keeps comments that neither iptables sweep claims", func() {
		for _, rs := range bpfHostAcceptRules(4, false, rules.Config{WorkloadIfacePrefixes: []string{"cali"}}) {
			for _, r := range rs {
				comment := r.render()[slices.Index(r.render(), "--comment")+1]
				Expect(comment).NotTo(HavePrefix("cali:"))
				Expect(comment).NotTo(ContainSubstring("cali-"), "the cleanup FVs check iptables-save for it")
				Expect(comment).NotTo(ContainSubstring(" "))
			}
		}
	})
})
