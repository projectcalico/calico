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
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"sigs.k8s.io/knftables"

	"github.com/projectcalico/calico/felix/environment"
	"github.com/projectcalico/calico/felix/generictables"
	"github.com/projectcalico/calico/felix/iptables"
	"github.com/projectcalico/calico/felix/iptables/cmdshim"
	"github.com/projectcalico/calico/felix/rules/rulesdefs"
)

// fakeHostFilter models the host's filter table: iptables-nft-restore adds to it and nft
// transactions delete from it.
type fakeHostFilter struct {
	knftables.Interface
	cmdshim.CmdIface

	state      iptablesTableState
	nextHandle uint64
	stdin      io.Reader

	restoreErr error
	deleteErr  error
	binaries   []string
	ops        []string
}

var (
	restoreLineRegexp = regexp.MustCompile(`^-([IA]) (\S+) -m comment --comment "([^"]+)"`)
	deleteRuleRegexp  = regexp.MustCompile(`delete rule ip filter (\S+) handle (\d+)`)
)

func (f *fakeHostFilter) add(chain, comment string, first bool) {
	f.nextHandle++
	r := iptablesRule{Chain: chain, Handle: f.nextHandle, Comment: comment}
	if first {
		f.state.Rules = append([]iptablesRule{r}, f.state.Rules...)
	} else {
		f.state.Rules = append(f.state.Rules, r)
	}
}

func (f *fakeHostFilter) comments(chain string) []string {
	var out []string
	for _, r := range f.state.Rules {
		if r.Chain == chain {
			out = append(out, r.Comment)
		}
	}
	return out
}

func (f *fakeHostFilter) SetStdin(r io.Reader) { f.stdin = r }
func (f *fakeHostFilter) SetStdout(io.Writer)  {}
func (f *fakeHostFilter) SetStderr(io.Writer)  {}

// Run is ambiguous between the two embedded interfaces, so each side gets its own wrapper.
type fakeRestoreCmd struct{ *fakeHostFilter }

func (f fakeRestoreCmd) Run() error {
	f.ops = append(f.ops, "restore")
	if f.restoreErr != nil {
		return f.restoreErr
	}
	input, err := io.ReadAll(f.stdin)
	Expect(err).NotTo(HaveOccurred())
	lines := strings.Split(strings.TrimSpace(string(input)), "\n")
	Expect(lines[0]).To(Equal("*filter"))
	Expect(lines[len(lines)-1]).To(Equal("COMMIT"))
	for _, l := range lines[1 : len(lines)-1] {
		m := restoreLineRegexp.FindStringSubmatch(l)
		Expect(m).NotTo(BeNil(), "unexpected restore line %q", l)
		f.add(m[2], m[3], m[1] == "I")
	}
	return nil
}

// captureStdinCmd succeeds, keeping what it was fed.
type captureStdinCmd struct {
	cmdshim.CmdIface
	input *string
}

func (c captureStdinCmd) SetStdin(r io.Reader) {
	b, err := io.ReadAll(r)
	Expect(err).NotTo(HaveOccurred())
	*c.input = string(b)
}
func (c captureStdinCmd) SetStdout(io.Writer) {}
func (c captureStdinCmd) SetStderr(io.Writer) {}
func (c captureStdinCmd) Run() error          { return nil }

type fakeFilterNFT struct {
	knftables.Interface
	f *fakeHostFilter
}

func (n fakeFilterNFT) NewTransaction() *knftables.Transaction {
	return knftables.NewFake(knftables.IPv4Family, "filter").NewTransaction()
}

func (n fakeFilterNFT) Run(_ context.Context, tx *knftables.Transaction) error {
	n.f.ops = append(n.f.ops, "delete")
	if n.f.deleteErr != nil {
		return n.f.deleteErr
	}
	for _, m := range deleteRuleRegexp.FindAllStringSubmatch(tx.String(), -1) {
		handle, err := strconv.ParseUint(m[2], 10, 64)
		Expect(err).NotTo(HaveOccurred())
		n.f.state.Rules = slices.DeleteFunc(n.f.state.Rules, func(r iptablesRule) bool {
			return r.Chain == m[1] && r.Handle == handle
		})
	}
	return nil
}

var _ = Describe("iptables cleanup, programming rules in the filter table", func() {
	const interval = time.Minute

	var (
		host       *fakeHostFilter
		noTable    bool
		readErr    error
		now        time.Time
		insertMode string
		accepts    []generictables.Rule
		sut        *IPTablesNFTTable
		newSUT     func() *IPTablesNFTTable
		hashes     func() []string
		nextPass   func()
	)

	acceptFrom := func(iface string) generictables.Rule {
		return generictables.Rule{Match: iptables.Match().InInterface(iface), Action: iptables.Actions().Allow()}
	}

	BeforeEach(func() {
		host = &fakeHostFilter{}
		host.state.Chains = []iptablesChain{{Name: "FORWARD", Base: true}, {Name: "DOCKER-USER"}}
		host.add("FORWARD", "docker", false)
		noTable, readErr = false, nil
		now = time.Now()
		insertMode = "insert"
		accepts = []generictables.Rule{acceptFrom("cali+"), acceptFrom("bpfout.cali")}

		newSUT = func() *IPTablesNFTTable {
			c := NewIPTablesNFTTable("filter", 4, rulesdefs.AllHistoricChainNamePrefixes, &environment.FakeFeatureDetector{}, TableOptions{
				RefreshInterval:   interval,
				PostWriteInterval: 5 * time.Second,
				InsertMode:        insertMode,
				NowOverride:       func() time.Time { return now },
				LookPathOverride:  func(file string) (string, error) { return file, nil },
				NewCmdOverride: func(name string, args ...string) cmdshim.CmdIface {
					Expect(args).To(ConsistOf("--noflush"))
					host.binaries = append(host.binaries, name)
					return fakeRestoreCmd{host}
				},
				NewDataplane: func(knftables.Family, string, ...knftables.Option) (knftables.Interface, error) {
					return fakeFilterNFT{f: host}, nil
				},
			})
			c.readTable = func(knftables.Family, string, func()) (*iptablesTableState, error) {
				if noTable || readErr != nil {
					return nil, readErr
				}
				return &iptablesTableState{
					Chains: slices.Clone(host.state.Chains),
					Rules:  slices.Clone(host.state.Rules),
				}, nil
			}
			return c
		}
		sut = newSUT()
		sut.InsertOrAppendRules("FORWARD", accepts)

		hashes = func() []string {
			var out []string
			for _, h := range iptables.CalculateRuleHashes("FORWARD", accepts, &environment.Features{}) {
				out = append(out, rulesdefs.RuleHashPrefix+h)
			}
			return out
		}
		nextPass = func() {
			host.ops = nil
			now = now.Add(interval)
			sut.CleanUp()
		}
	})

	It("inserts the rules, in order, above everyone else's", func() {
		sut.CleanUp()
		Expect(host.comments("FORWARD")).To(Equal(append(hashes(), "docker")))
		Expect(host.binaries).To(Equal([]string{"iptables-nft-restore"}))
	})

	It("appends the rules in append mode", func() {
		insertMode = "append"
		sut = newSUT()
		sut.InsertOrAppendRules("FORWARD", accepts)
		sut.CleanUp()
		Expect(host.comments("FORWARD")).To(Equal(append([]string{"docker"}, hashes()...)))
		nextPass()
		Expect(host.ops).To(BeEmpty())
	})

	It("writes nothing when the rules are in place, including after a restart", func() {
		sut.CleanUp()
		nextPass()
		Expect(host.ops).To(BeEmpty())

		sut = newSUT()
		sut.InsertOrAppendRules("FORWARD", accepts)
		nextPass()
		Expect(host.ops).To(BeEmpty())
	})

	DescribeTable("repairs the chain",
		func(damage func()) {
			sut.CleanUp()
			damage()
			nextPass()
			Expect(host.comments("FORWARD")).To(HaveExactElements(
				hashes()[0], hashes()[1], Or(Equal("docker"), Equal("other")), "docker"))
		},
		Entry("one of our rules is gone", func() {
			host.state.Rules = host.state.Rules[1:]
			host.add("FORWARD", "docker", false)
		}),
		Entry("another tool's rule is above ours", func() { host.add("FORWARD", "other", true) }),
		Entry("one of our rules is duplicated", func() {
			host.add("FORWARD", hashes()[0], false)
			host.add("FORWARD", "docker", false)
		}),
	)

	It("adds the rules before removing what a previous Felix left", func() {
		host.add("FORWARD", rulesdefs.RuleHashPrefix+"old", true)
		host.state.Rules = append(host.state.Rules, iptablesRule{Chain: "FORWARD", Handle: 99, JumpTarget: "cali-FORWARD"})
		sut.CleanUp()
		Expect(host.ops).To(Equal([]string{"restore", "delete"}))
		Expect(host.comments("FORWARD")).To(Equal(append(hashes(), "docker")))
	})

	It("sweeps a jump that keeps coming back without rewriting the rules", func() {
		sut.CleanUp()
		host.state.Rules = append(host.state.Rules, iptablesRule{Chain: "FORWARD", Handle: 99, JumpTarget: "cali-FORWARD"})
		nextPass()
		Expect(host.ops).To(Equal([]string{"delete"}))
		Expect(host.comments("FORWARD")).To(Equal(append(hashes(), "docker")))
	})

	It("removes the rules when they're no longer wanted", func() {
		sut.CleanUp()
		sut = newSUT()
		nextPass()
		Expect(host.comments("FORWARD")).To(Equal([]string{"docker"}))
		Expect(host.ops).To(Equal([]string{"delete"}))
	})

	It("keeps the good rules but still removes stale ones when it can't write", func() {
		sut.CleanUp()
		host.add("FORWARD", rulesdefs.RuleHashPrefix+"old", true)
		host.restoreErr = errors.New("CHAIN_ADD failed")
		nextPass()
		Expect(host.comments("FORWARD")).To(Equal(append(hashes(), "docker")))
	})

	It("doesn't create a table or chain the host doesn't have", func() {
		sut.InsertOrAppendRules("INPUT", accepts)
		sut.InsertOrAppendRules("DOCKER-USER", accepts)
		sut.CleanUp()
		Expect(host.comments("INPUT")).To(BeEmpty())
		Expect(host.comments("DOCKER-USER")).To(BeEmpty())

		noTable = true
		nextPass()
		Expect(host.ops).To(BeEmpty())
	})

	It("keeps its rules in the table it's named after", func() {
		var input string
		sut = NewIPTablesNFTTable("mangle", 6, rulesdefs.AllHistoricChainNamePrefixes, &environment.FakeFeatureDetector{}, TableOptions{
			LookPathOverride: func(file string) (string, error) { return file, nil },
			NewCmdOverride: func(name string, args ...string) cmdshim.CmdIface {
				Expect(name).To(Equal("ip6tables-nft-restore"))
				return captureStdinCmd{input: &input}
			},
		})
		sut.readTable = func(_ knftables.Family, name string, _ func()) (*iptablesTableState, error) {
			Expect(name).To(Equal("mangle"))
			return &iptablesTableState{Chains: []iptablesChain{{Name: "FORWARD", Base: true}}}, nil
		}
		sut.InsertOrAppendRules("FORWARD", accepts)
		sut.Apply()
		Expect(sut.Name()).To(Equal("mangle"))
		Expect(input).To(HavePrefix("*mangle\n-I FORWARD "))
	})

	It("doesn't fall back to iptables-legacy", func() {
		sut.lookPath = func(file string) (string, error) {
			if strings.Contains(file, "nft") {
				return "", fmt.Errorf("%s not found", file)
			}
			return file, nil
		}
		sut.CleanUp()
		Expect(host.binaries).To(BeEmpty())
	})

	It("re-checks soon after a write, then backs off to the refresh interval", func() {
		pass := func() time.Duration {
			delay := sut.CleanUp()
			now = now.Add(delay)
			return delay
		}
		delays := func(n int) (out []time.Duration) {
			for range n {
				out = append(out, pass()/time.Second)
			}
			return
		}
		Expect(delays(6)).To(Equal([]time.Duration{5, 10, 20, 40, 60, 60}))

		By("starting again when it has to repair the rules")
		host.state.Rules = nil
		Expect(delays(2)).To(Equal([]time.Duration{5, 10}))
	})

	DescribeTable("retries soon after a first failure, then backs off",
		func(fail func(), recover func()) {
			pass := func() time.Duration {
				delay := sut.CleanUp()
				now = now.Add(delay)
				return delay / time.Second
			}
			for pass() != 60 {
			}

			fail()
			Expect([]time.Duration{pass(), pass(), pass(), pass(), pass(), pass()}).To(
				Equal([]time.Duration{5, 10, 20, 40, 60, 60}))

			recover()
			pass()
			Expect(host.comments("FORWARD")).To(Equal(append(hashes(), "docker")))
			for pass() != 60 {
			}
			fail()
			Expect(pass()).To(BeEquivalentTo(5), "a good pass should re-arm the quick retry")
		},
		Entry("reading the table", func() { readErr = errors.New("EINTR") }, func() { readErr = nil }),
		Entry("adding rules", func() {
			host.restoreErr = errors.New("busy")
			host.state.Rules = host.state.Rules[1:]
		}, func() { host.restoreErr = nil }),
		Entry("removing rules", func() {
			host.deleteErr = errors.New("busy")
			host.add("FORWARD", rulesdefs.RuleHashPrefix+"old", true)
		}, func() { host.deleteErr = nil }),
	)

	DescribeTable("doesn't add the rules again while it can't remove old ones",
		func(mode string) {
			insertMode = mode
			sut = newSUT()
			sut.InsertOrAppendRules("FORWARD", accepts)
			host.add("FORWARD", rulesdefs.RuleHashPrefix+"old", mode == "insert")
			host.deleteErr = errors.New("busy")
			sut.CleanUp()
			Expect(host.ops).To(Equal([]string{"restore", "delete"}))
			Expect(host.comments("FORWARD")).To(HaveLen(4))

			for range 3 {
				nextPass()
				Expect(host.ops).To(Equal([]string{"delete"}))
				Expect(host.comments("FORWARD")).To(HaveLen(4))
			}

			host.deleteErr = nil
			nextPass()
			want := append(hashes(), "docker")
			if mode == "append" {
				want = append([]string{"docker"}, hashes()...)
			}
			Expect(host.comments("FORWARD")).To(Equal(want))
		},
		Entry("insert mode", "insert"),
		Entry("append mode", "append"),
	)

	It("backs off when it can't write", func() {
		host.restoreErr = errors.New("CHAIN_ADD failed")
		Expect(sut.CleanUp()).To(Equal(5 * time.Second))
		now = now.Add(5 * time.Second)
		Expect(sut.CleanUp()).To(Equal(10 * time.Second))
	})
})
