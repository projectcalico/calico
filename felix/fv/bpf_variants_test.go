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

package fv_test

import (
	. "github.com/onsi/ginkgo/v2"
)

// bpfGate picks the BPF FV variants a spec runs in. It is evaluated at tree build, so excluded runs never exist.
type bpfGate struct {
	opts   *bpfTestOptions
	ok     bool
	logOff bool
	reason string
}

// variants starts a gate that matches every variant of this describeBPFTests instance.
func (bt *bpfTestContext) variants() bpfGate {
	return bpfGate{opts: &bt.testOpts, ok: true}
}

// onlyIf starts a gate from a plain condition, for suites outside describeBPFTests.
func onlyIf(cond bool) bpfGate {
	return bpfGate{ok: cond}
}

// ct keeps the variants with connect-time load balancing on (true) or off (false).
func (g bpfGate) ct(enabled bool) bpfGate {
	g.ok = g.ok && g.opts.connTimeEnabled == enabled
	return g
}

// proto keeps the variants with one of the base protocols; "udp" covers every UDP flavour.
func (g bpfGate) proto(protocols ...string) bpfGate {
	match := false
	for _, p := range protocols {
		match = match || g.opts.protocol == p
	}
	g.ok = g.ok && match
	return g
}

// protoFlavour keeps the variants whose protocol, as named in the variant text, is one of flavours.
func (g bpfGate) protoFlavour(flavours ...string) bpfGate {
	name := g.opts.protocol
	switch {
	case g.opts.udpUnConnected:
		name += "-unconnected"
	case g.opts.udpConnRecvMsg:
		name += "-conn-recvmsg"
	}
	match := false
	for _, f := range flavours {
		match = match || name == f
	}
	g.ok = g.ok && match
	return g
}

// tunnel keeps the variants with one of the tunnel modes.
func (g bpfGate) tunnel(tunnels ...string) bpfGate {
	match := false
	for _, t := range tunnels {
		match = match || g.opts.tunnel == t
	}
	g.ok = g.ok && match
	return g
}

// dsr keeps the variants with DSR on (true) or off (false).
func (g bpfGate) dsr(enabled bool) bpfGate {
	g.ok = g.ok && g.opts.dsr == enabled
	return g
}

// v4 keeps the IPv4 variants.
func (g bpfGate) v4() bpfGate {
	g.ok = g.ok && !g.opts.ipv6
	return g
}

// v6 keeps the IPv6 variants.
func (g bpfGate) v6() bpfGate {
	g.ok = g.ok && g.opts.ipv6
	return g
}

// when keeps the variants only if cond holds, for conditions that are not a matrix axis.
func (g bpfGate) when(cond bool) bpfGate {
	g.ok = g.ok && cond
	return g
}

// except drops the variants that other matches.
func (g bpfGate) except(other bpfGate) bpfGate {
	g.ok = g.ok && !other.ok
	return g
}

// or adds the variants that other matches.
func (g bpfGate) or(other bpfGate) bpfGate {
	g.ok = g.ok || other.ok
	return g
}

// alsoLogOff lets the gate match the BPF log=off variant too; by default it matches log=debug only.
func (g bpfGate) alsoLogOff() bpfGate {
	g.logOff = true
	return g
}

// because records why the gate excludes the other variants. Every gate needs one.
func (g bpfGate) because(reason string) bpfGate {
	g.reason = reason
	return g
}

func (g bpfGate) matches() bool {
	if g.reason == "" {
		panic("bpfGate without a reason; call because()")
	}
	if g.opts != nil && g.opts.bpfLogLevel != "debug" && !g.logOff {
		return false
	}
	return g.ok
}

// ItIn registers the spec only in the variants g matches.
func ItIn(g bpfGate, text string, args ...any) bool {
	if !g.matches() {
		return false
	}
	return It(text, append([]any{Offset(1)}, args...)...)
}

// ContextIn registers the container only in the variants g matches.
func ContextIn(g bpfGate, text string, args ...any) bool {
	if !g.matches() {
		return false
	}
	return Context(text, append([]any{Offset(1)}, args...)...)
}

// DescribeIn registers the container only in the variants g matches.
func DescribeIn(g bpfGate, text string, args ...any) bool {
	if !g.matches() {
		return false
	}
	return Describe(text, append([]any{Offset(1)}, args...)...)
}
