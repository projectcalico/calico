// Copyright (c) 2018-2025 Tigera, Inc. All rights reserved.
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

package calc_test

import (
	"fmt"
	"math/rand/v2"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"k8s.io/utils/clock"
	clocktesting "k8s.io/utils/clock/testing"

	. "github.com/projectcalico/calico/felix/calc"
	"github.com/projectcalico/calico/felix/rules"
	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	cnet "github.com/projectcalico/calico/libcalico-go/lib/net"
)

const (
	testDeletionDelay = 100 * time.Millisecond
)

var (
	float1_0 = float64(1.0)
	float2_0 = float64(2.0)
)

var _ = Describe("EndpointLookupsCache tests: endpoints", func() {
	var ec *EndpointLookupsCache
	var fakeClock *clocktesting.FakeClock

	BeforeEach(func() {
		fakeClock = clocktesting.NewFakeClock(time.Now())
		ec = NewEndpointLookupsCache(WithDeletionDelay(testDeletionDelay), WithClock(fakeClock))
	})

	DescribeTable(
		"Check adding/deleting workload endpoint modifies the cache",
		func(key model.WorkloadEndpointKey, wep *model.WorkloadEndpoint, ipAddr net.IP) {
			c := "WEP(" + key.Hostname + "/" + key.OrchestratorID + "/" + key.WorkloadID + "/" + key.EndpointID + ")"

			// tests adding an endpoint
			update := api.Update{
				KVPair: model.KVPair{
					Key:   key,
					Value: wep,
				},
				UpdateType: api.UpdateTypeKVNew,
			}
			var addrB [16]byte
			copy(addrB[:], ipAddr.To16()[:16])

			ec.OnUpdate(update)

			// test GetEndpointByIP retrieves the endpointData
			ed, ok := ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue(), c)
			Expect(ed.Key()).To(Equal(key))

			// test GetEndpointKeys
			keys := ec.GetEndpointKeys()
			Expect(len(keys)).To(Equal(1))
			Expect(keys).To(ConsistOf(ed.Key()))

			// test GetAllEndpointData also contains the one
			// retrieved by the IP
			endpoints := ec.GetAllEndpointData()
			Expect(len(endpoints)).To(Equal(1))
			Expect(endpoints).To(ConsistOf(ed))

			// tests deleting an endpoint
			update = api.Update{
				KVPair: model.KVPair{
					Key: key,
				},
				UpdateType: api.UpdateTypeKVDeleted,
			}

			// OnUpdate delays deletion with delay
			ec.OnUpdate(update)
			ed, ok = ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue(), c)
			Expect(ed.IsLocal()).To(BeFalse())
			Expect(ed.IngressMatchData()).To(BeNil())
			Expect(ed.EgressMatchData()).To(BeNil())

			fakeClock.Step(testDeletionDelay - time.Millisecond)
			_, ok = ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue(), c)

			fakeClock.Step(time.Millisecond)
			_, ok = ec.GetEndpoint(addrB)
			Expect(ok).To(BeFalse(), c)

			// test GetEndpointKeys are empty after deletion
			keys = ec.GetEndpointKeys()
			Expect(len(keys)).To(Equal(0))
			Expect(keys).NotTo(ConsistOf(ed.Key()))

			// test GetAllEndpointData are empty after deletion
			endpoints = ec.GetAllEndpointData()
			Expect(len(endpoints)).To(Equal(0))
			Expect(endpoints).NotTo(ConsistOf(ed))
		},
		Entry("remote WEP1 IPv4", remoteWlEpKey1, &remoteWlEp1DualStack, remoteWlEp1DualStack.IPv4Nets[0].IP),
		Entry("remote WEP1 IPv6", remoteWlEpKey1, &remoteWlEp1DualStack, remoteWlEp1DualStack.IPv6Nets[0].IP),
	)

	DescribeTable(
		"should cancel a previous endpoint data mark to be deleted and update the endpoint key with data in the new entry",
		func(key model.HostEndpointKey, hep *model.HostEndpoint, ipAddr net.IP) {
			// setup - add entry for key
			c := "HEP(" + key.Hostname + "/" + key.EndpointID + ")"
			update := api.Update{
				KVPair: model.KVPair{
					Key:   key,
					Value: hep,
				},
				UpdateType: api.UpdateTypeKVNew,
			}
			var addrB [16]byte
			copy(addrB[:], ipAddr.To16()[:16])

			ec.OnUpdate(update)
			ed, ok := ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue(), c)
			Expect(ed.Key()).To(Equal(key))

			// DumpEndpoint is only used for debug, just a basic sanity check.
			Expect(ec.DumpEndpoints()).To(ContainSubstring(ipAddr.String() + ": " + c))
			dumpIPsRegexp := MatchRegexp(regexp.QuoteMeta(c) + ":.*" + regexp.QuoteMeta(ipAddr.String()))
			Expect(ec.DumpEndpoints()).To(dumpIPsRegexp)

			// deletion process
			update = api.Update{
				KVPair: model.KVPair{
					Key: key,
				},
				UpdateType: api.UpdateTypeKVDeleted,
			}
			// OnUpdate delays deletion with time to live
			ec.OnUpdate(update)
			_, ok = ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue(), c)
			Expect(ec.DumpEndpoints()).To(ContainSubstring(ipAddr.String() + ": " + c))
			Expect(ec.DumpEndpoints()).To(ContainSubstring(c + ": deleted"))

			// re-add entry before the deletion is delegated
			update = api.Update{
				KVPair: model.KVPair{
					Key:   key,
					Value: hep,
				},
				UpdateType: api.UpdateTypeKVNew,
			}
			ec.OnUpdate(update)
			ed, ok = ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue(), c)
			Expect(ed.Key()).To(Equal(key))

			// Verify that the deletion is cancelled.
			fakeClock.Step(testDeletionDelay * 2)
			_, ok = ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue(), c)
			Expect(ec.DumpEndpoints()).To(ContainSubstring(ipAddr.String() + ": " + c))
			Expect(ec.DumpEndpoints()).To(dumpIPsRegexp)
		},
		Entry("Host Endpoint IPv4", hostEpWithNameKey, &hostEpWithName, hostEpWithName.ExpectedIPv4Addrs[0].IP),
		Entry("Host Endpoint IPv6", hostEpWithNameKey, &hostEpWithName, hostEpWithName.ExpectedIPv6Addrs[0].IP),
	)

	It("should keep the IP mapping of a new endpoint that reuses the IP of an endpoint pending deletion", func() {
		var addrB [16]byte
		copy(addrB[:], remoteWlEp1.IPv4Nets[0].IP.To16())

		By("adding an endpoint and then deleting it")
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: remoteWlEpKey1, Value: &remoteWlEp1},
			UpdateType: api.UpdateTypeKVNew,
		})
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: remoteWlEpKey1},
			UpdateType: api.UpdateTypeKVDeleted,
		})

		By("adding a different endpoint with the same IP before the deletion delay expires")
		newKey := model.WorkloadEndpointKey{Hostname: remoteHostname, OrchestratorID: "orch", WorkloadID: "wl2", EndpointID: "ep1"}
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: newKey, Value: &remoteWlEp1},
			UpdateType: api.UpdateTypeKVNew,
		})
		ed, ok := ec.GetEndpoint(addrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(newKey))

		By("checking the IP still maps to the new endpoint after the old endpoint is removed")
		fakeClock.Step(testDeletionDelay * 2)
		Expect(ec.GetEndpointKeys()).To(ConsistOf(newKey))
		ed, ok = ec.GetEndpoint(addrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(newKey))
	})

	It("should keep the IP mapping of a new endpoint when the endpoint pending deletion comes back with a different IP", func() {
		var reusedAddrB, movedAddrB [16]byte
		copy(reusedAddrB[:], remoteWlEp1.IPv4Nets[0].IP.To16())
		movedEp := remoteWlEp1
		movedEp.IPv4Nets = []cnet.IPNet{mustParseNet("10.0.0.6/32")}
		copy(movedAddrB[:], movedEp.IPv4Nets[0].IP.To16())

		By("adding an endpoint and then deleting it")
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: remoteWlEpKey1, Value: &remoteWlEp1},
			UpdateType: api.UpdateTypeKVNew,
		})
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: remoteWlEpKey1},
			UpdateType: api.UpdateTypeKVDeleted,
		})

		By("adding a different endpoint with the same IP before the deletion delay expires")
		newKey := model.WorkloadEndpointKey{Hostname: remoteHostname, OrchestratorID: "orch", WorkloadID: "wl2", EndpointID: "ep1"}
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: newKey, Value: &remoteWlEp1},
			UpdateType: api.UpdateTypeKVNew,
		})

		By("re-adding the deleted endpoint with a different IP before the deletion delay expires")
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: remoteWlEpKey1, Value: &movedEp},
			UpdateType: api.UpdateTypeKVUpdated,
		})

		By("checking each IP maps to the endpoint that now holds it")
		ed, ok := ec.GetEndpoint(reusedAddrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(newKey))
		ed, ok = ec.GetEndpoint(movedAddrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(remoteWlEpKey1))

		By("checking neither endpoint is removed once the deletion delay has passed")
		fakeClock.Step(testDeletionDelay * 2)
		Expect(ec.GetEndpointKeys()).To(ConsistOf(newKey, remoteWlEpKey1))
		ed, ok = ec.GetEndpoint(reusedAddrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(newKey))
	})

	It("should keep the IP mapping of the other endpoint when one of two endpoints sharing an IP is removed", func() {
		var addrB [16]byte
		copy(addrB[:], remoteWlEp1.IPv4Nets[0].IP.To16())

		By("adding two endpoints with the same IP")
		otherKey := model.WorkloadEndpointKey{Hostname: remoteHostname, OrchestratorID: "orch", WorkloadID: "wl2", EndpointID: "ep1"}
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: remoteWlEpKey1, Value: &remoteWlEp1},
			UpdateType: api.UpdateTypeKVNew,
		})
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: otherKey, Value: &remoteWlEp1},
			UpdateType: api.UpdateTypeKVNew,
		})
		ed, ok := ec.GetEndpoint(addrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(otherKey))

		By("deleting the endpoint the IP resolves to and letting the deletion delay pass")
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: otherKey},
			UpdateType: api.UpdateTypeKVDeleted,
		})
		fakeClock.Step(testDeletionDelay * 2)

		By("checking the IP now maps to the remaining endpoint")
		Expect(ec.GetEndpointKeys()).To(ConsistOf(remoteWlEpKey1))
		ed, ok = ec.GetEndpoint(addrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(remoteWlEpKey1))
	})

	It("should keep returning the last observed endpoint when an earlier endpoint sharing its IP is removed", func() {
		var addrB [16]byte
		copy(addrB[:], remoteWlEp1.IPv4Nets[0].IP.To16())

		By("adding three endpoints with the same IP")
		keys := []model.WorkloadEndpointKey{
			remoteWlEpKey1,
			{Hostname: remoteHostname, OrchestratorID: "orch", WorkloadID: "wl2", EndpointID: "ep1"},
			{Hostname: remoteHostname, OrchestratorID: "orch", WorkloadID: "wl3", EndpointID: "ep1"},
		}
		for _, k := range keys {
			ec.OnUpdate(api.Update{
				KVPair:     model.KVPair{Key: k, Value: &remoteWlEp1},
				UpdateType: api.UpdateTypeKVNew,
			})
		}

		By("deleting the first endpoint and letting the deletion delay pass")
		ec.OnUpdate(api.Update{
			KVPair:     model.KVPair{Key: keys[0]},
			UpdateType: api.UpdateTypeKVDeleted,
		})
		fakeClock.Step(testDeletionDelay * 2)

		By("checking the IP still resolves to the last endpoint added")
		Expect(ec.GetEndpointKeys()).To(ConsistOf(keys[1], keys[2]))
		ed, ok := ec.GetEndpoint(addrB)
		Expect(ok).To(BeTrue())
		Expect(ed.Key()).To(Equal(keys[2]))
	})

	DescribeTable("should not let a deletion timer that fired before it was stopped remove the re-added endpoint",
		func(deleteAgain bool) {
			clk := &heldTimerClock{FakeClock: fakeClock}
			ec = NewEndpointLookupsCache(WithDeletionDelay(testDeletionDelay), WithClock(clk))
			var addrB [16]byte
			copy(addrB[:], remoteWlEp1.IPv4Nets[0].IP.To16())
			add := api.Update{
				KVPair:     model.KVPair{Key: remoteWlEpKey1, Value: &remoteWlEp1},
				UpdateType: api.UpdateTypeKVNew,
			}
			del := api.Update{
				KVPair:     model.KVPair{Key: remoteWlEpKey1},
				UpdateType: api.UpdateTypeKVDeleted,
			}

			By("adding an endpoint and then deleting it")
			ec.OnUpdate(add)
			ec.OnUpdate(del)
			Expect(clk.callbacks).To(HaveLen(1))
			firstCallback := clk.callbacks[0]

			By("re-adding the endpoint after its deletion timer has fired")
			ec.OnUpdate(add)
			if deleteAgain {
				ec.OnUpdate(del)
				Expect(clk.callbacks).To(HaveLen(2))
			}

			By("running the first timer's callback, which was waiting for the lock")
			firstCallback()

			By("checking the endpoint is still there")
			Expect(ec.GetEndpointKeys()).To(ConsistOf(remoteWlEpKey1))
			ed, ok := ec.GetEndpoint(addrB)
			Expect(ok).To(BeTrue())
			Expect(ed.Key()).To(Equal(remoteWlEpKey1))
			Expect(ec.IsEndpointDeleted(ed)).To(Equal(deleteAgain))

			if deleteAgain {
				By("running the second timer's callback")
				clk.callbacks[1]()
				Expect(ec.GetEndpointKeys()).To(BeEmpty())
				_, ok = ec.GetEndpoint(addrB)
				Expect(ok).To(BeFalse())
			}
		},
		Entry("re-added", false),
		Entry("re-added and deleted again", true),
	)

	It("should process local endpoints correctly with no staged policies and one tier per ingress and egress", func() {
		By("adding a host endpoint with ingress policies in tier1 and egress policies in tier default")
		p1k := model.PolicyKey{Name: "tier1.pol1", Kind: v3.KindGlobalNetworkPolicy}
		p1 := &model.Policy{
			Tier:         "tier1",
			Order:        &float1_0,
			Types:        []string{"ingress"},
			InboundRules: []model.Rule{{Action: "next-tier"}, {Action: "allow"}, {Action: "deny"}},
		}
		p1id := PolicyID{Name: "tier1.pol1", Kind: v3.KindGlobalNetworkPolicy}
		p1Metadata := ExtractPolicyMetadata(p1)

		p2k := model.PolicyKey{Name: "pol2", Namespace: "ns1", Kind: v3.KindNetworkPolicy}
		p2 := &model.Policy{
			Tier:      "default",
			Namespace: "ns1",
			Order:     &float1_0,
			Types:     []string{"egress"},
		}
		p2id := PolicyID{Name: "pol2", Namespace: "ns1", Kind: v3.KindNetworkPolicy}
		p2Metadata := ExtractPolicyMetadata(p2)

		p3k := model.PolicyKey{Name: "pol3", Namespace: "ns1", Kind: v3.KindNetworkPolicy}
		p3 := &model.Policy{
			Tier:      "default",
			Namespace: "ns1",
			Order:     &float2_0,
			Types:     []string{"egress"},
		}
		p3id := PolicyID{Name: "pol3", Namespace: "ns1", Kind: v3.KindNetworkPolicy}
		p3Metadata := ExtractPolicyMetadata(p3)

		t1 := NewTierInfo("tier1")
		t1.Order = &float1_0
		t1.Valid = true
		t1.OrderedPolicies = []PolKV{{Key: p1k, Value: &p1Metadata}}

		td := NewTierInfo("default")
		td.Order = &float2_0
		td.Valid = true
		td.OrderedPolicies = []PolKV{{Key: p2k, Value: &p2Metadata}, {Key: p3k, Value: &p3Metadata}}

		ts := newTierInfoSlice()
		ts = append(ts, *t1, *td)

		var ed EndpointData = ec.CreateLocalEndpointData(hostEpWithNameKey, &hostEpWithName, ts)

		By("checking endpoint data")
		Expect(ed.Key()).To(Equal(hostEpWithNameKey))
		Expect(ed.IsLocal()).To(BeTrue())
		Expect(ed.IsHostEndpoint()).To(BeTrue())
		Expect(ed.GenerateName()).To(Equal(""))
		Expect(ed.Labels()).To(Equal(hostEpWithName.Labels))
		Expect(ed.IsHostEndpoint()).To(BeTrue())

		By("checking compiled ingress data")
		Expect(ed.IngressMatchData()).ToNot(BeNil())
		Expect(ed.IngressMatchData().PolicyMatches).To(HaveLen(1))
		Expect(ed.IngressMatchData().PolicyMatches).To(HaveKey(p1id))
		Expect(ed.IngressMatchData().PolicyMatches[p1id]).To(Equal(0))
		Expect(ed.IngressMatchData().ProfileMatchIndex).To(Equal(1))
		Expect(ed.IngressMatchData().TierData).To(HaveLen(1))
		Expect(ed.IngressMatchData().TierData).To(HaveKey("tier1"))
		Expect(ed.IngressMatchData().TierData["tier1"]).ToNot(BeNil())
		Expect(ed.IngressMatchData().TierData["tier1"].TierDefaultActionRuleID).To(Equal(
			NewRuleID(v3.KindGlobalNetworkPolicy, "tier1", "tier1.pol1", "", RuleIndexTierDefaultAction, rules.RuleDirIngress, rules.RuleActionDeny)))
		Expect(ed.IngressMatchData().TierData["tier1"].EndOfTierMatchIndex).To(Equal(0))

		By("checking compiled egress data")
		Expect(ed.EgressMatchData()).ToNot(BeNil())
		Expect(ed.EgressMatchData().PolicyMatches).To(HaveLen(2))
		Expect(ed.EgressMatchData().PolicyMatches).To(HaveKey(p2id))
		Expect(ed.EgressMatchData().PolicyMatches[p2id]).To(Equal(0))
		Expect(ed.EgressMatchData().PolicyMatches).To(HaveKey(p3id))
		Expect(ed.EgressMatchData().PolicyMatches[p3id]).To(Equal(0))
		Expect(ed.EgressMatchData().ProfileMatchIndex).To(Equal(1))
		Expect(ed.EgressMatchData().TierData).To(HaveLen(1))
		Expect(ed.EgressMatchData().TierData).To(HaveKey("default"))
		Expect(ed.EgressMatchData().TierData["default"]).ToNot(BeNil())
		Expect(ed.EgressMatchData().TierData["default"].TierDefaultActionRuleID).To(Equal(
			NewRuleID(v3.KindNetworkPolicy, "default", "pol3", "ns1", RuleIndexTierDefaultAction, rules.RuleDirEgress, rules.RuleActionDeny)))
		Expect(ed.EgressMatchData().TierData["default"].EndOfTierMatchIndex).To(Equal(0))
	})

	DescribeTable(
		"should process local endpoints correctly with staged policies and multiple tiers",
		func(ingress bool) {
			var dir string
			if ingress {
				dir = "ingress"
			} else {
				dir = "egress"
			}

			By("adding a workloadendpoint with mixed staged/non-staged policies in tier1")
			sp1k := model.PolicyKey{Name: "pol1", Kind: v3.KindStagedGlobalNetworkPolicy}
			sp1 := &model.Policy{
				Tier:  "tier1",
				Order: &float1_0,
				Types: []string{dir},
			}
			sp1id := PolicyID{Name: "pol1", Kind: v3.KindStagedGlobalNetworkPolicy}
			sp1Metadata := ExtractPolicyMetadata(sp1)

			p1k := model.PolicyKey{Name: "pol1", Kind: v3.KindGlobalNetworkPolicy}
			p1 := &model.Policy{
				Tier:  "tier1",
				Order: &float1_0,
				Types: []string{dir},
			}
			p1id := PolicyID{Name: "pol1", Kind: v3.KindGlobalNetworkPolicy}
			p1Metadata := ExtractPolicyMetadata(p1)

			sp2k := model.PolicyKey{Name: "pol2", Namespace: "ns1", Kind: v3.KindStagedNetworkPolicy}
			sp2 := &model.Policy{
				Tier:      "tier1",
				Namespace: "ns1",
				Order:     &float2_0,
				Types:     []string{dir},
			}
			sp2id := PolicyID{Name: "pol2", Namespace: "ns1", Kind: v3.KindStagedNetworkPolicy}
			sp2Metadata := ExtractPolicyMetadata(sp2)

			p2k := model.PolicyKey{Name: "pol2", Namespace: "ns1", Kind: v3.KindNetworkPolicy}
			p2 := &model.Policy{
				Tier:      "tier1",
				Namespace: "ns1",
				Order:     &float2_0,
				Types:     []string{dir},
			}
			p2id := PolicyID{Name: "pol2", Namespace: "ns1", Kind: v3.KindNetworkPolicy}
			p2Metadata := ExtractPolicyMetadata(p2)

			t1 := NewTierInfo("tier1")
			t1.Order = &float1_0
			t1.Valid = true
			t1.OrderedPolicies = []PolKV{
				{Key: sp1k, Value: &sp1Metadata},
				{Key: p1k, Value: &p1Metadata},
				{Key: sp2k, Value: &sp2Metadata},
				{Key: p2k, Value: &p2Metadata},
			}

			By("and adding staged policies in tier default")
			sp3k := model.PolicyKey{Name: "knp.default.pol3", Namespace: "ns2", Kind: v3.KindStagedKubernetesNetworkPolicy}
			sp3 := &model.Policy{
				Tier:  "default",
				Order: &float1_0,
				Types: []string{dir},
			}
			sp3id := PolicyID{Name: "knp.default.pol3", Namespace: "ns2", Kind: v3.KindStagedKubernetesNetworkPolicy}
			sp3Metadata := ExtractPolicyMetadata(sp3)

			sp4k := model.PolicyKey{Name: "pol4", Kind: v3.KindStagedGlobalNetworkPolicy}
			sp4 := &model.Policy{
				Tier:  "default",
				Order: &float2_0,
				Types: []string{dir},
			}
			sp4id := PolicyID{Name: "pol4", Kind: v3.KindStagedGlobalNetworkPolicy}
			sp4Metadata := ExtractPolicyMetadata(sp4)

			td := NewTierInfo("default")
			td.Valid = true
			td.OrderedPolicies = []PolKV{
				{Key: sp3k, Value: &sp3Metadata},
				{Key: sp4k, Value: &sp4Metadata},
			}

			By("Creating the endpoint data")
			ts := newTierInfoSlice()
			ts = append(ts, *t1, *td)

			var ed EndpointData = ec.CreateLocalEndpointData(localWlEpKey1, &localWlEp1, ts)

			By("checking endpoint data")
			Expect(ed.Key()).To(Equal(localWlEpKey1))
			Expect(ed.IsLocal()).To(BeTrue())
			Expect(ed.GenerateName()).To(Equal(localWlEp1.GenerateName))
			Expect(ed.Labels()).To(Equal(localWlEp1.Labels))
			Expect(ed.IsHostEndpoint()).To(BeFalse())

			By("checking compiled data size for both tiers")
			var data, other *MatchData
			var ruleDir rules.RuleDir
			if ingress {
				data = ed.IngressMatchData()
				other = ed.EgressMatchData()
				ruleDir = rules.RuleDirIngress
			} else {
				data = ed.EgressMatchData()
				other = ed.IngressMatchData()
				ruleDir = rules.RuleDirEgress
			}

			Expect(data).ToNot(BeNil())
			Expect(data.PolicyMatches).To(HaveLen(6))
			Expect(other.PolicyMatches).To(HaveLen(0))
			Expect(data.TierData).To(HaveLen(2))
			Expect(other.TierData).To(HaveLen(0))
			Expect(data.TierData["tier1"]).ToNot(BeNil())
			Expect(data.TierData["default"]).ToNot(BeNil())

			By("checking compiled match data for tier1")
			// Staged policy increments the next index.
			Expect(data.PolicyMatches).To(HaveKey(sp1id))
			Expect(data.PolicyMatches[sp1id]).To(Equal(0))

			// Enforced policy leaves next index unchanged.
			Expect(data.PolicyMatches).To(HaveKey(p1id))
			Expect(data.PolicyMatches[p1id]).To(Equal(1))

			// Staged policy increments the next index.
			Expect(data.PolicyMatches).To(HaveKey(sp2id))
			Expect(data.PolicyMatches[sp2id]).To(Equal(1))

			// Enforced policy leaves next index unchanged.
			Expect(data.PolicyMatches).To(HaveKey(p2id))
			Expect(data.PolicyMatches[p2id]).To(Equal(2))

			// Tier contains enforced policy, so has a real implicit drop rule ID.
			Expect(data.TierData["tier1"].EndOfTierMatchIndex).To(Equal(2))
			Expect(data.TierData["tier1"].TierDefaultActionRuleID).To(Equal(
				NewRuleID(v3.KindNetworkPolicy, "tier1", "pol2", "ns1", RuleIndexTierDefaultAction, ruleDir, rules.RuleActionDeny)))

			By("checking compiled match data for default tier")
			// Staged policy increments the next index.
			Expect(data.PolicyMatches).To(HaveKey(sp3id))
			Expect(data.PolicyMatches[sp3id]).To(Equal(3))

			// Staged policy increments the next index.
			Expect(data.PolicyMatches).To(HaveKey(sp4id))
			Expect(data.PolicyMatches[sp4id]).To(Equal(4))

			// Tier contains only staged policy so does not contain an implicit drop rule ID.
			Expect(data.TierData["default"].EndOfTierMatchIndex).To(Equal(5))
			Expect(data.TierData["default"].TierDefaultActionRuleID).To(BeNil())

			By("checking profile match index")
			Expect(data.ProfileMatchIndex).To(Equal(6))
			Expect(other.ProfileMatchIndex).To(Equal(0))
		},
		Entry("ingress", true),
		Entry("egress", false),
	)
})

// heldTimerClock hands out timers that never run their callbacks; the test runs
// them itself. That lets it run a callback after its timer was stopped, as
// happens when a timer fires just before Stop() and its callback then waits
// for epMutex.
type heldTimerClock struct {
	*clocktesting.FakeClock
	callbacks []func()
}

func (c *heldTimerClock) AfterFunc(d time.Duration, f func()) clock.Timer {
	c.callbacks = append(c.callbacks, f)
	return c.FakeClock.AfterFunc(d, func() {})
}

var _ = Describe("EndpointLookupsCache tests: concurrency", func() {
	It("should keep IP mappings intact for readers while endpoints churn", func() {
		// One writer, real deletion timers and concurrent readers, as in Felix.
		// The UTs run with the race detector, so a reader that uses an IP's list
		// outside epMutex fails here. The timers are real because a fake clock
		// runs callbacks under its own lock, which deadlocks against epMutex
		// when it is stepped from another goroutine.
		ec := NewEndpointLookupsCache(WithDeletionDelay(time.Millisecond))

		ips := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
		addrs := make([][16]byte, len(ips))
		for i, ip := range ips {
			copy(addrs[i][:], net.ParseIP(ip).To16())
		}
		keys := make([]model.WorkloadEndpointKey, 4)
		for i := range keys {
			keys[i] = model.WorkloadEndpointKey{Hostname: remoteHostname, OrchestratorID: "orch", WorkloadID: fmt.Sprintf("wl%d", i), EndpointID: "ep1"}
		}

		var nilLookups atomic.Int64
		stop := make(chan struct{})
		var readers sync.WaitGroup
		for range 4 {
			readers.Add(1)
			go func() {
				defer readers.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					for _, addr := range addrs {
						ed, ok := ec.GetEndpoint(addr)
						if !ok {
							continue
						}
						if ed == nil {
							nilLookups.Add(1)
							continue
						}
						_ = ed.Key()
						_ = ed.Labels()
						_ = ec.IsEndpointDeleted(ed)
					}
					_ = ec.GetEndpointKeys()
					_ = ec.GetAllEndpointData()
					_ = ec.DumpEndpoints()
				}
			}()
		}

		By("adding, changing and deleting endpoints that share a few IPs")
		rng := rand.New(rand.NewPCG(1, 2))
		for range 2000 {
			key := keys[rng.IntN(len(keys))]
			if rng.IntN(3) == 0 {
				ec.OnUpdate(api.Update{KVPair: model.KVPair{Key: key}, UpdateType: api.UpdateTypeKVDeleted})
				continue
			}
			wep := &model.WorkloadEndpoint{}
			for _, ip := range ips {
				if rng.IntN(2) == 0 {
					wep.IPv4Nets = append(wep.IPv4Nets, mustParseNet(ip+"/32"))
				}
			}
			ec.OnUpdate(api.Update{KVPair: model.KVPair{Key: key, Value: wep}, UpdateType: api.UpdateTypeKVUpdated})
		}
		close(stop)
		readers.Wait()
		Expect(nilLookups.Load()).To(BeZero(), "a lookup returned a nil endpoint")

		By("deleting every endpoint and checking nothing is left once the timers fire")
		for _, key := range keys {
			ec.OnUpdate(api.Update{KVPair: model.KVPair{Key: key}, UpdateType: api.UpdateTypeKVDeleted})
		}
		Eventually(ec.GetEndpointKeys, "5s", "10ms").Should(BeEmpty())
		for _, addr := range addrs {
			_, ok := ec.GetEndpoint(addr)
			Expect(ok).To(BeFalse())
		}
	})
})

var _ = Describe("EndpointLookupCache tests: Node lookup", func() {
	var elc *EndpointLookupsCache
	var updates []api.Update
	// localIP, _ := IPStringToArray("127.0.0.1")
	nodeIPStr := "100.0.0.0/26"
	nodeIP, _ := IPStringToArray(nodeIPStr)
	nodeIP2Str := "100.0.0.2/26"
	nodeIP2, _ := IPStringToArray(nodeIP2Str)
	nodeIP3Str := "100.0.0.3/26"
	nodeIP3, _ := IPStringToArray(nodeIP3Str)
	nodeIP4Str := "100.0.0.4/26"
	nodeIP4, _ := IPStringToArray(nodeIP4Str)

	BeforeEach(func() {
		elc = NewEndpointLookupsCache()

		By("adding a node and a service")
		updates = []api.Update{{
			KVPair: model.KVPair{
				Key: model.ResourceKey{Kind: internalapi.KindNode, Name: "node1"},
				Value: &internalapi.Node{
					Spec: internalapi.NodeSpec{
						BGP: &internalapi.NodeBGPSpec{
							IPv4Address: nodeIPStr,
						},
					},
				},
			},
			UpdateType: api.UpdateTypeKVNew,
		}}

		for _, u := range updates {
			elc.OnResourceUpdate(u)
		}
	})

	It("Should handle each type of lookup", func() {
		By("checking node IP attributable to one node")
		node, ok := elc.GetNode(nodeIP)
		Expect(ok).To(BeTrue())
		Expect(node).To(Equal("node1"))
	})

	It("Should handle deletion of config", func() {
		By("deleting all resources")
		for _, u := range updates {
			elc.OnResourceUpdate(api.Update{
				KVPair:     model.KVPair{Key: u.Key},
				UpdateType: api.UpdateTypeKVDeleted,
			})
		}

		By("checking nodes return no results")
		_, ok := elc.GetNode(nodeIP)
		Expect(ok).To(BeFalse())
	})

	Describe("It should handle reconfiguring the node resources", func() {
		BeforeEach(func() {
			By("updating the node and adding a new node")
			updates = []api.Update{{
				KVPair: model.KVPair{
					Key: model.ResourceKey{Kind: internalapi.KindNode, Name: "node1"},
					Value: &internalapi.Node{
						Spec: internalapi.NodeSpec{
							BGP: &internalapi.NodeBGPSpec{
								IPv4Address: nodeIPStr,
							},
							IPv4VXLANTunnelAddr: nodeIPStr,
						},
					},
				},
				UpdateType: api.UpdateTypeKVUpdated,
			}, {
				// 2nd node has duplicate main IP and also has other interface IPs assigned
				KVPair: model.KVPair{
					Key: model.ResourceKey{Kind: internalapi.KindNode, Name: "node2"},
					Value: &internalapi.Node{
						Spec: internalapi.NodeSpec{
							BGP: &internalapi.NodeBGPSpec{
								IPv4Address:        nodeIPStr,
								IPv4IPIPTunnelAddr: nodeIP2Str,
							},
							IPv4VXLANTunnelAddr: nodeIP3Str,
							Wireguard: &internalapi.NodeWireguardSpec{
								InterfaceIPv4Address: nodeIP4Str,
							},
						},
					},
				},
				UpdateType: api.UpdateTypeKVNew,
			}}

			for _, u := range updates {
				elc.OnResourceUpdate(u)
			}
		})

		It("should handle multiple assigned IPs to different nodes", func() {
			By("checking nodes return no results for duplicate IP")
			_, ok := elc.GetNode(nodeIP)
			Expect(ok).To(BeFalse())
		})

		It("should handle unique IPs on new node", func() {
			By("checking nodes returns results for unique IP")
			node, ok := elc.GetNode(nodeIP2)
			Expect(ok).To(BeTrue())
			Expect(node).To(Equal("node2"))

			node, ok = elc.GetNode(nodeIP3)
			Expect(ok).To(BeTrue())
			Expect(node).To(Equal("node2"))

			node, ok = elc.GetNode(nodeIP4)
			Expect(ok).To(BeTrue())
			Expect(node).To(Equal("node2"))
		})

		It("should handle reconfiguring node 2 so that node 1 IP is unique again", func() {
			By("Reconfiguring node 2")
			elc.OnResourceUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.ResourceKey{Kind: internalapi.KindNode, Name: "node2"},
					Value: &internalapi.Node{
						Spec: internalapi.NodeSpec{
							BGP: &internalapi.NodeBGPSpec{
								IPv4Address:        nodeIP2Str,
								IPv4IPIPTunnelAddr: nodeIP2Str,
							},
							IPv4VXLANTunnelAddr: nodeIP3Str,
							Wireguard: &internalapi.NodeWireguardSpec{
								InterfaceIPv4Address: nodeIP4Str,
							},
						},
					},
				},
				UpdateType: api.UpdateTypeKVUpdated,
			})

			By("checking nodes returns results for node 1 unique IP")
			node, ok := elc.GetNode(nodeIP)
			Expect(ok).To(BeTrue())
			Expect(node).To(Equal("node1"))
		})

		It("should handle reconfiguring node 1 so that node 2 IPs are all unique", func() {
			By("Reconfiguring node 1 to remove the main IP")
			elc.OnResourceUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.ResourceKey{Kind: internalapi.KindNode, Name: "node1"},
					Value: &internalapi.Node{
						Spec: internalapi.NodeSpec{
							BGP: &internalapi.NodeBGPSpec{
								IPv4IPIPTunnelAddr: nodeIPStr,
							},
						},
					},
				},
				UpdateType: api.UpdateTypeKVUpdated,
			})

			By("checking node1 and node 2 still share an IP")
			_, ok := elc.GetNode(nodeIP)
			Expect(ok).To(BeFalse())

			By("Reconfiguring node 1 to remove the remaining IP")
			elc.OnResourceUpdate(api.Update{
				KVPair: model.KVPair{
					Key: model.ResourceKey{Kind: internalapi.KindNode, Name: "node1"},
					Value: &internalapi.Node{
						Spec: internalapi.NodeSpec{},
					},
				},
				UpdateType: api.UpdateTypeKVUpdated,
			})

			By("checking node 2 has unique IPs")
			node, ok := elc.GetNode(nodeIP)
			Expect(ok).To(BeTrue())
			Expect(node).To(Equal("node2"))
		})
	})
})

func TestIsEndpointDeleted(t *testing.T) {
	// Create a cache with a short deletion delay for testing
	fakeClock := clocktesting.NewFakeClock(time.Now())
	cache := NewEndpointLookupsCache(WithDeletionDelay(50*time.Millisecond), WithClock(fakeClock))

	// Create a test endpoint key
	key := model.WorkloadEndpointKey{
		Hostname:       "test-node",
		OrchestratorID: "cni",
		WorkloadID:     "test-workload",
		EndpointID:     "eth0",
	}

	// Create endpoint data using the same pattern as existing tests
	ip := net.ParseIP("10.0.0.1")
	cidr := net.IPNet{
		IP:   ip,
		Mask: net.CIDRMask(32, 32),
	}

	endpoint := &model.WorkloadEndpoint{
		State:      "active",
		Name:       "test-endpoint",
		ProfileIDs: []string{"test-profile"},
		IPv4Nets:   []cnet.IPNet{{IPNet: cidr}},
	}

	// Add the endpoint to the cache using the correct API pattern
	ed := cache.CreateLocalEndpointData(key, endpoint, newTierInfoSlice())
	cache.OnUpdate(api.Update{
		UpdateType: api.UpdateTypeKVNew,
		KVPair: model.KVPair{
			Key:   key,
			Value: endpoint,
		},
	})

	// Check if the endpoint is deleted (should be false)
	if cache.IsEndpointDeleted(ed) {
		t.Error("Expected endpoint to not be deleted before deletion")
	}

	// Remove the endpoint (this should mark it for deletion)
	cache.OnUpdate(api.Update{
		UpdateType: api.UpdateTypeKVDeleted,
		KVPair: model.KVPair{
			Key:   key,
			Value: nil,
		},
	})

	// Check if the endpoint is now marked as deleted (should be true)
	if !cache.IsEndpointDeleted(ed) {
		t.Error("Expected endpoint to be marked as deleted after deletion")
	}

	// Wait for the deletion delay to pass
	fakeClock.Step(100 * time.Millisecond)

	// Check if the endpoint is still marked as deleted (should be false as it's been cleaned up)
	if cache.IsEndpointDeleted(ed) {
		t.Error("Expected endpoint to not be marked as deleted after cleanup")
	}
}

func newTierInfoSlice() []TierInfo {
	return nil
}
