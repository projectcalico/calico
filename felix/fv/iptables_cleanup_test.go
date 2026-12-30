// Copyright (c) 2019-2026 Tigera, Inc. All rights reserved.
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
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/fv/infrastructure"
	"github.com/projectcalico/calico/libcalico-go/lib/apiconfig"
)

var _ = infrastructure.DatastoreDescribe("_BPF-SAFE_ iptables cleanup tests", []apiconfig.DatastoreType{apiconfig.Kubernetes}, func(getInfra infrastructure.InfraFactory) {
	var (
		infra   infrastructure.DatastoreInfra
		tc      infrastructure.TopologyContainers
		options infrastructure.TopologyOptions
	)

	BeforeEach(func() {
		infra = getInfra()
		options = infrastructure.DefaultTopologyOptions()
		// Make sure Felix re-scans the dataplane frequently. Only one of these applies, depending
		// on the mode Felix is in.
		options.ExtraEnvVars["FELIX_IptablesRefreshInterval"] = "1"
		options.ExtraEnvVars["FELIX_NftablesRefreshInterval"] = "1"
		tc, _ = infrastructure.StartSingleNodeTopology(options, infra)
	})

	// kube-proxy in iptables mode; on an nftables node its rules go through iptables-nft.
	Describe("with a range of rules in iptables", func() {
		iptablesRestore, iptablesSave := "iptables-restore", "iptables-save"
		if NFTMode() {
			iptablesRestore, iptablesSave = "iptables-nft-restore", "iptables-nft-save"
		}

		BeforeEach(func() {
			err := tc.Felixes[0].CopyFileIntoContainer("iptables-dump.txt", "/iptables-dump.txt")
			Expect(err).ToNot(HaveOccurred(), "Failed to copy iptables dump into felix container")
			Eventually(func() error {
				// Can fail if felix is trying to do a concurrent update.  Just keep trying...
				return tc.Felixes[0].ExecMayFail(iptablesRestore, "/iptables-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())
		})

		const kubeChainsThatShouldBeCleanedUp = `KUBE-(SERVICES|EXTERNAL-SERVICES|NODEPORTS|FORWARD|SVC|SEP|FW|XLB)`
		const kubeChainsThatShouldNeverBeCleanedUp = `KUBE-(MARK-MASQ|MARK-DROP|KUBE-FIREWALL)`
		const caliChainsThatShouldBeCleanedUp = `cali-old-chain`

		dumpIptables := func() string {
			out, err := tc.Felixes[0].ExecOutput(iptablesSave)
			Expect(err).NotTo(HaveOccurred())
			return out
		}

		if os.Getenv("FELIX_FV_ENABLE_BPF") == "true" {
			It("_BPF_ should clean up kube-proxy's rules", func() {
				Eventually(dumpIptables, "10s").ShouldNot(MatchRegexp(kubeChainsThatShouldBeCleanedUp))
				Consistently(dumpIptables, "2s").Should(MatchRegexp(kubeChainsThatShouldNeverBeCleanedUp))
			})
		} else {
			It("should leave kube-proxy rules alone", func() {
				Consistently(dumpIptables, "5s").Should(MatchRegexp(kubeChainsThatShouldBeCleanedUp))
			})
		}
		It("should clean up our rules", func() {
			Eventually(dumpIptables, "10s").ShouldNot(MatchRegexp(caliChainsThatShouldBeCleanedUp))
		})
	})

	// kube-proxy in nftables mode. Not in iptables mode, where NFTablesMode=Auto would switch backend on seeing it.
	Describe("with kube-proxy's nftables table", func() {
		BeforeEach(func() {
			if !NFTMode() {
				Skip("kube-proxy runs in nftables mode only on an nftables node")
			}
			err := tc.Felixes[0].CopyFileIntoContainer("kube-proxy-nft-dump.txt", "/kube-proxy-nft-dump.txt")
			Expect(err).ToNot(HaveOccurred(), "Failed to copy nftables dump into felix container")
			Eventually(func() error {
				return tc.Felixes[0].ExecMayFail("nft", "-f", "/kube-proxy-nft-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())
		})

		const kubeProxyTable = "table ip kube-proxy"

		listTables := func() string {
			out, err := tc.Felixes[0].ExecOutput("nft", "list", "tables")
			Expect(err).NotTo(HaveOccurred())
			return out
		}

		if os.Getenv("FELIX_FV_ENABLE_BPF") == "true" {
			It("_BPF_ should delete kube-proxy's table", func() {
				Eventually(listTables, "10s").ShouldNot(ContainSubstring(kubeProxyTable))
			})
		} else {
			It("should leave kube-proxy's table alone", func() {
				Consistently(listTables, "5s").Should(ContainSubstring(kubeProxyTable))
			})
		}
	})

	Describe("switching from iptables -> nftables", func() {
		BeforeEach(func() {
			if !NFTMode() {
				Skip("This test is only relevant in nftables mode")
			}

			// Install some iptables rules that we expect to be cleaned up. Name the binaries
			// explicitly: a previous Felix in iptables mode wrote via iptables-nft, and that's
			// the dataplane the cleanup covers.
			err := tc.Felixes[0].CopyFileIntoContainer("cali-iptables-dump.txt", "/iptables-dump.txt")
			Expect(err).ToNot(HaveOccurred(), "Failed to copy iptables dump into felix container")
			Eventually(func() error {
				// Can fail if felix is trying to do a concurrent update.  Just keep trying...
				return tc.Felixes[0].ExecMayFail("iptables-nft-restore", "/iptables-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())

			// Restart so the rules are already there when Felix starts, as they would be after a
			// mode switch.
			tc.Felixes[0].Restart()
		})

		It("should clean up iptables rules when running in nftables mode", func() {
			iptablesSave := func() string {
				out, err := tc.Felixes[0].ExecOutput("iptables-nft-save")
				Expect(err).NotTo(HaveOccurred())
				return out
			}

			// There should be no cali chains left in iptables after Felix has run.
			Eventually(iptablesSave, "10s").ShouldNot(ContainSubstring("cali-"))

			// Cleanup never terminates, so rules that turn up while Felix is running go too.
			Eventually(func() error {
				return tc.Felixes[0].ExecMayFail("iptables-nft-restore", "/iptables-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())
			Eventually(iptablesSave, "10s").ShouldNot(ContainSubstring("cali-"))
		})
	})

	// The nftables and legacy copies of the shared tables are separate dataplanes, and only the
	// legacy copies go through the CleanupOnly iptables tables.
	Describe("switching from legacy iptables -> nftables", func() {
		BeforeEach(func() {
			if !NFTMode() {
				Skip("This test is only relevant in nftables mode")
			}

			err := tc.Felixes[0].CopyFileIntoContainer("cali-iptables-dump.txt", "/iptables-dump.txt")
			Expect(err).ToNot(HaveOccurred(), "Failed to copy iptables dump into felix container")
			Eventually(func() error {
				return tc.Felixes[0].ExecMayFail("iptables-legacy-restore", "/iptables-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())

			tc.Felixes[0].Restart()
		})

		It("should clean up legacy iptables rules when running in nftables mode", func() {
			legacySave := func() string {
				out, err := tc.Felixes[0].ExecOutput("iptables-legacy-save")
				Expect(err).NotTo(HaveOccurred())
				return out
			}

			Eventually(legacySave, "20s").ShouldNot(ContainSubstring("cali-"))

			// Cleanup never terminates, so rules that turn up while Felix is running go too.
			Eventually(func() error {
				return tc.Felixes[0].ExecMayFail("iptables-legacy-restore", "/iptables-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())
			Eventually(legacySave, "20s").ShouldNot(ContainSubstring("cali-"))
		})
	})

	Describe("switching from nftables -> iptables", func() {
		BeforeEach(func() {
			if NFTMode() {
				Skip("This test is only relevant in iptables mode")
			}

			// Install some iptables rules that we expect to be cleaned up.
			err := tc.Felixes[0].CopyFileIntoContainer("cali-nftables-dump.txt", "/nftables-dump.txt")
			Expect(err).ToNot(HaveOccurred(), "Failed to copy iptables dump into felix container")
			Eventually(func() error {
				return tc.Felixes[0].ExecMayFail("nft", "-f", "/nftables-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())

			// See the iptables -> nftables case: the table is there before Felix starts.
			tc.Felixes[0].Restart()
		})

		It("should clean up nftables rules when running in iptables mode", func() {
			listTables := func() string {
				out, err := tc.Felixes[0].ExecOutput("nft", "list", "tables")
				Expect(err).NotTo(HaveOccurred())
				return out
			}

			// The stale "table ip calico" should be cleaned up. The "table arp calico-arp"
			// is legitimately created by Felix for ARP suppression regardless of dataplane mode.
			Eventually(listTables, "5s").ShouldNot(ContainSubstring("table ip calico"))

			// Cleanup never terminates, so a table that turns up while Felix is running goes too.
			Eventually(func() error {
				return tc.Felixes[0].ExecMayFail("nft", "-f", "/nftables-dump.txt")
			}, "5s", "100ms").ShouldNot(HaveOccurred())
			Eventually(listTables, "10s").ShouldNot(ContainSubstring("table ip calico"))
		})
	})
})
