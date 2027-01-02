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
	"io"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"sigs.k8s.io/knftables"

	"github.com/projectcalico/calico/felix/iptables/cmdshim"
)

type fakeNftCmd struct {
	output []byte
	err    error
}

func (c *fakeNftCmd) SetStdin(io.Reader)      {}
func (c *fakeNftCmd) SetStdout(io.Writer)     {}
func (c *fakeNftCmd) SetStderr(io.Writer)     {}
func (c *fakeNftCmd) Run() error              { return c.err }
func (c *fakeNftCmd) Start() error            { return c.err }
func (c *fakeNftCmd) Kill() error             { return nil }
func (c *fakeNftCmd) Wait() error             { return c.err }
func (c *fakeNftCmd) Output() ([]byte, error) { return c.output, c.err }
func (c *fakeNftCmd) StdoutPipe() (io.ReadCloser, error) {
	return nil, nil
}
func (c *fakeNftCmd) String() string { return "fake-nft" }

func fakeNftCmdFactory(cmd *fakeNftCmd, gotName *string, gotArgs *[]string) cmdshim.CmdFactory {
	return func(name string, arg ...string) cmdshim.CmdIface {
		*gotName = name
		*gotArgs = append([]string(nil), arg...)
		return cmd
	}
}

var _ = Describe("nft CLI flowtable devices", func() {
	It("parses a single device string from nft JSON output", func() {
		devices, err := parseFlowtableDevices([]byte(
			`{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"flowtable": {"family": "ip", "name": "calico", "table": "calico", "dev": "ens3"}}]}`,
		))
		Expect(err).NotTo(HaveOccurred())
		Expect(devices).To(Equal([]string{"ens3"}))
	})

	It("parses and sorts multiple devices from nft JSON output", func() {
		devices, err := parseFlowtableDevices([]byte(
			`{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"flowtable": {"family": "ip", "name": "calico", "table": "calico", "dev": ["vxlan.calico", "ens3"]}}]}`,
		))
		Expect(err).NotTo(HaveOccurred())
		Expect(devices).To(Equal([]string{"ens3", "vxlan.calico"}))
	})

	It("handles a flowtable with no devices", func() {
		devices, err := parseFlowtableDevices([]byte(
			`{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"flowtable": {"family": "ip", "name": "calico", "table": "calico"}}]}`,
		))
		Expect(err).NotTo(HaveOccurred())
		Expect(devices).To(BeEmpty())
	})

	It("lists flowtable devices with the expected nft command", func() {
		var name string
		var args []string
		client := &nftCLIFlowtableDevices{
			newCmd: fakeNftCmdFactory(&fakeNftCmd{output: []byte(
				`{"nftables": [{"flowtable": {"dev": ["ens3", "ens4"]}}]}`,
			)}, &name, &args),
			family:        knftables.IPv4Family,
			tableName:     "calico",
			flowtableName: "calico",
		}

		devices, err := client.ListFlowtableDevices()
		Expect(err).NotTo(HaveOccurred())
		Expect(name).To(Equal("nft"))
		Expect(args).To(Equal([]string{"-j", "list", "flowtable", "ip", "calico", "calico"}))
		Expect(devices).To(Equal([]string{"ens3", "ens4"}))
	})

	It("deletes stale devices with the expected nft command", func() {
		var name string
		var args []string
		client := &nftCLIFlowtableDevices{
			newCmd:        fakeNftCmdFactory(&fakeNftCmd{}, &name, &args),
			family:        knftables.IPv4Family,
			tableName:     "calico",
			flowtableName: "calico",
		}

		Expect(client.DeleteFlowtableDevices([]string{"ens3", "ens4"})).To(Succeed())
		Expect(name).To(Equal("nft"))
		Expect(args).To(Equal([]string{"delete flowtable ip calico calico { devices = { ens3, ens4 }; }"}))
	})
})
