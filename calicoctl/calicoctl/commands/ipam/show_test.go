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

package ipam

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	libipam "github.com/projectcalico/calico/libcalico-go/lib/ipam"
)

// printedBy runs show, which must succeed, and returns what it printed.
func printedBy(show func() error) string {
	old := os.Stdout
	r, w, err := os.Pipe()
	Expect(err).NotTo(HaveOccurred())
	os.Stdout = w
	showErr := show()
	Expect(w.Close()).To(Succeed())
	os.Stdout = old
	var buf bytes.Buffer
	_, err = io.Copy(&buf, r)
	Expect(err).NotTo(HaveOccurred())
	Expect(showErr).NotTo(HaveOccurred())
	return buf.String()
}

// showConfigurationOutput runs ShowConfiguration against config and returns what it printed.
func showConfigurationOutput(config *libipam.IPAMConfig) string {
	return printedBy(func() error {
		return ShowConfiguration(context.Background(), &recordingIPAM{config: config})
	})
}

var _ = Describe("ShowIP", func() {
	// coolingCluster is a cluster where every address is in cooldown and pod-a still uses 192.168.0.2.
	coolingCluster := func() *clientWithIPAM {
		return &clientWithIPAM{
			mockV3Client: &mockV3Client{
				nodes: &mockNodes{nodes: &internalapi.NodeList{}},
				workloadEndpoints: &mockWorkloadEndpoints{weps: &internalapi.WorkloadEndpointList{
					Items: []internalapi.WorkloadEndpoint{checkWEP("pod-a", "192.168.0.2")},
				}},
			},
			ipam: &recordingIPAM{attrErr: cerrors.ErrorIPInCooldown{IP: "192.168.0.2"}},
		}
	}

	It("names what still uses an address in cooldown", func() {
		out := printedBy(func() error { return ShowIP(context.Background(), coolingCluster(), "192.168.0.2") })
		Expect(out).To(ContainSubstring("IP 192.168.0.2 is in cooldown\n"))
		Expect(out).To(ContainSubstring("Still in use by: Workload(default/pod-a)\n"))
	})

	It("says nothing uses an address in cooldown that no endpoint holds", func() {
		out := printedBy(func() error { return ShowIP(context.Background(), coolingCluster(), "192.168.0.3") })
		Expect(out).To(ContainSubstring("IP 192.168.0.3 is in cooldown\n"))
		Expect(out).To(ContainSubstring("No workload endpoint or node is using it\n"))
	})

	It("still fails on any other lookup error", func() {
		c := coolingCluster()
		c.ipam.attrErr = errors.New("datastore unreachable")
		Expect(ShowIP(context.Background(), c, "192.168.0.2")).To(MatchError("datastore unreachable"))
	})
})

var _ = Describe("ShowConfiguration", func() {
	It("prints a set pointer field's value", func() {
		out := showConfigurationOutput(&libipam.IPAMConfig{
			KubeVirtVMAddressPersistence: ptr.To(libipam.VMAddressPersistenceEnabled),
		})
		Expect(out).To(MatchRegexp(`KubeVirtVMAddressPersistence\s*\|\s*Enabled\s*\|`))
		Expect(out).NotTo(ContainSubstring("0x"))
	})

	It("prints <unset> for a nil pointer field", func() {
		out := showConfigurationOutput(&libipam.IPAMConfig{})
		Expect(out).To(MatchRegexp(`KubeVirtVMAddressPersistence\s*\|\s*<unset>\s*\|`))
	})
})
