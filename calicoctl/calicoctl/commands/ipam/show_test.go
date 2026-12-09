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
	"io"
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/utils/ptr"

	libipam "github.com/projectcalico/calico/libcalico-go/lib/ipam"
)

// showConfigurationOutput runs ShowConfiguration against config and returns what it printed.
func showConfigurationOutput(config *libipam.IPAMConfig) string {
	old := os.Stdout
	r, w, err := os.Pipe()
	Expect(err).NotTo(HaveOccurred())
	os.Stdout = w
	showErr := ShowConfiguration(context.Background(), &recordingIPAM{config: config})
	Expect(w.Close()).To(Succeed())
	os.Stdout = old
	var buf bytes.Buffer
	_, err = io.Copy(&buf, r)
	Expect(err).NotTo(HaveOccurred())
	Expect(showErr).NotTo(HaveOccurred())
	return buf.String()
}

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
