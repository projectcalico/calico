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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/felix/environment"
	"github.com/projectcalico/calico/felix/ipsets"
)

var _ = Describe("Legacy ipsets cleanup", func() {
	var realModuleLoaded func() bool

	BeforeEach(func() {
		realModuleLoaded = environment.IPSetModuleLoaded
	})

	AfterEach(func() {
		environment.IPSetModuleLoaded = realModuleLoaded
	})

	It("sweeps the kernel IP sets when the ip_set module is loaded", func() {
		environment.IPSetModuleLoaded = func() bool { return true }
		Expect(legacyIPSetsCleanup(ipsets.NewIPVersionConfig(ipsets.IPFamilyV4, "cali", nil, nil), nil)).To(HaveLen(1))
	})

	// Every resync would fail to list the sets and, after its retries, panic Felix.
	It("builds nothing when the ip_set module isn't loaded", func() {
		environment.IPSetModuleLoaded = func() bool { return false }
		Expect(legacyIPSetsCleanup(ipsets.NewIPVersionConfig(ipsets.IPFamilyV4, "cali", nil, nil), nil)).To(BeEmpty())
	})
})
