// Copyright (c) 2026 Tigera, Inc. All rights reserved.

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

package utils_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/operator/pkg/controller/utils"
)

var _ = Describe("DesiredPolicySyncPathPrefix", func() {
	It("preserves a customer override whether or not it is needed", func() {
		Expect(utils.DesiredPolicySyncPathPrefix("/var/run/customer", false)).To(Equal("/var/run/customer"))
		Expect(utils.DesiredPolicySyncPathPrefix("/var/run/customer", true)).To(Equal("/var/run/customer"))
	})

	It("returns the operator default when a feature needs it", func() {
		Expect(utils.DesiredPolicySyncPathPrefix("", true)).To(Equal("/var/run/nodeagent"))
	})

	It("leaves the field empty when nothing is set and nothing needs it", func() {
		Expect(utils.DesiredPolicySyncPathPrefix("", false)).To(Equal(""))
	})

	It("preserves the operator default even when nothing needs it", func() {
		// egressgateway and Gateway API set the same default and never clear
		// it, so the applicationlayer/istio path must not clear a value it
		// may not own.
		Expect(utils.DesiredPolicySyncPathPrefix("/var/run/nodeagent", false)).To(Equal("/var/run/nodeagent"))
	})
})
