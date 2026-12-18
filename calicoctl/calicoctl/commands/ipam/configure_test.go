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
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/utils/ptr"
)

// Both cases fail before ConfigureIPAM connects to a datastore, so they need no client.
var _ = Describe("ConfigureIPAM", func() {
	It("rejects a negative cooldown as out of range", func() {
		err := ConfigureIPAM(context.Background(), "", "", "", "", ptr.To(-5))
		Expect(err).To(MatchError(ContainSubstring("invalid value for --ip-cooldown-seconds: -5")))
	})

	It("asks for an option when no cooldown or other option is given", func() {
		err := ConfigureIPAM(context.Background(), "", "", "", "", nil)
		Expect(err).To(MatchError("at least one configuration option must be specified"))
	})
})
