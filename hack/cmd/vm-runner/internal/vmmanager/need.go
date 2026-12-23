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

package vmmanager

import (
	"slices"
	"strings"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
)

// Need is what a job requires of a VM.  Jobs with equal needs share their
// creates, back-offs and VMs.
type Need struct {
	OnDemand bool
	// Types, in order of preference, restricts the VM; empty takes any type
	// the profile allows.
	Types []string
}

// Key identifies the need; types keep their order, since it is a preference.
func (n Need) Key() string {
	model := "spot:"
	if n.OnDemand {
		model = "od:"
	}
	return model + strings.Join(n.Types, ",")
}

// plain is the need of a job with no special requirement.
func (n Need) plain() bool {
	return !n.OnDemand && len(n.Types) == 0
}

func (n Need) SatisfiedBy(vm cloud.VM) bool {
	if n.OnDemand && vm.Model != cloud.Standard {
		return false
	}
	return len(n.Types) == 0 || slices.Contains(n.Types, vm.Type)
}

// IdleVM is a VM ready for a job, with the need its create was for.
type IdleVM struct {
	VM      cloud.VM
	MadeFor Need
}
