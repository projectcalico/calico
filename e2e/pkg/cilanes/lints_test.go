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

package cilanes

import (
	"testing"

	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/e2e/pkg/testconfig"
)

func TestCheckLanesRejectsABareLabelOutsideTheReservedSet(t *testing.T) {
	RegisterTestingT(t)

	// RunsOnWindows is one of the old labels the namespaces replace.
	inputs := passingInputs(t)
	inputs.Specs = append(inputs.Specs, calicoSpec("[sig-calico] windows spec", "RunsOnWindows"))
	inputs.Audits[fixtureSet] = Audit{Runs: []string{bgpSpec, "[sig-calico] windows spec"}}

	problems := checkProblems(inputs)
	Expect(problems).To(HaveLen(1))
	Expect(problems[0].Check).To(Equal(ruleBareLabel))
	Expect(problems[0].Detail).To(HavePrefix(`e2e/pkg/tests/bgp/peers.go: label "RunsOnWindows" is not in the reserved set`))
}

func TestCheckLanesAcceptsReservedAndNamespacedLabels(t *testing.T) {
	RegisterTestingT(t)

	// Every reserved label, one from each namespace, and the upgrade phase
	// labels, which carry a namespace of their own.
	labels := append([]string{"Requires:BGP", "Covers:BGPPeer", "Team:CORE", testconfig.UpgradeFromLabel("master")}, reservedBareLabels...)
	inputs := passingInputs(t)
	inputs.Specs = append(inputs.Specs, calicoSpec("[sig-calico] labelled spec", labels...))
	inputs.Audits[fixtureSet] = Audit{Runs: []string{bgpSpec, "[sig-calico] labelled spec"}}

	Expect(checkProblems(inputs)).To(BeEmpty())
}

func TestCheckLanesLeavesUpstreamLabelsAlone(t *testing.T) {
	RegisterTestingT(t)

	// Kubernetes labels its own specs however it likes, and we can't edit them.
	inputs := passingInputs(t)
	inputs.Specs[1].Labels = []string{"NodeConformance", "LinuxOnly"}

	Expect(checkProblems(inputs)).To(BeEmpty())
}
