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
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// ruleBareLabel names the lint that keeps spec labels inside the vocabulary.
const ruleBareLabel = "bare label"

// reservedBareLabels is the closed set of labels a Calico spec may carry
// without a namespace. They are Ginkgo and framework semantics, plus the sigs
// that suites select on. Everything else is Requires:, Covers: or Team:.
var reservedBareLabels = []string{
	"Serial",
	"Slow",
	"Disruptive",
	"Conformance",
	"sig-calico",
	"sig-calico-enterprise",
	"sig-network",
}

// labelNamespaceSeparator splits a namespaced label such as Requires:BGP. A
// label without it is bare.
const labelNamespaceSeparator = ":"

// checkBareLabels checks that no Calico spec carries a bare label outside the
// reserved set. A new label belongs in a namespace, where the loader and the
// dashboards know how to read it, so a bare one is a vocabulary nobody agreed.
func checkBareLabels(specs []DefinedSpec, found problemSet) {
	for _, s := range specs {
		// Upstream specs carry whatever labels Kubernetes gives them.
		if !s.Calico() {
			continue
		}
		for _, l := range s.Labels {
			// A namespaced label is not bare, and a reserved one is allowed.
			if strings.Contains(l, labelNamespaceSeparator) || slices.Contains(reservedBareLabels, l) {
				continue
			}
			found.add(ruleBareLabel, fmt.Sprintf("%s: label %q is not in the reserved set (%s); use a Requires:, Covers: or Team: label", sourceFile(s.File), l, strings.Join(reservedBareLabels, ", ")), "")
		}
	}
}

// sourceFile trims an absolute spec source path to the part from e2e/ on, so a
// problem reads the same in a container and on a laptop.
func sourceFile(abs string) string {
	slashed := filepath.ToSlash(abs)
	if i := strings.Index(slashed, "/e2e/"); i >= 0 {
		return slashed[i+1:]
	}
	return slashed
}
