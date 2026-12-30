// Copyright (c) 2026 Tigera, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package v3

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestCRDValidation_FelixConfiguration_VXLANSrcPortRatchet checks that a bad
// source-port pair stored before the rules existed doesn't block updates to
// other fields, but can't be changed to another bad pair.  The rest of the
// FelixConfiguration CRD rules are tested against a real apiserver in
// test/validation, which can't store the bad pair to start from.
func TestCRDValidation_FelixConfiguration_VXLANSrcPortRatchet(t *testing.T) {
	badPair := map[string]any{"vxlanSrcPortMin": int64(1000), "vxlanSrcPortMax": int64(1000)}
	for _, tc := range []struct {
		name       string
		newSpec    map[string]any
		expectErrs bool
	}{
		{name: "unrelated field changed", newSpec: map[string]any{"vxlanSrcPortMin": int64(1000), "vxlanSrcPortMax": int64(1000), "logSeverityScreen": "Debug"}},
		{name: "pair fixed", newSpec: map[string]any{"vxlanSrcPortMin": int64(1000), "vxlanSrcPortMax": int64(2000)}},
		{name: "pair removed", newSpec: map[string]any{}},
		{name: "pair changed to another bad pair", newSpec: map[string]any{"vxlanSrcPortMin": int64(2000), "vxlanSrcPortMax": int64(1000)}, expectErrs: true},
		{name: "max removed", newSpec: map[string]any{"vxlanSrcPortMin": int64(1000)}, expectErrs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs := defaultAndValidateCRD(context.Background(), felixConfigUnstructured(tc.newSpec), felixConfigUnstructured(badPair))
			if tc.expectErrs != (len(errs) > 0) {
				t.Errorf("expectErrs=%v, got: %v", tc.expectErrs, errs)
			}
		})
	}
}

func felixConfigUnstructured(spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "projectcalico.org/v3",
		"kind":       "FelixConfiguration",
		"metadata":   map[string]any{"name": "default"},
		"spec":       spec,
	}}
}
