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
	"reflect"
	"strings"
	"testing"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// notADuration is how CEL reports a string that duration() can't parse.
const notADuration = "type conversion error from 'string' to 'google.protobuf.Duration'"

// TestCRDValidation_FelixConfiguration_Durations feeds raw strings to the
// duration fields. A typed object can't carry a string that metav1.Duration
// fails to decode, and a stored object like that breaks every client that
// lists FelixConfigurations.
func TestCRDValidation_FelixConfiguration_Durations(t *testing.T) {
	for _, tc := range []struct {
		field, value string
		errSubstr    string
	}{
		{field: "routeRefreshInterval", value: "90s"},
		{field: "routeRefreshInterval", value: "1m30s"},
		{field: "routeRefreshInterval", value: "1.5s"},
		{field: "routeRefreshInterval", value: "250ms"},
		{field: "routeRefreshInterval", value: "0s"},
		{field: "routeRefreshInterval", value: "-1s", errSubstr: "must be a non-negative duration"},
		{field: "routeRefreshInterval", value: "5", errSubstr: notADuration},
		{field: "routeRefreshInterval", value: `1\x5s`, errSubstr: notADuration},
		{field: "routeRefreshInterval", value: "", errSubstr: notADuration},
		{field: "nftablesRefreshInterval", value: "5", errSubstr: notADuration},

		{field: "netlinkTimeout", value: "10s"},
		{field: "netlinkTimeout", value: "0s", errSubstr: "must be a positive duration"},
		{field: "usageReportingInterval", value: "0s", errSubstr: "must be a positive duration"},
		{field: "flowLogsFlushInterval", value: "0s", errSubstr: "must be a positive duration"},
		{field: "endpointReportingDelay", value: "0s", errSubstr: "must be a positive duration"},

		{field: "bpfKubeProxyMinSyncPeriod", value: "0s"},
		{field: "bpfKubeProxyMinSyncPeriod", value: "1h"},
		{field: "bpfKubeProxyMinSyncPeriod", value: "61m", errSubstr: "must be a duration between 0s and 1h"},
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			checkFelixConfigSpecValidation(t, map[string]any{tc.field: tc.value}, tc.errSubstr)
		})
	}

	t.Run("healthTimeoutOverrides", func(t *testing.T) {
		checkFelixConfigSpecValidation(t, map[string]any{
			"healthTimeoutOverrides": []any{map[string]any{"name": "CalculationGraph", "timeout": "-1s"}},
		}, "must be a non-negative duration")
	})
}

// TestCRDValidation_FelixConfiguration_AllDurationsValidated makes sure a new
// duration field can't be added without a rule that rejects an undecodable
// value.
func TestCRDValidation_FelixConfiguration_AllDurationsValidated(t *testing.T) {
	durationType := reflect.TypeFor[*metav1.Duration]()
	specType := reflect.TypeFor[apiv3.FelixConfigurationSpec]()
	for i := range specType.NumField() {
		f := specType.Field(i)
		if f.Type != durationType {
			continue
		}
		jsonName, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		t.Run(jsonName, func(t *testing.T) {
			checkFelixConfigSpecValidation(t, map[string]any{jsonName: "5"}, notADuration)
		})
	}
}

func checkFelixConfigSpecValidation(t *testing.T, spec map[string]any, errSubstr string) {
	t.Helper()
	err := Validate(felixConfigUnstructured(spec))
	if errSubstr == "" {
		if err != nil {
			t.Errorf("expected no error, got: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), errSubstr) {
		t.Errorf("expected error containing %q, got: %v", errSubstr, err)
	}
}

func TestCRDValidation_FelixConfiguration_Integers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		spec      map[string]any
		errSubstr string
	}{
		{name: "metadataPort max", spec: map[string]any{"metadataPort": int64(65535)}},
		{name: "metadataPort too big", spec: map[string]any{"metadataPort": int64(70000)}, errSubstr: "less than or equal to 65535"},
		{name: "healthPort negative", spec: map[string]any{"healthPort": int64(-1)}, errSubstr: "greater than or equal to 0"},
		{name: "vxlanPort zero", spec: map[string]any{"vxlanPort": int64(0)}, errSubstr: "greater than or equal to 1"},
		{name: "vxlanVNI max", spec: map[string]any{"vxlanVNI": int64(16777215)}},
		{name: "vxlanVNI too big", spec: map[string]any{"vxlanVNI": int64(16777216)}, errSubstr: "less than or equal to 16777215"},
		{name: "deviceRouteProtocol too big", spec: map[string]any{"deviceRouteProtocol": int64(256)}, errSubstr: "less than or equal to 255"},
		{name: "maxIpsetSize zero", spec: map[string]any{"maxIpsetSize": int64(0)}, errSubstr: "greater than or equal to 1"},
		{name: "bpfMapSizeRoute too big", spec: map[string]any{"bpfMapSizeRoute": int64(1) << 32}, errSubstr: "less than or equal to 4294967295"},
		{name: "bpfExportBufferSizeMB zero", spec: map[string]any{"bpfExportBufferSizeMB": int64(0)}, errSubstr: "greater than or equal to 1"},

		{name: "vxlanMTU auto", spec: map[string]any{"vxlanMTU": int64(0)}},
		{name: "vxlanMTU 68", spec: map[string]any{"vxlanMTU": int64(68)}},
		{name: "vxlanMTU too small", spec: map[string]any{"vxlanMTU": int64(67)}, errSubstr: "must be 0 (auto-detect) or at least 68"},
		{name: "wireguardMTUV6 too small", spec: map[string]any{"wireguardMTUV6": int64(1279)}, errSubstr: "must be 0 (auto-detect) or at least 1280"},

		{name: "vxlanSrcPort range", spec: map[string]any{"vxlanSrcPortMin": int64(1000), "vxlanSrcPortMax": int64(2000)}},
		{name: "vxlanSrcPort both zero", spec: map[string]any{"vxlanSrcPortMin": int64(0), "vxlanSrcPortMax": int64(0)}},
		{name: "vxlanSrcPortMin only", spec: map[string]any{"vxlanSrcPortMin": int64(1000)}, errSubstr: "must both be set or both be unset"},
		{name: "vxlanSrcPortMax only", spec: map[string]any{"vxlanSrcPortMax": int64(1000)}, errSubstr: "must both be set or both be unset"},
		{name: "vxlanSrcPort inverted", spec: map[string]any{"vxlanSrcPortMin": int64(2000), "vxlanSrcPortMax": int64(1000)}, errSubstr: "must be less than vxlanSrcPortMax"},
		{name: "vxlanSrcPort equal", spec: map[string]any{"vxlanSrcPortMin": int64(1000), "vxlanSrcPortMax": int64(1000)}, errSubstr: "must be less than vxlanSrcPortMax"},

		{name: "iptablesMarkMask default", spec: map[string]any{"iptablesMarkMask": int64(0xffff0000)}},
		{name: "iptablesMarkMask 4 bits", spec: map[string]any{"iptablesMarkMask": int64(0x80000007)}},
		{name: "iptablesMarkMask 3 bits", spec: map[string]any{"iptablesMarkMask": int64(0x7)}, errSubstr: "must have at least 4 bits set"},
		{name: "nftablesMarkMask zero", spec: map[string]any{"nftablesMarkMask": int64(0)}, errSubstr: "must have at least 4 bits set"},

		{name: "serviceLoopPrevention lower case", spec: map[string]any{"serviceLoopPrevention": "drop"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkFelixConfigSpecValidation(t, tc.spec, tc.errSubstr)
		})
	}
}

// TestCRDValidation_FelixConfiguration_VXLANSrcPortRatchet checks that a bad
// source-port pair stored before the rules existed doesn't block updates to
// other fields, but can't be changed to another bad pair.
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
