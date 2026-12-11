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
	fc := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "projectcalico.org/v3",
		"kind":       "FelixConfiguration",
		"metadata":   map[string]any{"name": "default"},
		"spec":       spec,
	}}
	err := Validate(fc)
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
