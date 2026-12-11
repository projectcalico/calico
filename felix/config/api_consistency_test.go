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

package config_test

import (
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	calicoapi "github.com/projectcalico/api"
	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	apiextensionsv1 "k8s.io/apiextensions-api/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/projectcalico/calico/felix/config"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/syncersv1/updateprocessors"
	v3validator "github.com/projectcalico/calico/libcalico-go/lib/validator/v3"
)

// knownAPIFelixMismatches lists FelixConfiguration fields for which the API
// accepts a value that Felix rejects or changes.  Fix the field and remove it
// from here; the test fails if an entry goes stale.
var knownAPIFelixMismatches = map[string]string{
	// Felix stops on every node.
	"IptablesMarkMask":         "API allows masks with fewer than 2 bits set",
	"NftablesMarkMask":         "API allows masks with fewer than 2 bits set",
	"DataplaneDriver":          "API allows any string; Felix needs an executable on PATH",
	"InterfacePrefix":          "API allows any string; Felix needs a list of interface names",
	"MetadataAddr":             "API allows any string; Felix needs a hostname or IPv4 address",
	"WireguardInterfaceName":   `API allows "none" for a non-zero param`,
	"WireguardInterfaceNameV6": `API allows "none" for a non-zero param`,

	// Felix uses the default.
	"BPFCTLBLogFilter": `API allows any string; Felix only "all"`,
	"InterfaceExclude": "API allows any string; Felix needs interface names or /regexps/",
	"HealthHost":       "API allows any string; Felix needs a host address",
	"DebugHost":        "API allows any string; Felix needs a host address",
}

// fieldsNotPassedToFelix lists FelixConfiguration fields that never reach
// Felix's config, so no candidate for them can be compared.
var fieldsNotPassedToFelix = map[string]string{
	"NodeSelector": "selects the nodes a FelixConfiguration applies to",
}

// extraCandidates supplies values for string fields whose format none of the
// generic string candidates match.
var extraCandidates = map[string][]any{
	"featureDetectOverride": {"SNATFullyRandom=true,MASQFullyRandom=false,RestoreSupportsLock=", "a-b_c=true"},
	"featureGates":          {"BPFConnectTimeLoadBalancingWorkaround=enabled,XyZ=false", "a=b"},
	"logActionRateLimit":    {"1/second", "10/minute", "9999/hour", "5/day"},
}

// TestAPIValuesAcceptedByFelix checks that Felix can parse the values the API
// accepts for FelixConfiguration's integer, duration and string fields.  A
// value that the API accepts but Felix rejects is silently replaced by the
// default or, for die-on-fail params, stops Felix on every node.  (Felix may
// still clamp a value, such as a very short refresh interval, to a safe
// range.)  Bool, list, map and struct fields get no candidates, so they aren't
// checked.
//
// The candidate values for each field include the bounds that both the CRD
// and Felix declare, so a new field, or a range that changes on only one
// side, is covered without updating this test.  The test fails if none of a
// field's candidates reaches Felix, so that a field can't silently go
// unchecked.
func TestAPIValuesAcceptedByFelix(t *testing.T) {
	v3validator.SetCRDValidationEnabled(true)
	defer v3validator.SetCRDValidationEnabled(false)

	specSchema := felixConfigSpecSchema(t)
	params := config.Params()

	mismatches := map[string][]string{}
	specType := reflect.TypeFor[apiv3.FelixConfigurationSpec]()
	for i := range specType.NumField() {
		field := specType.Field(i)
		jsonName, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		prop := specSchema.Properties[jsonName]

		candidates := append(candidateValues(field.Type, prop, felixParamFor(params, field)), extraCandidates[jsonName]...)
		compared := 0
		for _, candidate := range candidates {
			fc := apiv3.NewFelixConfiguration()
			fc.Name = "default"
			// Skip candidates that don't fit the field's Go type.
			if !setField(&fc.Spec, i, candidate) {
				continue
			}
			// Skip candidates the API rejects; only accepted values matter.
			if v3validator.Validate(fc) != nil {
				continue
			}
			// Skip values that the syncer omits, such as an empty string, so
			// Felix never sees them.
			key := felixParamName(field)
			raw, ok := updateprocessors.ExtractFelixConfigFields(fc)[key]
			if !ok {
				continue
			}
			compared++
			if problem := felixProblem(params[strings.ToLower(key)], raw); problem != "" {
				mismatches[field.Name] = append(mismatches[field.Name],
					fmt.Sprintf("%s=%q: %s", key, raw, problem))
			}
		}

		_, notPassed := fieldsNotPassedToFelix[field.Name]
		switch {
		case len(candidates) > 0 && compared == 0 && !notPassed:
			t.Errorf("No candidate value for %s reached Felix; add some that the API accepts to extraCandidates", field.Name)
		case compared > 0 && notPassed:
			t.Errorf("%s is listed in fieldsNotPassedToFelix but reaches Felix; remove it", field.Name)
		}
	}

	for name, problems := range mismatches {
		if _, ok := knownAPIFelixMismatches[name]; ok {
			continue
		}
		t.Errorf("API accepts values for %s that Felix doesn't:\n  %s", name, strings.Join(problems, "\n  "))
	}
	for name := range knownAPIFelixMismatches {
		if _, ok := mismatches[name]; !ok {
			t.Errorf("%s is listed in knownAPIFelixMismatches but no longer mismatches; remove it", name)
		}
	}
}

func felixConfigSpecSchema(t *testing.T) apiextensionsv1.JSONSchemaProps {
	crds, err := calicoapi.AllCRDs()
	if err != nil {
		t.Fatal(err)
	}
	for _, crd := range crds {
		if crd.Spec.Names.Kind == "FelixConfiguration" {
			return crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["spec"]
		}
	}
	t.Fatal("FelixConfiguration CRD not found")
	return apiextensionsv1.JSONSchemaProps{}
}

func felixParamFor(params map[string]config.Param, field reflect.StructField) config.Param {
	return params[strings.ToLower(felixParamName(field))]
}

func felixParamName(field reflect.StructField) string {
	if name := field.Tag.Get("confignamev1"); name != "" {
		return name
	}
	return field.Name
}

// felixProblem returns why Felix wouldn't use raw as given, or "".
func felixProblem(param config.Param, raw string) string {
	if param == nil {
		return "not a Felix parameter"
	}
	md := param.GetMetadata()
	if md.Local {
		// Felix ignores datastore values for these, by design.
		return ""
	}
	if strings.EqualFold(raw, "none") {
		if md.NonZero {
			return "Felix rejects \"none\" for a non-zero param and stops"
		}
		return ""
	}
	if _, err := param.Parse(raw); err != nil {
		if md.DieOnParseFailure {
			return fmt.Sprintf("Felix rejects it and stops (%v)", err)
		}
		return fmt.Sprintf("Felix rejects it and uses the default (%v)", err)
	}
	return ""
}

// candidateValues returns values to try for a field: generic edge cases plus
// both sides' declared bounds.  The values are of the field's element type,
// or time.Duration for durations.
func candidateValues(t reflect.Type, prop apiextensionsv1.JSONSchemaProps, param config.Param) []any {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == reflect.TypeFor[metav1.Duration]():
		return []any{
			-time.Second, time.Duration(0), time.Nanosecond, time.Millisecond, time.Second,
			90 * time.Second, time.Hour, time.Hour + time.Second, 24 * time.Hour, 100000 * time.Hour,
		}
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Uint64:
		bounds := []int64{0, 1 << 31, 1 << 32, 1 << 40}
		if prop.Minimum != nil {
			bounds = append(bounds, int64(*prop.Minimum))
		}
		if prop.Maximum != nil {
			bounds = append(bounds, int64(*prop.Maximum))
		}
		if p, ok := param.(*config.IntParam); ok {
			for _, r := range p.Ranges {
				bounds = append(bounds, int64(r.Min), int64(r.Max))
			}
		}
		var values []any
		for _, b := range bounds {
			for _, v := range []int64{b - 1, b, b + 1} {
				if v > math.MinInt64+1 && v < math.MaxInt64-1 {
					values = append(values, v)
				}
			}
		}
		return values
	case t.Kind() == reflect.String:
		var words []string
		for _, e := range prop.Enum {
			if s, err := strconv.Unquote(string(e.Raw)); err == nil {
				words = append(words, s)
			}
		}
		if m := enumPatternRegexp.FindStringSubmatch(prop.Pattern); m != nil {
			words = append(words, strings.Split(m[1], "|")...)
		}
		values := []any{"none", "garbage", "Garbage!", "eth0", "a,b", "1.2.3.4", "fd00::1"}
		for _, w := range words {
			values = append(values, w, strings.ToLower(w), strings.ToUpper(w))
		}
		return values
	}
	return nil
}

// enumPatternRegexp matches the CRD's enum-like patterns, such as
// ^(?i)(Drop|Reject|Disabled)?$.
var enumPatternRegexp = regexp.MustCompile(`^\^(?:\(\?i\))?\(([\w|]+)\)\??\$$`)

// setField sets field i of spec to value, if value fits the field's type.
func setField(spec *apiv3.FelixConfigurationSpec, i int, value any) bool {
	f := reflect.ValueOf(spec).Elem().Field(i)
	t := f.Type()
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	v := reflect.New(t).Elem()
	switch value := value.(type) {
	case time.Duration:
		v.Set(reflect.ValueOf(metav1.Duration{Duration: value}))
	case int64:
		switch {
		case v.CanInt() && !v.OverflowInt(value):
			v.SetInt(value)
		case v.CanUint() && value >= 0 && !v.OverflowUint(uint64(value)):
			v.SetUint(uint64(value))
		default:
			return false
		}
	case string:
		v.SetString(value)
	}
	if f.Kind() == reflect.Pointer {
		p := reflect.New(t)
		p.Elem().Set(v)
		f.Set(p)
	} else {
		f.Set(v)
	}
	return true
}
