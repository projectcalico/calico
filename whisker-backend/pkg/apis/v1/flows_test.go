// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.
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

package v1_test

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/google/go-cmp/cmp"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/goldmane/proto"
	"github.com/projectcalico/calico/lib/httpmachinery/pkg/codec"
	"github.com/projectcalico/calico/lib/std/ptr"
	v1 "github.com/projectcalico/calico/whisker-backend/pkg/apis/v1"
)

//go:embed testfiles/flow_filters_exact.json
var allFiltersSetToExactJson string

//go:embed testfiles/flow_filters_fuzzy.json
var allFiltersSetToFuzzyJson string

func TestListFlows(t *testing.T) {
	sc := setupTest(t)

	tt := []struct {
		description string
		request     *http.Request
		expected    *v1.ListFlowsParams
	}{
		{
			description: "Decoder parses sortBy query param with allowed value",
			request:     mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{"sortBy": {"DestName", "SourceName"}}),
			expected:    &v1.ListFlowsParams{SortBy: v1.SortBys{v1.SortBy(proto.SortBy_DestName), v1.SortBy(proto.SortBy_SourceName)}},
		},
		{
			description: "Decoder parses sortBy query param with allowed value",
			request: mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{
				"page":     {"1"},
				"pageSize": {"1"},
			}),
			expected: &v1.ListFlowsParams{Pagination: v1.Pagination{PageSize: 1, Page: 1}},
		},
		{
			description: "Decoder parses sortBy query param with allowed value",
			request: mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{
				"filters": {allFiltersSetToExactJson}}),
			expected: &v1.ListFlowsParams{Filters: v1.Filters{
				SourceNames:      v1.FilterMatches[string]{v1.NewFilterMatch("src-name", v1.MatchTypeExact)},
				SourceNamespaces: v1.FilterMatches[string]{v1.NewFilterMatch("src-namespace", v1.MatchTypeExact)},
				DestNames:        v1.FilterMatches[string]{v1.NewFilterMatch("dest-name", v1.MatchTypeExact)},
				DestNamespaces:   v1.FilterMatches[string]{v1.NewFilterMatch("dest-namespace", v1.MatchTypeExact)},
				DestPorts:        v1.FilterMatches[int64]{v1.NewFilterMatch(int64(8080), v1.MatchTypeExact)},
				Protocols:        v1.FilterMatches[string]{v1.NewFilterMatch("tcp", v1.MatchTypeExact)},
				Actions:          v1.Actions{v1.ActionDeny, v1.ActionPass},
				Policies: []v1.PolicyMatch{{
					Kind:      v1.PolicyKindCalicoNetworkPolicy,
					Tier:      v1.NewFilterMatch("default-tier", v1.MatchTypeExact),
					Name:      v1.NewFilterMatch("name", v1.MatchTypeExact),
					Namespace: v1.NewFilterMatch("namespace", v1.MatchTypeExact),
					Action:    v1.ActionDeny,
				}},
			}},
		},
	}

	for _, tc := range tt {
		t.Run(tc.description, func(t *testing.T) {
			params, err := codec.DecodeAndValidateRequestParams[v1.ListFlowsParams](sc.apiCtx, sc.URLVars, tc.request)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(params).Should(Equal(tc.expected))
		})
	}
}

func TestFlowsFilterHints(t *testing.T) {
	sc := setupTest(t)

	tt := []struct {
		description string
		request     *http.Request
		expected    *v1.FlowFilterHintsRequest
	}{
		{
			description: "Decoder parses sortBy query param with allowed value",
			request: mustCreateGetRequest("GET", "", map[string][]string{
				"page":     {"1"},
				"pageSize": {"1"},
				"type":     {"SourceName"},
			}),
			expected: &v1.FlowFilterHintsRequest{
				Type:       ptr.ToPtr(v1.FilterType(proto.FilterType_FilterTypeSourceName)),
				Pagination: v1.Pagination{PageSize: 1, Page: 1}},
		},
	}

	for _, tc := range tt {
		t.Run(tc.description, func(t *testing.T) {
			params, err := codec.DecodeAndValidateRequestParams[v1.FlowFilterHintsRequest](sc.apiCtx, sc.URLVars, tc.request)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(params).Should(Equal(tc.expected))
		})
	}
}

func TestListFlowsFilterHints_ValidFilterTypes(t *testing.T) {
	sc := setupTest(t)

	tt := []struct {
		description string
		typ         string
		expected    v1.FilterType
	}{
		{
			description: "Decoder parses DestName",
			typ:         "DestName",
			expected:    v1.FilterType(proto.FilterType_FilterTypeDestName),
		},
		{
			description: "Decoder parses SourceName",
			typ:         "SourceName",
			expected:    v1.FilterType(proto.FilterType_FilterTypeSourceName),
		},
		{
			description: "Decoder parses DestNamespace",
			typ:         "DestNamespace",
			expected:    v1.FilterType(proto.FilterType_FilterTypeDestNamespace),
		},
		{
			description: "Decoder parses SourceNamespace",
			typ:         "SourceNamespace",
			expected:    v1.FilterType(proto.FilterType_FilterTypeSourceNamespace),
		},
		{
			description: "Decoder parses PolicyTier",
			typ:         "PolicyTier",
			expected:    v1.FilterType(proto.FilterType_FilterTypePolicyTier),
		},
		{
			description: "Decoder parses Namespace",
			typ:         "Namespace",
			expected:    v1.FilterType(proto.FilterType_FilterTypeNamespace),
		},
		{
			description: "Decoder parses Name",
			typ:         "Name",
			expected:    v1.FilterType(proto.FilterType_FilterTypeName),
		},
	}

	for _, tc := range tt {
		t.Run(tc.description, func(t *testing.T) {
			req := mustCreateGetRequest("GET", "", map[string][]string{"type": {tc.typ}})
			params, err := codec.DecodeAndValidateRequestParams[v1.FlowFilterHintsRequest](sc.apiCtx, sc.URLVars, req)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(*params.Type).Should(Equal(tc.expected))
		})
	}
}

func TestListFlowsFilterHints_NoFilterTypeGiven(t *testing.T) {
	sc := setupTest(t)

	req := mustCreateGetRequest("GET", "/api/v1/flows", nil)
	_, err := codec.DecodeAndValidateRequestParams[v1.FlowFilterHintsRequest](sc.apiCtx, sc.URLVars, req)
	Expect(err).Should(HaveOccurred())
}

func TestListFlowsFilterHints_InvalidTypeGiven(t *testing.T) {
	sc := setupTest(t)

	req := mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{"type": {"FooBar"}})
	_, err := codec.DecodeAndValidateRequestParams[v1.FlowFilterHintsRequest](sc.apiCtx, sc.URLVars, req)
	Expect(err).Should(HaveOccurred())
}

// paginationCase is one set of page query parameters and the error decoding them should produce, if any.
type paginationCase struct {
	description string
	query       map[string][]string
	wantErr     string
}

func TestPagination_RejectsInvalidWindows(t *testing.T) {
	sc := setupTest(t)

	tt := []paginationCase{
		{description: "negative page", query: map[string][]string{"page": {"-1"}}, wantErr: "page must be at least 0, got -1"},
		{description: "negative pageSize", query: map[string][]string{"pageSize": {"-5"}}, wantErr: "pageSize must be at least 0, got -5"},
		{description: "page window overflows int64", query: map[string][]string{"page": {"4611686018427387904"}, "pageSize": {"2"}}, wantErr: "page window is too large"},
		{description: "window end overflows when page is max", query: map[string][]string{"page": {"9223372036854775807"}, "pageSize": {"1"}}, wantErr: "page window is too large"},
		{description: "largest page that fits", query: map[string][]string{"page": {"9223372036854775806"}, "pageSize": {"1"}}},
		{description: "zero page is the first page", query: map[string][]string{"page": {"0"}, "pageSize": {"10"}}},
	}

	for _, tc := range tt {
		t.Run(tc.description, func(t *testing.T) {
			RegisterTestingT(t)

			// Both endpoints embed Pagination, so each must apply the same rule.
			req := mustCreateGetRequest("GET", "/api/v1/flows", tc.query)
			_, listErr := codec.DecodeAndValidateRequestParams[v1.ListFlowsParams](sc.apiCtx, sc.URLVars, req)

			hintQuery := map[string][]string{"type": {"SourceName"}}
			for k, v := range tc.query {
				hintQuery[k] = v
			}
			hintReq := mustCreateGetRequest("GET", "/api/v1/flows/filter-hints", hintQuery)
			_, hintErr := codec.DecodeAndValidateRequestParams[v1.FlowFilterHintsRequest](sc.apiCtx, sc.URLVars, hintReq)

			if tc.wantErr == "" {
				Expect(listErr).ShouldNot(HaveOccurred())
				Expect(hintErr).ShouldNot(HaveOccurred())
				return
			}
			Expect(listErr).Should(MatchError(ContainSubstring(tc.wantErr)))
			Expect(hintErr).Should(MatchError(ContainSubstring(tc.wantErr)))
		})
	}
}

func TestFilters_DecodedFromRawString(t *testing.T) {
	sc := setupTest(t)

	tt := []struct {
		description string
		request     *http.Request
		expected    v1.Filters
	}{
		{
			description: "Decoder decodes raw json strings properly for the Filter value (Exact matching)",
			request: mustCreateGetRequest(
				"GET", "/api/v1/flows",
				map[string][]string{
					"type":    {"SourceName"},
					"filters": {allFiltersSetToExactJson},
				},
			),
			expected: v1.Filters{
				SourceNames:      []v1.FilterMatch[string]{v1.NewFilterMatch("src-name", v1.MatchTypeExact)},
				SourceNamespaces: []v1.FilterMatch[string]{v1.NewFilterMatch("src-namespace", v1.MatchTypeExact)},
				DestNames:        []v1.FilterMatch[string]{v1.NewFilterMatch("dest-name", v1.MatchTypeExact)},
				DestNamespaces:   []v1.FilterMatch[string]{v1.NewFilterMatch("dest-namespace", v1.MatchTypeExact)},
				DestPorts:        []v1.FilterMatch[int64]{v1.NewFilterMatch(int64(8080), v1.MatchTypeExact)},
				Protocols:        []v1.FilterMatch[string]{v1.NewFilterMatch("tcp", v1.MatchTypeExact)},
				Actions:          v1.Actions{v1.Action(proto.Action_Deny), v1.Action(proto.Action_Pass)},
				Policies: []v1.PolicyMatch{{
					Kind:      v1.PolicyKindCalicoNetworkPolicy,
					Tier:      v1.NewFilterMatch("default-tier", v1.MatchTypeExact),
					Name:      v1.NewFilterMatch("name", v1.MatchTypeExact),
					Namespace: v1.NewFilterMatch("namespace", v1.MatchTypeExact),
					Action:    v1.ActionDeny,
				}},
			},
		},
		{
			description: "Decoder decodes raw json strings properly for the Filter value (Fuzzy matching)",
			request: mustCreateGetRequest(
				"GET", "/api/v1/flows",
				map[string][]string{
					"type":    {"SourceName"},
					"filters": {allFiltersSetToFuzzyJson},
				},
			),
			expected: v1.Filters{
				SourceNames:      []v1.FilterMatch[string]{v1.NewFilterMatch("src-name", v1.MatchTypeFuzzy)},
				SourceNamespaces: []v1.FilterMatch[string]{v1.NewFilterMatch("src-namespace", v1.MatchTypeFuzzy)},
				DestNames:        []v1.FilterMatch[string]{v1.NewFilterMatch("dest-name", v1.MatchTypeFuzzy)},
				DestNamespaces:   []v1.FilterMatch[string]{v1.NewFilterMatch("dest-namespace", v1.MatchTypeFuzzy)},
				DestPorts:        []v1.FilterMatch[int64]{v1.NewFilterMatch(int64(8080), v1.MatchTypeFuzzy)},
				Protocols:        []v1.FilterMatch[string]{v1.NewFilterMatch("tcp", v1.MatchTypeFuzzy)},
				Actions:          v1.Actions{v1.ActionDeny, v1.ActionPass},
				Policies: []v1.PolicyMatch{{
					Tier:      v1.NewFilterMatch("default-tier", v1.MatchTypeFuzzy),
					Name:      v1.NewFilterMatch("name", v1.MatchTypeFuzzy),
					Namespace: v1.NewFilterMatch("namespace", v1.MatchTypeFuzzy),
				}},
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.description, func(t *testing.T) {
			params, err := codec.DecodeAndValidateRequestParams[v1.FlowFilterHintsRequest](sc.apiCtx, sc.URLVars, tc.request)
			Expect(err).ShouldNot(HaveOccurred())
			Expect(params.Filters).Should(Equal(tc.expected), cmp.Diff(params.Filters, tc.expected))
		})
	}
}

func TestFilters_DecodesFlowEndpoints(t *testing.T) {
	sc := setupTest(t)

	req := mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{
		"filters": {`{"endpoints": [
			{"source": {"namespace": {"value": "acme", "type": "Exact"}, "name": {"value": "virt-launcher-vm-01-*", "type": "Exact"}}},
			{"dest": {"namespace": {"value": "acme", "type": "Exact"}, "name": {"value": "debug-shell", "type": "Fuzzy"}}},
			{"source": {"namespace": {"value": "kube-system", "type": "Exact"}}, "dest": {"name": {"value": "m", "type": "Exact"}}},
			{"either": {"namespace": {"value": "acme", "type": "Exact"}}},
			{"either": {"name": {"value": "x", "type": "Exact"}}}
		]}`},
	})
	params, err := codec.DecodeAndValidateRequestParams[v1.ListFlowsParams](sc.apiCtx, sc.URLVars, req)
	Expect(err).ShouldNot(HaveOccurred())
	Expect(params.Filters).Should(Equal(v1.Filters{Endpoints: []v1.FlowEndpointsMatch{
		{Source: &v1.EndpointMatch{
			Namespace: v1.NewFilterMatch("acme", v1.MatchTypeExact),
			Name:      v1.NewFilterMatch("virt-launcher-vm-01-*", v1.MatchTypeExact),
		}},
		{Dest: &v1.EndpointMatch{
			Namespace: v1.NewFilterMatch("acme", v1.MatchTypeExact),
			Name:      v1.NewFilterMatch("debug-shell", v1.MatchTypeFuzzy),
		}},
		{
			Source: &v1.EndpointMatch{Namespace: v1.NewFilterMatch("kube-system", v1.MatchTypeExact)},
			Dest:   &v1.EndpointMatch{Name: v1.NewFilterMatch("m", v1.MatchTypeExact)},
		},
		{Either: &v1.EndpointMatch{Namespace: v1.NewFilterMatch("acme", v1.MatchTypeExact)}},
		{Either: &v1.EndpointMatch{Name: v1.NewFilterMatch("x", v1.MatchTypeExact)}},
	}}))
}

func TestFilters_RejectsUnknownEndpointMatchType(t *testing.T) {
	sc := setupTest(t)

	req := mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{
		"filters": {`{"endpoints": [{"either": {"namespace": {"value": "acme", "type": "Regex"}, "name": {"value": "x"}}}]}`},
	})
	_, err := codec.DecodeAndValidateRequestParams[v1.ListFlowsParams](sc.apiCtx, sc.URLVars, req)
	Expect(err).Should(MatchError(ContainSubstring("unknown value: Regex")))
}

type invalidFlowEndpointsCase struct {
	endpoints string
	wantErr   string
}

func TestFilters_RejectsInvalidFlowEndpoints(t *testing.T) {
	sc := setupTest(t)

	tests := []invalidFlowEndpointsCase{
		{`[{}]`, "an endpoints entry needs source, dest or either"},
		{`[{"either": {"namespace": {"value": "acme"}}, "source": {"namespace": {"value": "acme"}}}]`, "either can't be combined with source or dest"},
		{`[{"either": {"namespace": {"value": "acme"}}, "dest": {"name": {"value": "x"}}}]`, "either can't be combined with source or dest"},
		{`[{"either": {}}]`, "an endpoint match needs a namespace or a name"},
		{`[{"source": {"namespace": {"value": "", "type": "Exact"}}}]`, "an endpoint match needs a namespace or a name"},
		{`[{"source": {"namespace": {"value": "acme"}}}, {}]`, "an endpoints entry needs source, dest or either"},
		{`[{"source": {"namespace": {"value": "acme"}}, "destination": {"name": {"value": "x"}}}]`, `unknown field "destination"`},
		{`[{"either": {"namespace": {"value": "acme"}, "nmae": {"value": "x"}}}]`, `unknown field "nmae"`},
		{`[{"source": {"namespace": {"value": "acme", "tpye": "Fuzzy"}}}]`, `unknown field "tpye"`},
	}
	for _, tc := range tests {
		req := mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{
			"filters": {`{"endpoints": ` + tc.endpoints + `}`},
		})
		_, err := codec.DecodeAndValidateRequestParams[v1.ListFlowsParams](sc.apiCtx, sc.URLVars, req)
		Expect(err).Should(MatchError(ContainSubstring(tc.wantErr)), tc.endpoints)
	}
}

func TestFilters_RejectsUnknownTopLevelKey(t *testing.T) {
	sc := setupTest(t)

	req := mustCreateGetRequest("GET", "/api/v1/flows", map[string][]string{
		"filters": {`{"source_namespace": [{"value": "acme", "type": "Exact"}]}`},
	})
	_, err := codec.DecodeAndValidateRequestParams[v1.ListFlowsParams](sc.apiCtx, sc.URLVars, req)
	Expect(err).Should(MatchError(ContainSubstring(`unknown field "source_namespace"`)))

	req = mustCreateGetRequest("GET", "/api/v1/flows-filter-hints", map[string][]string{
		"type":    {"SourceName"},
		"filters": {`{"policies": [{"tier": {"value": "default"}, "nmae": {"value": "x"}}]}`},
	})
	_, err = codec.DecodeAndValidateRequestParams[v1.FlowFilterHintsRequest](sc.apiCtx, sc.URLVars, req)
	Expect(err).Should(MatchError(ContainSubstring(`unknown field "nmae"`)))
}

// TestFlowResponseEndpointTypeJSON pins the wire names of the endpoint type
// fields, which the flow response carries for callers that group flows by the
// kind of endpoint on each end.
func TestFlowResponseEndpointTypeJSON(t *testing.T) {
	RegisterTestingT(t)

	body, err := json.Marshal(v1.FlowResponse{
		SourceType: "WorkloadEndpoint",
		DestType:   "NetworkSet",
	})
	Expect(err).ShouldNot(HaveOccurred())

	var got map[string]any
	Expect(json.Unmarshal(body, &got)).ShouldNot(HaveOccurred())
	Expect(got).Should(HaveKeyWithValue("source_type", "WorkloadEndpoint"))
	Expect(got).Should(HaveKeyWithValue("dest_type", "NetworkSet"))

	// A type the upstream did not report is left out rather than sent as an
	// empty string, so the flow details view has no blank row to render.
	body, err = json.Marshal(v1.FlowResponse{})
	Expect(err).ShouldNot(HaveOccurred())

	got = map[string]any{}
	Expect(json.Unmarshal(body, &got)).ShouldNot(HaveOccurred())
	Expect(got).ShouldNot(HaveKey("source_type"))
	Expect(got).ShouldNot(HaveKey("dest_type"))
}

func mustCreateGetRequest(method, path string, queryParams map[string][]string) *http.Request {
	req, err := http.NewRequest(method, path, nil)
	Expect(err).ShouldNot(HaveOccurred())
	req.URL.RawQuery = url.Values(queryParams).Encode()

	return req
}
