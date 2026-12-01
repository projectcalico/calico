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

package storage

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unique"
)

func TestSortedCSVIntersection(t *testing.T) {
	tests := []struct {
		name     string
		a, b     string
		expected string
	}{
		{name: "identical", a: "a,b,c", b: "a,b,c", expected: "a,b,c"},
		{name: "complete overlap", a: "a,b,c", b: "a,b,c,d", expected: "a,b,c"},
		{name: "partial overlap", a: "a,c,e", b: "b,c,d,e", expected: "c,e"},
		{name: "no overlap", a: "a,b", b: "c,d", expected: ""},
		{name: "empty a", a: "", b: "a,b", expected: ""},
		{name: "empty b", a: "a,b", b: "", expected: ""},
		{name: "both empty", a: "", b: "", expected: ""},
		{name: "single element match", a: "x", b: "x", expected: "x"},
		{name: "single element no match", a: "x", b: "y", expected: ""},
		{
			name:     "realistic labels",
			a:        "app=frontend,env=prod,team=platform,tier=web",
			b:        "app=frontend,env=staging,team=platform,tier=web",
			expected: "app=frontend,team=platform,tier=web",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sortedCSVIntersection(tt.a, tt.b)
			if got != tt.expected {
				t.Errorf("sortedCSVIntersection(%q, %q) = %q, want %q", tt.a, tt.b, got, tt.expected)
			}
		})
	}
}

// labelHandleCase is one intersection input pair and the label set it should produce.
type labelHandleCase struct {
	name     string
	a        string
	b        string
	expected string
}

// TestIntersectionHandles checks that intersecting interned label sets gives the right set
// whether or not one input is a subset of the other, which is when intersection returns an input
// handle instead of building a new one.
func TestIntersectionHandles(t *testing.T) {
	tests := []labelHandleCase{
		{name: "a subset of b", a: "app=x,env=prod", b: "app=x,env=prod,tier=web", expected: "app=x,env=prod"},
		{name: "a subset of b, missing a middle label", a: "app=x,tier=web", b: "app=x,env=prod,tier=web", expected: "app=x,tier=web"},
		{name: "a ends with a label b lacks", a: "app=x,env=prod", b: "app=x", expected: "app=x"},
		{name: "b subset of a", a: "app=x,env=prod,tier=web", b: "env=prod,tier=web", expected: "env=prod,tier=web"},
		{name: "partial overlap", a: "app=x,env=prod", b: "app=y,env=prod", expected: "env=prod"},
		{name: "disjoint", a: "app=x", b: "app=y", expected: ""},
		{name: "a empty", a: "", b: "app=x", expected: ""},
		{name: "b empty", a: "app=x", b: "", expected: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := intersection(unique.Make(tt.a), unique.Make(tt.b))
			if got != unique.Make(tt.expected) {
				t.Errorf("intersection(%q, %q) = %q, want %q", tt.a, tt.b, got.Value(), tt.expected)
			}
		})
	}
}

// TestIntersectionSubsetDoesNotAllocate checks that the subset case returns an input handle
// without allocating, while a partial overlap still has to build the result.
func TestIntersectionSubsetDoesNotAllocate(t *testing.T) {
	small, large := unique.Make("app=x,env=prod"), unique.Make("app=x,env=prod,tier=web")
	if n := testing.AllocsPerRun(100, func() { intersection(small, large) }); n != 0 {
		t.Errorf("subset intersection allocated %v times per run, want 0", n)
	}

	other := unique.Make("app=y,env=prod,tier=web")
	if n := testing.AllocsPerRun(100, func() { intersection(small, other) }); n == 0 {
		t.Error("partial overlap did not allocate, so the subset check above proves nothing")
	}
}

// buildSortedCSV generates a sorted, comma-separated string of n labels like "key-00=val-00,...".
func buildSortedCSV(n int) string {
	parts := make([]string, n)
	for i := range n {
		parts[i] = fmt.Sprintf("key-%02d=val-%02d", i, i)
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

// buildSortedCSVWithOffset generates labels where every other label is shifted, giving ~50% overlap
// with the output of buildSortedCSV.
func buildSortedCSVWithOffset(n int) string {
	parts := make([]string, n)
	for i := range n {
		if i%2 == 0 {
			parts[i] = fmt.Sprintf("key-%02d=val-%02d", i, i)
		} else {
			parts[i] = fmt.Sprintf("key-%02d=other-%02d", i, i)
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

func BenchmarkCSVIntersection(b *testing.B) {
	for _, n := range []int{5, 10, 20} {
		a := buildSortedCSV(n)
		bStr := buildSortedCSVWithOffset(n)

		b.Run(fmt.Sprintf("%d_labels", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				sortedCSVIntersection(a, bStr)
			}
		})
	}
}

// labelIntersectionCase is one pair of label sets for BenchmarkLabelIntersection.
type labelIntersectionCase struct {
	name string
	a    string
	b    string
}

// BenchmarkLabelIntersection measures intersecting two interned label sets, the way aggregation
// does when a flow's labels differ between windows. It covers either set being a subset of the
// other, which returns an input handle, and a partial overlap, which builds a new set.
func BenchmarkLabelIntersection(b *testing.B) {
	all := buildSortedCSV(10)
	most := buildSortedCSV(8)
	cases := []labelIntersectionCase{
		{name: "a_subset_of_b", a: most, b: all},
		{name: "b_subset_of_a", a: all, b: most},
		{name: "partial_overlap", a: all, b: buildSortedCSVWithOffset(10)},
	}
	for _, tc := range cases {
		ha, hb := unique.Make(tc.a), unique.Make(tc.b)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				intersection(ha, hb)
			}
		})
	}
}
