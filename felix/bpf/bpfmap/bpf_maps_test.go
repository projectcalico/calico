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

package bpfmap

import (
	"testing"

	"github.com/projectcalico/calico/felix/bpf/maps"
)

type fakeMap struct {
	maps.Map
	path string
}

func (f *fakeMap) Path() string { return f.path }
func (f *fakeMap) Close() error { return nil }

func TestPinnedMapsSkipsNil(t *testing.T) {
	a := &fakeMap{path: "a"}
	b := &fakeMap{path: "b"}

	got := pinnedMaps([]maps.Map{a, nil, b})

	if len(got) != 2 || got[0].Path() != "a" || got[1].Path() != "b" {
		t.Fatalf("pinnedMaps = %v, want [a b]", got)
	}
}

func TestPinnedMapsIPv6HasNilMaps(t *testing.T) {
	m := newMaps(true)
	all := m.slice()

	nils := 0
	for _, mp := range all {
		if mp == nil {
			nils++
		}
	}
	if nils == 0 {
		t.Skip("no nil maps with IPv6 on; nothing to check")
	}
	if got := len(pinnedMaps(all)); got != len(all)-nils {
		t.Fatalf("pinnedMaps kept %d maps, want %d", got, len(all)-nils)
	}
}
