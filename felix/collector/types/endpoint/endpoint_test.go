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

package endpoint

import (
	"testing"

	"github.com/projectcalico/calico/felix/calc"
	"github.com/projectcalico/calico/lib/std/uniquelabels"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
)

func TestGetMetadataAggregatesCronJobRuns(t *testing.T) {
	tests := []struct {
		desc   string
		labels map[string]string
		want   string
	}{
		{"job pod", map[string]string{"batch.kubernetes.io/job-name": "report-sync-29935418"}, "report-sync-*"},
		{"pod not created by a job", map[string]string{"app": "report-sync"}, "report-sync-29935418-*"},
	}
	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			ed := &calc.RemoteEndpointData{CommonEndpointData: calc.CalculateCommonEndpointData(
				model.WorkloadEndpointKey{Hostname: "node-1", OrchestratorID: "k8s", WorkloadID: "ns1/report-sync-29935418-x7k2p", EndpointID: "eth0"},
				&model.WorkloadEndpoint{GenerateName: "report-sync-29935418-", Labels: uniquelabels.Make(tc.labels)},
			)}
			md, err := GetMetadata(ed, [16]byte{})
			if err != nil {
				t.Fatal(err)
			}
			if md.AggregatedName != tc.want {
				t.Errorf("AggregatedName = %q, want %q", md.AggregatedName, tc.want)
			}
		})
	}
}
