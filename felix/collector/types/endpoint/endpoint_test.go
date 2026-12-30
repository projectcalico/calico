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

func BenchmarkGetMetadata(b *testing.B) {
	for _, bc := range []struct {
		desc, workloadID, generateName string
		labels                         map[string]string
	}{
		{"deployment", "ns1/web-7d9f8b6c5d-abcde", "web-7d9f8b6c5d-", map[string]string{
			"app": "web", "pod-template-hash": "7d9f8b6c5d",
		}},
		{"cronjob", "ns1/report-sync-29935418-x7k2p", "report-sync-29935418-", map[string]string{
			"app": "report-sync", "batch.kubernetes.io/job-name": "report-sync-29935418", "job-name": "report-sync-29935418",
			"batch.kubernetes.io/controller-uid": "0b6f5c1e-8d2a-4c3b-9e7f-1a2b3c4d5e6f", "controller-uid": "0b6f5c1e-8d2a-4c3b-9e7f-1a2b3c4d5e6f",
		}},
	} {
		ed := &calc.RemoteEndpointData{CommonEndpointData: calc.CalculateCommonEndpointData(
			model.WorkloadEndpointKey{Hostname: "node-1", OrchestratorID: "k8s", WorkloadID: bc.workloadID, EndpointID: "eth0"},
			&model.WorkloadEndpoint{GenerateName: bc.generateName, Labels: uniquelabels.Make(bc.labels)},
		)}
		b.Run(bc.desc, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := GetMetadata(ed, [16]byte{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
