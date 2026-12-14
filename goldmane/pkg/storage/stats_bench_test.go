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

package storage_test

import (
	"testing"

	"github.com/projectcalico/calico/goldmane/pkg/storage"
	"github.com/projectcalico/calico/goldmane/pkg/testutils"
	"github.com/projectcalico/calico/goldmane/pkg/types"
	"github.com/projectcalico/calico/goldmane/proto"
	"github.com/projectcalico/calico/lib/std/time"
)

const (
	statsBenchFlows   = 5000
	statsBenchBuckets = 20
)

// statisticsBenchCase is one Statistics query shape for BenchmarkStatistics.
type statisticsBenchCase struct {
	name       string
	groupBy    proto.StatisticsGroupBy
	timeSeries bool
}

// BenchmarkStatistics measures a policy statistics query over 20 buckets that each hold the same
// 5000 flows. The query merges each bucket's per-policy counts into one result per key, then
// sorts the results; the results metric reports how many keys that is.
func BenchmarkStatistics(b *testing.B) {
	defer setupBenchmark(b)()

	nowFunc := func() time.Time { return time.Unix(ingestNow, 0) }
	ring := storage.NewBucketRing(242, 15, ingestNow, storage.WithNowFunc(nowFunc))
	flows := testutils.IngestFlows(statsBenchFlows, 0)
	for bucket := range statsBenchBuckets {
		start := ingestNow - int64(bucket*15)
		for _, pf := range flows {
			f := types.ProtoToFlow(pf)
			f.StartTime, f.EndTime = start, start+15
			ring.AddFlow(storage.FlowFromNode{Flow: f})
		}
	}

	cases := []statisticsBenchCase{
		{name: "policy", groupBy: proto.StatisticsGroupBy_Policy},
		{name: "rule", groupBy: proto.StatisticsGroupBy_PolicyRule},
		{name: "rule_timeseries", groupBy: proto.StatisticsGroupBy_PolicyRule, timeSeries: true},
	}
	for _, tc := range cases {
		req := &proto.StatisticsRequest{
			StartTimeGte: ingestNow - statsBenchBuckets*15,
			StartTimeLt:  ingestNow + 15,
			Type:         proto.StatisticType_PacketCount,
			GroupBy:      tc.groupBy,
			TimeSeries:   tc.timeSeries,
		}
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var n int
			for b.Loop() {
				results, err := ring.Statistics(req)
				if err != nil {
					b.Fatal(err)
				}
				n = len(results)
			}
			b.ReportMetric(float64(n), "results")
		})
	}
}
