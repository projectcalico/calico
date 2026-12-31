// Copyright (c) 2026 Tigera, Inc. All rights reserved.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server_test

import (
	"context"
	"math"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/projectcalico/calico/goldmane/pkg/goldmane"
	"github.com/projectcalico/calico/goldmane/pkg/server"
	"github.com/projectcalico/calico/goldmane/proto"
	"github.com/projectcalico/calico/lib/std/time"
)

// pageCase is a page and page size to request, and whether the server should accept them.
type pageCase struct {
	name     string
	page     int64
	pageSize int64
	valid    bool
}

var pageCases = []pageCase{
	{name: "first page", page: 0, pageSize: 10, valid: true},
	{name: "later page", page: 3, pageSize: 10, valid: true},
	{name: "no pagination", page: 0, pageSize: 0, valid: true},
	{name: "largest page that fits", page: math.MaxInt64 - 1, pageSize: 1, valid: true},
	{name: "window end overflows int64", page: math.MaxInt64, pageSize: 1},
	{name: "negative page", page: -1, pageSize: 10},
	{name: "negative page size", page: 0, pageSize: -5},
	{name: "both negative", page: -1, pageSize: -1},
	{name: "product overflows int64", page: 4611686018427387904, pageSize: 2},
	{name: "page size overflows with page 2", page: 2, pageSize: math.MaxInt64},
}

// The server must answer an impossible page with InvalidArgument rather than pass it to Goldmane, where it would
// panic the main loop. Valid pages in the same table prove the guard does not reject everything.
func TestFlowsServerPageBounds(t *testing.T) {
	gm := goldmane.NewGoldmane(goldmane.WithRolloverTime(time.Hour))
	<-gm.Run(time.Now().Unix())
	defer gm.Stop()
	srv := server.NewFlowsServer(gm)

	for _, tc := range pageCases {
		t.Run("List/"+tc.name, func(t *testing.T) {
			_, err := srv.List(context.Background(), &proto.FlowListRequest{Page: tc.page, PageSize: tc.pageSize})
			checkPageResult(t, tc, err)
		})
		t.Run("FilterHints/"+tc.name, func(t *testing.T) {
			_, err := srv.FilterHints(context.Background(), &proto.FilterHintsRequest{
				Type: proto.FilterType_FilterTypeSourceName, Page: tc.page, PageSize: tc.pageSize,
			})
			checkPageResult(t, tc, err)
		})
	}

	// The main loop must still be serving after the rejected requests.
	if _, err := srv.List(context.Background(), &proto.FlowListRequest{}); err != nil {
		t.Fatalf("List after rejected requests: %v", err)
	}
}

func checkPageResult(t *testing.T, tc pageCase, err error) {
	t.Helper()
	if tc.valid {
		if err != nil {
			t.Fatalf("page=%d pageSize=%d: unexpected error %v", tc.page, tc.pageSize, err)
		}
		return
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("page=%d pageSize=%d: got %v, want InvalidArgument", tc.page, tc.pageSize, err)
	}
}
