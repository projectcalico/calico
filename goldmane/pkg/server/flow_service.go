// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.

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

package server

import (
	"context"
	"math"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/projectcalico/calico/goldmane/pkg/goldmane"
	"github.com/projectcalico/calico/goldmane/proto"
)

func NewFlowsServer(aggr *goldmane.Goldmane) *FlowsServer {
	return &FlowsServer{
		gm: aggr,
	}
}

type FlowsServer struct {
	proto.UnimplementedFlowsServer

	gm *goldmane.Goldmane
}

func (s *FlowsServer) RegisterWith(srv *grpc.Server) {
	// Register the server with the gRPC server.
	proto.RegisterFlowsServer(srv, s)
	logrus.Info("Registered FlowAPI Server")
}

func (s *FlowsServer) List(ctx context.Context, req *proto.FlowListRequest) (*proto.FlowListResult, error) {
	// Reject a page that cannot exist before it reaches Goldmane's main loop.
	if err := validatePage(req.Page, req.PageSize); err != nil {
		return nil, err
	}
	return s.gm.List(req)
}

func (s *FlowsServer) Stream(req *proto.FlowStreamRequest, server proto.Flows_StreamServer) error {
	// Get a new Stream from the aggregator.
	stream, err := s.gm.Stream(req)
	if err != nil {
		return err
	}
	defer stream.Close()

	// Share memory for each flow result.
	result := &proto.FlowResult{Flow: &proto.Flow{}}

	for {
		select {
		case flow, ok := <-stream.Flows():
			if !ok {
				return status.Error(codes.Aborted, "stream closed after falling too far behind")
			}
			// The stream applied req.Filter before sending, so don't match each flow a second time.
			if flow.BuildInto(nil, result) {
				if err := server.Send(result); err != nil {
					return err
				}
			}
		case <-server.Context().Done():
			return server.Context().Err()
		}
	}
}

func (s *FlowsServer) FilterHints(ctx context.Context, req *proto.FilterHintsRequest) (*proto.FilterHintsResult, error) {
	// Reject a page that cannot exist before it reaches Goldmane's main loop.
	if err := validatePage(req.Page, req.PageSize); err != nil {
		return nil, err
	}
	return s.gm.Hints(req)
}

// validatePage rejects a request whose page window cannot be computed safely. Storage finds the start of a page
// by multiplying page by pageSize, adds pageSize to find the end, and slices with the results. A negative value,
// or a window end that overflows int64, would index outside the slice and panic Goldmane's main loop.
func validatePage(page, pageSize int64) error {
	if page < 0 || pageSize < 0 {
		return status.Errorf(codes.InvalidArgument, "page (%d) and page size (%d) must not be negative", page, pageSize)
	}

	// A page size of zero means no pagination, so there is no window to overflow. Otherwise the window end is
	// (page+1)*pageSize, which fits in int64 only while page is below MaxInt64/pageSize. Dividing instead of
	// multiplying lets us detect the overflow without causing it.
	if pageSize > 0 && page >= math.MaxInt64/pageSize {
		return status.Errorf(codes.InvalidArgument, "page (%d) with page size (%d) is too large", page, pageSize)
	}
	return nil
}
