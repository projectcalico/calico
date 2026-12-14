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

package grace

import (
	"context"
	"testing"
	"time"
)

func TestGraceAfterARunnerStopSharesOneBudget(t *testing.T) {
	root, stop := context.WithCancel(context.Background())
	ctx, cancel := context.WithCancel(WithStopClock(root, 300*time.Millisecond))
	defer cancel()
	stop()
	time.Sleep(200 * time.Millisecond)
	gctx, gcancel := Ctx(ctx, time.Hour)
	defer gcancel()
	select {
	case <-gctx.Done():
	case <-time.After(250 * time.Millisecond):
		t.Fatal("a grace context made late in the stop got a fresh budget")
	}
}

func TestGraceAfterAWorkerStopHasItsOwnBudget(t *testing.T) {
	vmCtx, retire := context.WithCancel(WithStopClock(context.Background(), 300*time.Millisecond))
	retire()
	time.Sleep(200 * time.Millisecond)
	gctx, gcancel := Ctx(vmCtx, time.Hour)
	defer gcancel()
	select {
	case <-gctx.Done():
		t.Fatal("a retired VM's grace was cut by a runner stop that never happened")
	case <-time.After(200 * time.Millisecond):
	}
}
