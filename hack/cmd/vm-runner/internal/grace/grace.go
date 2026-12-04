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
	"sync/atomic"
	"time"
)

// stopBudget fits inside Kubernetes' default 30 s termination grace period,
// leaving the rest for deleting the VMs.
const Budget = 15 * time.Second

type stopClockKey struct{}

type stopClock struct {
	root   context.Context
	budget time.Duration
	at     atomic.Pointer[time.Time]
}

// withStopClock makes ctx the runner's: once it is cancelled, the grace
// contexts under it all end budget after that moment, however late each is
// made.
func WithStopClock(ctx context.Context, budget time.Duration) context.Context {
	c := &stopClock{root: ctx, budget: budget}
	context.AfterFunc(ctx, func() { c.stoppedAt() })
	return context.WithValue(ctx, stopClockKey{}, c)
}

func (c *stopClock) stoppedAt() time.Time {
	now := time.Now()
	c.at.CompareAndSwap(nil, &now)
	return *c.at.Load()
}

// stopDeadline is when work that outlives ctx's cancellation must end.  A
// worker's own cancellation, with the runner still going, gets a full budget.
func Deadline(ctx context.Context) time.Time {
	c, ok := ctx.Value(stopClockKey{}).(*stopClock)
	if !ok {
		return time.Now().Add(Budget)
	}
	if c.root.Err() != nil {
		return c.stoppedAt().Add(c.budget)
	}
	return time.Now().Add(c.budget)
}

// graceCtx outlives ctx's cancellation, but only until its stop deadline: VMs
// are deleted only once every worker is back.
func Ctx(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	gctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(time.Until(Deadline(ctx)), cancel) })
	return gctx, func() { stop(); cancel() }
}

func Sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
