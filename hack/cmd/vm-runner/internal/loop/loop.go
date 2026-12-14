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

// Package loop runs closures on one goroutine, so the state they touch needs
// no locks.
package loop

import (
	"context"
	"sync"
	"time"
)

// Loop is a queue of closures for the goroutine that calls Run.
type Loop struct {
	fns chan func()
	wg  sync.WaitGroup
}

func New() *Loop {
	return &Loop{fns: make(chan func(), 64)}
}

// Post queues f to run on the loop.  Only goroutines started with Go may
// call it: code already on the loop calls directly, since a full queue would
// block it on itself.
func (l *Loop) Post(f func()) {
	l.fns <- f
}

// Go runs f on a new goroutine that may Post; Run doesn't return until every
// such goroutine has, so no Post outlives it.
func (l *Loop) Go(f func()) {
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		f()
	}()
}

// Run runs posted closures until finished is true and no Go goroutine is
// left, calling step once first, then after each closure and on each tick.
// ctx ending doesn't stop it: the goroutines still have to report back.
func (l *Loop) Run(ctx context.Context, tick time.Duration, step func(), finished func() bool) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	done := ctx.Done()
	step()
	for !finished() {
		select {
		case f := <-l.fns:
			f()
		case <-ticker.C:
		case <-done:
			// Seen once; from here only posts and ticks wake the loop.
			done = nil
		}
		step()
	}

	// Goroutines on their way out may still post.
	idle := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(idle)
	}()
	for {
		select {
		case f := <-l.fns:
			f()
			step()
		case <-idle:
			for {
				select {
				case f := <-l.fns:
					f()
					step()
				default:
					return
				}
			}
		}
	}
}
