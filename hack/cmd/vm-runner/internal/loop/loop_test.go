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

package loop

import (
	"context"
	"testing"
	"time"
)

func TestRunWaitsForGoroutinesAfterFinishing(t *testing.T) {
	l := New()
	ran := false
	release := make(chan struct{})
	l.Go(func() {
		<-release
		l.Post(func() { ran = true })
	})
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(release)
	}()
	l.Run(context.Background(), time.Millisecond, func() {}, func() bool { return true })
	if !ran {
		t.Error("Run returned before a goroutine's last post")
	}
}

func TestRunDrainsAfterItsContextEnds(t *testing.T) {
	l := New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	const posts = 3
	pending := posts
	for i := 0; i < posts; i++ {
		l.Go(func() {
			time.Sleep(20 * time.Millisecond)
			l.Post(func() { pending-- })
		})
	}
	steps := 0
	l.Run(ctx, time.Hour, func() { steps++ }, func() bool { return pending == 0 })
	if pending != 0 {
		t.Errorf("%d posts never ran", pending)
	}
	// Once before waiting, once for the cancelled context, once per post.
	if steps < 2+posts {
		t.Errorf("step ran %d times, want one after each post", steps)
	}
}
