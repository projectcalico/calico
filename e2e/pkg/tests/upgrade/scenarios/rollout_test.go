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

package scenarios

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPollKeepingCause(t *testing.T) {
	// A slow Get still in flight at the deadline fails with the deadline, as
	// client-go's does.
	check := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(30 * time.Millisecond):
			return fmt.Errorf("1 updated / 0 available / 2 total of 2")
		}
	}
	err := pollKeepingCause(context.Background(), 10*time.Millisecond, 50*time.Millisecond, check)
	if err == nil {
		t.Fatal("pollKeepingCause() = nil, want a timeout")
	}
	if !strings.Contains(err.Error(), "0 available") {
		t.Errorf("pollKeepingCause() = %q, want it to keep the last rollout state", err)
	}

	if err := pollKeepingCause(context.Background(), 10*time.Millisecond, time.Second, func(context.Context) error { return nil }); err != nil {
		t.Errorf("pollKeepingCause() with a passing check = %v, want nil", err)
	}
}
