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

// Package healthcheck queries a component's HealthAggregator endpoint. It
// backs the calico-health probe binary, so it imports only the standard
// library: every linked package runs its init functions on each probe.
package healthcheck

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

const (
	// Readiness selects the /readiness endpoint.
	Readiness = "readiness"

	// Liveness selects the /liveness endpoint.
	Liveness = "liveness"

	// DefaultHost is the host checked when the caller does not choose one.
	DefaultHost = "localhost"

	// DefaultTimeout bounds the whole request when the caller does not choose a timeout.
	DefaultTimeout = 5 * time.Second
)

// Options says which health endpoint to query and how long to wait for it.
type Options struct {
	// Host is the host serving the endpoint, normally DefaultHost.
	Host string

	// Port is the component's health port. It has no default.
	Port int

	// Type is Readiness or Liveness.
	Type string

	// Timeout bounds the request, including connecting and reading the response.
	Timeout time.Duration
}

// Check sends a GET to the endpoint opts describes. It returns nil when the
// component answers with a 2xx or 3xx status, which is what the
// HealthAggregator returns when healthy. Any other status, an invalid option,
// or a failed request returns an error that says which.
func Check(opts Options) error {
	// Validate up front so a typo in a probe spec fails with a clear message
	// instead of a 404 from the component.
	if opts.Type != Readiness && opts.Type != Liveness {
		return fmt.Errorf("invalid check type %q, expected %q or %q", opts.Type, Readiness, Liveness)
	}
	if opts.Port <= 0 {
		return fmt.Errorf("invalid port %d, a health port is required", opts.Port)
	}

	// Ask the component for the endpoint, giving up once the timeout passes.
	url := fmt.Sprintf("http://%s:%d/%s", opts.Host, opts.Port, opts.Type)
	client := &http.Client{Timeout: opts.Timeout}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("health check request failed: %w", err)
	}
	defer func() {
		// A failed close doesn't change the verdict, but we report it on
		// stderr, since this package can't use a logging library.
		if closeErr := resp.Body.Close(); closeErr != nil {
			fmt.Fprintln(os.Stderr, "failed to close health check response body:", closeErr)
		}
	}()

	// A 2xx or 3xx status means the component reports itself healthy.
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return nil
	}

	// Any other status means the component reports itself unhealthy.
	return fmt.Errorf("health check failed with status code %d", resp.StatusCode)
}
