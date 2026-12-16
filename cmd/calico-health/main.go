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

// Command calico-health is the exec probe for the calico image. It matches
// `calico health` but links only the standard library, skipping the combined
// binary's thousand-plus package inits that slow each probe.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/projectcalico/calico/pkg/healthcheck"
)

func main() {
	// The flags match `calico health`, so a probe spec only needs its binary path changed.
	var opts healthcheck.Options
	flag.StringVar(&opts.Host, "host", healthcheck.DefaultHost, "Host to check")
	flag.IntVar(&opts.Port, "port", 0, "Port to check (required)")
	flag.StringVar(&opts.Type, "type", healthcheck.Readiness, "Check type: readiness or liveness")
	flag.DurationVar(&opts.Timeout, "timeout", healthcheck.DefaultTimeout, "Request timeout")
	flag.Parse()

	// An unhealthy or unreachable component fails the probe: print why and exit non-zero.
	if err := healthcheck.Check(opts); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
