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

package main

import (
	"github.com/spf13/cobra"

	"github.com/projectcalico/calico/pkg/healthcheck"
)

// newHealthCommand returns the `calico health` subcommand. Probes rendered by
// the operator use the lighter calico-health binary instead; this subcommand
// stays for scripts and manual checks that already call it.
func newHealthCommand() *cobra.Command {
	var opts healthcheck.Options

	cmd := &cobra.Command{
		Use:   "health",
		Short: "Check component health via HTTP",
		Long: `Generic HTTP health check for any component using the standard
HealthAggregator pattern. Sends an HTTP GET to the component's
/readiness or /liveness endpoint and exits with code 0 on success.

Kubernetes probes should run /usr/bin/calico-health with the same flags,
which starts much faster than this combined binary.`,
		// main prints the returned error once, so cobra shouldn't print it too.
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return healthcheck.Check(opts)
		},
	}

	cmd.Flags().StringVar(&opts.Host, "host", healthcheck.DefaultHost, "Host to check")
	cmd.Flags().IntVar(&opts.Port, "port", 0, "Port to check")
	cmd.Flags().StringVar(&opts.Type, "type", healthcheck.Readiness, "Check type: readiness or liveness")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", healthcheck.DefaultTimeout, "Request timeout")
	_ = cmd.MarkFlagRequired("port")

	return cmd
}
