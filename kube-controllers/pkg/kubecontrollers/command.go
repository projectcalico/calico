// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.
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

package kubecontrollers

import (
	"context"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/projectcalico/calico/pkg/cmdwrapper"
	"github.com/projectcalico/calico/typha/pkg/config"
	"github.com/projectcalico/calico/typha/pkg/logging"
)

// innerEnvVar marks the inner (controller-running) process when the command
// re-execs itself to provide cmdwrapper-style restart-on-config-change
// semantics. See cmdwrapper.WrapSelf.
const innerEnvVar = "CALICO_KUBE_CONTROLLERS_INNER"

// NewCommand returns a cobra command that runs the Calico Kubernetes controllers.
// The command wraps itself so that when the controller exits with
// cmdwrapper.RestartReturnCode (on a live config change), the outer process
// re-execs the inner process transparently.
func NewCommand() *cobra.Command {
	var cfg Config

	cmd := &cobra.Command{
		Use:   "kube-controllers",
		Short: "Run the Calico Kubernetes controllers",
		Run: func(cmd *cobra.Command, args []string) {
			// Configure logging for the outer (restart-wrapper) process.
			// The inner process reconfigures logging for itself in Run.
			logging.ConfigureEarlyLogging()
			logging.ConfigureLogging(&config.Config{
				LogSeverityScreen:       "info",
				DebugDisableLogDropping: true,
			})
			cmdwrapper.WrapSelf(innerEnvVar, func() {
				Run(context.Background(), cfg)
			})
		},
	}

	cmd.Flags().IntVar(&cfg.HealthPort, "health-port", 0, "Port to serve HTTP health checks on (0 to disable)")

	// --status-file is accepted and ignored, so manifests that pass it keep
	// starting. Probes use the health port instead of a status file.
	var ignoredStatusFile string
	cmd.Flags().StringVar(&ignoredStatusFile, "status-file", "", "Ignored; kube-controllers no longer writes a status file")
	if err := cmd.Flags().MarkDeprecated("status-file", "kube-controllers no longer writes a status file; use --health-port instead"); err != nil {
		logrus.WithError(err).Warn("Failed to mark --status-file deprecated")
	}

	return cmd
}
