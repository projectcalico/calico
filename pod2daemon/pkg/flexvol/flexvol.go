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

// Package flexvol removes the nodeagent/uds FlexVolume driver that earlier
// releases installed on the host. Pods get their policy sync socket from the
// CSI driver instead.
package flexvol

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

const (
	// driverDirName is kubelet's on-disk name for the nodeagent/uds driver.
	driverDirName = "nodeagent~uds"
	// misplacedDriverDirName is where the driver ended up on clusters whose configured path already named the
	// driver directory. Kubelet loads a driver from there too.
	misplacedDriverDirName = driverDirName + driverDirName
	driverBinary           = "uds"
	// tmpBinaryPrefix matches the temp files the installer wrote next to the
	// driver before renaming them into place.
	tmpBinaryPrefix = ".uds."
)

// NewCommand returns the root cobra command for FlexVolume driver cleanup.
func NewCommand() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "flexvol",
		Short:         "Clean up the legacy FlexVolume driver.",
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	var targets []string
	uninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the FlexVolume driver from the host filesystem.",
		RunE: func(c *cobra.Command, args []string) error {
			if len(targets) == 0 {
				return fmt.Errorf("target is required")
			}
			for _, target := range targets {
				if err := uninstallDriver(target); err != nil {
					return err
				}
			}
			return nil
		},
	}
	uninstallCmd.Flags().StringArrayVar(&targets, "target", nil, "Path to a driver directory on the host (e.g. /host/driver/nodeagent~uds). May be repeated.")

	rootCmd.AddCommand(uninstallCmd)
	return rootCmd
}

func uninstallDriver(target string) error {
	if base := filepath.Base(target); base != driverDirName && base != misplacedDriverDirName {
		return fmt.Errorf("target basename must be %q or %q, got %q", driverDirName, misplacedDriverDirName, base)
	}

	info, err := os.Lstat(target)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", target)
	}

	entries, err := os.ReadDir(target)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != driverBinary && !strings.HasPrefix(entry.Name(), tmpBinaryPrefix) {
			continue
		}
		if err := os.Remove(filepath.Join(target, entry.Name())); err != nil {
			return err
		}
	}

	// Anything else in the directory was not put there by Calico, so the
	// directory is only removed if it is now empty.
	if err := os.Remove(target); err != nil {
		if remaining, readErr := os.ReadDir(target); readErr == nil && len(remaining) > 0 {
			logrus.WithField("dir", target).Warn("Removed the FlexVolume driver but left its directory, which holds other files.")
			return nil
		}
		return err
	}
	logrus.WithField("dir", target).Info("Removed the FlexVolume driver.")
	return nil
}
