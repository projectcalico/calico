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
	// maxSymlinkHops matches the kernel's limit on links followed in one path lookup.
	maxSymlinkHops = 40
)

// NewCommand returns the root cobra command for FlexVolume driver cleanup.
func NewCommand() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "flexvol",
		Short:         "Clean up the legacy FlexVolume driver.",
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	var hostRoots, targets []string
	uninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the FlexVolume driver from the host filesystem.",
		RunE: func(c *cobra.Command, args []string) error {
			if len(targets) == 0 {
				return fmt.Errorf("target is required")
			}
			// Every target is attempted, so that one bad location cannot leave a driver behind in another.
			var uninstallErrs []error
			for _, target := range targets {
				hostRoot, err := hostRootOf(target, hostRoots)
				if err == nil {
					err = uninstallDriver(hostRoot, target)
				}
				if err != nil {
					logrus.WithError(err).WithField("dir", target).Error("Failed to remove the FlexVolume driver.")
					uninstallErrs = append(uninstallErrs, fmt.Errorf("%s: %w", target, err))
				}
			}
			return errors.Join(uninstallErrs...)
		},
	}
	uninstallCmd.Flags().StringArrayVar(&hostRoots, "host-root", nil, "Path where a host directory is mounted (e.g. /host/driver). Every target must be inside one. May be repeated.")
	uninstallCmd.Flags().StringArrayVar(&targets, "target", nil, "Path to a driver directory on the host (e.g. /host/driver/nodeagent~uds). May be repeated.")

	rootCmd.AddCommand(uninstallCmd)
	return rootCmd
}

func hostRootOf(target string, hostRoots []string) (string, error) {
	for _, hostRoot := range hostRoots {
		if relative, err := filepath.Rel(hostRoot, target); err == nil && filepath.IsLocal(relative) {
			return hostRoot, nil
		}
	}
	return "", fmt.Errorf("target is not inside any host root %q", hostRoots)
}

// uninstallDriver removes the driver from the target directory, which is on the host directory mounted at hostRoot.
//
// Only a driver that kubelet could still execute is an error. Anything else that is left behind is harmless, and
// failing over it would stop the node's pod from starting for no benefit.
func uninstallDriver(hostRoot, target string) error {
	driverDirBase := filepath.Base(target)
	if driverDirBase != driverDirName && driverDirBase != misplacedDriverDirName {
		return fmt.Errorf("target basename must be %q or %q, got %q", driverDirName, misplacedDriverDirName, driverDirBase)
	}
	relativePluginDir, err := filepath.Rel(hostRoot, filepath.Dir(target))
	if err != nil {
		return err
	}
	pluginDir, err := resolveOnHost(hostRoot, relativePluginDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	driverDir := filepath.Join(pluginDir, driverDirBase)
	logCtx := logrus.WithField("dir", target)

	info, err := os.Lstat(driverDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		// Kubelet runs a driver through a link that appears while it is watching the plugin dir. No release
		// created one, and removing the link leaves whatever it points at alone.
		if err := os.Remove(driverDir); err != nil {
			return fmt.Errorf("removing symlinked driver directory: %w", err)
		}
		logCtx.Info("Removed a symlink in place of the FlexVolume driver directory.")
		return nil
	}
	if !info.IsDir() {
		logCtx.Warn("Left the FlexVolume driver directory alone: it is not a directory, so kubelet cannot load a driver from it.")
		return nil
	}

	driverRemoved := true
	if err := os.Remove(filepath.Join(driverDir, driverBinary)); errors.Is(err, fs.ErrNotExist) {
		driverRemoved = false
	} else if err != nil {
		return fmt.Errorf("removing driver: %w", err)
	}
	if driverRemoved {
		logCtx.Info("Removed the FlexVolume driver.")
	}

	removeLeftovers(driverDir, logCtx)
	return nil
}

// removeLeftovers tidies up what kubelet never executes, so nothing here is worth failing over.
func removeLeftovers(driverDir string, logCtx *logrus.Entry) {
	entries, err := os.ReadDir(driverDir)
	if err != nil {
		logCtx.WithError(err).Warn("Could not list the FlexVolume driver directory, leaving it in place.")
		return
	}
	foreignFiles := false
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), tmpBinaryPrefix) {
			foreignFiles = true
			continue
		}
		if err := os.Remove(filepath.Join(driverDir, entry.Name())); err != nil {
			logCtx.WithError(err).WithField("file", entry.Name()).Warn("Could not remove a temporary copy of the FlexVolume driver.")
		}
	}
	if foreignFiles {
		// Anything else in the directory was not put there by Calico.
		logCtx.Warn("Left the FlexVolume driver directory in place, because it holds other files.")
		return
	}
	if err := os.Remove(driverDir); err != nil {
		logCtx.WithError(err).Warn("Could not remove the empty FlexVolume driver directory.")
	}
}

// resolveOnHost returns the path, inside the host directory mounted at hostRoot, that relativePath names on the
// host. It returns fs.ErrNotExist if the host has no such path.
//
// The kernel would resolve a symlink against this container's filesystem, where an absolute link target is
// missing or is something else entirely. That would make an installed driver look absent, so links are followed
// by hand and one that cannot be followed inside the mount is an error.
func resolveOnHost(hostRoot, relativePath string) (string, error) {
	resolved := hostRoot
	pending := splitPath(relativePath)
	for hops := 0; len(pending) > 0; {
		component := pending[0]
		pending = pending[1:]
		if component == ".." {
			if resolved == hostRoot {
				return "", fmt.Errorf("%s leaves the mounted host directory %s, so the driver cannot be checked there", relativePath, hostRoot)
			}
			resolved = filepath.Dir(resolved)
			continue
		}

		candidate := filepath.Join(resolved, component)
		info, err := os.Lstat(candidate)
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			resolved = candidate
			continue
		}

		linkTarget, err := os.Readlink(candidate)
		if err != nil {
			return "", err
		}
		if hops++; hops > maxSymlinkHops {
			return "", fmt.Errorf("too many symlinks resolving %s", relativePath)
		}
		if filepath.IsAbs(linkTarget) {
			return "", fmt.Errorf("%s is a symlink to %s on the host, which is not mounted, so the driver cannot be checked there; "+
				"replace the link with the directory, or remove the driver by hand and disable the clean-up", candidate, linkTarget)
		}
		pending = append(splitPath(linkTarget), pending...)
	}
	return resolved, nil
}

func splitPath(path string) []string {
	var components []string
	for _, component := range strings.Split(filepath.Clean(path), string(filepath.Separator)) {
		if component != "" && component != "." {
			components = append(components, component)
		}
	}
	return components
}
