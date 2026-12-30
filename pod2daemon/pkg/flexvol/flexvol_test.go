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

package flexvol

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// installedDriver returns a host root and the driver directory installed under it.
func installedDriver(t *testing.T) (hostRoot, driverDir string) {
	t.Helper()
	hostRoot = t.TempDir()
	driverDir = filepath.Join(hostRoot, "plugins", driverDirName)
	installDriverIn(t, driverDir)
	return hostRoot, driverDir
}

func installDriverIn(t *testing.T, driverDir string) {
	t.Helper()
	if err := os.MkdirAll(driverDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for _, name := range []string{driverBinary, tmpBinaryPrefix + "123456"} {
		if err := os.WriteFile(filepath.Join(driverDir, name), []byte("driver"), 0o550); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func expectAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s still present, lstat err = %v", path, err)
	}
}

func TestUninstallRemovesEveryTarget(t *testing.T) {
	firstRoot, firstDir := installedDriver(t)
	secondRoot, secondDir := installedDriver(t)

	cmd := NewCommand()
	cmd.SetArgs([]string{"uninstall", "--host-root", firstRoot, "--host-root", secondRoot, "--target", firstDir, "--target", secondDir})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	expectAbsent(t, firstDir)
	expectAbsent(t, secondDir)
}

func TestUninstallAttemptsTargetsAfterAFailure(t *testing.T) {
	hostRoot, driverDir := installedDriver(t)
	// A driver that cannot be removed: a non-empty directory where the binary should be.
	stuckDir := filepath.Join(hostRoot, "stuck", driverDirName)
	if err := os.MkdirAll(filepath.Join(stuckDir, driverBinary, "child"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	cmd := NewCommand()
	cmd.SetArgs([]string{"uninstall", "--host-root", hostRoot, "--target", stuckDir, "--target", driverDir})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error for the driver that could not be removed")
	}
	expectAbsent(t, driverDir)
}

func TestUninstallRequiresTarget(t *testing.T) {
	cmd := NewCommand()
	cmd.SetArgs([]string{"uninstall"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error")
	}
}

func TestUninstallRejectsTargetOutsideHostRoots(t *testing.T) {
	_, driverDir := installedDriver(t)

	cmd := NewCommand()
	cmd.SetArgs([]string{"uninstall", "--host-root", t.TempDir(), "--target", driverDir})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Lstat(filepath.Join(driverDir, driverBinary)); err != nil {
		t.Fatalf("driver outside the host roots was touched: %v", err)
	}
}

func TestUninstallDriverRemovesMisplacedDriverDir(t *testing.T) {
	hostRoot := t.TempDir()
	driverDir := filepath.Join(hostRoot, misplacedDriverDirName)
	installDriverIn(t, driverDir)

	if err := uninstallDriver(hostRoot, driverDir); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	expectAbsent(t, driverDir)
}

func TestUninstallDriverMissingDriverIsNoOp(t *testing.T) {
	hostRoot := t.TempDir()

	for _, driverDir := range []string{
		filepath.Join(hostRoot, driverDirName),
		filepath.Join(hostRoot, "no", "such", "plugins", driverDirName),
	} {
		if err := uninstallDriver(hostRoot, driverDir); err != nil {
			t.Fatalf("uninstallDriver(%s): %v", driverDir, err)
		}
	}
}

func TestUninstallDriverKeepsForeignFiles(t *testing.T) {
	hostRoot, driverDir := installedDriver(t)
	foreign := filepath.Join(driverDir, "other")
	if err := os.WriteFile(foreign, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := uninstallDriver(hostRoot, driverDir); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("foreign file was removed: %v", err)
	}
	expectAbsent(t, filepath.Join(driverDir, driverBinary))
	expectAbsent(t, filepath.Join(driverDir, tmpBinaryPrefix+"123456"))
}

func TestUninstallDriverRejectsUnexpectedBasename(t *testing.T) {
	hostRoot := t.TempDir()
	if err := uninstallDriver(hostRoot, filepath.Join(hostRoot, "plugins")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestUninstallDriverRemovesSymlinkedDriverDir(t *testing.T) {
	hostRoot := t.TempDir()
	linkedDir := filepath.Join(hostRoot, "elsewhere")
	victim := filepath.Join(linkedDir, driverBinary)
	if err := os.Mkdir(linkedDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	link := filepath.Join(hostRoot, driverDirName)
	if err := os.Symlink(linkedDir, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := uninstallDriver(hostRoot, link); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	expectAbsent(t, link)
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("file behind the symlink was removed: %v", err)
	}
}

func TestUninstallDriverFollowsRelativeSymlinkOnThePath(t *testing.T) {
	hostRoot := t.TempDir()
	driverDir := filepath.Join(hostRoot, "real", "plugins", driverDirName)
	installDriverIn(t, driverDir)
	if err := os.Symlink(filepath.Join("real", "plugins"), filepath.Join(hostRoot, "linked")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := uninstallDriver(hostRoot, filepath.Join(hostRoot, "linked", driverDirName)); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	expectAbsent(t, driverDir)
}

// An absolute link resolves against the container's filesystem, not the host's, so following it would report an
// installed driver as absent.
func TestUninstallDriverFailsOnSymlinkItCannotFollow(t *testing.T) {
	for name, linkTarget := range map[string]string{
		"absolute":            "/somewhere/on/the/host",
		"leaves the host dir": filepath.Join("..", "outside"),
	} {
		t.Run(name, func(t *testing.T) {
			hostRoot := t.TempDir()
			if err := os.Symlink(linkTarget, filepath.Join(hostRoot, "plugins")); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			if err := uninstallDriver(hostRoot, filepath.Join(hostRoot, "plugins", driverDirName)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}
