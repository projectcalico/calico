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

func installedDriver(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), driverDirName)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for _, name := range []string{driverBinary, tmpBinaryPrefix + "123456"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("driver"), 0o550); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestUninstallRemovesEveryTarget(t *testing.T) {
	dirs := []string{installedDriver(t), installedDriver(t)}

	cmd := NewCommand()
	cmd.SetArgs([]string{"uninstall", "--target", dirs[0], "--target", dirs[1]})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	for _, dir := range dirs {
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("driver dir %s still present, lstat err = %v", dir, err)
		}
	}
}

func TestUninstallRequiresTarget(t *testing.T) {
	cmd := NewCommand()
	cmd.SetArgs([]string{"uninstall"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error")
	}
}

func TestUninstallDriverRemovesMisplacedDriverDir(t *testing.T) {
	dir := filepath.Join(filepath.Dir(installedDriver(t)), misplacedDriverDirName)
	if err := os.Rename(filepath.Join(filepath.Dir(dir), driverDirName), dir); err != nil {
		t.Fatalf("rename: %v", err)
	}

	if err := uninstallDriver(dir); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("driver dir still present, lstat err = %v", err)
	}
}

func TestUninstallDriverMissingDriverIsNoOp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), driverDirName)

	if err := uninstallDriver(dir); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
}

func TestUninstallDriverKeepsForeignFiles(t *testing.T) {
	dir := installedDriver(t)
	foreign := filepath.Join(dir, "other")
	if err := os.WriteFile(foreign, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := uninstallDriver(dir); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("foreign file was removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, driverBinary)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("driver still present, lstat err = %v", err)
	}
}

func TestUninstallDriverRejectsUnexpectedBasename(t *testing.T) {
	if err := uninstallDriver(t.TempDir()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestUninstallDriverRefusesSymlink(t *testing.T) {
	real := t.TempDir()
	victim := filepath.Join(real, driverBinary)
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	link := filepath.Join(t.TempDir(), driverDirName)
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := uninstallDriver(link); err == nil {
		t.Fatal("expected an error for a symlinked driver dir")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("file behind the symlink was removed: %v", err)
	}
}
