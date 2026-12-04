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
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallDriverCopiesRunningBinary(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "uds")

	if err := installDriver(dst); err != nil {
		t.Fatalf("installDriver: %v", err)
	}

	// Destination must be byte-identical to the source so argv[0]
	// dispatch routes kubelet's "uds <args>" into the same binary.
	src, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	srcBytes, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read src: %v", err)
	}
	dstBytes, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if !bytes.Equal(srcBytes, dstBytes) {
		t.Fatalf("dst (%d bytes) does not match src (%d bytes)", len(dstBytes), len(srcBytes))
	}

	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("stat dst: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o550 {
		t.Errorf("dst permissions = %#o, want 0550", mode)
	}
}

func TestInstallDriverRequiresTarget(t *testing.T) {
	if err := installDriver(""); err == nil {
		t.Fatal("expected error when target is empty")
	}
}

func TestInstallDriverRejectsNonUdsBasename(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "policysync")
	if err := installDriver(dst); err == nil {
		t.Fatal("expected error when target basename is not \"uds\"")
	}
}

func TestInstallDriverOverwritesExistingFile(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "uds")
	if err := os.WriteFile(dst, []byte("stale"), 0o644); err != nil {
		t.Fatalf("seed dst: %v", err)
	}

	if err := installDriver(dst); err != nil {
		t.Fatalf("installDriver: %v", err)
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if bytes.Equal(got, []byte("stale")) {
		t.Fatal("install did not overwrite existing file")
	}
}

// installedDriver creates a plugin directory holding the driver as an earlier
// release would have left it, and returns the driver directory.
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

const defaultKubeletDir = "/var/lib/kubelet"

// hostProcDir creates a host /proc mount for a node whose kubelet runs in
// kubeletDir. Its only pod has a nodeagent/uds volume directory if inUse is
// set, which is not mounted, as after a node reboot.
func hostProcDir(t *testing.T, kubeletDir string, inUse bool) string {
	t.Helper()
	hostProc := t.TempDir()
	hostRoot := filepath.Join(hostProc, "1", "root")
	podDir := filepath.Join(kubeletDir, "pods", testUID)
	tokenVolume := filepath.Join(podDir, "volumes", "kubernetes.io~projected", "kube-api-access")

	volumeDirs := []string{tokenVolume}
	if inUse {
		volumeDirs = append(volumeDirs, filepath.Join(podDir, "volumes", driverDirName, "policysync"))
	}
	for _, volumeDir := range volumeDirs {
		if err := os.MkdirAll(filepath.Join(hostRoot, volumeDir), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	mountInfo := "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"300 22 0:50 / " + tokenVolume + " rw,relatime shared:90 - tmpfs tmpfs rw\n"
	if err := os.WriteFile(filepath.Join(hostProc, "1", "mountinfo"), []byte(mountInfo), 0o644); err != nil {
		t.Fatalf("write mountinfo: %v", err)
	}
	return hostProc
}

func TestUninstallDriverRemovesDriverDir(t *testing.T) {
	dir := installedDriver(t)

	if err := uninstallDriver(dir, hostProcDir(t, defaultKubeletDir, false)); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("driver dir still present, lstat err = %v", err)
	}
}

func TestUninstallDriverReplacesDriverWhileInUse(t *testing.T) {
	dir := installedDriver(t)

	if err := uninstallDriver(dir, hostProcDir(t, defaultKubeletDir, true)); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, driverBinary))
	if err != nil {
		t.Fatalf("driver was removed while a pod still mounts it: %v", err)
	}
	if bytes.Equal(got, []byte("driver")) {
		t.Fatal("in-use driver was not replaced with the running binary")
	}
}

// Kubelet can mount a volume after the driver was found unused; the driver
// must then be put back, or the volume could never be unmounted.
func TestUninstallDriverRestoresDriverMountedDuringRemoval(t *testing.T) {
	dir := installedDriver(t)
	hostProc := hostProcDir(t, defaultKubeletDir, false)
	afterDriverRemoved = func() {
		volumeDir := filepath.Join(hostProc, "1", "root", defaultKubeletDir, "pods", testUID, "volumes", driverDirName, "policysync")
		if err := os.MkdirAll(volumeDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	t.Cleanup(func() { afterDriverRemoved = func() {} })

	if err := uninstallDriver(dir, hostProc); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, driverBinary)); err != nil {
		t.Fatalf("driver was not restored: %v", err)
	}
}

// A node whose driver directory holds no driver must not get one, even with a
// pod that declares the volume.
func TestUninstallDriverNeverInstallsMissingBinary(t *testing.T) {
	dir := filepath.Join(t.TempDir(), driverDirName)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := uninstallDriver(dir, hostProcDir(t, defaultKubeletDir, true)); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, driverBinary)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("driver was installed, lstat err = %v", err)
	}
}

func TestUninstallDriverMissingDriverIsNoOp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), driverDirName)

	if err := uninstallDriver(dir, hostProcDir(t, defaultKubeletDir, false)); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
}

func TestUninstallDriverKeepsForeignFiles(t *testing.T) {
	dir := installedDriver(t)
	foreign := filepath.Join(dir, "other")
	if err := os.WriteFile(foreign, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := uninstallDriver(dir, hostProcDir(t, defaultKubeletDir, false)); err != nil {
		t.Fatalf("uninstallDriver: %v", err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("foreign file was removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, driverBinary)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("driver still present, lstat err = %v", err)
	}
}

func TestUninstallDriverRejectsBadArguments(t *testing.T) {
	hostProc := hostProcDir(t, defaultKubeletDir, false)
	for name, tc := range map[string]struct{ target, hostProc string }{
		"empty target":        {"", hostProc},
		"empty host proc":     {filepath.Join(t.TempDir(), driverDirName), ""},
		"unexpected basename": {t.TempDir(), hostProc},
	} {
		t.Run(name, func(t *testing.T) {
			if err := uninstallDriver(tc.target, tc.hostProc); err == nil {
				t.Fatal("expected an error")
			}
		})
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

	if err := uninstallDriver(link, hostProcDir(t, defaultKubeletDir, false)); err == nil {
		t.Fatal("expected an error for a symlinked driver dir")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("file behind the symlink was removed: %v", err)
	}
}

// The driver must be kept whenever it cannot be shown to be unused.
func TestUninstallDriverKeepsDriverWhenUseIsUnknown(t *testing.T) {
	for name, hostProc := range map[string]func(t *testing.T) string{
		"host proc is missing": func(t *testing.T) string {
			return filepath.Join(t.TempDir(), "missing")
		},
		"no pod volume is mounted": func(t *testing.T) string {
			hostProc := hostProcDir(t, defaultKubeletDir, false)
			if err := os.WriteFile(filepath.Join(hostProc, "1", "mountinfo"), nil, 0o644); err != nil {
				t.Fatalf("write mountinfo: %v", err)
			}
			return hostProc
		},
		"kubelet runs in another directory": func(t *testing.T) string {
			hostProc := hostProcDir(t, "/var/lib/k0s/kubelet", true)
			unusedPodsDir := filepath.Join(hostProc, "1", "root", defaultKubeletDir, "pods")
			if err := os.MkdirAll(unusedPodsDir, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			return hostProc
		},
		"a pod's volumes cannot be read": func(t *testing.T) string {
			if os.Geteuid() == 0 {
				t.Skip("root can read any directory")
			}
			hostProc := hostProcDir(t, defaultKubeletDir, true)
			driverVolumes := filepath.Join(hostProc, "1", "root", defaultKubeletDir, "pods", testUID, "volumes", driverDirName)
			if err := os.Chmod(driverVolumes, 0); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(driverVolumes, 0o755) })
			return hostProc
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := installedDriver(t)

			if err := uninstallDriver(dir, hostProc(t)); err != nil {
				t.Fatalf("uninstallDriver: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, driverBinary)); err != nil {
				t.Fatalf("driver was removed without knowing whether it is in use: %v", err)
			}
		})
	}
}

const (
	testUID      = "20154c76-bf4e-11e7-8a7e-080027631ab3"
	testOtherUID = "2dc75e9a-cbec-11e7-b158-0800270da466"
)

func volumeDir(root, uid string) string {
	return root + "/pods/" + uid + "/volumes/nodeagent~uds/test-volume"
}

func TestCheckValidMountOptsAcceptsKubeletOptions(t *testing.T) {
	for _, uid := range []string{testUID, "0c6d6e1d9b3c4c2e8f0a1b2c3d4e5f60"} {
		opts := `{"kubernetes.io/pod.uid":"` + uid + `","kubernetes.io/pod.name":"p","kubernetes.io/pod.namespace":"ns","kubernetes.io/serviceAccount.name":"sa"}`
		c, path, ok := checkValidMountOpts(volumeDir("/var/lib/kubelet", uid), opts)
		if !ok {
			t.Fatalf("uid %q: expected valid opts", uid)
		}
		if path != uid || c.UID != uid || c.Workload != "p" || c.Namespace != "ns" || c.ServiceAccount != "sa" {
			t.Errorf("uid %q: unexpected result path=%q creds=%+v", uid, path, c)
		}
	}
}

func TestCheckValidMountOptsRejectsUIDNotMatchingDir(t *testing.T) {
	for _, uid := range []string{"", "x", testOtherUID} {
		opts := `{"kubernetes.io/pod.uid":"` + uid + `"}`
		if _, _, ok := checkValidMountOpts(volumeDir("/var/lib/kubelet", testUID), opts); ok {
			t.Errorf("uid %q: expected rejection", uid)
		}
	}
}

func TestCheckValidMountOptsUsesExactKeys(t *testing.T) {
	opts := `{"kubernetes.io/pod.uid":"` + testUID + `",` +
		`"kubernetes.io/pod.name":"p","kubernetes.io/pod.namespace":"ns","kubernetes.io/serviceAccount.name":"sa",` +
		`"Kubernetes.io/pod.uid":"` + testOtherUID + `",` +
		`"Kubernetes.io/pod.name":"other","Kubernetes.io/pod.namespace":"other","Kubernetes.io/serviceAccount.name":"other"}`
	c, path, ok := checkValidMountOpts(volumeDir("/var/lib/kubelet", testUID), opts)
	if !ok {
		t.Fatal("expected valid opts")
	}
	if path != testUID || c.Workload != "p" || c.Namespace != "ns" || c.ServiceAccount != "sa" {
		t.Errorf("non-exact keys used: path=%q creds=%+v", path, c)
	}
}

func TestPodUIDFromDir(t *testing.T) {
	for _, root := range []string{
		"/var/lib/kubelet",
		"/var/snap/microk8s/common/var/lib/kubelet",
		"/var/lib/k0s/kubelet",
		"/data/custom-kubelet",
	} {
		for _, dir := range []string{volumeDir(root, testUID), volumeDir(root, testUID) + "/"} {
			if uid, err := podUIDFromDir(dir); err != nil || uid != testUID {
				t.Errorf("podUIDFromDir(%q) = %q, %v", dir, uid, err)
			}
		}
	}

	for _, dir := range []string{
		"",
		"/",
		"/var/lib/kubelet/pods/" + testUID,
		"/var/lib/kubelet/pods/" + testUID + "/volumes/other~driver/test-volume",
		"/var/lib/kubelet/notpods/" + testUID + "/volumes/nodeagent~uds/test-volume",
		volumeDir("/var/lib/kubelet", ".."),
		volumeDir("/var/lib/kubelet", "------------------------------------"),
		volumeDir("/var/lib/kubelet", "0c6d6e1d9b3c4c2e8f0a1b2c3d4e5f6"),
	} {
		if uid, err := podUIDFromDir(dir); err == nil {
			t.Errorf("podUIDFromDir(%q) = %q, expected error", dir, uid)
		}
	}
}

func TestUnmountCleansUpUnderAnyKubeletRoot(t *testing.T) {
	useTempConfiguration(t)
	for _, root := range []string{"/var/lib/kubelet", "/var/snap/microk8s/common/var/lib/kubelet", "/var/lib/k0s/kubelet"} {
		workloadDir := filepath.Join(configuration.NodeAgentWorkloadHomeDir, testUID)
		credsFile := filepath.Join(configuration.NodeAgentCredentialsHomeDir, testUID+".json")
		if err := os.MkdirAll(workloadDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(credsFile, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := unmount(volumeDir(root, testUID)); err != nil {
			t.Fatalf("root %q: unmount: %v", root, err)
		}
		for _, p := range []string{workloadDir, credsFile} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("root %q: %s not removed", root, p)
			}
		}
	}
}

func useTempConfiguration(t *testing.T) {
	home := t.TempDir()
	prev := configuration
	configuration = &ConfigurationOptions{
		NodeAgentManagementHomeDir:  home,
		NodeAgentWorkloadHomeDir:    filepath.Join(home, "mount"),
		NodeAgentCredentialsHomeDir: filepath.Join(home, "creds"),
		LogLevel:                    LOG_LEVEL_WARN,
	}
	if err := os.MkdirAll(configuration.NodeAgentCredentialsHomeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { configuration = prev })
}

func TestPathUnder(t *testing.T) {
	if p, err := pathUnder("/var/run/nodeagent/mount", "abc"); err != nil || p != "/var/run/nodeagent/mount/abc" {
		t.Errorf("pathUnder valid: got %q, %v", p, err)
	}
	for _, elem := range []string{"", ".", "..", "../x", "a/b", "/etc"} {
		if _, err := pathUnder("/var/run/nodeagent/mount", elem); err == nil {
			t.Errorf("pathUnder(%q): expected error", elem)
		}
	}
}
