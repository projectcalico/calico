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

// Package createvm creates the CI GCE VM from the ci-base image — docker, go,
// kind, kubectl and gh prebaked, so no startup script — and writes its zone to
// ZONE_OUT for the next workflow step. It does not wait or SSH; the run step's
// connect is the readiness check. Config comes from env vars the workflow sets;
// the compute SA is a mounted key file (COMPUTE_SA_KEY) or its env var (see util).
package createvm

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/projectcalico/calico/toolchain/internal/scratchutils/gce"
	"github.com/projectcalico/calico/toolchain/internal/scratchutils/util"
)

// Run executes the createvm subcommand and returns its exit code.
func Run() int {
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "createvm: %v\n", err)
		return 1
	}
	return 0
}

func run(ctx context.Context) error {
	name := os.Getenv("VM_NAME")
	if name == "" {
		return fmt.Errorf("VM_NAME must be set")
	}
	// No default family. Families are per toolchain version
	// (ci-base-1-27-2-21-1-8), so a baked-in name goes stale at the next release,
	// and a stale family either stops resolving or, worse, resolves to an image
	// from a different Go line. The caller has to say which it wants.
	image := os.Getenv("GOOGLE_VM_IMAGE")
	family := os.Getenv("GOOGLE_VM_IMAGE_FAMILY")
	if image == "" && family == "" {
		return fmt.Errorf("set GOOGLE_VM_IMAGE to an exact image, or GOOGLE_VM_IMAGE_FAMILY to a family such as ci-base-1-27-2-21-1-8")
	}
	project := util.EnvOr("GCP_VM_PROJECT", "unique-caldron-775")
	zoneOut := util.EnvOr("ZONE_OUT", "/tmp/vm-zone")
	// Point ADC at the compute SA (mounted key file, or materialized from its env var).
	if err := util.SetupComputeADC(); err != nil {
		return err
	}

	maxRun, err := parseMaxRun(util.EnvOr("GOOGLE_VM_MAX_RUN_DURATION", "90m"))
	if err != nil {
		return err
	}
	diskGB, err := parseDiskGB(util.EnvOr("GOOGLE_VM_DISK_SIZE", "200GB"))
	if err != nil {
		return err
	}

	client, err := gce.New(ctx, project)
	if err != nil {
		return err
	}

	zones := strings.Fields(util.EnvOr("GOOGLE_VM_ZONES", "us-central1-a us-central1-b us-central1-c us-central1-f"))
	if len(zones) == 0 {
		return fmt.Errorf("GOOGLE_VM_ZONES is empty")
	}
	// A list, for falling back when one type is out of capacity; the single-type
	// variable is the default when it is unset.
	machineTypes := strings.Fields(os.Getenv("GOOGLE_VM_MACHINE_TYPES"))
	if len(machineTypes) == 0 {
		machineTypes = []string{util.EnvOr("GOOGLE_VM_MACHINE_TYPE", "n2-standard-16")}
	}
	iops, err := parseOptionalCount("GOOGLE_VM_DISK_PROVISIONED_IOPS")
	if err != nil {
		return err
	}
	throughput, err := parseOptionalCount("GOOGLE_VM_DISK_PROVISIONED_THROUGHPUT")
	if err != nil {
		return err
	}
	diskType := util.EnvOr("GOOGLE_VM_DISK_TYPE", "pd-ssd")
	if err := checkDiskPerformance(diskType, iops, throughput); err != nil {
		return err
	}
	labels, err := parseLabels(os.Getenv("GOOGLE_VM_LABELS"))
	if err != nil {
		return err
	}
	spot, err := parseProvisioningModel(util.EnvOr("GOOGLE_VM_PROVISIONING_MODEL", "STANDARD"))
	if err != nil {
		return err
	}
	// A rerun follows a preemption (runonvm's exit 75), so another spot machine
	// could go the same way; it gets an on-demand one.
	rerun, err := isRerun(os.Getenv("GOOGLE_VM_RUN_ATTEMPT"))
	if err != nil {
		return err
	}
	if spot && rerun {
		fmt.Printf("[createvm] attempt %s reruns a preempted run; creating on demand\n", os.Getenv("GOOGLE_VM_RUN_ATTEMPT"))
	}
	spot = spotFor(spot, rerun, labels)
	attempts := len(machineTypes) * len(zones)
	if spot {
		attempts *= 2
	}
	// Bound the whole create so an operation that never reaches DONE fails the step
	// instead of hanging it until the workflow's own timeout.
	ctx, cancel := context.WithTimeout(ctx, overallTimeout(attempts))
	defer cancel()

	cfg := gce.Config{
		Name:                      name,
		Zones:                     zones,
		MachineTypes:              machineTypes,
		DiskType:                  diskType,
		DiskSizeGB:                diskGB,
		DiskProvisionedIops:       iops,
		DiskProvisionedThroughput: throughput,
		// ci-base has the toolchain baked in (built by
		// toolchain/vm-images/ci-base/build-image.sh), so the VM boots ready and
		// the job does no installs. Override for stock Ubuntu. GOOGLE_VM_IMAGE
		// pins one exact image (e.g. ci-base-1-27-2-llvm21-1-8-9cc1214) so the
		// image can be rolled without rebuilding this binary; unset, the family
		// gives whatever is newest.
		Image:        os.Getenv("GOOGLE_VM_IMAGE"),
		ImageFamily:  util.EnvOr("GOOGLE_VM_IMAGE_FAMILY", "ci-base"),
		ImageProject: util.EnvOr("GOOGLE_VM_IMAGE_PROJECT", "unique-caldron-775"),
		MaxRun:       maxRun,
		Spot:         spot,
		Labels:       labels,
	}

	from := "family " + cfg.ImageFamily
	if cfg.Image != "" {
		from = "image " + cfg.Image
	}
	kind := ""
	if spot {
		kind = ", spot first"
	}
	fmt.Printf("[createvm] creating %s (%v%s) from %s in %s across %v\n", name, cfg.MachineTypes, kind, from, project, cfg.Zones)
	zone, err := client.Create(ctx, cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(zoneOut, []byte(zone), 0o644); err != nil {
		return fmt.Errorf("write zone to %s: %w", zoneOut, err)
	}
	// Readiness is the run step's job: runonvm must connect to ship and run anyway,
	// so that connect is the check.
	fmt.Printf("[createvm] %s created in %s (zone -> %s)\n", name, zone, zoneOut)
	return nil
}

// GCE's rules for a label key and value; a value may be empty.
var (
	labelKeyRe   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	labelValueRe = regexp.MustCompile(`^[a-z0-9_-]{0,63}$`)
)

// parseLabels merges GOOGLE_VM_LABELS ("key=value,key=value") over the defaults.
// The CI system passes what its billing reports group by, such as the run and
// step a machine was paid for, so they must already be valid GCE values.
func parseLabels(s string) (map[string]string, error) {
	labels := map[string]string{
		"ci-runner":   "true",
		"ci-project":  "kindrig",
		"ci-workflow": util.EnvOr("CI_WORKFLOW_LABEL", "unknown"),
	}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, fmt.Errorf("GOOGLE_VM_LABELS: %q is not key=value", pair)
		}
		labels[key] = value
	}
	// The defaults too: CI_WORKFLOW_LABEL comes from the caller as well.
	for key, value := range labels {
		if !labelKeyRe.MatchString(key) || !labelValueRe.MatchString(value) {
			return nil, fmt.Errorf("label %s=%q is not a GCE label (lowercase letters, digits, - and _)", key, value)
		}
	}
	if len(labels) > 64 {
		return nil, fmt.Errorf("GOOGLE_VM_LABELS: %d labels, more than the 64 GCE allows", len(labels))
	}
	return labels, nil
}

// parseProvisioningModel reports whether GOOGLE_VM_PROVISIONING_MODEL asks for a
// spot machine first. Anything else is refused rather than read as on-demand, so a
// typo cannot quietly cost the spot discount.
func parseProvisioningModel(model string) (bool, error) {
	switch strings.ToUpper(strings.TrimSpace(model)) {
	case "SPOT":
		return true, nil
	case "STANDARD":
		return false, nil
	}
	return false, fmt.Errorf("GOOGLE_VM_PROVISIONING_MODEL %q: want SPOT or STANDARD", model)
}

// spotFor is whether to create as spot: not for a rerun, which is labelled as the
// on-demand machine it is so billing still counts what spot cost the run.
func spotFor(spot, rerun bool, labels map[string]string) bool {
	if spot && rerun {
		labels["ci-provisioning"] = "standard"
		return false
	}
	return spot
}

// isRerun reports whether GOOGLE_VM_RUN_ATTEMPT, the caller's 0-based count of
// runs, is past the first. Unset is the first.
func isRerun(attempt string) (bool, error) {
	attempt = strings.TrimSpace(attempt)
	if attempt == "" {
		return false, nil
	}
	count, err := strconv.Atoi(attempt)
	if err != nil || count < 0 {
		return false, fmt.Errorf("GOOGLE_VM_RUN_ATTEMPT %q: want a run count from 0", attempt)
	}
	return count > 0, nil
}

// parseMaxRun parses the VM's reclaim deadline. Non-positive is rejected rather
// than passed on: instanceSpec omits the whole Scheduling block when MaxRun is not
// positive, so "0s" would create a VM with no deadline at all -- and deletevm
// returning 0 on any failure assumes that deadline is there to catch it.
func parseMaxRun(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("GOOGLE_VM_MAX_RUN_DURATION %q: %w", s, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("GOOGLE_VM_MAX_RUN_DURATION %q: must be positive", s)
	}
	return d, nil
}

// parseDiskGB accepts "200GB", "200G", or "200" and returns the GB count.
func parseDiskGB(s string) (int64, error) {
	// Errors quote s, not trimmed: report what the caller actually set.
	trimmed := strings.TrimSpace(strings.ToUpper(s))
	trimmed = strings.TrimSuffix(strings.TrimSuffix(trimmed, "GB"), "G")
	n, err := strconv.ParseInt(strings.TrimSpace(trimmed), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("GOOGLE_VM_DISK_SIZE %q: want e.g. 200GB: %w", s, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("GOOGLE_VM_DISK_SIZE %q: must be positive", s)
	}
	return n, nil
}

// parseOptionalCount reads a positive integer from env var name; unset or empty is
// zero, which leaves the setting to GCE.
func parseOptionalCount(name string) (int64, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s %q: want a whole number: %w", name, v, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("%s %q: must be positive", name, v)
	}
	return n, nil
}

// checkDiskPerformance refuses provisioned performance a disk type does not take,
// which GCE would otherwise reject on every attempt in turn.
func checkDiskPerformance(diskType string, iops, throughput int64) error {
	hyperdisk := strings.HasPrefix(diskType, "hyperdisk-")
	if iops > 0 && !hyperdisk && diskType != "pd-extreme" {
		return fmt.Errorf("GOOGLE_VM_DISK_PROVISIONED_IOPS needs a hyperdisk or pd-extreme disk, not %s", diskType)
	}
	if throughput > 0 && !hyperdisk {
		return fmt.Errorf("GOOGLE_VM_DISK_PROVISIONED_THROUGHPUT needs a hyperdisk disk, not %s", diskType)
	}
	return nil
}

// overallTimeout budgets every machine-type-and-zone attempt in full; counting less
// leaves the last attempts unmade. The minute covers client setup.
func overallTimeout(attempts int) time.Duration {
	return time.Duration(attempts)*gce.AttemptTimeout + time.Minute
}
