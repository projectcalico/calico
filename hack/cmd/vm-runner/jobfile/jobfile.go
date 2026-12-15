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

// Package jobfile is the jobs file that `vm-runner run` reads: the contract
// between vm-runner and the tools that plan a lane's jobs.
package jobfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"
)

// Job is one entry of the jobs file: what to run on a VM and what it leaves.
type Job struct {
	ID string `json:"id"`
	// Command is an argv; vm-runner shell-quotes each element for the VM.
	Command        []string `json:"command"`
	TimeoutMinutes int      `json:"timeoutMinutes"`
	// Outputs are directories on the VM, relative to the home directory, whose
	// contents are copied to <artifacts>/<id>/.
	Outputs []string `json:"outputs,omitempty"`
	MemoKey string   `json:"memoKey,omitempty"`
	// MachineTypes, in order of preference, restricts the VMs the job runs on.
	MachineTypes []string `json:"machineTypes,omitempty"`
	// MemoLogVerdict lets a pass read from the log, without fetched reports,
	// be memoised.
	MemoLogVerdict bool `json:"memoLogVerdict,omitempty"`
	// LogSummaries is how many end-of-run summary lines a finished run
	// prints, one per test suite it runs; default 1.
	LogSummaries int `json:"logSummaries,omitempty"`
	// DirtiesVM says the job leaves host state the clean script can't undo,
	// so its VM is retired rather than reused.
	DirtiesVM bool `json:"dirtiesVM,omitempty"`
	// ReportPrefix starts the names of the JUnit reports vm-runner writes for
	// the job, for report tooling that sorts suites by file name.
	ReportPrefix string `json:"reportPrefix,omitempty"`
}

func (j Job) Timeout() time.Duration {
	return time.Duration(j.TimeoutMinutes) * time.Minute
}

// Load reads and validates a jobs file.  An unknown field is an error, so a
// misspelt one isn't silently dropped.
func Load(path string) ([]Job, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var jobs []Job
	if err := dec.Decode(&jobs); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("parsing %s: data after the job list", path)
	}
	return jobs, Validate(jobs)
}

// Write validates jobs and writes them as a jobs file.
func Write(path string, jobs []Job) error {
	if err := Validate(jobs); err != nil {
		return err
	}
	data, err := json.MarshalIndent(jobs, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

var jobIDRE = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)

func Validate(jobs []Job) error {
	seen := map[string]bool{}
	logNames := map[string]string{}
	for _, j := range jobs {
		switch {
		case j.ID == "":
			return fmt.Errorf("a job has no id")
		case !jobIDRE.MatchString(j.ID):
			return fmt.Errorf("job id %q: want letters, digits, '_', '-' or '.', not leading '.'", j.ID)
		case seen[j.ID]:
			return fmt.Errorf("job id %q appears twice", j.ID)
		case len(j.Command) == 0:
			return fmt.Errorf("job %q has no command", j.ID)
		case j.TimeoutMinutes <= 0:
			return fmt.Errorf("job %q has no timeout", j.ID)
		}
		if other, ok := logNames[LogID(j.ID)]; ok {
			return fmt.Errorf("job ids %q and %q share the log name test-%s.log", other, j.ID, LogID(j.ID))
		}
		logNames[LogID(j.ID)] = j.ID
		seen[j.ID] = true
	}
	return nil
}

// LogID is the NNN of test-NNN.log: a zero-padded number, or the id
// itself.
func LogID(id string) string {
	var n int
	if _, err := fmt.Sscanf(id, "%d", &n); err == nil && fmt.Sprint(n) == id {
		return fmt.Sprintf("%03d", n)
	}
	return id
}
