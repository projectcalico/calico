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

package job

import (
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/jobfile"
)

// Job is the jobs file's entry.
type Job = jobfile.Job

// Outcome of a job attempt or a job.
type Outcome string

const (
	OutcomePass      Outcome = "pass"
	OutcomeFail      Outcome = "fail"
	OutcomeTimeout   Outcome = "timeout"
	OutcomePreempted Outcome = "preempted"
	OutcomeVMLost    Outcome = "vm-lost"
	OutcomeLost      Outcome = "lost"
	OutcomeNotRun    Outcome = "not-run"
)

// IsLoss is true for an attempt that moves its job to the next attempt.
func (o Outcome) IsLoss() bool {
	return o == OutcomePreempted || o == OutcomeVMLost
}

// Attempt records one run of a job on one VM.
type Attempt struct {
	VM          string      `json:"vm"`
	Region      string      `json:"region"`
	Zone        string      `json:"zone"`
	Model       cloud.Model `json:"model"`
	MachineType string      `json:"machineType"`
	Start       time.Time   `json:"start"`
	End         time.Time   `json:"end"`
	Outcome     Outcome     `json:"outcome"`
	Reason      string      `json:"reason,omitempty"`
	// PreemptedAt is set when GCE recorded a preemption.
	PreemptedAt *time.Time `json:"preemptedAt,omitempty"`
}

// Record is a job's line in vm-runner.json.
type Record struct {
	ID       string    `json:"id"`
	Outcome  Outcome   `json:"outcome"`
	Reason   string    `json:"reason,omitempty"`
	Attempts []Attempt `json:"attempts"`
}

// Run identifies one attempt of a job on a VM.
type Run struct {
	Job     Job
	Attempt int
}

// Status of a job attempt on its VM.
type Status struct {
	State StatusState
	RC    int
}

type StatusState string

const (
	Running StatusState = "running"
	Done    StatusState = "done"
	// Gone means the job's process is gone without writing rc.
	Gone StatusState = "gone"
	// Unstarted means the attempt was claimed but the job never launched,
	// e.g. SSH dropped mid-Start.
	Unstarted StatusState = "unstarted"
)

const (
	ReasonNoCapacity   = "no capacity"
	ReasonRejected     = "VM creation rejected: "
	ReasonSetupsFailed = "VM setup: "
)

// Parenthesised is " (reason)", or nothing for no reason, for log lines.
func Parenthesised(reason string) string {
	if reason == "" {
		return ""
	}
	return " (" + reason + ")"
}
