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
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/cloud"
	"github.com/projectcalico/calico/hack/cmd/vm-runner/internal/job"
)

// runSummary is vm-runner.json.
type runSummary struct {
	Profile string       `json:"profile"`
	Run     string       `json:"run"`
	Lane    string       `json:"lane"`
	Start   time.Time    `json:"start"`
	End     time.Time    `json:"end"`
	Jobs    []job.Record `json:"jobs"`
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// preemptLines are the FV-PREEMPT lines log mining reads, one per lost attempt.
func preemptLines(run, lane string, jobs []job.Record) []string {
	var lines []string
	for _, j := range jobs {
		for i, a := range j.Attempts {
			if !a.Outcome.IsLoss() {
				continue
			}
			outcome := "lost"
			switch {
			case j.Outcome == job.OutcomeNotRun:
				outcome = notRunOutcome(j.Reason)
			case i+1 < len(j.Attempts) && j.Outcome == job.OutcomePass:
				outcome = "retried-pass"
			case i+1 < len(j.Attempts) && j.Outcome != job.OutcomeLost:
				outcome = "retried-fail"
			}
			at := "unknown"
			if a.PreemptedAt != nil {
				at = a.PreemptedAt.UTC().Format(time.RFC3339)
			}
			lines = append(lines, fmt.Sprintf("FV-PREEMPT run=%s lane=%s batch=%s vm=%s type=%s zone=%s at=%s outcome=%s",
				run, lane, j.ID, a.VM, a.MachineType, a.Zone, at, outcome))
		}
	}
	return lines
}

// notRunOutcome uses the FV-PREEMPT vocabulary, which log mining reads.
func notRunOutcome(reason string) string {
	switch {
	case strings.HasPrefix(reason, job.ReasonSetupsFailed):
		return "setup-failed"
	case strings.HasPrefix(reason, job.ReasonRejected):
		return "rejected"
	case reason == job.ReasonNoCapacity:
		return "no-capacity"
	}
	return "no-time"
}

// writeCapacityJSON writes fv-capacity.json: the capacity scores the lane
// recorded before the run ("<type> <zone> <obtainability> <uptime>" lines),
// joined with what happened to each job.
func writeCapacityJSON(path, scoresPath, run, lane string, jobs []job.Record) error {
	type score struct {
		Type           string `json:"type"`
		Zone           string `json:"zone"`
		Obtainability  any    `json:"obtainability"`
		EstimatedUptim string `json:"estimated_uptime"`
	}
	type batch struct {
		Batch       string      `json:"batch"`
		VM          string      `json:"vm"`
		Zone        string      `json:"zone"`
		Model       cloud.Model `json:"model"`
		MachineType string      `json:"type"`
		Outcome     job.Outcome `json:"outcome"`
	}
	out := struct {
		Run     string  `json:"run"`
		Lane    string  `json:"lane"`
		Scores  []score `json:"scores"`
		Batches []batch `json:"batches"`
	}{Run: run, Lane: lane, Scores: []score{}, Batches: []batch{}}
	if scoresPath != "" {
		if f, err := os.Open(scoresPath); err == nil {
			s := bufio.NewScanner(f)
			for s.Scan() {
				fields := strings.Fields(s.Text())
				if len(fields) < 4 {
					continue
				}
				var obt any = fields[2]
				var v float64
				if _, err := fmt.Sscanf(fields[2], "%g", &v); err == nil {
					obt = v
				}
				out.Scores = append(out.Scores, score{Type: fields[0], Zone: fields[1], Obtainability: obt, EstimatedUptim: fields[3]})
			}
			_ = f.Close()
		}
	}
	for _, j := range jobs {
		for _, a := range j.Attempts {
			out.Batches = append(out.Batches, batch{Batch: j.ID, VM: a.VM, Zone: a.Zone, Model: a.Model, MachineType: a.MachineType, Outcome: a.Outcome})
		}
	}
	return writeJSON(path, out)
}
