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

package scenarios

import (
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

const (
	upgradeCron = "../../../../../.argoci/cron/e2e-upgrade.yaml"
	oneOffCron  = "../../../../../.argoci/cron/e2e-upgrade-oneoff.yaml"
)

var defaultStreamRE = regexp.MustCompile(`RELEASE_STREAM="\$\{RELEASE_STREAM:-(v[0-9]+\.[0-9]+)\}"`)

type cronEnv []struct{ Name, Value string }

type cronFile struct {
	GlobalPrologue string `json:"globalPrologue"`
	Steps          []struct {
		Name   string  `json:"name"`
		Env    cronEnv `json:"env"`
		Matrix []struct {
			Name string  `json:"name"`
			Env  cronEnv `json:"env"`
		} `json:"matrix"`
	} `json:"steps"`
}

// cell is one matrix entry's effective environment.
type cell struct {
	name string
	env  map[string]string
}

func (c cell) stream() string   { return c.env["RELEASE_STREAM"] }
func (c cell) downgrades() bool { return c.env["DOWNGRADE_RELEASE_STREAM"] != "" }
func (c cell) runs(s *upgrade.Scenario) bool {
	return slices.Contains(s.From, c.stream()) && c.downgrades() == s.Downgrade
}

// cronCells reads a condensed cron's cells; ok is false when the file doesn't
// exist, since repos sharing this code don't all run the upgrade crons.
func cronCells(t *testing.T, path string) (cells []cell, ok bool) {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var f cronFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	m := defaultStreamRE.FindStringSubmatch(f.GlobalPrologue)
	if m == nil {
		t.Fatalf("no RELEASE_STREAM default in %s's globalPrologue; has its format changed?", path)
	}
	for _, st := range f.Steps {
		for _, mx := range st.Matrix {
			env := map[string]string{"RELEASE_STREAM": m[1]}
			for _, e := range append(append(cronEnv{}, st.Env...), mx.Env...) {
				env[e.Name] = e.Value
			}
			cells = append(cells, cell{name: st.Name + "-" + mx.Name, env: env})
		}
	}
	return cells, true
}

// A scenario no cell selects never runs. Delete it, or move From forward if it
// still applies. One-off scenarios run only from the one-off cron, and
// downgrade scenarios only on cells that downgrade.
func TestEveryScenarioRunsSomewhere(t *testing.T) {
	weekly, ok := cronCells(t, upgradeCron)
	if !ok {
		t.Skipf("no upgrade cron at %s", upgradeCron)
	}
	oneOff, _ := cronCells(t, oneOffCron)
	scenarios := upgrade.Registered()
	if len(scenarios) == 0 {
		t.Fatal("no scenarios registered")
	}
	for _, s := range scenarios {
		cells, file := weekly, upgradeCron
		if s.OneOff {
			cells, file = oneOff, oneOffCron
		}
		if !slices.ContainsFunc(cells, func(c cell) bool { return c.runs(s) }) {
			t.Errorf("scenario %s (from %v, downgrade=%v) matches no cell in %s", s.Name, s.From, s.Downgrade, file)
		}
	}
}

// The one-off cron's cells must be marked as such, or they'd skip every one-off
// scenario; the weekly cron's mustn't be, or they'd run them every week.
func TestOneOffSwitchOnlyInOneOffCron(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{{upgradeCron, false}, {oneOffCron, true}} {
		data, err := os.ReadFile(tc.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("reading %s: %v", tc.path, err)
		}
		if got := regexp.MustCompile(`(?m)^\s*export E2E_UPGRADE_ONEOFF=true$`).Match(data); got != tc.want {
			t.Errorf("%s exports E2E_UPGRADE_ONEOFF=true: %v, want %v", tc.path, got, tc.want)
		}
	}
}
