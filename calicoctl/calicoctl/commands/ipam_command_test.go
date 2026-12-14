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

package commands

import "testing"

// releaseFlagCase is one set of ipam release flags and whether cobra's flag groups accept it.
type releaseFlagCase struct {
	name    string
	args    []string
	wantErr bool
}

// ipam release needs exactly one of --ip and --from-report, so a run that names no target fails as a usage error.
func TestIPAMReleaseNeedsOneTarget(t *testing.T) {
	cases := []releaseFlagCase{
		{name: "no target", args: nil, wantErr: true},
		{name: "both targets", args: []string{"--ip", "10.0.0.1", "--from-report", "report.json"}, wantErr: true},
		{name: "an address", args: []string{"--ip", "10.0.0.1"}, wantErr: false},
		{name: "a report", args: []string{"--from-report", "report.json"}, wantErr: false},
	}
	for _, tc := range cases {
		cmd := newIPAMReleaseCommand()
		if err := cmd.ParseFlags(tc.args); err != nil {
			t.Fatalf("%s: parsing flags: %v", tc.name, err)
		}
		err := cmd.ValidateFlagGroups()
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: ValidateFlagGroups() error = %v, want error %v", tc.name, err, tc.wantErr)
		}
	}
}
