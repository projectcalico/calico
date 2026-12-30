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

package capability

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
)

// TestMain shortens the retry window so a declared probe that keeps failing
// costs the suite milliseconds rather than the production 30 seconds.
func TestMain(m *testing.M) {
	retryWindow = 200 * time.Millisecond
	retryInterval = time.Millisecond
	os.Exit(m.Run())
}

// scriptedProbe answers from a fixed list of outcomes, repeating the last one,
// and counts how often the check asked.
type scriptedProbe struct {
	outcomes []scriptedOutcome
	calls    int
}

// scriptedOutcome is one answer a scriptedProbe gives.
type scriptedOutcome struct {
	found finding
	err   error
}

func (s *scriptedProbe) probe(context.Context, *Cluster) (finding, error) {
	o := s.outcomes[min(s.calls, len(s.outcomes)-1)]
	s.calls++
	return o.found, o.err
}

// withProbe swaps in a scripted probe for one capability for the rest of the test.
func withProbe(t *testing.T, c Capability, outcomes ...scriptedOutcome) *scriptedProbe {
	t.Helper()
	s := &scriptedProbe{outcomes: outcomes}
	orig := probes[c]
	probes[c] = s.probe
	t.Cleanup(func() { probes[c] = orig })
	return s
}

// iptablesCluster is an operator-installed cluster with the iptables dataplane.
func iptablesCluster(t *testing.T) *Cluster {
	return fakeCluster(t, operatorInstall(operatorv1.LinuxDataplaneIptables))
}

// checkDeclaringBGP runs the check on iptablesCluster for a lane declaring BGP.
func checkDeclaringBGP(t *testing.T) *Result {
	return Check(context.Background(), iptablesCluster(t), Declarations{BGP: {"cluster/routing/bgp.yaml"}})
}

var errTransient = errors.New("the server is currently unable to handle the request")

func TestCheckRetriesADeclaredProbeThatErrorsThenAnswers(t *testing.T) {
	p := withProbe(t, BGP, scriptedOutcome{err: errTransient}, scriptedOutcome{err: errTransient}, scriptedOutcome{found: present("BIRD is running")})

	result := checkDeclaringBGP(t)

	if result.Failed() {
		t.Errorf("a transient probe error failed the lane:\n%s", result.Summary())
	}
	if p.calls != 3 {
		t.Errorf("probe ran %d times, want 3", p.calls)
	}
}

func TestCheckFailsADeclaredProbeThatKeepsErroring(t *testing.T) {
	p := withProbe(t, BGP, scriptedOutcome{err: errTransient})

	result := checkDeclaringBGP(t)

	if len(result.Missing) != 1 || !strings.HasPrefix(result.Missing[0].Saw, "probe failed: ") {
		t.Fatalf("missing = %+v, want one probe failure for BGP", result.Missing)
	}
	if p.calls < 2 {
		t.Errorf("probe ran %d times, want it retried within the window", p.calls)
	}
}

func TestCheckWaitsForTheOperatorToComputeTheInstallation(t *testing.T) {
	p := withProbe(t, BGP, scriptedOutcome{found: notYet("the operator hasn't computed the Installation yet")}, scriptedOutcome{found: present("Installation has BGP enabled")})

	result := checkDeclaringBGP(t)

	if result.Failed() {
		t.Errorf("an uncomputed Installation failed the lane:\n%s", result.Summary())
	}
	if p.calls != 2 {
		t.Errorf("probe ran %d times, want 2", p.calls)
	}
}

func TestCheckFailsAnInstallationThatNeverComputes(t *testing.T) {
	withProbe(t, BGP, scriptedOutcome{found: notYet("the operator hasn't computed the Installation yet")})

	result := checkDeclaringBGP(t)

	if len(result.Missing) != 1 || result.Missing[0].Capability != BGP {
		t.Errorf("missing = %+v, want BGP unconfirmed after the window", result.Missing)
	}
}

func TestCheckFailsACleanAbsenceWithoutRetrying(t *testing.T) {
	p := withProbe(t, BGP, scriptedOutcome{found: absent("BGP is disabled")})

	result := checkDeclaringBGP(t)

	if len(result.Missing) != 1 || result.Missing[0].Saw != "BGP is disabled" {
		t.Errorf("missing = %+v, want BGP absent", result.Missing)
	}
	if p.calls != 1 {
		t.Errorf("probe ran %d times, but a definite absence shouldn't be retried", p.calls)
	}
}

func TestCheckDoesntRetryAnUndeclaredProbe(t *testing.T) {
	p := withProbe(t, BGP, scriptedOutcome{err: errTransient})

	result := Check(context.Background(), iptablesCluster(t), Declarations{})

	if result.Failed() {
		t.Errorf("an undeclared probe error failed the lane:\n%s", result.Summary())
	}
	if p.calls != 1 {
		t.Errorf("probe ran %d times, but an undeclared capability can't fail the lane, so it isn't retried", p.calls)
	}
}
