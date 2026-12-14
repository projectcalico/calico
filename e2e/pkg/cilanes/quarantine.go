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

package cilanes

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/projectcalico/calico/e2e/pkg/testconfig"
)

// quarantineAgeThreshold is how old a quarantine entry gets before the report
// lists it. The date is a start, not an expiry, so crossing it fails only the
// scheduled report, never a PR build.
const quarantineAgeThreshold = 30 * 24 * time.Hour

// QuarantinedSpecs is the specs one quarantine entry holds out of the lanes: a
// group of patterns, or a single pattern when the entry has no group.
type QuarantinedSpecs struct {
	// File is the repo-relative path of the quarantine file holding the entry.
	File string

	// Name is the entry's group, or its single pattern when it has no group.
	Name string

	// Ticket is the URL of the ticket tracking the fix, if the entry has one.
	Ticket string

	// Quarantined is the day the entry went in, or the zero time if it has none.
	Quarantined time.Time

	// AgeDays is how many whole days old the entry is at the report's time.
	AgeDays int
}

// QuarantineReport lists the quarantine entries the report has something to
// say about.
type QuarantineReport struct {
	// Total is how many entries every quarantine file holds.
	Total int

	// Old holds the entries older than the threshold, oldest first.
	Old []QuarantinedSpecs

	// Undated holds the entries with no quarantined date, which can't be aged.
	Undated []QuarantinedSpecs
}

// BuildQuarantineReport reads every quarantine file under the repo root and
// sorts out the entries older than the age threshold at the given time. The
// clock is a parameter so tests can fix it.
func BuildQuarantineReport(repoRoot string, now time.Time) (QuarantineReport, error) {
	tree, err := loadConfigTree(repoRoot)
	if err != nil {
		return QuarantineReport{}, err
	}

	var report QuarantineReport
	for _, c := range tree {
		// Only quarantine files hold quarantine entries.
		if c.cfg.Kind != testconfig.KindQuarantine {
			continue
		}
		for _, e := range c.cfg.Exclude.NamePatterns {
			report.Total++
			entry := QuarantinedSpecs{File: c.path, Name: entryName(e), Ticket: e.Ticket}

			// An entry with no date can't be aged, so list it on its own. The
			// lint that requires a date is what makes it fail a build.
			if e.Quarantined == "" {
				report.Undated = append(report.Undated, entry)
				continue
			}

			// The loader validated the format, so a parse error is a bug.
			since, err := time.Parse(time.DateOnly, e.Quarantined)
			if err != nil {
				return QuarantineReport{}, fmt.Errorf("%s: %w", c.path, err)
			}
			entry.Quarantined = since
			entry.AgeDays = int(now.Sub(since).Hours() / 24)

			// Past the age threshold, the entry is stale enough to list.
			if now.Sub(since) > quarantineAgeThreshold {
				report.Old = append(report.Old, entry)
			}
		}
	}

	// Put the oldest first, so the entry that has waited longest leads.
	sort.SliceStable(report.Old, func(i, j int) bool { return report.Old[i].AgeDays > report.Old[j].AgeDays })
	return report, nil
}

// entryName names a quarantine entry by its group, falling back to its pattern.
func entryName(e testconfig.NamePatternEntry) string {
	// A grouped entry is known by its group, since that says why the specs are out.
	if e.Group != "" {
		return e.Group
	}
	return e.Pattern
}

// NeedsAttention reports whether any entry is old or undated. The scheduled
// job fails on it, so its failure notice reaches the channel with a link to the
// list.
func (r QuarantineReport) NeedsAttention() bool {
	return len(r.Old) > 0 || len(r.Undated) > 0
}

// String renders the report as the job log shows it, one line per entry.
func (r QuarantineReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d quarantine entries, %d older than %d days\n", r.Total, len(r.Old), int(quarantineAgeThreshold.Hours()/24))
	for _, e := range r.Old {
		ticket := e.Ticket
		if ticket == "" {
			ticket = "no ticket"
		}
		fmt.Fprintf(&b, "  %d days old (since %s): %s [%s] %s\n", e.AgeDays, e.Quarantined.Format(time.DateOnly), e.Name, e.File, ticket)
	}
	for _, e := range r.Undated {
		fmt.Fprintf(&b, "  no quarantined date: %s [%s]\n", e.Name, e.File)
	}
	return b.String()
}
