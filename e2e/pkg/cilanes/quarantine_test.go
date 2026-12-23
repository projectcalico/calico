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
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

// reportNow is the fixed clock the quarantine report tests run at.
var reportNow = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

// quarantineFile is a quarantine file with one grouped entry quarantined on
// the given date.
func quarantineFile(date string) string {
	return "kind: quarantine\nexclude:\n  namePatterns:\n" +
		"    - group: Pods never reach Running\n" +
		"      ticket: https://tigera.atlassian.net/browse/CAL-1\n" +
		"      quarantined: \"" + date + "\"\n" +
		"      patterns:\n        - 'should.run'\n"
}

func TestQuarantineReportListsEntryOlderThanThreshold(t *testing.T) {
	g := NewWithT(t)
	root := t.TempDir()

	// 31 days before the clock is past the 30 day threshold.
	writeConfig(t, root, "quarantine/old.yaml", quarantineFile("2026-11-13"))

	report, err := BuildQuarantineReport(root, reportNow)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(report.Total).To(Equal(1))
	g.Expect(report.Old).To(HaveLen(1))
	g.Expect(report.Old[0].AgeDays).To(Equal(31))
	g.Expect(report.String()).To(ContainSubstring("31 days old (since 2026-11-13): Pods never reach Running"))
	g.Expect(report.NeedsAttention()).To(BeTrue())
}

func TestQuarantineReportSkipsEntryWithinThreshold(t *testing.T) {
	g := NewWithT(t)
	root := t.TempDir()

	// 29 days is inside the threshold, so the entry is counted but not listed.
	writeConfig(t, root, "quarantine/new.yaml", quarantineFile("2026-11-15"))

	report, err := BuildQuarantineReport(root, reportNow)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(report.Total).To(Equal(1))
	g.Expect(report.Old).To(BeEmpty())
	g.Expect(report.NeedsAttention()).To(BeFalse())
}

func TestQuarantineReportListsUndatedEntrySeparately(t *testing.T) {
	g := NewWithT(t)
	root := t.TempDir()
	writeConfig(t, root, "quarantine/undated.yaml", "kind: quarantine\nexclude:\n  namePatterns:\n"+
		"    - pattern: 'should.run'\n      reason: broken\n")

	report, err := BuildQuarantineReport(root, reportNow)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(report.Old).To(BeEmpty())
	g.Expect(report.Undated).To(HaveLen(1))
	g.Expect(report.String()).To(ContainSubstring("no quarantined date: should.run"))
	g.Expect(report.NeedsAttention()).To(BeTrue())
}

func TestQuarantineReportIgnoresNonQuarantineFiles(t *testing.T) {
	g := NewWithT(t)
	root := t.TempDir()
	for rel, body := range fixtureConfigs {
		writeConfig(t, root, rel, body)
	}

	report, err := BuildQuarantineReport(root, reportNow)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(report.Total).To(BeZero())
}
