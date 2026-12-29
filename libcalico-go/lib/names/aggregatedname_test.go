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

package names_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/projectcalico/calico/libcalico-go/lib/names"
)

var _ = DescribeTable("AggregatedPodName",
	func(name, generateName, jobName, expected string) {
		Expect(names.AggregatedPodName(name, generateName, jobName)).To(Equal(expected))
	},
	Entry("cronjob pod drops the per-run job suffix", "report-sync-29935418-x7k2p", "report-sync-29935418-", "report-sync-29935418", "report-sync-*"),
	Entry("indexed cronjob pod drops the run and the index", "report-sync-29935418-3-x7k2p", "report-sync-29935418-3-", "report-sync-29935418", "report-sync-*"),
	Entry("indexed cronjob pod with a long name cut by the job controller", "nightly-analytics-warehouse-export-to-cold-storage-2993-0-x7k2p", "nightly-analytics-warehouse-export-to-cold-storage-2993-0-", "nightly-analytics-warehouse-export-to-cold-storage-29935418", "nightly-analytics-warehouse-export-to-cold-storage-*"),
	Entry("long cut name with a larger index", "nightly-analytics-warehouse-export-to-cold-storage-299-12-x7k2p", "nightly-analytics-warehouse-export-to-cold-storage-299-12-", "nightly-analytics-warehouse-export-to-cold-storage-29935418", "nightly-analytics-warehouse-export-to-cold-storage-*"),
	Entry("long name that is not a cut of its job's name is unchanged", "nightly-analytics-warehouse-export-to-cold-storagx-2993-0-x7k2p", "nightly-analytics-warehouse-export-to-cold-storagx-2993-0-", "nightly-analytics-warehouse-export-to-cold-storage-29935418", "nightly-analytics-warehouse-export-to-cold-storagx-2993-0-*"),
	Entry("job with a short number in its name is unchanged", "backup-2024-abcde", "backup-2024-", "backup-2024", "backup-2024-*"),
	Entry("job ending in 7 digits is unchanged", "nightly-1234567-abcde", "nightly-1234567-", "nightly-1234567", "nightly-1234567-*"),
	Entry("indexed job not run by a cronjob is unchanged", "backup-0-abcde", "backup-0-", "backup", "backup-0-*"),
	Entry("pod whose generateName is not its job's is unchanged", "web-29935418-abcde", "web-29935418-", "report-sync-29935418", "web-29935418-*"),
	Entry("non-job pod with a long number in its name is unchanged", "web-12345678-abcde", "web-12345678-", "", "web-12345678-*"),
	Entry("deployment pod is unchanged", "web-7d9f8b6c5d-abcde", "web-7d9f8b6c5d-", "", "web-7d9f8b6c5d-*"),
	Entry("pod without generateName uses its name", "standalone", "", "", "standalone"),
)
