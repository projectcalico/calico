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

package names

import "regexp"

// JobNameLabel is set by the Job controller on every pod it creates.
const JobNameLabel = "batch.kubernetes.io/job-name"

// CronJobs name each Job <cronjob>-<minutes since epoch>, which would otherwise give every run's
// pods their own aggregated name.
var cronJobRunSuffix = regexp.MustCompile(`-\d{8,}-$`)

// AggregatedPodName is the name flow logs record for a pod. Code that matches pods to flows must use it.
func AggregatedPodName(name, generateName string, isJobPod bool) string {
	if generateName == "" {
		return name
	}
	if isJobPod {
		generateName = cronJobRunSuffix.ReplaceAllString(generateName, "-")
	}
	return generateName + "*"
}
