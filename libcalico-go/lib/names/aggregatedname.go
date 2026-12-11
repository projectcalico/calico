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

import (
	"regexp"
	"strings"
)

// JobNameLabel is set by the Job controller on every pod it creates.
const JobNameLabel = "batch.kubernetes.io/job-name"

// CronJobs name each Job <cronjob>-<scheduled time in minutes since epoch>.
var cronJobRun = regexp.MustCompile(`^(.+)-\d{8,}$`)

// AggregatedPodName is the name flow logs record for a pod. Code that matches pods to flows must use it.
//
// jobName is the pod's JobNameLabel value, or "". Each CronJob run is a new Job, which would otherwise
// give every run its own name. Indexed Jobs put the pod's index after the Job name in generateName.
func AggregatedPodName(name, generateName, jobName string) string {
	if generateName == "" {
		return name
	}
	if m := cronJobRun.FindStringSubmatch(jobName); m != nil && strings.HasPrefix(generateName, jobName+"-") {
		return m[1] + "-*"
	}
	return generateName + "*"
}
