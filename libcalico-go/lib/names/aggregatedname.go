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
	"strings"

	k8snames "k8s.io/apiserver/pkg/storage/names"
)

// cronJobRunDigits is the fewest digits in the run number a CronJob adds to each Job's name: the
// scheduled time in minutes since epoch, which has had 8 digits since 1989. Shorter numbers in a Job
// name, like a year, are kept.
const cronJobRunDigits = 8

// AggregatedPodName is the name flow logs record for a pod. Code that matches pods to flows must use it.
//
// jobName is the pod's batchv1.JobNameLabel value, or "". Each CronJob run is a new Job, which would
// otherwise give every run its own name. Indexed Jobs put the pod's index after the Job name in
// generateName.
func AggregatedPodName(name, generateName, jobName string) string {
	if generateName == "" {
		return name
	}
	if cronJob, ok := cronJobOf(jobName); ok && createdByJob(generateName, jobName) {
		return cronJob + "-*"
	}
	return generateName + "*"
}

// createdByJob reports whether generateName is one the Job controller gives jobName's pods. For an
// Indexed Job, the controller cuts the Job name so that <job name>-<index>- fits in MaxGeneratedNameLength.
func createdByJob(generateName, jobName string) bool {
	if strings.HasPrefix(generateName, jobName) && strings.HasPrefix(generateName[len(jobName):], "-") {
		return true
	}
	if len(generateName) != k8snames.MaxGeneratedNameLength || !strings.HasSuffix(generateName, "-") {
		return false
	}
	i := strings.LastIndexByte(generateName[:len(generateName)-1], '-')
	if i < 0 || i == len(generateName)-2 {
		return false
	}
	for _, c := range generateName[i+1 : len(generateName)-1] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return strings.HasPrefix(jobName, generateName[:i])
}

// cronJobOf returns jobName without the run number a CronJob adds to each Job's name. Any other Job
// whose name ends in cronJobRunDigits or more digits loses them too.
func cronJobOf(jobName string) (string, bool) {
	i := strings.LastIndexByte(jobName, '-')
	if i < 1 || len(jobName)-i-1 < cronJobRunDigits {
		return "", false
	}
	for _, c := range jobName[i+1:] {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return jobName[:i], true
}
