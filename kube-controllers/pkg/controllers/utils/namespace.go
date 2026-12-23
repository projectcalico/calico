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

package utils

import (
	"os"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/projectcalico/calico/libcalico-go/lib/winutils"
)

// defaultNamespace is where the operator runs kube-controllers, assumed when the service account
// namespace can't be read.
const defaultNamespace = "calico-system"

// OwnNamespace returns the namespace kube-controllers runs in, read from its service account. Both
// install paths run calico-node in the same namespace (calico-system for the operator, kube-system
// for manifests), so controllers use it to find calico-node's DaemonSets.
func OwnNamespace() string {
	namespace, err := os.ReadFile(winutils.GetHostPath("/var/run/secrets/kubernetes.io/serviceaccount/namespace"))
	if err != nil {
		logrus.WithError(err).Warnf("Failed to read service account namespace file, defaulting to %q", defaultNamespace)
		return defaultNamespace
	}
	return strings.TrimSpace(string(namespace))
}
