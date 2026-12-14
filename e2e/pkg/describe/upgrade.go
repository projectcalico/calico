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

package describe

import (
	"k8s.io/kubernetes/test/e2e/framework"

	"github.com/projectcalico/calico/e2e/pkg/testconfig"
)

// UpgradeSeed marks the half of an upgrade scenario that runs before the
// upgrade. Lanes exclude it, and only the upgrade phase selects it.
func UpgradeSeed() any {
	return framework.WithLabel(testconfig.UpgradeSeedLabel)
}

// UpgradeVerify marks the half of an upgrade scenario that runs after the
// upgrade. Lanes exclude it, and only the upgrade phase selects it.
func UpgradeVerify() any {
	return framework.WithLabel(testconfig.UpgradeVerifyLabel)
}

// UpgradeFrom marks a scenario as runnable from the given release stream.
func UpgradeFrom(stream string) any {
	return framework.WithLabel(testconfig.UpgradeFromLabel(stream))
}
