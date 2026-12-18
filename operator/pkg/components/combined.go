// Copyright (c) 2026 Tigera, Inc. All rights reserved.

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

package components

// CalicoBinaryPath is the absolute path to the combined "calico" binary inside the calico/calico image.
// Components deployed from the combined image invoke this binary via Command / probe exec.
const CalicoBinaryPath = "/usr/bin/calico"

// CalicoHealthBinaryPath is the absolute path to the small health-check binary inside the calico/calico image.
// Exec probes use it instead of `calico health`, because it starts without the combined binary's package inits.
const CalicoHealthBinaryPath = "/usr/bin/calico-health"
