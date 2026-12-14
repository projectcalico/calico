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

package utils

// DefaultPolicySyncPrefix is the operator-managed value for
// FelixConfiguration.policySyncPathPrefix. The istio controller, and any extension
// controller that shares the field, writes it when a feature it manages needs a
// policy-sync gRPC server on the host.
const DefaultPolicySyncPrefix = "/var/run/nodeagent"

// DesiredPolicySyncPathPrefix returns the policySyncPathPrefix FelixConfiguration should
// hold, given its current value and whether the caller's feature needs it. Any non-empty
// value is kept, since it may be a user override or the default another controller set
// and relies on; no caller clears a value it may not own. An empty field gets the
// default when needed and otherwise stays empty.
func DesiredPolicySyncPathPrefix(existing string, needed bool) string {
	if existing != "" {
		return existing
	}
	if needed {
		return DefaultPolicySyncPrefix
	}
	return ""
}
