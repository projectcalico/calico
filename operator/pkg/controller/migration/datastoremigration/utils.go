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

// Package datastoremigration provides utilities for checking DatastoreMigration
// CR state from the operator's controllers.
package datastoremigration

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Phase constants for DatastoreMigration status.
const (
	PhasePending                      = "Pending"
	PhaseMigrating                    = "Migrating"
	PhaseWaitingForConflictResolution = "WaitingForConflictResolution"
	PhaseConverged                    = "Converged"
	PhaseComplete                     = "Complete"
	PhaseFailed                       = "Failed"
)

// ConditionTypeRolledBack is the condition kube-controllers sets to True once it
// has rolled back a Failed migration.
const ConditionTypeRolledBack = "RolledBack"

// first fetches the first DatastoreMigration CR, or nil if none exists or the
// list fails.
func first(c client.Client) *unstructured.Unstructured {
	if c == nil {
		return nil
	}
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(ServedVersion().WithKind(ListKind))
	if err := c.List(context.Background(), list, client.Limit(1)); err != nil {
		log.V(1).Info("Failed to list DatastoreMigrations", "error", err)
		return nil
	}
	if len(list.Items) == 0 {
		return nil
	}
	return &list.Items[0]
}

// phaseOf returns the CR's status.phase, or empty if it is unset or malformed.
func phaseOf(dm *unstructured.Unstructured) string {
	phase, _, err := unstructured.NestedString(dm.Object, "status", "phase")
	if err != nil {
		log.V(1).Info("DatastoreMigration has a malformed phase", "error", err)
		return ""
	}
	return phase
}

// get fetches the first DatastoreMigration CR and returns its phase and
// whether it exists. Returns ("", false) if no CR exists.
func get(c client.Client) (string, bool) {
	dm := first(c)
	if dm == nil {
		return "", false
	}
	return phaseOf(dm), true
}

// GetPhase returns the phase of the first DatastoreMigration CR, or empty
// string if none exists or the CRD is not installed.
func GetPhase(c client.Client) string {
	phase, _ := get(c)
	return phase
}

// Exists returns true if at least one DatastoreMigration CR exists.
func Exists(c client.Client) bool {
	_, exists := get(c)
	return exists
}

// HoldsAPIService reports whether a DatastoreMigration may be using the
// v3.projectcalico.org APIService, so the operator must not write it. A migration
// deletes it in Pending, after taking the v1 lock, and restores it when a Failed
// migration rolls back. So a Failed CR that rolled back, or never took the lock,
// has finished with it.
func HoldsAPIService(c client.Client) bool {
	dm := first(c)
	if dm == nil {
		return false
	}
	if phaseOf(dm) != PhaseFailed {
		return true
	}

	// A Failed migration with no lock time never deleted the APIService. A malformed
	// lock time holds, since the migration may have deleted it.
	_, locked, err := unstructured.NestedString(dm.Object, "status", "datastoreLockedAt")
	if err == nil && !locked {
		return false
	}
	return !rolledBack(dm)
}

// rolledBack reports whether the CR carries RolledBack=True.
func rolledBack(dm *unstructured.Unstructured) bool {
	conditions, _, err := unstructured.NestedSlice(dm.Object, "status", "conditions")
	if err != nil {
		log.V(1).Info("DatastoreMigration has malformed conditions", "error", err)
		return false
	}
	for _, raw := range conditions {
		cond, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if cond["type"] == ConditionTypeRolledBack && cond["status"] == string(metav1.ConditionTrue) {
			return true
		}
	}
	return false
}
