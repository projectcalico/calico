// Copyright (c) 2017-2026 Tigera, Inc. All rights reserved.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package ipam

import (
	"context"
	"errors"
	"fmt"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	corev1 "k8s.io/api/core/v1"

	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	"github.com/projectcalico/calico/libcalico-go/lib/selector"
)

// Interface used to access the enabled IPPools.
type PoolAccessorInterface interface {
	// Returns a list of enabled pools sorted in alphanumeric name order.
	GetEnabledPools(ctx context.Context, ipVersion int) ([]v3.IPPool, error)
	// Returns a list of all pools sorted in alphanumeric name order.
	GetAllPools(ctx context.Context) ([]v3.IPPool, error)
}

// errInvalidSelector marks an error from a pool selector that does not parse, as opposed to one that merely fails to
// match.
var errInvalidSelector = errors.New("invalid selector")

// SelectsNode determines whether or not the IPPool's nodeSelector
// matches the labels on the given node.
func SelectsNode(pool v3.IPPool, n internalapi.Node) (bool, error) {
	// No node selector means that the pool matches the node.
	if len(pool.Spec.NodeSelector) == 0 {
		return true, nil
	}
	// Check for valid selector syntax.
	sel, err := selector.Parse(pool.Spec.NodeSelector)
	if err != nil {
		return false, fmt.Errorf("%w: pool %s nodeSelector %q: %w", errInvalidSelector, pool.Name, pool.Spec.NodeSelector, err)
	}
	// Return whether or not the selector matches.
	return sel.Evaluate(n.Labels), nil
}

// SelectsNamespace determines whether or not the IPPool's namespaceSelector
// matches the labels on the given namespace.
func SelectsNamespace(pool v3.IPPool, namespace *corev1.Namespace) (bool, error) {
	// No namespace selector means that the pool matches the namespace.
	if len(pool.Spec.NamespaceSelector) == 0 {
		return true, nil
	}

	// Check for valid selector syntax.
	sel, err := selector.Parse(pool.Spec.NamespaceSelector)
	if err != nil {
		return false, fmt.Errorf("%w: pool %s namespaceSelector %q: %w", errInvalidSelector, pool.Name, pool.Spec.NamespaceSelector, err)
	}

	// Return whether or not the selector matches.
	if namespace != nil {
		return sel.Evaluate(namespace.Labels), nil
	}
	return sel.Evaluate(map[string]string{}), nil
}
