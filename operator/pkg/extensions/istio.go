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

package extensions

import (
	"context"
	"crypto/x509"

	"sigs.k8s.io/controller-runtime/pkg/client"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/controller"
	"github.com/projectcalico/calico/operator/pkg/ctrlruntime"
	"github.com/projectcalico/calico/operator/pkg/render"
)

// IstioExtension is the variant's hook into the istio controller.
type IstioExtension interface {
	// PolicySyncRequired reports whether a feature the extension adds needs Felix's
	// policy-sync socket, which the istio controller manages the FelixConfiguration
	// field for. istio is the Istio CR being applied, or nil while it is removed.
	PolicySyncRequired(ctx context.Context, c client.Client, istio *operatorv1.Istio) (bool, error)

	// Watches registers the watches the extension needs, so a change to an input
	// only the extension reads reconciles the Istio CR.
	Watches(c ctrlruntime.Controller) error

	// TrustRoots are roots the variant adds to the mesh trust bundle. Istio
	// accepts any workload identity they sign, so they join root-cert.pem but
	// are never published as this cluster's own. An error from Partialf leaves
	// the returned roots usable: the controller renders with them, then degrades
	// and retries, as for ExtendInputs.
	//
	// A root left out is withdrawn with the next bundle the operator renders,
	// also with a Partialf error, and the peer it stands for loses mTLS. For an
	// input it cannot read, the extension returns the roots that input last
	// gave. No bundle is rendered while the CA istiod signs with is invalid, or
	// while a signer transition is paused on an unusable CA, so nothing is added
	// or withdrawn until that is fixed. Roots that are not CA certificates are
	// dropped and reported.
	//
	// instance has its defaults applied.
	TrustRoots(ctx context.Context, ci controller.Inputs, instance *operatorv1.Istio) ([]*x509.Certificate, error)

	// ExtendInputs resolves what the modifier needs but cannot read for itself.
	// ci.Status is set, for warnings. An error from Partialf leaves the returned
	// inputs usable: the controller renders with them, then degrades. It retries
	// by itself unless the reason is ResourceValidationError, which the
	// extension's watches must cover.
	ExtendInputs(ctx context.Context, ci controller.Inputs) (controller.Inputs, error)

	// Modify layers the variant onto a component the controller rendered.
	Modify(c render.Component, ri render.Inputs) render.Component
}

// noopIstio needs nothing of the shared FelixConfiguration field.
type noopIstio struct{}

// PolicySyncRequired reports false, since the core istio render needs no socket.
func (noopIstio) PolicySyncRequired(context.Context, client.Client, *operatorv1.Istio) (bool, error) {
	return false, nil
}

func (noopIstio) Watches(ctrlruntime.Controller) error {
	return nil
}

func (noopIstio) TrustRoots(context.Context, controller.Inputs, *operatorv1.Istio) ([]*x509.Certificate, error) {
	return nil, nil
}

func (noopIstio) ExtendInputs(_ context.Context, ci controller.Inputs) (controller.Inputs, error) {
	return ci, nil
}

func (noopIstio) Modify(c render.Component, _ render.Inputs) render.Component {
	return c
}
