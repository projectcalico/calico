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

package scenarios

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/projectcalico/calico/e2e/pkg/area"
	"github.com/projectcalico/calico/e2e/pkg/tests/upgrade"
)

//go:embed testdata/cnp-unmasked-cidr
var cnpUnmaskedCIDRFS embed.FS

const unmaskedCNP = "e2e-upgrade-cnp-unmasked-cidr-egress"

// The v0.3.x CNP CRD requires networks to be masked; v0.2.0 accepted host
// bits. A stored CNP with host bits must keep enforcing, stay updatable
// (ratcheting skips unchanged list-type=set items), and a new bad CIDR must
// be rejected.
//
// Retire once no supported from-stream predates the v0.3.0 CRD.
func init() {
	upgrade.Register(upgrade.Scenario{
		Name:     "cnp-unmasked-cidr",
		Area:     area.ClusterNetworkPolicy,
		From:     []string{"v3.32", "v3.33"},
		Fixtures: upgrade.Sub(cnpUnmaskedCIDRFS, "testdata/cnp-unmasked-cidr"),
		Probes: []upgrade.Probe{
			{Name: "cid-srv", Client: "cid", Target: "pod:srv:80", Protocol: "tcp", Expect: upgrade.AlwaysDenied},
			{Name: "oth-srv", Client: "oth", Target: "pod:srv:80", Protocol: "tcp", Expect: upgrade.AlwaysAllowed},
		},
		Verify: verifyCNPUnmaskedCIDR,
	})
}

func verifyCNPUnmaskedCIDR(ctx context.Context, e *upgrade.Env) error {
	res := e.Dynamic.Resource(cnpV1alpha2GVR)
	cnp, err := res.Get(ctx, unmaskedCNP, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("reading CNP %s: %w", unmaskedCNP, err)
	}
	prio, found, err := unstructured.NestedInt64(cnp.Object, "spec", "priority")
	if err != nil || !found {
		return fmt.Errorf("CNP %s has no readable spec.priority (found %v): %v", unmaskedCNP, found, err)
	}

	var errs []error
	// A metadata-only patch wouldn't re-run spec validation, so it couldn't
	// prove ratcheting.
	patch := fmt.Appendf(nil, `{"spec":{"priority":%d}}`, prio+1)
	if _, err := res.Patch(ctx, unmaskedCNP, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		errs = append(errs, fmt.Errorf("an unrelated spec update to CNP %s was rejected; its stored unmasked CIDRs should be ratcheted: %w", unmaskedCNP, err))
	}

	bad := []byte(`[{"op":"replace","path":"/spec/egress/0/to/0/networks/0","value":"10.1.1.1/24"}]`)
	_, err = res.Patch(ctx, unmaskedCNP, types.JSONPatchType, bad, metav1.PatchOptions{})
	switch {
	case err == nil:
		errs = append(errs, fmt.Errorf("CNP %s accepted a new unmasked CIDR 10.1.1.1/24", unmaskedCNP))
	case !strings.Contains(err.Error(), "Invalid CIDR format provided"):
		errs = append(errs, fmt.Errorf("a new unmasked CIDR on CNP %s was rejected, but not by the CIDR rule: %w", unmaskedCNP, err))
	}
	return errors.Join(errs...)
}
