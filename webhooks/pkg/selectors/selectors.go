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

// Package selectors rejects IPPool and BGPPeer writes whose selectors do not parse. In v3 CRD mode nothing else
// checks them: a CRD schema cannot express Calico's selector grammar, and the aggregated API server that does is not
// running.
package selectors

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/sirupsen/logrus"
	v1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/projectcalico/calico/libcalico-go/lib/selector"
	"github.com/projectcalico/calico/webhooks/pkg/utils"
)

// selectorField is one selector on an object, with the path users know it by.
type selectorField struct {
	path  string
	value string
}

// decodedObject holds what the webhook needs from an IPPool or BGPPeer: its selectors, and whether it is being
// deleted.
type decodedObject struct {
	fields   []selectorField
	deleting bool
}

// RegisterHook registers the selector validation webhook handler at the /selectors path.
func RegisterHook(handleFn utils.HandleFn) {
	logrus.WithField("path", "/selectors").Info("Registering IPPool and BGPPeer selector validation webhook")
	http.HandleFunc("/selectors", handleFn(utils.NewDelegateToV1AdmitHandler(admit)))
}

// admit denies a create or update that gives an IPPool or BGPPeer a selector that does not parse. Only the selectors
// are checked, not the rest of the object, so an existing object that is invalid for another reason stays editable.
// An update is checked only for selectors it changes, so an object stored with a bad selector before this check
// existed can still be updated, for example to fix the selector or remove a finalizer.
func admit(ar v1.AdmissionReview) *v1.AdmissionResponse {
	req := ar.Request
	logCtx := logrus.WithFields(logrus.Fields{
		"uid":       req.UID,
		"kind":      req.Kind.Kind,
		"operation": req.Operation,
		"name":      req.Name,
		"user":      req.UserInfo.Username,
	})
	logCtx.Debug("Handling selector admission review")

	// Never block a delete.
	if req.Operation == v1.Delete {
		return &v1.AdmissionResponse{Allowed: true}
	}

	newObj, err := decode(req.Kind.Kind, req.Object.Raw)
	if err != nil {
		logCtx.WithError(err).Warn("Failed to decode object, denying it")
		return deny(fmt.Sprintf("Failed to decode %s: %v", req.Kind.Kind, err))
	}

	// An object on its way out may only be updated to drop finalizers, whatever its selectors say.
	if newObj.deleting {
		return &v1.AdmissionResponse{Allowed: true}
	}

	// On update, remember the stored selector values so that unchanged ones are not rechecked.
	stored := map[string]string{}
	if req.Operation == v1.Update && len(req.OldObject.Raw) > 0 {
		oldObj, err := decode(req.Kind.Kind, req.OldObject.Raw)
		if err != nil {
			// Without the old object every selector counts as changed, which is the strict choice.
			logCtx.WithError(err).Warn("Failed to decode old object, checking all selectors")
		}
		for _, f := range oldObj.fields {
			stored[f.path] = f.value
		}
	}

	var problems []string
	for _, f := range newObj.fields {
		if f.value == "" {
			continue
		}
		if old, ok := stored[f.path]; ok && old == f.value {
			continue
		}
		if err := selector.Validate(f.value, selector.MaxAPIDepth); err != nil {
			problems = append(problems, fmt.Sprintf("%s %q: %v", f.path, f.value, err))
		}
	}
	if len(problems) == 0 {
		return &v1.AdmissionResponse{Allowed: true}
	}
	logCtx.WithField("problems", problems).Info("Denying object with invalid selector")
	return deny(fmt.Sprintf("Invalid %s: %s", req.Kind.Kind, strings.Join(problems, "; ")))
}

// deny builds a response that rejects the request as invalid.
func deny(message string) *v1.AdmissionResponse {
	return &v1.AdmissionResponse{
		Allowed: false,
		Result: &metav1.Status{
			Status:  metav1.StatusFailure,
			Message: message,
			Reason:  metav1.StatusReasonInvalid,
		},
	}
}

// decode extracts the selectors of an IPPool or BGPPeer from its JSON. A kind it does not know has no selectors.
func decode(kind string, raw []byte) (decodedObject, error) {
	switch kind {
	case "IPPool":
		pool := &apiv3.IPPool{}
		if err := json.Unmarshal(raw, pool); err != nil {
			return decodedObject{}, err
		}
		return decodedObject{
			deleting: pool.DeletionTimestamp != nil,
			fields: []selectorField{
				{path: "spec.nodeSelector", value: pool.Spec.NodeSelector},
				{path: "spec.namespaceSelector", value: pool.Spec.NamespaceSelector},
			},
		}, nil
	case "BGPPeer":
		peer := &apiv3.BGPPeer{}
		if err := json.Unmarshal(raw, peer); err != nil {
			return decodedObject{}, err
		}
		return decodedObject{
			deleting: peer.DeletionTimestamp != nil,
			fields: []selectorField{
				{path: "spec.nodeSelector", value: peer.Spec.NodeSelector},
				{path: "spec.peerSelector", value: peer.Spec.PeerSelector},
			},
		}, nil
	}
	return decodedObject{}, nil
}
