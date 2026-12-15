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

// Package validation runs Calico's API validator on writes to the kinds its webhook rule lists. In v3 CRD mode it backs
// up CEL, catching what CEL can't express, such as selector syntax.
package validation

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	apiv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/sirupsen/logrus"
	v1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	validator "github.com/projectcalico/calico/libcalico-go/lib/validator/v3"
	"github.com/projectcalico/calico/webhooks/pkg/utils"
)

// newObjectForKind makes an empty object of each kind this webhook can validate. Covering another kind takes an entry
// here and the kind's resource in the webhook rule.
var newObjectForKind = map[string]func() client.Object{
	apiv3.KindIPPool:  func() client.Object { return &apiv3.IPPool{} },
	apiv3.KindBGPPeer: func() client.Object { return &apiv3.BGPPeer{} },
}

// RegisterHook registers the validation webhook handler at the /validate path.
func RegisterHook(handleFn utils.HandleFn) {
	logrus.WithField("path", "/validate").Info("Registering Calico resource validation webhook")
	http.HandleFunc("/validate", handleFn(utils.NewDelegateToV1AdmitHandler(admit)))
}

// admit denies a create or update whose object fails Calico's validator. An update is denied only for errors the stored
// object doesn't already have, so an object stored before this check existed stays editable, for example to fix it or
// remove a finalizer. Like the webhook's failurePolicy of Ignore, it lets through anything it can't decode.
func admit(ar v1.AdmissionReview) *v1.AdmissionResponse {
	req := ar.Request
	logCtx := logrus.WithFields(logrus.Fields{
		"uid":       req.UID,
		"kind":      req.Kind.Kind,
		"operation": req.Operation,
		"name":      req.Name,
		"user":      req.UserInfo.Username,
	})
	logCtx.Debug("Handling validation admission review")

	// Decode the object being written. If it can't be decoded, fail open rather than block a write the CRD schema
	// already accepted.
	obj, err := decode(req.Kind.Kind, req.Object.Raw)
	if err != nil {
		logCtx.WithError(err).Warn("Failed to decode object, allowing it")
		return &v1.AdmissionResponse{Allowed: true}
	}

	// An object being deleted can only have its finalizers removed, so allow the update whatever the object holds.
	if obj.GetDeletionTimestamp() != nil {
		return &v1.AdmissionResponse{Allowed: true}
	}

	// Run the validator on the object being written.
	problems := validationErrors(obj)

	// If this is an update and the object has errors, drop the ones the stored object already has, since the write
	// didn't introduce them. A valid object skips the comparison.
	if len(problems) > 0 && req.Operation == v1.Update && len(req.OldObject.Raw) > 0 {
		oldObj, err := decode(req.Kind.Kind, req.OldObject.Raw)
		if err != nil {
			// Without the stored object every error counts as new, which is the strict choice.
			logCtx.WithError(err).Warn("Failed to decode old object, treating every error as new")
		} else {
			problems = withoutErrorsIn(problems, validationErrors(oldObj))
		}
	}

	// If the write has no errors, or added none, allow it.
	if len(problems) == 0 {
		return &v1.AdmissionResponse{Allowed: true}
	}

	// The write added at least one error, so reject it and list them.
	verr := cerrors.ErrorValidation{ErroredFields: problems}
	logCtx.WithError(verr).Info("Denying object that failed validation")
	return &v1.AdmissionResponse{
		Allowed: false,
		Result: &metav1.Status{
			Status:  metav1.StatusFailure,
			Message: fmt.Sprintf("Invalid %s: %v", req.Kind.Kind, verr),
			Reason:  metav1.StatusReasonInvalid,
		},
	}
}

// decode unmarshals an admission request body into the Go type for its kind. It returns an error for a kind not in
// newObjectForKind, as well as for a body that doesn't match the type.
func decode(kind string, raw []byte) (client.Object, error) {
	// Look up the constructor for this kind. A kind without one isn't covered by this webhook.
	newObject, ok := newObjectForKind[kind]
	if !ok {
		return nil, fmt.Errorf("kind %q is not validated by this webhook", kind)
	}
	obj := newObject()
	if err := json.Unmarshal(raw, obj); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", kind, err)
	}
	return obj, nil
}

// validationErrors runs Calico's validator on the object and returns the fields it rejects. An error that isn't a
// field validation error comes back as a single field named for the kind, so it still reaches the user.
func validationErrors(obj client.Object) []cerrors.ErroredField {
	// If the validator accepts the object, there are no errors to report.
	err := validator.Validate(obj)
	if err == nil {
		return nil
	}

	// The validator reports field errors as an ErrorValidation. Anything else is wrapped so it isn't dropped.
	var verr cerrors.ErrorValidation
	if errors.As(err, &verr) {
		return verr.ErroredFields
	}
	return []cerrors.ErroredField{{Name: obj.GetObjectKind().GroupVersionKind().Kind, Reason: err.Error()}}
}

// withoutErrorsIn returns the errors in problems that aren't also in stored. Two errors match when they name the same
// field, value and reason, so changing a bad value to another bad value still counts as a new error.
func withoutErrorsIn(problems, stored []cerrors.ErroredField) []cerrors.ErroredField {
	// Index the stored object's errors by their text so each new error can be looked up in one step.
	storedErrors := map[string]bool{}
	for _, f := range stored {
		storedErrors[f.String()] = true
	}

	var added []cerrors.ErroredField

	// Keep each problem the stored object didn't already have.
	for _, f := range problems {
		if !storedErrors[f.String()] {
			added = append(added, f)
		}
	}
	return added
}
