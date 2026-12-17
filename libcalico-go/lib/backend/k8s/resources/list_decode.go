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

package resources

import (
	"encoding/json"
	"reflect"

	log "github.com/sirupsen/logrus"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	utiljson "k8s.io/apimachinery/pkg/util/json"
)

// decodeListSkippingBadItems fills out from the body of a successful list response, leaving
// out each item that can't be decoded into its Go type.
//
// Decoding a list in one go fails as a whole when a single item holds, for example, an
// integer outside its Go type, which hides every other item too.  Items and the list
// metadata are decoded with the same decoder the REST client uses, so an item is skipped
// only if the one-go decode would have rejected it.
func decodeListSkippingBadItems(body []byte, out ResourceList, itemType reflect.Type, resource string, logCtx *log.Entry) error {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return err
	}
	var rawItems []json.RawMessage
	if raw, ok := envelope["items"]; ok {
		if err := json.Unmarshal(raw, &rawItems); err != nil {
			return err
		}
	}

	envelope["items"] = json.RawMessage("[]")
	withoutItems, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	if err := utiljson.Unmarshal(withoutItems, out); err != nil {
		return err
	}

	var items []runtime.Object
	for _, raw := range rawItems {
		item := reflect.New(itemType).Interface().(runtime.Object)
		if err := utiljson.Unmarshal(raw, item); err != nil {
			name, namespace := nameAndNamespace(raw)
			logCtx.WithError(err).WithFields(log.Fields{
				"name":      name,
				"namespace": namespace,
			}).Warn("Skipping resource that can't be decoded")
			skipped.add(resource, namespace, name)
			continue
		}
		items = append(items, item)
	}
	return meta.SetList(out, items)
}

// nameAndNamespace reads the identity of an item that failed to decode, for logging.
// It gives empty strings if even the metadata is unreadable.
func nameAndNamespace(raw json.RawMessage) (name, namespace string) {
	var m struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(raw, &m)
	return m.Metadata.Name, m.Metadata.Namespace
}
