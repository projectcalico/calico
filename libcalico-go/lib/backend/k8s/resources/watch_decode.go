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
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"

	log "github.com/sirupsen/logrus"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	kwatch "k8s.io/apimachinery/pkg/watch"
)

// watchSkippingBadItems starts a watch on this client's resource, like a plain client-go watch,
// except that an event whose object can't be decoded into its Go type is logged and skipped.
// Otherwise the stream would end at that event and hide every later one.
func (c *customResourceClient) watchSkippingBadItems(
	namespace string,
	selector fields.Selector,
	opts metav1.ListOptions,
) (kwatch.Interface, error) {
	opts.Watch = true
	opts.FieldSelector = selector.String()
	// Like a plain client-go watch, the stream ends when the returned watch is stopped.
	body, err := c.restClient.Get().
		Namespace(namespace).
		Resource(c.resource).
		VersionedParams(&opts, metav1.ParameterCodec).
		Stream(context.Background())
	if err != nil {
		return nil, err
	}

	decoder := &skippingWatchDecoder{
		body:     body,
		dec:      json.NewDecoder(body),
		resource: c.resource,
		newItem: func() runtime.Object {
			return reflect.New(c.k8sResourceType).Interface().(runtime.Object)
		},
		logCtx: log.WithFields(log.Fields{"Resource": c.resource, "Type": "CustomResource"}),
	}
	reporter := kerrors.NewClientErrorReporter(http.StatusInternalServerError, "GET", "ClientWatchDecoding")
	return kwatch.NewStreamWatcher(decoder, reporter), nil
}

// skippingWatchDecoder reads watch events from a JSON stream, dropping those whose object can't be
// decoded.
type skippingWatchDecoder struct {
	body     io.ReadCloser
	dec      *json.Decoder
	resource string
	newItem  func() runtime.Object
	logCtx   *log.Entry
}

func (d *skippingWatchDecoder) Decode() (kwatch.EventType, runtime.Object, error) {
	for {
		var ev struct {
			Type   kwatch.EventType `json:"type"`
			Object json.RawMessage  `json:"object"`
		}
		if err := d.dec.Decode(&ev); err != nil {
			return "", nil, err
		}

		if ev.Type == kwatch.Error {
			// The server's own error, such as an expired revision, carries a status and
			// must reach the caller intact.
			status := &metav1.Status{}
			if err := utiljson.Unmarshal(ev.Object, status); err != nil {
				return "", nil, err
			}
			return ev.Type, status, nil
		}

		obj := d.newItem()
		if err := utiljson.Unmarshal(ev.Object, obj); err != nil {
			name, namespace := nameAndNamespace(ev.Object)
			d.logCtx.WithError(err).WithFields(log.Fields{
				"name":      name,
				"namespace": namespace,
				"event":     ev.Type,
			}).Warn("Skipping watch event for a resource that can't be decoded")
			if ev.Type == kwatch.Deleted {
				skipped.remove(d.resource, namespace, name)
			} else {
				skipped.add(d.resource, namespace, name)
			}
			continue
		}
		// An object that decodes is no longer skipped, which is how a fix shows up.
		if acc, err := meta.Accessor(obj); err == nil && acc.GetName() != "" {
			skipped.remove(d.resource, acc.GetNamespace(), acc.GetName())
		}
		return ev.Type, obj, nil
	}
}

func (d *skippingWatchDecoder) Close() {
	_ = d.body.Close()
}
