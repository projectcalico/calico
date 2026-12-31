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
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Labelled by resource type rather than object name, so the number of series stays bounded.
var gaugeVecSkippedResources = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "libcalico_k8s_resources_skipped",
	Help: "Number of Kubernetes resources currently skipped because they could not be decoded, by resource type.",
}, []string{"resource"})

func init() {
	prometheus.MustRegister(gaugeVecSkippedResources)
}

// skippedResources remembers which objects are currently being skipped, so that the gauge
// can go back down once an object is fixed or deleted.
type skippedResources struct {
	lock       sync.Mutex
	byResource map[string]*skippedSet
}

type skippedSet struct {
	// Number of the latest full list.  An entry from an earlier one wasn't seen again.
	listGen uint64
	// Object -> number of the list generation it was last seen in.
	objects map[skippedObject]uint64
}

type skippedObject struct {
	namespace, name string
}

var skipped = &skippedResources{byResource: map[string]*skippedSet{}}

// beginList marks the start of a full list of the resource.
func (s *skippedResources) beginList(resource string) {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.set(resource).listGen++
}

// endList forgets objects in the namespace (all namespaces if empty) that the list that
// just ended didn't see, such as ones deleted while no watch was running.
func (s *skippedResources) endList(resource, namespace string) {
	s.lock.Lock()
	defer s.lock.Unlock()
	set := s.set(resource)
	for obj, gen := range set.objects {
		if gen < set.listGen && (namespace == "" || obj.namespace == namespace) {
			delete(set.objects, obj)
		}
	}
	s.publish(resource, set)
}

func (s *skippedResources) add(resource, namespace, name string) {
	s.lock.Lock()
	defer s.lock.Unlock()
	set := s.set(resource)
	set.objects[skippedObject{namespace, name}] = set.listGen
	s.publish(resource, set)
}

// remove is for an object that is decodable again or gone.
func (s *skippedResources) remove(resource, namespace, name string) {
	s.lock.Lock()
	defer s.lock.Unlock()
	set := s.set(resource)
	delete(set.objects, skippedObject{namespace, name})
	s.publish(resource, set)
}

func (s *skippedResources) set(resource string) *skippedSet {
	set := s.byResource[resource]
	if set == nil {
		set = &skippedSet{objects: map[skippedObject]uint64{}}
		s.byResource[resource] = set
	}
	return set
}

func (s *skippedResources) publish(resource string, set *skippedSet) {
	gaugeVecSkippedResources.WithLabelValues(resource).Set(float64(len(set.objects)))
}
