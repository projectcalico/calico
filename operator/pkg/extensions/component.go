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
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/render"
	rcomp "github.com/projectcalico/calico/operator/pkg/render/common/components"
)

// Modifier post-processes the objects a render component produced. Appending to
// delete cleans up what a prior variant left behind.
type Modifier func(create, delete []client.Object) (newCreate, newDelete []client.Object)

// DecorateOption configures a decorated component.
type DecorateOption func(*decoratedComponent)

// WithDerive runs derive after the user overrides are applied, to build objects
// from the overridden ones, such as a copy of a workload that keeps its overrides.
func WithDerive(derive Modifier) DecorateOption {
	return func(d *decoratedComponent) { d.derive = derive }
}

// VariantMatcher reports whether an Installation's variant is one an extension
// decorates. An extension whose product has several spellings matches all of them.
type VariantMatcher func(operatorv1.ProductVariant) bool

// Is matches exactly one variant value, for an extension whose product has one spelling.
func Is(variant operatorv1.ProductVariant) VariantMatcher {
	return func(v operatorv1.ProductVariant) bool { return v == variant }
}

// Decorate wraps base so modify runs over its rendered objects, but only for an
// Installation whose variant matches; any other gets base untouched. The matcher accepts
// every spelling of the extension's product, so a respelled Installation stays decorated.
func Decorate(base render.Component, ri render.Inputs, matches VariantMatcher, modify Modifier, opts ...DecorateOption) render.Component {
	// No Installation, or one asking for another product, renders the base unchanged.
	if ri.Installation == nil || !matches(ri.Installation.Variant) {
		return base
	}
	d := &decoratedComponent{Component: base, modify: modify}
	for _, o := range opts {
		o(d)
	}
	return d
}

// decoratedComponent renders its base component and runs the modifier over the
// result. An Overridable base gets its user overrides after the modifier.
type decoratedComponent struct {
	render.Component

	modify Modifier
	derive Modifier
}

func (d *decoratedComponent) Objects() ([]client.Object, []client.Object) {
	var create, del []client.Object
	if o, ok := d.Component.(render.Overridable); ok {
		create, del = d.modify(o.ObjectsBeforeOverrides())
		rcomp.ApplyOverrides(create, o.OverrideTargets())
	} else {
		create, del = d.modify(d.Component.Objects())
	}
	if d.derive != nil {
		create, del = d.derive(create, del)
	}
	return create, del
}

// FindObject returns the first object of type T with the given name.
func FindObject[T client.Object](objs []client.Object, name string) (T, bool) {
	var zero T
	for _, o := range objs {
		if t, ok := o.(T); ok && o.GetName() == name {
			return t, true
		}
	}
	return zero, false
}

// MustFindObject returns the first object of type T with the given name, panicking
// if the base render did not produce it.
func MustFindObject[T client.Object](objs []client.Object, name string) T {
	t, ok := FindObject[T](objs, name)
	if !ok {
		panic(fmt.Sprintf("BUG: no object named %q to modify", name))
	}
	return t
}
