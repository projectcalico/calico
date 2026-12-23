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

// Package admission serves the generated admission policies to the components
// that install them, so nothing has to keep a copy of its own.
package admission

import (
	"embed"
	"io/fs"
)

//go:embed *.yaml cni-annotations/*.yaml aws-vpc-annotations/*.yaml
//go:embed network-ready-taint
var crds embed.FS

// FS returns the admission policy YAML in this directory.
func FS() fs.FS {
	return crds
}
