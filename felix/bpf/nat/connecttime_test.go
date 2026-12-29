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

package nat

import (
	"errors"
	"testing"

	. "github.com/onsi/gomega"
	"golang.org/x/sys/unix"
)

func TestStartupCheckError(t *testing.T) {
	RegisterTestingT(t)

	err := attachCheckErr("cgroup mount", unix.ENOENT)
	Expect(err.Error()).To(Equal(`startup check "cgroup attach" failed at cgroup mount: no such file or directory`))
	Expect(errors.Is(err, unix.ENOENT)).To(BeTrue())

	err = &StartupCheckError{Check: "socket destroy", Err: unix.EOPNOTSUPP}
	Expect(err.Error()).To(Equal(`startup check "socket destroy" failed: operation not supported`))
}
