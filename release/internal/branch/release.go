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

package branch

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/projectcalico/calico/release/internal/defaults"
	"github.com/projectcalico/calico/release/internal/version"
)

type releaseBranch struct {
	prefix string
	Stream string
}

var (
	streamRe      = regexp.MustCompile(`^v\d+\.\d+([.-].*)?$`)
	epLineRe      = regexp.MustCompile(`^v\d+\.\d+-(\d+)$`)
	buildBranchRe = regexp.MustCompile(`^build-v\d+\.\d+\.\d+$`)
)

func ReleaseBranch(prefix string, v version.Version) string {
	return releaseBranch{prefix: prefix, Stream: v.Stream()}.String()
}

// ParseReleaseBranch returns false for the default branch and any branch that is not
// "<prefix>-vX.Y...".
func ParseReleaseBranch(prefix, branch string) (releaseBranch, bool) {
	stream, ok := strings.CutPrefix(branch, prefix+"-")
	if !ok || !streamRe.MatchString(stream) {
		return releaseBranch{}, false
	}
	return releaseBranch{prefix: prefix, Stream: stream}, true
}

func (b releaseBranch) String() string {
	return b.prefix + "-" + b.Stream
}

// EPLine returns N for a "vX.Y-N" stream, and 0 for any other stream.
func (b releaseBranch) EPLine() int {
	m := epLineRe.FindStringSubmatch(b.Stream)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

// IsBuildBranch reports whether branch is a "build-vX.Y.Z" branch, which a
// release may be cut from.
func IsBuildBranch(branch string) bool {
	return buildBranchRe.MatchString(branch)
}

// branchStream returns the stream a branch publishes to when the branch, not
// the version, decides it.
var branchStream = func(branch string) (string, bool) { return "", false }

// PublishStream returns the stream a build of v on branch publishes to.
// Early preview line number comes from the branch.
func PublishStream(branch string, v version.Version) string {
	if branch == defaults.Branch {
		return branch
	}
	if stream, ok := branchStream(branch); ok {
		return stream
	}
	if i := strings.LastIndex(branch, "-v"); i > 0 {
		if rb, ok := ParseReleaseBranch(branch[:i], branch); ok && rb.EPLine() > 0 {
			return fmt.Sprintf("%s-%d", v.PrimaryStream(), rb.EPLine())
		}
	}
	return v.Stream()
}
