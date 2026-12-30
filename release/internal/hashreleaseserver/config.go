// Copyright (c) 2024 Tigera, Inc. All rights reserved.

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

package hashreleaseserver

// Config holds the configuration for hashrelease publishing.
type Config struct {
	// BucketName is the bucket, and any folder in it, that builds go under.
	BucketName string

	// APIURL is the base URL of the hashreleaseserver API, which records builds.
	APIURL string
}

func (s *Config) Valid() bool {
	return s.BucketName != "" && s.APIURL != ""
}
