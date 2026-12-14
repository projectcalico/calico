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

// Package cliext holds flag types and getters that urfave/cli does not provide.
package cliext

import (
	"errors"
	"net/url"
	"strings"

	cli "github.com/urfave/cli/v3"
)

// URLFlag rejects a malformed URL while flags are read, before any action runs.
type URLFlag = cli.FlagBase[*url.URL, cli.StringConfig, urlValue]

type urlValue struct {
	destination **url.URL
	trimSpace   bool
}

func (urlValue) Create(val *url.URL, p **url.URL, c cli.StringConfig) cli.Value {
	*p = val
	return &urlValue{destination: p, trimSpace: c.TrimSpace}
}

func (urlValue) ToString(val *url.URL) string {
	if val == nil {
		return ""
	}
	return val.String()
}

func (v *urlValue) Set(s string) error {
	if v.trimSpace {
		s = strings.TrimSpace(s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme == "" || u.Host == "" {
		return errors.New("needs a scheme and a host")
	}
	*v.destination = u
	return nil
}

func (v *urlValue) Get() any { return *v.destination }

func (v *urlValue) String() string {
	if v == nil || v.destination == nil {
		return ""
	}
	return v.ToString(*v.destination)
}

// URL returns the value of a URLFlag, or nil when it is unset.
func URL(c *cli.Command, name string) *url.URL {
	u, ok := c.Value(name).(*url.URL)
	if !ok {
		return nil
	}
	return u
}
