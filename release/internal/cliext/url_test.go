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

package cliext

import (
	"context"
	"net/url"
	"strings"
	"testing"

	cli "github.com/urfave/cli/v3"
)

func TestURLFlag(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		env     string
		trim    bool
		want    string
		wantErr string
	}{
		{name: "unset", want: ""},
		{name: "from args", args: []string{"--url", "https://iss.example.com"}, want: "https://iss.example.com"},
		{name: "from env", env: "https://iss.example.com", want: "https://iss.example.com"},
		{name: "trailing newline from env", env: "https://iss.example.com\n", wantErr: "invalid control character"},
		{name: "trimmed newline from env", env: "https://iss.example.com\n", trim: true, want: "https://iss.example.com"},
		{name: "trimmed spaces from args", args: []string{"--url", " https://iss.example.com/api "}, trim: true, want: "https://iss.example.com/api"},
		{name: "no scheme", args: []string{"--url", "iss.example.com"}, wantErr: "needs a scheme and a host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TEST_URL_FLAG", tc.env)
			var got *url.URL
			cmd := &cli.Command{
				Name:  "test",
				Flags: []cli.Flag{&URLFlag{Name: "url", Sources: cli.EnvVars("TEST_URL_FLAG"), Config: cli.StringConfig{TrimSpace: tc.trim}}},
				Action: func(_ context.Context, c *cli.Command) error {
					got = URL(c, "url")
					return nil
				},
			}
			err := cmd.Run(context.Background(), append([]string{"test"}, tc.args...))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			gotStr := ""
			if got != nil {
				gotStr = got.String()
			}
			if gotStr != tc.want {
				t.Errorf("value = %q, want %q", gotStr, tc.want)
			}
		})
	}
}
