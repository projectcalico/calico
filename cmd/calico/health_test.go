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

package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// healthCommandCase is one run of `calico health` against the fake component.
type healthCommandCase struct {
	name      string
	checkType string
	wantErr   bool
}

// TestHealthCommand runs `calico health` against a fake component that is
// ready but not live, so each case only passes if the right endpoint was hit.
func TestHealthCommand(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/readiness", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/liveness", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	host, port := splitHostPort(t, server.Listener.Addr().String())

	cases := []healthCommandCase{
		{name: "healthy endpoint succeeds", checkType: "readiness", wantErr: false},
		{name: "unhealthy endpoint fails", checkType: "liveness", wantErr: true},
		{name: "unknown check type fails", checkType: "startup", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newHealthCommand()
			cmd.SetArgs([]string{"--host=" + host, "--port=" + port, "--type=" + tc.checkType})
			err := cmd.Execute()
			if (err != nil) != tc.wantErr {
				t.Fatalf("got error %v, want error: %v", err, tc.wantErr)
			}
		})
	}
}

// TestHealthCommandNothingListening checks that a component that isn't
// serving its health port counts as unhealthy.
func TestHealthCommandNothingListening(t *testing.T) {
	// Grab a free port, then close the listener so connections are refused.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	host, port := splitHostPort(t, listener.Addr().String())
	if err := listener.Close(); err != nil {
		t.Fatalf("failed to close listener: %v", err)
	}

	cmd := newHealthCommand()
	cmd.SetArgs([]string{"--host=" + host, "--port=" + port, "--type=readiness"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error with nothing listening, got nil")
	}
}

// splitHostPort splits a listener address into the host and port flag values.
func splitHostPort(t *testing.T, addr string) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("failed to split %q: %v", addr, err)
	}
	return host, port
}
