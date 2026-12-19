// Copyright (c) 2021-2026 Tigera, Inc. All rights reserved.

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

package populator

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"time"

	log "github.com/sirupsen/logrus"
)

// Timeout for querying BIRD
var birdTimeOut = 2 * time.Second

type birdConn struct {
	conn net.Conn
	ipv  IPFamily
}

func (bc *birdConn) Close() {
	if bc.conn == nil {
		log.Fatal("Cannot close a nil bird connection")
	}
	_ = bc.conn.Close()
}

// getBirdConn return a connection to bird socket.
func getBirdConn(ipv IPFamily) (*birdConn, error) {
	birdSuffix := ipv.BirdSuffix()
	// The /var/run/bird socket is the default location for non-containerized installs.
	return dialBird(ipv, fmt.Sprintf("/var/run/calico/bird%s.ctl", birdSuffix), fmt.Sprintf("/var/run/bird/bird%s.ctl", birdSuffix))
}

func dialBird(ipv IPFamily, socketPath, fallbackSocketPath string) (*birdConn, error) {
	c, err := net.Dial("unix", socketPath)
	if err != nil {
		log.Debugf("Failed to connect to BIRD socket %s, trying %s", socketPath, fallbackSocketPath)
		var fallbackErr error
		c, fallbackErr = net.Dial("unix", fallbackSocketPath)
		if fallbackErr != nil {
			return nil, ErrorSocketConnection{Err: fmt.Errorf("%w; %w", err, fallbackErr), ipv: ipv}
		}
	}

	return &birdConn{conn: c, ipv: ipv}, nil
}

// Error indicating connection to bird socket failed.
type ErrorSocketConnection struct {
	Err error
	ipv IPFamily
}

func (e ErrorSocketConnection) Error() string {
	return fmt.Sprintf("Error querying BIRD: unable to connect to BIRDv%s socket: %v", e.ipv, e.Err)
}

// SocketMissing reports whether every socket path failed because nothing exists there.  BIRD
// removes its socket when it exits cleanly, so that means BIRD isn't running, as for an IP
// family the node doesn't use; whereas a socket that refuses connections was left by a BIRD
// that crashed.
func (e ErrorSocketConnection) SocketMissing() bool {
	errs := []error{e.Err}
	if joined, ok := e.Err.(interface{ Unwrap() []error }); ok {
		errs = joined.Unwrap()
	}
	for _, err := range errs {
		if !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}
