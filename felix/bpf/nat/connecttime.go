// Copyright (c) 2020-2026 Tigera, Inc. All rights reserved.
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
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/projectcalico/calico/felix/bpf"
	"github.com/projectcalico/calico/felix/bpf/bpfdefs"
	"github.com/projectcalico/calico/felix/bpf/jump"
	"github.com/projectcalico/calico/felix/bpf/libbpf"
	"github.com/projectcalico/calico/felix/bpf/maps"
	"github.com/projectcalico/calico/felix/bpf/utils"
)

const (
	MapIndexCTLBConnectV6 = iota
	MapIndexCTLBSendV6
	MapIndexCTLBRecvV6
)

var ctlbProgToIndex = map[string]int{
	"calico_connect_v6": MapIndexCTLBConnectV6,
	"calico_sendmsg_v6": MapIndexCTLBSendV6,
	"calico_recvmsg_v6": MapIndexCTLBRecvV6,
}

var ConnMapParameters = maps.MapParameters{
	Type:       "prog_array",
	KeySize:    4,
	ValueSize:  4,
	MaxEntries: 1,
	Name:       "cali_ctlb_conn",
}

var SendMapParameters = maps.MapParameters{
	Type:       "prog_array",
	KeySize:    4,
	ValueSize:  4,
	MaxEntries: 1,
	Name:       "cali_ctlb_send",
}

var RecvMapParameters = maps.MapParameters{
	Type:       "prog_array",
	KeySize:    4,
	ValueSize:  4,
	MaxEntries: 1,
	Name:       "cali_ctlb_recv",
}

// StartupCheckError is a failed host CTLB startup check. Felix cannot run
// without host CTLB, so it is fatal.
type StartupCheckError struct {
	Check string
	Step  string
	Err   error
}

func (e *StartupCheckError) Error() string {
	if e.Step == "" {
		return fmt.Sprintf("startup check %q failed: %v", e.Check, e.Err)
	}
	return fmt.Sprintf("startup check %q failed at %s: %v", e.Check, e.Step, e.Err)
}

func (e *StartupCheckError) Unwrap() error {
	return e.Err
}

func attachCheckErr(step string, err error) error {
	return &StartupCheckError{Check: "cgroup attach", Step: step, Err: err}
}

// Protocol bits of a CTLB scope, matching CTLB_PROTO_* in globals.h.
const (
	CTLBProtoTCP uint8 = 0x1
	CTLBProtoUDP uint8 = 0x2
)

// CTLBScopes is the protocols that CTLB translates for host-netns sockets and
// for all other sockets.
type CTLBScopes struct {
	Host uint8
	Pod  uint8
}

func (s CTLBScopes) coversUDP() bool {
	return (s.Host|s.Pod)&CTLBProtoUDP != 0
}

// HostNetnsCookie returns the cookie of the netns that Felix runs in, which
// is the host netns.
func HostNetnsCookie() (uint64, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
}

func ProgramsMaps() []maps.Map {
	return []maps.Map{
		maps.NewPinnedMap(ConnMapParameters),
		maps.NewPinnedMap(SendMapParameters),
		maps.NewPinnedMap(RecvMapParameters),
	}
}

func RemoveConnectTimeLoadBalancer(ipv4Enabled bool, cgroupv2 string) error {
	if os.Getenv("FELIX_DebugSkipCTLBCleanup") == "true" {
		log.Info("FV special case: skipping CTLB cleanup")
		return nil
	}

	bpfMount, err := utils.MaybeMountBPFfs()
	if err != nil {
		return fmt.Errorf("failed to mount bpffs: %w", err)
	}

	pinDir := path.Join(bpfMount, bpfdefs.CtlbPinDir)
	defer bpf.CleanUpCalicoPins(pinDir)
	ctlbProgsMap := ProgramsMaps()
	for _, index := range ctlbProgToIndex {
		if err := ctlbProgsMap[index].EnsureExists(); err != nil {
			return fmt.Errorf("failed to create ctlb jump map: %w", err)
		}
	}
	for _, index := range ctlbProgToIndex {
		err := ctlbProgsMap[index].Delete(jump.Key(0))
		if err != nil && !os.IsNotExist(err) {
			log.Errorf("failed to delete the ctlb jump map entry: %s", err)
		}
	}
	for _, index := range ctlbProgToIndex {
		ctlbProgsMap[index].Close()
		os.Remove(ctlbProgsMap[index].Path())
	}

	if err := detachCtlbPrograms(pinDir); err != nil {
		return err
	}
	bpf.CleanUpCalicoPins(pinDir)
	return nil
}

func detachCtlbPrograms(pinDir string) error {
	err := filepath.Walk(pinDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(info.Name(), "cali_") || strings.HasPrefix(info.Name(), "calico_") {
			log.WithField("path", path).Debug("Detaching pinned link")
			link, err := libbpf.OpenLink(path)
			if err != nil {
				log.WithField("path", path).Error("Error opening link")
				return err
			}
			defer link.Close()
			err = link.Detach()
			if err != nil {
				log.WithField("path", path).Error("Error detaching link")
				return err
			}
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		log.WithError(err).Error("error detaching link")
		return err
	}
	return nil
}

func loadProgram(logLevel, ipver string, globals *libbpf.CTLBGlobalData) (*libbpf.Obj, error) {
	filename := path.Join(bpfdefs.ObjectDir, ProgFileName(logLevel, ipver))
	obj, err := bpf.LoadObject(filename, globals)
	if err != nil {
		return nil, fmt.Errorf("error loading %s:%w", filename, err)
	}
	return obj, nil
}

// tryUpdateExistingCTLBLink updates the program behind a previously-pinned
// cgroup link. It returns needsReattach=true if the pin should be discarded and
// the caller should perform a fresh AttachCGroup + Pin — currently that means
// the kernel reported ENOLINK, i.e. the link was severed from the cgroup.
func tryUpdateExistingCTLBLink(obj *libbpf.Obj, progName, progPinPath string) (needsReattach bool, err error) {
	link, err := libbpf.OpenLink(progPinPath)
	if err != nil {
		return false, fmt.Errorf("error opening link %s : %w", progPinPath, err)
	}
	defer link.Close()
	if err := link.Update(obj, progName); err != nil {
		if errors.Is(err, unix.ENOLINK) {
			log.WithField("program", progName).Debug("Cgroup link severed, re-attaching")
			if rmErr := os.Remove(progPinPath); rmErr != nil && !os.IsNotExist(rmErr) {
				return false, fmt.Errorf("error removing stale pin %s: %w", progPinPath, rmErr)
			}
			return true, nil
		}
		return false, fmt.Errorf("error updating program %s : %w", progName, err)
	}
	return false, nil
}

func attachProgram(name, ipver, bpfMount, cgroupPath string, obj *libbpf.Obj) error {
	progName := "calico_" + name + "_v" + ipver
	progPinPath := path.Join(bpfMount, progName)
	if _, err := os.Stat(progPinPath); err == nil {
		needsReattach, err := tryUpdateExistingCTLBLink(obj, progName, progPinPath)
		if err != nil {
			return err
		}
		if !needsReattach {
			return nil
		}
		// Pin existed but the underlying cgroup link was severed (e.g. cleared
		// across a Felix restart). Fall through to a fresh AttachCGroup + Pin.
	}

	link, err := obj.AttachCGroup(cgroupPath, progName)
	if err != nil {
		return fmt.Errorf("failed to attach program %s: %w", progName, err)
	}
	if link != nil {
		defer link.Close()
		err := link.Pin(progPinPath)
		if err != nil {
			return fmt.Errorf("failed to pin program %s:%w", progName, err)
		}
	}
	log.WithFields(log.Fields{"program": progName, "cgroup": cgroupPath}).Info("Loaded cgroup program")
	return nil
}

func updateCTLBJumpMap(jumpMap maps.Map, obj *libbpf.Obj, prog string) error {
	fd, err := obj.ProgramFD(prog)
	if err != nil {
		return fmt.Errorf("failed to get prog FD. Program = %s: %w", prog, err)
	}

	err = maps.UpdateMapEntry(jumpMap.MapFD(), jump.Key(0), jump.Value(uint32(fd)))
	if err != nil {
		log.WithError(err).Errorf("Failed to update %s map at index 0", prog)
		return err
	}
	return nil
}

func installCTLB(ipv4Enabled, ipv6Enabled bool, cgroupv2 string, logLevel string, udpNotSeen time.Duration, scopes CTLBScopes, ctlbProgsMap []maps.Map) error {
	cookie, err := HostNetnsCookie()
	if err != nil {
		return attachCheckErr("host netns cookie", err)
	}
	globals := &libbpf.CTLBGlobalData{
		UDPNotSeen:      udpNotSeen,
		HostProtos:      scopes.Host,
		PodProtos:       scopes.Pod,
		HostNetnsCookie: cookie,
	}
	excludeUDP := !scopes.coversUDP()

	bpfMount, err := utils.MaybeMountBPFfs()
	if err != nil {
		return attachCheckErr("bpffs mount", err)
	}

	pinDir := path.Join(bpfMount, bpfdefs.CtlbPinDir)
	if err = os.MkdirAll(pinDir, 0700); err != nil {
		return attachCheckErr("pin dir", err)
	}

	cgroupPath, err := ensureCgroupPath(cgroupv2)
	if err != nil {
		return attachCheckErr("cgroup mount", err)
	}

	var v4Obj, v6Obj *libbpf.Obj

	// Load and attach v4, v46 CTLB program.
	if ipv4Enabled {
		v4Obj, err = loadProgram(logLevel, "4", globals)
		if err != nil {
			return attachCheckErr("program load", err)
		}
		defer v4Obj.Close()

		v46Obj, err := loadProgram(logLevel, "46", globals)
		if err != nil {
			return attachCheckErr("program load", err)
		}
		defer v46Obj.Close()
		err = attachProgram("connect", "4", pinDir, cgroupPath, v4Obj)
		if err != nil {
			return attachCheckErr("program attach", err)
		}
		err = attachProgram("connect", "46", pinDir, cgroupPath, v46Obj)
		if err != nil {
			return attachCheckErr("program attach", err)
		}

		if !excludeUDP {
			err = attachProgram("sendmsg", "4", pinDir, cgroupPath, v4Obj)
			if err != nil {
				return attachCheckErr("program attach", err)
			}

			err = attachProgram("recvmsg", "4", pinDir, cgroupPath, v4Obj)
			if err != nil {
				return attachCheckErr("program attach", err)
			}

			err = attachProgram("sendmsg", "46", pinDir, cgroupPath, v46Obj)
			if err != nil {
				return attachCheckErr("program attach", err)
			}

			err = attachProgram("recvmsg", "46", pinDir, cgroupPath, v46Obj)
			if err != nil {
				return attachCheckErr("program attach", err)
			}
		}
	}
	// Load the v6 CTLB program.
	if ipv6Enabled {
		v6Obj, err = loadProgram(logLevel, "6", globals)
		if err != nil {
			return attachCheckErr("program load", err)
		}
		defer v6Obj.Close()
		// If dual-stack, populate the jump maps with v6 ctlb programs.
		if ipv4Enabled {
			for prog, index := range ctlbProgToIndex {
				err = updateCTLBJumpMap(ctlbProgsMap[index], v6Obj, prog)
				if err != nil {
					return attachCheckErr("program attach", err)
				}
			}
		} else {
			err = attachProgram("connect", "6", pinDir, cgroupPath, v6Obj)
			if err != nil {
				return attachCheckErr("program attach", err)
			}

			if !excludeUDP {
				err = attachProgram("sendmsg", "6", pinDir, cgroupPath, v6Obj)
				if err != nil {
					return attachCheckErr("program attach", err)
				}

				err = attachProgram("recvmsg", "6", pinDir, cgroupPath, v6Obj)
				if err != nil {
					return attachCheckErr("program attach", err)
				}
			}
		}
	}
	return nil
}

func InstallConnectTimeLoadBalancer(ipv4Enabled, ipv6Enabled bool, cgroupv2 string, logLevel string, udpNotSeen time.Duration, scopes CTLBScopes, ctlbProgramsMap []maps.Map) error {
	return installCTLB(ipv4Enabled, ipv6Enabled, cgroupv2, logLevel, udpNotSeen, scopes, ctlbProgramsMap)
}

func ProgFileName(logLevel, ipver string) string {
	logLevel = strings.ToLower(logLevel)
	if logLevel == "off" {
		logLevel = "no_log"
	}

	return fmt.Sprintf("connect_balancer_%s_v%s.o", logLevel, ipver)
}

func ensureCgroupPath(cgroupv2 string) (string, error) {
	cgroupRoot, err := utils.MaybeMountCgroupV2()
	if err != nil {
		return "", err
	}
	cgroupPath := cgroupRoot
	if cgroupv2 != "" {
		cgroupPath = path.Clean(path.Join(cgroupRoot, cgroupv2))
		if !strings.HasPrefix(cgroupPath, path.Clean(cgroupRoot)) {
			log.Panic("Invalid cgroup path outside the root")
		}
		err = os.MkdirAll(cgroupPath, 0766)
		if err != nil {
			log.WithError(err).Error("Failed to make cgroup")
			return "", fmt.Errorf("failed to create cgroup: %w", err)
		}
	}
	return cgroupPath, nil
}
