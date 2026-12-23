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

package daemon

import (
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	log "github.com/sirupsen/logrus"
)

var _ = Describe("manageShutdown", func() {
	var exitCodes chan int

	BeforeEach(func() {
		// The stub ends the calling goroutine, as a real exit would end the
		// process, so nothing after the exit call runs.
		exitCodes = make(chan int, 1)
		logger := log.StandardLogger()
		oldExit := logger.ExitFunc
		logger.ExitFunc = func(rc int) {
			exitCodes <- rc
			runtime.Goexit()
		}
		DeferCleanup(func() { logger.ExitFunc = oldExit })
	})

	// firstExit returns the first exit code.  Receive with a matcher would
	// skip a wrong code and pass on a later one.
	firstExit := func() int {
		var rc int
		Eventually(exitCodes, "5s").Should(Receive(&rc))
		return rc
	}

	// startShutdown runs manageShutdown until it exits.  Its cleanup runs
	// before the real exit function is put back, so a late exit can't end
	// the test binary.
	startShutdown := func(
		signalChan chan os.Signal,
		failureReportChan chan string,
		driverCmd *exec.Cmd,
		stopSignalChans []chan<- *sync.WaitGroup,
		restartDelay time.Duration,
	) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			manageShutdown(signalChan, failureReportChan, driverCmd, stopSignalChans, restartDelay)
		}()
		DeferCleanup(func() {
			// A shutdown that never finishes is blocked on these channels.
			// Closing them would wake it, so close them only after it has
			// exited.
			Eventually(done, "5s").Should(BeClosed())
			close(signalChan)
			close(failureReportChan)
		})
	}

	DescribeTable("exits with status 0 when asked to stop",
		func(sig os.Signal) {
			signalChan := make(chan os.Signal, 1)
			signalChan <- sig
			startShutdown(signalChan, make(chan string), nil, nil, 0)

			Expect(firstExit()).To(Equal(0))
		},
		Entry("by SIGTERM", syscall.SIGTERM),
		Entry("by SIGINT", syscall.SIGINT),
	)

	It("stops the components and the driver before it exits with status 0", func() {
		driver := exec.Command("sleep", "60")
		Expect(driver.Start()).To(Succeed())
		DeferCleanup(func() { _ = driver.Process.Kill() })

		// The component holds the shutdown until the spec releases it.
		stopChan := make(chan *sync.WaitGroup, 1)
		stopping := make(chan struct{})
		release := make(chan struct{})
		go func() {
			wg := <-stopChan
			close(stopping)
			<-release
			wg.Done()
		}()

		signalChan := make(chan os.Signal, 1)
		signalChan <- syscall.SIGTERM
		startShutdown(signalChan, make(chan string), driver, []chan<- *sync.WaitGroup{stopChan}, 0)

		Eventually(stopping, "5s").Should(BeClosed())
		Consistently(exitCodes, "200ms").ShouldNot(Receive())
		close(release)

		Expect(firstExit()).To(Equal(0))
		// The exit follows the driver's exit, so its state is safe to read.
		status := driver.ProcessState.Sys().(syscall.WaitStatus)
		Expect(status.Signal()).To(Equal(syscall.SIGTERM))
	})

	It("exits with status 1 on a fatal error", func() {
		failureReportChan := make(chan string, 1)
		failureReportChan <- reasonFatalError
		startShutdown(make(chan os.Signal), failureReportChan, nil, nil, 0)

		Expect(firstExit()).To(Equal(1))
	})

	// In the specs below, the long restart delay keeps the shutdown waiting
	// so that the stop signal arrives before the delayed exit.

	It("exits with status 0 when SIGTERM arrives during a config-change shutdown", func() {
		signalChan := make(chan os.Signal, 2)
		signalChan <- syscall.SIGHUP
		signalChan <- syscall.SIGTERM
		startShutdown(signalChan, make(chan string), nil, nil, time.Hour)

		Expect(firstExit()).To(Equal(0))
	})

	It("still fails when SIGTERM arrives during a fatal-error shutdown", func() {
		// Unbuffered, so the send returns only once the shutdown has begun
		// and the signal can't be picked up as the reason for it.
		failureReportChan := make(chan string)
		signalChan := make(chan os.Signal, 1)
		startShutdown(signalChan, failureReportChan, nil, nil, time.Hour)
		failureReportChan <- reasonFatalError
		signalChan <- syscall.SIGTERM

		Expect(firstExit()).To(Equal(1))
	})

	It("exits with the config-change code on SIGHUP", func() {
		signalChan := make(chan os.Signal, 1)
		signalChan <- syscall.SIGHUP
		startShutdown(signalChan, make(chan string), nil, nil, 0)

		Expect(firstExit()).To(Equal(configChangedRC))
	})
})

var _ = Describe("shutDownProcess", func() {
	// shutDownProcess never returns: it reports the reason to the shutdown
	// monitor and then panics as a backstop.  Run it in a goroutine and
	// recover so a stray panic can't outlive the spec.
	runInBackground := func(fc *DataplaneConnector, reason string) <-chan any {
		panicked := make(chan any, 1)
		go func() {
			defer func() { panicked <- recover() }()
			fc.shutDownProcess(reason)
		}()
		return panicked
	}

	// Regression test for the start-of-day deadlock: if the shutdown monitor
	// (the only reader of failureReportChan) hasn't started, the report send
	// must not block forever.  Before the fix, the panic backstop sat after
	// an unconditional blocking send, so this hung indefinitely.
	It("panics instead of blocking when the shutdown monitor never reads", func() {
		fc := &DataplaneConnector{
			failureReportChan:     make(chan string), // Unbuffered, no reader.
			shutdownReportTimeout: 100 * time.Millisecond,
		}

		panicked := runInBackground(fc, reasonConfigChanged)
		Eventually(panicked, "5s").Should(Receive(Not(BeNil())))
	})

	It("delivers the reason to the monitor and then panics as a backstop", func() {
		reportChan := make(chan string)
		fc := &DataplaneConnector{
			failureReportChan:     reportChan,
			shutdownReportTimeout: 100 * time.Millisecond,
		}

		received := make(chan string, 1)
		go func() { received <- <-reportChan }()

		panicked := runInBackground(fc, reasonConfigChanged)

		// The reason reaches the monitor: the send is not lost.
		Eventually(received, "5s").Should(Receive(Equal(reasonConfigChanged)))
		// The backstop still fires once the monitor fails to tear us down.
		Eventually(panicked, "5s").Should(Receive(Not(BeNil())))
	})
})
