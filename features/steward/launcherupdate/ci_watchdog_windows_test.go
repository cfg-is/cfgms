// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// The Windows CI legs run this package with `go test -short -timeout=10m`,
// and their job logs cannot be read, only the check run's annotations. When
// the package runs out of time, go test's own timeout panic, which names the
// running tests, is not an annotation. The watchdog that TestMain starts
// prints one, at ciWatchdogShare of the -timeout, naming the tests that run
// then (startCIWatchdog).

// ciWatchdogShare is the part of the -timeout after which the watchdog
// annotates the tests that still run: 8m30s of 10m.
const ciWatchdogShare = 0.85

// ciWatchdogDelay is when the watchdog fires for a -timeout of timeout; zero
// (no timeout) means never.
func ciWatchdogDelay(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 0
	}
	return time.Duration(float64(timeout) * ciWatchdogShare)
}

// startCIWatchdog starts the watchdog on GitHub Actions and returns its stop
// function. flag.Parse must have run, so that -test.timeout is known.
func startCIWatchdog() (stop func()) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return func() {}
	}
	timeout := testTimeoutFlag()
	delay := ciWatchdogDelay(timeout)
	if delay == 0 {
		return func() {}
	}
	timer := time.AfterFunc(delay, func() {
		ciCommandLine("error", "launcherupdate watchdog", ciWatchdogMessage(delay, timeout, runningTestNames(allGoroutineStacks())))
	})
	return func() { timer.Stop() }
}

// ciWatchdogMessage names the tests still running after elapsed of timeout.
func ciWatchdogMessage(elapsed, timeout time.Duration, running []string) string {
	names := "none found in the goroutine stacks"
	if len(running) > 0 {
		names = strings.Join(running, ", ")
	}
	return fmt.Sprintf("the launcherupdate tests still run after %s of the %s -timeout; running: %s", elapsed, timeout, names)
}

// testTimeoutFlag is the value of -test.timeout, or zero.
func testTimeoutFlag() time.Duration {
	f := flag.Lookup("test.timeout")
	if f == nil {
		return 0
	}
	g, ok := f.Value.(flag.Getter)
	if !ok {
		return 0
	}
	d, _ := g.Get().(time.Duration)
	return d
}

// allGoroutineStacks is the stack of every goroutine (runtime.Stack).
func allGoroutineStacks() []byte {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) || len(buf) >= 64<<20 {
			return buf[:n]
		}
		buf = make([]byte, 2*len(buf))
	}
}

// testFrame matches a frame of a test function of this package in a stack.
var testFrame = regexp.MustCompile(`launcherupdate\.(Test[A-Za-z0-9_]*)`)

// runningTestNames returns the test functions of this package on the given
// goroutine stacks, sorted and without TestMain: the tests running when the
// stacks were taken. A subtest shows as its top-level test.
func runningTestNames(stacks []byte) []string {
	seen := map[string]bool{}
	for _, m := range testFrame.FindAllSubmatch(stacks, -1) {
		if name := string(m[1]); name != "TestMain" {
			seen[name] = true
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// TestRunningTestNames_NamesTheRunningTest: the goroutine stacks taken while
// a test runs name that test, and a subtest by its top-level test, but not
// TestMain.
func TestRunningTestNames_NamesTheRunningTest(t *testing.T) {
	ciReportOnFailure(t)
	got := runningTestNames(allGoroutineStacks())
	if !containsString(got, "TestRunningTestNames_NamesTheRunningTest") || containsString(got, "TestMain") {
		t.Fatalf("running tests %v", got)
	}
	t.Run("sub", func(t *testing.T) {
		if got := runningTestNames(allGoroutineStacks()); !containsString(got, "TestRunningTestNames_NamesTheRunningTest") {
			t.Fatalf("running tests from a subtest %v", got)
		}
	})
}

// TestCIWatchdogDelay: the watchdog fires at 8m30s of a 10m -timeout and
// never without a timeout; its message names the running tests.
func TestCIWatchdogDelay(t *testing.T) {
	ciReportOnFailure(t)
	if got := ciWatchdogDelay(10 * time.Minute); got != 8*time.Minute+30*time.Second {
		t.Fatalf("delay for 10m = %s, want 8m30s", got)
	}
	if got := ciWatchdogDelay(0); got != 0 {
		t.Fatalf("delay without a timeout = %s, want 0", got)
	}
	msg := ciWatchdogMessage(8*time.Minute+30*time.Second, 10*time.Minute, []string{"TestA", "TestB"})
	if !strings.Contains(msg, "TestA, TestB") || !strings.Contains(msg, "8m30s") {
		t.Fatalf("message %q", msg)
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
