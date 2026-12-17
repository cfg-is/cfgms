// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build windows

package launcherupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// The real-mechanism tests run copies of this test binary as the programs the
// mechanism acts on. TestMain turns such a copy into a helper before the
// testing package parses flags:
//
//	<exe> cfgms-launcherupdate-test-helper sleep <marker>
//	    a stand-in running launcher: writes <marker>, then sleeps until killed
//	<exe> cfgms-launcherupdate-test-helper service
//	    a minimal Windows service started by the SCM
//	<dir>\cfgms-steward.exe launcher-guard
//	    with a file guard-mode in <dir>: the test guard program in that mode
//	    (runTestGuardProgram, realguard_test.go); without it a stand-in guard
//	    started by Task Scheduler: writes the SID it runs as to
//	    <dir>\guard-ran.txt and waits for <dir>\guard-release
//
// A normal `go test` run passes only -test.* flags, so none of these match.
const (
	helperSentinel     = "cfgms-launcherupdate-test-helper"
	guardHelperExeName = "cfgms-steward.exe"
	guardRanFile       = "guard-ran.txt"
	guardReleaseFile   = "guard-release"
)

// The file names of the steward and launcher in a real-mechanism test root
// (realGuardPaths, installTestGuard), as in C:\Program Files\CFGMS.
const (
	testStewardFile  = guardHelperExeName
	testLauncherFile = "cfgms-steward-launcher.exe"
	testLauncherName = "cfgms-steward-launcher.exe"
)

// TestMain dispatches the helpers. It is a TestMain, not an init: the service
// helper calls svc.Run, and the Service Control Manager calls back into Go on
// a thread of its own. The Go runtime holds such a callback until package
// initialization has finished, so svc.Run started from an init never reports
// Running and the service stays START_PENDING. (The package's other TestMain,
// in build_helpers_test.go, is built only off Windows.) Both run the tests
// through runWithBinDir; on Windows under the CI watchdog
// (ci_watchdog_windows_test.go).
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == GuardSubcommand && isGuardHelperExe() {
		if hasGuardMode() {
			os.Exit(runTestGuardProgram())
		}
		os.Exit(runGuardHelper())
	}
	if len(os.Args) < 3 || os.Args[1] != helperSentinel {
		os.Exit(runTestsWithWatchdog(m))
	}
	switch os.Args[2] {
	case "sleep":
		os.Exit(runSleepHelper(os.Args[3:]))
	case "service":
		os.Exit(runServiceHelper(os.Args[3:]))
	}
	os.Exit(2)
}

// runTestsWithWatchdog runs the tests (runWithBinDir) under the CI watchdog
// (startCIWatchdog), which needs the flags parsed first.
func runTestsWithWatchdog(m *testing.M) int {
	flag.Parse()
	stop := startCIWatchdog()
	defer stop()
	return runWithBinDir(m)
}

func isGuardHelperExe() bool {
	exe, err := os.Executable()
	return err == nil && strings.EqualFold(filepath.Base(exe), guardHelperExeName)
}

// hasGuardMode reports whether a guard-mode file sits next to this executable.
func hasGuardMode() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(filepath.Dir(exe), "guard-mode"))
	return err == nil
}

// guardRunLine is the run record of the test guard program: the SID it runs
// as and its parent PID.
func guardRunLine() string {
	sid := "unknown"
	if u, err := user.Current(); err == nil {
		sid = u.Uid
	}
	return fmt.Sprintf("sid=%s ppid=%d", sid, os.Getppid())
}

// realMechanismRoot returns a launcher root for the tests that hand a guard
// executable to Task Scheduler: <long temp dir>\CFGMS, whose path passes the
// guard path rules. Its cleanup removes it, retrying while a process the test
// started (the guard, a service) still runs a file in it, before t.TempDir
// removes the rest.
func realMechanismRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(longTempDir(t), "CFGMS")
	mustNoError(t, os.Mkdir(root, 0o755))
	t.Cleanup(func() { removeAllRetrying(t, root, time.Minute) })
	mustNoError(t, validateWindowsGuardExe(root, filepath.Join(root, "versions", "test", testStewardFile)),
		"the real-mechanism root must pass the guard path rules")
	return root
}

// removeAllRetrying removes dir, retrying while Windows refuses to delete a
// file a process still runs or holds open, for at most limit.
func removeAllRetrying(t *testing.T, dir string, limit time.Duration) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := os.RemoveAll(dir)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			ciAnnotate(t, fmt.Sprintf("cleanup: remove %s: %v", dir, err))
			t.Errorf("cleanup: remove %s: %v", dir, err)
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// guardTaskFile is the file next to the test guard program that names the
// throwaway task it runs as (written by the test before Spawn).
const guardTaskFile = "task"

// realGuardRegistration is the guard's real task registration: the
// throwaway task named in <root>\versions\test\task and the task definition
// file under root.
func realGuardRegistration(root string) GuardRegistration {
	name, err := os.ReadFile(filepath.Join(root, "versions", "test", guardTaskFile)) // #nosec G304 -- test root
	if err != nil {
		return missingRegistration{err: err}
	}
	return windowsTaskRegistration{
		taskName:       strings.TrimSpace(string(name)),
		definitionPath: guardTaskDefinitionPath(Paths{Root: root}),
	}
}

// missingRegistration is the registration of a test guard whose task file is
// missing: removing it fails, so the test sees the setup error.
type missingRegistration struct{ err error }

func (r missingRegistration) Remove(context.Context) error {
	return fmt.Errorf("test guard: no task name: %w", r.err)
}

// e2eServiceController is the e2e guard's service controller: the production
// SCM controller (NewServiceController) for the throwaway service.
func e2eServiceController(name string) ServiceController {
	return windowsServiceController{name: name, stopTimeout: serviceStopTimeout, poll: servicePollEvery}
}

func runSleepHelper(args []string) int {
	if len(args) != 1 {
		return 2
	}
	if err := os.WriteFile(args[0], []byte("started"), 0o600); err != nil {
		return 3
	}
	time.Sleep(5 * time.Minute) // the test kills it long before
	return 0
}

func runGuardHelper() int {
	exe, err := os.Executable()
	if err != nil {
		return 3
	}
	dir := filepath.Dir(exe)
	// Hold guard.lock like the real guard: <root>\versions\<v>\<exe>.
	lockPaths := Paths{Root: filepath.Dir(filepath.Dir(dir))}
	if err := os.MkdirAll(lockPaths.Dir(), 0o755); err != nil {
		return 7
	}
	unlock, err := atomicfile.LockFile(context.Background(), lockPaths.GuardLockPath())
	if err != nil {
		return 8
	}
	defer unlock()
	u, err := user.Current()
	if err != nil {
		return 4
	}
	tmp := filepath.Join(dir, guardRanFile+".tmp")
	if err := os.WriteFile(tmp, []byte(u.Uid), 0o600); err != nil {
		return 5
	}
	if err := os.Rename(tmp, filepath.Join(dir, guardRanFile)); err != nil {
		return 6
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, guardReleaseFile)); err == nil {
			return 0
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0
}

// helperService is a minimal service. While its ignoreStop file exists it
// ignores Stop, like a hung launcher.
type helperService struct{ ignoreStop string }

func (h helperService) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for req := range r {
		switch req.Cmd {
		case svc.Interrogate:
			status <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			if h.ignoringStop() {
				continue
			}
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

func (h helperService) ignoringStop() bool {
	if h.ignoreStop == "" {
		return false
	}
	_, err := os.Stat(h.ignoreStop)
	return err == nil
}

func runServiceHelper(args []string) int {
	h := helperService{}
	if len(args) == 1 && args[0] != "-" {
		h.ignoreStop = args[0]
	}
	if err := svc.Run("", h); err != nil {
		return 3
	}
	return 0
}

// requireElevated skips when the test process is not elevated: creating
// services and SYSTEM scheduled tasks needs Administrator. With
// CFGMS_REQUIRE_REAL_MECHANISM=1 it fails instead (skipRealMechanism), so a
// CI leg that sets it cannot pass on skipped tests.
func requireElevated(t *testing.T) {
	t.Helper()
	ciReportOnFailure(t)
	if !windows.GetCurrentProcessToken().IsElevated() {
		skipRealMechanism(t, "skipping: needs Administrator to create a service or a SYSTEM scheduled task")
	}
}

// copySelf copies this test binary to dst and returns the copy's SHA-256.
func copySelf(t *testing.T, dst string) string {
	t.Helper()
	exe, err := os.Executable()
	mustNoError(t, err)
	in, err := os.Open(exe) // #nosec G304 -- this test binary
	mustNoError(t, err)
	defer func() { _ = in.Close() }()
	mustNoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) // #nosec G302,G304 -- test exe in t.TempDir
	mustNoError(t, err)
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	mustNoError(t, err)
	mustNoError(t, out.Close())
	return hex.EncodeToString(h.Sum(nil))
}

// runningHelper is a started sleep helper. exited is closed once it exits.
type runningHelper struct {
	cmd    *exec.Cmd
	exited chan struct{}
}

func (h *runningHelper) alive() bool {
	select {
	case <-h.exited:
		return false
	default:
		return true
	}
}

// startSleeper starts exe as a sleep helper, waits until it runs, and kills it
// at cleanup (before the t.TempDir holding exe is removed).
func startSleeper(t *testing.T, exe string) *runningHelper {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "started")
	cmd := exec.Command(exe, helperSentinel, "sleep", marker) // #nosec G204 -- test helper copy of this binary
	mustNoError(t, cmd.Start())
	h := &runningHelper{cmd: cmd, exited: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(h.exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-h.exited
	})
	waitForFile(t, marker, 30*time.Second)
	return h
}

// waitForFile waits until path exists and returns its content.
func waitForFile(t *testing.T, path string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		raw, err := os.ReadFile(path) // #nosec G304 -- test path
		if err == nil {
			return string(raw)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			mustNoError(t, err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not appear within %s", path, timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
