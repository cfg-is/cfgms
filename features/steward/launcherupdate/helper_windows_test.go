// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build windows

package launcherupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
//	    a stand-in guard started by Task Scheduler: writes the SID it runs as
//	    to <dir>\guard-ran.txt and waits for <dir>\guard-release
//
// A normal `go test` run passes only -test.* flags, so none of these match.
const (
	helperSentinel     = "cfgms-launcherupdate-test-helper"
	guardHelperExeName = "cfgms-steward.exe"
	guardRanFile       = "guard-ran.txt"
	guardReleaseFile   = "guard-release"
)

// TestMain dispatches the helpers. It is a TestMain, not an init: the service
// helper calls svc.Run, and the Service Control Manager calls back into Go on
// a thread of its own. The Go runtime holds such a callback until package
// initialization has finished, so svc.Run started from an init never reports
// Running and the service stays START_PENDING. (The package's other TestMain,
// in build_helpers_test.go, is built only off Windows.)
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == GuardSubcommand && isGuardHelperExe() {
		os.Exit(runGuardHelper())
	}
	if len(os.Args) < 3 || os.Args[1] != helperSentinel {
		os.Exit(m.Run())
	}
	switch os.Args[2] {
	case "sleep":
		os.Exit(runSleepHelper(os.Args[3:]))
	case "service":
		os.Exit(runServiceHelper(os.Args[3:]))
	}
	os.Exit(2)
}

func isGuardHelperExe() bool {
	exe, err := os.Executable()
	return err == nil && strings.EqualFold(filepath.Base(exe), guardHelperExeName)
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
// services and SYSTEM scheduled tasks needs Administrator. The Windows CI leg
// runs elevated, so there the tests always run.
func requireElevated(t *testing.T) {
	t.Helper()
	ciReportOnFailure(t)
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("skipping: needs Administrator to create a service or a SYSTEM scheduled task")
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
