// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// The launchd part of the end-to-end launcher rollout tests, whose shared
// flow is in rollout_e2e_test.go. The service is a throwaway LaunchDaemon in
// the system domain, bootstrapped from a root-owned plist in a temp dir and
// defined like the production com.cfgms.steward
// (cmd/steward/service/manager_darwin.go): RunAtLoad and KeepAlive. The
// guard is registered as the real com.cfgms.launcher-guard.

// TestRealLaunchdE2E_NewLauncherReplacesFixedPathAndServiceRunsIt: criterion
// 3 under real launchd.
func TestRealLaunchdE2E_NewLauncherReplacesFixedPathAndServiceRunsIt(t *testing.T) {
	requireRealLaunchd(t)
	runRolloutCommits(t, newLaunchdTestService(), currentBaseline(t))
}

// TestRealLaunchdE2E_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController:
// criterion 4 under real launchd.
func TestRealLaunchdE2E_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController(t *testing.T) {
	requireRealLaunchd(t)
	runRolloutRollsBack(t, newLaunchdTestService(), currentBaseline(t))
}

// TestRealLaunchdE2E_FromFloorLauncher_NewLauncherReplacesFixedPathAndServiceRunsIt:
// criterion 3 under real launchd for a steward installed with the floor
// release's launcher, which predates the launcher rollout.
func TestRealLaunchdE2E_FromFloorLauncher_NewLauncherReplacesFixedPathAndServiceRunsIt(t *testing.T) {
	requireRealLaunchd(t)
	runRolloutCommits(t, newLaunchdTestService(), floorBaseline(t))
}

// TestRealLaunchdE2E_FromFloorLauncher_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController:
// criterion 4 under real launchd for a steward installed with the floor
// release's launcher: the guard puts the floor launcher back.
func TestRealLaunchdE2E_FromFloorLauncher_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController(t *testing.T) {
	requireRealLaunchd(t)
	runRolloutRollsBack(t, newLaunchdTestService(), floorBaseline(t))
}

// e2eServiceController is the e2e guard's service controller: the production
// launchd controller (NewServiceController) for the throwaway label.
func e2eServiceController(label string) ServiceController { return launchdService{label: label} }

// lsofPath is the fixed path of lsof on macOS.
const lsofPath = "/usr/sbin/lsof"

// launchdTestService is the throwaway steward LaunchDaemon. dir holds its
// plist and log once started.
type launchdTestService struct {
	label string
	dir   string
}

func newLaunchdTestService() *launchdTestService {
	return &launchdTestService{label: fmt.Sprintf("com.cfgms.launcher-e2e.%d.%d", os.Getpid(), rolloutSeq.Add(1))}
}

func (s *launchdTestService) name() string { return s.label }

func (s *launchdTestService) target() string { return "system/" + s.label }

func (s *launchdTestService) logPath() string { return filepath.Join(s.dir, "service.log") }

func (s *launchdTestService) start(t *testing.T, argv []string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cfgms-launcher-e2e-service-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	// #nosec G302 -- a LaunchDaemon plist directory is traversable.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s.dir = dir
	plist, err := stewardTestPlist(s.label, argv, s.logPath())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, s.label+".plist")
	if err := writeServiceFile(path, plist); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		logMechanismOnFailure(t, s.label)
		if t.Failed() {
			data, _ := os.ReadFile(s.logPath()) // #nosec G304 -- test temp path
			t.Logf("--- %s output ---\n%s", s.label, data)
		}
		job := detachedjob.Job{LaunchdLabel: s.label, PlistPath: path}
		if err := job.Unregister(context.Background()); err != nil {
			t.Errorf("cleanup: boot out %s: %v", s.target(), err)
		}
		waitLaunchdJobGone(t, s.target())
	})
	if out, err := detachedjob.RunLaunchctl(context.Background(), "bootstrap", "system", path); err != nil {
		t.Fatalf("launchctl bootstrap system %s: %v: %s", path, err, out)
	}
}

// stewardTestPlist renders the throwaway service like the production steward
// plist: argv as ProgramArguments, RunAtLoad and KeepAlive, output to logPath.
func stewardTestPlist(label string, argv []string, logPath string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	if err := plistString(&b, "Label", label); err != nil {
		return nil, err
	}
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range argv {
		b.WriteString("\t\t<string>")
		if err := xml.EscapeText(&b, []byte(a)); err != nil {
			return nil, err
		}
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n")
	for _, key := range []string{"StandardOutPath", "StandardErrorPath"} {
		if err := plistString(&b, key, logPath); err != nil {
			return nil, err
		}
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes(), nil
}

// plistString appends one string entry of a plist dictionary.
func plistString(b *bytes.Buffer, key, val string) error {
	b.WriteString("\t<key>" + key + "</key>\n\t<string>")
	if err := xml.EscapeText(b, []byte(val)); err != nil {
		return err
	}
	b.WriteString("</string>\n")
	return nil
}

// mainPID is the `pid = <n>` of `launchctl print`, which launchd shows while
// the job runs.
func (s *launchdTestService) mainPID(*testing.T) int {
	out, err := detachedjob.RunLaunchctl(context.Background(), "print", s.target())
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "pid = "); ok {
			pid, _ := strconv.Atoi(strings.TrimSpace(v))
			return pid
		}
	}
	return 0
}

// requireExecutes checks that the fixed path holds want and that the
// process's text file is the fixed path's inode (lsof -Fi): a process still
// running the old launcher executes the inode that a rename replaced.
func (s *launchdTestService) requireExecutes(t *testing.T, pid int, fixedPath, want string, _ time.Time) {
	t.Helper()
	if got, err := FileSHA256(fixedPath); err != nil || got != want {
		t.Fatalf("fixed path SHA-256 = %s, %v; want %s", got, err, want)
	}
	info, err := os.Stat(fixedPath)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no inode for the fixed path")
	}
	// #nosec G204 -- test: fixed lsof path; the PID is an integer.
	out, err := exec.Command(lsofPath, "-a", "-p", strconv.Itoa(pid), "-d", "txt", "-Fi").Output()
	wantLine := "i" + strconv.FormatUint(st.Ino, 10)
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == wantLine {
			return
		}
	}
	t.Fatalf("the service's main process %d does not execute the fixed path's inode %d (lsof: %v)\n%s", pid, st.Ino, err, out)
}

func (s *launchdTestService) guardSpawner(t *testing.T, root, guardExe string) GuardSpawner {
	t.Helper()
	return cleanRealLaunchdGuard(t, root, guardExe)
}

// requireGuardEnded waits until the guard plist is gone and the job is not
// loaded. The guard's last step boots its own job out, which ends the guard
// before it can write exit.txt, so the state is checked from result.json by
// the caller.
func (s *launchdTestService) requireGuardEnded(t *testing.T, _ string, _ State) {
	t.Helper()
	requireLaunchdRegistrationGone(t)
}
