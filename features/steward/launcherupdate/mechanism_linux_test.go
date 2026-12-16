// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRestartArgv_IsFixed(t *testing.T) {
	want := []string{"restart", "cfgms-steward.service"}
	if got := restartArgv(stewardServiceUnit); !reflect.DeepEqual(got, want) {
		t.Fatalf("restartArgv = %q, want %q", got, want)
	}
	if got := NewServiceController().(systemdService).unit; got != "cfgms-steward.service" {
		t.Fatalf("production controller restarts %q", got)
	}
	if got := isActiveArgv(); !reflect.DeepEqual(got, []string{"is-active", "cfgms-launcher-guard.service"}) {
		t.Fatalf("isActiveArgv = %q", got)
	}
}

func TestGuardRunArgv_IsFixed(t *testing.T) {
	exe := "/opt/cfgms/versions/1.2.3/cfgms-steward"
	want := []string{
		"--unit=cfgms-launcher-guard",
		"--description=CFGMS launcher guard",
		"--collect",
		"--quiet",
		"--",
		exe,
		"launcher-guard",
	}
	if got := guardRunArgv(exe); !reflect.DeepEqual(got, want) {
		t.Fatalf("guardRunArgv = %q, want %q", got, want)
	}
}

func TestValidateGuardExe(t *testing.T) {
	root := "/opt/cfgms"
	for _, ok := range []string{
		"/opt/cfgms/versions/1.2.3/cfgms-steward",
		"/opt/cfgms/versions/v1.2.3-rc.1+build_5/cfgms-steward",
		"/opt/cfgms/versions/v/x",
	} {
		if err := validateGuardExe(root, ok); err != nil {
			t.Errorf("validateGuardExe(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"cfgms-steward",
		"versions/1/cfgms-steward",
		"/opt/cfgms/versions",
		"/opt/cfgms/versions/",
		"/opt/cfgms/versions/../cfgms-steward",
		"/opt/cfgms/versions/1/../../cfgms-steward",
		"/opt/cfgms/cfgms-steward",
		"/opt/cfgms/versionsX/1/cfgms-steward",
		"/usr/local/bin/cfgms-steward",
		"/opt/cfgms/versions/1//cfgms-steward",
		"/opt/cfgms/versions/1/cfgms steward",
		"/opt/cfgms/versions/1/cfgms-steward\n",
		"/opt/cfgms/versions/1/cfgms\tsteward",
		"/opt/cfgms/versions/$1/cfgms-steward",
		"/opt/cfgms/versions/1/%n",
		"/opt/cfgms/versions/1/a;b",
		"/opt/cfgms/versions/1/a\\b",
		"/opt/cfgms/versions/1/a\"b",
		"/opt/cfgms/versions/1/caf\u00e9",
		"/opt/cfgms/versions/1/a\x00b",
	} {
		if err := validateGuardExe(root, bad); err == nil {
			t.Errorf("validateGuardExe(%q) = nil, want an error", bad)
		}
	}
}

func TestSpawn_RejectsExeOutsideVersionsBeforeRunningAnything(t *testing.T) {
	// Tool paths that cannot exist prove nothing ran: a run would fail with
	// "no such file", not with the validation error.
	s := systemdSpawner{root: t.TempDir(), systemctl: "/nonexistent/systemctl", systemdRun: "/nonexistent/systemd-run"}
	err := s.Spawn(context.Background(), "/tmp/elsewhere/cfgms-steward")
	if err == nil || !strings.Contains(err.Error(), "is not under") {
		t.Fatalf("Spawn = %v, want a not-under-versions error", err)
	}
}

func TestAlreadyExists(t *testing.T) {
	for _, out := range []string{
		"Failed to start transient service unit: Unit cfgms-launcher-guard.service was already loaded or has a fragment file.",
		"Failed to start transient service unit: Unit cfgms-launcher-guard.service already exists.",
	} {
		if !alreadyExists([]byte(out)) {
			t.Errorf("alreadyExists(%q) = false", out)
		}
	}
	if alreadyExists([]byte("Failed to connect to bus: No such file or directory")) {
		t.Error("a bus failure is not a running guard")
	}
}

func TestFirstExisting(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present")
	writeFile(t, present, nil)
	missing := filepath.Join(dir, "missing")
	if got := firstExisting([]string{missing, present}); got != present {
		t.Fatalf("firstExisting = %q, want %q", got, present)
	}
	if got := firstExisting([]string{missing, filepath.Join(dir, "other")}); got != missing {
		t.Fatalf("firstExisting with none present = %q, want the first candidate", got)
	}
}

// requireRealSystemd skips unless the test runs as root on a host whose PID 1
// is systemd: the TestRealSystemd* tests start and restart real transient
// units, which needs both. They are named so that a privileged CI step can
// select them with -run '^TestRealSystemd'; that CI step is still to be added,
// so today they run only where a developer runs them as root on systemd.
func requireRealSystemd(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("real systemd test: needs root to start a transient system unit")
	}
	comm, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(comm)) != "systemd" {
		t.Skip("real systemd test: PID 1 is not systemd on this host")
	}
}

// installProbe puts the guardprobe program at <root>/versions/probe/cfgms-steward.
func installProbe(t *testing.T) (root, exe string) {
	t.Helper()
	probe := buildBinary(t, "guardprobe", "./testdata/guardprobe", "")
	root = realMechanismRoot(t)
	exe = filepath.Join(root, "versions", "probe", "cfgms-steward")
	writeFile(t, exe, readFile(t, probe))
	trustDirs(t, Paths{Root: root})
	return root, exe
}

func systemctlOutput(t *testing.T, args ...string) string {
	t.Helper()
	// #nosec G204 -- test: fixed systemctl path, fixed arguments.
	out, _ := exec.Command(firstExisting(systemctlCandidates), args...).Output()
	return strings.TrimSpace(string(out))
}

// waitGuardUnitGone waits until systemd no longer has the guard unit loaded.
func waitGuardUnitGone(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if systemctlOutput(t, "show", "--property=LoadState", "--value", guardServiceUnit) == "not-found" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("guard unit still loaded: %s", systemctlOutput(t, "status", guardServiceUnit))
}

// TestRealSystemdSpawn_RunsGuardOutsideCallerAndCollects starts the guard
// through real systemd-run. The probe proves it ran under systemd (parent PID
// 1) in the guard's own cgroup, not in the test's, and the unit, which
// exits 1, is collected instead of staying loaded as failed.
func TestRealSystemdSpawn_RunsGuardOutsideCallerAndCollects(t *testing.T) {
	requireRealSystemd(t)
	if state := systemctlOutput(t, "is-active", guardServiceUnit); guardActiveStates[state] {
		t.Fatalf("a %s unit is already %s on this host", guardServiceUnit, state)
	}
	root, exe := installProbe(t)
	s := newSystemdSpawner(root)
	if err := s.Spawn(context.Background(), exe); err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	record := filepath.Join(filepath.Dir(exe), "probe.txt")
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(record); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the guard probe never ran")
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := string(readFile(t, record))
	if !strings.Contains(got, "ppid=1\n") {
		t.Errorf("guard parent is not systemd (PID 1):\n%s", got)
	}
	if !strings.Contains(got, guardServiceUnit) {
		t.Errorf("guard is not in its own unit's cgroup:\n%s", got)
	}
	self, _ := os.ReadFile("/proc/self/cgroup")
	if strings.Contains(string(self), guardServiceUnit) {
		t.Errorf("test process shares the guard's cgroup: %s", self)
	}
	waitGuardUnitGone(t)
}

// TestRealSystemdSpawn_SecondSpawnWhileGuardRunsIsErrGuardRunning keeps a
// real guard unit up and shows that a second Spawn reports ErrGuardRunning.
func TestRealSystemdSpawn_SecondSpawnWhileGuardRunsIsErrGuardRunning(t *testing.T) {
	requireRealSystemd(t)
	if state := systemctlOutput(t, "is-active", guardServiceUnit); guardActiveStates[state] {
		t.Fatalf("a %s unit is already %s on this host", guardServiceUnit, state)
	}
	root, exe := installProbe(t)
	dir := filepath.Dir(exe)
	writeFile(t, filepath.Join(dir, "hold"), nil)
	t.Cleanup(func() {
		writeFile(t, filepath.Join(dir, "release"), nil)
		waitGuardUnitGone(t)
	})
	s := newSystemdSpawner(root)
	if err := s.Spawn(context.Background(), exe); err != nil {
		t.Fatalf("first Spawn: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for !guardActiveStates[systemctlOutput(t, "is-active", guardServiceUnit)] {
		if time.Now().After(deadline) {
			t.Fatal("guard unit never became active")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := s.Spawn(context.Background(), exe); !errors.Is(err, ErrGuardRunning) {
		t.Fatalf("second Spawn = %v, want ErrGuardRunning", err)
	}
}

// TestRealSystemdServiceRestart restarts a throwaway transient service through
// the same controller code NewServiceController returns (only the unit name
// differs) and checks that systemd started a new main process.
func TestRealSystemdServiceRestart(t *testing.T) {
	requireRealSystemd(t)
	probe := buildBinary(t, "fakeproc", "./testdata/fakeproc", "")
	unit := fmt.Sprintf("cfgms-launcherupdate-test-%d", os.Getpid())
	service := unit + ".service"
	// #nosec G204 -- test: fixed systemd-run path; fixed arguments.
	if out, err := exec.Command(firstExisting(systemdRunCandidates),
		"--unit="+unit, "--collect", "--quiet", "--", probe).CombinedOutput(); err != nil {
		t.Fatalf("start %s: %v: %s", service, err, out)
	}
	t.Cleanup(func() { _ = exec.Command(firstExisting(systemctlCandidates), "stop", service).Run() }) //nolint:gosec // test: fixed path and args
	before := waitMainPID(t, service, "")

	c := systemdService{systemctl: firstExisting(systemctlCandidates), unit: service}
	if err := c.Restart(context.Background()); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	after := waitMainPID(t, service, before)
	if after == before {
		t.Fatalf("MainPID unchanged (%s) after the restart", before)
	}
}

// waitMainPID waits until the unit has a main PID other than "0" and not.
func waitMainPID(t *testing.T, service, not string) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		pid := systemctlOutput(t, "show", "--property=MainPID", "--value", service)
		if pid != "" && pid != "0" && pid != not {
			return pid
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s has no new main PID: %s", service, systemctlOutput(t, "status", service))
	return ""
}
