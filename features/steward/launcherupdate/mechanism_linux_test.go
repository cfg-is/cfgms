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

func TestGuardUnitArgv_IsFixed(t *testing.T) {
	for _, tc := range []struct {
		got, want []string
	}{
		{isActiveArgv(), []string{"is-active", "cfgms-launcher-guard.service"}},
		{daemonReloadArgv(), []string{"daemon-reload"}},
		{enableArgv(), []string{"enable", "cfgms-launcher-guard.service"}},
		{startArgv(), []string{"start", "cfgms-launcher-guard.service"}},
		{resetFailedArgv(), []string{"reset-failed", "cfgms-launcher-guard.service"}},
		{stopArgv(), []string{"stop", "cfgms-launcher-guard.service"}},
		{disableArgv(), []string{"disable", "cfgms-launcher-guard.service"}},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("argv = %q, want %q", tc.got, tc.want)
		}
	}
}

// TestGuardUnit_FixedNameAndPath: the unit's name and path are declared
// constants, and the production spawner and registration use them.
func TestGuardUnit_FixedNameAndPath(t *testing.T) {
	if guardUnitPath != "/etc/systemd/system/cfgms-launcher-guard.service" {
		t.Fatalf("guardUnitPath = %q", guardUnitPath)
	}
	if got := NewGuardSpawner().(systemdSpawner).unitPath; got != guardUnitPath {
		t.Fatalf("production spawner writes %q", got)
	}
	if got := defaultGuardRegistration().(systemdRegistration).unitPath; got != guardUnitPath {
		t.Fatalf("production registration removes %q", got)
	}
}

func TestGuardUnitFile_ExactContent(t *testing.T) {
	got, err := guardUnitFile("/opt/cfgms", "/opt/cfgms/versions/1.2.3/cfgms-steward")
	if err != nil {
		t.Fatal(err)
	}
	want := `[Unit]
Description=CFGMS launcher guard
After=cfgms-steward.service
ConditionFileIsExecutable=/opt/cfgms/versions/1.2.3/cfgms-steward
StartLimitIntervalSec=600
StartLimitBurst=10

[Service]
Type=simple
ExecStart=/opt/cfgms/versions/1.2.3/cfgms-steward launcher-guard
Restart=on-failure
RestartSec=10
RestartPreventExitStatus=78

[Install]
WantedBy=multi-user.target
`
	if string(got) != want {
		t.Fatalf("unit file mismatch:\n%s", got)
	}
}

// TestGuardUnitFile_RefusesInvalidExe: every exe validateGuardExe refuses
// (outside versions/, whitespace, quotes, $, %, newlines) yields no unit file.
func TestGuardUnitFile_RefusesInvalidExe(t *testing.T) {
	for _, bad := range []string{
		"/usr/local/bin/cfgms-steward",
		"/opt/cfgms/versions/1/cfgms steward",
		"/opt/cfgms/versions/1/cfgms-steward\nExecStartPre=/bin/true",
		"/opt/cfgms/versions/%n/cfgms-steward",
		"/opt/cfgms/versions/$1/cfgms-steward",
		"/opt/cfgms/versions/1/a\"b",
		"/opt/cfgms/versions/1/../../cfgms-steward",
	} {
		if unit, err := guardUnitFile("/opt/cfgms", bad); err == nil {
			t.Errorf("guardUnitFile(%q) = %q, want an error", bad, unit)
		}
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
	unitPath := filepath.Join(t.TempDir(), guardServiceUnit)
	s := systemdSpawner{root: t.TempDir(), systemctl: "/nonexistent/systemctl", unitPath: unitPath}
	err := s.Spawn(context.Background(), "/tmp/elsewhere/cfgms-steward")
	if err == nil || !strings.Contains(err.Error(), "is not under") {
		t.Fatalf("Spawn = %v, want a not-under-versions error", err)
	}
	if !fileGone(unitPath) {
		t.Fatal("Spawn wrote the unit file for a refused exe")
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
// is systemd: the TestRealSystemd* tests register, start and remove the real
// guard unit (guardUnitPath), which needs both. They are named so that a
// privileged CI step selects them with -run '^TestRealSystemd'. They refuse to
// run on a host where a guard unit is already registered, and remove the unit
// when they end.
func requireRealSystemd(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		skipRealMechanism(t, "real systemd test: needs root to register a system unit")
	}
	comm, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(comm)) != "systemd" {
		skipRealMechanism(t, "real systemd test: PID 1 is not systemd on this host")
	}
	if !fileGone(guardUnitPath) {
		t.Fatalf("%s already exists on this host; the test does not replace it", guardUnitPath)
	}
	if state := systemctlOutput(t, "is-active", guardServiceUnit); guardActiveStates[state] {
		t.Fatalf("a %s unit is already %s on this host", guardServiceUnit, state)
	}
}

func realSystemctl() string { return firstExisting(systemctlCandidates) }

func systemctlOutput(t *testing.T, args ...string) string {
	t.Helper()
	// #nosec G204 -- test: fixed systemctl path, fixed arguments.
	out, _ := exec.Command(realSystemctl(), args...).Output()
	return strings.TrimSpace(string(out))
}

// realMechanismReport is systemd's view of unit for a failure message:
// `systemctl status` and the unit's last 50 journal lines.
func realMechanismReport(unit string) string {
	// #nosec G204 -- test: fixed systemctl path, test unit name.
	status, _ := exec.Command(realSystemctl(), "status", "--no-pager", unit).CombinedOutput()
	journalctl := firstExisting([]string{"/usr/bin/journalctl", "/bin/journalctl"})
	// #nosec G204 -- test: fixed journalctl path, test unit name.
	journal, err := exec.Command(journalctl, "-u", unit, "-n", "50", "--no-pager").CombinedOutput()
	return fmt.Sprintf("%s\n--- journalctl -u %s (%v) ---\n%s", status, unit, err, journal)
}

// realGuardRegistration is the production registration of the guard unit.
func realGuardRegistration(string) GuardRegistration { return defaultGuardRegistration() }

// guardExit returns what the test guard in guard mode wrote to exit.txt, or
// "". Only the systemd tests read it: on macOS the guard's last step boots its
// own job out, which ends the guard before it writes exit.txt.
func guardExit(exe string) string {
	data, _ := os.ReadFile(filepath.Join(filepath.Dir(exe), "exit.txt")) // #nosec G304 -- test temp path
	return string(data)
}

// spawnRealGuard installs the test guard program in mode, registers cleanup
// that ends the guard and removes the unit, and spawns it through the
// production spawner code (only the launcher root differs).
func spawnRealGuard(t *testing.T, mode string) (systemdSpawner, string) {
	t.Helper()
	root, exe := installTestGuard(t, mode)
	return spawnRealGuardAt(t, root, exe), exe
}

func spawnRealGuardAt(t *testing.T, root, exe string) systemdSpawner {
	t.Helper()
	s := cleanRealGuardUnit(t, root, exe)
	if err := s.Spawn(context.Background(), exe); err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	return s
}

// cleanRealGuardUnit returns the spawner for root and registers cleanup that
// ends the guard and removes the unit.
func cleanRealGuardUnit(t *testing.T, root, exe string) systemdSpawner {
	t.Helper()
	s := newSystemdSpawner(root)
	t.Cleanup(func() {
		logMechanismOnFailure(t, guardServiceUnit)
		writeFile(t, filepath.Join(filepath.Dir(exe), "release"), nil)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := s.stop(ctx); err != nil {
			t.Errorf("cleanup: stop the guard unit: %v", err)
		}
		// stop also resets a failed state; a guard that ended failed is then
		// unloaded like any other.
		waitGuardUnitGone(t)
	})
	return s
}

// requireEnabledForBoot checks the registration a reboot needs: the unit file
// at its fixed path with the fixed content, enabled for multi-user.target.
func requireEnabledForBoot(t *testing.T, s systemdSpawner, exe string) {
	t.Helper()
	want, err := guardUnitFile(s.root, exe)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, guardUnitPath); string(got) != string(want) {
		t.Fatalf("unit file:\n%s\nwant:\n%s", got, want)
	}
	if state := systemctlOutput(t, "is-enabled", guardServiceUnit); state != "enabled" {
		t.Fatalf("systemctl is-enabled %s = %q, want enabled", guardServiceUnit, state)
	}
}

// requireRegistrationGone checks that the unit file is gone, the unit is not
// enabled and systemd no longer has it loaded.
func requireRegistrationGone(t *testing.T) {
	t.Helper()
	if !fileGone(guardUnitPath) {
		t.Fatalf("%s still exists", guardUnitPath)
	}
	if state := systemctlOutput(t, "is-enabled", guardServiceUnit); state == "enabled" {
		t.Fatalf("%s is still enabled", guardServiceUnit)
	}
	waitGuardUnitGone(t)
}

// waitGuardUnitGone waits until systemd no longer has the guard unit loaded.
func waitGuardUnitGone(t *testing.T) {
	t.Helper()
	waitUntil(t, 30*time.Second, guardServiceUnit+" to be unloaded", func() bool {
		return systemctlOutput(t, "show", "--property=LoadState", "--value", guardServiceUnit) == "not-found"
	})
}

// TestRealSystemdSpawn_RegistersForBootAndRunsOutsideCaller: Spawn leaves the
// guard unit enabled for boot and the guard runs under systemd (parent PID 1)
// in its own unit's cgroup, not in the test's. A second Spawn while the unit
// is active is ErrGuardRunning.
func TestRealSystemdSpawn_RegistersForBootAndRunsOutsideCaller(t *testing.T) {
	requireRealSystemd(t)
	s, exe := spawnRealGuard(t, guardModeHold)
	waitUntil(t, 20*time.Second, "the guard to run", func() bool { return len(guardRuns(exe)) > 0 })
	requireEnabledForBoot(t, s, exe)
	run := guardRuns(exe)[0]
	if !strings.Contains(run, "uid=0 ppid=1 ") {
		t.Errorf("guard is not root under systemd (PID 1): %s", run)
	}
	if !strings.Contains(run, guardServiceUnit) {
		t.Errorf("guard is not in its own unit's cgroup: %s", run)
	}
	self, _ := os.ReadFile("/proc/self/cgroup")
	if strings.Contains(string(self), guardServiceUnit) {
		t.Errorf("test process shares the guard's cgroup: %s", self)
	}
	if err := s.Spawn(context.Background(), exe); !errors.Is(err, ErrGuardRunning) {
		t.Fatalf("second Spawn = %v, want ErrGuardRunning", err)
	}
}

// TestRealSystemdGuard_NoPendingRemovesRegistrationAndExits: a guard that
// starts (as at boot) with no pending.json removes its unit and exits 0.
func TestRealSystemdGuard_NoPendingRemovesRegistrationAndExits(t *testing.T) {
	requireRealSystemd(t)
	_, exe := spawnRealGuard(t, guardModeGuard)
	waitUntil(t, 30*time.Second, "the guard to end", func() bool { return guardExit(exe) != "" })
	if got := guardExit(exe); got != "state= err=<nil>" {
		t.Fatalf("guard ended with %q", got)
	}
	requireRegistrationGone(t)
}

// TestRealSystemdGuard_FinishedChangeRemovesRegistration: a guard that commits
// the change removes its unit as its last step and exits 0.
func TestRealSystemdGuard_FinishedChangeRemovesRegistration(t *testing.T) {
	requireRealSystemd(t)
	root, exe := installTestGuard(t, guardModeGuard)
	p := placeCommittedChange(t, root)
	spawnRealGuardAt(t, root, exe)
	waitUntil(t, 30*time.Second, "the guard to end", func() bool { return guardExit(exe) != "" })
	if got := guardExit(exe); got != "state=committed err=<nil>" {
		t.Fatalf("guard ended with %q; log:\n%s", got, readFile(t, filepath.Join(filepath.Dir(exe), "guard.log")))
	}
	requireNoPending(t, p)
	requireResult(t, p, StateCommitted, "1.1.0")
	requireRegistrationGone(t)
}

// TestRealSystemdGuard_FailingGuardIsRestarted: a guard that exits non-zero
// is started again by systemd (Restart=on-failure) after RestartSec.
func TestRealSystemdGuard_FailingGuardIsRestarted(t *testing.T) {
	requireRealSystemd(t)
	s, exe := spawnRealGuard(t, guardModeFailOnce)
	waitUntil(t, (guardRestartSec+30)*time.Second, "systemd to restart the failed guard", func() bool {
		return len(guardRuns(exe)) >= 2
	})
	// The second run exited 0: not restarted again, still registered.
	time.Sleep((guardRestartSec + 2) * time.Second)
	if n := len(guardRuns(exe)); n != 2 {
		t.Fatalf("guard ran %d times, want 2 (a clean exit is not restarted)", n)
	}
	requireEnabledForBoot(t, s, exe)
}

// TestRealSystemdStopGuard_StopsAndRemovesRegistration: the install and
// uninstall cancel path ends a running guard and removes its unit.
func TestRealSystemdStopGuard_StopsAndRemovesRegistration(t *testing.T) {
	requireRealSystemd(t)
	s, exe := spawnRealGuard(t, guardModeHold)
	waitUntil(t, 20*time.Second, "the guard to run", func() bool { return len(guardRuns(exe)) > 0 })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := s.stop(ctx); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if state := systemctlOutput(t, "is-active", guardServiceUnit); guardActiveStates[state] {
		t.Fatalf("guard unit still %s", state)
	}
	requireRegistrationGone(t)
	// A second stop finds nothing and is not an error.
	if err := s.stop(ctx); err != nil {
		t.Fatalf("second stop: %v", err)
	}
}

// TestRealSystemdSpawn_WaitsForGuardToTakeLock: with a change pending whose
// RestartedAt was set before the spawn, Spawn returns only once the guard
// started by systemd holds guard.lock.
func TestRealSystemdSpawn_WaitsForGuardToTakeLock(t *testing.T) {
	requireRealSystemd(t)
	root, exe := installTestGuard(t, guardModeGuard)
	p, _, _ := placePendingChange(t, root)
	spawnRealGuardAt(t, root, exe)
	requireGuardHoldsLock(t, p)
	requirePending(t, p)
}

// installUnitByHand writes and enables the guard unit for exe and starts it
// with the same argv lists Spawn uses, without Spawn's checks and wait, for
// states Spawn refuses to start from. The start's own result is returned.
func installUnitByHand(t *testing.T, s systemdSpawner, exe string) error {
	t.Helper()
	unit, err := guardUnitFile(s.root, exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.register(context.Background(), unit); err != nil {
		t.Fatalf("register: %v", err)
	}
	return systemctlRun(context.Background(), s.systemctl, startArgv())
}

// requireNoRestartLoop waits past RestartSec and checks that systemd did not
// restart the guard unit: it is neither active nor activating and NRestarts
// is 0.
func requireNoRestartLoop(t *testing.T) {
	t.Helper()
	time.Sleep(25 * time.Second)
	if state := systemctlOutput(t, "is-active", guardServiceUnit); state == "active" || state == "activating" {
		t.Fatalf("guard unit is %s; want no restart", state)
	}
	if n := systemctlOutput(t, "show", "--property=NRestarts", "--value", guardServiceUnit); n != "0" {
		t.Fatalf("NRestarts = %q, want 0", n)
	}
}

// TestRealSystemdRegistration_MissingExeDoesNotRestartLoop: a registration
// whose steward exe is gone (ConditionFileIsExecutable fails) is skipped, not
// failed, so systemd never restarts it; removal still cleans it up.
func TestRealSystemdRegistration_MissingExeDoesNotRestartLoop(t *testing.T) {
	requireRealSystemd(t)
	root, exe := installTestGuard(t, guardModeExit)
	s := cleanRealGuardUnit(t, root, exe)
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	_ = installUnitByHand(t, s, exe) // a failed condition is no start failure
	requireNoRestartLoop(t)
	if runs := guardRuns(exe); len(runs) != 0 {
		t.Fatalf("guard ran without its exe: %q", runs)
	}
	if err := s.registration().Remove(context.Background()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	requireRegistrationGone(t)
}

// TestRealSystemdGuard_CannotRetryIsNotRestarted: a guard whose pending.json
// cannot be read exits with GuardExitCannotRetry, which the unit lists in
// RestartPreventExitStatus=: it runs once, keeps its registration for the
// next boot, and is not restarted.
func TestRealSystemdGuard_CannotRetryIsNotRestarted(t *testing.T) {
	requireRealSystemd(t)
	root, exe := installTestGuard(t, guardModeGuard)
	p, _, _ := placePendingChange(t, root)
	writeFile(t, p.PendingPath(), []byte("{not json"))
	s := cleanRealGuardUnit(t, root, exe)
	if err := installUnitByHand(t, s, exe); err != nil {
		t.Fatalf("start: %v", err)
	}
	requireNoRestartLoop(t)
	if runs := guardRuns(exe); len(runs) != 1 {
		t.Fatalf("guard ran %d times, want once", len(runs))
	}
	if got := guardExit(exe); !strings.Contains(got, "cannot finish the change by retrying") {
		t.Fatalf("guard ended with %q", got)
	}
	if status := systemctlOutput(t, "show", "--property=ExecMainStatus", "--value", guardServiceUnit); status != fmt.Sprint(GuardExitCannotRetry) {
		t.Fatalf("ExecMainStatus = %q, want %d", status, GuardExitCannotRetry)
	}
	requireEnabledForBoot(t, s, exe)
}

// TestRealSystemdServiceRestart restarts a throwaway transient service through
// the same controller code NewServiceController returns (only the unit name
// differs) and checks that systemd started a new main process.
func TestRealSystemdServiceRestart(t *testing.T) {
	requireRealSystemd(t)
	probe := buildBinary(t, "fakeproc", "./testdata/fakeproc", "")
	unit := fmt.Sprintf("cfgms-launcherupdate-test-%d", os.Getpid())
	service := unit + ".service"
	systemdRun := firstExisting([]string{"/usr/bin/systemd-run", "/bin/systemd-run"})
	// #nosec G204 -- test: fixed systemd-run path; fixed arguments.
	if out, err := exec.Command(systemdRun, "--unit="+unit, "--collect", "--quiet", "--", probe).CombinedOutput(); err != nil {
		t.Fatalf("start %s: %v: %s", service, err, out)
	}
	t.Cleanup(func() {
		logMechanismOnFailure(t, service)
		_ = exec.Command(realSystemctl(), "stop", service).Run() //nolint:gosec // test: fixed path and args
	})
	before := waitMainPID(t, service, "")

	c := systemdService{systemctl: realSystemctl(), unit: service}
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
