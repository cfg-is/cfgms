// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// The systemd part of the end-to-end launcher rollout tests, whose shared
// flow is in rollout_e2e_test.go. The service is a throwaway unit in
// /run/systemd/system defined like the production cfgms-steward.service
// (cmd/steward/service/manager_linux.go): Type=simple, Restart=always,
// RestartSec=10 and the default KillMode=control-group, so a restart stops
// the launcher and the steward under it. The guard is registered as the real
// cfgms-launcher-guard.service.

// TestRealSystemdE2E_NewLauncherReplacesFixedPathAndServiceRunsIt: criterion
// 3 under real systemd.
func TestRealSystemdE2E_NewLauncherReplacesFixedPathAndServiceRunsIt(t *testing.T) {
	requireRealSystemd(t)
	runRolloutCommits(t, newSystemdTestService(), currentBaseline(t))
}

// TestRealSystemdE2E_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController:
// criterion 4 under real systemd.
func TestRealSystemdE2E_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController(t *testing.T) {
	requireRealSystemd(t)
	runRolloutRollsBack(t, newSystemdTestService(), currentBaseline(t))
}

// TestRealSystemdE2E_FromFloorLauncher_NewLauncherReplacesFixedPathAndServiceRunsIt:
// criterion 3 under real systemd for a steward installed with the floor
// release's launcher, which predates the launcher rollout.
func TestRealSystemdE2E_FromFloorLauncher_NewLauncherReplacesFixedPathAndServiceRunsIt(t *testing.T) {
	requireRealSystemd(t)
	runRolloutCommits(t, newSystemdTestService(), floorBaseline(t))
}

// TestRealSystemdE2E_FromFloorLauncher_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController:
// criterion 4 under real systemd for a steward installed with the floor
// release's launcher: the guard puts the floor launcher back.
func TestRealSystemdE2E_FromFloorLauncher_LauncherThatCannotStartRollsBackAndStewardKeepsReachingController(t *testing.T) {
	requireRealSystemd(t)
	runRolloutRollsBack(t, newSystemdTestService(), floorBaseline(t))
}

// e2eServiceController is the e2e guard's service controller: the production
// systemd controller (NewServiceController) for the throwaway unit.
func e2eServiceController(unit string) ServiceController {
	return systemdService{systemctl: realSystemctl(), unit: unit}
}

// systemdTestService is the throwaway steward service unit.
type systemdTestService struct{ unit string }

func newSystemdTestService() systemdTestService {
	return systemdTestService{unit: fmt.Sprintf("cfgms-launcher-e2e-%d-%d.service", os.Getpid(), rolloutSeq.Add(1))}
}

func (s systemdTestService) name() string { return s.unit }

func (s systemdTestService) unitPath() string { return "/run/systemd/system/" + s.unit }

func (s systemdTestService) start(t *testing.T, argv []string) {
	t.Helper()
	unit := fmt.Sprintf("[Unit]\nDescription=CFGMS launcher rollout end-to-end test\n\n"+
		"[Service]\nType=simple\nExecStart=%s\nRestart=always\nRestartSec=10\n", strings.Join(argv, " "))
	t.Cleanup(func() {
		logMechanismOnFailure(t, s.unit)
		_ = exec.Command(realSystemctl(), "stop", s.unit).Run() //nolint:gosec // test: fixed systemctl path, test unit name
		_ = os.Remove(s.unitPath())
		_ = exec.Command(realSystemctl(), "daemon-reload").Run()        //nolint:gosec // test: fixed path and args
		_ = exec.Command(realSystemctl(), "reset-failed", s.unit).Run() //nolint:gosec // test: fixed path, test unit name
	})
	if err := writeServiceFile(s.unitPath(), []byte(unit)); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"start", s.unit}} {
		if err := detachedjob.RunSystemctl(context.Background(), realSystemctl(), args...); err != nil {
			t.Fatal(err)
		}
	}
}

func (s systemdTestService) mainPID(t *testing.T) int {
	pid, _ := strconv.Atoi(systemctlOutput(t, "show", "--property=MainPID", "--value", s.unit))
	return pid
}

// requireExecutes hashes /proc/<pid>/exe, the file the process executes even
// after another file was renamed over its path.
func (s systemdTestService) requireExecutes(t *testing.T, pid int, fixedPath, want string, _ time.Time) {
	t.Helper()
	if got, err := FileSHA256(fixedPath); err != nil || got != want {
		t.Fatalf("fixed path SHA-256 = %s, %v; want %s", got, err, want)
	}
	got, err := FileSHA256(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || got != want {
		t.Fatalf("the service's main process %d executes SHA-256 %s (%v); want %s", pid, got, err, want)
	}
}

func (s systemdTestService) guardSpawner(t *testing.T, root, guardExe string) GuardSpawner {
	t.Helper()
	return cleanRealGuardUnit(t, root, guardExe)
}

// requireGuardEnded waits for the guard's exit.txt (written after Run
// returned, so after the registration was removed) and checks it, then that
// the unit file, its enablement and the loaded unit are gone.
func (s systemdTestService) requireGuardEnded(t *testing.T, guardExe string, want State) {
	t.Helper()
	waitUntil(t, 30*time.Second, "the guard to exit", func() bool { return guardExit(guardExe) != "" })
	if got, wantExit := guardExit(guardExe), fmt.Sprintf("state=%s err=<nil>", want); got != wantExit {
		t.Fatalf("guard ended with %q, want %q", got, wantExit)
	}
	requireRegistrationGone(t)
}
