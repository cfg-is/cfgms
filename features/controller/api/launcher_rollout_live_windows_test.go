// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The Service Control Manager part of TestLiveStewardLauncherRollout. The paths
// are the ones cmd/steward/service (manager_windows.go) and the steward's data
// directory use; the data directory is under the machine's real %ProgramData%
// (the env the test started with), not the one startFlowController moves.

const (
	livePrivilege       = "an elevated Administrator"
	liveStewardService  = "CFGMSSteward"
	liveGuardTask       = `\CFGMS\LauncherGuard`
	liveProgramDataDflt = `C:\ProgramData`
)

// liveProgramData is %ProgramData% in env.
func liveProgramData(env []string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, "ProgramData") && v != "" {
			return v
		}
	}
	return liveProgramDataDflt
}

// liveProductionPaths are the paths an install and the steward write.
func liveProductionPaths(env []string) []string {
	return []string{`C:\Program Files\CFGMS`, filepath.Join(liveProgramData(env), "cfgms")}
}

// liveStewardDataDirs hold a steward identity when a steward ran on this host.
func liveStewardDataDirs(env []string) []string {
	return []string{filepath.Join(liveProgramData(env), "cfgms", "steward")}
}

// liveLogPaths is the steward's log directory (CFGMS_LOG_DIR of the service).
func liveLogPaths(env []string) []string {
	return []string{filepath.Join(liveProgramData(env), "CFGMS", "logs")}
}

// livePrepareHost has nothing to prepare on Windows.
func livePrepareHost(*testing.T, *liveHost) {}

// liveForceRemoveServices stops and deletes the steward service, for a cleanup
// whose uninstall failed.
func liveForceRemoveServices(t *testing.T) {
	for _, args := range [][]string{{"stop", liveStewardService}, {"delete", liveStewardService}} {
		if out, err := exec.Command("sc.exe", args...).CombinedOutput(); err != nil { // #nosec G204 -- test: fixed sc.exe verbs and service name
			t.Logf("cleanup: sc.exe %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
}

// liveAfterRemove has nothing left to do on Windows.
func liveAfterRemove(*testing.T) {}

// liveServiceDiagnostics is the SCM's view of the steward service, the guard
// task and the SCM's recent events, one part each.
func liveServiceDiagnostics() [][2]string {
	return [][2]string{
		{"steward service", liveCommandOutput("sc.exe", "queryex", liveStewardService) + liveCommandOutput("sc.exe", "qc", liveStewardService)},
		{"guard task", liveCommandOutput("schtasks", "/Query", "/TN", liveGuardTask, "/V", "/FO", "LIST")},
		{"SCM events", liveCommandOutput("wevtutil", "qe", "System", "/q:*[System[Provider[@Name='Service Control Manager']]]", "/c:30", "/rd:true", "/f:text")},
	}
}

// liveGuardSettled: on Windows the guard lock alone tells that the guard ended.
// That holds because the guard keeps guard.lock until after it removed its
// scheduled task (Guard.Run releases the lock in a defer, and the registration
// is removed inside Run, features/steward/launcherupdate/guard.go); if that order
// changes, this wait must also check that the task is gone.
func liveGuardSettled() (bool, string) { return true, "" }

// writeLiveTokenFile creates path holding token, owned by BUILTIN\Administrators
// with a protected DACL for SYSTEM and Administrators only, the descriptor
// `cfgms-steward install --regtoken-file` accepts.
//
//duplication:justified cmd/steward/windows_service_test.go -- writeAdminOnlyTokenFile is a _test.go helper of package main, which cannot be imported
func writeLiveTokenFile(t *testing.T, path, token string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	require.NoError(t, err)
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_WRITE, 0, &sa,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	require.NoError(t, err)
	f := os.NewFile(uintptr(h), path)
	_, err = f.WriteString(token + "\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

// liveScanRoots are the folders a full removal is checked in.
func liveScanRoots(env []string) []string {
	return []string{`C:\Program Files`, `C:\Program Files (x86)`, liveProgramData(env), `C:\Windows\Temp`, `C:\Windows\SystemTemp`, `C:\Windows\System32\Tasks`}
}

// liveLeftovers names what a full removal left that is not a path: the event
// log source, the scheduled task folder, the removal task and the service's registry key.
func liveLeftovers() []string {
	var left []string
	for _, key := range []string{
		`SYSTEM\CurrentControlSet\Services\EventLog\Application\cfgms-steward`,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\CFGMS`,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\` + liveRemovalTask,
		`SYSTEM\CurrentControlSet\Services\` + liveStewardService,
	} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		left = append(left, `registry key HKLM\`+key)
		if err == nil {
			_ = k.Close()
		}
	}
	return left
}

// liveRemovalFolder is the folder of the detached removal job. Windows cannot delete the
// program that the job runs from, so a remote removal leaves it until the next restart.
const (
	liveRemovalFolder    = `C:\Program Files\CFGMS-Removal`
	liveRemovalRemainder = liveRemovalFolder
	liveRemovalTask      = "CFGMS-AgentRemoval"
)

// liveRemovalJobDiagnostics is Task Scheduler's view of the removal job.
func liveRemovalJobDiagnostics() [][2]string {
	return [][2]string{{"removal task", liveCommandOutput("schtasks", "/Query", "/TN", `\`+liveRemovalTask, "/V", "/FO", "LIST")}}
}
