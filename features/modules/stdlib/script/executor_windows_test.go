// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package script

// This file is compiled only on Windows (Go filename convention: _windows.go suffix).

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

// TestWTSGetActiveConsoleSessionId_FindsInKernel32 verifies that
// WTSGetActiveConsoleSessionId is loadable from kernel32.dll (not wtsapi32.dll).
// This test always runs regardless of whether a console session is active, providing
// CI-safe regression coverage for the DLL fix.
func TestWTSGetActiveConsoleSessionId_FindsInKernel32(t *testing.T) {
	ciReportOnFailure(t)
	err := procWTSGetActiveConsoleSessionId.Find()
	require.NoError(t, err, "WTSGetActiveConsoleSessionId must be found in kernel32.dll")
}

// TestParseActiveSessionID_SentinelReturnsNoUser verifies that the sentinel value
// 0xFFFFFFFF maps to ErrNoUserLoggedIn. Pure function; no WTS API call needed.
func TestParseActiveSessionID_SentinelReturnsNoUser(t *testing.T) {
	ciReportOnFailure(t)
	id, err := parseActiveSessionID(uintptr(activeConsoleSessionNone))
	require.ErrorIs(t, err, ErrNoUserLoggedIn)
	assert.Zero(t, id)
}

// TestParseActiveSessionID_ValidIDPassesThrough verifies that a non-sentinel session ID
// is returned unchanged. Pure function; no WTS API call needed.
func TestParseActiveSessionID_ValidIDPassesThrough(t *testing.T) {
	ciReportOnFailure(t)
	const testSessionID uint32 = 1
	id, err := parseActiveSessionID(uintptr(testSessionID))
	require.NoError(t, err)
	assert.Equal(t, testSessionID, id)
}

// TestDetectLoggedInUser_Windows_Behavior verifies that detectLoggedInUser either
// returns a non-empty username or ErrNoUserLoggedIn. Both are valid depending on
// whether an interactive console session is active.
func TestDetectLoggedInUser_Windows_Behavior(t *testing.T) {
	ciReportOnFailure(t)
	user, err := detectLoggedInUser()
	if err != nil {
		assert.ErrorIs(t, err, ErrNoUserLoggedIn,
			"should return ErrNoUserLoggedIn when no console session is active; got: %v", err)
		assert.Empty(t, user)
	} else {
		assert.NotEmpty(t, user, "detected user must not be empty")
	}
}

// TestGetActiveConsoleSessionID_Behavior verifies getActiveConsoleSessionID returns
// either a valid session ID or ErrNoUserLoggedIn.
func TestGetActiveConsoleSessionID_Behavior(t *testing.T) {
	ciReportOnFailure(t)
	sessionID, err := getActiveConsoleSessionID()
	if err != nil {
		assert.ErrorIs(t, err, ErrNoUserLoggedIn)
	} else {
		assert.NotEqual(t, activeConsoleSessionNone, sessionID,
			"returned session ID must not be the sentinel value")
	}
}

// TestApplyExecutionContext_Windows_SystemPassesThrough verifies that the system
// execution context returns the original cmd pointer unchanged.
func TestApplyExecutionContext_Windows_SystemPassesThrough(t *testing.T) {
	ciReportOnFailure(t)
	ctx := context.Background()
	config := &ScriptConfig{
		Content:          "echo hello",
		Shell:            ShellPowerShell,
		Timeout:          5 * time.Second,
		ExecutionContext: ExecutionContextSystem,
	}

	original := exec.CommandContext(ctx, "powershell.exe", "-Command", "echo hello")
	cmd, user, cleanup, err := applyExecutionContext(ctx, config, original, nil)
	require.NoError(t, err)
	cleanup()

	assert.Same(t, original, cmd, "system context must return the original cmd pointer")
	assert.Empty(t, user, "system context must not set an actual user")
}

// TestApplyExecutionContext_Windows_LoggedInUser_NoUser verifies that ErrNoUserLoggedIn
// is returned when no interactive console session is present. Uses test hook injection so
// this test is environment-independent and always runs in CI.
func TestApplyExecutionContext_Windows_LoggedInUser_NoUser(t *testing.T) {
	ciReportOnFailure(t)
	// Inject a no-session error without calling the real WTS API.
	old := windowsGetSessionID
	windowsGetSessionID = func() (uint32, error) { return 0, ErrNoUserLoggedIn }
	defer func() { windowsGetSessionID = old }()

	ctx := context.Background()
	config := &ScriptConfig{
		Content:          "echo hello",
		Shell:            ShellPowerShell,
		Timeout:          5 * time.Second,
		ExecutionContext: ExecutionContextLoggedInUser,
	}

	original := exec.CommandContext(ctx, "powershell.exe", "-Command", "echo hello")
	_, _, cleanup, err := applyExecutionContext(ctx, config, original, nil)
	cleanup()

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoUserLoggedIn,
		"must propagate ErrNoUserLoggedIn so the caller can queue for retry")
}

// TestApplyExecutionContext_Windows_LoggedInUser_WithUser verifies that when a console
// session is active, applyExecutionContext attaches the user token to SysProcAttr and
// returns the correct username. Skipped in headless CI environments.
// When SE_TCB_NAME privilege is unavailable, falls back to validating system-context
// so the test always exercises a real code path.
func TestApplyExecutionContext_Windows_LoggedInUser_WithUser(t *testing.T) {
	ciReportOnFailure(t)
	user, err := detectLoggedInUser()
	if err != nil {
		t.Skip("no interactive console session; skipping token-acquisition test")
	}

	ctx := context.Background()
	config := &ScriptConfig{
		Content:          "echo hello",
		Shell:            ShellPowerShell,
		Timeout:          5 * time.Second,
		ExecutionContext: ExecutionContextLoggedInUser,
	}

	original := exec.CommandContext(ctx, "powershell.exe", "-Command", "echo hello")
	cmd, actualUser, cleanup, err := applyExecutionContext(ctx, config, original, nil)
	if err != nil && strings.Contains(err.Error(), "WTSQueryUserToken failed") {
		// WTSQueryUserToken requires SE_TCB_NAME privilege, which is typically
		// unavailable in CI runners (e.g., GitHub Actions runneradmin).
		// Fall back to validating the system-context path instead.
		cleanup()
		t.Logf("user-token acquisition failed (%v); falling back to system-context validation", err)

		sysConfig := &ScriptConfig{
			Content:          "echo hello",
			Shell:            ShellPowerShell,
			Timeout:          5 * time.Second,
			ExecutionContext: ExecutionContextSystem,
		}
		sysOriginal := exec.CommandContext(ctx, "powershell.exe", "-Command", "echo hello")
		sysCmd, sysUser, sysCleanup, sysErr := applyExecutionContext(ctx, sysConfig, sysOriginal, nil)
		defer sysCleanup()

		require.NoError(t, sysErr, "system-context fallback must not error")
		assert.Same(t, sysOriginal, sysCmd, "system context must return the original cmd pointer")
		assert.Empty(t, sysUser, "system context must not set an actual user")
		return
	}
	require.NoError(t, err, "unexpected error from applyExecutionContext")
	cleanup()

	assert.Equal(t, user, actualUser, "actualUser must match the detected console user")
	require.NotNil(t, cmd)

	// The same cmd pointer is returned (SysProcAttr is set in-place on Windows,
	// unlike Unix which builds a new sudo-wrapper command).
	assert.Same(t, original, cmd, "Windows applyExecutionContext modifies SysProcAttr in-place")

	// Token must be set on SysProcAttr; a non-zero token confirms the WTS path was taken.
	require.NotNil(t, cmd.SysProcAttr, "SysProcAttr must be non-nil after token attachment")
	assert.NotZero(t, cmd.SysProcAttr.Token, "Token must be set to the active console session token")
}

// TestExecute_Windows_TimeoutKillsProcessTree reproduces Issue #2715: a Windows
// `.cmd` job backgrounds a detached grandchild (via `start /b`) that inherits the
// executor's stdout/stderr pipe and outlives the configured timeout. Before the
// Job Object fix, the timeout path called cmd.Process.Kill(), which terminated
// only the top-level cmd.exe; the grandchild survived, kept the inherited pipe
// write handle open, and cmd.Wait() — and therefore Execute — blocked forever,
// wedging the steward's per-device execution slot.
//
// With the fix the whole process tree is terminated on timeout, so Execute
// returns promptly (well within the bounded reap window, never the grandchild's
// full sleep) and the grandchild process is gone. Reaching the timeout path at
// all proves the grandchild held the pipe — otherwise cmd.exe would have exited
// immediately and Execute would have returned success before the timeout.
//
// Issue #3680: the grandchild PID is *observable* only once PowerShell has
// cold-started, parsed -Command, and reached Set-Content — a separate event
// from "the grandchild is holding the pipe" (true from the instant `start /b`
// creates it). A fixed 4s timeout raced that cold start on a loaded runner: if
// the tree kill landed first, Set-Content never ran, the PID file was never
// written, and a post-mortem read (taken only after Execute had already
// returned and killed the tree) could never observe it — not a regression in
// the tree-kill logic, just the test looking for the PID after the only
// process that could write it was already dead. Fixed two ways, per the
// story's guidance to observe the PID while the grandchild is alive AND make
// the timing generous rather than guessed:
//  1. measurePowerShellColdStart benchmarks THIS host/run's actual interpreter
//     startup once, and the timeout is derived from that measurement (with
//     margin) instead of a constant — a loaded CI runner is slower than a dev
//     box, and the margin scales with it automatically.
//  2. The PID file is polled concurrently with Execute, not after it returns
//     — so the write is observed as soon as it happens, well before the
//     timeout (and the kill it triggers) can land.
func TestExecute_Windows_TimeoutKillsProcessTree(t *testing.T) {
	ciReportOnFailure(t)
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("powershell.exe not available; cannot spawn the grandchild for this test")
	}

	coldStart := measurePowerShellColdStart(t)
	// 3x the measured cold-start plus a fixed floor comfortably covers
	// run-to-run jitter (a loaded runner rarely triples its own baseline)
	// without inflating the timeout so far that the test takes unreasonably
	// long on a fast host — coldStart is typically well under a second there.
	timeout := coldStart*3 + 2*time.Second

	// The grandchild must outlive timeout+reapGracePeriod (the whole window
	// Execute can take to notice the timeout and tear down the process tree)
	// by a wide margin, or it exits on its own before the kill lands and the
	// test never observes a timeout at all. A fixed sleep (the prior
	// approach) broke whenever coldStart pushed the derived timeout above the
	// constant (Issue #4254: a 1m51s cold-start on a loaded runner derived a
	// 5m37s timeout, past the old fixed 120s sleep). Deriving the sleep from
	// the same timeout keeps the invariant "grandchild outlives timeout+reap"
	// true for any measured cold-start; the 30s margin on top comfortably
	// covers the guard windows below (timeout+reapGracePeriod+10s and
	// +20s) with room to spare.
	grandchildSleepDuration := timeout + reapGracePeriod + 30*time.Second
	grandchildSleep := int(grandchildSleepDuration.Round(time.Second) / time.Second)
	t.Logf("measured PowerShell cold-start=%s, derived Execute timeout=%s, derived grandchild sleep=%ds",
		coldStart, timeout, grandchildSleep)

	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")

	// The grandchild records its own PID, then holds the inherited stdout/stderr
	// open by sleeping far past the timeout. `start /b` runs it in the same
	// console (inheriting the redirected pipe) and backgrounds it, so cmd.exe
	// returns immediately, leaving only the grandchild holding the pipe. The
	// process tree is killed long before the sleep would ever complete
	// regardless of how large it is derived to be.
	script := "@echo off\r\n" +
		"start /b \"\" powershell.exe -NoProfile -NonInteractive -Command " +
		"\"Set-Content -LiteralPath '" + pidFile + "' -Value $PID; Start-Sleep -Seconds " +
		strconv.Itoa(grandchildSleep) + "\"\r\n"

	cfg := &ScriptConfig{
		Content:          script,
		Shell:            ShellCmd,
		Timeout:          timeout,
		ExecutionContext: ExecutionContextSystem,
	}
	exe := NewExecutor(cfg)

	// Poll for the grandchild's PID concurrently with Execute (see the
	// function doc, point 2) rather than reading it only after Execute
	// returns. The deadline here is generous — it only bounds this
	// goroutine's own lifetime, not the race being fixed.
	pidCh := make(chan int, 1)
	go func() { pidCh <- pollPIDFile(pidFile, timeout+reapGracePeriod+20*time.Second) }()

	// Run Execute under a hard wall-clock guard so a regression (infinite block)
	// fails the test instead of hanging the whole suite. The guard is shorter than
	// the grandchild's sleep, so a hang is caught before the grandchild would
	// self-exit and mask the bug.
	type outcome struct {
		res *ExecutionResult
		err error
	}
	ch := make(chan outcome, 1)
	start := time.Now()
	go func() {
		res, err := exe.Execute(context.Background())
		ch <- outcome{res: res, err: err}
	}()

	var got outcome
	select {
	case got = <-ch:
	case <-time.After(timeout + reapGracePeriod + 10*time.Second):
		t.Fatalf("Execute did not return within the bounded reap window — process-tree kill regressed (Issue #2715)")
	}
	elapsed := time.Since(start)

	// Best-effort cleanup in case a regression left the grandchild running.
	pid := <-pidCh
	if pid != 0 {
		t.Cleanup(func() { _ = exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(pid)).Run() })
	}

	// Must have hit the timeout path (confirms the grandchild held the pipe).
	require.Error(t, got.err, "expected a timeout error from Execute")
	assert.Contains(t, got.err.Error(), "timed out", "error must report the timeout")
	require.NotNil(t, got.res)
	assert.Equal(t, -1, got.res.ExitCode, "timed-out execution must report exit code -1")

	// Returned promptly after the timeout, not after the grandchild's long sleep.
	assert.Less(t, elapsed, timeout+reapGracePeriod,
		"Execute must return shortly after the timeout once the process tree is killed")

	// AC3: the grandchild must be terminated along with the tree. This
	// assertion still has teeth — a regression that lets the tree-kill miss
	// the grandchild fails it exactly as before; only the false failure from
	// racing PowerShell's own cold start has been removed.
	require.NotZero(t, pid, "grandchild must have recorded its PID before the timeout")
	// The grandchild sleeps at least reapGracePeriod+30s past the timeout, so a
	// 20s window tolerates a loaded runner (slow tasklist, delayed process
	// teardown) yet still fails when the tree-kill misses the grandchild.
	assert.Eventually(t, func() bool { return !isProcessAlive(pid) },
		20*time.Second, 200*time.Millisecond,
		"grandchild process (pid %d) must be terminated with the tree", pid)
}

// measurePowerShellColdStart times how long this host takes right now to
// launch powershell.exe, cold-start the interpreter, and execute a trivial
// Set-Content statement — the same sequence of events the grandchild in
// TestExecute_Windows_TimeoutKillsProcessTree must complete before its PID
// is observable. Used to derive that test's timeout from real, current-run
// latency instead of a guessed constant (Issue #3680): a loaded CI runner's
// cold-start latency varies run to run and can exceed a small fixed value.
func measurePowerShellColdStart(t *testing.T) time.Duration {
	t.Helper()
	warmupFile := filepath.Join(t.TempDir(), "warmup.pid")
	start := time.Now()
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"Set-Content -LiteralPath '"+warmupFile+"' -Value $PID")
	if err := cmd.Run(); err != nil {
		t.Fatalf("PowerShell cold-start measurement failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 200*time.Millisecond {
		// A near-zero measurement (warm process cache, fast box) would derive
		// too tight a timeout for the actual test run, which additionally
		// pays for `start /b`'s own dispatch. Floor it.
		elapsed = 200 * time.Millisecond
	}
	return elapsed
}

// TestExecute_Windows_SuccessLeavesDetachedGrandchildRunning guards against the
// process-tree kill over-reaching: a script that completes successfully after
// deliberately backgrounding a detached descendant (one that does not inherit the
// stdout/stderr pipe, so cmd.Wait returns normally) must NOT have that descendant
// collaterally killed when Execute returns. This is why the Job Object is created
// without JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE — termination happens only on the
// timeout path, never on the success path.
//
// Issue #3680 (AC5): checked for the same PID-write-vs-cold-start race as
// TestExecute_Windows_TimeoutKillsProcessTree above, and it does not apply
// here. The PID write is not racing anything — it is one more statement
// inside the same synchronous PowerShell invocation cmd.exe's cmd.Wait
// blocks on: Execute cannot return (success or otherwise) until that
// process has already exited, and it only exits after Set-Content runs. So
// by the time readPIDFile below is reached, the write has unconditionally
// already happened; there is no window in which a kill could land first
// because this path never kills anything. (Contrast the timeout test: there
// a *different*, cold-starting process races an independent timer that can
// fire and kill it before it reaches its own Set-Content.) The 20s timeout
// here is already far more generous than the ~1-2s this script normally
// takes, which is what actually removes any PowerShell-cold-start risk on a
// loaded runner — no further change needed.
func TestExecute_Windows_SuccessLeavesDetachedGrandchildRunning(t *testing.T) {
	ciReportOnFailure(t)
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("powershell.exe not available; cannot spawn the detached grandchild for this test")
	}

	pidFile := filepath.Join(t.TempDir(), "detached.pid")

	// Start-Process launches a new process that does NOT inherit the parent's
	// stdio handles, so it holds no pipe and cmd.exe/powershell exit immediately
	// (Execute takes the success path). The grandchild sleeps well past the run so
	// we can observe whether Execute's cleanup left it alive.
	const grandchildSleep = 30 // seconds; must outlast the whole Execute call
	script := "@echo off\r\n" +
		"powershell.exe -NoProfile -NonInteractive -Command " +
		"\"$p = Start-Process powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds " +
		strconv.Itoa(grandchildSleep) + "' -WindowStyle Hidden -PassThru; " +
		"Set-Content -LiteralPath '" + pidFile + "' -Value $p.Id\"\r\n"

	cfg := &ScriptConfig{
		Content:          script,
		Shell:            ShellCmd,
		Timeout:          20 * time.Second, // generous; the script itself completes in ~1-2s
		ExecutionContext: ExecutionContextSystem,
	}
	exe := NewExecutor(cfg)

	res, err := exe.Execute(context.Background())
	require.NoError(t, err, "script must complete successfully, not time out")
	require.NotNil(t, res)
	assert.Equal(t, 0, res.ExitCode, "successful script must report exit code 0")

	pid := readPIDFile(t, pidFile)
	require.NotZero(t, pid, "detached grandchild must have recorded its PID")
	t.Cleanup(func() { _ = exec.Command("taskkill", "/F", "/T", "/PID", strconv.Itoa(pid)).Run() })

	assert.True(t, isProcessAlive(pid),
		"a deliberately-detached grandchild (pid %d) must survive a successful Execute — "+
			"the job must not kill it on the success path", pid)
}

// readPIDFile polls briefly for the grandchild's PID file and returns the parsed
// PID, or 0 if it was never written or is unparseable. Used where the write is
// already guaranteed to have happened by the time this is called (see
// TestExecute_Windows_SuccessLeavesDetachedGrandchildRunning's doc comment) —
// the 3s deadline is headroom for filesystem visibility, not a race window.
func readPIDFile(t *testing.T, path string) int {
	t.Helper()
	return pollPIDFile(path, 3*time.Second)
}

// pollPIDFile polls path for a parseable PID until it appears or deadline
// elapses, returning 0 in the latter case. Unlike readPIDFile, this has no
// *testing.T and is safe to call from a goroutine, for polling concurrently
// with an in-flight Execute call (Issue #3680) rather than only afterward.
func pollPIDFile(path string, deadline time.Duration) int {
	end := time.Now().Add(deadline)
	for {
		if data, err := readFileTrim(path); err == nil && data != "" {
			if pid, perr := strconv.Atoi(data); perr == nil {
				return pid
			}
		}
		if time.Now().After(end) {
			return 0
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// readFileTrim reads a file and returns its whitespace-trimmed contents.
func readFileTrim(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // test-controlled temp path
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// isProcessAlive reports whether a process with the given PID is currently
// running, via tasklist (a stable, always-present Windows utility). tasklist
// emits the PID quoted in its CSV output only when the process exists.
func isProcessAlive(pid int) bool {
	out, err := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/NH", "/FO", "CSV").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), fmt.Sprintf("\"%d\"", pid))
}

// TestResolveExecutionUser_Windows verifies that the system context resolves to
// no account, and that logged_in_user resolves to the session user with a SID
// (or reports why it cannot: no session, or no SE_TCB_NAME privilege outside
// SYSTEM).
func TestResolveExecutionUser_Windows(t *testing.T) {
	ciReportOnFailure(t)
	runAs, err := ResolveExecutionUser(ExecutionContextSystem)
	require.NoError(t, err)
	assert.Nil(t, runAs, "the system context runs as the steward's own account")

	runAs, err = ResolveExecutionUser(ExecutionContextLoggedInUser)
	if err != nil {
		t.Logf("logged_in_user not resolvable on this host (no session or no SE_TCB_NAME): %v", err)
		assert.Nil(t, runAs)
		return
	}
	require.NotNil(t, runAs)
	assert.NotEmpty(t, runAs.Name)
	assert.True(t, strings.HasPrefix(runAs.SID, "S-1-"), "the session user's SID, got %q", runAs.SID)
}

// TestBuildWindowsCommand_PythonIsolated verifies python.exe and python3.exe run
// the staged script in isolated mode (-I): no user site directory or PYTHON*
// variable adds code to the approved script.
func TestBuildWindowsCommand_PythonIsolated(t *testing.T) {
	ciReportOnFailure(t)
	base := stagingBaseOwnedBy(t, "O:BA")
	for shell, exe := range map[ShellType]string{ShellPython: "python.exe", ShellPython3: "python3.exe"} {
		e := &Executor{config: &ScriptConfig{Content: "print(1)", Shell: shell, Timeout: 5 * time.Second}, stagingBase: base}
		cmd, cleanup, err := e.buildWindowsCommand(context.Background(), nil)
		require.NoError(t, err)
		require.Len(t, cmd.Args, 3, "%v", cmd.Args)
		assert.Equal(t, []string{exe, "-I"}, cmd.Args[:2])
		cleanup()
	}
}

// TestBuildWindowsCommand_PowerShellNoProfile verifies powershell.exe and
// pwsh.exe run the staged script with -NoProfile -NonInteractive -File and no
// other flag: profile code is not part of the approved script.
func TestBuildWindowsCommand_PowerShellNoProfile(t *testing.T) {
	ciReportOnFailure(t)
	base := stagingBaseOwnedBy(t, "O:BA")
	for _, shell := range []ShellType{ShellPowerShell, ShellPwsh} {
		t.Run(string(shell), func(t *testing.T) {
			ciReportOnFailure(t)
			e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: shell, Timeout: 5 * time.Second}, stagingBase: base}
			cmd, cleanup, err := e.buildWindowsCommand(context.Background(), nil)
			require.NoError(t, err)
			defer cleanup()
			require.Len(t, cmd.Args, 5, "%v", cmd.Args)
			assert.Equal(t, []string{"-NoProfile", "-NonInteractive", "-File"}, cmd.Args[1:4])
		})
	}
}

// TestCmdScriptPathWithSpaces verifies that buildCmdExeCommand sets SysProcAttr.CmdLine
// to a correctly quoted cmd.exe /c <path> invocation when the temp directory path
// contains a space. This covers the logged_in_user execution context where %TEMP%
// resolves to a user-profile directory such as C:\Users\John Smith\AppData\Local\Temp\.
// Without the CmdLine override, cmd.exe /c strips the outer quotes and cannot locate
// the batch file.
func TestCmdScriptPathWithSpaces(t *testing.T) {
	ciReportOnFailure(t)
	// Synthetic path with a space in the directory component — mirrors a real
	// user-profile %TEMP% path. No file is created: we verify CmdLine construction only.
	spacedPath := `C:\Users\John Smith\AppData\Local\Temp\cfgms-script-abc123.cmd`

	cmd := buildCmdExeCommand(context.Background(), spacedPath)

	require.NotNil(t, cmd)
	require.NotNil(t, cmd.SysProcAttr, "SysProcAttr must be set to override cmd.exe arg parsing")

	// EscapeArg wraps a path containing spaces in double-quotes, so the CmdLine must
	// be: cmd.exe /c "C:\Users\John Smith\AppData\Local\Temp\cfgms-script-abc123.cmd"
	expectedCmdLine := `cmd.exe /c "C:\Users\John Smith\AppData\Local\Temp\cfgms-script-abc123.cmd"`
	assert.Equal(t, expectedCmdLine, cmd.SysProcAttr.CmdLine,
		"CmdLine must double-quote the path to handle spaces in the %%TEMP%% directory")
}

// TestCmdScriptPathWithoutSpaces verifies that buildCmdExeCommand also works correctly
// for paths without spaces (the SYSTEM-context case where %TEMP% is C:\Windows\Temp\).
func TestCmdScriptPathWithoutSpaces(t *testing.T) {
	ciReportOnFailure(t)
	noSpacePath := `C:\Windows\Temp\cfgms-script-abc123.cmd`

	cmd := buildCmdExeCommand(context.Background(), noSpacePath)

	require.NotNil(t, cmd)
	require.NotNil(t, cmd.SysProcAttr)

	// EscapeArg does not add quotes when the path contains no spaces.
	expectedCmdLine := `cmd.exe /c C:\Windows\Temp\cfgms-script-abc123.cmd`
	assert.Equal(t, expectedCmdLine, cmd.SysProcAttr.CmdLine)
}

// TestBuildCmdExeCommand_ContentNotInline verifies that the CmdLine for buildCmdExeCommand
// contains a file path, never inline script content — the file-path-only constraint
// that distinguishes it from the banned pattern cmd.exe /c <inline-content>.
func TestBuildCmdExeCommand_ContentNotInline(t *testing.T) {
	ciReportOnFailure(t)
	tmpPath := `C:\Windows\Temp\cfgms-script-abc123.cmd`
	inlineContent := "@echo hello from cfgms"

	cmd := buildCmdExeCommand(context.Background(), tmpPath)

	require.NotNil(t, cmd.SysProcAttr)
	assert.NotContains(t, cmd.SysProcAttr.CmdLine, inlineContent,
		"CmdLine must not contain inline script content")
	assert.Contains(t, cmd.SysProcAttr.CmdLine, "cfgms-script-",
		"CmdLine must reference the temp script file path")
}

// requireElevated skips t unless the test runs elevated. Securing the script
// staging base assigns BUILTIN\Administrators as owner, and the tests hand
// directories to other principals; both need an elevated administrator, as
// the steward (a SYSTEM service) and the native Windows CI runners are.
func requireElevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated administrator: securing the script staging base assigns BUILTIN\\Administrators as owner")
	}
}

// stagingBaseOwnedBy creates a staging base under t.TempDir() owned by the
// owner in sddl (e.g. "O:BA").
func stagingBaseOwnedBy(t *testing.T, sddl string) string {
	t.Helper()
	requireElevated(t)
	base := filepath.Join(t.TempDir(), "script-staging")
	require.NoError(t, os.Mkdir(base, 0o700))
	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	winacct.SetOwner(t, base, owner)
	return base
}

// newTestStagingBase returns an admin-owned staging base for tests that build
// Windows commands, so they never write under the real %ProgramData%.
func newTestStagingBase(t *testing.T) string {
	t.Helper()
	return stagingBaseOwnedBy(t, "O:BA")
}

// stagedScriptPath returns the script path a built Windows command runs: the
// -File argument for PowerShell, the last argument for Python, and the path
// in cmd.exe's raw command line.
func stagedScriptPath(t *testing.T, shell ShellType, cmd *exec.Cmd) string {
	t.Helper()
	switch shell {
	case ShellPowerShell, ShellPwsh:
		for i, a := range cmd.Args {
			if a == "-File" && i+1 < len(cmd.Args) {
				return cmd.Args[i+1]
			}
		}
		t.Fatalf("no -File argument in %v", cmd.Args)
	case ShellCmd:
		require.NotNil(t, cmd.SysProcAttr)
		_, path, ok := strings.Cut(cmd.SysProcAttr.CmdLine, "/c ")
		require.True(t, ok, "cmd.exe command line %q has no /c", cmd.SysProcAttr.CmdLine)
		return strings.Trim(path, `"`)
	case ShellPython, ShellPython3:
		return cmd.Args[len(cmd.Args)-1]
	}
	t.Fatalf("unexpected shell %q", shell)
	return ""
}

// isUnderDir reports whether path lies inside dir, ignoring case.
func isUnderDir(path, dir string) bool {
	return strings.HasPrefix(strings.ToLower(filepath.Clean(path)),
		strings.ToLower(filepath.Clean(dir))+string(filepath.Separator))
}

var windowsStagedShells = []ShellType{ShellPowerShell, ShellPwsh, ShellCmd, ShellPython, ShellPython3}

// TestBuildWindowsCommand_StagesInSecuredBase (REQUIRED, #5633): for each
// Windows shell the staged script's parent is the configured base and the
// script is not under os.TempDir().
func TestBuildWindowsCommand_StagesInSecuredBase(t *testing.T) {
	ciReportOnFailure(t)
	base := stagingBaseOwnedBy(t, "O:BA")
	// Move the system temporary directory elsewhere so a regression to
	// os.CreateTemp("", ...) would stage there and fail the assertions.
	fakeTemp := filepath.Join(t.TempDir(), "system-temp")
	require.NoError(t, os.Mkdir(fakeTemp, 0o700))
	t.Setenv("TMP", fakeTemp)
	t.Setenv("TEMP", fakeTemp)
	require.True(t, strings.EqualFold(filepath.Clean(os.TempDir()), filepath.Clean(fakeTemp)))

	for _, shell := range windowsStagedShells {
		t.Run(string(shell), func(t *testing.T) {
			ciReportOnFailure(t)
			e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: shell, Timeout: 5 * time.Second}, stagingBase: base}
			cmd, cleanup, err := e.buildWindowsCommand(context.Background(), nil)
			require.NoError(t, err)
			defer cleanup()

			path := stagedScriptPath(t, shell, cmd)
			assert.True(t, strings.EqualFold(filepath.Dir(path), base),
				"staged script %q must be directly in the staging base %q", path, base)
			assert.False(t, isUnderDir(path, os.TempDir()),
				"staged script %q must not be under the system temporary directory", path)
			content, err := os.ReadFile(path) // #nosec G304 - test reads the script it staged
			require.NoError(t, err)
			assert.Equal(t, "echo hi", string(content))
		})
	}
}

// TestBuildWindowsCommand_RefusesBaseOwnedByUsers (REQUIRED, #5633): with a
// staging base owned by BUILTIN\Users, buildWindowsCommand returns an error,
// no command, and leaves nothing in the base.
func TestBuildWindowsCommand_RefusesBaseOwnedByUsers(t *testing.T) {
	ciReportOnFailure(t)
	base := stagingBaseOwnedBy(t, "O:BU")

	for _, shell := range windowsStagedShells {
		t.Run(string(shell), func(t *testing.T) {
			ciReportOnFailure(t)
			e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: shell, Timeout: 5 * time.Second}, stagingBase: base}
			cmd, cleanup, err := e.buildWindowsCommand(context.Background(), nil)
			if cleanup != nil {
				cleanup()
			}
			require.Error(t, err)
			assert.ErrorIs(t, err, security.ErrUntrustedDirOwner)
			assert.Nil(t, cmd, "no command may be returned for a refused base")
		})
	}
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be staged in a refused base")
}

// TestBuildWindowsCommand_CleanupRemovesStagedScript (REQUIRED, #5633): the
// returned cleanup removes the staged file.
func TestBuildWindowsCommand_CleanupRemovesStagedScript(t *testing.T) {
	ciReportOnFailure(t)
	base := stagingBaseOwnedBy(t, "O:BA")

	for _, shell := range windowsStagedShells {
		t.Run(string(shell), func(t *testing.T) {
			ciReportOnFailure(t)
			e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: shell, Timeout: 5 * time.Second}, stagingBase: base}
			cmd, cleanup, err := e.buildWindowsCommand(context.Background(), nil)
			require.NoError(t, err)
			path := stagedScriptPath(t, shell, cmd)
			require.FileExists(t, path)

			cleanup()
			_, err = os.Stat(path)
			assert.True(t, os.IsNotExist(err), "cleanup must remove the staged script %q", path)
		})
	}
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "the staging base must be empty after cleanup")
}

// TestBuildWindowsCommand_LoggedInUserStagesSharedScript: for a
// logged_in_user script (runAs set) each Windows shell's staged script is in
// its own new directory of the user staging base, that directory and the
// script grant the session user read and execute only, the base stays
// admin-only, and cleanup removes the directory.
func TestBuildWindowsCommand_LoggedInUserStagesSharedScript(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserStagingBase(t)
	runAs := windowsTestUser(t)

	for _, shell := range windowsStagedShells {
		t.Run(string(shell), func(t *testing.T) {
			ciReportOnFailure(t)
			e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: shell, Timeout: 5 * time.Second}, stagingBase: base}
			cmd, cleanup, err := e.buildWindowsCommand(context.Background(), runAs)
			require.NoError(t, err)

			path := stagedScriptPath(t, shell, cmd)
			runDir := filepath.Dir(path)
			assert.True(t, strings.EqualFold(filepath.Dir(runDir), ownStagingDir(t, base)),
				"staged script %q must be in a run directory in this process's subdirectory of %q", path, base)
			assert.True(t, strings.HasPrefix(filepath.Base(runDir), "cfgms-run-"), runDir)
			content, err := os.ReadFile(path) // #nosec G304 - test reads the script it staged
			require.NoError(t, err)
			assert.Equal(t, "echo hi", string(content))
			assertUserReadOnly(t, runDir, runAs)
			assertUserReadOnly(t, path, runAs)

			cleanup()
			_, err = os.Stat(runDir)
			assert.True(t, os.IsNotExist(err), "cleanup must remove the run directory %q", runDir)
		})
	}
	assert.Equal(t, map[string]uint32{testSIDSystem: testFileAllAccess, testSIDAdministrators: testFileAllAccess},
		aceMasks(t, base), "the user staging base must stay admin-only")
}

// TestResolveRunAs_Windows: the system context runs as no account, a
// logged_in_user script runs as the account the caller resolved, and
// otherwise as the session user resolved here, so the staged files are shared
// with the account whose token runs the script.
func TestResolveRunAs_Windows(t *testing.T) {
	ciReportOnFailure(t)
	runAs, err := resolveRunAs(&ScriptConfig{ExecutionContext: ExecutionContextSystem})
	require.NoError(t, err)
	assert.Nil(t, runAs)

	given := windowsTestUser(t)
	runAs, err = resolveRunAs(&ScriptConfig{ExecutionContext: ExecutionContextLoggedInUser, RunAs: given})
	require.NoError(t, err)
	assert.Same(t, given, runAs)

	old := windowsGetSessionID
	windowsGetSessionID = func() (uint32, error) { return 0, ErrNoUserLoggedIn }
	defer func() { windowsGetSessionID = old }()
	runAs, err = resolveRunAs(&ScriptConfig{ExecutionContext: ExecutionContextLoggedInUser})
	assert.ErrorIs(t, err, ErrNoUserLoggedIn, "an unresolved session user must be resolved here, not staged admin-only")
	assert.Nil(t, runAs)
}

func TestPlatformScriptStagingBase(t *testing.T) {
	ciReportOnFailure(t)
	t.Setenv("ProgramData", `D:\PD`)
	assert.Equal(t, `D:\PD\cfgms\script-staging`, platformScriptStagingBase())
	t.Setenv("ProgramData", "")
	assert.Equal(t, `C:\ProgramData\cfgms\script-staging`, platformScriptStagingBase())
}
