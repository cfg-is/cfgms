// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package script

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDetectLoggedInUser_Behavior verifies that detectLoggedInUser either returns a
// non-empty username or ErrNoUserLoggedIn. Both outcomes are valid depending on whether
// the test is run in a graphical session or a headless CI environment.
func TestDetectLoggedInUser_Behavior(t *testing.T) {
	user, err := detectLoggedInUser()
	if err != nil {
		assert.ErrorIs(t, err, ErrNoUserLoggedIn,
			"detectLoggedInUser should return ErrNoUserLoggedIn when no user is logged in; got: %v", err)
		assert.Empty(t, user)
	} else {
		assert.NotEmpty(t, user, "detected user should not be empty string")
	}
}

// TestDetectLinuxUserViaLoginctl_Behavior verifies loginctl-based detection on Linux.
// On non-Linux platforms the test is skipped.
func TestDetectLinuxUserViaLoginctl_Behavior(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("loginctl test is Linux-only")
	}

	user, err := detectLinuxUserViaLoginctl()
	if err != nil {
		// Both ErrNoUserLoggedIn (no active graphical sessions) and a wrapped error
		// (loginctl not installed) are valid in a headless CI environment.
		// The invariant we verify: when an error occurs, the username must be empty.
		assert.Empty(t, user, "username must be empty when an error is returned")
	} else {
		assert.NotEmpty(t, user)
	}
}

// TestDetectLinuxUserViaWho_Behavior verifies `who`-based detection on Linux.
func TestDetectLinuxUserViaWho_Behavior(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("who test is Linux-only")
	}

	user, err := detectLinuxUserViaWho()
	if err != nil {
		assert.ErrorIs(t, err, ErrNoUserLoggedIn)
		assert.Empty(t, user)
	} else {
		assert.NotEmpty(t, user)
	}
}

// TestDetectMacOSConsoleUser_Behavior verifies macOS console user detection.
func TestDetectMacOSConsoleUser_Behavior(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS console test is darwin-only")
	}

	user, err := detectMacOSConsoleUser()
	if err != nil {
		assert.ErrorIs(t, err, ErrNoUserLoggedIn)
		assert.Empty(t, user)
	} else {
		assert.NotEmpty(t, user)
	}
}

// TestApplyExecutionContext_SystemPassesThrough verifies that the system execution
// context returns the original cmd pointer unchanged with an empty actualUser.
func TestApplyExecutionContext_SystemPassesThrough(t *testing.T) {
	ctx := context.Background()
	config := &ScriptConfig{
		Content:          "echo hello",
		Shell:            ShellBash,
		Timeout:          5 * time.Second,
		ExecutionContext: ExecutionContextSystem,
	}

	original := exec.CommandContext(ctx, "/bin/echo", "hello")
	cmd, user, cleanup, err := applyExecutionContext(ctx, config, original, nil)
	require.NoError(t, err)
	cleanup()

	assert.Same(t, original, cmd, "system context must return the original cmd pointer")
	assert.Empty(t, user, "system context must not set an actual user")
	assert.Nil(t, cmd.SysProcAttr, "system context must not change the process credentials")
	assert.Nil(t, cmd.Env, "system context must not change the environment")
}

// TestApplyExecutionContext_LoggedInUser_NoUser verifies that ErrNoUserLoggedIn is
// returned when no user was resolved for a logged_in_user script.
func TestApplyExecutionContext_LoggedInUser_NoUser(t *testing.T) {
	ctx := context.Background()
	config := &ScriptConfig{
		Content:          "echo hello",
		Shell:            ShellBash,
		Timeout:          5 * time.Second,
		ExecutionContext: ExecutionContextLoggedInUser,
	}

	original := exec.CommandContext(ctx, "/bin/echo", "hello")
	_, _, cleanup, err := applyExecutionContext(ctx, config, original, nil)
	cleanup()

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoUserLoggedIn,
		"must propagate ErrNoUserLoggedIn so the caller can queue for retry")
}

// currentExecutionUser resolves the test process user as an ExecutionUser.
func currentExecutionUser(t *testing.T) *ExecutionUser {
	t.Helper()
	current, err := user.Current()
	require.NoError(t, err)
	runAs, err := lookupExecutionUser(current.Username)
	require.NoError(t, err)
	return runAs
}

// envValue returns the value os/exec gives the child for key: the last entry.
func envValue(env []string, key string) (string, bool) {
	value, found := "", false
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			value, found = v, true
		}
	}
	return value, found
}

// TestApplyExecutionContext_LoggedInUser_Credential verifies a logged_in_user
// command runs the interpreter itself (no sudo or other wrapper) with the
// user's UID, primary GID and supplementary groups, and that its environment is
// an allowlisted base, not the steward's: PATH, locale, TZ and TERM pass,
// HOME, USER, LOGNAME and SHELL are the user's, and a steward-only variable is
// absent.
func TestApplyExecutionContext_LoggedInUser_Credential(t *testing.T) {
	runAs := currentExecutionUser(t)
	runAs.HomeDir = "/home/cfgms-test-home"
	runAs.Shell = "/bin/cfgms-test-shell"
	if runAs.UID == 0 {
		runAs.UID = 65534
	}
	t.Setenv("CFGMS_STEWARD_ONLY", "must-not-reach-the-user")
	t.Setenv("BASH_ENV", "/tmp/must-not-run")
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("LC_ALL", "C.UTF-8")
	t.Setenv("TZ", "UTC")
	t.Setenv("TERM", "dumb")

	ctx := context.Background()
	config := &ScriptConfig{Content: "echo hello", Shell: ShellBash, Timeout: 5 * time.Second, ExecutionContext: ExecutionContextLoggedInUser}
	original := exec.CommandContext(ctx, "/bin/bash", "/tmp/cfgms-script-x")
	cmd, actualUser, cleanup, err := applyExecutionContext(ctx, config, original, runAs)
	require.NoError(t, err)
	cleanup()

	assert.Same(t, original, cmd, "the interpreter runs directly, not through a wrapper")
	assert.Equal(t, []string{"/bin/bash", "/tmp/cfgms-script-x"}, cmd.Args, "no sudo wrapper")
	assert.Equal(t, runAs.Name, actualUser)
	require.NotNil(t, cmd.SysProcAttr)
	require.NotNil(t, cmd.SysProcAttr.Credential)
	assert.Equal(t, uint32(runAs.UID), cmd.SysProcAttr.Credential.Uid)
	assert.Equal(t, uint32(runAs.GID), cmd.SysProcAttr.Credential.Gid)
	assert.Equal(t, runAs.Groups, cmd.SysProcAttr.Credential.Groups)
	assert.False(t, cmd.SysProcAttr.Credential.NoSetGroups, "the supplementary groups are set")

	for key, want := range map[string]string{
		"HOME":    "/home/cfgms-test-home",
		"USER":    runAs.Name,
		"LOGNAME": runAs.Name,
		"SHELL":   "/bin/cfgms-test-shell",
		"PATH":    os.Getenv("PATH"),
		"LANG":    "C.UTF-8",
		"LC_ALL":  "C.UTF-8",
		"TZ":      "UTC",
		"TERM":    "dumb",
	} {
		got, ok := envValue(cmd.Env, key)
		assert.True(t, ok, "%s must be in the environment", key)
		assert.Equal(t, want, got, key)
	}
	for _, key := range []string{"CFGMS_STEWARD_ONLY", "BASH_ENV"} {
		_, ok := envValue(cmd.Env, key)
		assert.False(t, ok, "the steward's %s must not reach a logged_in_user script", key)
	}
}

// TestApplyExecutionContext_LoggedInUser_RefusesRoot verifies a logged_in_user
// script is never run with UID 0.
func TestApplyExecutionContext_LoggedInUser_RefusesRoot(t *testing.T) {
	ctx := context.Background()
	config := &ScriptConfig{Content: "echo hello", Shell: ShellBash, Timeout: 5 * time.Second, ExecutionContext: ExecutionContextLoggedInUser}
	_, _, cleanup, err := applyExecutionContext(ctx, config, exec.CommandContext(ctx, "/bin/true"), &ExecutionUser{Name: "toor", UID: 0, GID: 0})
	cleanup()
	require.Error(t, err)

	_, err = lookupExecutionUser("root")
	require.Error(t, err, "a console account with UID 0 is refused")
	assert.Contains(t, err.Error(), "UID 0")

	_, err = resolveRunAs(&ScriptConfig{ExecutionContext: ExecutionContextLoggedInUser, RunAs: &ExecutionUser{Name: "toor", UID: 0}})
	require.Error(t, err)
}

// TestResolveRunAs_UsesCallerResolvedUser verifies the executor uses the
// account the caller resolved (ScriptConfig.RunAs) instead of detecting the
// console user again, so the relay and the executor name the same account.
func TestResolveRunAs_UsesCallerResolvedUser(t *testing.T) {
	old := unixDetectLoggedInUser
	unixDetectLoggedInUser = func() (string, error) { return "", ErrNoUserLoggedIn }
	defer func() { unixDetectLoggedInUser = old }()

	given := &ExecutionUser{Name: "alice", UID: 4242, GID: 4242}
	got, err := resolveRunAs(&ScriptConfig{ExecutionContext: ExecutionContextLoggedInUser, RunAs: given})
	require.NoError(t, err)
	assert.Same(t, given, got)

	got, err = resolveRunAs(&ScriptConfig{ExecutionContext: ExecutionContextSystem, RunAs: given})
	require.NoError(t, err)
	assert.Nil(t, got, "the system context never runs as another account")
}

// TestLoginShell reads the login shell from a passwd-format file.
func TestLoginShell(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	require.NoError(t, os.WriteFile(p, []byte("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/usr/bin/zsh\n"), 0o600))
	assert.Equal(t, "/usr/bin/zsh", loginShell(p, "alice"))
	assert.Equal(t, "", loginShell(p, "bob"))
	assert.Equal(t, "", loginShell(filepath.Join(t.TempDir(), "missing"), "alice"))
}

// TestResolveExecutionUser_System verifies that the system context resolves to
// no account: the script runs as the steward process user.
func TestResolveExecutionUser_System(t *testing.T) {
	runAs, err := ResolveExecutionUser(ExecutionContextSystem)
	require.NoError(t, err)
	assert.Nil(t, runAs)
}

// TestResolveExecutionUser_LoggedInUser_NoUser verifies that ErrNoUserLoggedIn is
// propagated when no interactive user is present.
func TestResolveExecutionUser_LoggedInUser_NoUser(t *testing.T) {
	old := unixDetectLoggedInUser
	unixDetectLoggedInUser = func() (string, error) { return "", ErrNoUserLoggedIn }
	defer func() { unixDetectLoggedInUser = old }()

	_, err := ResolveExecutionUser(ExecutionContextLoggedInUser)
	assert.ErrorIs(t, err, ErrNoUserLoggedIn)
}

// TestResolveExecutionUser_LoggedInUser_Resolves verifies that a detected
// username is resolved to its UID, primary GID, groups and home directory.
func TestResolveExecutionUser_LoggedInUser_Resolves(t *testing.T) {
	current, err := user.Current()
	require.NoError(t, err)
	wantUID, err := strconv.Atoi(current.Uid)
	require.NoError(t, err)
	wantGID, err := strconv.Atoi(current.Gid)
	require.NoError(t, err)

	old := unixDetectLoggedInUser
	unixDetectLoggedInUser = func() (string, error) { return current.Username, nil }
	defer func() { unixDetectLoggedInUser = old }()

	runAs, err := ResolveExecutionUser(ExecutionContextLoggedInUser)
	require.NoError(t, err)
	require.NotNil(t, runAs)
	assert.Equal(t, current.Username, runAs.Name)
	assert.Equal(t, wantUID, runAs.UID)
	assert.Equal(t, wantGID, runAs.GID)
	assert.Equal(t, current.HomeDir, runAs.HomeDir)
	assert.Contains(t, runAs.Groups, uint32(wantGID), "the groups include the primary group")
	assert.Empty(t, runAs.SID)
}

// TestResolveExecutionUser_LoggedInUser_UnknownUser verifies that a detection
// result that does not correspond to a real account surfaces an error rather
// than a bogus account.
func TestResolveExecutionUser_LoggedInUser_UnknownUser(t *testing.T) {
	old := unixDetectLoggedInUser
	unixDetectLoggedInUser = func() (string, error) {
		return "cfgms-nonexistent-user-9f3a", nil
	}
	defer func() { unixDetectLoggedInUser = old }()

	_, err := ResolveExecutionUser(ExecutionContextLoggedInUser)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "lookup logged-in user")
}

// TestExecute_LoggedInUser_NoUserFailsBeforeStaging verifies Execute reports
// ErrNoUserLoggedIn (so the caller can queue for retry) and stages nothing.
func TestExecute_LoggedInUser_NoUserFailsBeforeStaging(t *testing.T) {
	old := unixDetectLoggedInUser
	unixDetectLoggedInUser = func() (string, error) { return "", ErrNoUserLoggedIn }
	defer func() { unixDetectLoggedInUser = old }()

	base := t.TempDir()
	e := NewExecutor(&ScriptConfig{Content: "echo hi", Shell: ShellBash, Timeout: 5 * time.Second, ExecutionContext: ExecutionContextLoggedInUser})
	e.stagingBase = base
	_, err := e.Execute(context.Background())
	require.ErrorIs(t, err, ErrNoUserLoggedIn)
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing is staged for a run that cannot start")
}

// shareTestUser returns an account the test process may give its files to:
// as root an unprivileged UID (65534), else the test user itself.
func shareTestUser(t *testing.T) *ExecutionUser {
	t.Helper()
	if os.Geteuid() == 0 {
		return &ExecutionUser{Name: "nobody", UID: 65534, GID: 65534}
	}
	return &ExecutionUser{Name: "cfgms-test", UID: os.Geteuid(), GID: os.Getegid()}
}

// statOwner returns the owning UID and the mode of path (not following a link).
func statOwner(t *testing.T, path string) (uint32, os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return st.Uid, info.Mode().Perm()
}

// reachableBase returns a staging base every account may pass through: a
// directory created directly in the system temporary directory with mode 0711.
func reachableBase(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("", "cfgms-base-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	require.NoError(t, os.Chmod(base, 0o711)) // #nosec G302 -- test staging base
	return base
}

// TestBuildUnixCommand_StagedScriptAccess verifies the staged script's place,
// owner and mode. For the system context it is directly in the staging base,
// private to the steward process user (0700 shell scripts, 0600 other
// interpreters). For a logged_in_user script it is in a new directory of the
// base that stays the steward's (0755), and the file is the user's and
// read-only (0500 shell scripts, 0400 others), so no other account can read
// it and the user cannot replace it; cleanup removes the directory.
func TestBuildUnixCommand_StagedScriptAccess(t *testing.T) {
	runAs := shareTestUser(t)
	cases := []struct {
		shell    ShellType
		runAs    *ExecutionUser
		wantMode os.FileMode
	}{
		{ShellBash, nil, 0o700},
		{ShellSh, nil, 0o700},
		{ShellPython3, nil, 0o600},
		{ShellPwsh, nil, 0o600},
		{ShellBash, runAs, 0o500},
		{ShellZsh, runAs, 0o500},
		{ShellPython3, runAs, 0o400},
		{ShellPwsh, runAs, 0o400},
	}
	for _, tc := range cases {
		name := string(tc.shell) + "/system"
		if tc.runAs != nil {
			name = string(tc.shell) + "/logged_in_user"
		}
		t.Run(name, func(t *testing.T) {
			base := reachableBase(t)
			e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: tc.shell, Timeout: 5 * time.Second}, stagingBase: base}
			cmd, cleanup, err := e.buildUnixCommand(context.Background(), tc.runAs)
			require.NoError(t, err)
			path := cmd.Args[len(cmd.Args)-1]
			content, err := os.ReadFile(path) // #nosec G304 -- the test reads the script it staged
			require.NoError(t, err)
			assert.Equal(t, "echo hi", string(content))

			owner, mode := statOwner(t, path)
			assert.Equal(t, tc.wantMode, mode)
			if tc.runAs == nil {
				assert.Equal(t, base, filepath.Dir(path))
				assert.Equal(t, uint32(os.Geteuid()), owner, "the steward process user owns a system script")
				cleanup()
				return
			}
			dir := filepath.Dir(path)
			assert.Equal(t, base, filepath.Dir(dir), "the script's directory is a new entry of the staging base")
			assert.True(t, strings.HasPrefix(filepath.Base(dir), "cfgms-run-"), dir)
			assert.Equal(t, uint32(tc.runAs.UID), owner, "the user owns its read-only script")
			dirOwner, dirMode := statOwner(t, dir)
			assert.Equal(t, uint32(os.Geteuid()), dirOwner, "the steward keeps the directory, so the user cannot replace the script")
			assert.Equal(t, os.FileMode(0o755), dirMode)
			cleanup()
			_, err = os.Lstat(dir)
			assert.True(t, os.IsNotExist(err), "cleanup removes the run's directory")
		})
	}
}

// TestBuildUnixCommand_StagingRefusesUnreachableOrForeignUser verifies staging
// for a user who cannot reach the base, or whom the steward process may not
// give files to, fails and leaves nothing behind.
func TestBuildUnixCommand_StagingRefusesUnreachableOrForeignUser(t *testing.T) {
	stranger := &ExecutionUser{Name: "stranger", UID: 65533, GID: 65533}

	private := t.TempDir() // 0700: the stranger cannot pass through
	e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: ShellBash, Timeout: 5 * time.Second}, stagingBase: private}
	_, cleanup, err := e.buildUnixCommand(context.Background(), stranger)
	cleanup()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot reach")
	entries, err := os.ReadDir(private)
	require.NoError(t, err)
	assert.Empty(t, entries)

	if os.Geteuid() == 0 {
		return // root may give a file to any account
	}
	base := reachableBase(t)
	e.stagingBase = base
	_, cleanup, err = e.buildUnixCommand(context.Background(), stranger)
	cleanup()
	require.Error(t, err, "an unprivileged steward cannot give a file to another account")
	entries, err = os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestBuildUnixCommand_InterpreterArgs verifies no interpreter reads code from
// the user's home before the script: zsh runs with -f, python and python3
// with -I (isolated mode), pwsh with -NoProfile; bash and sh get no flags.
func TestBuildUnixCommand_InterpreterArgs(t *testing.T) {
	cases := map[ShellType][]string{
		ShellBash:    {"/bin/bash"},
		ShellSh:      {"/bin/sh"},
		ShellZsh:     {"/bin/zsh", "-f"},
		ShellPython:  {"/usr/bin/python", "-I"},
		ShellPython3: {"/usr/bin/python3", "-I"},
	}
	for shell, want := range cases {
		e := &Executor{config: &ScriptConfig{Content: "x", Shell: shell, Timeout: 5 * time.Second}, stagingBase: t.TempDir()}
		cmd, cleanup, err := e.buildUnixCommand(context.Background(), nil)
		require.NoError(t, err)
		assert.Equal(t, want, cmd.Args[:len(cmd.Args)-1], "argv of %s", shell)
		cleanup()
	}
}

// TestBuildUnixCommand_PwshNoProfile verifies pwsh runs the staged script with
// -NoProfile -NonInteractive -File and no other flag.
func TestBuildUnixCommand_PwshNoProfile(t *testing.T) {
	e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: ShellPwsh, Timeout: 5 * time.Second}, stagingBase: t.TempDir()}
	cmd, cleanup, err := e.buildUnixCommand(context.Background(), nil)
	require.NoError(t, err)
	defer cleanup()
	require.Len(t, cmd.Args, 5, "%v", cmd.Args)
	assert.Equal(t, []string{"pwsh", "-NoProfile", "-NonInteractive", "-File"}, cmd.Args[:4])
}

// TestExecute_OnStartReportsRootProcess verifies the OnStart hook is called once
// with the script's root process, the process that runs the script, and no job.
func TestExecute_OnStartReportsRootProcess(t *testing.T) {
	var started []StartedProcess
	e := NewExecutor(&ScriptConfig{Content: "echo \"PID=$$\"\n", Shell: ShellSh, Timeout: 10 * time.Second})
	e.stagingBase = t.TempDir()
	e.SetOnStart(func(p StartedProcess) { started = append(started, p) })
	res, err := e.Execute(context.Background())
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode, res.Stderr)
	require.Len(t, started, 1, "OnStart is called exactly once")
	assert.Equal(t, res.PID, started[0].PID)
	assert.Equal(t, "PID="+strconv.Itoa(started[0].PID), strings.TrimSpace(res.Stdout), "the reported process is the one running the script")
	assert.Zero(t, started[0].Job)
}

// TestExecute_LoggedInUser_RunsAsUser runs a script as another account through
// the real executor: it runs with that account's UID, GID, HOME and USER, keeps
// the environment the steward built (a CFGMS_PARAM_ entry), and can read its
// staged script. Changing credentials needs root.
func TestExecute_LoggedInUser_RunsAsUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("running a script as another account needs root (setuid/setgroups)")
	}
	target, err := user.Lookup("nobody")
	if err != nil {
		t.Skip("no 'nobody' account on this host")
	}
	old := unixDetectLoggedInUser
	unixDetectLoggedInUser = func() (string, error) { return target.Username, nil }
	defer func() { unixDetectLoggedInUser = old }()

	t.Setenv("CFGMS_STEWARD_ONLY", "must-not-reach-the-user")
	e := NewExecutor(&ScriptConfig{
		Content:          "printf 'UID=%s GID=%s HOME=%s USER=%s P=%s S=%s\\n' \"$(id -u)\" \"$(id -g)\" \"$HOME\" \"$USER\" \"$CFGMS_PARAM_PROBE\" \"${CFGMS_STEWARD_ONLY:-}\"\n",
		Shell:            ShellSh,
		Timeout:          10 * time.Second,
		ExecutionContext: ExecutionContextLoggedInUser,
		Environment:      map[string]string{"CFGMS_PARAM_PROBE": "kept"},
	})
	// The staging base must be traversable by the account: the system temp
	// directory is, a test's private TempDir under a 0700 parent may not be.
	res, err := e.Execute(context.Background())
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode, res.Stderr)
	assert.Equal(t, target.Username, res.ActualUser)
	assert.Equal(t, fmt.Sprintf("UID=%s GID=%s HOME=%s USER=%s P=kept S=", target.Uid, target.Gid, target.HomeDir, target.Username), strings.TrimSpace(res.Stdout))
}

// newTestStagingBase returns a staging base for tests that build Windows
// commands. EnsureAdminOnlyDir does nothing off Windows, so a plain temporary
// directory is enough here.
func newTestStagingBase(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// TestParseAccountID verifies that a user or group ID parses only when it is
// a decimal that fits in 31 bits, so it converts to a uint32 credential
// without loss.
func TestParseAccountID(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{
		{"0", 0, true},
		{"501", 501, true},
		{"2147483647", 2147483647, true},
		{"2147483648", 0, false},
		{"4294967294", 0, false},
		{"-1", 0, false},
		{"", 0, false},
		{"12a", 0, false},
	} {
		got, err := parseAccountID(tc.in)
		if !tc.ok {
			assert.Error(t, err, "input %q", tc.in)
			continue
		}
		require.NoError(t, err, "input %q", tc.in)
		assert.Equal(t, tc.want, got, "input %q", tc.in)
	}
}

// TestOverrideLoggedInUserDetection_NilIsIgnoredAndRestores proves a nil
// detector leaves detection in place and that restore puts the previous
// detector back.
func TestOverrideLoggedInUserDetection_NilIsIgnoredAndRestores(t *testing.T) {
	original := reflect.ValueOf(unixDetectLoggedInUser).Pointer()
	restoreA := OverrideLoggedInUserDetection(func() (string, error) { return "", ErrNoUserLoggedIn })
	restoreNil := OverrideLoggedInUserDetection(nil)
	_, err := unixDetectLoggedInUser()
	require.ErrorIs(t, err, ErrNoUserLoggedIn, "a nil detector must not replace the current one")
	restoreNil()
	_, err = unixDetectLoggedInUser()
	require.ErrorIs(t, err, ErrNoUserLoggedIn)
	restoreA()
	require.Equal(t, original, reflect.ValueOf(unixDetectLoggedInUser).Pointer(), "restore puts the original detector back")
}
