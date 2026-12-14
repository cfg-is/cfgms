// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package scriptrelay

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// requirePrivate asserts path is not a symlink, has exactly mode perm and is
// owned by the steward process user.
func requirePrivate(t *testing.T, path string, perm os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Zero(t, info.Mode()&os.ModeSymlink, "%s must not be a symlink", path)
	assert.Equal(t, perm, info.Mode().Perm(), "mode of %s", path)
	assert.Equal(t, uint32(os.Geteuid()), statUID(t, path), "%s must belong to the steward process user", path)
}

// TestInstallHelper_UnixModes proves the helper directory is a 0700 entry of
// the configured base, cfgms_api is 0700, the module directory 0700 and the
// module files 0600, all owned by the steward process user.
func TestInstallHelper_UnixModes(t *testing.T) {
	base := t.TempDir()
	r := newHelperTestRelay(t)
	env, err := r.InstallHelper(script.ShellBash, base, []string{"PATH=/usr/bin:/bin"})
	require.NoError(t, err)
	dir := firstListEntry(env["PATH"])
	assert.Equal(t, base, filepath.Dir(dir), "the helper directory is created in the configured base")
	requirePrivate(t, dir, 0o700)
	requirePrivate(t, filepath.Join(dir, "cfgms_api"), 0o700)

	ps := newHelperTestRelay(t)
	env, err = ps.InstallHelper(script.ShellPwsh, base, []string{"PSModulePath=/m"})
	require.NoError(t, err)
	dir = firstListEntry(env["PSModulePath"])
	assert.Equal(t, base, filepath.Dir(dir))
	requirePrivate(t, dir, 0o700)
	requirePrivate(t, filepath.Join(dir, "CfgmsApi"), 0o700)
	requirePrivate(t, filepath.Join(dir, "CfgmsApi", "CfgmsApi.psm1"), 0o600)
	requirePrivate(t, filepath.Join(dir, "CfgmsApi", "CfgmsApi.psd1"), 0o600)
}

// TestInstallHelper_CreatesMissingBase proves a missing base is created with
// mode 0711, owned by the steward process user, and that its parent is left as
// it was.
func TestInstallHelper_CreatesMissingBase(t *testing.T) {
	parent := t.TempDir()
	require.NoError(t, os.Chmod(parent, 0o755)) // #nosec G302 -- the test checks the parent mode is not changed
	base := filepath.Join(parent, "script-helpers")
	r := newHelperTestRelay(t)
	env, err := r.InstallHelper(script.ShellSh, base, []string{"PATH=/bin"})
	require.NoError(t, err)
	requirePrivate(t, base, 0o711)
	requirePrivate(t, parent, 0o755)
	assert.Equal(t, base, filepath.Dir(firstListEntry(env["PATH"])))
}

// TestInstallHelper_MissingParentRefused proves a base whose parent does not
// exist is refused and no parent is created.
func TestInstallHelper_MissingParentRefused(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "missing")
	r := newHelperTestRelay(t)
	env, err := r.InstallHelper(script.ShellSh, filepath.Join(parent, "script-helpers"), []string{"PATH=/bin"})
	require.Error(t, err)
	assert.Nil(t, env)
	_, err = os.Lstat(parent)
	assert.True(t, os.IsNotExist(err), "the parent of the helper base is never created")
}

// TestInstallHelper_RefusesUnsafeBase proves a base that is a symlink, not a
// directory or (as root) owned by another user is refused, and nothing is
// written into it.
func TestInstallHelper_RefusesUnsafeBase(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	require.NoError(t, os.Mkdir(target, 0o700))
	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(target, link))
	file := filepath.Join(root, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	cases := map[string]string{"symlink": link, "file": file}
	if os.Geteuid() == 0 {
		other := filepath.Join(root, "other")
		require.NoError(t, os.Mkdir(other, 0o700))
		require.NoError(t, os.Chown(other, 12345, -1))
		cases["foreign owner"] = other
	}
	for name, base := range cases {
		t.Run(name, func(t *testing.T) {
			r := newHelperTestRelay(t)
			env, err := r.InstallHelper(script.ShellBash, base, []string{"PATH=/bin"})
			require.Error(t, err)
			assert.Nil(t, env)
		})
	}
	entries, err := os.ReadDir(target)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be written through a refused symlink base")
}

// TestInstallHelper_SetsOwnedBaseMode proves a base the steward user owns with
// another mode (looser or tighter) is set to 0711 before a helper directory is
// created in it.
func TestInstallHelper_SetsOwnedBaseMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o755, 0o700} {
		base := t.TempDir()
		require.NoError(t, os.Chmod(base, mode)) // #nosec G302 -- the test prepares a base whose mode the relay must set
		r := newHelperTestRelay(t)
		_, err := r.InstallHelper(script.ShellBash, base, []string{"PATH=/bin"})
		require.NoError(t, err)
		requirePrivate(t, base, 0o711)
	}
}

// TestDefaultHelperBase pins the platform default: a fixed directory in a
// standard system directory, outside the steward's data directory and never in
// the temporary directory.
func TestDefaultHelperBase(t *testing.T) {
	got := defaultHelperBase()
	if runtime.GOOS == "darwin" {
		assert.Equal(t, "/Library/Application Support/cfgms-script-helpers", got)
	} else {
		assert.Equal(t, "/var/lib/cfgms-script-helpers", got)
	}
	assert.False(t, strings.HasPrefix(got, "/var/lib/cfgms/"), "the helper base must be outside the steward's 0700 data directory")
	assert.False(t, strings.HasPrefix(got, filepath.Clean(os.TempDir())+string(filepath.Separator)), "the helper base must not be in the temporary directory")
}

// exitCode runs cmd and returns its exit code, failing on any other error.
func exitCode(t *testing.T, cmd *exec.Cmd) (int, string) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var ee *exec.ExitError
	require.True(t, errors.As(err, &ee), "run %v: %v", cmd.Args, err)
	return ee.ExitCode(), string(out)
}

// TestPOSIXHelper_ArgumentChecksAndUnreachableRelay runs the written cfgms_api
// file directly (through its #!/bin/sh line) and through bash and dash: a
// missing, empty or space/CR/LF-carrying METHOD or PATH exits 2 before curl
// runs, and an unreachable relay exits with curl's own code (7).
func TestPOSIXHelper_ArgumentChecksAndUnreachableRelay(t *testing.T) {
	r := newHelperTestRelay(t)
	env, err := r.InstallHelper(script.ShellSh, t.TempDir(), []string{"PATH=" + os.Getenv("PATH")})
	require.NoError(t, err)
	helper := filepath.Join(firstListEntry(env["PATH"]), "cfgms_api")

	runners := map[string][]string{"direct": nil}
	for _, sh := range []string{"bash", "dash"} {
		if p, err := exec.LookPath(sh); err == nil {
			runners[sh] = []string{p}
		}
	}
	refused := [][]string{
		{},
		{"GET"},
		{"", "/api/v1/x"},
		{"GET", ""},
		{"GET /x", "/api/v1/x"},
		{"GET", "/api/v1/x HTTP/1.0"},
		{"GET", "/api/v1/x\r"},
		{"GET", "/api/v1/x\nInjected: 1"},
	}
	for name, prefix := range runners {
		t.Run(name, func(t *testing.T) {
			for _, args := range refused {
				argv := append(append(append([]string{}, prefix...), helper), args...)
				cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- test runs the helper it wrote with fixed arguments
				cmd.Env = append(os.Environ(), "CFGMS_API_SOCKET="+r.SocketPath())
				code, out := exitCode(t, cmd)
				assert.Equal(t, 2, code, "args %q must be refused with 2: %s", args, out)
			}
			if _, err := exec.LookPath("curl"); err != nil {
				return
			}
			argv := append(append([]string{}, prefix...), helper, "GET", "/api/v1/x")
			cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- test runs the helper it wrote with fixed arguments
			cmd.Env = append(os.Environ(), "CFGMS_API_SOCKET=/nonexistent-cfgms-dir/api.sock")
			code, out := exitCode(t, cmd)
			assert.Equal(t, 7, code, "an unreachable relay returns curl's own code: %s", out)
		})
	}
}

// reachableHelperBase returns a helper base every account may pass through: a
// 0711 directory created directly in the system temporary directory.
func reachableHelperBase(t *testing.T) string {
	t.Helper()
	parent, err := os.MkdirTemp("", "cfgms-helper-parent-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	require.NoError(t, os.Chmod(parent, 0o711)) // #nosec G302 -- test parent the user must pass through
	return filepath.Join(parent, "script-helpers")
}

// TestInstallHelper_SharedWithUser proves that for a logged_in_user script the
// helper directories stay the steward's with mode 0755 (the user can enter and
// list them, PowerShell lists PSModulePath entries, but cannot replace an
// entry) and the files become the user's and read-only: cfgms_api 0500, the
// module files 0400. No other account can read them.
func TestInstallHelper_SharedWithUser(t *testing.T) {
	runAs := shareUser(t)
	req := require.New(t)
	requireAccess := func(path string, owner uint32, perm os.FileMode) {
		t.Helper()
		info, err := os.Lstat(path)
		req.NoError(err)
		assert.Zero(t, info.Mode()&os.ModeSymlink, "%s must not be a symlink", path)
		assert.Equal(t, perm, info.Mode().Perm(), "mode of %s", path)
		assert.Equal(t, owner, statUID(t, path), "owner of %s", path)
	}
	steward, user := uint32(os.Geteuid()), uint32(runAs.UID)

	base := reachableHelperBase(t)
	r, _ := newUnstartedTestRelay(t, uniqueExecID("exec-helper-shared"), runAs)
	t.Cleanup(r.Stop)
	env, err := r.InstallHelper(script.ShellBash, base, []string{"PATH=/usr/bin:/bin"})
	req.NoError(err)
	dir := firstListEntry(env["PATH"])
	requireAccess(base, steward, 0o711)
	requireAccess(dir, steward, 0o755)
	requireAccess(filepath.Join(dir, "cfgms_api"), user, 0o500)

	ps, _ := newUnstartedTestRelay(t, uniqueExecID("exec-helper-shared-ps"), runAs)
	t.Cleanup(ps.Stop)
	env, err = ps.InstallHelper(script.ShellPwsh, base, []string{"PSModulePath=/m"})
	req.NoError(err)
	dir = firstListEntry(env["PSModulePath"])
	requireAccess(dir, steward, 0o755)
	requireAccess(filepath.Join(dir, "CfgmsApi"), steward, 0o755)
	requireAccess(filepath.Join(dir, "CfgmsApi", "CfgmsApi.psm1"), user, 0o400)
	requireAccess(filepath.Join(dir, "CfgmsApi", "CfgmsApi.psd1"), user, 0o400)
}

// TestPOSIXHelper_CurlIgnoresCurlrc proves the helper's curl call starts with
// -q, so no ~/.curlrc of the script's user adds options to the request.
func TestPOSIXHelper_CurlIgnoresCurlrc(t *testing.T) {
	calls := 0
	for _, line := range strings.Split(posixHelper, "\n") {
		if !strings.Contains(line, "$(curl ") {
			continue
		}
		calls++
		assert.Contains(t, line, "$(curl -q --silent", "-q must be curl's first argument: %q", line)
	}
	assert.Equal(t, 1, calls, "the helper runs curl once")
}

// TestInstallHelper_UnreachableBaseRefused proves a helper for a logged_in_user
// script is refused before anything is written when the user cannot pass
// through to the base (here a 0700 parent owned by another account), so the run
// fails at relay start instead of inside the script.
func TestInstallHelper_UnreachableBaseRefused(t *testing.T) {
	parent := t.TempDir() // 0700, owned by the test user
	base := filepath.Join(parent, "script-helpers")
	stranger := &script.ExecutionUser{Name: "stranger", UID: 65533, GID: 65533}
	r, _ := newUnstartedTestRelay(t, uniqueExecID("exec-helper-unreachable"), nil)
	r.runAs = stranger
	t.Cleanup(r.Stop)
	env, err := r.InstallHelper(script.ShellBash, base, []string{"PATH=/bin"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot reach")
	assert.Nil(t, env)
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "no helper directory is created for a user that cannot reach it")
}
