// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package scriptrelay

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

var helperTestCounter int64

// newHelperTestRelay opens a real relay for the helper tests and stops it when
// the test ends. It works on every platform (the unix-only newTestRelay does not).
func newHelperTestRelay(t *testing.T) *Relay {
	t.Helper()
	id := fmt.Sprintf("exec-helper-%d-%d", os.Getpid(), atomic.AddInt64(&helperTestCounter, 1))
	r, err := NewRelay(id, "steward-1", os.Getuid(), func(context.Context, *cpTypes.Event) {}, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(r.Stop)
	return r
}

// firstListEntry returns the first element of a PATH-style list.
func firstListEntry(v string) string {
	first, _, _ := strings.Cut(v, string(os.PathListSeparator))
	return first
}

// envKey returns the key in env that names name: exact off Windows, any case on
// Windows, where the inherited spelling is kept.
func envKey(t *testing.T, env map[string]string, name string) string {
	t.Helper()
	for k := range env {
		if k == name || (runtime.GOOS == "windows" && strings.EqualFold(k, name)) {
			return k
		}
	}
	t.Fatalf("no %s entry in %v", name, env)
	return ""
}

// TestInstallHelper_POSIXShells proves bash, sh and zsh get an executable
// cfgms_api file in a new helper directory that is put first on PATH, that the
// script text is not involved, and that Stop removes the directory.
func TestInstallHelper_POSIXShells(t *testing.T) {
	for _, shell := range []script.ShellType{script.ShellBash, script.ShellSh, script.ShellZsh} {
		t.Run(string(shell), func(t *testing.T) {
			r := newHelperTestRelay(t)
			inherited := strings.Join([]string{"/usr/local/bin", "/usr/bin", "/bin"}, string(os.PathListSeparator))
			env, err := r.InstallHelper(shell, t.TempDir(), []string{"HOME=/home/x", "PATH=" + inherited})
			require.NoError(t, err)

			require.Equal(t, r.SocketPath(), env["CFGMS_API_SOCKET"])
			pathKey := envKey(t, env, "PATH")
			dir := firstListEntry(env[pathKey])
			require.NotEmpty(t, dir)
			assert.Equal(t, dir+string(os.PathListSeparator)+inherited, env[pathKey], "the helper directory goes first, the inherited PATH follows unchanged")
			assert.NotContains(t, env, "PSModulePath")
			assert.Len(t, env, 2)

			body, err := os.ReadFile(filepath.Join(dir, "cfgms_api")) // #nosec G304 -- test reads the helper the relay wrote
			require.NoError(t, err)
			assert.Equal(t, posixHelper, string(body))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, entries, 1, "the helper directory holds only cfgms_api")

			r.Stop()
			_, err = os.Lstat(dir)
			assert.True(t, os.IsNotExist(err), "Stop must remove the helper directory %q", dir)
		})
	}
}

// TestInstallHelper_PowerShell proves powershell and pwsh get the CfgmsApi
// module (script module plus manifest) in a new helper directory that is put
// first on PSModulePath, and that Stop removes the directory.
func TestInstallHelper_PowerShell(t *testing.T) {
	for _, shell := range []script.ShellType{script.ShellPowerShell, script.ShellPwsh} {
		t.Run(string(shell), func(t *testing.T) {
			r := newHelperTestRelay(t)
			inherited := strings.Join([]string{filepath.Join("a", "Modules"), filepath.Join("b", "Modules")}, string(os.PathListSeparator))
			env, err := r.InstallHelper(shell, t.TempDir(), []string{"PSModulePath=" + inherited})
			require.NoError(t, err)

			require.Equal(t, r.SocketPath(), env["CFGMS_API_SOCKET"])
			key := envKey(t, env, "PSModulePath")
			dir := firstListEntry(env[key])
			require.NotEmpty(t, dir)
			assert.Equal(t, dir+string(os.PathListSeparator)+inherited, env[key])
			assert.Len(t, env, 2, "PATH is not changed for PowerShell")

			psm1, err := os.ReadFile(filepath.Join(dir, "CfgmsApi", "CfgmsApi.psm1")) // #nosec G304 -- test reads the helper the relay wrote
			require.NoError(t, err)
			assert.Equal(t, powerShellModule, string(psm1))
			psd1, err := os.ReadFile(filepath.Join(dir, "CfgmsApi", "CfgmsApi.psd1")) // #nosec G304 -- test reads the helper the relay wrote
			require.NoError(t, err)
			assert.Equal(t, powerShellManifest, string(psd1))

			r.Stop()
			_, err = os.Lstat(dir)
			assert.True(t, os.IsNotExist(err), "Stop must remove the helper directory %q", dir)
		})
	}
}

// TestInstallHelper_ShellsWithoutHelper proves cmd and python get the socket
// and nothing else, as before.
func TestInstallHelper_ShellsWithoutHelper(t *testing.T) {
	for _, shell := range []script.ShellType{script.ShellCmd, script.ShellPython, script.ShellPython3} {
		t.Run(string(shell), func(t *testing.T) {
			r := newHelperTestRelay(t)
			env, err := r.InstallHelper(shell, t.TempDir(), []string{"PATH=/usr/bin", "PSModulePath=/m"})
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"CFGMS_API_SOCKET": r.SocketPath()}, env)
		})
	}
}

// TestInstallHelper_OncePerRelayAndNotAfterStop proves a relay holds at most one
// helper directory and refuses one after Stop, so nothing outlives the relay.
func TestInstallHelper_OncePerRelayAndNotAfterStop(t *testing.T) {
	r := newHelperTestRelay(t)
	_, err := r.InstallHelper(script.ShellPowerShell, t.TempDir(), nil)
	require.NoError(t, err)
	_, err = r.InstallHelper(script.ShellPowerShell, t.TempDir(), nil)
	require.Error(t, err, "a second helper directory would outlive the first")

	stopped := newHelperTestRelay(t)
	stopped.Stop()
	_, err = stopped.InstallHelper(script.ShellBash, t.TempDir(), []string{"PATH=/bin"})
	require.Error(t, err, "a helper installed after Stop would never be removed")
}

// TestHelperEnv covers the list-variable rules on both platforms: the helper
// directory goes first, the last inherited value follows, an empty or missing
// PATH falls back to the standard system list (never an empty element, which
// a shell reads as the working directory), and on Windows the inherited
// spelling of the name (Path) is matched in any case and kept.
func TestHelperEnv(t *testing.T) {
	tests := []struct {
		name    string
		shell   script.ShellType
		environ []string
		windows bool
		want    map[string]string
	}{
		{"unix PATH", script.ShellBash, []string{"PATH=/usr/bin:/bin"}, false,
			map[string]string{"PATH": "/h:/usr/bin:/bin"}},
		{"unix PATH missing", script.ShellSh, []string{"HOME=/root"}, false,
			map[string]string{"PATH": "/h:" + defaultUnixPath}},
		{"unix PATH empty", script.ShellZsh, []string{"PATH="}, false,
			map[string]string{"PATH": "/h:" + defaultUnixPath}},
		{"unix last PATH wins", script.ShellBash, []string{"PATH=/old", "PATH=/new"}, false,
			map[string]string{"PATH": "/h:/new"}},
		{"unix names are case-sensitive", script.ShellBash, []string{"Path=/wrong", "PATH=/bin"}, false,
			map[string]string{"PATH": "/h:/bin"}},
		{"unix PSModulePath", script.ShellPwsh, []string{"PSModulePath=/opt/microsoft/powershell/7/Modules"}, false,
			map[string]string{"PSModulePath": "/h:/opt/microsoft/powershell/7/Modules"}},
		{"unix PSModulePath missing", script.ShellPwsh, nil, false,
			map[string]string{"PSModulePath": "/h"}},
		{"windows Path spelling kept", script.ShellBash, []string{`Path=C:\Windows\system32;C:\Windows`}, true,
			map[string]string{"Path": `/h;C:\Windows\system32;C:\Windows`}},
		{"windows PSModulePath any case", script.ShellPowerShell, []string{`PSMODULEPATH=C:\Program Files\WindowsPowerShell\Modules`}, true,
			map[string]string{"PSMODULEPATH": `/h;C:\Program Files\WindowsPowerShell\Modules`}},
		{"windows PSModulePath", script.ShellPwsh, []string{`PSModulePath=C:\a;C:\b`, "=C:=C:\\"}, true,
			map[string]string{"PSModulePath": `/h;C:\a;C:\b`}},
		{"windows PSModulePath missing", script.ShellPowerShell, []string{"=C:=C:\\"}, true,
			map[string]string{"PSModulePath": "/h"}},
		{"no helper for cmd", script.ShellCmd, []string{"Path=C:\\Windows"}, true, map[string]string{}},
		{"no helper for python", script.ShellPython3, []string{"PATH=/bin"}, false, map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, helperEnv(tt.shell, "/h", tt.environ, tt.windows))
		})
	}
}

// TestHelperEnv_WindowsOverrideWinsInTheChild proves the entry helperEnv
// returns replaces the inherited one once os/exec builds the child's
// environment the way the executor does (inherited entries, then
// cfg.Environment). On Windows the names are matched in any case.
func TestHelperEnv_WindowsOverrideWinsInTheChild(t *testing.T) {
	environ := os.Environ()
	add := helperEnv(script.ShellBash, "helperdir", environ, runtime.GOOS == "windows")
	if runtime.GOOS == "windows" {
		add = helperEnv(script.ShellPowerShell, "helperdir", environ, true)
	}
	var key, want string
	for k, v := range add {
		key, want = k, v
	}
	require.NotEmpty(t, key)

	cmd := exec.Command(os.Args[0], "-test.run=^$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), key+"="+want)
	var got []string
	for _, kv := range cmd.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if ok && (k == key || (runtime.GOOS == "windows" && strings.EqualFold(k, key))) {
			got = append(got, v)
		}
	}
	assert.Equal(t, []string{want}, got, "exactly one %s reaches the child and it is the helper's", key)
}

// TestHelperTexts_ASCIIAndNoBOM pins that every helper file is ASCII with no
// byte order mark: Windows PowerShell 5.1 reads a BOM-less file in the ANSI
// code page, where ASCII reads the same as in UTF-8, so no BOM is needed.
func TestHelperTexts_ASCIIAndNoBOM(t *testing.T) {
	for name, text := range map[string]string{
		"cfgms_api": posixHelper, "CfgmsApi.psm1": powerShellModule, "CfgmsApi.psd1": powerShellManifest,
	} {
		for i, c := range text {
			require.Less(t, c, rune(0x80), "%s must be ASCII; non-ASCII at byte %d", name, i)
		}
		assert.False(t, strings.HasPrefix(text, "\uFEFF"), name)
	}
}

// TestPOSIXHelper_Shape pins the constructs the helper relies on: a /bin/sh
// script that dash accepts, with no code composition and no status variable
// (a separate process cannot set one in its caller).
func TestPOSIXHelper_Shape(t *testing.T) {
	assert.True(t, strings.HasPrefix(posixHelper, "#!/bin/sh\n"), "cfgms_api runs under /bin/sh")
	assert.Contains(t, posixHelper, "--unix-socket \"$CFGMS_API_SOCKET\"")
	for _, banned := range []string{"eval", "bash -c", "sh -c", "mktemp", "local ", "CFGMS_API_STATUS", "return "} {
		assert.NotContains(t, posixHelper, banned)
	}
}

// TestPowerShellModule_Windows51Safe pins the constructs Windows PowerShell 5.1
// cannot parse or would misread, since 5.1 cannot run in Linux CI, and that the
// module exports Invoke-CfgApi so command auto-loading finds it.
func TestPowerShellModule_Windows51Safe(t *testing.T) {
	for _, banned := range []string{
		"`", "::new(", "??", "&&", "||", "-AsByteStream", "Invoke-Expression", "iex ",
		"-Command", "-EncodedCommand", " ? ",
	} {
		assert.NotContains(t, powerShellModule, banned)
		assert.NotContains(t, powerShellManifest, banned)
	}
	for _, text := range []string{powerShellModule, powerShellManifest} {
		assert.Equal(t, strings.Count(text, "{"), strings.Count(text, "}"))
		assert.Equal(t, strings.Count(text, "("), strings.Count(text, ")"))
	}
	assert.Contains(t, powerShellModule, "function Invoke-CfgApi {")
	assert.Contains(t, powerShellModule, "$global:CfgApiStatus = $code")
	assert.Contains(t, powerShellModule, "System.IO.Pipes.NamedPipeClientStream")
	assert.Contains(t, powerShellModule, "UnixDomainSocketEndPoint")
	assert.True(t, strings.HasSuffix(powerShellModule, "Export-ModuleMember -Function 'Invoke-CfgApi'\n"))
	assert.Contains(t, powerShellManifest, "RootModule = 'CfgmsApi.psm1'")
	assert.Contains(t, powerShellManifest, "FunctionsToExport = @('Invoke-CfgApi')")
	assert.Contains(t, powerShellManifest, "ModuleVersion = ")
}

// TestPowerShellModule_AutoLoadsUnderPwsh proves, where pwsh is installed, that
// a script calling Invoke-CfgApi with no import line finds it through the
// PSModulePath entry the relay sets. Windows PowerShell 5.1 is proven by the
// Windows script-relay wire test.
func TestPowerShellModule_AutoLoadsUnderPwsh(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh is not installed; Windows PowerShell 5.1 is proven by the Windows script-relay wire test")
	}
	r := newHelperTestRelay(t)
	env, err := r.InstallHelper(script.ShellPwsh, t.TempDir(), os.Environ())
	require.NoError(t, err)
	probe := filepath.Join(t.TempDir(), "probe.ps1")
	require.NoError(t, os.WriteFile(probe, []byte("[Console]::Out.Write((Get-Command Invoke-CfgApi).ModuleName + '|' + $env:CFGMS_API_SOCKET)\n"), 0o600))
	cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", probe) // #nosec G204 -- pwsh from PATH, test-owned script file
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "CfgmsApi|"+r.SocketPath(), string(out))
}
