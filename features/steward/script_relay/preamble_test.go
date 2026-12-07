// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package scriptrelay

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// awkwardSocketPaths are socket paths a naive quoting would break: a single
// quote, a space, a dollar sign and backslashes.
var awkwardSocketPaths = []string{
	"/tmp/cfgms-exec123/api.sock",
	"/tmp/it's here/api.sock",
	"/tmp/path with spaces/api.sock",
	"/tmp/$HOME/$(id)/api.sock",
	`C:\Temp\back\slash\api.sock`,
	`\\.\pipe\cfgms-exec456-0123456789abcdef`,
}

func TestInjectBashPreamble(t *testing.T) {
	socketPath := "/tmp/cfgms-exec123/api.sock"
	script := `echo "hello world"`

	result := InjectBashPreamble(script, socketPath)

	assert.Contains(t, result, "CFGMS_API_SOCKET='/tmp/cfgms-exec123/api.sock'\n")
	assert.Contains(t, result, "cfgms_api()")
	assert.Contains(t, result, "--unix-socket")
	assert.True(t, strings.HasSuffix(result, script), "original content must follow the helper")
	for _, banned := range []string{"eval", "bash -c", "mktemp", "local path", "local status"} {
		assert.NotContains(t, result, banned)
	}
}

func TestInjectBashPreamble_EmptyScript(t *testing.T) {
	result := InjectBashPreamble("", "/tmp/cfgms-x/api.sock")
	assert.Contains(t, result, "cfgms_api()")
}

// TestInjectBashPreamble_SocketPathIsLiteral runs the preamble in sh (and bash,
// when present) and proves CFGMS_API_SOCKET holds the path byte for byte.
func TestInjectBashPreamble_SocketPathIsLiteral(t *testing.T) {
	for _, p := range awkwardSocketPaths {
		assert.Contains(t, InjectBashPreamble("", p), "CFGMS_API_SOCKET="+shellSingleQuote(p)+"\n")
	}
	assert.Equal(t, `'/tmp/it'\''s here/api.sock'`, shellSingleQuote("/tmp/it's here/api.sock"))

	shells := []string{"/bin/sh", "/bin/bash", "/bin/zsh"}
	ran := 0
	for _, sh := range shells {
		if _, err := os.Stat(sh); err != nil {
			continue
		}
		ran++
		for _, p := range awkwardSocketPaths {
			script := filepath.Join(t.TempDir(), "probe.sh")
			body := InjectBashPreamble(`printf '%s' "$CFGMS_API_SOCKET"`+"\n", p)
			require.NoError(t, os.WriteFile(script, []byte(body), 0600))
			out, err := exec.Command(sh, script).CombinedOutput() // #nosec G204 -- fixed shell path, test-owned script file
			require.NoError(t, err, "%s: %s", sh, out)
			assert.Equal(t, p, string(out), "%s must see the socket path as a literal", sh)
		}
	}
	if ran == 0 {
		t.Skip("no POSIX shell at /bin/sh, /bin/bash or /bin/zsh on this platform")
	}
}

func TestInjectPowerShellPreamble(t *testing.T) {
	socketPath := `\\.\pipe\cfgms-exec456-0123456789abcdef`
	script := `Write-Host "hello"`

	result := InjectPowerShellPreamble(script, socketPath)

	// The pipe path is a single-quoted literal: backslashes are not doubled.
	assert.Contains(t, result, `$env:CFGMS_API_SOCKET = '\\.\pipe\cfgms-exec456-0123456789abcdef'`+"\n")
	assert.Contains(t, result, "function Invoke-CfgApi {")
	assert.Contains(t, result, "System.IO.Pipes.NamedPipeClientStream")
	assert.Contains(t, result, "UnixDomainSocketEndPoint")
	assert.Contains(t, result, "System.IO.MemoryStream")
	assert.True(t, strings.HasSuffix(result, script), "original content must follow the helper")
}

// TestPowerShellHelper_Windows51Safe pins the constructs Windows PowerShell 5.1
// cannot parse or would misread, since 5.1 cannot run in Linux CI.
func TestPowerShellHelper_Windows51Safe(t *testing.T) {
	for i, c := range powerShellHelper {
		require.Less(t, c, rune(0x80), "helper must be ASCII (5.1 reads BOM-less scripts as ANSI); non-ASCII at byte %d", i)
	}
	for _, banned := range []string{
		"`", "::new(", "??", "&&", "||", "-AsByteStream", "Invoke-Expression", "iex ",
		"-Command", "-EncodedCommand", " ? ",
	} {
		assert.NotContains(t, powerShellHelper, banned)
	}
	assert.Equal(t, strings.Count(powerShellHelper, "{"), strings.Count(powerShellHelper, "}"))
	assert.Equal(t, strings.Count(powerShellHelper, "("), strings.Count(powerShellHelper, ")"))
}

func TestBashHelper_ASCII(t *testing.T) {
	for i, c := range bashHelper {
		require.Less(t, c, rune(0x80), "helper must be ASCII; non-ASCII at byte %d", i)
	}
}

func TestPowerShellSingleQuote(t *testing.T) {
	assert.Equal(t, `'C:\a b\$x'`, powerShellSingleQuote(`C:\a b\$x`))
	assert.Equal(t, `'it''s'`, powerShellSingleQuote("it's"))
	assert.Equal(t, "'a\u2019\u2019b'", powerShellSingleQuote("a\u2019b"))
	for _, p := range awkwardSocketPaths {
		assert.Contains(t, InjectPowerShellPreamble("", p), "$env:CFGMS_API_SOCKET = "+powerShellSingleQuote(p)+"\n")
	}
}

// TestInjectPowerShellPreamble_ParsesAndQuotes parses the helper with pwsh and
// proves $env:CFGMS_API_SOCKET holds each awkward path byte for byte.
func TestInjectPowerShellPreamble_ParsesAndQuotes(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh is not installed; the PowerShell helper is parsed and run on Windows by the script-relay wire test")
	}
	for _, p := range awkwardSocketPaths {
		script := filepath.Join(t.TempDir(), "probe.ps1")
		body := InjectPowerShellPreamble("[Console]::Out.Write($env:CFGMS_API_SOCKET)\n", p)
		require.NoError(t, os.WriteFile(script, []byte(body), 0600))
		out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", script).CombinedOutput() // #nosec G204 -- pwsh from PATH, test-owned script file
		require.NoError(t, err, "pwsh: %s", out)
		assert.Equal(t, p, string(out))
	}
}
