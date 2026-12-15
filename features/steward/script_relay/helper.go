// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package scriptrelay

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// The relay helper reaches a script through its environment only: the steward
// never changes the script text, so a signed or constrained-language script runs
// exactly as it was approved. Per relay the steward writes the helper for the
// script's shell into a new private directory (newHelperDir: in a steward-owned
// 0711 base on Linux and macOS, in the admin-only script staging base on
// Windows) and points a search-path variable at it:
//
//   - bash, sh and zsh: an executable /bin/sh file cfgms_api, its directory first
//     on PATH;
//   - powershell and pwsh: the script module CfgmsApi (CfgmsApi.psm1 and the
//     manifest CfgmsApi.psd1), its directory first on PSModulePath, so command
//     auto-loading finds Invoke-CfgApi without an import line.
//
// cmd and python get no helper. The directory lives as long as the relay: Stop
// removes it. For a logged_in_user script on Linux and macOS the directories
// stay the steward's (0755) and the files become the user's, read-only (0500
// cfgms_api, 0400 module files); on Windows the directory, in the user
// staging base, grants the user's SID read and execute only.

// posixHelper is the cfgms_api command. It runs under /bin/sh in its own
// process, so it keeps to constructs dash accepts and reports through its exit
// code only: a separate process cannot set a variable in its caller.
const posixHelper = `#!/bin/sh
# cfgms_api: the cfgms API relay helper, written by the steward for one script run.
# Usage: cfgms_api METHOD PATH [extra curl args...]
# Prints the response body on stdout. Exits 0 when the HTTP status is below 400,
# 22 when it is 400 or above (the body is still printed), 2 when METHOD or PATH is
# missing, empty or contains a space, CR or LF, and with curl's own exit code when
# no HTTP answer arrived. curl runs with -q, so no ~/.curlrc is read. The relay
# socket is read from CFGMS_API_SOCKET. The extra
# curl arguments must not change curl's output: do not pass -w, -o, -i or -f.
if [ "$#" -lt 2 ]; then
  echo "usage: cfgms_api METHOD PATH [curl args...]" >&2
  exit 2
fi
_cfgms_method="$1"
_cfgms_path="$2"
shift 2
_cfgms_nl='
'
_cfgms_cr=$(printf '\r')
if [ -z "$_cfgms_method" ] || [ -z "$_cfgms_path" ]; then
  echo "cfgms_api: METHOD and PATH must not be empty" >&2
  exit 2
fi
case "$_cfgms_method$_cfgms_path" in
  *" "* | *"$_cfgms_nl"* | *"$_cfgms_cr"*)
    echo "cfgms_api: METHOD and PATH must not contain a space, CR or LF" >&2
    exit 2
    ;;
esac
_cfgms_rc=0
_cfgms_out=$(curl -q --silent --show-error --unix-socket "$CFGMS_API_SOCKET" \
  -X "$_cfgms_method" \
  -H "Content-Type: application/json" \
  -w '\n%{http_code}' \
  ${1+"$@"} \
  "http://localhost${_cfgms_path}") || _cfgms_rc=$?
if [ "$_cfgms_rc" -ne 0 ]; then
  exit "$_cfgms_rc"
fi
_cfgms_status="${_cfgms_out##*$_cfgms_nl}"
printf '%s' "${_cfgms_out%$_cfgms_nl*}"
if [ "$_cfgms_status" -ge 400 ]; then
  exit 22
fi
exit 0
`

// powerShellModule is the CfgmsApi script module that exports Invoke-CfgApi. It
// must parse and run on Windows PowerShell 5.1 (.NET Framework) and PowerShell
// 7, and contain only ASCII: 5.1 reads a BOM-less file in the ANSI code page,
// where ASCII reads the same as in UTF-8, so the file needs no BOM. It has no
// backtick (it lives in a Go raw string), so CR and LF are built from [char]
// values. It talks HTTP/1.1 over the named pipe (Windows) or unix socket (pwsh
// on Linux and macOS) itself, since Invoke-WebRequest supports neither on 5.1.
const powerShellModule = `# CfgmsApi: the cfgms API relay helper, written by the steward for one script run.
# Usage: Invoke-CfgApi -Method <string> -Path <string> [-Body <string>]
# Returns the response body for HTTP status < 400 and throws for >= 400.
# $global:CfgApiStatus holds the status of the last call. The relay socket or
# named pipe is read from $env:CFGMS_API_SOCKET.
$global:CfgApiStatus = 0

function Invoke-CfgApi {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$Body = ''
    )
    # A module function does not see the caller's preference variables; every
    # failure below must end the call instead of letting it run on.
    $ErrorActionPreference = 'Stop'
    $global:CfgApiStatus = 0
    if ($Method -match '[ \r\n]' -or $Path -match '[ \r\n]') {
        throw 'Invoke-CfgApi: Method and Path must not contain a space, CR or LF'
    }
    $socketPath = $env:CFGMS_API_SOCKET
    $pipePrefix = '\\.\pipe\'
    $crlf = [string][char]13 + [string][char]10
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $bodyBytes = $utf8.GetBytes($Body)
    $requestHead = $Method + ' ' + $Path + ' HTTP/1.1' + $crlf + 'Host: cfgms' + $crlf + 'Content-Type: application/json' + $crlf + 'Content-Length: ' + $bodyBytes.Length + $crlf + 'Connection: close' + $crlf + $crlf
    $headBytes = $utf8.GetBytes($requestHead)
    $stream = $null
    $socket = $null
    try {
        if ($socketPath.StartsWith($pipePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            $pipeName = $socketPath.Substring($pipePrefix.Length)
            $stream = New-Object System.IO.Pipes.NamedPipeClientStream('.', $pipeName, [System.IO.Pipes.PipeDirection]::InOut)
            $stream.Connect(10000)
        } else {
            $socket = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::Unix, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Unspecified)
            $socket.Connect((New-Object System.Net.Sockets.UnixDomainSocketEndPoint($socketPath)))
            $stream = New-Object System.Net.Sockets.NetworkStream($socket, $true)
        }
        $stream.Write($headBytes, 0, $headBytes.Length)
        if ($bodyBytes.Length -gt 0) {
            $stream.Write($bodyBytes, 0, $bodyBytes.Length)
        }
        $stream.Flush()
        $buffer = New-Object byte[] 8192
        $received = New-Object System.IO.MemoryStream
        while ($true) {
            $n = $stream.Read($buffer, 0, $buffer.Length)
            if ($n -le 0) {
                break
            }
            $received.Write($buffer, 0, $n)
        }
        $raw = $received.ToArray()
    } finally {
        if ($null -ne $stream) {
            $stream.Dispose()
        }
        if ($null -ne $socket) {
            $socket.Dispose()
        }
    }
    $headEnd = -1
    for ($i = 0; $i -le $raw.Length - 4; $i++) {
        if ($raw[$i] -eq 13 -and $raw[$i + 1] -eq 10 -and $raw[$i + 2] -eq 13 -and $raw[$i + 3] -eq 10) {
            $headEnd = $i
            break
        }
    }
    if ($headEnd -lt 0) {
        throw 'cfgms API relay returned a malformed HTTP response'
    }
    $responseHead = [System.Text.Encoding]::ASCII.GetString($raw, 0, $headEnd)
    $responseBody = $utf8.GetString($raw, $headEnd + 4, $raw.Length - $headEnd - 4)
    $lineEnd = $responseHead.IndexOf($crlf)
    if ($lineEnd -lt 0) {
        $statusLine = $responseHead
    } else {
        $statusLine = $responseHead.Substring(0, $lineEnd)
    }
    $statusParts = $statusLine -split ' '
    $code = 0
    if ($statusParts.Length -lt 2 -or -not [int]::TryParse($statusParts[1], [ref]$code)) {
        throw ('cfgms API relay returned a malformed status line: ' + $statusLine)
    }
    $global:CfgApiStatus = $code
    if ($code -ge 400) {
        throw ('cfgms API request failed with HTTP status ' + $code + ': ' + $responseBody)
    }
    return $responseBody
}

Export-ModuleMember -Function 'Invoke-CfgApi'
`

// powerShellManifest is the CfgmsApi module manifest. It names the exported
// function so command discovery finds Invoke-CfgApi without loading the module.
const powerShellManifest = `@{
    RootModule = 'CfgmsApi.psm1'
    ModuleVersion = '1.0'
    GUID = '5b0e1b8e-3c2a-4f6d-9a57-2f1c8d4e6a90'
    Description = 'cfgms API relay helper, written by the steward for one script run'
    FunctionsToExport = @('Invoke-CfgApi')
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
}
`

// powerShellModuleName is the module folder and file base name.
const powerShellModuleName = "CfgmsApi"

// defaultUnixPath is the search path a script gets after the helper directory
// when the steward inherited no PATH. The directory is never followed by an
// empty element, which a shell reads as the working directory.
const defaultUnixPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// helperKind is the helper a shell gets.
type helperKind int

const (
	noHelper helperKind = iota
	posixShellHelper
	powerShellHelper
)

func helperKindFor(shell script.ShellType) helperKind {
	switch shell {
	case script.ShellBash, script.ShellSh, script.ShellZsh:
		return posixShellHelper
	case script.ShellPowerShell, script.ShellPwsh:
		return powerShellHelper
	}
	return noHelper
}

// InstallHelper returns the environment entries a script run in shell needs to
// reach this relay: CFGMS_API_SOCKET, and for a shell with a helper the helper's
// search-path entry. For such a shell it writes the helper into a new private
// directory first (newHelperDir). On Linux and macOS that directory is created
// in base, a steward-owned 0711 directory (the platform default when base is
// empty); for a logged_in_user script (the relay's runAs) the directory is then
// shared with that user (script.ShareWithUser). On
// Windows base is not used: the directory is created in the admin-only script
// staging base, or for a logged_in_user script in the user staging base and
// then shared with that user's SID, read and execute only (newHelperDir). environ is
// the environment the script inherits (os.Environ() in the executor): the
// search-path entry is the helper directory followed by the inherited value,
// under the inherited spelling of the name on Windows, so it replaces the
// inherited entry when os/exec keeps the last of duplicate names.
//
// Stop removes the directory. A relay holds at most one helper directory, and
// InstallHelper refuses after Stop, so none outlives the relay.
func (r *Relay) InstallHelper(shell script.ShellType, base string, environ []string) (map[string]string, error) {
	r.helperMu.Lock()
	defer r.helperMu.Unlock()
	if r.helperClosed {
		return nil, errors.New("relay: install helper: relay is stopped")
	}
	env := map[string]string{"CFGMS_API_SOCKET": r.socketPath}
	kind := helperKindFor(shell)
	if kind == noHelper {
		return env, nil
	}
	if r.removeHelper != nil {
		return nil, errors.New("relay: install helper: helper already installed")
	}
	dir, remove, err := newHelperDir(base, "cfgms-api-"+execIDLabel(r.executionID)+"-*", r.runAs, func(dir string) error {
		return writeHelperFiles(dir, kind)
	})
	if err != nil {
		return nil, fmt.Errorf("relay: install helper: %w", err)
	}
	r.removeHelper = remove
	for k, v := range helperEnv(shell, dir, environ, runtime.GOOS == "windows") {
		env[k] = v
	}
	return env, nil
}

// removeHelperDir removes the helper directory, if any, and refuses any later
// InstallHelper. Stop calls it.
func (r *Relay) removeHelperDir() {
	r.helperMu.Lock()
	r.helperClosed = true
	remove := r.removeHelper
	r.removeHelper = nil
	r.helperMu.Unlock()
	if remove != nil {
		remove()
	}
}

// writeHelperFiles writes the helper of kind into dir.
func writeHelperFiles(dir string, kind helperKind) error {
	switch kind {
	case posixShellHelper:
		// The helper is run by PATH lookup, so it must be executable; 0700
		// keeps it to the steward process user.
		return writeHelperFile(filepath.Join(dir, "cfgms_api"), posixHelper, 0o700)
	case powerShellHelper:
		moduleDir := filepath.Join(dir, powerShellModuleName)
		if err := os.Mkdir(moduleDir, 0o700); err != nil {
			return fmt.Errorf("create helper module directory: %w", err)
		}
		if err := writeHelperFile(filepath.Join(moduleDir, powerShellModuleName+".psm1"), powerShellModule, 0o600); err != nil {
			return err
		}
		return writeHelperFile(filepath.Join(moduleDir, powerShellModuleName+".psd1"), powerShellManifest, 0o600)
	}
	return nil
}

// writeHelperFile creates path exclusively with mode perm (set again after
// creation, so the umask cannot take the owner's bits) and writes content.
func writeHelperFile(path, content string, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) // #nosec G302 G304 -- a new file in the steward's private helper directory; perm is 0700 or 0600
	if err != nil {
		return fmt.Errorf("create helper file: %w", err)
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod helper file: %w", err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return fmt.Errorf("write helper file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close helper file: %w", err)
	}
	return nil
}

// helperEnv returns the search-path entry that puts dir first for the helper
// of shell: PATH for the POSIX helper, PSModulePath for the PowerShell module,
// nothing for a shell without a helper. windows selects the list separator and
// case-insensitive name matching.
func helperEnv(shell script.ShellType, dir string, environ []string, windows bool) map[string]string {
	out := map[string]string{}
	switch helperKindFor(shell) {
	case posixShellHelper:
		fallback := defaultUnixPath
		if windows {
			fallback = ""
		}
		k, v := prependToList(environ, "PATH", dir, fallback, windows)
		out[k] = v
	case powerShellHelper:
		k, v := prependToList(environ, "PSModulePath", dir, "", windows)
		out[k] = v
	}
	return out
}

// prependToList returns the key and value of the list variable name with dir
// as its first element. The inherited value is the last entry of environ that
// names name (os/exec keeps the last of duplicate names); on Windows names
// match in any case and the inherited spelling (Path, not PATH) is kept. An
// empty or missing inherited value is replaced by fallback, and when that is
// empty too the value is dir alone.
func prependToList(environ []string, name, dir, fallback string, windows bool) (string, string) {
	key, value := name, ""
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			// Windows keeps per-drive directories as "=C:=C:\..."; they name no variable.
			continue
		}
		if k == name || (windows && strings.EqualFold(k, name)) {
			key, value = k, v
		}
	}
	if value == "" {
		value = fallback
	}
	if value == "" {
		return key, dir
	}
	sep := ":"
	if windows {
		sep = ";"
	}
	return key, dir + sep + value
}
