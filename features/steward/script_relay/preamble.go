// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package scriptrelay implements per-execution API relay for library scripts
// with non-empty RequiredAPIScope. The relay opens a unix socket (Linux/macOS)
// or named pipe (Windows) and proxies the script's REST calls over the steward's
// existing mTLS connection to the controller.
package scriptrelay

import "strings"

// bashHelper is the cfgms_api function for bash, zsh and POSIX sh. It keeps to
// constructs dash accepts and avoids the names zsh reserves (path, status).
const bashHelper = `CFGMS_API_STATUS=0
# Usage: cfgms_api METHOD PATH [extra curl args...]
# Prints the response body on stdout. Returns 0 when the HTTP status is below 400,
# 22 when it is 400 or above (the body is still printed), 2 when METHOD or PATH is
# empty or contains a space, CR or LF, and curl's own exit code when no HTTP
# answer arrived. CFGMS_API_STATUS holds the HTTP status of the last call, or 0
# when no HTTP answer arrived; it is not visible to the caller when the function
# runs inside $(...), so use the return code there. The extra curl arguments must
# not change curl's output: do not pass -w, -o, -i or -f.
cfgms_api() {
  local _cfgms_method _cfgms_path _cfgms_out _cfgms_rc _cfgms_nl _cfgms_cr
  CFGMS_API_STATUS=0
  if [ "$#" -lt 2 ]; then
    echo "usage: cfgms_api METHOD PATH [curl args...]" >&2
    return 2
  fi
  _cfgms_method="$1"
  _cfgms_path="$2"
  shift 2
  _cfgms_nl='
'
  _cfgms_cr=$(printf '\r')
  if [ -z "$_cfgms_method" ] || [ -z "$_cfgms_path" ]; then
    echo "cfgms_api: METHOD and PATH must not be empty" >&2
    return 2
  fi
  case "$_cfgms_method$_cfgms_path" in
    *" "* | *"$_cfgms_nl"* | *"$_cfgms_cr"*)
      echo "cfgms_api: METHOD and PATH must not contain a space, CR or LF" >&2
      return 2
      ;;
  esac
  _cfgms_rc=0
  _cfgms_out=$(curl --silent --show-error --unix-socket "$CFGMS_API_SOCKET" \
    -X "$_cfgms_method" \
    -H "Content-Type: application/json" \
    -w '\n%{http_code}' \
    ${1+"$@"} \
    "http://localhost${_cfgms_path}") || _cfgms_rc=$?
  if [ "$_cfgms_rc" -ne 0 ]; then
    return "$_cfgms_rc"
  fi
  CFGMS_API_STATUS="${_cfgms_out##*$_cfgms_nl}"
  printf '%s' "${_cfgms_out%$_cfgms_nl*}"
  if [ "$CFGMS_API_STATUS" -ge 400 ]; then
    return 22
  fi
  return 0
}

`

// powerShellHelper is the Invoke-CfgApi function. It must parse and run on
// Windows PowerShell 5.1 (.NET Framework) and PowerShell 7, contain only ASCII
// (5.1 reads a BOM-less script as the ANSI code page) and no backtick (it lives
// in a Go raw string), so CR and LF are built from [char] values.
const powerShellHelper = `$global:CfgApiStatus = 0

# Usage: Invoke-CfgApi -Method <string> -Path <string> [-Body <string>]
# Returns the response body for HTTP status < 400 and throws for >= 400.
# $global:CfgApiStatus holds the status of the last call.
function Invoke-CfgApi {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$Body = ''
    )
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

`

// InjectBashPreamble prepends the cfgms_api shell function to content, with
// CFGMS_API_SOCKET set to socketPath. The function relays HTTP calls with
// curl --unix-socket. Usage: cfgms_api GET /api/v1/runs
func InjectBashPreamble(content, socketPath string) string {
	return "# cfgms relay helper, injected by the steward\n" +
		"CFGMS_API_SOCKET=" + shellSingleQuote(socketPath) + "\n" +
		bashHelper + content
}

// InjectPowerShellPreamble prepends the Invoke-CfgApi function to content, with
// $env:CFGMS_API_SOCKET set to socketPath. The function talks HTTP/1.1 over the
// named pipe (Windows) or unix socket (pwsh on Linux/macOS) itself, since
// Invoke-WebRequest supports neither on Windows PowerShell 5.1.
func InjectPowerShellPreamble(content, socketPath string) string {
	return "# cfgms relay helper, injected by the steward\n" +
		"$env:CFGMS_API_SOCKET = " + powerShellSingleQuote(socketPath) + "\n" +
		powerShellHelper + content
}

// shellSingleQuote returns s as a POSIX shell single-quoted literal.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// powerShellSingleQuote returns s as a PowerShell single-quoted literal. PowerShell
// also ends a single-quoted string at the typographic single quotes, so each of
// those is doubled as well.
func powerShellSingleQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, c := range s {
		switch c {
		case '\'', '\u2018', '\u2019', '\u201A', '\u201B':
			b.WriteRune(c)
		}
		b.WriteRune(c)
	}
	b.WriteByte('\'')
	return b.String()
}
