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
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/security"
)

var (
	modKernel32                      = windows.NewLazySystemDLL("kernel32.dll")
	modWtsapi32                      = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSGetActiveConsoleSessionId = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQueryUserToken            = modWtsapi32.NewProc("WTSQueryUserToken")
	procWTSQuerySessionInformationW  = modWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory                = modWtsapi32.NewProc("WTSFreeMemory")
)

// WTS_INFO_CLASS value for retrieving the session username.
const wtsUserName = 5

// activeConsoleSessionNone is the sentinel value returned by WTSGetActiveConsoleSessionId
// when no interactive session is present (0xFFFFFFFF).
const activeConsoleSessionNone = ^uint32(0)

// windowsGetSessionID is a test hook; override in tests to inject session ID errors
// without calling the real WTS API.
var windowsGetSessionID = getActiveConsoleSessionID

// detectLoggedInUser detects the currently logged-in console user on Windows using the
// WTS API. Returns ErrNoUserLoggedIn when no interactive session is present so the caller
// can queue the execution for retry rather than treating it as a permanent failure.
func detectLoggedInUser() (string, error) {
	sessionID, err := windowsGetSessionID()
	if err != nil {
		return "", err
	}
	return querySessionUsername(sessionID)
}

// parseActiveSessionID converts the raw WTSGetActiveConsoleSessionId return value into
// a session ID, returning ErrNoUserLoggedIn for the sentinel value 0xFFFFFFFF.
// This is a pure function exposed for unit testing.
func parseActiveSessionID(r1 uintptr) (uint32, error) {
	sessionID := uint32(r1)
	if sessionID == activeConsoleSessionNone {
		return 0, ErrNoUserLoggedIn
	}
	return sessionID, nil
}

// getActiveConsoleSessionID returns the active console session ID via
// WTSGetActiveConsoleSessionId. Returns ErrNoUserLoggedIn when the sentinel
// value 0xFFFFFFFF is returned (no active session).
func getActiveConsoleSessionID() (uint32, error) {
	r1, _, _ := procWTSGetActiveConsoleSessionId.Call()
	return parseActiveSessionID(r1)
}

// querySessionUsername retrieves the username for a WTS session ID using
// WTSQuerySessionInformationW with WTSUserName (class 5).
func querySessionUsername(sessionID uint32) (string, error) {
	var pBuffer uintptr
	var bytesReturned uint32

	// WTS_CURRENT_SERVER_HANDLE = 0 (local server)
	r1, _, wErr := procWTSQuerySessionInformationW.Call(
		0,
		uintptr(sessionID),
		uintptr(wtsUserName),
		uintptr(unsafe.Pointer(&pBuffer)),       //nolint:gosec // unsafe required for WTS API
		uintptr(unsafe.Pointer(&bytesReturned)), //nolint:gosec // unsafe required for WTS API
	)
	if r1 == 0 {
		return "", fmt.Errorf("WTSQuerySessionInformation failed: %w", wErr)
	}
	if pBuffer != 0 {
		defer procWTSFreeMemory.Call(pBuffer) //nolint:errcheck // WTSFreeMemory has no useful return
	}

	if pBuffer == 0 || bytesReturned < 2 {
		return "", ErrNoUserLoggedIn
	}

	// bytesReturned includes the UTF-16 null terminator; charCount includes it.
	charCount := int(bytesReturned / 2)
	//nolint:govet,gosec // uintptr→unsafe.Pointer converts a Windows API–assigned buffer; pBuffer is a WTS-allocated raw pointer, not a Go heap object, so the GC cannot move it
	utf16 := (*[1 << 14]uint16)(unsafe.Pointer(pBuffer))[:charCount:charCount]
	username := windows.UTF16ToString(utf16)

	if username == "" {
		return "", ErrNoUserLoggedIn
	}

	return username, nil
}

// applyExecutionContext returns a (potentially modified) command configured to run
// under the execution context specified in config, the actual OS user the script will
// run as (empty for system context), a cleanup function to call after cmd.Start() to
// release the WTS user token handle, and any error. The session is read here,
// together with its token; when the caller resolved the account beforehand
// (runAs, from ScriptConfig.RunAs) the token's user must be that account, so the
// relay and the script never name different users.
//
// For logged_in_user context on Windows, the active console session token is obtained
// via WTSQueryUserToken and attached to cmd.SysProcAttr.Token. This causes Go's runtime
// to call CreateProcessAsUser internally when cmd.Start() is invoked. The cleanup
// function closes the token handle and must be called after cmd.Start() returns.
//
// Requires SE_TCB_NAME privilege (held by the SYSTEM account). Returns ErrNoUserLoggedIn
// when no interactive session exists; the caller should queue for retry.
func applyExecutionContext(_ context.Context, config *ScriptConfig, cmd *exec.Cmd, runAs *ExecutionUser) (*exec.Cmd, string, func(), error) {
	noCleanup := func() {}

	if config.ExecutionContext != ExecutionContextLoggedInUser {
		return cmd, "", noCleanup, nil
	}

	sessionID, err := windowsGetSessionID()
	if err != nil {
		return nil, "", noCleanup, err
	}

	username, err := querySessionUsername(sessionID)
	if err != nil {
		return nil, "", noCleanup, err
	}

	hToken, err := querySessionUserToken(sessionID)
	if err != nil {
		return nil, "", noCleanup, err
	}

	if runAs != nil {
		tu, err := hToken.GetTokenUser()
		if err != nil {
			_ = hToken.Close()
			return nil, "", noCleanup, fmt.Errorf("read the session user's SID: %w", err)
		}
		if tu.User.Sid.String() != runAs.SID {
			_ = hToken.Close()
			return nil, "", noCleanup, fmt.Errorf("the session user changed since the run was prepared")
		}
	}

	cleanup := func() {
		_ = hToken.Close() // best-effort; process already started
	}

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	// syscall.Token and windows.Token are both uintptr-based handle types; the cast is safe.
	cmd.SysProcAttr.Token = syscall.Token(hToken) //nolint:gosec // intentional token assignment

	return cmd, username, cleanup, nil
}

// querySessionUserToken returns the primary user token of the WTS session; the
// caller closes it. Requires SE_TCB_NAME privilege (held by the SYSTEM account).
func querySessionUserToken(sessionID uint32) (windows.Token, error) {
	var hToken windows.Token
	//nolint:gosec // unsafe.Pointer is required for the WTS API output parameter
	r1, _, wErr := procWTSQueryUserToken.Call(
		uintptr(sessionID),
		uintptr(unsafe.Pointer(&hToken)), //nolint:gosec // WTS API output parameter
	)
	if r1 == 0 {
		return 0, fmt.Errorf("WTSQueryUserToken failed (requires SE_TCB_NAME privilege): %w", wErr)
	}
	return hToken, nil
}

// ResolveExecutionUser returns the account a script runs as under execCtx: nil
// for ExecutionContextSystem, and for ExecutionContextLoggedInUser the user of
// the active console session with its SID, read from the session's token
// (SE_TCB_NAME privilege, held by SYSTEM). ErrNoUserLoggedIn is returned when no
// interactive session exists. The relay grants this SID access to its named
// pipe.
func ResolveExecutionUser(execCtx ExecutionContext) (*ExecutionUser, error) {
	if execCtx != ExecutionContextLoggedInUser {
		return nil, nil
	}
	sessionID, err := windowsGetSessionID()
	if err != nil {
		return nil, err
	}
	username, err := querySessionUsername(sessionID)
	if err != nil {
		return nil, err
	}
	token, err := querySessionUserToken(sessionID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = token.Close() }()
	tu, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read the session user's SID: %w", err)
	}
	return &ExecutionUser{Name: username, UID: -1, GID: -1, SID: tu.User.Sid.String()}, nil
}

// resolveRunAs returns the account a logged_in_user script runs as, nil for
// the system context: config.RunAs when the caller resolved it (so the relay
// and the executor name the same account), else ResolveExecutionUser. The
// staged script is shared with this account's SID, and applyExecutionContext
// reads the session token itself and refuses when its user is not that account.
func resolveRunAs(config *ScriptConfig) (*ExecutionUser, error) {
	if config.ExecutionContext != ExecutionContextLoggedInUser {
		return nil, nil
	}
	if config.RunAs != nil {
		return config.RunAs, nil
	}
	return ResolveExecutionUser(config.ExecutionContext)
}

// buildCmdExeCommand constructs a cmd.exe /c <path> command using
// SysProcAttr.CmdLine to bypass Go's argv-encoding layer.
//
// When %TEMP% resolves to a user-profile directory that contains a space
// (e.g. C:\Users\John Smith\AppData\Local\Temp\), Go wraps the path in
// double-quotes via EscapeArg when building the argv string, which is correct.
// However, cmd.exe /c applies its own quote-stripping before locating the
// batch file: it strips the outermost double-quotes from the remainder of the
// line, leaving a bare unquoted path that fails for spaced directories.
// Setting CmdLine directly passes the quoted path intact, bypassing that
// stripping.
//
// The CmdLine contains cmd.exe /c <file-path> — a file path, never inline
// script content. This satisfies the same constraint as the argv form and
// does not introduce banned patterns.
func buildCmdExeCommand(ctx context.Context, tmpPath string) *exec.Cmd {
	// #nosec G204 - tmpPath is a temp file created by this process; not user input
	cmd := exec.CommandContext(ctx, "cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		// EscapeArg double-quotes tmpPath when it contains spaces, producing
		// cmd.exe /c "C:\path with spaces\file.cmd". cmd.exe /c interprets the
		// quoted token as the batch-file path and executes it correctly.
		CmdLine: fmt.Sprintf("cmd.exe /c %s", syscall.EscapeArg(tmpPath)),
	}
	return cmd
}

// platformScriptStagingBase returns %ProgramData%\cfgms\script-staging,
// falling back to C:\ProgramData when the ProgramData environment variable is
// unset. stageWindowsScript secures it with security.EnsureAdminOnlyStagingBase
// before every stage, so only SYSTEM and Administrators can write it, unlike the
// system temporary directory. It is a sibling of cert_trust's staging
// directory, not inside it, so the two packages' tree walks never share a tree.
func platformScriptStagingBase() string {
	return filepath.Join(programDataDir(), "cfgms", "script-staging")
}

// platformUserStagingBase returns %ProgramData%\cfgms\script-user-staging
// (security.UserStagingDirName in the steward data directory), the base for
// directories shared with a logged_in_user script's account. Only SYSTEM and
// Administrators can create anything in the data directory, so no other user
// can plant an object at this path. The steward's start check of the data
// directory (security.AdoptStewardDataDir) judges this one subtree by the
// user-readable rule: run directories in it grant the session user read and
// execute.
func platformUserStagingBase() string {
	return filepath.Join(programDataDir(), "cfgms", security.UserStagingDirName)
}

// programDataDir returns %ProgramData%, or C:\ProgramData when it is unset.
func programDataDir() string {
	if programData := os.Getenv("ProgramData"); programData != "" {
		return programData
	}
	return `C:\ProgramData`
}
