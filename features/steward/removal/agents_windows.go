// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package removal

import (
	"errors"

	"github.com/shirou/gopsutil/v3/process"
	"golang.org/x/sys/windows"
)

// runsAgentFile has nothing to add on Windows, where the process name is the
// name of the program file.
func runsAgentFile(*process.Process) bool { return true }

// privileged reports whether p runs as SYSTEM or elevated. When its token cannot
// be read, which a user can arrange for a process of their own, the owner of the
// process decides. A process that cannot be opened at all counts.
func privileged(p *process.Process) bool {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.READ_CONTROL, false, uint32(p.Pid)) // #nosec G115 -- a PID is not negative
	if err != nil {
		return !errors.Is(err, windows.ERROR_INVALID_PARAMETER) // ended
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	var token windows.Token
	if err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token); err != nil {
		return adminOwned(handle)
	}
	defer func() { _ = token.Close() }()
	if token.IsElevated() {
		return true
	}
	user, err := token.GetTokenUser()
	return err != nil || user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// adminOwned reports whether SYSTEM or the Administrators group owns the
// process, or nobody can tell. A user cannot give a process to either.
func adminOwned(handle windows.Handle) bool {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return true
	}
	owner, _, err := sd.Owner()
	return err != nil || owner.IsWellKnown(windows.WinLocalSystemSid) ||
		owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}
