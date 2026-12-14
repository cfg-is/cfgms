// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build windows

package launcherupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

const trustedDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// enableOwnerPrivileges enables SeRestorePrivilege and
// SeTakeOwnershipPrivilege on the test process token. An elevated
// administrator holds both, disabled; without SeRestorePrivilege Windows
// refuses an owner other than the caller or one of its owner-capable groups
// (SYSTEM, BUILTIN\Users) with ERROR_INVALID_OWNER.
func enableOwnerPrivileges(t *testing.T) {
	t.Helper()
	var tok windows.Token
	mustNoError(t, windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok))
	defer func() { _ = tok.Close() }()
	for _, name := range []string{"SeRestorePrivilege", "SeTakeOwnershipPrivilege"} {
		var luid windows.LUID
		mustNoError(t, windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid))
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		// AdjustTokenPrivileges also succeeds for a privilege the token does
		// not hold; SetNamedSecurityInfo then fails with ERROR_INVALID_OWNER.
		mustNoError(t, windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil))
	}
}

// setDirSDDL sets dir's owner and protected DACL from sddl.
func setDirSDDL(t *testing.T, dir, sddl string) {
	t.Helper()
	enableOwnerPrivileges(t)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	mustNoError(t, err)
	owner, _, err := sd.Owner()
	mustNoError(t, err)
	dacl, _, err := sd.DACL()
	mustNoError(t, err)
	mustNoError(t, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil))
}

// trustTestDir makes dir pass checkTrustedDir: owner Administrators and a
// protected DACL for SYSTEM and Administrators that children inherit. Setting
// Administrators as owner needs an elevated token.
func trustTestDir(t *testing.T, dir string) {
	t.Helper()
	requireElevated(t)
	setDirSDDL(t, dir, trustedDirSDDL)
}

func newTrustTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "CFGMS")
	mustNoError(t, os.Mkdir(dir, 0o755))
	return dir
}

func TestRealWindowsCheckTrustedDir_SystemAndAdministratorsOnly(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	dir := newTrustTestDir(t)
	setDirSDDL(t, dir, trustedDirSDDL)
	mustNoError(t, checkTrustedDir(dir))

	// A child takes its owner from the creating token, which on a CI runner
	// is the runner account, not SYSTEM: the steward gives the directories it
	// creates (launchers\ and launchers\previous) their owner and ACL with
	// securePrivateDir, and those pass.
	child := filepath.Join(dir, "launchers")
	mustNoError(t, os.Mkdir(child, 0o755))
	mustNoError(t, securePrivateDir(child))
	mustNoError(t, checkTrustedDir(child))
	mustNoError(t, checkPrivateDir(child))
}

func TestRealWindowsCheckTrustedDir_ReadOnlyGrantToUsersPasses(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	dir := newTrustTestDir(t)
	setDirSDDL(t, dir, trustedDirSDDL+"(A;OICI;0x1200a9;;;BU)")
	mustNoError(t, checkTrustedDir(dir), "read and execute for Users, as under Program Files")
}

func TestRealWindowsCheckTrustedDir_WriteGrantToUsersFails(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	dir := newTrustTestDir(t)
	setDirSDDL(t, dir, trustedDirSDDL+"(A;;FA;;;BU)")
	err := checkTrustedDir(dir)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUntrustedDir))
}

func TestRealWindowsCheckTrustedDir_UserOwnerFails(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	dir := newTrustTestDir(t)
	setDirSDDL(t, dir, "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	mustNoError(t, checkTrustedDir(dir), "SYSTEM as owner passes")
	setDirSDDL(t, dir, "O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	require.ErrorIs(t, checkTrustedDir(dir), ErrUntrustedDir, "BUILTIN\\Users as owner fails")
}

func TestWindowsCheckTrustedDir_FileIsNotADirectory(t *testing.T) {
	ciReportOnFailure(t)
	f := filepath.Join(t.TempDir(), "f")
	mustNoError(t, os.WriteFile(f, nil, 0o600))
	require.ErrorIs(t, checkTrustedDir(f), ErrUntrustedDir)
	require.ErrorIs(t, checkTrustedDir(filepath.Join(t.TempDir(), "missing")), ErrUntrustedDir)
}

// TestRealWindowsCheckPrivateDir_RefusesAnyOtherAllowACE: launchers\ and
// launchers\previous may grant nothing, not even read, to anyone but SYSTEM,
// Administrators and TrustedInstaller, so a standard user cannot hold
// guard.lock open. The root may keep the Program Files read grant.
func TestRealWindowsCheckPrivateDir_RefusesAnyOtherAllowACE(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	dir := newTrustTestDir(t)
	setDirSDDL(t, dir, trustedDirSDDL)
	mustNoError(t, checkPrivateDir(dir))

	setDirSDDL(t, dir, trustedDirSDDL+"(A;OICI;0x1200a9;;;BU)")
	mustNoError(t, checkTrustedDir(dir), "a read grant is fine on the root")
	require.ErrorIs(t, checkPrivateDir(dir), ErrUntrustedDir, "a Users read grant on launchers\\ is refused")
}

// TestRealWindowsEnsureLaunchersDir_AppliesPrivateDACL: a launchers\ the
// steward creates under a directory that grants the user access gets the
// protected SYSTEM and Administrators DACL, and files created in it inherit
// it.
func TestRealWindowsEnsureLaunchersDir_AppliesPrivateDACL(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	p := Paths{Root: filepath.Join(t.TempDir(), "CFGMS")}
	mustNoError(t, os.MkdirAll(p.Root, 0o755))
	mustNoError(t, ensureLaunchersDir(p.Dir()))
	mustNoError(t, checkPrivateDir(p.Dir()))

	mustNoError(t, WritePending(p, Pending{Version: "2"}))
	sd, err := windows.GetNamedSecurityInfo(p.PendingPath(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	mustNoError(t, err)
	dacl, _, err := sd.DACL()
	mustNoError(t, err)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		mustNoError(t, windows.GetAce(dacl, i, &ace))
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		assert.Contains(t, []string{sidSystem, sidAdministrators}, sid, "pending.json inherits the launchers\\ DACL")
	}
}
