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

	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

const trustedDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// trustedFileSDDL is trustedDirSDDL for a file: owner Administrators and a
// protected DACL with full control for SYSTEM and Administrators only (a file
// has nothing to pass inheritance to).
const trustedFileSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"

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

// setDirSDDL sets the owner and protected DACL of dir (a directory or a
// file) from sddl.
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

// trustTestFile makes path pass checkTrustedFile: owner Administrators and a
// protected DACL for SYSTEM and Administrators (trustedFileSDDL). A file the
// test creates is owned by the test account (on a CI runner the runner
// account, not Administrators) even under a trusted directory, so the owner
// is set explicitly; that needs an elevated token.
func trustTestFile(t *testing.T, path string) {
	t.Helper()
	requireElevated(t)
	setDirSDDL(t, path, trustedFileSDDL)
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

	// The launcher keeps its log in such a directory, also in one that an earlier start
	// left with the rights of its parent.
	log := filepath.Join(dir, "launcher-log")
	mustNoError(t, os.Mkdir(log, 0o755))
	setDirSDDL(t, log, trustedDirSDDL+"(A;OICI;0x1200a9;;;BU)")
	if err := checkPrivateDir(log); err == nil {
		t.Fatal("a directory that every user can read counts as private")
	}
	mustNoError(t, EnsureLogDir(log))
	mustNoError(t, checkPrivateDir(log))
	mustNoError(t, os.Remove(log))
	mustNoError(t, EnsureLogDir(log))
	mustNoError(t, checkPrivateDir(log))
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

// TestRealWindowsCheckTrustedFile: the guard executable must be a plain file
// owned by SYSTEM or Administrators that grants write rights to no other
// principal; read and execute for Users (as under Program Files) is fine.
func TestRealWindowsCheckTrustedFile(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	f := filepath.Join(newTrustTestDir(t), "cfgms-steward.exe")
	mustNoError(t, os.WriteFile(f, []byte("guard"), 0o600))
	setDirSDDL(t, f, trustedFileSDDL)
	mustNoError(t, checkTrustedFile(f))

	setDirSDDL(t, f, "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	mustNoError(t, checkTrustedFile(f), "SYSTEM as owner passes")
	setDirSDDL(t, f, trustedFileSDDL+"(A;;0x1200a9;;;BU)")
	mustNoError(t, checkTrustedFile(f), "read and execute for Users passes")

	for name, sddl := range map[string]string{
		"full control for Users":  trustedFileSDDL + "(A;;FA;;;BU)",
		"write data for Users":    trustedFileSDDL + "(A;;0x2;;;BU)",
		"delete for Users":        trustedFileSDDL + "(A;;SD;;;BU)",
		"write DACL for Users":    trustedFileSDDL + "(A;;WD;;;BU)",
		"generic write for Users": trustedFileSDDL + "(A;;GW;;;BU)",
		"owned by Users":          "O:BUD:P(A;;FA;;;SY)(A;;FA;;;BA)",
	} {
		setDirSDDL(t, f, sddl)
		require.ErrorIs(t, checkTrustedFile(f), ErrUntrustedDir, name)
	}
}

// installerTree creates <Program Files>\CFGMS\versions\1.0.0\cfgms-steward.exe
// under a directory with the %ProgramFiles% ACL while the test process gives
// what it creates the owner owner, as an install does, and returns the root
// and the executable. Nothing sets an owner or DACL afterwards: every entry
// has the owner the token gave it and the ACL it inherited.
func installerTree(t *testing.T, owner *windows.SID) (root, exe string) {
	t.Helper()
	pf := winacct.ProgramFilesDir(t)
	winacct.SetDefaultOwner(t, owner)
	root = filepath.Join(pf, "CFGMS")
	exe = filepath.Join(root, "versions", "1.0.0", guardHelperExeName)
	writeFile(t, exe, []byte("guard"))
	return root, exe
}

// TestRealWindowsCheckTrustedFile_InheritedProgramFilesACLPasses: a guard
// executable and its directories owned by Administrators that keep only the
// ACL they inherited from %ProgramFiles% (an install by an administrator whose
// token makes Administrators the owner) pass the trust check.
func TestRealWindowsCheckTrustedFile_InheritedProgramFilesACLPasses(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	mustNoError(t, err)
	root, exe := installerTree(t, admins)
	assert.Equal(t, sidAdministrators, winacct.Owner(t, exe))
	mustNoError(t, checkTrustedFile(exe))
	mustNoError(t, checkGuardExeTrusted(root, exe))
}

// TestRealWindowsCheckTrustedFile_InstallerOwnedTreePassesOnceAdopted: what an
// account whose token makes itself the owner (the built-in Administrator, UAC
// off, a CI runner) creates under %ProgramFiles% is owned by that account and
// grants it full control through the inherited CREATOR OWNER entry, so the
// trust check refuses it. Once the install hands versions\ to Administrators
// (security.AdoptProgramDir, as cmd/steward/service secureStagedSteward does)
// it passes.
func TestRealWindowsCheckTrustedFile_InstallerOwnedTreePassesOnceAdopted(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	root, exe := installerTree(t, winacct.CurrentUser(t))
	versions := filepath.Join(root, "versions")
	require.ErrorIs(t, checkTrustedDir(versions), ErrUntrustedDir, "versions\\ before the fix-up")
	require.ErrorIs(t, checkTrustedDir(filepath.Dir(exe)), ErrUntrustedDir, "the version directory before the fix-up")
	require.ErrorIs(t, checkTrustedFile(exe), ErrUntrustedDir, "the executable before the fix-up")

	_, err := security.AdoptProgramDir(versions)
	mustNoError(t, err)
	mustNoError(t, checkTrustedDir(versions))
	mustNoError(t, checkTrustedDir(filepath.Dir(exe)))
	mustNoError(t, checkTrustedFile(exe))
	mustNoError(t, checkGuardExeTrusted(root, exe))
}

// TestWindowsCheckTrustedFile_DirectoryOrMissingIsRefused: a directory, or a
// path with nothing behind it, is no trusted guard executable.
func TestWindowsCheckTrustedFile_DirectoryOrMissingIsRefused(t *testing.T) {
	ciReportOnFailure(t)
	require.ErrorIs(t, checkTrustedFile(t.TempDir()), ErrUntrustedDir)
	require.ErrorIs(t, checkTrustedFile(filepath.Join(t.TempDir(), "missing.exe")), ErrUntrustedDir)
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
