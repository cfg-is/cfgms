// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package security

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

// fileAllAccess is the mask SDDL "FA" stands for (FILE_ALL_ACCESS).
const fileAllAccess = 0x1F01FF

// allowMasks returns the allow ACEs of path's DACL as SID string to access
// mask, failing the test on any other ACE type or a SID named twice.
func allowMasks(t *testing.T, path string) map[string]uint32 {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	acl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NotNil(t, acl)
	masks := map[string]uint32{}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(acl, i, &ace))
		require.Equal(t, uint8(windows.ACCESS_ALLOWED_ACE_TYPE), ace.Header.AceType, "%s: only allow ACEs are expected", path)
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		_, dup := masks[sid]
		require.False(t, dup, "%s names %s twice", path, sid)
		masks[sid] = uint32(ace.Mask)
	}
	return masks
}

// newUserBase returns a user-readable staging base EnsureUserReadableBase
// created under t.TempDir().
func newUserBase(t *testing.T) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "script-user-staging")
	require.NoError(t, EnsureUserReadableBase(base))
	return base
}

// newRunDir creates a process subdirectory of base and a run directory in it
// with a subdirectory and a file in each, as a staged run writes them, and
// returns the run directory, its subdirectory and the file in that.
func newRunDir(t *testing.T, base string) (run, sub, file string) {
	t.Helper()
	own := filepath.Join(base, "p1-2")
	require.NoError(t, EnsureUserStagingProcessDir(own))
	run = filepath.Join(own, "cfgms-run-1")
	sub = filepath.Join(run, "CfgmsApi")
	file = filepath.Join(sub, "CfgmsApi.psm1")
	require.NoError(t, os.MkdirAll(sub, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(run, "script.ps1"), []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	return run, sub, file
}

func TestEnsureUserReadableBase_CreatesAdminOnlyBase(t *testing.T) {
	ciReportOnFailure(t)
	base := filepath.Join(t.TempDir(), "a", "script-user-staging")
	require.NoError(t, EnsureUserReadableBase(base))

	sids, protected := daclSIDs(t, base)
	assert.True(t, protected, "the base DACL must be protected from inheritance")
	assert.ElementsMatch(t, []string{sidSystem, sidAdministrators}, sids)
	sd, err := windows.GetNamedSecurityInfo(base, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	require.NoError(t, err)
	trusted, err := ownerIsTrusted(sd)
	require.NoError(t, err)
	assert.True(t, trusted, "created base owner %s must be trusted", ownerSID(t, base))

	before := securitySnapshot(t, base)
	require.NoError(t, EnsureUserReadableBase(base), "a base it secured passes again")
	assert.Equal(t, before, securitySnapshot(t, base), "an existing base is checked, not rewritten")
}

func TestEnsureUserReadableBase_AcceptsRunGrantedToUser(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserBase(t)
	run, _, _ := newRunDir(t, base)
	require.NoError(t, GrantUserReadExecute(run, winacct.StandardUser(t).String()))

	require.NoError(t, EnsureUserReadableBase(base))
}

func TestEnsureUserReadableBase_RefusesEntryGrantingMoreThanReadExecute(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	for name, right := range map[string]string{
		"full control":        "FA",
		"generic all":         "GA",
		"generic write":       "GW",
		"file write":          "FW",
		"add file":            "0x2",
		"add subdirectory":    "0x4",
		"delete child":        "0x40",
		"write attributes":    "0x100",
		"delete":              "SD",
		"write DAC":           "WD",
		"write owner":         "WO",
		"inherit-only modify": "", // see below
	} {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			base := newUserBase(t)
			run, _, _ := newRunDir(t, base)
			ace := "(A;OICI;" + right + ";;;" + user + ")"
			if right == "" {
				ace = "(A;OICIIO;FA;;;" + user + ")"
			}
			setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"+ace)

			assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry)
		})
	}
}

func TestEnsureUserReadableBase_RefusesReparsePointEntry(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserBase(t)
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(base, "p1-2")))
	assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry, "a link in place of a process subdirectory")

	base = newUserBase(t)
	run, _, _ := newRunDir(t, base)
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(filepath.Dir(run), "cfgms-run-2")))
	assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry, "a link in place of a run directory")
}

// The levels of the base hold directories only: process subdirectories that
// are admin-only, and run directories that let at most one user account read
// and execute.
func TestEnsureUserReadableBase_RefusesWrongShapes(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	cases := map[string]func(t *testing.T, base, run string){
		"file in the base": func(t *testing.T, base, _ string) {
			require.NoError(t, os.WriteFile(filepath.Join(base, "f"), []byte("x"), 0o600))
		},
		"file in a process subdirectory": func(t *testing.T, _, run string) {
			require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(run), "f"), []byte("x"), 0o600))
		},
		"process subdirectory readable by a user": func(t *testing.T, _, run string) {
			setProtectedDACL(t, filepath.Dir(run), "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;"+user+")")
		},
		"run directory readable by two accounts": func(t *testing.T, _, run string) {
			other := winacct.LocalAccountSID(t, windows.WinAccountAdministratorSid).String()
			setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;"+user+")(A;OICI;FRFX;;;"+other+")")
		},
		"run directory readable by a group": func(t *testing.T, _, run string) {
			setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)")
		},
		"run directory readable by an unknown principal not of account form": func(t *testing.T, _, run string) {
			setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;S-1-5-99-1-2)")
		},
		"run directory readable by a built-in account RID": func(t *testing.T, _, run string) {
			setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;S-1-5-21-1-2-3-512)")
		},
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			base := newUserBase(t)
			run, _, _ := newRunDir(t, base)
			require.NoError(t, GrantUserReadExecute(run, user))
			require.NoError(t, EnsureUserReadableBase(base), "precondition")
			spoil(t, base, run)
			assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry)
		})
	}
}

// Every directory of the subtree is owned by SYSTEM or the Administrators
// group, never an administrator's own account: the subtree is never adopted,
// so such an entry would stop the SYSTEM steward. Creation and the grant set
// the Administrators group explicitly.
func TestUserStaging_OwnerIsAdministratorsGroup(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserBase(t)
	run, _, _ := newRunDir(t, base)
	require.NoError(t, GrantUserReadExecute(run, winacct.StandardUser(t).String()))
	for _, p := range []string{base, filepath.Dir(run), run} {
		assert.Equal(t, sidAdministrators, ownerSID(t, p), "owner of %s", p)
	}
	require.NoError(t, EnsureUserReadableBase(base))

	// The installing administrator's own (elevated) account is trusted as an
	// owner elsewhere, but not in this subtree.
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	if me.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("running as SYSTEM: there is no administrator's own account to test with")
	}
	setOwnerWithRestorePrivilege(t, run, me.User.Sid.String())
	assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry,
		"a run directory owned by an administrator's own account is refused")
}

func TestEnsureUserReadableBase_RefusesEntryOwnedByStandardUser(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserBase(t)
	run, _, _ := newRunDir(t, base)
	setOwnerWithRestorePrivilege(t, run, winacct.StandardUser(t).String())

	assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirOwner)
}

// A base a local user created before the steward (any user may create a
// directory in %ProgramData%) is refused and left as it is.
func TestEnsureUserReadableBase_RefusesBaseOwnedByStandardUser(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	base := filepath.Join(t.TempDir(), "script-user-staging")
	require.NoError(t, os.Mkdir(base, 0o755))
	setOwnerWithRestorePrivilege(t, base, user)
	before := securitySnapshot(t, base)

	assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirOwner)
	assert.Equal(t, before, securitySnapshot(t, base), "a refused base must be left unchanged")
}

// An existing base with a trusted owner whose own DACL grants anyone but
// SYSTEM and Administrators access is refused, not repaired: entries may have
// been planted while it did.
func TestEnsureUserReadableBase_RefusesBaseGrantingUsers(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserBase(t)
	setProtectedDACL(t, base, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)")

	assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry)
}

func TestEnsureUserReadableBase_RefusesLinkAndFile(t *testing.T) {
	ciReportOnFailure(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	require.NoError(t, os.Mkdir(target, 0o755))
	before := securitySnapshot(t, target)
	link := filepath.Join(dir, "script-user-staging")
	require.NoError(t, os.Symlink(target, link))
	assert.ErrorIs(t, EnsureUserReadableBase(link), ErrUntrustedDirEntry)
	assert.Equal(t, before, securitySnapshot(t, target), "the link target must be left untouched")

	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	setOwnerAdministrators(t, file)
	setProtectedDACL(t, file, adminOnlyFileDACLSDDL)
	assert.Error(t, EnsureUserReadableBase(file))
}

// GrantUserReadExecute gives the user read and execute on the run directory
// and everything in it, and nothing else; SYSTEM and Administrators keep full
// control and the owner is unchanged.
func TestGrantUserReadExecute_GivesUserReadExecuteOnly(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	base := newUserBase(t)
	run, sub, file := newRunDir(t, base)
	owner := ownerSID(t, file)

	require.NoError(t, GrantUserReadExecute(run, user))

	want := map[string]uint32{sidSystem: fileAllAccess, sidAdministrators: fileAllAccess, user: 0x1200A9}
	for _, p := range []string{run, sub, file, filepath.Join(run, "script.ps1")} {
		assert.Equal(t, want, allowMasks(t, p), "ACEs of %s", p)
	}
	_, protected := daclSIDs(t, run)
	assert.True(t, protected, "the run directory DACL must be protected from the base")
	assert.Equal(t, sidAdministrators, ownerSID(t, run), "the run directory is handed to Administrators")
	assert.Equal(t, owner, ownerSID(t, file), "the owner of what is inside does not change")
	assert.Equal(t, map[string]uint32{sidSystem: fileAllAccess, sidAdministrators: fileAllAccess}, allowMasks(t, base),
		"the base must stay admin-only")
}

func TestGrantUserReadExecute_RefusesBroadOrInvalidPrincipal(t *testing.T) {
	ciReportOnFailure(t)
	for _, sid := range []string{
		sidEveryone, sidUsers, sidAuthenticated, "S-1-5-4", "S-1-5-7", sidSystem, sidAdministrators,
		"S-1-5-19", "S-1-5-20", // LocalService, NetworkService
		"S-1-5-21-1-2-3-1001", // well formed, but no such account
		"", "not-a-sid", "S-1-5-21-1-2-3-1001)(A;;FA;;;WD",
	} {
		t.Run(sid, func(t *testing.T) {
			ciReportOnFailure(t)
			base := newUserBase(t)
			run, _, _ := newRunDir(t, base)
			before := securitySnapshot(t, run)

			assert.Error(t, GrantUserReadExecute(run, sid))
			assert.Equal(t, before, securitySnapshot(t, run), "a refused grant must change nothing")
		})
	}
}

func TestGrantUserReadExecute_RefusesReparsePointInside(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserBase(t)
	run, _, _ := newRunDir(t, base)
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(run, "link")))
	before := securitySnapshot(t, run)

	assert.ErrorIs(t, GrantUserReadExecute(run, winacct.StandardUser(t).String()), ErrUntrustedDirEntry)
	assert.Equal(t, before, securitySnapshot(t, run), "nothing may be granted through a reparse point")
}

func TestGrantUserReadExecute_RefusesDirOwnedByStandardUser(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	base := newUserBase(t)
	run, _, _ := newRunDir(t, base)
	setOwnerWithRestorePrivilege(t, run, user)

	assert.ErrorIs(t, GrantUserReadExecute(run, user), ErrUntrustedDirOwner)
}

func TestDACLLimitsOthersToReadExecute(t *testing.T) {
	ciReportOnFailure(t)
	tests := []struct {
		name string
		sddl string
		ok   bool
	}{
		{"admin only", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
		{"user read execute", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;S-1-5-21-1-2-3-1001)", true},
		{"inherited user read execute", "D:AI(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;S-1-5-21-1-2-3-1001)", true},
		{"generic read execute", "D:P(A;;GRGX;;;BU)", true},
		{"deny accepted", "D:P(D;;FA;;;WD)(A;;FA;;;BA)", true},
		{"user modify refused", "D:P(A;;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)", false},
		{"user write attributes refused", "D:P(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;0x100;;;BU)", false},
		{"creator owner inherit-only full refused", "D:P(A;;FA;;;BA)(A;OICIIO;FA;;;CO)", false},
		{"null dacl refused", "D:NO_ACCESS_CONTROL", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ciReportOnFailure(t)
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			require.NoError(t, err)
			got, err := daclLimitsOthersToReadExecute(sd)
			require.NoError(t, err)
			assert.Equal(t, tc.ok, got)
		})
	}
}

// A base whose DACL is admin-only but not protected, or whose ACEs are not
// passed on to files and directories, is refused: new entries would not get
// the admin-only DACL.
func TestEnsureUserReadableBase_RefusesUnprotectedOrUninheritedDACL(t *testing.T) {
	ciReportOnFailure(t)
	for name, sddl := range map[string]string{
		"not inherited": "D:P(A;;FA;;;SY)(A;;FA;;;BA)",
		"files only":    "D:P(A;OI;FA;;;SY)(A;OI;FA;;;BA)",
		"inherit only":  "D:P(A;OICIIO;FA;;;SY)(A;OICIIO;FA;;;BA)(A;;FA;;;SY)",
	} {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			base := newUserBase(t)
			setProtectedDACL(t, base, sddl)
			assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry)
		})
	}
	base := newUserBase(t)
	sd, err := windows.SecurityDescriptorFromString(adminOnlyDACLSDDL)
	require.NoError(t, err)
	acl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(base, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
	assert.ErrorIs(t, EnsureUserReadableBase(base), ErrUntrustedDirEntry, "an unprotected DACL is refused")
}

// markDeletePending opens path and marks it for deletion with the legacy
// disposition, so it stays listed, delete-pending, until the returned handle
// is closed.
func markDeletePending(t *testing.T, path string) windows.Handle {
	t.Helper()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.DELETE|windows.SYNCHRONIZE, shareAll, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	require.NoError(t, err)
	d := fileDispositionInfo{DeleteFile: 1}
	require.NoError(t, windows.SetFileInformationByHandle(h, windows.FileDispositionInfo,
		(*byte)(unsafe.Pointer(&d)), uint32(unsafe.Sizeof(d))))
	return h
}

// A run directory being deleted while the user still holds a handle to it
// stays listed in the base but can be opened by nobody; it must not make the
// base check fail for every later run.
func TestEnsureUserReadableBase_SkipsDeletePendingEntry(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserBase(t)
	own := filepath.Join(base, "p1-2")
	require.NoError(t, EnsureUserStagingProcessDir(own))
	run := filepath.Join(own, "cfgms-run-1")
	require.NoError(t, os.Mkdir(run, 0o700))
	h := markDeletePending(t, run)
	defer func() { _ = windows.CloseHandle(h) }()

	entries, err := os.ReadDir(own)
	require.NoError(t, err)
	require.Len(t, entries, 1, "precondition: the delete-pending directory is still listed")
	assert.True(t, deletePending(run))
	assert.False(t, deletePending(base))
	assert.False(t, deletePending(filepath.Join(base, "missing")))
	require.NoError(t, EnsureUserReadableBase(base))
}

// newStewardDataDir returns a data directory holding the user staging subtree
// a running steward leaves: the base, a process subdirectory and a run
// directory with a file, granted to a standard user. It returns the data
// directory and the run directory.
func newStewardDataDir(t *testing.T) (dataDir, run string) {
	t.Helper()
	dataDir = filepath.Join(t.TempDir(), "cfgms")
	_, err := AdoptStewardDataDir(dataDir)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "controller-ca.crt"), []byte("x"), 0o600))
	base := filepath.Join(dataDir, UserStagingDirName)
	require.NoError(t, EnsureUserReadableBase(base))
	own := filepath.Join(base, "p1-2")
	require.NoError(t, EnsureUserStagingProcessDir(own))
	run = filepath.Join(own, "cfgms-run-1")
	require.NoError(t, os.Mkdir(run, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(run, "script.ps1"), []byte("x"), 0o600))
	require.NoError(t, GrantUserReadExecute(run, winacct.StandardUser(t).String()))
	return dataDir, run
}

// The steward's start check accepts the user staging subtree as the
// user-readable rule allows it, changes nothing in it, and still refuses it
// under the plain admin-only rule.
func TestAdoptStewardDataDir_AcceptsUserStagingSubtree(t *testing.T) {
	ciReportOnFailure(t)
	dataDir, run := newStewardDataDir(t)
	before := securitySnapshot(t, run)

	_, err := AdoptStewardDataDir(dataDir)
	require.NoError(t, err)
	assert.Equal(t, before, securitySnapshot(t, run), "nothing in the user staging subtree is adopted or rewritten")

	_, err = AdoptAdminOnlyDir(dataDir)
	assert.ErrorIs(t, err, ErrUntrustedDirEntry, "without the exception the subtree fails the admin-only rule")
}

// A user ACE anywhere else under the data directory, including a directory
// whose name only resembles the exception, is still refused. The directory is
// owned by the Administrators group, so it is not adopted: an entry an
// Administrators member's own account owns (what an elevated test process
// creates under the default "object creator" owner policy) is adopted and its
// DACL reset, which removes the user ACE before any check sees it.
func TestAdoptStewardDataDir_RefusesUserACEOutsideTheSubtree(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	for _, rel := range []string{"certs", UserStagingDirName + "2", filepath.Join("logs", UserStagingDirName)} {
		t.Run(rel, func(t *testing.T) {
			ciReportOnFailure(t)
			dataDir, _ := newStewardDataDir(t)
			p := filepath.Join(dataDir, rel)
			require.NoError(t, os.MkdirAll(p, 0o700))
			setOwnerAdministrators(t, p) // not adopted, so its DACL is judged as it is
			setProtectedDACL(t, p, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;"+user+")")

			_, err := AdoptStewardDataDir(dataDir)
			assert.ErrorIs(t, err, ErrUntrustedDirEntry)
		})
	}
}

// Inside the subtree a write ACE, a reparse point, or a base whose own DACL is
// not the protected admin-only one is refused.
func TestAdoptStewardDataDir_RefusesBadEntriesInTheSubtree(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	cases := map[string]func(t *testing.T, dataDir, run string){
		"write ACE on a run directory": func(t *testing.T, _, run string) {
			setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+user+")")
		},
		"write ACE on a process subdirectory": func(t *testing.T, _, run string) {
			setProtectedDACL(t, filepath.Dir(run), "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x2;;;"+user+")")
		},
		"reparse point in a process subdirectory": func(t *testing.T, _, run string) {
			require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(filepath.Dir(run), "link")))
		},
		"base readable by users": func(t *testing.T, dataDir, _ string) {
			setProtectedDACL(t, filepath.Join(dataDir, UserStagingDirName), "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)")
		},
		"base DACL not inherited": func(t *testing.T, dataDir, _ string) {
			setProtectedDACL(t, filepath.Join(dataDir, UserStagingDirName), "D:P(A;;FA;;;SY)(A;;FA;;;BA)")
		},
		"run directory owned by a standard user": func(t *testing.T, _, run string) {
			setOwnerWithRestorePrivilege(t, run, user)
		},
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			dataDir, run := newStewardDataDir(t)
			spoil(t, dataDir, run)
			_, err := AdoptStewardDataDir(dataDir)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrUntrustedDirEntry) || errors.Is(err, ErrUntrustedDirOwner), "%v", err)
		})
	}
}

// A run directory the user kept open across a steward restart, already being
// deleted, does not trip the start check.
func TestAdoptStewardDataDir_SkipsDeletePendingRunDirectory(t *testing.T) {
	ciReportOnFailure(t)
	dataDir, run := newStewardDataDir(t)
	require.NoError(t, os.Remove(filepath.Join(run, "script.ps1")))
	h := markDeletePending(t, run)
	defer func() { _ = windows.CloseHandle(h) }()

	_, err := AdoptStewardDataDir(dataDir)
	require.NoError(t, err)
}

// The exception is the exact name only: a directory whose name matches in
// another case is judged by the admin-only rule.
func TestAdoptStewardDataDir_ExceptionIsTheExactName(t *testing.T) {
	ciReportOnFailure(t)
	user := winacct.StandardUser(t).String()
	dataDir := filepath.Join(t.TempDir(), "cfgms")
	_, err := AdoptStewardDataDir(dataDir)
	require.NoError(t, err)
	other := filepath.Join(dataDir, "Script-User-Staging")
	require.NoError(t, EnsureUserReadableBase(other))
	run, _, _ := newRunDir(t, other)
	require.NoError(t, GrantUserReadExecute(run, user))
	require.NoError(t, EnsureUserReadableBase(other), "precondition: a sound user staging tree")

	_, err = AdoptStewardDataDir(dataDir)
	assert.ErrorIs(t, err, ErrUntrustedDirEntry)
}

// With the user staging subtree present, a root whose DACL already is the
// protected admin-only DACL is not written: nothing propagates below it. Here
// a child carries an inherited ACE that a propagation would replace.
func TestAdoptStewardDataDir_LeavesSoundRootUnwritten(t *testing.T) {
	ciReportOnFailure(t)
	dataDir, _ := newStewardDataDir(t)
	child := filepath.Join(dataDir, "certs")
	require.NoError(t, os.Mkdir(child, 0o700))
	setOwnerAdministrators(t, child) // not adopted, so only a propagation could change it
	h, err := openTakeover(child, windows.READ_CONTROL|windows.WRITE_DAC)
	require.NoError(t, err)
	sd, err := windows.SecurityDescriptorFromString("D:AI(A;OICIID;FR;;;SY)(A;OICIID;FA;;;BA)")
	require.NoError(t, err)
	require.NoError(t, ntSetSecurityObject(h, windows.DACL_SECURITY_INFORMATION, sd))
	require.NoError(t, windows.CloseHandle(h))
	before := securitySnapshot(t, child)

	_, err = AdoptStewardDataDir(dataDir)
	require.NoError(t, err)
	assert.Equal(t, before, securitySnapshot(t, child), "a sound root is not rewritten, so nothing is propagated")

	require.NoError(t, os.RemoveAll(filepath.Join(dataDir, UserStagingDirName)))
	_, err = AdoptAdminOnlyDir(dataDir)
	require.NoError(t, err)
	assert.NotEqual(t, before, securitySnapshot(t, child), "without the subtree the root DACL is written and propagated as before")
}

// With the user staging subtree present, a root DACL that must change is
// written to the root alone: a child that inherited a Users ACE keeps it and
// refuses the directory (a repair resets it), and nothing below is opened.
func TestAdoptStewardDataDir_WritesUnsoundRootWithoutPropagation(t *testing.T) {
	ciReportOnFailure(t)
	dataDir, run := newStewardDataDir(t)
	setProtectedDACL(t, dataDir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)")
	file := filepath.Join(dataDir, "controller-ca.crt")
	setOwnerAdministrators(t, file) // not adopted, so only a propagation could reset it
	sids, _ := daclSIDs(t, file)
	require.Contains(t, sids, sidUsers, "precondition: the file inherited the Users ACE")
	runBefore := securitySnapshot(t, run)

	_, err := AdoptStewardDataDir(dataDir)
	require.ErrorIs(t, err, ErrUntrustedDirEntry)
	rootSIDs, protected := daclSIDs(t, dataDir)
	assert.True(t, protected)
	assert.ElementsMatch(t, []string{sidSystem, sidAdministrators}, rootSIDs, "the root DACL is reset")
	sids, _ = daclSIDs(t, file)
	assert.Contains(t, sids, sidUsers, "the reset was not propagated")
	assert.Equal(t, runBefore, securitySnapshot(t, run))
}

// A repair resets the user staging subtree on its own terms: a run directory
// the user still holds (being deleted), a run file held open without sharing,
// a run file with a second hard link and a planted link neither fail nor stall
// it; the run directories are reset as objects, nothing in them is touched,
// and the start check then passes.
func TestTakeOverForRepair_UserStagingSubtree(t *testing.T) {
	ciReportOnFailure(t)
	dataDir, run := newStewardDataDir(t)
	own := filepath.Dir(run)
	runFile := filepath.Join(run, "script.ps1")
	setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+winacct.StandardUser(t).String()+")")
	require.NoError(t, os.Link(runFile, filepath.Join(t.TempDir(), "second-name")))
	held, err := windows.CreateFile(windows.StringToUTF16Ptr(runFile), windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	require.NoError(t, err)
	defer func() { _ = windows.CloseHandle(held) }()
	pending := filepath.Join(own, "cfgms-run-2")
	require.NoError(t, os.Mkdir(pending, 0o700))
	ph := markDeletePending(t, pending)
	defer func() { _ = windows.CloseHandle(ph) }()
	link := filepath.Join(own, "planted")
	require.NoError(t, os.Symlink(t.TempDir(), link))
	fileBefore := securitySnapshot(t, runFile)

	rep, err := TakeOverForRepair([]string{dataDir})
	require.NoError(t, err, "refused: %v", rep.Refused)
	assert.Contains(t, rep.Quarantined, link)
	assert.Equal(t, sidAdministrators, ownerSID(t, run))
	sids, protected := daclSIDs(t, run)
	assert.True(t, protected)
	assert.ElementsMatch(t, []string{sidSystem, sidAdministrators}, sids, "the run directory is reset as an object")
	assert.Equal(t, fileBefore, securitySnapshot(t, runFile), "nothing inside a run directory is touched")

	_, err = AdoptStewardDataDir(dataDir)
	require.NoError(t, err, "the start check passes after the repair")
}

// A run directory found on disk that grants an account the lookup cannot
// resolve (an offline laptop cannot reach its domain) is accepted when the SID
// has account form, so the start check never latches the steward over it; the
// grant at staging time still refuses such an account.
func TestEnsureUserReadableBase_AcceptsUnresolvableAccountFormSID(t *testing.T) {
	ciReportOnFailure(t)
	const unresolvable = "S-1-5-21-1-2-3-1001"
	base := newUserBase(t)
	run, _, _ := newRunDir(t, base)
	require.NoError(t, GrantUserReadExecute(run, winacct.StandardUser(t).String()))
	setProtectedDACL(t, run, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;"+unresolvable+")")

	require.NoError(t, EnsureUserReadableBase(base))
	assert.Error(t, GrantUserReadExecute(run, unresolvable), "the grant keeps the strict user-account rule")
}
