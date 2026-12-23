// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package security

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// newStagingBase returns a staging base under t.TempDir(), created admin-only
// by EnsureAdminOnlyStagingBase as the first staging call creates the real one.
func newStagingBase(t *testing.T) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "script-staging")
	require.NoError(t, EnsureAdminOnlyStagingBase(base))
	return base
}

// unlistableRunDir creates another run's directory in base with a
// subdirectory, CfgmsApi, that the test process may not list: owned by
// Administrators (so it can still read its owner) with a protected DACL
// granting SYSTEM only. Listing it answers "Access is denied" as a directory
// whose delete is pending does, but it stays that way, so the answer does not
// depend on timing. The DACL is reset before the temporary directory is
// removed.
func unlistableRunDir(t *testing.T, base string) string {
	t.Helper()
	sub := filepath.Join(base, "cfgms-api-other-run", "CfgmsApi")
	require.NoError(t, os.MkdirAll(sub, 0o700))
	setOwnerAdministrators(t, sub)
	setProtectedDACL(t, sub, "D:P(A;OICI;FA;;;SY)")
	t.Cleanup(func() { setProtectedDACL(t, sub, adminOnlyDACLSDDL) })
	_, err := os.ReadDir(sub)
	require.ErrorIs(t, err, windows.ERROR_ACCESS_DENIED, "precondition: the other run's directory cannot be listed")
	return sub
}

func TestEnsureAdminOnlyStagingBase_CreatesAdminOnlyBase(t *testing.T) {
	ciReportOnFailure(t)
	base := newStagingBase(t)

	sids, protected := daclSIDs(t, base)
	assert.True(t, protected, "DACL must be protected from inheritance")
	assert.ElementsMatch(t, []string{sidSystem, sidAdministrators}, sids)
	require.NoError(t, EnsureAdminOnlyStagingBase(base), "a secured base checks again")
}

// The defect seen on CI: another run's directory in the staging base answered
// "Access is denied" while it was being removed, and the full walk of
// EnsureAdminOnlyDir refused the whole base, so an unrelated script failed to
// start. A secured base is checked by itself: the other run's entry is never
// opened.
func TestEnsureAdminOnlyStagingBase_DoesNotOpenOtherRunsEntries(t *testing.T) {
	ciReportOnFailure(t)
	base := newStagingBase(t)
	unlistableRunDir(t, base)

	err := EnsureAdminOnlyDir(base)
	require.ErrorIs(t, err, windows.ERROR_ACCESS_DENIED, "precondition: the full walk refuses the base")

	before := securitySnapshot(t, base)
	require.NoError(t, EnsureAdminOnlyStagingBase(base))
	assert.Equal(t, before, securitySnapshot(t, base), "a secured base is not rewritten")
}

// A base whose DACL is not the protected admin-only DACL (one an older version
// left) is still secured by the full walk: a planted entry is refused before
// anything changes, and a clean tree is locked down.
func TestEnsureAdminOnlyStagingBase_UnsoundBaseIsWalked(t *testing.T) {
	ciReportOnFailure(t)
	t.Run("user-owned entry refused", func(t *testing.T) {
		ciReportOnFailure(t)
		base := t.TempDir()
		setOwnerAdministrators(t, base)
		planted := filepath.Join(base, "planted.ps1")
		require.NoError(t, os.WriteFile(planted, []byte("x"), 0o600))
		setOwnerWithRestorePrivilege(t, planted, sidUsers)

		require.ErrorIs(t, EnsureAdminOnlyStagingBase(base), ErrUntrustedDirOwner)
		_, protected := daclSIDs(t, base)
		assert.False(t, protected, "a refused base must be left unchanged")
	})
	t.Run("reparse point entry refused", func(t *testing.T) {
		ciReportOnFailure(t)
		base := t.TempDir()
		setOwnerAdministrators(t, base)
		require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(base, "planted")))

		require.ErrorIs(t, EnsureAdminOnlyStagingBase(base), ErrUntrustedDirEntry)
		_, protected := daclSIDs(t, base)
		assert.False(t, protected, "a refused base must be left unchanged")
	})
	t.Run("clean tree locked down", func(t *testing.T) {
		ciReportOnFailure(t)
		base := t.TempDir()
		setOwnerAdministrators(t, base)

		require.NoError(t, EnsureAdminOnlyStagingBase(base))
		sids, protected := daclSIDs(t, base)
		assert.True(t, protected)
		assert.ElementsMatch(t, []string{sidSystem, sidAdministrators}, sids)
	})
}

// The base itself keeps every refusal EnsureAdminOnlyDir makes, whether or not
// its DACL is already the admin-only DACL.
func TestEnsureAdminOnlyStagingBase_RefusesUntrustedBase(t *testing.T) {
	ciReportOnFailure(t)
	t.Run("owned by Users with an admin-only DACL", func(t *testing.T) {
		ciReportOnFailure(t)
		base := filepath.Join(t.TempDir(), "script-staging")
		require.NoError(t, os.Mkdir(base, 0o700))
		setProtectedDACL(t, base, adminOnlyDACLSDDL)
		setOwnerWithRestorePrivilege(t, base, sidUsers)

		require.ErrorIs(t, EnsureAdminOnlyStagingBase(base), ErrUntrustedDirOwner)
		assert.Equal(t, sidUsers, ownerSID(t, base))
	})
	t.Run("owned by Users with an inherited DACL", func(t *testing.T) {
		ciReportOnFailure(t)
		base := filepath.Join(t.TempDir(), "script-staging")
		require.NoError(t, os.Mkdir(base, 0o700))
		setOwnerWithRestorePrivilege(t, base, sidUsers)

		require.ErrorIs(t, EnsureAdminOnlyStagingBase(base), ErrUntrustedDirOwner)
		assert.Equal(t, sidUsers, ownerSID(t, base))
	})
	t.Run("link to a secured directory", func(t *testing.T) {
		ciReportOnFailure(t)
		target := newStagingBase(t)
		before := securitySnapshot(t, target)
		link := filepath.Join(t.TempDir(), "script-staging")
		require.NoError(t, os.Symlink(target, link))

		require.Error(t, EnsureAdminOnlyStagingBase(link))
		assert.Equal(t, before, securitySnapshot(t, target), "the link target must be left untouched")
	})
	t.Run("file", func(t *testing.T) {
		ciReportOnFailure(t)
		file := filepath.Join(t.TempDir(), "script-staging")
		require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))

		require.Error(t, EnsureAdminOnlyStagingBase(file))
	})
}

// CheckAdminOnlyTree accepts what a staging call creates in a secured base and
// refuses a reparse point, an untrusted owner or a non-admin grant at the
// run's own path or anywhere below it.
func TestCheckAdminOnlyTree(t *testing.T) {
	ciReportOnFailure(t)
	newRun := func(t *testing.T) (run, file string) {
		t.Helper()
		run = filepath.Join(newStagingBase(t), "cfgms-run-1")
		require.NoError(t, os.MkdirAll(filepath.Join(run, "CfgmsApi"), 0o700))
		file = filepath.Join(run, "CfgmsApi", "CfgmsApi.psm1")
		require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
		return run, file
	}

	t.Run("clean run directory and file", func(t *testing.T) {
		ciReportOnFailure(t)
		run, file := newRun(t)
		require.NoError(t, CheckAdminOnlyTree(run))
		require.NoError(t, CheckAdminOnlyTree(file))
	})
	t.Run("run path is a link", func(t *testing.T) {
		ciReportOnFailure(t)
		base := newStagingBase(t)
		link := filepath.Join(base, "cfgms-run-1")
		require.NoError(t, os.Symlink(t.TempDir(), link))
		require.ErrorIs(t, CheckAdminOnlyTree(link), ErrUntrustedDirEntry)
	})
	t.Run("link below the run directory", func(t *testing.T) {
		ciReportOnFailure(t)
		run, _ := newRun(t)
		require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(run, "CfgmsApi", "planted")))
		require.ErrorIs(t, CheckAdminOnlyTree(run), ErrUntrustedDirEntry)
	})
	t.Run("run directory owned by Users", func(t *testing.T) {
		ciReportOnFailure(t)
		run, _ := newRun(t)
		setOwnerWithRestorePrivilege(t, run, sidUsers)
		require.ErrorIs(t, CheckAdminOnlyTree(run), ErrUntrustedDirOwner)
	})
	t.Run("file below owned by Users", func(t *testing.T) {
		ciReportOnFailure(t)
		run, file := newRun(t)
		setOwnerWithRestorePrivilege(t, file, sidUsers)
		require.ErrorIs(t, CheckAdminOnlyTree(run), ErrUntrustedDirOwner)
		require.ErrorIs(t, CheckAdminOnlyTree(file), ErrUntrustedDirOwner)
	})
	t.Run("file below grants Users", func(t *testing.T) {
		ciReportOnFailure(t)
		run, file := newRun(t)
		setProtectedDACL(t, file, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)")
		require.ErrorIs(t, CheckAdminOnlyTree(run), ErrUntrustedDirEntry)
	})
}

// An entry whose open was denied and that is gone by the time it is probed
// (its delete completed in between) is gone; one that is still there is not.
func TestEntryGone_AccessDeniedThenAbsent(t *testing.T) {
	ciReportOnFailure(t)
	dir := t.TempDir()
	denied := func(p string) error {
		return &os.PathError{Op: "open", Path: p, Err: windows.ERROR_ACCESS_DENIED}
	}
	missing := filepath.Join(dir, "removed")
	assert.True(t, entryGone(missing, denied(missing)))

	present := filepath.Join(dir, "present")
	require.NoError(t, os.Mkdir(present, 0o700))
	assert.False(t, entryGone(present, denied(present)), "an entry that is still there and denied refuses the tree")
	assert.False(t, entryGone(missing, ErrUntrustedDirEntry), "only access denied or not found count")
}
