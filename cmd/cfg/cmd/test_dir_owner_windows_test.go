// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

// ownByCurrentUser makes the current user the owner of the existing directory
// dir. A test that hands an existing directory (such as a t.TempDir()) to the
// credential store calls it first: an elevated process can be configured to
// make BUILTIN\Administrators the owner of the directories it creates, and
// secureCredentialsDir refuses an existing directory owned by anyone but the
// current user or SYSTEM. Assigning oneself as owner needs no extra privilege.
//
// It is deliberately not called from overrideCredentialsDir: some tests set
// another owner on purpose before handing the directory over.
func ownByCurrentUser(t *testing.T, dir string) {
	t.Helper()
	user, err := currentUserSID()
	require.NoError(t, err)
	winacct.SetOwner(t, dir, user)
}

func TestOwnByCurrentUser_AdministratorsOwnedDirIsAccepted(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("making BUILTIN\\Administrators the owner needs SeRestorePrivilege, which only an elevated administrator holds (CI runners are elevated)")
	}
	dir := t.TempDir()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	require.NoError(t, err)
	winacct.SetOwner(t, dir, admins)
	require.Equal(t, admins.String(), winacct.Owner(t, dir), "precondition: Administrators owns the directory")
	overrideCredentialsDir(t, dir)

	_, err = newCredentialStore()
	require.Error(t, err, "an Administrators-owned credentials directory must be refused")
	assert.Contains(t, err.Error(), "is owned by a principal other than the current user or SYSTEM")
	assert.Contains(t, err.Error(), dir)

	ownByCurrentUser(t, dir)

	user, err := currentUserSID()
	require.NoError(t, err)
	assert.Equal(t, user.String(), winacct.Owner(t, dir))
	_, err = newCredentialStore()
	require.NoError(t, err, "the directory is accepted once the current user owns it")
}
