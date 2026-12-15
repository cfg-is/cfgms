// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package security

import (
	"errors"
	"strconv"
	"strings"
)

// ErrUntrustedDirOwner is returned by EnsureAdminOnlyDir (and
// EnsureUserReadableBase and GrantUserReadExecute) when the directory already
// exists and is owned by a principal other than SYSTEM or
// BUILTIN\Administrators. The helper never takes ownership of such a directory:
// a non-admin principal that created it keeps full control, so nothing placed
// in it can be trusted.
var ErrUntrustedDirOwner = errors.New("directory is owned by a principal other than SYSTEM or BUILTIN\\Administrators")

// ErrUntrustedDirEntry is returned by EnsureAdminOnlyDir when an entry below
// the directory is a link or reparse point, or still grants access to a
// principal other than SYSTEM or BUILTIN\Administrators after the lockdown.
// EnsureUserReadableBase and GrantUserReadExecute return it for a reparse
// point, or for an entry granting such a principal more than read and execute.
// Such an entry could let a local user regain access to, or redirect, material
// the steward trusts.
var ErrUntrustedDirEntry = errors.New("directory contains an entry that is a reparse point or grants access to a non-administrator principal")

// UserStagingDirName is the one directory in the Windows steward data
// directory (%ProgramData%\cfgms) that is not admin-only: the base for files
// shared with a logged_in_user script's account. AdoptStewardDataDir judges it
// by the user-readable rule (EnsureUserReadableBase) instead.
const UserStagingDirName = "script-user-staging"

// isAccountFormSID reports whether sid (a SID in string form) has the form of a
// machine or domain account, S-1-5-21-<a>-<b>-<c>-<RID>, with every part a
// decimal 32-bit number and a RID of at least 1000, the range of accounts and
// groups that administrators and users create (below it are the built-in
// ones), or of an Entra ID account, S-1-12-1-<a>-<b>-<c>-<d>. It is a syntax
// check only: it does not say whether such an account
// exists or is a user.
func isAccountFormSID(sid string) bool {
	parts := strings.Split(sid, "-")
	if len(parts) != 8 {
		return false
	}
	prefix := strings.Join(parts[:4], "-")
	if prefix != "S-1-5-21" && prefix != "S-1-12-1" {
		return false
	}
	var rid uint64
	for _, p := range parts[4:] {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil || strconv.FormatUint(v, 10) != p {
			return false
		}
		rid = v
	}
	// An Entra ID account SID (S-1-12-1-...) has no well-known RID range.
	return prefix == "S-1-12-1" || rid >= 1000
}
