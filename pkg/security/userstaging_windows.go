// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package security

import (
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/logging"
)

// userReadExecuteMask is what GrantUserReadExecute gives the user:
// FILE_GENERIC_READ | FILE_GENERIC_EXECUTE (0x1200A9). On a file that is read
// data, attributes and extended attributes, execute and READ_CONTROL; on a
// directory, list and traverse. It holds no write, append, delete,
// delete-child, write-attributes, WRITE_DAC or WRITE_OWNER right.
const userReadExecuteMask = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE

// EnsureUserReadableBase ensures path exists as the base for directories that
// a logged-in user may read (the user script staging base): only SYSTEM and
// BUILTIN\Administrators can write it, and the run directories in it may
// additionally let one user account read and execute.
//
// A missing directory is created atomically with the admin-only security
// descriptor EnsureAdminOnlyDir creates (owner BUILTIN\Administrators,
// protected DACL with full control for SYSTEM and Administrators only,
// inherited by files and directories), so it never exists with the inherited
// parent ACL. Nothing that exists is changed; it is checked, without following
// reparse points, as checkUserReadableTree describes: the base itself, each
// process subdirectory in it and each run directory in those. Entries below
// the run directories are not opened: each run directory was created and
// populated by the steward before GrantUserReadExecute, nobody but an
// administrator can have changed it since, and the user may hold its files
// open, so an open by the steward could wait on a lock the user holds.
func EnsureUserReadableBase(path string) error {
	path = filepath.Clean(path)
	if err := ensureStagingDir(path, stagingBaseIsSound); err != nil {
		return err
	}
	return checkUserStagingChildren(path)
}

// EnsureUserStagingProcessDir ensures path, a process subdirectory of a base
// secured by EnsureUserReadableBase, exists: created atomically admin-only
// (owner BUILTIN\Administrators) when missing, and otherwise a plain directory
// owned by SYSTEM or Administrators whose DACL grants SYSTEM and Administrators
// only. Its run directories are checked by EnsureUserReadableBase.
func EnsureUserStagingProcessDir(path string) error {
	return ensureStagingDir(filepath.Clean(path), processDirIsSound)
}

// ensureStagingDir creates path admin-only, owned by the Administrators group,
// or finds it, and then requires a plain directory that passes rule.
func ensureStagingDir(path string, rule daclRule) error {
	created, err := createAdminOnlyDir(path)
	if err != nil {
		return err
	}
	if created {
		dacl, err := adminOnlyDACL()
		if err != nil {
			return err
		}
		if err := secureExistingOrCreated(path, true, dacl, daclIsAdminOnly, ""); err != nil {
			return err
		}
		// The Administrators group, never the creating account, whatever the
		// creation could name (ownerIsSystemOrAdmins).
		if err := assignAdministratorsOwner(path); err != nil {
			return err
		}
	}
	return checkDirEntry(path, rule)
}

// checkUserReadableTree judges the user staging base under the steward data
// directory for AdoptStewardDataDir, reading only and never following a
// reparse point:
//
//   - base must be a plain directory owned by SYSTEM or Administrators whose
//     DACL is protected, grants SYSTEM and Administrators only and is inherited
//     by files and directories (stagingBaseIsSound);
//   - each entry in it (a process subdirectory) must be a plain directory owned
//     by SYSTEM or Administrators whose DACL grants SYSTEM and Administrators
//     only (processDirIsSound);
//   - each entry in those (a run directory) must be a plain directory owned by
//     SYSTEM or Administrators whose DACL has at most one allow ACE for anyone
//     else, read and execute only, for a user account (runDirIsSound).
//
// A file or a reparse point at any of these levels is refused. Nothing in a
// run directory is opened, and an entry being deleted is skipped.
func checkUserReadableTree(base string) error {
	if err := checkDirEntry(base, stagingBaseIsSound); err != nil {
		return err
	}
	return checkUserStagingChildren(base)
}

// checkUserStagingChildren checks the process subdirectories of base and the
// run directories in them (checkUserReadableTree).
func checkUserStagingChildren(base string) error {
	names, err := listNames(base)
	if err != nil {
		return err
	}
	for _, n := range names {
		p := filepath.Join(base, n)
		err := checkDirEntry(p, processDirIsSound)
		if err == nil {
			err = checkRunDirs(p)
		}
		if err != nil && !entryGone(p, err) {
			return err
		}
	}
	return nil
}

// checkRunDirs checks the run directories in the process subdirectory dir.
func checkRunDirs(dir string) error {
	names, err := listNames(dir)
	if err != nil {
		return err
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := checkDirEntry(p, runDirIsSound); err != nil && !entryGone(p, err) {
			return err
		}
	}
	return nil
}

// checkDirEntry is checkEntry that also refuses anything but a directory.
func checkDirEntry(path string, rule daclRule) error {
	isDir, err := checkEntry(path, rule)
	if err != nil {
		return err
	}
	if !isDir {
		return fmt.Errorf("%s is not a directory: %w", path, ErrUntrustedDirEntry)
	}
	return nil
}

// stagingBaseIsSound is the rule for the user staging base: owner SYSTEM or
// Administrators (ownerIsSystemOrAdmins) and baseDACLIsSound.
func stagingBaseIsSound(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	if !ownerIsSystemOrAdmins(sd) {
		return false, nil
	}
	return baseDACLIsSound(sd)
}

// processDirIsSound is the rule for a process subdirectory: owner SYSTEM or
// Administrators and an admin-only DACL.
func processDirIsSound(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	if !ownerIsSystemOrAdmins(sd) {
		return false, nil
	}
	return daclIsAdminOnly(sd)
}

// runDirIsSound is the rule for a run directory: owner SYSTEM or
// Administrators and runDirDACLIsSound.
func runDirIsSound(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	if !ownerIsSystemOrAdmins(sd) {
		return false, nil
	}
	return runDirDACLIsSound(sd)
}

// ownerIsSystemOrAdmins reports whether the descriptor's owner is SYSTEM or the
// BUILTIN\Administrators group itself. Unlike ownerIsTrusted it never accepts
// an administrator's own account: the subtree is never adopted, so an entry an
// installing administrator owned would be refused by the SYSTEM steward.
func ownerIsSystemOrAdmins(sd *windows.SECURITY_DESCRIPTOR) bool {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// runDirDACLIsSound reports whether a run directory's DACL grants SYSTEM and
// Administrators anything and at most one other principal, a user account
// (requireUserAccount), read and execute only. Deny ACEs are accepted; a NULL
// DACL and any other ACE type are refused.
func runDirDACLIsSound(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false, err
	}
	user, ok, err := soleReadExecuteGrantee(acl)
	if err != nil || !ok {
		return false, err
	}
	return user == nil || runDirGranteeAcceptable(user), nil
}

// soleReadExecuteGrantee returns the one principal other than SYSTEM and
// Administrators that an allow ACE of acl names (nil for none). ok is false
// when there are two or more such ACEs, one grants more than read and execute,
// or an ACE is neither a plain allow nor a deny ACE.
func soleReadExecuteGrantee(acl *windows.ACL) (*windows.SID, bool, error) {
	var user *windows.SID
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, false, err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return nil, false, nil
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			continue
		}
		if user != nil || uint32(ace.Mask)&^readExecuteMask != 0 {
			return nil, false, nil
		}
		user = sid
	}
	return user, true, nil
}

// baseDACLIsSound reports whether a base's DACL is protected, grants access to
// SYSTEM and Administrators only (daclIsAdminOnly), and passes every allow ACE
// on to files and directories, as the DACL createAdminOnlyDir creates does.
func baseDACLIsSound(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	ok, err := daclIsAdminOnly(sd)
	if err != nil || !ok {
		return false, err
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return false, err
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		return false, nil
	}
	return allowACEsInherit(sd)
}

// allowACEsInherit reports whether every allow ACE applies to the object and
// is inherited by both files and directories (OI|CI, not inherit-only).
func allowACEsInherit(sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false, err
	}
	const want = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return false, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Header.AceFlags&want != want || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			return false, nil
		}
	}
	return true, nil
}

// GrantUserReadExecute gives the user account userSID (a SID in string form)
// read and execute rights on dir and everything below it, and nothing else.
// dir must be an existing plain directory owned by a trusted principal, in a
// process subdirectory of a base secured by EnsureUserReadableBase, whose
// contents the caller has finished writing. Its owner becomes
// BUILTIN\Administrators (the owner of the entries below it is unchanged).
//
// Before anything changes, every entry below dir is checked without following
// reparse points: a reparse point (ErrUntrustedDirEntry) or an entry owned by
// an untrusted principal (ErrUntrustedDirOwner) is refused. dir then gets a
// protected DACL with full control for SYSTEM and Administrators and
// userReadExecuteMask for userSID, inheritable by every file and directory;
// Windows propagates it to the entries below, which inherit. The tree is
// checked again afterwards: no entry may grant any principal other than SYSTEM
// and Administrators more than read and execute.
//
// userSID must be a user account: LookupAccountSid must report SidTypeUser, and
// SYSTEM, LocalService, NetworkService and Administrators are refused. A group
// (Everyone, Users, Authenticated Users and the like), a SID that does not
// parse and one that names no account are refused before anything changes.
func GrantUserReadExecute(dir, userSID string) error {
	dir = filepath.Clean(dir)
	dacl, err := userReadExecuteDACL(userSID)
	if err != nil {
		return err
	}
	if err := secureExistingOrCreated(dir, false, dacl, daclLimitsOthersToReadExecute, ""); err != nil {
		return err
	}
	return assignAdministratorsOwner(dir)
}

// assignAdministratorsOwner makes BUILTIN\Administrators the owner of the
// directory path (opened without following a reparse point), so a run
// directory created by an administrator's own account passes the start check
// (ownerIsSystemOrAdmins) as one created by SYSTEM does.
func assignAdministratorsOwner(path string) error {
	h, err := openHandleNoFollow(path, windows.READ_CONTROL|windows.WRITE_OWNER)
	if err != nil {
		return fmt.Errorf("open directory %s: %w", path, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := requirePlainDir(h, path); err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("build Administrators SID: %w", err)
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil); err != nil {
		return fmt.Errorf("assign %s to Administrators: %w", path, err)
	}
	return nil
}

// refusedServiceSIDs are well-known principals GrantUserReadExecute refuses
// even before the account type is looked up.
var refusedServiceSIDs = []windows.WELL_KNOWN_SID_TYPE{
	windows.WinLocalSystemSid,
	windows.WinLocalServiceSid,
	windows.WinNetworkServiceSid,
	windows.WinBuiltinAdministratorsSid,
}

// userReadExecuteDACL returns the protected DACL GrantUserReadExecute applies:
// adminOnlyDACLSDDL plus an inheritable userReadExecuteMask ACE for userSID.
// The SID is parsed and written back in canonical form, so nothing but a SID
// reaches the descriptor text.
func userReadExecuteDACL(userSID string) (*windows.ACL, error) {
	sid, err := windows.StringToSid(userSID)
	if err != nil {
		return nil, fmt.Errorf("invalid user SID: %w", err)
	}
	if err := requireUserAccount(sid); err != nil {
		return nil, err
	}
	return daclFromSDDL(fmt.Sprintf("%s(A;OICI;%#x;;;%s)", adminOnlyDACLSDDL, userReadExecuteMask, sid.String()))
}

// errAccountLookup marks a requireUserAccount refusal that came from a failed
// account lookup rather than a definite answer.
var errAccountLookup = errors.New("account lookup failed")

// runDirGranteeAcceptable reports whether a run directory found on disk may
// grant sid read and execute. It is the rule of the checks of an existing tree
// (the steward's start check, the check after a repair and the base check
// before each stage), which must not refuse a run directory, and so latch the
// steward, because an offline laptop cannot resolve a domain user: a user
// account (requireUserAccount) is accepted; when the lookup fails, a SID of
// account form (isAccountFormSID) is accepted too and logged at debug level;
// a definite answer that sid is a group, alias or well-known principal still
// refuses. GrantUserReadExecute keeps the strict rule.
func runDirGranteeAcceptable(sid *windows.SID) bool {
	err := requireUserAccount(sid)
	if err == nil {
		return true
	}
	if !errors.Is(err, errAccountLookup) || !isAccountFormSID(sid.String()) {
		return false
	}
	logging.ForModule("security").Debug("Accepting a run directory ACE for an account that cannot be looked up now",
		"sid", logging.SanitizeLogValue(sid.String()),
		"error", logging.SanitizeLogValue(err.Error()))
	return true
}

// requireUserAccount refuses sid unless it names a user account
// (SidTypeUser) that is not one of refusedServiceSIDs.
func requireUserAccount(sid *windows.SID) error {
	for _, refused := range refusedServiceSIDs {
		if sid.IsWellKnown(refused) {
			return fmt.Errorf("%s is not a user account", sid.String())
		}
	}
	_, _, accType, err := sid.LookupAccount("")
	if err != nil {
		return fmt.Errorf("look up account %s: %w: %w", sid.String(), errAccountLookup, err)
	}
	if accType != windows.SidTypeUser {
		return fmt.Errorf("%s is not a user account", sid.String())
	}
	return nil
}
