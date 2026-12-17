// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Principals that may own or write the launcher directories: SYSTEM,
// BUILTIN\Administrators, TrustedInstaller (Program Files) and CREATOR OWNER.
const (
	sidSystem           = "S-1-5-18"
	sidAdministrators   = "S-1-5-32-544"
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	sidCreatorOwner     = "S-1-3-0"
)

// fileDeleteChild is FILE_DELETE_CHILD (winnt.h), not exported by x/sys/windows.
const fileDeleteChild = 0x40

// dirWriteRights are the rights that let a principal change a directory, its
// entries, its security or its owner. On a file the same mask covers changing
// or deleting its content, its security and its owner (FILE_DELETE_CHILD means
// nothing on a file).
const dirWriteRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	fileDeleteChild | windows.FILE_WRITE_ATTRIBUTES | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// checkTrustedDirs refuses a launcher root whose directories another account
// could change: the root, versions\, launchers\ and launchers\previous must be real
// directories (no reparse point), owned by SYSTEM or Administrators, whose
// DACL grants write rights to no principal but SYSTEM, Administrators,
// TrustedInstaller and CREATOR OWNER. The guard checks them before it acts,
// because it copies launchers\previous to the fixed path.
//
// launchers\ and launchers\previous are private (checkPrivateDir): they grant
// nothing, not even read, to anyone but SYSTEM, Administrators and
// TrustedInstaller, so no standard user can open guard.lock and block a
// guard. The root and versions\ may keep the Program Files read grants.
func checkTrustedDirs(p Paths) error {
	for _, dir := range trustedDirList(p) {
		check := checkTrustedDir
		if dir == p.Dir() || dir == filepath.Dir(p.PreviousPath()) {
			check = checkPrivateDir
		}
		if err := check(dir); err != nil {
			return err
		}
	}
	return nil
}

// privateDirSDDL is the ACL the steward gives launchers\: owner
// Administrators, a protected DACL with full control for SYSTEM and
// Administrators that files and folders below inherit.
const privateDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// securePrivateDir sets privateDirSDDL on dir, replacing what it inherited.
func securePrivateDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(privateDirSDDL)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

// checkTrustedDir checks a directory that may grant read access to anyone
// but write access only to the trusted principals.
func checkTrustedDir(dir string) error { return checkDir(dir, false) }

// checkPrivateDir checks a directory that may grant nothing to anyone but
// SYSTEM, Administrators and TrustedInstaller.
func checkPrivateDir(dir string) error { return checkDir(dir, true) }

func checkDir(dir string, private bool) error { return checkPath(dir, true, private) }

// checkTrustedFile is checkTrustedDir for a regular file: it must be a plain
// file (no directory, no reparse point), owned by SYSTEM or Administrators,
// and grant write rights (dirWriteRights, which hold the file write, delete,
// DACL and owner rights) to no principal but SYSTEM, Administrators,
// TrustedInstaller and CREATOR OWNER; read and execute grants are allowed.
func checkTrustedFile(path string) error { return checkPath(path, false, false) }

// checkPath refuses path (a reparse point is not followed) unless it is a
// plain directory (wantDir) or a plain file (!wantDir) whose owner and DACL
// pass checkDirDescriptor.
func checkPath(path string, wantDir, private bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUntrustedDir, path, err)
	}
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok || info.IsDir() != wantDir || attrs.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		kind := "file"
		if wantDir {
			kind = "directory"
		}
		return fmt.Errorf("%w: %s is not a plain %s", ErrUntrustedDir, path, kind)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%w: %s: read security descriptor: %w", ErrUntrustedDir, path, err)
	}
	return checkDirDescriptor(sd, path, private)
}

// checkDirDescriptor walks the owner and DACL like checkTokenFileDescriptor in
// cmd/steward/service/token_windows.go, but allows read-only grants to anyone
// (Program Files grants Users read and execute) and refuses only write rights.
// checkTrustedFile uses it for a file as well. It is not shared with that
// checker: the launcher binary links launcherupdate and must not pull in
// cmd/steward/service, and the rule differs.
func checkDirDescriptor(sd *windows.SECURITY_DESCRIPTOR, dir string, private bool) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || (owner.String() != sidSystem && owner.String() != sidAdministrators) {
		return fmt.Errorf("%w: %s must be owned by SYSTEM or BUILTIN\\Administrators", ErrUntrustedDir, dir)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("%w: %s has no access control list", ErrUntrustedDir, dir)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("%w: %s: read access control list: %w", ErrUntrustedDir, dir, err)
		}
		if err := checkDirACE(ace, dir, private); err != nil {
			return err
		}
	}
	return nil
}

// checkDirACE allows deny ACEs and allow ACEs for a trusted principal; outside
// a private directory it also allows allow ACEs that grant no write right. Any other ACE type is refused before its SID is
// read, because only access-allowed and access-denied ACEs have it at
// SidStart.
func checkDirACE(ace *windows.ACCESS_ALLOWED_ACE, dir string, private bool) error {
	switch ace.Header.AceType {
	case windows.ACCESS_DENIED_ACE_TYPE:
		return nil
	case windows.ACCESS_ALLOWED_ACE_TYPE:
	default:
		return fmt.Errorf("%w: %s has an access control entry of type %d", ErrUntrustedDir, dir, ace.Header.AceType)
	}
	// #nosec G103 -- the SID of an access-allowed ACE starts at SidStart; the
	// ACE type was checked above.
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
	if trustedACESID(sid, private) {
		return nil
	}
	if private {
		return fmt.Errorf("%w: %s grants access to %s", ErrUntrustedDir, dir, sid)
	}
	if uint32(ace.Mask)&dirWriteRights == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s grants write access to %s", ErrUntrustedDir, dir, sid)
}

// trustedACESID reports whether an allow ACE for sid is always acceptable.
// CREATOR OWNER (inherited by Program Files folders) is acceptable only
// outside the private directories.
func trustedACESID(sid string, private bool) bool {
	switch sid {
	case sidSystem, sidAdministrators, sidTrustedInstaller:
		return true
	case sidCreatorOwner:
		return !private
	}
	return false
}

// openNoFollow is zero on Windows: launchers\ is private to SYSTEM and
// Administrators (privateDirSDDL), so no other account can plant a link there.
const openNoFollow = 0

// accountNameIsSystem reports whether the account name resolves to
// LocalSystem (S-1-5-18), such as "SYSTEM" or "NT AUTHORITY\SYSTEM".
func accountNameIsSystem(name string) bool {
	if name == "" {
		return false
	}
	sid, _, _, err := windows.LookupSID("", name)
	return err == nil && sid.String() == sidSystem
}
