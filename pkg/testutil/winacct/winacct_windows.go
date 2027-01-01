// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package winacct

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

var (
	modnetapi32                 = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAdd              = modnetapi32.NewProc("NetUserAdd")
	procNetUserDel              = modnetapi32.NewProc("NetUserDel")
	procNetLocalGroupAddMembers = modnetapi32.NewProc("NetLocalGroupAddMembers")

	modadvapi32                 = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUser               = modadvapi32.NewProc("LogonUserW")
	procImpersonateLoggedOnUser = modadvapi32.NewProc("ImpersonateLoggedOnUser")
)

// userInfo1 is USER_INFO_1.
type userInfo1 struct {
	name        *uint16
	password    *uint16
	passwordAge uint32
	priv        uint32
	homeDir     *uint16
	comment     *uint16
	flags       uint32
	scriptPath  *uint16
}

// localGroupMembersInfo0 is LOCALGROUP_MEMBERS_INFO_0.
type localGroupMembersInfo0 struct {
	sid *windows.SID
}

const (
	userPrivUser       = 1      // USER_PRIV_USER
	ufScript           = 0x0001 // UF_SCRIPT, required by NetUserAdd
	ufAccountDisable   = 0x0002 // UF_ACCOUNTDISABLE
	ufDontExpirePasswd = 0x10000
)

// LocalAccountSID returns the well-known local account sidType (such as
// windows.WinAccountAdministratorSid or windows.WinAccountGuestSid) in this
// machine's account domain.
func LocalAccountSID(t testing.TB, sidType windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	name, err := windows.ComputerName()
	require.NoError(t, err)
	domain, _, accType, err := windows.LookupSID("", name)
	require.NoError(t, err)
	require.Equal(t, uint32(windows.SidTypeDomain), accType, "%s must name the local account domain", name)
	sid, err := windows.CreateWellKnownDomainSid(sidType, domain)
	require.NoError(t, err)
	return sid
}

// StandardUser returns the built-in local Guest account: a real user account
// that is not a member of Administrators.
func StandardUser(t testing.TB) *windows.SID {
	t.Helper()
	return LocalAccountSID(t, windows.WinAccountGuestSid)
}

// OtherAdministratorsMember returns a member of BUILTIN\Administrators that is
// not the account running the test. That is the built-in Administrator, which
// Windows keeps in Administrators, unless the test runs as it (as CI runners
// do); then a disabled local account is created, added to Administrators and
// deleted when the test ends.
func OtherAdministratorsMember(t testing.TB) *windows.SID {
	t.Helper()
	admin := LocalAccountSID(t, windows.WinAccountAdministratorSid)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	if !user.User.Sid.Equals(admin) {
		return admin
	}
	return createLocalAdmin(t)
}

func createLocalAdmin(t testing.TB) *windows.SID {
	t.Helper()
	// The account is disabled and never logs on.
	_, _, sid := createLocalAccount(t, ufAccountDisable, windows.WinBuiltinAdministratorsSid)
	return sid
}

// createLocalAccount creates a local account with a random name and password
// and the extra USER_INFO_1 flags, adds it to the built-in group and deletes it
// when the test ends.
func createLocalAccount(t testing.TB, flags uint32, group windows.WELL_KNOWN_SID_TYPE) (name, password string, sid *windows.SID) {
	t.Helper()
	raw := make([]byte, 6)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	name = "cfgmst" + hex.EncodeToString(raw)
	pw := make([]byte, 24)
	_, err = rand.Read(pw)
	require.NoError(t, err)
	// The prefix satisfies the local password policy.
	password = "Aa1!" + hex.EncodeToString(pw)

	info := userInfo1{
		name:     windows.StringToUTF16Ptr(name),
		password: windows.StringToUTF16Ptr(password),
		priv:     userPrivUser,
		flags:    ufScript | ufDontExpirePasswd | flags,
	}
	if r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), 0); r != 0 {
		t.Fatalf("NetUserAdd %s: %v", name, windows.Errno(r))
	}
	t.Cleanup(func() {
		_, _, _ = procNetUserDel.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))))
	})

	sid, _, _, err = windows.LookupSID("", name)
	require.NoError(t, err)
	groupSID, err := windows.CreateWellKnownSid(group)
	require.NoError(t, err)
	groupName, _, _, err := groupSID.LookupAccount("")
	require.NoError(t, err)
	member := localGroupMembersInfo0{sid: sid}
	if r, _, _ := procNetLocalGroupAddMembers.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(groupName))), 0, uintptr(unsafe.Pointer(&member)), 1); r != 0 && windows.Errno(r) != windows.ERROR_MEMBER_IN_ALIAS {
		t.Fatalf("add %s to %s: %v", name, groupName, windows.Errno(r))
	}
	return name, password, sid
}

const (
	logon32LogonNetwork    = 3 // LOGON32_LOGON_NETWORK
	logon32ProviderDefault = 0 // LOGON32_PROVIDER_DEFAULT
)

// LogonUsersMember creates a local account that is a member of BUILTIN\Users
// and not of Administrators, and logs it on. The returned impersonation token
// is for RunAs; the token is closed and the account deleted when the test ends.
// It needs an elevated token.
func LogonUsersMember(t testing.TB) windows.Token {
	t.Helper()
	name, password, _ := createLocalAccount(t, 0, windows.WinBuiltinUsersSid)
	var token windows.Token
	if r, _, err := procLogonUser.Call(
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("."))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(password))),
		logon32LogonNetwork, logon32ProviderDefault,
		uintptr(unsafe.Pointer(&token))); r == 0 {
		t.Fatalf("LogonUser %s: %v", name, err)
	}
	t.Cleanup(func() { _ = token.Close() })

	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	require.NoError(t, err)
	isAdmin, err := token.IsMember(admins)
	require.NoError(t, err)
	require.False(t, isAdmin, "%s must not be a member of Administrators", name)
	return token
}

// RunAs runs fn on the calling thread with the access rights of token. Only the
// calling goroutine has them: fn must not start others, and must not end the
// test.
func RunAs(t testing.TB, token windows.Token, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	if r, _, err := procImpersonateLoggedOnUser.Call(uintptr(token)); r == 0 {
		runtime.UnlockOSThread()
		t.Fatalf("ImpersonateLoggedOnUser: %v", err)
	}
	defer func() {
		// A thread that keeps the other account's rights must not run other
		// goroutines: it stays locked and ends with this one.
		require.NoError(t, windows.RevertToSelf())
		runtime.UnlockOSThread()
	}()
	fn()
}

// SetOwner makes sid the owner of path. Assigning an owner other than oneself
// needs SeRestorePrivilege, which an elevated administrator holds but has
// disabled; it is enabled only for this call.
func SetOwner(t testing.TB, path string, sid *windows.SID) {
	t.Helper()
	var luid windows.LUID
	require.NoError(t, windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeRestorePrivilege"), &luid))
	var token windows.Token
	require.NoError(t, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token))
	defer func() { _ = token.Close() }()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	require.NoError(t, windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil))
	defer func() {
		tp.Privileges[0].Attributes = 0
		_ = windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
	}()
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil))
}

// programFilesSDDL is the security descriptor of %ProgramFiles% on a default
// Windows install, with BUILTIN\Administrators as owner instead of
// TrustedInstaller: TrustedInstaller, SYSTEM and Administrators may change
// it, Users and the app package groups may read and execute, and CREATOR
// OWNER (whoever creates an entry below) gets full control of new entries.
const programFilesSDDL = "O:BAD:PAI" +
	"(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)" +
	"(A;CIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)" +
	"(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)" +
	"(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)" +
	"(A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)(A;;0x1200a9;;;S-1-15-2-2)(A;OICIIO;GXGR;;;S-1-15-2-2)"

// ProgramFilesDir returns a new directory under t.TempDir() with the owner and
// DACL of %ProgramFiles% (programFilesSDDL), so entries created in it inherit
// what entries created in %ProgramFiles% inherit. It needs an elevated token.
func ProgramFilesDir(t testing.TB) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "Program Files")
	require.NoError(t, os.Mkdir(dir, 0o755))
	sd, err := windows.SecurityDescriptorFromString(programFilesSDDL)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil))
	return dir
}

// tokenOwner is TOKEN_OWNER.
type tokenOwner struct {
	owner *windows.SID
}

// SetDefaultOwner makes sid the owner the test process gives the files and
// directories it creates (its token's default owner, TokenOwner) until the
// test ends. sid must be the process's user or a group its token may assign as
// owner, such as BUILTIN\Administrators in an elevated token. A CREATOR OWNER
// entry a new object inherits grants sid as well.
func SetDefaultOwner(t testing.TB, sid *windows.SID) {
	t.Helper()
	var token windows.Token
	require.NoError(t, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT, &token))
	buf := make([]byte, 256)
	var n uint32
	require.NoError(t, windows.GetTokenInformation(token, windows.TokenOwner, &buf[0], uint32(len(buf)), &n))
	prev, err := (*tokenOwner)(unsafe.Pointer(&buf[0])).owner.Copy()
	require.NoError(t, err)
	setTokenOwner(t, token, sid)
	t.Cleanup(func() {
		defer func() { _ = token.Close() }()
		setTokenOwner(t, token, prev)
	})
}

func setTokenOwner(t testing.TB, token windows.Token, sid *windows.SID) {
	t.Helper()
	o := tokenOwner{owner: sid}
	require.NoError(t, windows.SetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&o)), uint32(unsafe.Sizeof(o))))
}

// CurrentUser returns the SID of the account the test process runs as.
func CurrentUser(t testing.TB) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sid, err := user.User.Sid.Copy()
	require.NoError(t, err)
	return sid
}

// Owner returns the SID string of path's owner.
func Owner(t testing.TB, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	return owner.String()
}
