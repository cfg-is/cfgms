// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/security"
)

// testDispositionInfo is FILE_DISPOSITION_INFO.
type testDispositionInfo struct{ DeleteFile byte }

// setTestDACL replaces path's DACL with the protected DACL of sddl.
func setTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	acl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
}

// otherRunUnlistable creates another run's helper directory in base whose
// CfgmsApi subdirectory the test process cannot list: it stays owned by
// Administrators and its protected DACL grants SYSTEM only. Listing it answers
// "Access is denied", as a directory another run is removing answered on CI;
// unlike that directory it stays so, so the test does not depend on timing.
func otherRunUnlistable(t *testing.T, base string) {
	t.Helper()
	sub := filepath.Join(base, "cfgms-api-other-run", "CfgmsApi")
	require.NoError(t, os.MkdirAll(sub, 0o700))
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(sub, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil))
	setTestDACL(t, sub, "D:P(A;OICI;FA;;;SY)")
	t.Cleanup(func() { setTestDACL(t, sub, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") })
	_, err = os.ReadDir(sub)
	require.ErrorIs(t, err, windows.ERROR_ACCESS_DENIED, "precondition: the other run's directory cannot be listed")
}

// otherRunDeletePending creates another run's directory in base with an empty
// subdirectory whose delete is pending (legacy disposition): it stays listed
// and nobody can open it until the returned handle is closed.
func otherRunDeletePending(t *testing.T, base string) windows.Handle {
	t.Helper()
	sub := filepath.Join(base, "cfgms-api-pending-run", "CfgmsApi")
	require.NoError(t, os.MkdirAll(sub, 0o700))
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(sub), windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	require.NoError(t, err)
	d := testDispositionInfo{DeleteFile: 1}
	require.NoError(t, windows.SetFileInformationByHandle(h, windows.FileDispositionInfo,
		(*byte)(unsafe.Pointer(&d)), uint32(unsafe.Sizeof(d))))
	return h
}

// otherRunHeldFile creates another run's directory in base with a file, opens
// the file with FILE_SHARE_DELETE, as a script that is still reading it does,
// and removes the directory while the file is held. It returns the handle.
func otherRunHeldFile(t *testing.T, base string) windows.Handle {
	t.Helper()
	dir := filepath.Join(base, "cfgms-api-held-run", "CfgmsApi")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	file := filepath.Join(dir, "CfgmsApi.psm1")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(file), windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	require.NoError(t, err)
	// The file's delete stays pending while h is open, unless the volume
	// removes names at once (POSIX delete); the directory goes with it then.
	_ = os.RemoveAll(filepath.Dir(dir))
	return h
}

// TestWindowsStaging_OtherRunsDoNotFailStage proves that a script start in the
// admin-only staging base never fails because of another run's directory in
// the same base: one that cannot be listed (as a directory being removed
// answers), one whose delete is pending, one whose file is held open while it
// is deleted, and directories created and removed concurrently without the
// staging lock, as another process (the steward and the script module binary,
// or another test binary) does. Every stage, of a script and of a staging
// directory, must succeed.
func TestWindowsStaging_OtherRunsDoNotFailStage(t *testing.T) {
	ciReportOnFailure(t)
	base := newTestStagingBase(t)
	e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: ShellPowerShell, Timeout: 5 * time.Second}, stagingBase: base}
	populate := func(d string) error {
		if err := os.Mkdir(filepath.Join(d, "CfgmsApi"), 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(d, "CfgmsApi", "CfgmsApi.psm1"), []byte("x"), 0o600)
	}

	// The first stage secures the base.
	_, cleanup, err := e.stageWindowsScript("cfgms-script-*.ps1", nil)
	require.NoError(t, err)
	cleanup()

	otherRunUnlistable(t, base)
	pending := otherRunDeletePending(t, base)
	defer func() { _ = windows.CloseHandle(pending) }()
	held := otherRunHeldFile(t, base)
	defer func() { _ = windows.CloseHandle(held) }()

	const churners = 4
	stop := make(chan struct{})
	started := make(chan struct{}, churners)
	var wg sync.WaitGroup
	for i := 0; i < churners; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			first := true
			for {
				select {
				case <-stop:
					return
				default:
				}
				if dir, err := os.MkdirTemp(base, "cfgms-api-other-*"); err == nil {
					_ = populate(dir)
					_ = os.RemoveAll(dir)
				}
				if first {
					started <- struct{}{}
					first = false
				}
			}
		}()
	}
	defer func() {
		close(stop)
		wg.Wait()
	}()
	for i := 0; i < churners; i++ {
		<-started
	}

	for i := 0; i < 50; i++ {
		path, cleanup, err := e.stageWindowsScript("cfgms-script-*.ps1", nil)
		require.NoError(t, err, "stage %d of a script", i)
		require.FileExists(t, path)
		cleanup()

		dir, remove, err := newStagingDir(base, "cfgms-api-*", nil, populate)
		require.NoError(t, err, "stage %d of a staging directory", i)
		require.FileExists(t, filepath.Join(dir, "CfgmsApi", "CfgmsApi.psm1"))
		remove()
	}
}

// TestNewStagingDir_RefusesLinkInOwnDirectory proves the run's own staging
// directory is checked once populated: a reparse point in it is refused and
// the directory removed.
func TestNewStagingDir_RefusesLinkInOwnDirectory(t *testing.T) {
	ciReportOnFailure(t)
	base := newTestStagingBase(t)
	var created string
	dir, remove, err := newStagingDir(base, "cfgms-api-*", nil, func(d string) error {
		created = d
		return os.Symlink(t.TempDir(), filepath.Join(d, "CfgmsApi"))
	})
	require.ErrorIs(t, err, security.ErrUntrustedDirEntry)
	assert.Empty(t, dir)
	remove()
	require.NotEmpty(t, created)
	_, statErr := os.Lstat(created)
	assert.True(t, os.IsNotExist(statErr), "a refused staging directory must be removed")
}

// TestStageWindowsScript_RefusesBaseLink proves a reparse point at the
// admin-only staging base path is refused and nothing is staged through it.
func TestStageWindowsScript_RefusesBaseLink(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	require.NoError(t, os.Mkdir(target, 0o700))
	setTestDACL(t, target, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	base := filepath.Join(parent, "script-staging")
	require.NoError(t, os.Symlink(target, base))
	e := &Executor{config: &ScriptConfig{Content: "echo hi", Shell: ShellPowerShell, Timeout: 5 * time.Second}, stagingBase: base}

	_, cleanup, err := e.stageWindowsScript("cfgms-script-*.ps1", nil)
	require.Error(t, err)
	cleanup()
	_, _, err = newStagingDir(base, "cfgms-api-*", nil, func(string) error { return nil })
	require.Error(t, err)
	entries, err := os.ReadDir(target)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be staged through the link")
}
