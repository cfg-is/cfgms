// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/testutil/winacct"
)

const (
	testSIDSystem         = "S-1-5-18"
	testSIDAdministrators = "S-1-5-32-544"
	// testFileAllAccess is FILE_ALL_ACCESS, what SYSTEM and Administrators hold.
	testFileAllAccess = 0x1F01FF
	// testUserReadExecute is FILE_GENERIC_READ | FILE_GENERIC_EXECUTE.
	testUserReadExecute = 0x1200A9
)

// TestNewStagingDir_RefusesBaseOwnedByUsers proves a staging directory is never
// created in a base that EnsureAdminOnlyDir refuses, as a staged script is not.
func TestNewStagingDir_RefusesBaseOwnedByUsers(t *testing.T) {
	ciReportOnFailure(t)
	base := stagingBaseOwnedBy(t, "O:BU")
	called := false
	dir, remove, err := newStagingDir(base, "cfgms-test-*", nil, func(string) error { called = true; return nil })
	require.Error(t, err)
	assert.ErrorIs(t, err, security.ErrUntrustedDirOwner)
	assert.Empty(t, dir)
	assert.False(t, called)
	remove()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be created in a refused base")
}

// newUserStagingBase returns the path of a user-readable staging base under
// t.TempDir() that does not exist yet: the first staging call creates it with
// its admin-only descriptor, as the steward creates the real one.
func newUserStagingBase(t *testing.T) string {
	t.Helper()
	requireElevated(t)
	return filepath.Join(t.TempDir(), "script-user-staging")
}

// windowsTestUser returns a logged_in_user account for staging tests: the
// built-in Guest, a real standard user that never runs anything here.
func windowsTestUser(t *testing.T) *ExecutionUser {
	t.Helper()
	return &ExecutionUser{Name: "Guest", UID: -1, GID: -1, SID: winacct.StandardUser(t).String()}
}

// aceMasks returns the allow ACEs of path's DACL as SID string to access mask.
func aceMasks(t *testing.T, path string) map[string]uint32 {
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
		masks[(*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()] = uint32(ace.Mask)
	}
	return masks
}

// assertUserReadOnly asserts that path grants SYSTEM and Administrators full
// control, runAs read and execute only, and nobody else anything.
func assertUserReadOnly(t *testing.T, path string, runAs *ExecutionUser) {
	t.Helper()
	assert.Equal(t, map[string]uint32{
		testSIDSystem:         testFileAllAccess,
		testSIDAdministrators: testFileAllAccess,
		runAs.SID:             testUserReadExecute,
	}, aceMasks(t, path), "ACEs of %s", path)
}

// sharedStagingFixture returns a staging base and a logged_in_user account
// for the cross-platform shared-directory contract test.
func sharedStagingFixture(t *testing.T) (string, *ExecutionUser) {
	t.Helper()
	return newUserStagingBase(t), windowsTestUser(t)
}

// TestNewStagingDir_SharedWithUser_Windows proves a staging directory for a
// logged_in_user script lives in a user-readable base that stays admin-only,
// and that the directory and everything populate wrote grant the session user
// read and execute and nothing else.
func TestNewStagingDir_SharedWithUser_Windows(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserStagingBase(t)
	runAs := windowsTestUser(t)

	dir, remove, err := newStagingDir(base, "cfgms-test-*", runAs, func(d string) error {
		require.NoError(t, os.Mkdir(filepath.Join(d, "CfgmsApi"), 0o700))
		return os.WriteFile(filepath.Join(d, "CfgmsApi", "CfgmsApi.psm1"), []byte("x"), 0o600)
	})
	require.NoError(t, err)
	defer remove()

	own := ownStagingDir(t, base)
	assert.True(t, strings.EqualFold(filepath.Dir(dir), own), "%q must be in this process's subdirectory %q", dir, own)
	for _, p := range []string{dir, filepath.Join(dir, "CfgmsApi"), filepath.Join(dir, "CfgmsApi", "CfgmsApi.psm1")} {
		assertUserReadOnly(t, p, runAs)
	}
	adminOnly := map[string]uint32{testSIDSystem: testFileAllAccess, testSIDAdministrators: testFileAllAccess}
	assert.Equal(t, adminOnly, aceMasks(t, base), "the user staging base must stay admin-only")
	assert.Equal(t, adminOnly, aceMasks(t, own), "the process subdirectory must stay admin-only")
	require.NoError(t, security.EnsureUserReadableBase(base), "a base holding a process subdirectory still checks")
	require.NoError(t, security.EnsureUserStagingProcessDir(own), "the process subdirectory still checks")
}

// ownStagingDir returns this process's subdirectory of base.
func ownStagingDir(t *testing.T, base string) string {
	t.Helper()
	s, err := processStager()
	require.NoError(t, err)
	return filepath.Join(base, s.self.dirName())
}

// TestNewStagingDir_SharedRefusesUntrustedBase proves a user staging base that
// is not owned by SYSTEM or Administrators is refused and nothing is created in
// it. (The real base is in the admin-only steward data directory, where no
// other user can create it; this covers a base an administrator broke.)
func TestNewStagingDir_SharedRefusesUntrustedBase(t *testing.T) {
	ciReportOnFailure(t)
	base := stagingBaseOwnedBy(t, "O:BU")
	called := false
	dir, remove, err := newStagingDir(base, "cfgms-test-*", windowsTestUser(t), func(string) error { called = true; return nil })
	require.ErrorIs(t, err, security.ErrUntrustedDirOwner)
	assert.Empty(t, dir)
	assert.False(t, called)
	remove()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestNewStagingDir_SharedRefusesBaseLink proves a reparse point at the user
// staging base path is refused and its target left alone.
func TestNewStagingDir_SharedRefusesBaseLink(t *testing.T) {
	ciReportOnFailure(t)
	requireElevated(t)
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	require.NoError(t, os.Mkdir(target, 0o700))
	base := filepath.Join(parent, "script-user-staging")
	require.NoError(t, os.Symlink(target, base))

	_, remove, err := newStagingDir(base, "cfgms-test-*", windowsTestUser(t), func(string) error { return nil })
	require.ErrorIs(t, err, security.ErrUntrustedDirEntry)
	remove()
	entries, err := os.ReadDir(target)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be created through the link")
}

// TestNewStagingDir_SharedRefusesUserWithoutSID proves a logged_in_user
// account without a SID is refused and leaves nothing behind.
func TestNewStagingDir_SharedRefusesUserWithoutSID(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserStagingBase(t)
	dir, remove, err := newStagingDir(base, "cfgms-test-*", &ExecutionUser{Name: "nobody", UID: -1, GID: -1}, func(d string) error {
		return os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600)
	})
	require.Error(t, err)
	assert.Empty(t, dir)
	remove()
	entries, err := os.ReadDir(ownStagingDir(t, base))
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestNewStagingDir_SharedRemovalHeldOpen proves that a shared directory whose
// file a user process holds open is not removed, that remove returns anyway,
// that the next staging call is not held up by it, and that the leftover is
// removed by a later staging call once the file is closed.
func TestNewStagingDir_SharedRemovalHeldOpen(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserStagingBase(t)
	runAs := windowsTestUser(t)
	populate := func(d string) error { return os.WriteFile(filepath.Join(d, "script.ps1"), []byte("x"), 0o600) }

	dir, remove, err := newStagingDir(base, "cfgms-test-*", runAs, populate)
	require.NoError(t, err)
	// No FILE_SHARE_DELETE: the file cannot be deleted while this is open.
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(filepath.Join(dir, "script.ps1")),
		windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	require.NoError(t, err)
	closed := false
	defer func() {
		if !closed {
			_ = windows.CloseHandle(h)
		}
	}()

	start := time.Now()
	remove()
	assert.Less(t, time.Since(start), sharedRemoveWait+time.Second, "remove must return within its bound")
	require.DirExists(t, dir, "a held file keeps its directory")

	next, removeNext, err := newStagingDir(base, "cfgms-test-*", runAs, populate)
	require.NoError(t, err, "a leftover directory must not block the next run")
	defer removeNext()
	assert.NotEqual(t, dir, next)

	require.NoError(t, windows.CloseHandle(h))
	closed = true
	// Each staging call starts a sweep of the base unless one is running.
	require.Eventually(t, func() bool {
		if _, removeMore, err := newStagingDir(base, "cfgms-test-*", runAs, populate); err == nil {
			removeMore()
		}
		_, err := os.Lstat(dir)
		return os.IsNotExist(err)
	}, 10*time.Second, 100*time.Millisecond, "a later staging call must remove the leftover directory")
	require.DirExists(t, next, "a live directory is never swept")
}

func TestPlatformUserStagingBase(t *testing.T) {
	ciReportOnFailure(t)
	t.Setenv("ProgramData", `D:\PD`)
	assert.Equal(t, `D:\PD\cfgms\script-user-staging`, platformUserStagingBase())
	t.Setenv("ProgramData", "")
	assert.Equal(t, `C:\ProgramData\cfgms\script-user-staging`, platformUserStagingBase())
	assert.Equal(t, platformUserStagingBase(), stagingBaseFor(windowsTestUser(t)))
	assert.Equal(t, platformScriptStagingBase(), stagingBaseFor(nil))
}

// TestHelperProcessSleep is not a test: run as a child process with
// CFGMS_TEST_SLEEPER=1 it waits, so a test has a second real process.
func TestHelperProcessSleep(t *testing.T) {
	if os.Getenv("CFGMS_TEST_SLEEPER") != "1" {
		return
	}
	time.Sleep(2 * time.Minute)
}

// startSleeper starts this test binary as a waiting child process and returns
// it with its processID. The child is killed when the test ends.
func startSleeper(t *testing.T) (*exec.Cmd, processID) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessSleep$") // #nosec G204 -- this test binary
	cmd.Env = append(os.Environ(), "CFGMS_TEST_SLEEPER=1")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	require.NoError(t, err)
	defer func() { _ = windows.CloseHandle(h) }()
	created, err := processCreationTime(h)
	require.NoError(t, err)
	return cmd, processID{pid: uint32(cmd.Process.Pid), created: created}
}

// stageWith stages a live run directory in base as s would for a run of its
// process, under the staging lock, and returns it.
func stageWith(t *testing.T, s *sharedDirs, base string) string {
	t.Helper()
	windowsStagingMu.Lock()
	defer windowsStagingMu.Unlock()
	own, err := s.prepare(base)
	require.NoError(t, err)
	dir, err := os.MkdirTemp(own, "cfgms-run-*")
	require.NoError(t, err)
	require.NoError(t, security.GrantUserReadExecute(dir, winacct.StandardUser(t).String()))
	s.track(dir)
	return dir
}

// waitIdle waits until s runs no background task.
func waitIdle(t *testing.T, s *sharedDirs) {
	t.Helper()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.workers == 0 && len(s.busy) == 0
	}, 10*time.Second, 20*time.Millisecond)
}

// TestSharedDirs_ProcessesKeepEachOthersLiveDirs proves two processes staging
// in one base (the steward and the script module binary) never remove each
// other's live run directories, and that the subdirectory of a process that
// has exited is removed by the next sweep of another.
func TestSharedDirs_ProcessesKeepEachOthersLiveDirs(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserStagingBase(t)
	child, childID := startSleeper(t)
	self, err := currentProcessID()
	require.NoError(t, err)
	a, b := newSharedDirs(self), newSharedDirs(childID)

	dirA := stageWith(t, a, base)
	dirB := stageWith(t, b, base)
	stageWith(t, a, base) // each sweeps the base with the other's directory live
	stageWith(t, b, base)
	waitIdle(t, a)
	waitIdle(t, b)
	require.DirExists(t, dirA, "another process's sweep must not remove a live directory")
	require.DirExists(t, dirB, "another process's sweep must not remove a live directory")
	assert.False(t, childID.gone(), "a running process is not gone")

	require.NoError(t, child.Process.Kill())
	_ = child.Wait()
	require.True(t, childID.gone(), "an exited process is gone")
	stageWith(t, a, base)
	require.Eventually(t, func() bool {
		_, err := os.Lstat(filepath.Join(base, childID.dirName()))
		return os.IsNotExist(err)
	}, 10*time.Second, 50*time.Millisecond, "the subdirectory of an exited process is removed")
	require.DirExists(t, dirA)
	assert.False(t, self.gone(), "this process is not gone")
	assert.True(t, processID{pid: self.pid, created: self.created + 1}.gone(),
		"a running pid with another creation time is another process: the one named is gone")
}

// TestSharedDirs_BeginOneTaskPerPathCapped proves a removal never starts twice
// for one path, never for a live directory, and that at most
// maxRemovalWorkers removals run; a stuck removal holds only its own slot.
func TestSharedDirs_BeginOneTaskPerPathCapped(t *testing.T) {
	ciReportOnFailure(t)
	s := newSharedDirs(processID{})
	release := make(chan struct{})
	block := func() error { <-release; return nil }

	first := s.begin("dir-0", block)
	require.NotNil(t, first)
	assert.Nil(t, s.begin("dir-0", block), "a second removal of the same path never starts")
	for i := 1; i < maxRemovalWorkers; i++ {
		require.NotNil(t, s.begin(fmt.Sprintf("dir-%d", i), block))
	}
	assert.Nil(t, s.begin("dir-over", block), "beyond the cap nothing starts")
	assert.ErrorIs(t, waitFor(nil, time.Second), errTaskBusy)
	assert.ErrorIs(t, waitFor(first, 10*time.Millisecond), errRemoveTimedOut)

	s.track("live")
	assert.Nil(t, s.begin("live", func() error { return nil }), "a live directory is never removed by a sweep")

	close(release)
	require.NoError(t, <-first)
	waitIdle(t, s)
	assert.NotNil(t, s.begin("dir-over", func() error { return nil }), "a path left at the cap is removed once a worker is free")
	waitIdle(t, s)
	done := s.begin("dir-0", func() error { return nil })
	require.NotNil(t, done, "once the removal ended the path may be removed again")
	require.NoError(t, <-done)
}

func TestParseProcessDirName(t *testing.T) {
	ciReportOnFailure(t)
	id := processID{pid: 4242, created: 133000000000000000}
	got, ok := parseProcessDirName(id.dirName())
	require.True(t, ok)
	assert.Equal(t, id, got)
	for _, name := range []string{"", "p", "p12", "p-1-2", "p01-5", "p1-05", "cfgms-run-1", "p4294967296-1", "q1-2", "p1-2-3"} {
		_, ok := parseProcessDirName(name)
		assert.False(t, ok, "%q", name)
	}
}

// TestNewStagingDir_SharedRemovalLeftAtCapIsSwept proves no directory is
// forgotten: a directory whose sharing failed after the grant, or whose
// removal could not start because every worker was busy, is removed by a later
// staging call once a worker is free.
func TestNewStagingDir_SharedRemovalLeftAtCapIsSwept(t *testing.T) {
	ciReportOnFailure(t)
	base := newUserStagingBase(t)
	runAs := windowsTestUser(t)
	populate := func(d string) error { return os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600) }
	dir, remove, err := newStagingDir(base, "cfgms-test-*", runAs, populate)
	require.NoError(t, err)

	s, err := processStager()
	require.NoError(t, err)
	// The stager is shared by every test in this binary: a removal an earlier
	// test started (a sweep, or one still finishing after its caller stopped
	// waiting) may hold a worker, and a blocker that cannot start would fail
	// the precondition below.
	waitIdle(t, s)
	release := make(chan struct{})
	for i := 0; i < maxRemovalWorkers; i++ {
		require.NotNil(t, s.begin(fmt.Sprintf("blocker-%d", i), func() error { <-release; return nil }))
	}
	remove() // every worker is busy: the directory is left, not forgotten
	require.DirExists(t, dir)
	close(release)
	waitIdle(t, s)

	require.Eventually(t, func() bool {
		if _, removeMore, err := newStagingDir(base, "cfgms-test-*", runAs, populate); err == nil {
			removeMore()
		}
		_, err := os.Lstat(dir)
		return os.IsNotExist(err)
	}, 10*time.Second, 100*time.Millisecond, "a later staging call must remove the directory left at the cap")
}
