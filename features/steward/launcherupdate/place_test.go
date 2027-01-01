// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingSpawner stands in for the OS guard facility (a systemd unit, a
// LaunchDaemon, a scheduled task). It records the steward exe of every Spawn
// and Preflight and returns err and preflightErr.
type recordingSpawner struct {
	mu           sync.Mutex
	calls        []string
	preflights   []string
	err          error
	preflightErr error
	// onSpawn, when set, answers the n-th Spawn (1-based) instead of err.
	onSpawn func(n int) error
}

func (s *recordingSpawner) Preflight(stewardExe string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.preflights = append(s.preflights, stewardExe)
	return s.preflightErr
}

func (s *recordingSpawner) preflighted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.preflights...)
}

func (s *recordingSpawner) Spawn(_ context.Context, stewardExe string) error {
	s.mu.Lock()
	s.calls = append(s.calls, stewardExe)
	n, onSpawn := len(s.calls), s.onSpawn
	s.mu.Unlock()
	if onSpawn != nil {
		return onSpawn(n)
	}
	return s.err
}

func (s *recordingSpawner) spawned() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

var placeTestNow = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return placeTestNow }

const testStewardExe = "/opt/cfgms/versions/v1.5.0/cfgms-steward"

// placeFixture is a launcher root and fixed path in a temp dir with a running
// launcher at the fixed path and a downloaded candidate next to it.
type placeFixture struct {
	p          Paths
	oldBytes   []byte
	oldSHA     string
	newBytes   []byte
	newSHA     string
	sourcePath string
}

func newPlaceFixture(t *testing.T) placeFixture {
	t.Helper()
	dir := t.TempDir()
	f := placeFixture{
		p: Paths{
			Root:         filepath.Join(dir, "root"),
			LauncherPath: filepath.Join(dir, "bin", "cfgms-launcher"),
			LauncherName: "cfgms-steward-launcher",
		},
		oldBytes:   []byte("running launcher v1.0.0"),
		newBytes:   []byte("candidate launcher v1.1.0"),
		sourcePath: filepath.Join(dir, "download", "launcher.bin"),
	}
	f.oldSHA = sha256Hex(f.oldBytes)
	f.newSHA = sha256Hex(f.newBytes)
	// The launcher root exists on an installed steward, root-owned and 0755
	// whatever the test process's umask is.
	require.NoError(t, os.MkdirAll(f.p.Root, 0o755))
	// On Windows Place gives launchers\ and previous\ their owner and ACL.
	trustTestDir(t, f.p.Root)
	require.NoError(t, os.MkdirAll(filepath.Join(f.p.Root, "versions"), 0o755))
	trustTestDir(t, filepath.Join(f.p.Root, "versions"))
	require.NoError(t, os.MkdirAll(filepath.Dir(f.p.LauncherPath), 0o755))
	require.NoError(t, os.WriteFile(f.p.LauncherPath, f.oldBytes, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(f.sourcePath), 0o700))
	require.NoError(t, os.WriteFile(f.sourcePath, f.newBytes, 0o600))
	return f
}

// pendingChange leaves the files of a change Place started: trusted
// launchers/ and launchers/previous/ and pending.json.
func (f placeFixture) pendingChange(t *testing.T) {
	t.Helper()
	trustDirs(t, f.p)
	require.NoError(t, WritePending(f.p, Pending{Version: "v1.1.0", SHA256: f.newSHA, PreviousSHA256: f.oldSHA, PlacedAt: placeTestNow}))
}

func (f placeFixture) request(version, running string) PlaceRequest {
	return PlaceRequest{
		Version:        version,
		SHA256:         f.newSHA,
		SourcePath:     f.sourcePath,
		RunningVersion: running,
		StewardExe:     testStewardExe,
	}
}

// assertNothingPlaced proves a refused placement left the running launcher,
// the launcher root and the guard alone.
func assertNothingPlaced(t *testing.T, f placeFixture, sp *recordingSpawner) {
	t.Helper()
	got, err := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, got, "fixed path must still hold the running launcher")
	_, err = os.Stat(f.p.Dir())
	assert.True(t, errors.Is(err, os.ErrNotExist), "nothing may be written under the launcher root")
	assert.NoFileExists(t, f.p.IncomingPath())
	assert.Empty(t, sp.spawned(), "no guard may start")
}

func TestPlace_PlacesStagesKeepsPreviousAndSpawnsGuard(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.NoError(t, err)

	staged, err := f.p.StagedPath("v1.1.0")
	require.NoError(t, err)
	stagedBytes, err := os.ReadFile(staged)
	require.NoError(t, err)
	assert.Equal(t, f.newBytes, stagedBytes, "launchers/<version>/ holds the new launcher")

	prevBytes, err := os.ReadFile(f.p.PreviousPath())
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, prevBytes, "launchers/previous/ holds the launcher that ran")

	fixed, err := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.newBytes, fixed, "the fixed path holds the new launcher")
	assert.NoFileExists(t, f.p.IncomingPath())

	pending, err := ReadPending(f.p)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, Pending{
		Version:         "v1.1.0",
		SHA256:          f.newSHA,
		PreviousVersion: "v1.0.0",
		PreviousSHA256:  f.oldSHA,
		PlacedAt:        placeTestNow,
	}, *pending)

	assert.Equal(t, []string{testStewardExe}, sp.spawned(), "the guard starts once, from the steward exe")
}

func TestPlace_RefusesWhileAChangeIsPending(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	inFlight := Pending{Version: "v1.0.5", SHA256: f.oldSHA, PreviousSHA256: f.oldSHA, PlacedAt: placeTestNow}
	require.NoError(t, WritePending(f.p, inFlight))

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrChangePending)

	got, err := ReadPending(f.p)
	require.NoError(t, err)
	assert.Equal(t, inFlight, *got, "the change in flight is untouched")
	fixed, err := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, fixed)
	_, err = os.Stat(f.p.PreviousPath())
	assert.True(t, errors.Is(err, os.ErrNotExist), "previous must not be overwritten")
	assert.Empty(t, sp.spawned())
}

func TestPlace_DowngradeRule(t *testing.T) {
	t.Run("older candidate is refused without authorization", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		err := Place(context.Background(), f.p, f.request("v0.9.0", "v1.0.0"), sp, fixedNow)
		require.ErrorIs(t, err, ErrDowngradeRefused)
		assertNothingPlaced(t, f, sp)
	})
	t.Run("older pre-release of the running version is refused", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		err := Place(context.Background(), f.p, f.request("v1.0.0-rc1", "v1.0.0"), sp, fixedNow)
		require.ErrorIs(t, err, ErrDowngradeRefused)
		assertNothingPlaced(t, f, sp)
	})
	t.Run("older candidate is placed with authorization", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		req := f.request("v0.9.0", "v1.0.0")
		req.DowngradeAuthorized = true
		err := Place(context.Background(), f.p, req, sp, fixedNow)
		require.NoError(t, err)
		fixed, err := os.ReadFile(f.p.LauncherPath)
		require.NoError(t, err)
		assert.Equal(t, f.newBytes, fixed)
		assert.Len(t, sp.spawned(), 1)
	})
	t.Run("a launcher that predates version reporting accepts any semantic candidate", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		err := Place(context.Background(), f.p, f.request("v0.1.0", ""), sp, fixedNow)
		require.NoError(t, err)
		pending, err := ReadPending(f.p)
		require.NoError(t, err)
		require.NotNil(t, pending)
		assert.Empty(t, pending.PreviousVersion)
		assert.Equal(t, f.oldSHA, pending.PreviousSHA256, "the hash still identifies the old launcher")
	})
	t.Run("a running version that cannot be compared needs authorization", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		err := Place(context.Background(), f.p, f.request("v1.1.0", "dev"), sp, fixedNow)
		require.ErrorIs(t, err, ErrDowngradeRefused)
		assertNothingPlaced(t, f, sp)
	})
}

// TestCheckDowngrade pins that the pre-download check applies the same rule
// Place does.
func TestCheckDowngrade(t *testing.T) {
	cases := []struct {
		candidate, running string
		authorized         bool
		want               error
	}{
		{"v1.1.0", "v1.0.0", false, nil},
		{"v1.0.0", "v1.0.0", false, nil},
		{"v0.9.0", "v1.0.0", false, ErrDowngradeRefused},
		{"v0.9.0", "v1.0.0", true, nil},
		{"v1.0.0-rc1", "v1.0.0", false, ErrDowngradeRefused},
		{"v0.1.0", "", false, nil},
		{"v1.1.0", "dev", false, ErrDowngradeRefused},
		{"v1.1.0", "dev", true, nil},
		{"latest", "v1.0.0", true, ErrInvalidVersion},
	}
	for _, tc := range cases {
		err := CheckDowngrade(tc.candidate, tc.running, tc.authorized)
		if tc.want == nil {
			assert.NoError(t, err, "%s over %q authorized=%v", tc.candidate, tc.running, tc.authorized)
			continue
		}
		assert.ErrorIs(t, err, tc.want, "%s over %q authorized=%v", tc.candidate, tc.running, tc.authorized)
	}
}

func TestPlace_NonSemanticCandidateRefused(t *testing.T) {
	for _, v := range []string{"latest", "", "1.2", "../v1.2.3", "v1.2.3/../../x"} {
		t.Run(v, func(t *testing.T) {
			f := newPlaceFixture(t)
			sp := &recordingSpawner{}
			req := f.request(v, "")
			req.DowngradeAuthorized = true // authorization never admits a non-version
			err := Place(context.Background(), f.p, req, sp, fixedNow)
			require.ErrorIs(t, err, ErrInvalidVersion)
			assertNothingPlaced(t, f, sp)
		})
	}
}

func TestPlace_SameVersionAndBytesIsAlreadyCurrent(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	require.NoError(t, os.WriteFile(f.p.LauncherPath, f.newBytes, 0o755))

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.1.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrAlreadyCurrent)

	_, statErr := os.Stat(f.p.Dir())
	assert.True(t, errors.Is(statErr, os.ErrNotExist), "nothing may be written under the launcher root")
	assert.Empty(t, sp.spawned())
}

func TestPlace_SameVersionDifferentBytesIsReplaced(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.1.0"), sp, fixedNow)
	require.NoError(t, err)
	fixed, err := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.newBytes, fixed)
	assert.Len(t, sp.spawned(), 1)
}

func TestPlace_SourceHashMismatchRefused(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	req := f.request("v1.1.0", "v1.0.0")
	req.SHA256 = sha256Hex([]byte("the bytes the signature covered"))

	err := Place(context.Background(), f.p, req, sp, fixedNow)
	require.ErrorIs(t, err, ErrHashMismatch)
	assertNothingPlaced(t, f, sp)
}

// TestPlace_SpawnFailureRestoresPreviousAndRemovesPending: a guard that could
// not be started, with no other guard running, ends the change. (A guard
// that holds guard.lock for the whole wait keeps it instead:
// TestPlace_GuardRunningKeepsTheRegistration.)
func TestPlace_SpawnFailureRestoresPreviousAndRemovesPending(t *testing.T) {
	f := newPlaceFixture(t)
	spawnErr := errors.New("systemctl start failed")
	sp := &recordingSpawner{err: spawnErr}

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, spawnErr)
	require.ErrorIs(t, err, ErrGuardStartFailed, "a guard that did not start is marked as such")
	require.NotErrorIs(t, err, ErrNoGuardCanRun)

	fixed, readErr := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, readErr)
	assert.Equal(t, f.oldBytes, fixed, "the running launcher is back at the fixed path")
	assert.NoFileExists(t, f.p.PendingPath(), "no pending change without a guard")
	assert.NoFileExists(t, f.p.IncomingPath())
	assert.Equal(t, []string{testStewardExe}, sp.spawned())
}

func TestEnsureGuard(t *testing.T) {
	t.Run("no pending change starts no guard", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		require.NoError(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe))
		assert.Empty(t, sp.spawned())
	})
	t.Run("a pending change starts the guard", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		f.pendingChange(t)
		require.NoError(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe))
		assert.Equal(t, []string{testStewardExe}, sp.spawned())
	})
	t.Run("a guard that already runs and took the change is fine", func(t *testing.T) {
		f := newPlaceFixture(t)
		f.pendingChange(t)
		pending, err := ReadPending(f.p)
		require.NoError(t, err)
		pending.RestartedAt = placeTestNow
		require.NoError(t, WritePending(f.p, *pending))
		sp := &recordingSpawner{onSpawn: func(n int) error { holdGuardLockOnce(t, f.p, n); return ErrGuardRunning }}
		require.NoError(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe))
		assert.Len(t, sp.spawned(), 1)
	})
	t.Run("a guard that holds the lock for the whole wait is fine", func(t *testing.T) {
		shortRunningGuardWait(t)
		f := newPlaceFixture(t)
		f.pendingChange(t)
		sp := &recordingSpawner{onSpawn: func(n int) error { holdGuardLockOnce(t, f.p, n); return ErrGuardRunning }}
		require.NoError(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe))
		assert.Len(t, sp.spawned(), 1, "a held guard.lock is not spawned over")
	})
	t.Run("a spawn failure is returned", func(t *testing.T) {
		f := newPlaceFixture(t)
		boom := errors.New("spawn failed")
		sp := &recordingSpawner{err: boom}
		f.pendingChange(t)
		require.ErrorIs(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe), boom)
	})
	t.Run("an unreadable pending marker is returned", func(t *testing.T) {
		f := newPlaceFixture(t)
		sp := &recordingSpawner{}
		require.NoError(t, os.MkdirAll(f.p.Dir(), 0o755))
		require.NoError(t, os.WriteFile(f.p.PendingPath(), []byte("{not json"), 0o600))
		require.Error(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe))
		assert.Empty(t, sp.spawned())
	})
}

// wrapMove replaces moveToFixedPath for one test with wrap(the real move).
func wrapMove(t *testing.T, wrap func(move func(Paths, string, string) error) func(Paths, string, string) error) {
	t.Helper()
	orig := moveToFixedPath
	moveToFixedPath = wrap(orig)
	t.Cleanup(func() { moveToFixedPath = orig })
}

func TestPlace_WritesPendingBeforeTheMove(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	var atMove *Pending
	var fixedAtMove []byte
	wrapMove(t, func(move func(Paths, string, string) error) func(Paths, string, string) error {
		return func(p Paths, src, want string) error {
			var err error
			atMove, err = ReadPending(p)
			require.NoError(t, err)
			fixedAtMove, err = os.ReadFile(p.LauncherPath)
			require.NoError(t, err)
			return move(p, src, want)
		}
	})

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.NoError(t, err)

	require.NotNil(t, atMove, "pending.json must exist when the launcher is moved into the fixed path")
	assert.Equal(t, Pending{
		Version:         "v1.1.0",
		SHA256:          f.newSHA,
		PreviousVersion: "v1.0.0",
		PreviousSHA256:  f.oldSHA,
		PlacedAt:        placeTestNow,
	}, *atMove)
	assert.Equal(t, f.oldBytes, fixedAtMove, "the old launcher is still at the fixed path when the intent is recorded")
}

// errCrash stands for the steward process ending right after the move.
var errCrash = errors.New("steward died right after the move")

func TestPlace_CrashAfterTheMoveLeavesAGuardableChange(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	wrapMove(t, func(move func(Paths, string, string) error) func(Paths, string, string) error {
		return func(p Paths, src, want string) error {
			if err := move(p, src, want); err != nil {
				return err
			}
			panic(errCrash)
		}
	})

	var placeErr error
	func() {
		defer func() {
			if r := recover(); r != nil && r != errCrash {
				panic(r)
			}
		}()
		placeErr = Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	}()
	require.NoError(t, placeErr, "Place must have stopped inside the move")

	fixed, err := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.newBytes, fixed)
	assert.Empty(t, sp.spawned(), "the crash came before the guard was started")
	pending, err := ReadPending(f.p)
	require.NoError(t, err)
	require.NotNil(t, pending, "the new launcher at the fixed path is recorded as a pending change")
	assert.Equal(t, f.newSHA, pending.SHA256)
	assert.Equal(t, f.oldSHA, pending.PreviousSHA256)

	// The next steward start hands the change to a guard.
	next := &recordingSpawner{}
	require.NoError(t, EnsureGuard(context.Background(), f.p, next, testStewardExe))
	assert.Equal(t, []string{testStewardExe}, next.spawned())
}

func TestPlace_MoveFailureRemovesPending(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	// A non-empty directory where the incoming copy goes makes the move into
	// the fixed path fail on every OS and for root.
	require.NoError(t, os.MkdirAll(filepath.Join(f.p.IncomingPath(), "blocker"), 0o755))

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNoGuardCanRun, "a failed placement step is not a missing guard")
	require.NotErrorIs(t, err, ErrGuardStartFailed, "a failed placement step is not a guard start")

	fixed, readErr := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, readErr)
	assert.Equal(t, f.oldBytes, fixed, "the running launcher stays at the fixed path")
	assert.NoFileExists(t, f.p.PendingPath(), "a change that was never moved is not pending")
	assert.Empty(t, sp.spawned())
}

func TestPlace_NoGuardPossibleChangesNothing(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{preflightErr: ErrUnsupported}

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrUnsupported)
	require.ErrorIs(t, err, ErrNoGuardCanRun, "a Preflight refusal is marked as no guard can run")
	require.NotErrorIs(t, err, ErrGuardStartFailed)

	assert.Equal(t, []string{testStewardExe}, sp.preflighted(), "Place asks the mechanism with the guard exe")
	assertNothingPlaced(t, f, sp)
	assert.NoFileExists(t, f.p.PendingPath())
}

func TestPlace_PreflightsBeforeTheGuardStarts(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.NoError(t, err)
	assert.Equal(t, []string{testStewardExe}, sp.preflighted())
	assert.Equal(t, []string{testStewardExe}, sp.spawned())
}

func TestEnsureGuard_PreflightFailureStartsNoGuard(t *testing.T) {
	f := newPlaceFixture(t)
	boom := errors.New("systemctl missing")
	sp := &recordingSpawner{preflightErr: boom}
	f.pendingChange(t)

	err := EnsureGuard(context.Background(), f.p, sp, testStewardExe)
	require.ErrorIs(t, err, boom)
	require.ErrorIs(t, err, ErrNoGuardCanRun)
	assert.Equal(t, []string{testStewardExe}, sp.preflighted())
	assert.Empty(t, sp.spawned())
}

// TestEnsureGuard_UntrustedRootStartsNoGuard: a pending change on a launcher
// root another account could change starts no guard.
func TestEnsureGuard_UntrustedRootStartsNoGuard(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	f.pendingChange(t)
	require.NoError(t, os.RemoveAll(filepath.Join(f.p.Root, "versions")))

	require.ErrorIs(t, EnsureGuard(context.Background(), f.p, sp, testStewardExe), ErrUntrustedDir)
	assert.Empty(t, sp.preflighted())
	assert.Empty(t, sp.spawned())
}
