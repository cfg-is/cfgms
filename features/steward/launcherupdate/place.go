// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/pkg/version"
)

var (
	// ErrChangePending is returned while pending.json records a launcher change
	// that its guard has not committed or rolled back yet.
	ErrChangePending = errors.New("launcherupdate: a launcher change is already pending")
	// ErrDowngradeRefused is returned for a candidate older than the running
	// launcher (or one that cannot be compared with it) when the rollout did not
	// authorize a rollback (ADR-013 Amendment 1, point 3).
	ErrDowngradeRefused = errors.New("launcherupdate: launcher downgrade not authorized")
	// ErrAlreadyCurrent is returned when the fixed path already holds the
	// requested version with the requested bytes. Nothing was changed.
	ErrAlreadyCurrent = errors.New("launcherupdate: launcher is already current")
)

// PlaceRequest is one verified launcher to place. The caller has already
// verified the publisher signature over SHA256 and the version, platform and
// arch it asked for; Place checks that SourcePath still has that SHA-256.
type PlaceRequest struct {
	// Version is the candidate launcher's semantic version.
	Version string
	// SHA256 is the lowercase hex SHA-256 the publisher signature covers.
	SHA256 string
	// SourcePath is the downloaded candidate.
	SourcePath string
	// RunningVersion is the version of the launcher that runs now; empty for a
	// launcher that predates version reporting, which admits any semantic
	// candidate. A non-empty RunningVersion that is not a semantic version
	// cannot be compared, so Place treats it like a newer running launcher and
	// refuses the candidate unless DowngradeAuthorized is set.
	RunningVersion string
	// StewardExe is the steward binary the guard runs from.
	StewardExe string
	// DowngradeAuthorized admits a candidate older than RunningVersion (or one
	// that cannot be compared with it).
	DowngradeAuthorized bool
}

// moveToFixedPath is putAtFixedPath. Tests wrap it to observe the files at the
// moment of the move and to stop the process right after it.
var moveToFixedPath = putAtFixedPath

// Place stages a verified launcher under <Root>/launchers/<version>/, keeps a
// copy of the running launcher as <Root>/launchers/previous/, writes
// pending.json, moves the new launcher into the fixed path and starts the guard
// (ADR-013 Amendment 1, point 5).
//
// Before it writes anything, Place asks the spawner whether a guard can run on
// this host (GuardSpawner.Preflight) and, once launchers/ exists, refuses a
// launcher root another account could change (the guard's own check).
//
// pending.json records the intent before the move, so a crash at any point
// after the move leaves a change that EnsureGuard hands to a guard at the next
// steward start; a crash before the move leaves pending.json with the old bytes
// still at the fixed path, and the guard's rollback to previous restores the
// same bytes. If the move fails, pending.json is removed; if the move may have
// left the fixed path empty, previous is put back, and when even that fails
// pending.json stays and a guard is started to retry the restore. If the guard cannot
// be started, the previous launcher is put back and then pending.json is
// removed, so a new launcher never stays at the fixed path without a guard.
func Place(ctx context.Context, p Paths, req PlaceRequest, spawner GuardSpawner, now func() time.Time) error {
	if err := checkPlaceable(p, req); err != nil {
		return err
	}
	// Learn that no guard can run before anything is written.
	if err := spawner.Preflight(req.StewardExe); err != nil {
		return fmt.Errorf("launcherupdate: no launcher guard can run: %w", err)
	}
	staged, err := stageCandidate(p, req)
	if err != nil {
		return err
	}
	prevSHA, err := keepPrevious(p)
	if err != nil {
		return err
	}
	pending := Pending{
		Version:         req.Version,
		SHA256:          req.SHA256,
		PreviousVersion: req.RunningVersion,
		PreviousSHA256:  prevSHA,
		PlacedAt:        now(),
	}
	if err := WritePending(p, pending); err != nil {
		return fmt.Errorf("launcherupdate: write pending change: %w", err)
	}
	if err := moveToFixedPath(p, staged, req.SHA256); err != nil {
		if errors.Is(err, ErrFixedPathMayBeEmpty) {
			return recoverEmptyFixedPath(ctx, p, prevSHA, err, spawner, req.StewardExe)
		}
		return withdrawPending(p, err)
	}
	if err := spawner.Spawn(ctx, req.StewardExe); err != nil {
		return restorePrevious(p, prevSHA, fmt.Errorf("launcherupdate: start launcher guard: %w", err))
	}
	return nil
}

// EnsureGuard starts the guard when a launcher change is pending, for a
// steward that starts while its guard is gone (for example after a reboot). A
// guard that already runs is not an error; a second guard exits on its own
// when another one holds the guard lock.
func EnsureGuard(ctx context.Context, p Paths, spawner GuardSpawner, stewardExe string) error {
	pending, err := ReadPending(p)
	if err != nil {
		return fmt.Errorf("launcherupdate: read pending change: %w", err)
	}
	if pending == nil {
		return nil
	}
	// The guard acts on these directories as SYSTEM or root: never start one
	// on a launcher root another account could change.
	if err := checkTrustedDirs(p); err != nil {
		return err
	}
	if err := spawner.Preflight(stewardExe); err != nil {
		return fmt.Errorf("launcherupdate: no launcher guard can run: %w", err)
	}
	if err := spawner.Spawn(ctx, stewardExe); err != nil && !errors.Is(err, ErrGuardRunning) {
		return fmt.Errorf("launcherupdate: start launcher guard: %w", err)
	}
	return nil
}

// checkPlaceable refuses a candidate while a change is pending, a candidate
// that is not a semantic version, an unauthorized downgrade, and a candidate
// the fixed path already holds.
func checkPlaceable(p Paths, req PlaceRequest) error {
	pending, err := ReadPending(p)
	if err != nil {
		return fmt.Errorf("launcherupdate: read pending change: %w", err)
	}
	if pending != nil {
		return fmt.Errorf("%w (version %s)", ErrChangePending, pending.Version)
	}
	if err := checkDowngrade(req); err != nil {
		return err
	}
	return checkAlreadyCurrent(p, req)
}

// CheckDowngrade applies Place's downgrade rule to a candidate version before
// anything is downloaded: it returns ErrDowngradeRefused for a candidate older
// than running (or one that cannot be compared with it) unless authorized, and
// ErrInvalidVersion for a candidate that is not a semantic version.
func CheckDowngrade(candidate, running string, authorized bool) error {
	return checkDowngrade(PlaceRequest{Version: candidate, RunningVersion: running, DowngradeAuthorized: authorized})
}

// checkDowngrade applies ADR-013 Amendment 1, point 3. An empty running
// version (a launcher that predates version reporting) admits any semantic
// candidate. A running version that is not semantic cannot be compared, so it
// is treated like an older candidate and needs the rollout's authorization.
func checkDowngrade(req PlaceRequest) error {
	if !version.IsSemantic(req.Version) {
		return fmt.Errorf("%w: %q", ErrInvalidVersion, req.Version)
	}
	if req.RunningVersion == "" || req.DowngradeAuthorized {
		return nil
	}
	cmp, err := version.CompareSemantic(req.Version, req.RunningVersion)
	if err != nil {
		return fmt.Errorf("%w: running launcher version %q cannot be compared", ErrDowngradeRefused, req.RunningVersion)
	}
	if cmp < 0 {
		return fmt.Errorf("%w: %s is older than the running %s", ErrDowngradeRefused, req.Version, req.RunningVersion)
	}
	return nil
}

// checkAlreadyCurrent reports ErrAlreadyCurrent when the running launcher has
// the candidate's version and the fixed path holds the candidate's bytes.
func checkAlreadyCurrent(p Paths, req PlaceRequest) error {
	if req.RunningVersion == "" {
		return nil
	}
	if cmp, err := version.CompareSemantic(req.Version, req.RunningVersion); err != nil || cmp != 0 {
		return nil
	}
	got, err := FileSHA256(p.LauncherPath)
	if err == nil && got == req.SHA256 {
		return ErrAlreadyCurrent
	}
	return nil
}

// stageCandidate checks the candidate's SHA-256 before it writes anything,
// copies it into <Root>/launchers/<version>/ and checks the SHA-256 of the
// bytes it wrote, returning the staged path. A mismatch after the copy (the
// source changed in between) removes the staged copy.
func stageCandidate(p Paths, req PlaceRequest) (string, error) {
	got, err := FileSHA256(req.SourcePath)
	if err != nil {
		return "", fmt.Errorf("launcherupdate: hash downloaded launcher: %w", err)
	}
	if got != req.SHA256 {
		return "", fmt.Errorf("%w: have %s, want %s", ErrHashMismatch, got, req.SHA256)
	}
	staged, err := prepareStageDir(p, req.Version)
	if err != nil {
		return "", err
	}
	got, err = copyExecutable(req.SourcePath, staged)
	if err != nil {
		return "", fmt.Errorf("launcherupdate: stage launcher: %w", err)
	}
	if got != req.SHA256 {
		_ = os.Remove(staged)
		return "", fmt.Errorf("%w: have %s, want %s", ErrHashMismatch, got, req.SHA256)
	}
	return staged, nil
}

// keepPrevious copies the launcher at the fixed path to
// <Root>/launchers/previous/ and returns the copy's SHA-256.
func keepPrevious(p Paths) (string, error) {
	sum, err := copyExecutable(p.LauncherPath, p.PreviousPath())
	if err != nil {
		return "", fmt.Errorf("launcherupdate: keep a copy of the running launcher: %w", err)
	}
	return sum, nil
}

// withdrawPending removes pending.json after a move that left the fixed path
// as it was. It returns cause joined with any removal failure.
func withdrawPending(p Paths, cause error) error {
	if err := RemovePending(p); err != nil {
		return errors.Join(cause, fmt.Errorf("launcherupdate: remove pending change: %w", err))
	}
	return cause
}

// recoverEmptyFixedPath handles a move that may have left the fixed path
// empty: it puts launchers/previous/ back and ends the change. When even that
// fails, pending.json stays and a guard is started, whose rollback retries
// the restore and restarts the service.
func recoverEmptyFixedPath(ctx context.Context, p Paths, prevSHA string, cause error, spawner GuardSpawner, stewardExe string) error {
	err := putAtFixedPath(p, p.PreviousPath(), prevSHA)
	if err == nil {
		return withdrawPending(p, cause)
	}
	cause = errors.Join(cause, fmt.Errorf("launcherupdate: restore previous launcher: %w", err))
	if err := spawner.Spawn(ctx, stewardExe); err != nil && !errors.Is(err, ErrGuardRunning) {
		return errors.Join(cause, fmt.Errorf("launcherupdate: start launcher guard: %w", err))
	}
	return cause
}

// restorePrevious puts <Root>/launchers/previous/ back at the fixed path and
// then removes pending.json, after a placement that could not be guarded. When
// the restore itself fails, pending.json stays so that EnsureGuard starts a
// guard for the new launcher at the next steward start. It returns cause
// joined with any restore failure.
func restorePrevious(p Paths, prevSHA string, cause error) error {
	if err := putAtFixedPath(p, p.PreviousPath(), prevSHA); err != nil {
		return errors.Join(cause, fmt.Errorf("launcherupdate: restore previous launcher: %w", err))
	}
	return withdrawPending(p, cause)
}

// prepareStageDir creates launchers/ and launchers/previous/, refuses a
// launcher root another account could change (checkTrustedDirs, the check the
// guard makes before it acts), then creates launchers/<version>/ and returns
// the staged launcher's path in it.
func prepareStageDir(p Paths, version string) (string, error) {
	staged, err := p.StagedPath(version)
	if err != nil {
		return "", err
	}
	if err := ensureDirs0755(p.Dir()); err != nil {
		return "", err
	}
	// launchers\ gets its private ACL (Windows) before anything is created
	// in it, so everything below inherits it.
	if err := securePrivateDir(p.Dir()); err != nil {
		return "", fmt.Errorf("launcherupdate: secure %s: %w", p.Dir(), err)
	}
	previous := filepath.Dir(p.PreviousPath())
	if err := ensureDirs0755(previous); err != nil {
		return "", err
	}
	// previous\ gets the private ACL and owner explicitly too (Windows): a
	// directory takes its owner from the creating token, not from launchers\,
	// and the guard trusts only a SYSTEM or Administrators owner.
	if err := securePrivateDir(previous); err != nil {
		return "", fmt.Errorf("launcherupdate: secure %s: %w", previous, err)
	}
	if err := checkTrustedDirs(p); err != nil {
		return "", err
	}
	if err := ensureDirs0755(filepath.Dir(staged)); err != nil {
		return "", err
	}
	return staged, nil
}

// ensureDirs0755 creates each dir with mode 0755 whatever the umask is,
// because the guard refuses to act on a launcher directory that is group or
// other writable.
func ensureDirs0755(dirs ...string) error {
	for _, dir := range dirs {
		// #nosec G301 -- launcher directories must stay traversable like versions/.
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("launcherupdate: create %s: %w", filepath.Base(dir), err)
		}
		// #nosec G302 -- see above; Chmod undoes a permissive umask.
		if err := os.Chmod(dir, 0o755); err != nil {
			return fmt.Errorf("launcherupdate: set mode of %s: %w", filepath.Base(dir), err)
		}
	}
	return nil
}
