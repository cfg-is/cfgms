// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

const (
	// startWait bounds the wait for the started job to take job.lock.
	startWait = 30 * time.Second
	// endWait bounds the wait for a job of a failed removal to end.
	endWait = 30 * time.Second
	// cleanupTimeout bounds the removal of what a Start that failed had made.
	cleanupTimeout = time.Minute
)

// ErrRemovalRunning is returned by Withdraw while a job runs.
var ErrRemovalRunning = errors.New("a removal of the agent is running")

// starting is held while a removal is started or discarded. The connected
// steward and its report-only link each have a Starter in one process.
var starting = make(chan struct{}, 1)

// joins counts the requests that joined a running job. starting guards it.
var joins uint64

// lockStarting takes starting; the returned function gives it back.
func lockStarting(ctx context.Context) (func(), error) {
	select {
	case starting <- struct{}{}:
		return func() { <-starting }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("removaljob: wait for another start of a removal: %w", ctx.Err())
	}
}

// Starter is the steward's side of a removal. It implements
// commands.Remover. The starts of one process are made one at a time.
//
// A request that joins a running job keeps that job's execution id: the job
// reports that one. The controller keeps one id for an open removal.
type Starter struct {
	// Folder is DefaultFolder in production, Job NewJob of it.
	Folder string
	Job    Job
	// Exe is the path of the running steward.
	Exe string
	// ControllerURL is the https base of the controller's REST API.
	ControllerURL string
	// CertStoreDir is the absolute path of the steward's identity folder.
	CertStoreDir string
	// InstallerCAPath is the installer's CA file, absolute, "" for none. The job
	// has not the environment that may name it.
	InstallerCAPath string
	// StewardID reads the steward ID of the identity stored in CertStoreDir. It
	// is required: the job removes nothing for another one.
	StewardID func() (string, error)
	// Check returns why the removal cannot run on this device, before anything
	// is changed. It is required.
	Check func() error
	// StartWait and EndWait override the waits of 30 s; zero means the default.
	StartWait time.Duration
	EndWait   time.Duration
	// Log may be nil.
	Log logging.Logger
}

// Start checks that the removal can run and starts its job, or uses the one
// that already runs. The caller calls release after it reported the start: the
// job then goes on without waiting any longer. Or it calls discard, before
// release, to take the removal back: the job that this Start made is removed. A
// discard does nothing to a job that this Start or a later one joined, and
// returns stewardremoval.ErrStillRunning then. A device
// that cannot run the job gives an error that wraps
// stewardremoval.ErrUnsupported. A Start that fails leaves no registration and
// no folder of its own.
func (s *Starter) Start(ctx context.Context, executionID string) (release func(), discard func() error, err error) {
	if !stewardremoval.ValidExecutionID(executionID) {
		return nil, nil, errors.New("removaljob: invalid execution id")
	}
	ctx, cancel := context.WithTimeout(ctx, stewardremoval.StartTimeout)
	defer cancel()
	unlock, err := lockStarting(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	running, err := s.joinRunning(ctx)
	if err != nil {
		return nil, nil, err
	}
	if running {
		joins++
		return s.release, func() error { return stewardremoval.ErrStillRunning }, nil
	}
	joinsBefore := joins
	stewardID, err := s.preflight()
	if err != nil {
		return nil, nil, err
	}
	if err := s.prepare(ctx); err != nil {
		return nil, nil, err
	}
	if err := s.launch(ctx, executionID, stewardID); err != nil {
		return nil, nil, errors.Join(err, s.discard(ctx))
	}
	return s.release, func() error { return s.discardOwn(joinsBefore) }, nil
}

// discardOwn discards the job of a Start, unless a request joined it since.
func (s *Starter) discardOwn(joinsBefore uint64) error {
	unlock, err := lockStarting(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	if joins != joinsBefore {
		return stewardremoval.ErrStillRunning
	}
	return s.discard(context.Background())
}

// joinRunning reports whether a job runs whose removal this request can join.
// A job that is ending is waited for instead.
func (s *Starter) joinRunning(ctx context.Context) (bool, error) {
	held, err := lockHeld(ctx, s.Folder)
	if err != nil || !held {
		return false, err
	}
	if !ending(s.Folder) {
		return true, nil
	}
	free, err := waitFor(ctx, orDefault(s.EndWait, endWait), func() (bool, error) {
		held, err := lockHeld(ctx, s.Folder)
		return !held, err
	})
	if err != nil {
		return false, err
	}
	if !free {
		return false, errors.New("removaljob: the job of an earlier removal is still ending; try again later")
	}
	return false, nil
}

// ending reports whether the job that holds the lock is past its removal: it
// recorded a failure, or it has deleted its marker.
func ending(folder string) bool {
	m, err := loadMarker(folder)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	return m.State == StateFailed
}

// preflight is every check that changes nothing. It returns the steward ID of
// the stored identity.
func (s *Starter) preflight() (string, error) {
	if _, err := stewardremoval.BuildReportURL(s.ControllerURL); err != nil {
		return "", fmt.Errorf("the controller's HTTPS address is not known, so the removal could not be reported: %w", err)
	}
	stewardID, err := s.storedStewardID()
	if err != nil {
		return "", err
	}
	if s.Check == nil {
		return "", errors.New("removaljob: no check of the device is set")
	}
	if err := s.Check(); err != nil {
		return "", err
	}
	if err := s.Job.Available(); err != nil {
		return "", fmt.Errorf("%w: %w", stewardremoval.ErrUnsupported, err)
	}
	return stewardID, nil
}

// storedStewardID is the steward ID of the identity in CertStoreDir.
func (s *Starter) storedStewardID() (string, error) {
	if !validFolder(s.CertStoreDir) {
		return "", errors.New("removaljob: the identity folder is not known")
	}
	if s.StewardID == nil {
		return "", errors.New("removaljob: the stored identity cannot be read")
	}
	id, err := s.StewardID()
	if err != nil {
		return "", fmt.Errorf("removaljob: the stored identity cannot be read: %w", err)
	}
	if !validStewardID(id) {
		return "", errors.New("removaljob: the stored identity has no steward id")
	}
	return id, nil
}

// prepare removes what an earlier job left and creates the folder.
func (s *Starter) prepare(ctx context.Context) error {
	if err := errors.Join(s.Job.Stop(ctx), s.Job.Unregister(ctx)); err != nil {
		return fmt.Errorf("removaljob: remove the registration an earlier removal left: %w", err)
	}
	return createFolder(s.Folder)
}

// launch fills the folder, registers the job, starts it and waits until it
// holds job.lock.
func (s *Starter) launch(ctx context.Context, executionID, stewardID string) error {
	if err := copyProgram(s.Exe, s.Folder); err != nil {
		return err
	}
	err := saveMarker(s.Folder, Marker{
		Version: markerVersion, ExecutionID: executionID, ControllerURL: s.ControllerURL,
		CertStoreDir: s.CertStoreDir, StewardID: stewardID, InstallerCA: s.InstallerCAPath, AcceptedAt: time.Now().UTC(), State: StateAccepted,
	})
	if err != nil {
		return err
	}
	if err := s.Job.Register(ctx); err != nil {
		return fmt.Errorf("removaljob: register the job: %w", err)
	}
	if err := s.Job.Start(ctx); err != nil {
		return fmt.Errorf("removaljob: start the job: %w", err)
	}
	wait := orDefault(s.StartWait, startWait)
	running, err := waitFor(ctx, wait, func() (bool, error) { return lockHeld(ctx, s.Folder) })
	if err != nil {
		return err
	}
	if !running {
		return fmt.Errorf("removaljob: the job did not start within %s", wait)
	}
	return nil
}

// discard removes the marker, the registration and the folder. The marker goes
// first: a job that Stop does not end then removes nothing.
func (s *Starter) discard(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	marker := os.Remove(filepath.Join(s.Folder, markerName))
	if errors.Is(marker, fs.ErrNotExist) {
		marker = nil
	}
	return errors.Join(marker, s.Job.Stop(ctx), s.Job.Unregister(ctx), os.RemoveAll(s.Folder))
}

// release lets the job go on. It may be called more than once.
func (s *Starter) release() {
	// #nosec G304 -- fixed name in the job's folder
	f, err := os.OpenFile(filepath.Join(s.Folder, goName), os.O_WRONLY|os.O_CREATE, 0o600)
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		logger(s.Log).Warn("removaljob: the job was not released, it goes on after its wait",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// Withdraw removes the registration and the folder, for an uninstall by hand.
// While a job runs it changes nothing and returns ErrRemovalRunning. The job
// itself must not call it.
func (s *Starter) Withdraw(ctx context.Context) error {
	held, err := lockHeld(ctx, s.Folder)
	if err != nil {
		return err
	}
	if held {
		return ErrRemovalRunning
	}
	// A host that cannot run the job and has no folder of it has nothing to remove.
	if _, err := os.Lstat(s.Folder); errors.Is(err, fs.ErrNotExist) && s.Job.Available() != nil {
		return nil
	}
	return s.discard(ctx)
}

// IdentityFolder is the steward's identity folder as the marker of the job's
// folder records it.
func IdentityFolder(folder string) (string, error) {
	m, err := loadMarker(folder)
	return m.CertStoreDir, err
}

// waitFor polls done until it is true or limit has passed.
func waitFor(ctx context.Context, limit time.Duration, done func() (bool, error)) (bool, error) {
	deadline := time.Now().Add(limit)
	for {
		ok, err := done()
		if err != nil || ok {
			return ok, err
		}
		if !time.Now().Before(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func logger(l logging.Logger) logging.Logger {
	if l == nil {
		return logging.NewNoopLogger()
	}
	return l
}
