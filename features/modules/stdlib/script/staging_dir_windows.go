// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package script

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/security"
)

// stagingParent readies base for a new staging directory under the staging
// lock and returns the directory to create it in. For the system context that
// is base, secured with security.EnsureAdminOnlyStagingBase, which checks the
// base and never opens another run's directory in it. For a directory shared
// with runAs it is this process's own subdirectory of the user staging base
// (processStager, sharedDirs.prepare).
func stagingParent(base string, runAs *ExecutionUser) (string, error) {
	if runAs == nil {
		if err := security.EnsureAdminOnlyStagingBase(base); err != nil {
			return "", fmt.Errorf("secure script staging directory: %w", err)
		}
		return base, nil
	}
	s, err := processStager()
	if err != nil {
		return "", err
	}
	parent, err := s.prepare(base)
	if err != nil {
		return "", err
	}
	// Refuse a user with no SID before anything is created for it: the share
	// would fail after the directory exists, and its removal runs in the
	// background.
	if runAs.SID == "" {
		return "", errors.New("share staging directory: the user has no SID")
	}
	return parent, nil
}

// PrepareUserStagingBase creates the user staging base
// %ProgramData%\cfgms\script-user-staging when it is missing, checks it
// (secureBase), and starts removing the subdirectories of processes that no
// longer run. The steward calls it at start, after the data-directory check;
// every logged_in_user staging call does the same again.
func PrepareUserStagingBase() error {
	s, err := processStager()
	if err != nil {
		return err
	}
	windowsStagingMu.Lock()
	defer windowsStagingMu.Unlock()
	base := platformUserStagingBase()
	if err := secureBase(base); err != nil {
		return err
	}
	s.sweepGone(base)
	return nil
}

// shareStagingDir is ShareWithUser on Windows: runAs's SID gets read and
// execute on dir and everything below it (security.GrantUserReadExecute).
func shareStagingDir(dir string, runAs *ExecutionUser) error {
	if runAs.SID == "" {
		return errors.New("share staging directory: the user has no SID")
	}
	if err := security.GrantUserReadExecute(dir, runAs.SID); err != nil {
		return fmt.Errorf("share staging directory: %w", err)
	}
	return nil
}

// sharedDirRemover marks dir, a new shared staging directory, live and returns
// its remove function (sharedDirs.track).
func sharedDirRemover(dir string) func() {
	s, err := processStager()
	if err != nil {
		// stagingParent succeeded, so the stager exists; never reached.
		return lockedRemover(dir)
	}
	return s.track(dir)
}

// sharedRemoveWait bounds how long removing a shared staging directory may
// hold up its caller. The session user can keep a file open, or hold an
// opportunistic lock that makes the steward's open for delete wait until the
// user lets go.
const sharedRemoveWait = 5 * time.Second

// maxRemovalWorkers caps the background removals running at once. A removal
// stuck on a held file keeps its worker; beyond the cap, directories are left
// for a later sweep.
const maxRemovalWorkers = 4

var (
	// errRemoveTimedOut reports a task still running after sharedRemoveWait.
	errRemoveTimedOut = errors.New("did not finish in time")
	// errTaskBusy reports a task that was not started: one for the same path
	// is still running, or every removal worker is busy.
	errTaskBusy = errors.New("not started: a removal of this path is still running, or every removal worker is busy")
)

// processStager returns the sharedDirs of this process, identified by its pid
// and creation time.
var processStager = sync.OnceValues(func() (*sharedDirs, error) {
	id, err := currentProcessID()
	if err != nil {
		return nil, fmt.Errorf("identify this process for script staging: %w", err)
	}
	return newSharedDirs(id), nil
})

// sharedDirs stages directories shared with the logged-in user for one
// process. Every process that stages (the steward, the script module binary)
// works in its own subdirectory of the user staging base, named from its
// processID, and removes only that subdirectory's entries, and the
// subdirectories of processes that provably no longer run. live holds the
// directories its runs are using; busy the paths a removal is running for;
// workers counts the running removals.
type sharedDirs struct {
	self    processID
	mu      sync.Mutex
	live    map[string]bool
	busy    map[string]bool
	workers int
}

func newSharedDirs(self processID) *sharedDirs {
	return &sharedDirs{self: self, live: map[string]bool{}, busy: map[string]bool{}}
}

// prepare secures the user staging base and this process's subdirectory of it
// (both admin-only, created when missing): security.EnsureUserReadableBase
// checks the base with every process subdirectory and run directory in it, and
// security.EnsureUserStagingProcessDir this process's subdirectory. It then
// starts removing what no run uses in that subdirectory and the subdirectories
// of processes that no longer run, and returns the subdirectory. The caller
// holds the staging lock.
func (s *sharedDirs) prepare(base string) (string, error) {
	if err := secureBase(base); err != nil {
		return "", err
	}
	own := filepath.Join(base, s.self.dirName())
	if err := security.EnsureUserStagingProcessDir(own); err != nil {
		return "", fmt.Errorf("secure user script staging directory: %w", err)
	}
	s.sweepOwn(own)
	s.sweepGone(base)
	return own, nil
}

// secureBase creates the user staging base admin-only when it is missing and
// checks it (security.EnsureUserReadableBase). It lives in the admin-only
// steward data directory, so no other user can have created anything at its
// path; a reparse point or any other untrusted object there is refused.
// security.VerifyAdminOnlyPath then proves that no directory on the way to it
// lets anyone but an administrator replace it, so a data directory that was
// missing or opened up is refused too.
func secureBase(base string) error {
	if err := security.EnsureUserReadableBase(base); err != nil {
		return fmt.Errorf("secure user script staging directory: %w", err)
	}
	if err := security.VerifyAdminOnlyPath(base); err != nil {
		return fmt.Errorf("secure user script staging directory: %w", err)
	}
	return nil
}

// discardShared removes dir, a shared staging directory whose sharing failed
// after access may have been granted, through a capped removal worker without
// waiting; when none is free a later sweep of this process's subdirectory
// removes it, since dir is not live.
func discardShared(dir string) {
	s, err := processStager()
	if err != nil {
		return
	}
	s.begin(dir, func() error { return removeAllLogged(dir) })
}

// track marks dir live and returns its remove function: removal by a capped
// background worker without the staging lock, waited for at most
// sharedRemoveWait. A removal that fails, times out or cannot start is logged
// and left to a later sweep; dir is no longer live either way. Calls after the
// first do nothing.
func (s *sharedDirs) track(dir string) func() {
	s.setLive(dir, true)
	var once sync.Once
	return func() { once.Do(func() { s.remove(dir) }) }
}

// remove ends dir's life and starts its removal in one step, so no sweep
// starts a second removal of it in between, then waits for the removal.
func (s *sharedDirs) remove(dir string) {
	s.mu.Lock()
	delete(s.live, dir)
	done := s.beginLocked(dir, func() error { return removeAllLogged(dir) })
	s.mu.Unlock()
	err := waitFor(done, sharedRemoveWait)
	if errors.Is(err, errRemoveTimedOut) || errors.Is(err, errTaskBusy) {
		logStagingRemoveFailure(dir, err)
	}
}

func (s *sharedDirs) setLive(dir string, live bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if live {
		s.live[dir] = true
		return
	}
	delete(s.live, dir)
}

// begin starts the removal fn of path key on a background worker and returns
// a channel that receives its result, unless key is a live directory, a
// removal of key is still running, or maxRemovalWorkers removals are running;
// then it returns nil and key is left for a later sweep. A stuck removal holds
// only its own key and worker.
func (s *sharedDirs) begin(key string, fn func() error) <-chan error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.beginLocked(key, fn)
}

// beginLocked is begin for a caller that holds s.mu.
func (s *sharedDirs) beginLocked(key string, fn func() error) <-chan error {
	if s.busy[key] || s.live[key] || s.workers >= maxRemovalWorkers {
		return nil
	}
	s.busy[key] = true
	s.workers++
	done := make(chan error, 1)
	go func() {
		err := fn()
		s.end(key)
		done <- err
	}()
	return done
}

func (s *sharedDirs) end(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, key)
	s.workers--
}

// waitFor returns the result received on done, errTaskBusy for a nil done, or
// errRemoveTimedOut once wait has passed; the task then goes on in the
// background.
func waitFor(done <-chan error, wait time.Duration) error {
	if done == nil {
		return errTaskBusy
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return errRemoveTimedOut
	}
}

// sweepOwn starts removing every entry of own, this process's subdirectory,
// that no run uses. The caller holds the staging lock, so no entry is created
// while own is listed.
func (s *sharedDirs) sweepOwn(own string) {
	entries, err := os.ReadDir(own)
	if err != nil {
		logStagingRemoveFailure(own, err)
		return
	}
	for _, e := range entries {
		p := filepath.Join(own, e.Name())
		s.begin(p, func() error { return removeAllLogged(p) })
	}
}

// sweepGone starts removing the subdirectory of base of every other process
// that provably no longer runs. Entries not named for a process are left.
func (s *sharedDirs) sweepGone(base string) {
	entries, err := os.ReadDir(base)
	if err != nil {
		logStagingRemoveFailure(base, err)
		return
	}
	for _, e := range entries {
		id, ok := parseProcessDirName(e.Name())
		if !ok || id == s.self || !id.gone() {
			continue
		}
		p := filepath.Join(base, e.Name())
		s.begin(p, func() error { return removeAllLogged(p) })
	}
}

// removeAllLogged removes path and everything below it, logging a failure.
func removeAllLogged(path string) error {
	err := os.RemoveAll(path)
	if err != nil {
		logStagingRemoveFailure(path, err)
	}
	return err
}

// logStagingRemoveFailure logs that path, under the user staging base, could
// not be removed or listed now; a later staging call retries.
func logStagingRemoveFailure(path string, err error) {
	stagingLogger().Warn("Could not clean up the user script staging directory now; a later run retries",
		"path", logging.SanitizeLogValue(path),
		"error", logging.SanitizeLogValue(err.Error()))
}

func stagingLogger() logging.Logger {
	return logging.ForModule("script").WithField("component", "staging")
}

// processID identifies a process across pid reuse: its pid and its creation
// time (FILETIME, 100 ns intervals since 1601).
type processID struct {
	pid     uint32
	created int64
}

// stillActive is STILL_ACTIVE, the exit code of a process that has not ended.
const stillActive = 259

// dirName is the name of the process's subdirectory of the user staging base.
func (p processID) dirName() string {
	return "p" + strconv.FormatUint(uint64(p.pid), 10) + "-" + strconv.FormatInt(p.created, 10)
}

// parseProcessDirName returns the process a subdirectory name was made for by
// dirName; ok is false for any other name.
func parseProcessDirName(name string) (processID, bool) {
	pidText, createdText, ok := strings.Cut(strings.TrimPrefix(name, "p"), "-")
	if !ok {
		return processID{}, false
	}
	pid, err1 := strconv.ParseUint(pidText, 10, 32)
	created, err2 := strconv.ParseInt(createdText, 10, 64)
	id := processID{pid: uint32(pid), created: created}
	return id, err1 == nil && err2 == nil && id.dirName() == name
}

// currentProcessID returns this process's processID.
func currentProcessID() (processID, error) {
	created, err := processCreationTime(windows.CurrentProcess())
	if err != nil {
		return processID{}, err
	}
	return processID{pid: windows.GetCurrentProcessId(), created: created}, nil
}

func processCreationTime(h windows.Handle) (int64, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, err
	}
	return int64(created.HighDateTime)<<32 | int64(created.LowDateTime), nil
}

// gone reports whether process p provably no longer runs: no process has its
// pid, the process with its pid started at another time, or it has exited. A
// process that cannot be opened or queried for any other reason counts as
// running, so its subdirectory is kept.
func (p processID) gone() bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.pid)
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	created, err := processCreationTime(h)
	if err != nil {
		return false
	}
	if created != p.created {
		return true
	}
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code != stillActive
}
