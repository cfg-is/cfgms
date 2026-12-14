// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// installAtFixedPath moves src (a verified launcher next to the fixed path, on
// its volume) into p.LauncherPath. Windows refuses to overwrite a running
// executable but allows renaming it, so the launcher at the fixed path is
// first renamed into p.AsideDir() under a unique name and src is then renamed
// into the fixed path. If that second rename fails, the aside file is renamed
// back. Older aside files no process runs any more are deleted afterwards.
//
// Between the two renames the fixed path is briefly empty; a service start in
// that instant fails and the SCM's recovery actions retry it.
func installAtFixedPath(p Paths, src string) error {
	_, err := os.Lstat(p.LauncherPath)
	if errors.Is(err, fs.ErrNotExist) {
		return renameRetrying(src, p.LauncherPath)
	}
	if err != nil {
		return err
	}
	aside, err := moveAside(p)
	if err != nil {
		return err
	}
	if err := renameRetrying(src, p.LauncherPath); err != nil {
		if restoreErr := renameRetrying(aside, p.LauncherPath); restoreErr != nil {
			return fmt.Errorf("%w: %s: move new launcher in: %w; restore the previous launcher from %s: %w",
				ErrFixedPathMayBeEmpty, p.LauncherPath, err, aside, restoreErr)
		}
		return fmt.Errorf("move new launcher into the fixed path (previous launcher restored): %w", err)
	}
	pruneAside(p, aside)
	return nil
}

// renameRetryBudget bounds how long one rename is retried. A scanner or
// backup agent can hold a fresh executable open for seconds.
var renameRetryBudget = 20 * time.Second

const renameRetryPoll = 100 * time.Millisecond

// renameRetrying renames on one volume, retrying for up to renameRetryBudget
// while another process holds the file (sharing, lock or access-denied
// errors). Any other error returns at once.
func renameRetrying(from, to string) error {
	deadline := time.Now().Add(renameRetryBudget)
	for {
		err := os.Rename(from, to)
		if err == nil || !isTransientRenameError(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(renameRetryPoll)
	}
}

func isTransientRenameError(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
		errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// moveAside renames the launcher at the fixed path to
// <AsideDir>\<name>.<unixnano>.old and returns that path.
func moveAside(p Paths) (string, error) {
	dir := p.AsideDir()
	// #nosec G301 -- under the launcher root, traversable like versions/.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}
	base := filepath.Base(p.LauncherPath)
	stamp := time.Now().UnixNano()
	aside := filepath.Join(dir, fmt.Sprintf("%s.%d.old", base, stamp))
	for {
		if _, err := os.Lstat(aside); errors.Is(err, fs.ErrNotExist) {
			break
		}
		stamp++
		aside = filepath.Join(dir, fmt.Sprintf("%s.%d.old", base, stamp))
	}
	if err := renameRetrying(p.LauncherPath, aside); err != nil {
		return "", fmt.Errorf("rename the current launcher aside: %w", err)
	}
	return aside, nil
}

// pruneAside deletes the launcher's aside files other than keep. A launcher
// still running from one cannot be deleted; that error is ignored and the
// file goes on a later change.
func pruneAside(p Paths, keep string) {
	entries, err := os.ReadDir(p.AsideDir())
	if err != nil {
		return
	}
	base := filepath.Base(p.LauncherPath)
	for _, e := range entries {
		path := filepath.Join(p.AsideDir(), e.Name())
		if e.IsDir() || path == keep || !isAsideName(base, e.Name()) {
			continue
		}
		_ = os.Remove(path)
	}
}

// isAsideName reports whether name is an aside file of the launcher base.
func isAsideName(base, name string) bool {
	return strings.HasPrefix(name, base+".") && strings.HasSuffix(name, ".old")
}
