// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// readJSON decodes the file at path into v. It reports false, with no error,
// when the file does not exist.
func readJSON(path string, v any) (bool, error) {
	raw, err := atomicfile.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return false, fmt.Errorf("launcherupdate: decode %s: %w", filepath.Base(path), err)
	}
	return true, nil
}

// writeJSON writes v to path through a synced sibling temp file and an atomic
// replace, so a reader sees the old or the new content in full.
func writeJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := ensureLaunchersDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := atomicfile.AtomicReplace(tmpPath, path); err != nil {
		return err
	}
	done = true
	return nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ensureLaunchersDir creates the launchers directory dir when it is missing
// and gives it the private ACL securePrivateDir sets (Windows), so that the
// markers, guard.lock and guard.log created in it inherit that ACL.
func ensureLaunchersDir(dir string) error {
	_, err := os.Lstat(dir)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// #nosec G301 -- the launcher root is root-owned and must stay traversable
	// like versions/ beside it.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return securePrivateDir(dir)
}

// EnsureLogDir makes dir, the directory of the launcher's log (Paths.LogDir), private
// in the same way, also when it exists: an earlier start may have ended
// before it could.
func EnsureLogDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return ensureLaunchersDir(dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUntrustedDir, dir)
	}
	return securePrivateDir(dir)
}
