// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// removeLauncherChangeFiles removes what a launcher change
// (features/steward/launcherupdate) leaves behind: <root>/launchers (staged
// and previous launchers, the change markers, the guard lock, the Windows
// aside directory), the incoming file next to the launcher's fixed path and
// any temp file an interrupted copy left there. Uninstall --purge calls it on
// every OS; missing files are not an error.
func removeLauncherChangeFiles(p launcherupdate.Paths) error {
	if _, err := os.Stat(p.Dir()); err == nil {
		fmt.Printf("Removing %s...\n", p.Dir())
		if err := os.RemoveAll(p.Dir()); err != nil {
			return fmt.Errorf("failed to remove launcher change directory: %w", err)
		}
	}
	for _, incoming := range incomingFiles(p) {
		fmt.Printf("Removing %s...\n", incoming)
		if err := os.Remove(incoming); err != nil {
			return fmt.Errorf("failed to remove incoming launcher file: %w", err)
		}
	}
	return nil
}

// incomingFiles lists the incoming launcher file and the temp files of an
// interrupted copy (names starting with p.IncomingTempPrefix()) in the fixed
// path's directory. Only that fixed prefix matches; no pattern is expanded.
func incomingFiles(p launcherupdate.Paths) []string {
	var files []string
	if _, err := os.Stat(p.IncomingPath()); err == nil {
		files = append(files, p.IncomingPath())
	}
	dir := filepath.Dir(p.LauncherPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return files
	}
	prefix := p.IncomingTempPrefix()
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files
}

// cancelLauncherChange ends an in-flight launcher change before an install or
// uninstall writes or removes the launcher or stops the service: it stops the
// guard (stopGuard; nil where the OS has no guard to stop yet) and removes
// pending.json. A guard that still runs then finds the change gone and leaves
// the fixed path alone.
func cancelLauncherChange(p launcherupdate.Paths, stopGuard func() error) error {
	if stopGuard != nil {
		if err := stopGuard(); err != nil {
			return fmt.Errorf("failed to stop the launcher guard: %w", err)
		}
	}
	if err := launcherupdate.RemovePending(p); err != nil {
		return fmt.Errorf("failed to cancel the pending launcher change: %w", err)
	}
	return nil
}
