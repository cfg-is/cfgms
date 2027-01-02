// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build linux || darwin

package service

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// stewardBinaryName is the steward's file name in <root>/versions/<version>/
// on Linux and macOS (cmd/cfgms-steward-launcher, Layout.StewardBinaryName).
const stewardBinaryName = "cfgms-steward"

// purgeLauncherInstall removes the launcher binary at launcherPath, the
// launcher root, the incoming temp file of a launcher change next to the
// launcher, and the legacy bare-steward binary at legacyPath. On a host shared
// with a controller only the launcher's own files leave the root, and the root
// only when that empties it. The Linux and macOS managers call it on purge.
func purgeLauncherInstall(launcherPath, launcherRoot, legacyPath string, shared bool) error {
	if err := removeIfPresent(launcherPath, "launcher"); err != nil {
		return err
	}
	p := launcherupdate.Paths{Root: launcherRoot, LauncherPath: launcherPath}
	if err := purgeLauncherRoot(p, shared); err != nil {
		return err
	}
	// Legacy bare-steward binary (pre-launcher direct-service installs).
	return removeIfPresent(legacyPath, "binary")
}

func purgeLauncherRoot(p launcherupdate.Paths, shared bool) error {
	if shared {
		if err := removeLauncherRootFiles(p); err != nil {
			return err
		}
		return removeDirIfEmpty(p.Root)
	}
	if _, err := os.Stat(p.Root); err == nil {
		fmt.Printf("Removing %s...\n", p.Root)
		if err := os.RemoveAll(p.Root); err != nil {
			return fmt.Errorf("failed to remove launcher root: %w", err)
		}
	}
	// The incoming temp file sits next to the launcher, outside the root.
	return removeLauncherChangeFiles(p)
}

// removeDirIfEmpty removes dir when it exists and holds nothing.
func removeDirIfEmpty(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) || len(entries) > 0 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read launcher root: %w", err)
	}
	return removeIfPresent(dir, "launcher root")
}
