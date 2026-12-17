// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build linux || darwin

package service

import (
	"fmt"
	"os"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// stewardBinaryName is the steward's file name in <root>/versions/<version>/
// on Linux and macOS (cmd/cfgms-steward-launcher, Layout.StewardBinaryName).
const stewardBinaryName = "cfgms-steward"

// purgeLauncherInstall removes the launcher binary at launcherPath, the whole
// launcher root (versions/, state.json, launchers/), the incoming temp file of
// a launcher change next to the launcher, and the legacy bare-steward binary
// at legacyPath. The Linux and macOS managers call it on purge.
func purgeLauncherInstall(launcherPath, launcherRoot, legacyPath string) error {
	if _, err := os.Stat(launcherPath); err == nil {
		fmt.Printf("Removing %s...\n", launcherPath)
		if err := os.Remove(launcherPath); err != nil {
			return fmt.Errorf("failed to remove launcher: %w", err)
		}
	}
	if _, err := os.Stat(launcherRoot); err == nil {
		fmt.Printf("Removing %s...\n", launcherRoot)
		if err := os.RemoveAll(launcherRoot); err != nil {
			return fmt.Errorf("failed to remove launcher root: %w", err)
		}
	}
	// The incoming temp file sits next to the launcher, outside the root.
	if err := removeLauncherChangeFiles(launcherupdate.Paths{Root: launcherRoot, LauncherPath: launcherPath}); err != nil {
		return err
	}
	// Legacy bare-steward binary (pre-launcher direct-service installs).
	if _, err := os.Stat(legacyPath); err == nil {
		fmt.Printf("Removing %s...\n", legacyPath)
		if err := os.Remove(legacyPath); err != nil {
			return fmt.Errorf("failed to remove binary: %w", err)
		}
	}
	return nil
}
