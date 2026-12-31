// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"fmt"
	"path/filepath"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// validateWindowsGuardExe accepts only a clean absolute path strictly below
// <root>\versions\ that detachedjob.ValidateWindowsExe allows. It builds on
// every OS so the rule is tested everywhere; only Windows uses it.
func validateWindowsGuardExe(root, exe string) error {
	if err := detachedjob.ValidateWindowsExe(filepath.Join(root, "versions"), exe); err != nil {
		return fmt.Errorf("launcherupdate: guard executable: %w", err)
	}
	return nil
}
