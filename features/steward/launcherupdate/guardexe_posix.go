// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"fmt"
	"path/filepath"
	"syscall"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// validateGuardExe accepts only an absolute, clean path strictly below
// <root>/versions/ (the steward binary at its versioned path) of the
// characters detachedjob.ValidatePOSIXExe allows.
func validateGuardExe(root, stewardExe string) error {
	if err := detachedjob.ValidatePOSIXExe(filepath.Join(root, "versions"), stewardExe); err != nil {
		return fmt.Errorf("launcherupdate: guard executable: %w", err)
	}
	return nil
}

// openNoFollow makes an open fail on a symlink at the last path element.
const openNoFollow = syscall.O_NOFOLLOW
