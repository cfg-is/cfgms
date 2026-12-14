// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import "path/filepath"

// trustedDirList is every directory checkTrustedDirs checks: the launcher
// root, versions/ (the guard executable lives there), launchers/ and
// launchers/previous (the guard copies previous to the fixed path).
func trustedDirList(p Paths) []string {
	return []string{p.Root, filepath.Join(p.Root, "versions"), p.Dir(), filepath.Dir(p.PreviousPath())}
}
