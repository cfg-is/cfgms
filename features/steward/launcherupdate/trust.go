// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"path/filepath"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// trustedDirList is every directory checkTrustedDirs checks: the launcher
// root, versions/ (the guard executable lives there), launchers/ and
// launchers/previous (the guard copies previous to the fixed path).
func trustedDirList(p Paths) []string {
	return []string{p.Root, filepath.Join(p.Root, "versions"), p.Dir(), filepath.Dir(p.PreviousPath())}
}

// checkTrustedDirs refuses a launcher root whose directories another account
// could change (trustedDirList, detachedjob.CheckTrustedDir). The guard checks
// them before it acts, because it copies launchers/previous to the fixed path.
//
// launchers/ and launchers/previous are private (detachedjob.CheckPrivateDir):
// on Windows they grant nothing, not even read, to anyone but SYSTEM,
// Administrators and TrustedInstaller, so no standard user can open guard.lock
// and block a guard. The root and versions/ may keep the Program Files read
// grants.
func checkTrustedDirs(p Paths) error {
	for _, dir := range trustedDirList(p) {
		check := detachedjob.CheckTrustedDir
		if dir == p.Dir() || dir == filepath.Dir(p.PreviousPath()) {
			check = detachedjob.CheckPrivateDir
		}
		if err := check(dir); err != nil {
			return err
		}
	}
	return nil
}

// checkGuardExeTrusted refuses a guard executable another account could
// replace: every directory from <root>/versions/ down to it and the executable
// itself must pass detachedjob.CheckExeTrusted, otherwise the error wraps
// ErrUntrustedDir. stewardExe must have passed the OS's guard path rules
// (validateGuardExe, validateWindowsGuardExe), which put it below
// <root>/versions/.
func checkGuardExeTrusted(root, stewardExe string) error {
	return detachedjob.CheckExeTrusted(filepath.Join(root, "versions"), stewardExe)
}

// guardPaths are the launcher change paths a spawner rooted at root checks
// and reads on every OS: the production launcher name (DefaultPaths), so that
// launchers/previous/ resolves to its own directory and the trust check
// covers it. Without the name, PreviousPath's directory would be launchers/
// itself and launchers/previous/ would never be checked.
func guardPaths(root string) Paths {
	return Paths{Root: root, LauncherName: DefaultPaths().LauncherName}
}

// checkGuardRegistrationTrusted is what Spawn checks on every OS before it
// writes or registers the guard (systemd unit, LaunchDaemon plist, scheduled
// task): the launcher root's directories (checkTrustedDirs) and the guard
// executable with every directory from <root>/versions/ down to it
// (checkGuardExeTrusted).
func checkGuardRegistrationTrusted(p Paths, stewardExe string) error {
	if err := checkTrustedDirs(p); err != nil {
		return err
	}
	return checkGuardExeTrusted(p.Root, stewardExe)
}
