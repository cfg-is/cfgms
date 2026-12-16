// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"fmt"
	"path/filepath"
	"strings"
)

// validateGuardExe accepts only an absolute, clean path strictly below
// <root>/versions/ (the steward binary at its versioned path) made of the
// characters A-Z a-z 0-9 . _ + / -, so that no whitespace, control character,
// quote, $ or % (a systemd specifier) reaches the unit's ExecStart.
func validateGuardExe(root, stewardExe string) error {
	if !guardExeChars(stewardExe) {
		return fmt.Errorf("launcherupdate: guard executable path has a character outside [A-Za-z0-9._+/-]: %q", stewardExe)
	}
	if !filepath.IsAbs(stewardExe) || filepath.Clean(stewardExe) != stewardExe {
		return fmt.Errorf("launcherupdate: guard executable must be an absolute clean path: %q", stewardExe)
	}
	versions := filepath.Join(root, "versions")
	rel, err := filepath.Rel(versions, stewardExe)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("launcherupdate: guard executable %q is not under %s", stewardExe, versions)
	}
	return nil
}

// checkGuardExeTrusted refuses a guard executable another account could
// replace: the OS starts it as root from its path, also at boot. Every
// directory from <root>/versions/ down to it, and the executable itself, must
// not be a symlink, must be owned by the effective uid and must not be
// writable by group or other (checkTrustedDir, checkTrustedFile); otherwise
// the error wraps ErrUntrustedDir. stewardExe must have passed
// validateGuardExe.
func checkGuardExeTrusted(root, stewardExe string) error {
	dir := filepath.Join(root, "versions")
	rel, err := filepath.Rel(dir, filepath.Dir(stewardExe))
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUntrustedDir, stewardExe, err)
	}
	if err := checkTrustedDir(dir); err != nil {
		return err
	}
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			dir = filepath.Join(dir, part)
			if err := checkTrustedDir(dir); err != nil {
				return err
			}
		}
	}
	return checkTrustedFile(stewardExe)
}

// guardPaths are the launcher change paths a Linux or macOS spawner rooted at
// root checks and reads: the production launcher name (DefaultPaths), so that
// launchers/previous/ resolves to its own directory and the trust check
// covers it. Without the name, PreviousPath's directory would be launchers/
// itself and launchers/previous/ would never be checked.
func guardPaths(root string) Paths {
	return Paths{Root: root, LauncherName: DefaultPaths().LauncherName}
}

// checkGuardRegistrationTrusted is what Linux and macOS Spawn check before
// they write the guard's registration: the launcher root's directories
// (checkTrustedDirs) and the guard executable with every directory from
// <root>/versions/ down to it (checkGuardExeTrusted).
func checkGuardRegistrationTrusted(p Paths, stewardExe string) error {
	if err := checkTrustedDirs(p); err != nil {
		return err
	}
	return checkGuardExeTrusted(p.Root, stewardExe)
}

// guardExeChars reports whether s is non-empty and uses only A-Z a-z 0-9 . _ + / -.
func guardExeChars(s string) bool {
	return s != "" && strings.IndexFunc(s, notGuardExeChar) < 0
}

func notGuardExeChar(r rune) bool {
	switch {
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		return false
	}
	return !strings.ContainsRune("._+/-", r)
}
