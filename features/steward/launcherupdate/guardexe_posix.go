// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"fmt"
	"os"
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

// requireRegularFile reports an error unless path is a regular file.
func requireRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("launcherupdate: %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("launcherupdate: %s is not a regular file", path)
	}
	return nil
}
