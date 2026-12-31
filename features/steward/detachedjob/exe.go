// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ValidatePOSIXExe accepts only an absolute, clean path strictly below base
// made of the characters A-Z a-z 0-9 . _ + / -, so that no whitespace, control
// character, quote, $ or % (a systemd specifier) reaches a unit's ExecStart.
func ValidatePOSIXExe(base, exe string) error {
	if err := checkPOSIXPath(exe); err != nil {
		return err
	}
	rel, err := filepath.Rel(base, exe)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("detachedjob: executable %q is not under %s", exe, base)
	}
	return nil
}

// checkPOSIXPath is the part of ValidatePOSIXExe that does not depend on a
// base directory.
func checkPOSIXPath(exe string) error {
	if exe == "" || strings.IndexFunc(exe, notPOSIXExeChar) >= 0 {
		return fmt.Errorf("detachedjob: executable path has a character outside [A-Za-z0-9._+/-]: %q", exe)
	}
	if !filepath.IsAbs(exe) || filepath.Clean(exe) != exe {
		return fmt.Errorf("detachedjob: executable must be an absolute clean path: %q", exe)
	}
	return nil
}

func notPOSIXExeChar(r rune) bool {
	switch {
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		return false
	}
	return !strings.ContainsRune("._+/-", r)
}

// CheckExeTrusted refuses an executable another account could replace: the OS
// starts it as root or SYSTEM from its path, also at boot. Every directory
// from base down to it must pass CheckTrustedDir and the executable
// CheckTrustedFile; otherwise the error wraps ErrUntrustedDir. exe must have
// passed the OS's path rules (ValidatePOSIXExe, ValidateWindowsExe), which put
// it below base.
func CheckExeTrusted(base, exe string) error {
	rel, err := filepath.Rel(base, filepath.Dir(exe))
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUntrustedDir, exe, err)
	}
	dir := base
	if err := CheckTrustedDir(dir); err != nil {
		return err
	}
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			dir = filepath.Join(dir, part)
			if err := CheckTrustedDir(dir); err != nil {
				return err
			}
		}
	}
	return CheckTrustedFile(exe)
}

// requireRegularFile reports an error unless path is a regular file.
func requireRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("detachedjob: %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("detachedjob: %s is not a regular file", path)
	}
	return nil
}
