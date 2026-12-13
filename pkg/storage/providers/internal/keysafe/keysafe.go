// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package keysafe provides path-safety validators for storage key fields.
// It uses only the standard library to avoid import cycles with other CFGMS packages.
package keysafe

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// windowsDriveRE matches Windows drive letter prefixes like "C:" or "c:".
var windowsDriveRE = regexp.MustCompile(`^[A-Za-z]:`)

// windowsForbiddenChars are the characters a Windows file name cannot hold
// (besides the path separators and NUL, refused on their own).
const windowsForbiddenChars = `:*?<>|"`

// windowsDeviceNames are the reserved Windows device names. A file name whose base
// name (the part before the first ".") is one of them, in any letter case, names the
// device rather than a file.
var windowsDeviceNames = []string{
	"CON", "PRN", "AUX", "NUL",
	"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
	"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}

// isWindowsDeviceName reports whether value's base name (the part before the first
// ".", or the whole value when it has none) is a reserved Windows device name,
// compared case-insensitively: "CON", "con.txt" and "aux.tar.gz" are; "CONSOLE",
// "COM10" and "nul-check" are not.
func isWindowsDeviceName(value string) bool {
	base, _, _ := strings.Cut(value, ".")
	for _, name := range windowsDeviceNames {
		if strings.EqualFold(base, name) {
			return true
		}
	}
	return false
}

// ValidateLeafField validates a single path component that must not contain
// any directory separators or traversal sequences, and that every supported
// operating system can hold as one file name.
//
// Rejects, on every OS: "/", "\", "..", "." (single dot), null bytes,
// leading/trailing whitespace, leading dot, trailing dot or space, absolute
// paths, Windows drive letters, any of the characters : * ? < > | " anywhere,
// and a reserved Windows device name (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9)
// as the base name before the first ".", in any letter case, with or without an
// extension. Empty string is allowed — callers enforce non-emptiness when required.
func ValidateLeafField(fieldName, value string) error {
	if value == "" {
		return nil
	}
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("invalid %s %q: must not contain null bytes", fieldName, sanitize(value))
	}
	if value != strings.TrimFunc(value, unicode.IsSpace) {
		return fmt.Errorf("invalid %s %q: must not have leading or trailing whitespace", fieldName, sanitize(value))
	}
	if strings.HasSuffix(value, ".") {
		return fmt.Errorf("invalid %s %q: must not end with '.'", fieldName, sanitize(value))
	}
	if strings.HasPrefix(value, ".") {
		return fmt.Errorf("invalid %s %q: must not start with '.'", fieldName, sanitize(value))
	}
	if strings.ContainsAny(value, `/\`) {
		return fmt.Errorf("invalid %s %q: must not contain path separators", fieldName, sanitize(value))
	}
	if filepath.IsAbs(value) {
		return fmt.Errorf("invalid %s %q: must not be an absolute path", fieldName, sanitize(value))
	}
	return validateWindowsFileName(fieldName, value)
}

// validateWindowsFileName refuses, on every OS, a value Windows cannot hold as one
// file name: a drive-letter prefix, any of windowsForbiddenChars, or a reserved
// device name as its base name.
func validateWindowsFileName(fieldName, value string) error {
	if windowsDriveRE.MatchString(value) {
		return fmt.Errorf("invalid %s %q: must not contain a Windows drive letter", fieldName, sanitize(value))
	}
	if strings.ContainsAny(value, windowsForbiddenChars) {
		return fmt.Errorf("invalid %s %q: must not contain any of the characters %s", fieldName, sanitize(value), windowsForbiddenChars)
	}
	if isWindowsDeviceName(value) {
		return fmt.Errorf("invalid %s %q: must not be a reserved device name", fieldName, sanitize(value))
	}
	return nil
}

// ValidateTenantID validates a hierarchical tenant ID where internal "/" separators
// are legitimate (e.g. "root/msp-a/client-1") but traversal sequences and
// structural anomalies are not.
//
// Rejects: empty string, null bytes, backslash, leading/trailing "/", "//" runs,
// and any segment equal to ".." or ".".
func ValidateTenantID(value string) error {
	if value == "" {
		return fmt.Errorf("tenant ID must not be empty")
	}
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("invalid tenant ID %q: must not contain null bytes", sanitize(value))
	}
	if strings.ContainsRune(value, '\\') {
		return fmt.Errorf("invalid tenant ID %q: must not contain backslash", sanitize(value))
	}
	if strings.HasPrefix(value, "/") {
		return fmt.Errorf("invalid tenant ID %q: must not start with '/'", sanitize(value))
	}
	if strings.HasSuffix(value, "/") {
		return fmt.Errorf("invalid tenant ID %q: must not end with '/'", sanitize(value))
	}
	if strings.Contains(value, "//") {
		return fmt.Errorf("invalid tenant ID %q: must not contain '//'", sanitize(value))
	}
	for _, seg := range strings.Split(value, "/") {
		if seg == ".." {
			return fmt.Errorf("invalid tenant ID %q: must not contain '..' segments", sanitize(value))
		}
		if seg == "." {
			return fmt.Errorf("invalid tenant ID %q: must not contain '.' segments", sanitize(value))
		}
	}
	return nil
}

// sanitize strips control characters and limits length to prevent log injection
// when the value is included in error messages.
func sanitize(value string) string {
	const maxLen = 100
	var sb strings.Builder
	count := 0
	for _, r := range value {
		if count >= maxLen {
			sb.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f {
			sb.WriteRune('?')
		} else {
			sb.WriteRune(r)
		}
		count++
	}
	return sb.String()
}
