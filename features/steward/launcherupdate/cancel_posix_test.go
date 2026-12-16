// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// POSIX only: making a launcher directory untrusted on Windows needs an ACL
// helper of the Windows test files (setDirSDDL), which this change does not
// touch. checkTrustedDirs refuses a group-writable directory on POSIX the same
// way it refuses a non-admin write grant on Windows.

//go:build !windows

package launcherupdate

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

// TestCancelPending_UntrustedDirs_RefusesAndKeepsPending: with a launcher
// directory another account could write, pending.json and previous could be
// forged together, so CancelPending does not restore anything, keeps
// pending.json and returns ErrUntrustedDir.
func TestCancelPending_UntrustedDirs_RefusesAndKeepsPending(t *testing.T) {
	for _, dir := range []func(Paths) string{
		func(p Paths) string { return p.Root },
		func(p Paths) string { return p.Dir() },
		func(p Paths) string { return filepath.Dir(p.PreviousPath()) },
	} {
		p, newBytes, _ := placedChangeFiles(t)
		chmod(t, dir(p), 0o775)
		if err := CancelPending(p); !errors.Is(err, ErrUntrustedDir) || errors.Is(err, ErrPreviousNotRestored) {
			t.Fatalf("CancelPending with %s group-writable = %v, want ErrUntrustedDir and not ErrPreviousNotRestored", dir(p), err)
		}
		requirePending(t, p)
		if !bytes.Equal(readFile(t, p.LauncherPath), newBytes) {
			t.Fatalf("the fixed path changed although %s is untrusted", dir(p))
		}
	}
}
