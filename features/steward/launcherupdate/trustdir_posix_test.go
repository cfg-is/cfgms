// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"os"
	"testing"
)

// trustTestDir makes dir pass detachedjob.CheckTrustedDir: mode 0755 whatever the umask
// (it is owned by the test's effective uid already).
func trustTestDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // test: the guard requires 0755 directories
		t.Fatal(err)
	}
}

// trustTestFile makes path pass detachedjob.CheckTrustedFile: mode 0755 whatever the
// umask (it is owned by the test's effective uid already).
func trustTestFile(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o755); err != nil { //nolint:gosec // test: a guard executable is 0755
		t.Fatal(err)
	}
}
