// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The log is for the account of the service alone, although the install root is not.
func TestOpenLauncherLog_IsPrivate(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil { // #nosec G302 -- the mode of an install root
		t.Fatal(err)
	}
	dir := filepath.Join(root, "launcher-log")
	log, err := openLauncherLog(dir)
	if err != nil {
		t.Fatalf("openLauncherLog: %v", err)
	}
	defer func() { _ = log.Close() }()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("mode = %o, want 700", got)
	}
}
