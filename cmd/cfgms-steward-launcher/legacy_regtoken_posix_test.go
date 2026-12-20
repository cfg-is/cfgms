// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSupervise_LegacyPairOnlyStartsStewardWithNoArgs: a floor definition whose
// child args hold only the legacy pair leaves no arguments after the drop; the
// launcher still starts the steward, with an empty argument list. The steward
// is a shell script recording its argument count.
func TestSupervise_LegacyPairOnlyStartsStewardWithNoArgs(t *testing.T) {
	l := newLayout(t)
	exe, err := l.StewardExeFor("v1")
	if err != nil {
		t.Fatalf("StewardExeFor: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	argc := filepath.Join(t.TempDir(), "argc")
	script := "#!/bin/sh\necho \"$#\" > '" + argc + "'\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil { //nolint:gosec // test fake steward
		t.Fatalf("write fake steward: %v", err)
	}
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent: %v", err)
	}

	var stderr bytes.Buffer
	s := &Supervisor{
		Layout:        l,
		StartupWindow: 50 * time.Millisecond,
		clock:         &fakeClock{sinceResult: 0},
		Stdout:        &bytes.Buffer{},
		Stderr:        &stderr,
		ExtraArgs:     strings.Fields("--regtoken " + legacySecret),
	}
	if err := runSupervisor(t, s, 10*time.Second); err != nil {
		t.Fatalf("Supervise: %v", err)
	}
	got, err := os.ReadFile(argc) //nolint:gosec // test temp path
	if err != nil {
		t.Fatalf("the steward never ran: %v\n%s", err, stderr.String())
	}
	if strings.TrimSpace(string(got)) != "0" {
		t.Fatalf("steward argument count = %q, want 0", got)
	}
	if strings.Contains(stderr.String(), legacySecret) {
		t.Fatalf("the token value was logged:\n%s", stderr.String())
	}
}
