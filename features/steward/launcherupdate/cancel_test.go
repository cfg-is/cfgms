// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// placedChangeFiles leaves a change as Place does after the move, on a
// trusted launcher root (trustDirs: 0755 on POSIX, the SYSTEM and
// Administrators ACL on Windows, which needs an elevated test): the new
// launcher at the fixed path, the old one under launchers/previous/ and
// pending.json naming both.
func placedChangeFiles(t *testing.T) (p Paths, newBytes, oldBytes []byte) {
	t.Helper()
	p = Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	newBytes, oldBytes = []byte("new launcher"), []byte("old launcher")
	writeFile(t, p.LauncherPath, newBytes)
	writeFile(t, p.PreviousPath(), oldBytes)
	trustDirs(t, p)
	if err := WritePending(p, Pending{Version: "1.1.0", SHA256: sha256Hex(newBytes), PreviousVersion: "1.0.0",
		PreviousSHA256: sha256Hex(oldBytes), PlacedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return p, newBytes, oldBytes
}

// TestCancelPending_RestoresPreviousThenEndsChange: the previous launcher is
// back at the fixed path byte for byte before pending.json goes, so a service
// started after the cancel runs the launcher that worked.
func TestCancelPending_RestoresPreviousThenEndsChange(t *testing.T) {
	p, _, oldBytes := placedChangeFiles(t)
	if err := CancelPending(p); err != nil {
		t.Fatalf("CancelPending: %v", err)
	}
	if !bytes.Equal(readFile(t, p.LauncherPath), oldBytes) {
		t.Fatal("the previous launcher is not back at the fixed path")
	}
	requireNoPending(t, p)
	if r, err := ReadResult(p); err != nil || r != nil {
		t.Fatalf("result = %+v, %v; a cancel records no result", r, err)
	}
	if err := CancelPending(p); err != nil {
		t.Fatalf("CancelPending with nothing pending: %v", err)
	}
	if !bytes.Equal(readFile(t, p.LauncherPath), oldBytes) {
		t.Fatal("a cancel with nothing pending changed the fixed path")
	}
}

// TestCancelPending_PreviousMissing_KeepsPending: without the previous
// launcher the fixed path stays as it is, pending.json stays and the error
// is returned.
func TestCancelPending_PreviousMissing_KeepsPending(t *testing.T) {
	p, newBytes, _ := placedChangeFiles(t)
	if err := os.Remove(p.PreviousPath()); err != nil {
		t.Fatal(err)
	}
	if err := CancelPending(p); !errors.Is(err, os.ErrNotExist) || !errors.Is(err, ErrPreviousNotRestored) {
		t.Fatalf("CancelPending = %v, want a not-exist error wrapping ErrPreviousNotRestored", err)
	}
	requirePending(t, p)
	if !bytes.Equal(readFile(t, p.LauncherPath), newBytes) {
		t.Fatal("the fixed path changed although the restore failed")
	}
}

// TestCancelPending_FixedPathError_NotPreviousNotRestored: a restore that
// fails for another reason than a missing or changed previous launcher (here
// the incoming file next to the fixed path is occupied by a directory, an
// I/O failure a retry may not hit) keeps pending.json and the fixed path, and
// does not wrap ErrPreviousNotRestored: install and uninstall must not drop
// the change as if previous were broken.
func TestCancelPending_FixedPathError_NotPreviousNotRestored(t *testing.T) {
	p, newBytes, _ := placedChangeFiles(t)
	if err := os.MkdirAll(filepath.Join(p.IncomingPath(), "entry"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := CancelPending(p)
	if err == nil || errors.Is(err, ErrPreviousNotRestored) {
		t.Fatalf("CancelPending = %v, want an error that does not wrap ErrPreviousNotRestored", err)
	}
	requirePending(t, p)
	if !bytes.Equal(readFile(t, p.LauncherPath), newBytes) {
		t.Fatal("the fixed path changed although the restore failed")
	}
}

// TestPreviousBroken: only a missing previous launcher or a hash mismatch
// counts as a broken previous; a fixed path that may be empty, or a not-exist
// error while previous is there, does not.
func TestPreviousBroken(t *testing.T) {
	p, _, _ := placedChangeFiles(t)
	if !previousBroken(p, fmt.Errorf("x: %w", ErrHashMismatch)) {
		t.Error("a hash mismatch is a broken previous")
	}
	if previousBroken(p, fmt.Errorf("x: %w", os.ErrNotExist)) {
		t.Error("a not-exist error while previous exists is not a broken previous")
	}
	if previousBroken(p, errors.Join(ErrFixedPathMayBeEmpty, os.ErrNotExist)) {
		t.Error("ErrFixedPathMayBeEmpty is not a broken previous")
	}
	if previousBroken(p, errors.New("i/o error")) {
		t.Error("an I/O error is not a broken previous")
	}
	if err := os.Remove(p.PreviousPath()); err != nil {
		t.Fatal(err)
	}
	if !previousBroken(p, fmt.Errorf("x: %w", os.ErrNotExist)) {
		t.Error("a missing previous is a broken previous")
	}
}

// TestCancelPending_PreviousChanged_KeepsPending: a previous launcher whose
// SHA-256 is not the recorded one is not put at the fixed path.
func TestCancelPending_PreviousChanged_KeepsPending(t *testing.T) {
	p, newBytes, _ := placedChangeFiles(t)
	writeFile(t, p.PreviousPath(), []byte("changed launcher"))
	if err := CancelPending(p); !errors.Is(err, ErrHashMismatch) || !errors.Is(err, ErrPreviousNotRestored) {
		t.Fatalf("CancelPending = %v, want ErrHashMismatch wrapping ErrPreviousNotRestored", err)
	}
	requirePending(t, p)
	if !bytes.Equal(readFile(t, p.LauncherPath), newBytes) {
		t.Fatal("the fixed path changed although the previous launcher's hash did not match")
	}
}
