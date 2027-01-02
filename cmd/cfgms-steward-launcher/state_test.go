// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// TestKnownGood_PersistsAndReloads verifies AC1: the known-good marker
// (version tag + binary hash) is written atomically and survives a process
// restart / reboot (read back from state.json by a new process).
func TestKnownGood_PersistsAndReloads(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1: %v", err)
	}

	ps, err := l.loadState()
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	ps.KnownGood = "v1"
	ps.KnownGoodHash = "deadbeefcafe0123456789abcdef"
	if err := l.saveState(ps); err != nil {
		t.Fatalf("saveState with known-good: %v", err)
	}

	// Simulate process restart: create a fresh Layout over the same Root.
	l2 := Layout{Root: l.Root, StewardBinaryName: l.StewardBinaryName}
	ps2, err := l2.loadState()
	if err != nil {
		t.Fatalf("loadState after simulated restart: %v", err)
	}
	if ps2.KnownGood != "v1" {
		t.Errorf("KnownGood = %q, want v1 — marker must survive reboot", ps2.KnownGood)
	}
	if ps2.KnownGoodHash != "deadbeefcafe0123456789abcdef" {
		t.Errorf("KnownGoodHash = %q, want original hash", ps2.KnownGoodHash)
	}
	// Other fields must be intact.
	if ps2.Current != "v1" {
		t.Errorf("Current = %q, want v1", ps2.Current)
	}
}

// TestWriteCurrent_ClearsKnownGoodOnVersionChange verifies AC6 (state side):
// a cutover to a new version clears the known-good marker so the incoming
// binary enters probation.
func TestWriteCurrent_ClearsKnownGoodOnVersionChange(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1: %v", err)
	}

	// Pre-mark v1 as known-good.
	ps, err := l.loadState()
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	ps.KnownGood = "v1"
	ps.KnownGoodHash = "abc123"
	if err := l.saveState(ps); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	// Cutover to v2 (new version).
	if err := l.WriteCurrent("v2"); err != nil {
		t.Fatalf("WriteCurrent v2: %v", err)
	}

	ps2, err := l.loadState()
	if err != nil {
		t.Fatalf("loadState after cutover: %v", err)
	}
	if ps2.KnownGood != "" {
		t.Errorf("KnownGood = %q after cutover, want empty — new version must enter probation", ps2.KnownGood)
	}
	if ps2.KnownGoodHash != "" {
		t.Errorf("KnownGoodHash = %q after cutover, want empty", ps2.KnownGoodHash)
	}
	if ps2.Current != "v2" {
		t.Errorf("Current = %q, want v2", ps2.Current)
	}
	if ps2.Previous != "v1" {
		t.Errorf("Previous = %q, want v1", ps2.Previous)
	}
}

// TestComputeBinaryHash_MissingFileReturnsError verifies the error path of
// computeBinaryHash: a missing file must return a non-nil error (not a zero hash).
func TestComputeBinaryHash_MissingFileReturnsError(t *testing.T) {
	_, err := computeBinaryHash(filepath.Join(t.TempDir(), "nonexistent-binary"))
	if err == nil {
		t.Fatal("computeBinaryHash of nonexistent file returned nil error, want error")
	}
}

// TestWriteCurrent_PreservesKnownGoodOnNoOp verifies that re-writing the same
// version does not clear the known-good marker (idempotent no-op).
func TestWriteCurrent_PreservesKnownGoodOnNoOp(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1: %v", err)
	}
	ps, err := l.loadState()
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	ps.KnownGood = "v1"
	ps.KnownGoodHash = "abc123"
	if err := l.saveState(ps); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	// Re-write same version — must not clear marker.
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1 again: %v", err)
	}

	ps2, err := l.loadState()
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if ps2.KnownGood != "v1" {
		t.Errorf("KnownGood = %q after no-op WriteCurrent, want v1 — must not clear marker", ps2.KnownGood)
	}
	if ps2.KnownGoodHash != "abc123" {
		t.Errorf("KnownGoodHash = %q, want abc123", ps2.KnownGoodHash)
	}
}

func newLayout(t *testing.T) Layout {
	t.Helper()
	return Layout{
		Root:              t.TempDir(),
		StewardBinaryName: defaultStewardBinaryName(),
	}
}

func TestLayout_PathsRoutedThroughRoot(t *testing.T) {
	// Use a literal binary name so the path assertions below stay
	// platform-independent; the launcher itself is OS-agnostic.
	l := Layout{Root: "/opt/cfgms", StewardBinaryName: "cfgms-steward"}

	if got, want := l.CurrentPath(), filepath.Join("/opt/cfgms", "current.txt"); got != want {
		t.Errorf("CurrentPath = %q, want %q", got, want)
	}
	if got, want := l.PreviousPath(), filepath.Join("/opt/cfgms", "previous.txt"); got != want {
		t.Errorf("PreviousPath = %q, want %q", got, want)
	}
	if got, want := l.VersionsDir(), filepath.Join("/opt/cfgms", "versions"); got != want {
		t.Errorf("VersionsDir = %q, want %q", got, want)
	}

	exe, err := l.StewardExeFor("v1")
	if err != nil {
		t.Fatalf("StewardExeFor: %v", err)
	}
	if want := filepath.Join("/opt/cfgms", "versions", "v1", "cfgms-steward"); exe != want {
		t.Errorf("StewardExeFor = %q, want %q", exe, want)
	}
}

func TestValidateVersion_RejectsBadInput(t *testing.T) {
	bad := []string{"", "..", "../escape", "a/b", `a\b`, "..\\evil", "v/1"}
	for _, v := range bad {
		if err := validateVersion(v); err == nil {
			t.Errorf("validateVersion(%q) = nil, want error", v)
		}
	}
	good := []string{"v1", "v1.2.3", "abc123", "release-2026.06", "sha256-deadbeef"}
	for _, v := range good {
		if err := validateVersion(v); err != nil {
			t.Errorf("validateVersion(%q) = %v, want nil", v, err)
		}
	}
}

func TestReadCurrent_MissingFileReturnsEmpty(t *testing.T) {
	l := newLayout(t)
	got, err := l.ReadCurrent()
	if err != nil {
		t.Fatalf("ReadCurrent on fresh layout: %v", err)
	}
	if got != "" {
		t.Errorf("ReadCurrent = %q, want empty string for missing current.txt", got)
	}
}

func TestWriteCurrent_StagesPreviousOnReplace(t *testing.T) {
	l := newLayout(t)

	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1: %v", err)
	}
	if prev, _ := l.ReadPrevious(); prev != "" {
		t.Errorf("after first WriteCurrent previous = %q, want empty", prev)
	}

	if err := l.WriteCurrent("v2"); err != nil {
		t.Fatalf("WriteCurrent v2: %v", err)
	}
	cur, _ := l.ReadCurrent()
	prev, _ := l.ReadPrevious()
	if cur != "v2" || prev != "v1" {
		t.Errorf("after WriteCurrent v2: current=%q previous=%q, want current=v2 previous=v1", cur, prev)
	}
}

func TestWriteCurrent_SameVersionDoesNotShufflePrevious(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1: %v", err)
	}
	if err := l.WriteCurrent("v2"); err != nil {
		t.Fatalf("WriteCurrent v2: %v", err)
	}
	// Re-writing the same current value must not blow away the rollback target.
	if err := l.WriteCurrent("v2"); err != nil {
		t.Fatalf("WriteCurrent v2 again: %v", err)
	}
	prev, _ := l.ReadPrevious()
	if prev != "v1" {
		t.Errorf("previous = %q, want v1 (not shuffled away by no-op WriteCurrent)", prev)
	}
}

func TestRollback_SwapsCurrentAndPrevious(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1: %v", err)
	}
	if err := l.WriteCurrent("v2"); err != nil {
		t.Fatalf("WriteCurrent v2: %v", err)
	}

	newCur, err := l.Rollback()
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if newCur != "v1" {
		t.Errorf("Rollback returned %q, want v1", newCur)
	}
	cur, _ := l.ReadCurrent()
	prev, _ := l.ReadPrevious()
	if cur != "v1" || prev != "v2" {
		t.Errorf("after rollback: current=%q previous=%q, want current=v1 previous=v2", cur, prev)
	}
}

func TestRollback_NoPreviousReturnsError(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent v1: %v", err)
	}
	if _, err := l.Rollback(); err == nil {
		t.Fatal("Rollback with no previous returned nil error, want error")
	}
}

func TestReadLegacyPointer_TrimsTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "current.txt")
	if err := os.WriteFile(p, []byte("v1\n\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := readLegacyPointer(p)
	if err != nil {
		t.Fatalf("readLegacyPointer: %v", err)
	}
	if got != "v1" {
		t.Errorf("readLegacyPointer = %q, want %q", got, "v1")
	}
	if strings.ContainsAny(got, " \t\r\n") {
		t.Errorf("readLegacyPointer returned whitespace: %q", got)
	}
}

// TestLayout_LegacyPointerMigration verifies installations that booted
// before state.json existed (with current.txt + previous.txt as the
// pointer files) are correctly read on first load. After a WriteCurrent
// call all subsequent reads come from state.json.
func TestLayout_LegacyPointerMigration(t *testing.T) {
	l := newLayout(t)
	require := func(cond bool, msg string) {
		t.Helper()
		if !cond {
			t.Fatal(msg)
		}
	}

	// Pre-seed legacy single-line pointer files like an older installation.
	require(os.WriteFile(l.CurrentPath(), []byte("v-legacy-current\n"), 0o600) == nil, "write legacy current.txt")
	require(os.WriteFile(l.PreviousPath(), []byte("v-legacy-previous\n"), 0o600) == nil, "write legacy previous.txt")

	cur, err := l.ReadCurrent()
	if err != nil {
		t.Fatalf("ReadCurrent: %v", err)
	}
	if cur != "v-legacy-current" {
		t.Errorf("ReadCurrent = %q, want v-legacy-current", cur)
	}
	prev, err := l.ReadPrevious()
	if err != nil {
		t.Fatalf("ReadPrevious: %v", err)
	}
	if prev != "v-legacy-previous" {
		t.Errorf("ReadPrevious = %q, want v-legacy-previous", prev)
	}

	// After WriteCurrent, the canonical source is state.json. The
	// previous slot must still hold v-legacy-current (the value
	// previously in current.txt) so a Rollback would still work.
	if err := l.WriteCurrent("v-new"); err != nil {
		t.Fatalf("WriteCurrent: %v", err)
	}
	if _, err := os.Stat(l.StatePath()); err != nil {
		t.Errorf("state.json must exist after WriteCurrent: %v", err)
	}
	cur, _ = l.ReadCurrent()
	prev, _ = l.ReadPrevious()
	if cur != "v-new" || prev != "v-legacy-current" {
		t.Errorf("post-migration state: current=%q previous=%q, want v-new / v-legacy-current", cur, prev)
	}
}

// TestLayout_StateJSONAtomicity verifies the single-file pointer state
// is the only on-disk source after migration: a manually corrupted
// state.json results in a parse error, NOT a fallback to the legacy
// files (because state.json existing is the signal that migration has
// happened — silently re-reading the stale legacy files would mask
// data loss).
func TestLayout_StateJSONCorruption_DoesNotFallBack(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatalf("WriteCurrent: %v", err)
	}
	// Corrupt state.json — write garbage that's not valid JSON.
	if err := os.WriteFile(l.StatePath(), []byte("garbage{"), 0o600); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}
	// Pre-seed legacy files as a tempting-but-wrong fallback target.
	if err := os.WriteFile(l.CurrentPath(), []byte("v-old-legacy\n"), 0o600); err != nil {
		t.Fatalf("legacy write: %v", err)
	}

	_, err := l.ReadCurrent()
	if err == nil {
		t.Fatal("ReadCurrent must surface the state.json parse error, not silently fall back to current.txt")
	}
}

// holdStateLock takes the state lock as another process would and returns its
// release; cleanup releases it too if the test fails first.
func holdStateLock(t *testing.T, l Layout) func() {
	t.Helper()
	unlock, err := atomicfile.LockFile(context.Background(), l.StateLockPath())
	if err != nil {
		t.Fatalf("LockFile: %v", err)
	}
	t.Cleanup(unlock)
	return unlock
}

// readStateBytes reads state.json with share flags that never block a writer's rename.
func readStateBytes(t *testing.T, l Layout) []byte {
	t.Helper()
	raw, err := atomicfile.ReadFile(l.StatePath())
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	return raw
}

// runWhileStateLocked holds the state lock, starts op, checks that for about
// 300ms op neither returns nor changes state.json, then releases the lock and
// requires op to return nil. op has always returned before a failure is reported.
func runWhileStateLocked(t *testing.T, l Layout, op func() error) {
	t.Helper()
	before := readStateBytes(t, l)
	unlock := holdStateLock(t, l)
	done := make(chan error, 1)
	go func() { done <- op() }()
	var failure string
	returned := false
	var opErr error
	for end := time.Now().Add(300 * time.Millisecond); failure == "" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		select {
		case opErr = <-done:
			returned = true
			failure = fmt.Sprintf("op returned %v while the state lock was held", opErr)
			continue
		default:
		}
		if raw, err := atomicfile.ReadFile(l.StatePath()); err != nil || !bytes.Equal(raw, before) {
			failure = fmt.Sprintf("state.json changed while the state lock was held (read error %v):\n%s", err, raw)
		}
	}
	unlock()
	if !returned {
		select {
		case opErr = <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("op did not return after the state lock was released")
		}
	}
	if failure != "" {
		t.Fatal(failure)
	}
	if opErr != nil {
		t.Fatalf("op after unlock: %v", opErr)
	}
}

func assertPointers(t *testing.T, l Layout, wantCurrent, wantPrevious string) {
	t.Helper()
	cur, _ := l.ReadCurrent()
	prev, _ := l.ReadPrevious()
	if cur != wantCurrent || prev != wantPrevious {
		t.Errorf("current/previous = %q/%q, want %q/%q", cur, prev, wantCurrent, wantPrevious)
	}
}

func TestWriteCurrent_WaitsForStateLock(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatal(err)
	}
	runWhileStateLocked(t, l, func() error { return l.WriteCurrent("v2") })
	assertPointers(t, l, "v2", "v1")
}

func TestRollback_WaitsForStateLock(t *testing.T) {
	l := newLayout(t)
	for _, v := range []string{"v1", "v2"} {
		if err := l.WriteCurrent(v); err != nil {
			t.Fatal(err)
		}
	}
	runWhileStateLocked(t, l, func() error { _, err := l.Rollback(); return err })
	assertPointers(t, l, "v1", "v2")
}

func TestWriteCurrent_StateLockTimeout_ReturnsErrorAndWritesNothing(t *testing.T) {
	l := newLayout(t)
	for _, v := range []string{"v1", "v2"} {
		if err := l.WriteCurrent(v); err != nil {
			t.Fatal(err)
		}
	}
	l.lockTimeout = 50 * time.Millisecond
	before := readStateBytes(t, l)
	holdStateLock(t, l)
	if err := l.WriteCurrent("v3"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("WriteCurrent under a held lock = %v, want context.DeadlineExceeded", err)
	}
	if _, err := l.Rollback(); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Rollback under a held lock = %v, want context.DeadlineExceeded", err)
	}
	if after := readStateBytes(t, l); !bytes.Equal(after, before) {
		t.Errorf("state.json changed:\nbefore %s\nafter  %s", before, after)
	}
}

// holdOpen opens path the way a reader without FILE_SHARE_DELETE does (os.Open,
// which on Windows blocks a rename over path) and closes it shortly after.
func holdOpen(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // test temp path
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	time.AfterFunc(30*time.Millisecond, func() { closed <- f.Close() })
	t.Cleanup(func() {
		if err := <-closed; err != nil {
			t.Error(err)
		}
	})
}

func TestWriteCurrent_SucceedsWhileStateIsOpen(t *testing.T) {
	l := newLayout(t)
	if err := l.WriteCurrent("v1"); err != nil {
		t.Fatal(err)
	}
	holdOpen(t, l.StatePath())
	if err := l.WriteCurrent("v2"); err != nil {
		t.Fatalf("WriteCurrent with state.json open: %v", err)
	}
	if cur, err := l.ReadCurrent(); err != nil || cur != "v2" {
		t.Errorf("current = %q (%v), want v2", cur, err)
	}
}

func TestWriteFlagFile_SucceedsWhileFlagIsOpen(t *testing.T) {
	s := &Supervisor{CertStoreDir: t.TempDir()}
	if err := s.writeFlagFile("upgrade-committed", "v1"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.CertStoreDir, "upgrade-committed")
	holdOpen(t, path)
	if err := s.writeFlagFile("upgrade-committed", "v2"); err != nil {
		t.Fatalf("writeFlagFile with the flag open: %v", err)
	}
	if data, err := atomicfile.ReadFile(path); err != nil || string(data) != "v2\n" {
		t.Errorf("flag = %q (%v), want v2", data, err)
	}
}
