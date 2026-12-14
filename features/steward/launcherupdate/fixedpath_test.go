// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func requireNoTemps(t *testing.T, dir, prefix string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			t.Fatalf("temp file %s left in %s", e.Name(), dir)
		}
	}
}

// TestCopyExecutable_HashesWhatItWrote: the returned hash is the SHA-256 of
// the bytes written, the file is executable and no temp file stays behind.
func TestCopyExecutable_HashesWhatItWrote(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	data := []byte("launcher bytes")
	writeFile(t, src, data)
	dst := filepath.Join(t.TempDir(), "sub", ".cfgms-launcher.incoming")

	got, err := copyExecutable(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if got != sha256Hex(data) {
		t.Fatalf("hash = %s, want %s", got, sha256Hex(data))
	}
	if !bytes.Equal(readFile(t, dst), data) {
		t.Fatal("dst content differs from src")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dst)
		if err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("dst mode = %v (%v), want 0755", info, err)
		}
	}
	requireNoTemps(t, filepath.Dir(dst), tempPrefix(dst))
}

func TestCopyExecutable_MissingSourceLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	if _, err := copyExecutable(filepath.Join(dir, "missing"), dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("copyExecutable = %v, want not-exist", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("left %d entries in %s", len(entries), dir)
	}
}

// TestPutAtFixedPath_HashMismatch_LeavesFixedPath: bytes that are not the
// expected ones never reach the fixed path, and no incoming or temp file stays.
func TestPutAtFixedPath_HashMismatch_LeavesFixedPath(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	src := filepath.Join(t.TempDir(), "other")
	writeFile(t, src, []byte("not the launcher that was verified"))

	err := putAtFixedPath(f.p, src, f.pending.SHA256)
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("putAtFixedPath = %v, want ErrHashMismatch", err)
	}
	if !bytes.Equal(readFile(t, f.p.LauncherPath), f.newBytes) {
		t.Fatal("fixed path changed")
	}
	if _, statErr := os.Stat(f.p.IncomingPath()); statErr == nil {
		t.Fatal("incoming file left next to the fixed path")
	}
	requireNoTemps(t, filepath.Dir(f.p.LauncherPath), f.p.IncomingTempPrefix())
}

func TestIncomingTempPrefix(t *testing.T) {
	p := Paths{LauncherPath: filepath.Join("bin", "cfgms-launcher")}
	if got := p.IncomingTempPrefix(); got != ".cfgms-launcher.incoming.tmp-" {
		t.Fatalf("IncomingTempPrefix = %q", got)
	}
}
