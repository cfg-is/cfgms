//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/cfgis/cfgms/pkg/logging"
)

func withUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	RefreshUmaskForTest()
	t.Cleanup(func() {
		syscall.Umask(old)
		RefreshUmaskForTest()
	})
}

func TestParseProcUmask(t *testing.T) {
	tests := []struct {
		name   string
		status string
		want   os.FileMode
		wantOK bool
	}{
		{"normal", "Name:\tsteward\nUmask:\t0022\nState:\tR (running)\n", 0o022, true},
		{"leading zeros", "Name:\tsteward\nUmask:\t0027\n", 0o027, true},
		{"zero", "Umask:\t0000\n", 0, true},
		{"last line without newline", "Name:\tsteward\nUmask:\t0077", 0o077, true},
		{"line missing", "Name:\tsteward\nState:\tR (running)\n", 0, false},
		{"malformed value", "Umask:\tabc\n", 0, false},
		{"not octal", "Umask:\t0089\n", 0, false},
		{"out of range", "Umask:\t01000\n", 0, false},
		{"empty value", "Umask:\t\n", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseProcUmask([]byte(tt.status))
			if ok != tt.wantOK || got != tt.want {
				t.Fatalf("parseProcUmask = (%#o, %v), want (%#o, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestCaptureUmaskLeavesUmaskUnchanged(t *testing.T) {
	withUmask(t, 0o027)
	if got := captureUmask(); got != 0o027 {
		t.Fatalf("captureUmask = %#o, want 0027", got)
	}
	if now := syscall.Umask(0o027); now != 0o027 {
		t.Fatalf("umask after captureUmask = %#o, want 0027", now)
	}
}

func TestProcessUmaskReportsCurrentUmask(t *testing.T) {
	for _, mask := range []int{0o077, 0o022, 0o002} {
		withUmask(t, mask)
		got, ok := processUmask()
		if !ok {
			t.Fatal("processUmask must report a umask on Unix")
		}
		if got != os.FileMode(mask) {
			t.Fatalf("processUmask = %#o, want %#o", got, mask)
		}
	}
}

func TestUmaskExpectationCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}

	t.Run("new file with another mode", func(t *testing.T) {
		logger := logging.NewCapturingLogger()
		e := &umaskExpectation{umask: 0o077, expected: 0o600, isNew: true}
		_, err := e.check(context.Background(), logger, path, path)
		if !errors.Is(err, ErrUnexpectedFileMode) {
			t.Fatalf("err = %v, want ErrUnexpectedFileMode", err)
		}
		for _, part := range []string{"mode 0640", "expected 0600", "default mode 0644", "umask 0077", "declare permissions to enforce a mode"} {
			if !strings.Contains(err.Error(), part) {
				t.Fatalf("error %q must contain %q", err, part)
			}
		}
	})

	t.Run("new file with the expected mode", func(t *testing.T) {
		e := &umaskExpectation{umask: 0o027, expected: 0o640, isNew: true}
		actual, err := e.check(context.Background(), logging.NewCapturingLogger(), path, path)
		if err != nil {
			t.Fatal(err)
		}
		if actual != 0o640 {
			t.Fatalf("actual = %#o, want 0640", actual)
		}
	})

	t.Run("existing file is not checked", func(t *testing.T) {
		e := &umaskExpectation{umask: 0o077, expected: 0o600, isNew: false}
		actual, err := e.check(context.Background(), logging.NewCapturingLogger(), path, path)
		if err != nil {
			t.Fatalf("an existing file must not be checked, got %v", err)
		}
		if actual != 0o640 {
			t.Fatalf("actual = %#o, want 0640", actual)
		}
	})
}
