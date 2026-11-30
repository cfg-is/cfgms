//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package security

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func setUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func requireFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != mode {
		t.Fatalf("%s mode = %#o, want %#o", filepath.Base(path), got, mode)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Fatalf("%s content = %q, want %q", filepath.Base(path), got, content)
	}
}

func writeWithMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestSecureWriteFileExactPermsUnderUmask(t *testing.T) {
	setUmask(t, 0o077)

	t.Run("new file gets exact mode", func(t *testing.T) {
		base := t.TempDir()
		if err := SecureWriteFileExactPerms(base, "f", []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		requireFile(t, filepath.Join(base, "f"), "data", 0o644)
	})

	t.Run("existing file is opened up to the requested mode", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "f")
		writeWithMode(t, path, "old", 0o600)
		if err := SecureWriteFileExactPerms(base, "f", []byte("new"), 0o640); err != nil {
			t.Fatal(err)
		}
		requireFile(t, path, "new", 0o640)
	})

	t.Run("existing file is tightened to the requested mode", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "f")
		writeWithMode(t, path, "old", 0o644)
		if err := SecureWriteFileExactPerms(base, "f", []byte("new"), 0o600); err != nil {
			t.Fatal(err)
		}
		requireFile(t, path, "new", 0o600)
	})

	t.Run("WithPerms keeps create-mode semantics", func(t *testing.T) {
		base := t.TempDir()
		if err := SecureWriteFileWithPerms(base, "new", []byte("a"), 0o644); err != nil {
			t.Fatal(err)
		}
		requireFile(t, filepath.Join(base, "new"), "a", 0o600)

		existing := filepath.Join(base, "existing")
		writeWithMode(t, existing, "old", 0o640)
		if err := SecureWriteFileWithPerms(base, "existing", []byte("b"), 0o644); err != nil {
			t.Fatal(err)
		}
		requireFile(t, existing, "b", 0o640)
	})

	t.Run("SecureWriteFile keeps 0600", func(t *testing.T) {
		base := t.TempDir()
		if err := SecureWriteFile(base, "f", []byte("c")); err != nil {
			t.Fatal(err)
		}
		requireFile(t, filepath.Join(base, "f"), "c", 0o600)
	})
}

func TestSecureWriteFileExactPermsLeafSymlinkRefused(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	target := filepath.Join(base, "target.txt")
	writeWithMode(t, target, "original", 0o600)
	if err := os.Symlink(target, filepath.Join(base, "link.txt")); err != nil {
		t.Fatal(err)
	}

	err := SecureWriteFileExactPerms(base, "link.txt", []byte("changed"), 0o644)
	if !errors.Is(err, ErrSymlinkInPath) {
		t.Fatalf("err = %v, want ErrSymlinkInPath", err)
	}
	requireFile(t, target, "original", 0o600)
}

func TestSecureWriteFileExactPermsSwappedLeafRefused(t *testing.T) {
	for _, leafExists := range []bool{false, true} {
		name := "new leaf"
		if leafExists {
			name = "existing leaf"
		}
		t.Run(name, func(t *testing.T) {
			setUmask(t, 0o077)
			base := t.TempDir()
			leaf := filepath.Join(base, "leaf.txt")
			other := filepath.Join(base, "other.txt")
			writeWithMode(t, other, "other", 0o600)
			if leafExists {
				writeWithMode(t, leaf, "leaf", 0o600)
			}
			swapped := false
			beforeLeafOpenHook = func() {
				if leafExists {
					if err := os.Remove(leaf); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(other, leaf); err != nil {
					t.Fatal(err)
				}
				swapped = true
			}
			t.Cleanup(func() { beforeLeafOpenHook = nil })

			err := SecureWriteFileExactPerms(base, "leaf.txt", []byte("changed"), 0o644)
			if !errors.Is(err, ErrSymlinkInPath) {
				t.Fatalf("err = %v, want ErrSymlinkInPath", err)
			}
			if !swapped {
				t.Fatal("swap hook did not run")
			}
			requireFile(t, other, "other", 0o600)
		})
	}
}

func swapHook(t *testing.T, swap func()) *bool {
	t.Helper()
	swapped := false
	beforeLeafOpenHook = func() {
		swap()
		swapped = true
	}
	t.Cleanup(func() { beforeLeafOpenHook = nil })
	return &swapped
}

func mustLink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Link(oldname, newname); err != nil {
		t.Fatalf("hard link: %v", err)
	}
}

func TestSecureWriteFileExactPermsLeafSwappedForHardLinkRefused(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	leaf := filepath.Join(base, "leaf.txt")
	other := filepath.Join(base, "other.txt")
	writeWithMode(t, other, "other", 0o600)
	writeWithMode(t, leaf, "leaf", 0o600)
	swapped := swapHook(t, func() {
		if err := os.Remove(leaf); err != nil {
			t.Fatal(err)
		}
		mustLink(t, other, leaf)
	})

	err := SecureWriteFileExactPerms(base, "leaf.txt", []byte("changed"), 0o644)
	if !errors.Is(err, ErrSymlinkInPath) {
		t.Fatalf("err = %v, want ErrSymlinkInPath", err)
	}
	if !*swapped {
		t.Fatal("swap hook did not run")
	}
	requireFile(t, other, "other", 0o600)
}

// hardLinkedVictim returns base and a victim with the given mode in a sibling of
// base that is hard-linked at base/leaf.txt.
func hardLinkedVictim(t *testing.T, mode os.FileMode) (base, victim string) {
	t.Helper()
	parent := t.TempDir()
	base = filepath.Join(parent, "base")
	outside := filepath.Join(parent, "outside")
	for _, dir := range []string{base, outside} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	victim = filepath.Join(outside, "victim.txt")
	writeWithMode(t, victim, "victim", mode)
	mustLink(t, victim, filepath.Join(base, "leaf.txt"))
	return base, victim
}

func TestSecureWriteFileExactPermsHardLinkedLeafRefused(t *testing.T) {
	setUmask(t, 0o077)
	base, victim := hardLinkedVictim(t, 0o600)

	err := SecureWriteFileExactPerms(base, "leaf.txt", []byte("changed"), 0o644)
	if !errors.Is(err, ErrHardLinkedLeaf) {
		t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
	}
	requireFile(t, victim, "victim", 0o600)
}

func TestSecureWriteFileExactPermsNewLeafHardLinkedRefused(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	leaf := filepath.Join(base, "leaf.txt")
	other := filepath.Join(base, "other.txt")
	writeWithMode(t, other, "other", 0o600)
	swapped := swapHook(t, func() { mustLink(t, other, leaf) })

	err := SecureWriteFileExactPerms(base, "leaf.txt", []byte("changed"), 0o644)
	if !errors.Is(err, ErrHardLinkedLeaf) {
		t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
	}
	if !*swapped {
		t.Fatal("swap hook did not run")
	}
	requireFile(t, other, "other", 0o600)
}

func TestSecureWriteHardLinkedLeafRefusedOnEveryPath(t *testing.T) {
	setUmask(t, 0o077)
	const mode = 0o640
	changed := []byte("changed")
	cases := []struct {
		name  string
		write func(base string) error
	}{
		{"SecureWriteFile", func(base string) error {
			return SecureWriteFile(base, "leaf.txt", changed)
		}},
		{"SecureWriteFileWithPerms", func(base string) error {
			return SecureWriteFileWithPerms(base, "leaf.txt", changed, 0o644)
		}},
		{"SecureWriteFileExactPerms with the current mode", func(base string) error {
			return SecureWriteFileExactPerms(base, "leaf.txt", changed, mode)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base, victim := hardLinkedVictim(t, mode)

			err := tc.write(base)
			if !errors.Is(err, ErrHardLinkedLeaf) {
				t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
			}
			requireFile(t, victim, "victim", mode)
			requireFile(t, filepath.Join(base, "leaf.txt"), "victim", mode)
		})
	}
}

func TestSecureWriteNewLeafHardLinkedDuringOpenRefused(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	leaf := filepath.Join(base, "leaf.txt")
	other := filepath.Join(base, "other.txt")
	writeWithMode(t, other, "other", 0o600)
	swapped := swapHook(t, func() { mustLink(t, other, leaf) })

	err := SecureWriteFileWithPerms(base, "leaf.txt", []byte("changed"), 0o644)
	if !errors.Is(err, ErrHardLinkedLeaf) {
		t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
	}
	if !*swapped {
		t.Fatal("swap hook did not run")
	}
	requireFile(t, other, "other", 0o600)
}

func recheckHook(t *testing.T, change func()) *bool {
	t.Helper()
	ran := false
	beforeLeafRecheckHook = func() {
		change()
		ran = true
	}
	t.Cleanup(func() { beforeLeafRecheckHook = nil })
	return &ran
}

// The link count is read twice, on the handle and then at the name. "second name
// appears" is all the write path can observe of a link that is removed before the
// first read and put back before the second; "second name goes away" is the
// reverse order. Either one refuses the write.
func TestSecureWriteLeafLinkCountChangedDuringVerifyRefused(t *testing.T) {
	writers := []struct {
		name  string
		write func(base string) error
	}{
		{"WithPerms", func(base string) error {
			return SecureWriteFileWithPerms(base, "leaf.txt", []byte("changed"), 0o644)
		}},
		{"ExactPerms", func(base string) error {
			return SecureWriteFileExactPerms(base, "leaf.txt", []byte("changed"), 0o644)
		}},
	}
	for _, w := range writers {
		t.Run(w.name+" second name appears", func(t *testing.T) {
			setUmask(t, 0o077)
			parent := t.TempDir()
			base := filepath.Join(parent, "base")
			if err := os.Mkdir(base, 0o700); err != nil {
				t.Fatal(err)
			}
			leaf := filepath.Join(base, "leaf.txt")
			outside := filepath.Join(parent, "victim.txt")
			writeWithMode(t, leaf, "victim", 0o600)
			ran := recheckHook(t, func() { mustLink(t, leaf, outside) })

			err := w.write(base)
			if !errors.Is(err, ErrHardLinkedLeaf) {
				t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
			}
			if !*ran {
				t.Fatal("recheck hook did not run")
			}
			requireFile(t, outside, "victim", 0o600)
			requireFile(t, leaf, "victim", 0o600)
		})

		t.Run(w.name+" second name goes away", func(t *testing.T) {
			setUmask(t, 0o077)
			base, victim := hardLinkedVictim(t, 0o600)
			leaf := filepath.Join(base, "leaf.txt")
			ran := recheckHook(t, func() {
				if err := os.Remove(victim); err != nil {
					t.Fatal(err)
				}
			})

			err := w.write(base)
			if !errors.Is(err, ErrHardLinkedLeaf) {
				t.Fatalf("err = %v, want ErrHardLinkedLeaf", err)
			}
			if !*ran {
				t.Fatal("recheck hook did not run")
			}
			requireFile(t, leaf, "victim", 0o600)
		})
	}
}

// The mode is narrowed to the bits old and new mode share before the old content
// is truncated, and reaches the requested mode only after that.
func TestSecureWriteFileExactPermsNarrowsBeforeTruncate(t *testing.T) {
	cases := []struct {
		name               string
		old, perm, between os.FileMode
	}{
		{"opened up", 0o600, 0o644, 0o600},
		{"tightened", 0o644, 0o600, 0o600},
		{"bits moved", 0o640, 0o604, 0o600},
		{"set-id bit dropped", os.ModeSetuid | 0o755, 0o755, 0o755},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setUmask(t, 0o077)
			base := t.TempDir()
			path := filepath.Join(base, "f")
			writeWithMode(t, path, "old", tc.old)

			ran := false
			beforeTruncateHook = func() {
				ran = true
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode() & modeBits; got != tc.between {
					t.Errorf("mode before truncate = %v, want %v", got, tc.between)
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != "old" {
					t.Errorf("content before truncate = %q, %v; want the old content", got, err)
				}
			}
			t.Cleanup(func() { beforeTruncateHook = nil })

			if err := SecureWriteFileExactPerms(base, "f", []byte("new"), tc.perm); err != nil {
				t.Fatal(err)
			}
			if !ran {
				t.Fatal("the mode had to change, but the narrowing step did not run")
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode() & modeBits; got != tc.perm {
				t.Fatalf("final mode = %v, want %v", got, tc.perm)
			}
			requireFile(t, path, "new", tc.perm)
		})
	}
}
