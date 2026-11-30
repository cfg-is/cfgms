// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package security

import "os"

// openLeafForWrite opens rel for writing inside root without truncating. Every
// component is resolved inside root. Root.OpenFile resolves a reparse point at the
// leaf when its target stays inside root, so the caller must verify the handle
// against a Lstat taken after the open before it truncates or writes; without
// O_TRUNC nothing is changed in a file reached through a swapped leaf.
func openLeafForWrite(root *os.Root, rel string, perm os.FileMode) (*os.File, error) {
	return root.OpenFile(rel, os.O_WRONLY|os.O_CREATE, perm)
}

// chmodHandle is a no-op on Windows, where File.Chmod would toggle the read-only
// attribute instead of setting permission bits.
func chmodHandle(_ *os.File, _ os.FileMode) error {
	return nil
}

// multiplyLinked always reports false on Windows, where os.FileInfo carries no
// link count; the secure write does not refuse a hard-linked file there.
func multiplyLinked(_ os.FileInfo) bool {
	return false
}
