//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/cfgis/cfgms/features/modules/stdlib/file"
)

// defaultACLUserRWGroupROtherR is a system.posix_acl_default value granting
// user rw, group r and other r, under which a new file ignores the umask.
func defaultACLUserRWGroupROtherR() []byte {
	const (
		aclVersion  = 2
		aclUserObj  = 0x01
		aclGroupObj = 0x04
		aclOther    = 0x20
		aclNoID     = 0xffffffff
	)
	blob := binary.LittleEndian.AppendUint32(nil, aclVersion)
	for _, e := range []struct{ tag, perm uint16 }{{aclUserObj, 6}, {aclGroupObj, 4}, {aclOther, 4}} {
		blob = binary.LittleEndian.AppendUint16(blob, e.tag)
		blob = binary.LittleEndian.AppendUint16(blob, e.perm)
		blob = binary.LittleEndian.AppendUint32(blob, aclNoID)
	}
	return blob
}

func TestSetFileReportsModeDifferentFromUmaskExpectation(t *testing.T) {
	setUmask(t, 0o077)
	base := t.TempDir()
	err := syscall.Setxattr(base, "system.posix_acl_default", defaultACLUserRWGroupROtherR(), 0)
	if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skipf("filesystem of %s has no POSIX ACL support: %v", base, err)
	}
	if err != nil {
		t.Fatalf("setting the default ACL: %v", err)
	}
	path := filepath.Join(base, "app.conf")
	m, logger := moduleWithLogger(t)

	err = m.Set(context.Background(), path, desiredState(base, "content", 0))
	if !errors.Is(err, file.ErrUnexpectedFileMode) {
		t.Fatalf("err = %v, want ErrUnexpectedFileMode", err)
	}
	for _, part := range []string{"0644", "0600", "0077"} {
		if !strings.Contains(err.Error(), part) {
			t.Fatalf("error %q must contain %q", err, part)
		}
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("the file must stay in place: %v", readErr)
	}
	if string(got) != "content" {
		t.Fatalf("content = %q, want %q", got, "content")
	}
	requireMode(t, path, 0o644)
	if debug := umaskDebugEntries(logger); len(debug) != 1 {
		t.Fatalf("want exactly one umask debug entry, got %v", logger.DebugEntries)
	}

	if err := m.Set(context.Background(), path, desiredState(base, "content", 0)); err != nil {
		t.Fatalf("second Set of an existing file must not be checked: %v", err)
	}
	requireMode(t, path, 0o644)
}
