// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package file

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// keepOwner gives f the owner and group of original when they differ.
func keepOwner(f *os.File, original fs.FileInfo) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	have, haveOK := info.Sys().(*syscall.Stat_t)
	want, wantOK := original.Sys().(*syscall.Stat_t)
	if !haveOK || !wantOK {
		return errors.New("cannot determine the owner of a log file")
	}
	if have.Uid == want.Uid && have.Gid == want.Gid {
		return nil
	}
	return f.Chown(int(want.Uid), int(want.Gid))
}

// syncDirectory writes a rename in dir to disk where the file system supports
// it. A failure is not reported: the rename is done, and after a crash the name
// stands for either the whole old file or the whole new one.
func syncDirectory(dir string) {
	if d, err := os.Open(dir); err == nil { // #nosec G304 - the configured log directory
		_ = d.Sync()
		_ = d.Close()
	}
}
