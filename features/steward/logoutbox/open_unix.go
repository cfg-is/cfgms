// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package logoutbox

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

type openMode int

const (
	openRead openMode = iota
	openAppend
	openUpdate // write in place
	openCreate
)

// openFile opens path without following a link and checks on the handle that it
// is a regular file of this process's user. openAppend and openUpdate also refuse
// a file with more than one name, so a planted hard link is never written to.
// openCreate fails on an existing name.
//
// pkg/security has a similar no-follow open, not exported; this one also needs
// O_NONBLOCK, so that a planted FIFO cannot block.
func openFile(path string, mode openMode) (*os.File, os.FileInfo, error) {
	flag := os.O_RDONLY
	switch mode {
	case openAppend:
		flag = os.O_WRONLY | os.O_APPEND
	case openUpdate:
		flag = os.O_WRONLY
	case openCreate:
		flag = os.O_WRONLY | os.O_APPEND | os.O_CREATE | os.O_EXCL
	}
	// #nosec G304 -- a fixed name inside the caller's own store directory
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, nil, openError(path, err)
	}
	info, err := f.Stat()
	if err == nil && !acceptable(info, mode) {
		err = fmt.Errorf("%w: %s", errUnsafeFile, path)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// openError marks the failures that mean the name is not a plain file: ELOOP is
// a link; EISDIR and ENXIO a directory, a socket or a FIFO with no reader.
func openError(path string, err error) error {
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENXIO) {
		return fmt.Errorf("%w: %s", errUnsafeFile, path)
	}
	return err
}

func acceptable(info os.FileInfo, mode openMode) bool {
	if !info.Mode().IsRegular() || !isOurs(info) {
		return false
	}
	if mode != openAppend && mode != openUpdate {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Nlink) == 1 //nolint:unconvert // Nlink is narrower on some platforms
}

// isOurs reports whether info is owned by the user this process runs as. Another
// user could change the file, or the names in the directory, at any time.
func isOurs(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid())
}

// prepareDir creates dir for the owner only.
func prepareDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkDir(dir); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o700 {
		return os.Chmod(dir, 0o700) // #nosec G302 -- a directory needs its search bit
	}
	return nil
}

// checkDir refuses a name that is not a directory of this process's user.
func checkDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if !isOurs(info) {
		return fmt.Errorf("%s belongs to another user", dir)
	}
	return nil
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the caller's own store directory
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
