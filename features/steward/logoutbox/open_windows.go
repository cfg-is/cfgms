// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package logoutbox

import (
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

// openFile opens path without traversing a reparse point and checks on the
// handle that it is a plain file. openAppend and openUpdate also refuse a file with
// more than one name. openCreate fails on an existing name. All handles share delete, so
// that the reader's open files do not stop the writer's eviction.
//
// pkg/security has a similar no-follow open, not exported and without the
// delete sharing.
func openFile(path string, mode openMode) (*os.File, os.FileInfo, error) {
	h, err := createHandle(path, mode)
	if err != nil {
		// A directory does not open this way; say what it is.
		if info, lerr := os.Lstat(path); lerr == nil && !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%w: %s", errUnsafeFile, path)
		}
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := checkHandle(h, mode); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%w: %s", errUnsafeFile, path)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func createHandle(path string, mode openMode) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	access := uint32(syscall.GENERIC_READ)
	disposition := uint32(syscall.OPEN_EXISTING)
	switch mode {
	case openAppend:
		access = syscall.FILE_APPEND_DATA
	case openUpdate:
		access = syscall.GENERIC_WRITE
	case openCreate:
		access, disposition = syscall.GENERIC_WRITE, syscall.CREATE_NEW
	}
	return syscall.CreateFile(p, access,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, disposition,
		syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func checkHandle(h syscall.Handle, mode openMode) error {
	var hi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &hi); err != nil {
		return err
	}
	if hi.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 ||
		((mode == openAppend || mode == openUpdate) && hi.NumberOfLinks != 1) {
		return errUnsafeFile
	}
	return nil
}

// prepareDir creates dir. Its access rules come from the parent.
func prepareDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return checkDir(dir)
}

// checkDir refuses a name that is not a directory.
func checkDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

// syncDir does nothing: Windows has no directory flush.
func syncDir(string) error { return nil }
