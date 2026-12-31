// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// lockHeld reports whether a job holds job.lock. Where there is no job.lock it
// does not create one.
func lockHeld(ctx context.Context, folder string) (bool, error) {
	path := filepath.Join(folder, lockName)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	probe, cancel := context.WithTimeout(ctx, lockProbe)
	defer cancel()
	unlock, err := atomicfile.LockFile(probe, path)
	switch {
	case err == nil:
		unlock()
		return false, nil
	case ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded):
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("removaljob: look at %s: %w", path, err)
}

// createFolder replaces what is at folder with an empty private folder. The
// parent must be one that no other account can change. No link is followed:
// os.RemoveAll removes a link, not what it points at.
func createFolder(folder string) error {
	parent := filepath.Dir(folder)
	// #nosec G301 -- a system folder such as /opt is traversable.
	if err := os.Mkdir(parent, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("removaljob: create %s: %w", parent, err)
	}
	if err := checkParent(parent); err != nil {
		return fmt.Errorf("removaljob: %w", err)
	}
	if err := os.RemoveAll(folder); err != nil {
		return fmt.Errorf("removaljob: delete what an earlier removal left: %w", err)
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		return fmt.Errorf("removaljob: create the folder: %w", err)
	}
	if err := errors.Join(detachedjob.SecurePrivateDir(folder), detachedjob.CheckPrivateDir(folder)); err != nil {
		return errors.Join(fmt.Errorf("removaljob: %w", err), os.Remove(folder))
	}
	return nil
}

// copyProgram copies exe into folder and checks that what is on disk is what
// was read, and that only the job's account can change it.
func copyProgram(exe, folder string) error {
	dst := CopyPath(folder)
	read, err := writeCopy(exe, dst)
	if err != nil {
		return fmt.Errorf("removaljob: copy the steward program: %w", err)
	}
	written, err := hashFile(dst)
	if err != nil {
		return fmt.Errorf("removaljob: read the copy back: %w", err)
	}
	if !bytes.Equal(read, written) {
		return errors.New("removaljob: the copy of the steward program differs from the program")
	}
	// The umask may have taken the owner's execute bit.
	// #nosec G302 -- a program of the job's account alone.
	if err := os.Chmod(dst, 0o700); err != nil {
		return fmt.Errorf("removaljob: protect the copy: %w", err)
	}
	// Windows: a new file belongs to the account that created it, which need
	// not be one that the trust check accepts.
	if err := detachedjob.SecurePrivateDir(dst); err != nil {
		return fmt.Errorf("removaljob: protect the copy: %w", err)
	}
	if err := detachedjob.CheckExeTrusted(folder, dst); err != nil {
		return fmt.Errorf("removaljob: %w", err)
	}
	return validateExe(folder, dst)
}

// writeCopy creates dst, which must not exist, from src and returns the
// SHA-256 of what it read.
func writeCopy(src, dst string) (sum []byte, err error) {
	in, err := os.Open(src) // #nosec G304 -- the path of the running steward
	if err != nil {
		return nil, err
	}
	defer func() { _ = in.Close() }()
	// #nosec G302 G304 -- a program of the job's account alone, at a fixed name in its folder.
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	h := sha256.New()
	if _, err := io.Copy(out, io.TeeReader(in, h)); err != nil {
		return nil, err
	}
	if err := out.Sync(); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func hashFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the copy in the job's folder
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
