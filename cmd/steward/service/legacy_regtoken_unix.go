// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package service

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxServiceDefinitionSize bounds the read of a unit file or plist.
const maxServiceDefinitionSize = 1 << 20

// errDefinitionChanged reports that the service definition was replaced while
// it was being rewritten; nothing was written over it.
var errDefinitionChanged = errors.New("service definition changed while it was being rewritten; left as it is")

// rewriteDefinitionFile rewrites the service definition file at path with
// rewrite. Only a LegacyTokenRemoved outcome writes: the new content goes into
// a temp file in the same directory with the old mode and owner,
// is synced, and is renamed over path once a re-stat shows path is still the
// file that was read. A missing file is LegacyTokenNoDefinition. Errors never
// carry the file content.
func rewriteDefinitionFile(path string, rewrite func(string) (string, LegacyTokenOutcome)) (LegacyTokenOutcome, error) {
	content, before, err := readDefinitionFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return LegacyTokenNoDefinition, nil
	}
	if err != nil {
		return "", err
	}
	updated, outcome := rewrite(content)
	if outcome != LegacyTokenRemoved {
		return outcome, nil
	}
	if err := replaceDefinitionFile(path, []byte(updated), before); err != nil {
		return "", err
	}
	return LegacyTokenRemoved, nil
}

// readDefinitionFile reads a regular, non-symlink file of bounded size and
// returns its content and the FileInfo it was read from.
func readDefinitionFile(path string) (string, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //#nosec G304 -- fixed service definition path
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("inspect service definition %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("service definition %s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxServiceDefinitionSize+1))
	if err != nil {
		return "", nil, fmt.Errorf("read service definition %s: %w", path, err)
	}
	if len(data) > maxServiceDefinitionSize {
		return "", nil, fmt.Errorf("service definition %s is larger than %d bytes", path, maxServiceDefinitionSize)
	}
	return string(data), info, nil
}

// replaceDefinitionFile writes data to a temp file beside path with the mode
// and owner of before, syncs it, and renames it over path if path is still the
// file described by before.
func replaceDefinitionFile(path string, data []byte, before fs.FileInfo) error {
	dir := filepath.Dir(path)
	removeLeftoverTemps(dir, filepath.Base(path))
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary service definition: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := writeDefinitionTemp(tmp, data, before); err != nil {
		return err
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return errDefinitionChanged
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install rewritten service definition: %w", err)
	}
	committed = true
	syncDir(dir)
	return nil
}

// removeLeftoverTemps removes the temp files an earlier rewrite of base left
// in dir when it was interrupted before its rename: regular files named
// .<base>.*.tmp, the pattern replaceDefinitionFile creates them with. A
// symlink, directory or anything else with that name is left alone, and a
// failure to remove one is not reported: the rewrite does not depend on it.
func removeLeftoverTemps(dir, base string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prefix, suffix := "."+base+".", ".tmp"
	for _, e := range entries {
		name := e.Name()
		if len(name) < len(prefix)+len(suffix) || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
			continue
		}
		if !e.Type().IsRegular() {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// writeDefinitionTemp gives tmp the mode and owner of before, writes data,
// syncs and closes it.
func writeDefinitionTemp(tmp *os.File, data []byte, before fs.FileInfo) error {
	err := tmp.Chmod(before.Mode().Perm())
	if err == nil {
		err = chownLike(tmp, before)
	}
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write temporary service definition: %w", err)
	}
	return nil
}

// chownLike gives f the owner and group of before when they differ from f's.
func chownLike(f *os.File, before fs.FileInfo) error {
	want, ok := before.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine the owner of the service definition")
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if got, ok := info.Sys().(*syscall.Stat_t); ok && got.Uid == want.Uid && got.Gid == want.Gid {
		return nil
	}
	return f.Chown(int(want.Uid), int(want.Gid))
}

// syncDir makes a rename in dir durable. A failure leaves the rename in place
// and is not reported: the rewrite already succeeded.
func syncDir(dir string) {
	d, err := os.Open(dir) //#nosec G304 -- directory of the fixed service definition path
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
