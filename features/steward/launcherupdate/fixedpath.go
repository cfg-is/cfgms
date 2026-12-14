// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrHashMismatch is returned when a file's SHA-256 is not the expected one.
var ErrHashMismatch = errors.New("launcherupdate: launcher SHA-256 mismatch")

// FileSHA256 returns the lowercase hex SHA-256 of the file at path.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- fixed launcher paths under the launcher root or test dirs
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// tempPrefix is the name prefix of the temp files copyExecutable creates next
// to dst: "." + the base name without a leading dot + ".tmp-".
func tempPrefix(dst string) string {
	return "." + strings.TrimPrefix(filepath.Base(dst), ".") + ".tmp-"
}

// copyExecutable copies src to dst (mode 0755) through a new temp file in
// dst's directory (O_EXCL, random name), synced and renamed over dst, so dst is
// either absent, the old file, or src in full. It returns the SHA-256 of the
// bytes it wrote, taken while writing, so the caller checks exactly those.
func copyExecutable(src, dst string) (string, error) {
	in, err := os.Open(src) // #nosec G304 -- fixed launcher paths under the launcher root or test dirs
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	// #nosec G301 -- launcher directories must stay traversable like versions/.
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	out, err := os.CreateTemp(filepath.Dir(dst), tempPrefix(dst)+"*")
	if err != nil {
		return "", err
	}
	tmp := out.Name()
	done := false
	defer func() {
		if !done {
			_ = out.Close()
			_ = os.Remove(tmp)
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		return "", err
	}
	// #nosec G302 -- 0755 is required for the launcher to execute.
	if err := out.Chmod(0o755); err != nil {
		return "", err
	}
	if err := out.Sync(); err != nil {
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	done = true
	return hex.EncodeToString(h.Sum(nil)), nil
}

// putAtFixedPath copies src next to the fixed path (p.IncomingPath), checks
// the SHA-256 of the bytes it wrote against wantSHA256, and moves them into
// p.LauncherPath with installAtFixedPath (a rename on one volume; on Windows
// the running launcher is renamed aside first). On any error the fixed path is
// left as it was.
func putAtFixedPath(p Paths, src, wantSHA256 string) error {
	incoming := p.IncomingPath()
	got, err := copyExecutable(src, incoming)
	if err != nil {
		return fmt.Errorf("launcherupdate: copy launcher next to the fixed path: %w", err)
	}
	if got != wantSHA256 {
		_ = os.Remove(incoming)
		return fmt.Errorf("%w: have %s, want %s", ErrHashMismatch, got, wantSHA256)
	}
	if err := installAtFixedPath(p, incoming); err != nil {
		_ = os.Remove(incoming)
		return fmt.Errorf("launcherupdate: move launcher into the fixed path: %w", err)
	}
	return nil
}

// requireRegularFile reports an error unless path is a regular file.
func requireRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("launcherupdate: %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("launcherupdate: %s is not a regular file", path)
	}
	return nil
}
