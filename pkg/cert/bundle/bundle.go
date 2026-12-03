// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package bundle provides read/write support for the CFGMS admin credential bundle.
//
// The bundle file (admin.bundle.yaml, mode 0600) contains everything the cfg CLI
// needs to authenticate as a CFGMS admin: the mTLS client certificate and key,
// the CA certificate for server verification, the controller URL, an audit subject,
// and identifiers for revocation lookup.
package bundle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.in/yaml.v3"
)

// ErrSymlinkTarget is returned by CheckTarget and Write when the bundle path
// is a symbolic link, or another kind of entry that redirects to a different
// place (a Windows reparse point). Test for it with errors.Is.
var ErrSymlinkTarget = errors.New("bundle path is a symbolic link or reparse point")

// Bundle holds the contents of an admin credential bundle file.
type Bundle struct {
	CertPEM         string `yaml:"cert_pem"`
	KeyPEM          string `yaml:"key_pem"`
	CAPEM           string `yaml:"ca_pem"`
	ControllerURL   string `yaml:"controller_url"`
	AuditSubject    string `yaml:"audit_subject"`
	CertSerial      string `yaml:"cert_serial"`
	CertFingerprint string `yaml:"cert_fingerprint"`
}

// Write serializes b to YAML and atomically writes it to path with mode 0600.
// The parent directory is created with mode 0700 if it does not exist.
//
// The content is staged in an exclusively created, randomly named file in the
// directory of path and then renamed over path. An entry that already exists
// under any other name in that directory is neither followed nor written to.
// When Write returns an error, it has removed the staging file.
//
// A path that is a symbolic link is refused (see CheckTarget) with an error
// that wraps ErrSymlinkTarget. Nothing is changed in that case: the link, the
// file it points to and the directory stay as they were. A link that is put at
// path after that check is replaced by the rename and never written through.
//
// The caller is responsible for chown on Linux if daemon-user ownership is required.
func Write(path string, b *Bundle) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("failed to create bundle directory: %w", err)
	}

	data, err := yaml.Marshal(b)
	if err != nil {
		return fmt.Errorf("failed to marshal bundle: %w", err)
	}

	if err := CheckTarget(path); err != nil {
		return err
	}

	stagingPath, err := stage(path, data)
	if err != nil {
		return err
	}

	// os.Rename replaces the entry at path and never follows it, so a link put
	// there after the check above is replaced, not written through.
	if err := os.Rename(stagingPath, path); err != nil {
		_ = os.Remove(stagingPath)
		return fmt.Errorf("failed to finalize bundle file: %w", err)
	}

	return nil
}

// CheckTarget reports whether Write accepts path as the place for a bundle.
// It returns an error that wraps ErrSymlinkTarget when path is a symbolic link
// or an irregular entry (on Windows, os.Lstat reports most reparse points that
// are not symbolic links, such as a directory junction, as irregular). A path
// that does not exist is accepted. Any
// other error from inspecting path is returned. CheckTarget creates nothing.
//
// Write calls CheckTarget itself. A caller that must not start work it cannot
// take back unless the bundle can be saved afterwards calls it first.
func CheckTarget(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to inspect bundle path: %w", err)
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("%w: %s", ErrSymlinkTarget, path)
	}
	return nil
}

// stage writes data to a new file next to path and returns the name of that
// file. os.CreateTemp creates the file exclusively (it never opens an entry
// that already exists) under a random name. When stage returns an error, the
// staging file has been removed.
func stage(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return "", fmt.Errorf("failed to create bundle staging file: %w", err)
	}
	stagingPath := f.Name()

	if err := writeStaged(f, data); err != nil {
		_ = f.Close()
		_ = os.Remove(stagingPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(stagingPath)
		return "", fmt.Errorf("failed to close bundle staging file: %w", err)
	}
	return stagingPath, nil
}

// writeStaged sets mode 0600 on the open staging file, then writes data and
// syncs it. The mode is set before any content exists, so the process umask
// cannot leave the bundle with a different mode. Windows has no mode bits.
func writeStaged(f *os.File, data []byte) error {
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0600); err != nil {
			return fmt.Errorf("failed to set bundle staging file mode: %w", err)
		}
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("failed to write bundle staging file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("failed to sync bundle staging file: %w", err)
	}
	return nil
}

// Read parses the YAML bundle at path and returns the Bundle.
func Read(path string) (*Bundle, error) {
	// #nosec G304 -- caller-controlled path; bundle files live under /etc/cfgms (root-owned)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read bundle: %w", err)
	}

	var b Bundle
	if err := yaml.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("failed to parse bundle: %w", err)
	}

	return &b, nil
}
