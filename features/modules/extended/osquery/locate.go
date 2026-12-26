// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

// moduleName is the name of the osquery bundle and of its folder in the module
// folder of a steward.
const moduleName = "osquery"

// FindInstalled returns the osquery bundle in modulesRoot, the module folder of
// the steward, and the folder it is installed in. It trusts nothing it reads: a
// Runner checks the result again before each start.
//
// The error is ErrNoVerifiedInstallation when there is no osquery bundle, and
// ErrBinaryRefused when there is one that cannot be used.
func FindInstalled(modulesRoot string) (*bundle.Bundle, string, error) {
	root := filepath.Join(modulesRoot, moduleName)
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return nil, "", ErrNoVerifiedInstallation
	}
	b, err := bundle.ReadInstalled(root)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", ErrBinaryRefused, err)
	}
	if b.Manifest == nil || b.Manifest.Name != moduleName {
		return nil, "", fmt.Errorf("%w: the bundle in its folder is another module", ErrBinaryRefused)
	}
	return b, root, nil
}
