// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"fmt"
	"os"

	"github.com/cfgis/cfgms/pkg/security"
)

// NewStagingDir creates a new directory in the script staging base, the same
// base scripts are staged in (platformScriptStagingBase), named from pattern
// as os.MkdirTemp names it, and runs populate on it before returning it. It is
// for files a staged script uses while it runs, such as the API relay helper.
//
// On Unix the directory has mode 0700 and belongs to the steward process user.
// On Windows the base is first secured with security.EnsureAdminOnlyDir, as for
// a staged script, so the directory and everything populate writes inherit the
// admin-only DACL; if the base cannot be secured nothing is created. Creating,
// populating and removing hold the lock a staged Windows script holds, so
// EnsureAdminOnlyDir's walk of the base never races them.
//
// remove deletes the directory and its contents; it is safe to call more than
// once. On error nothing is left behind and remove is a no-op.
func NewStagingDir(pattern string, populate func(dir string) error) (dir string, remove func(), err error) {
	return newStagingDir(platformScriptStagingBase(), pattern, populate)
}

func newStagingDir(base, pattern string, populate func(dir string) error) (string, func(), error) {
	noop := func() {}

	windowsStagingMu.Lock()
	defer windowsStagingMu.Unlock()
	// A no-op off Windows, where the 0700 mode of the new directory protects it.
	if err := security.EnsureAdminOnlyDir(base); err != nil {
		return "", noop, fmt.Errorf("secure script staging directory: %w", err)
	}
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		return "", noop, fmt.Errorf("create staging directory: %w", err)
	}
	if err := populate(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", noop, err
	}
	remove := func() {
		windowsStagingMu.Lock()
		defer windowsStagingMu.Unlock()
		_ = os.RemoveAll(dir)
	}
	return dir, remove, nil
}
