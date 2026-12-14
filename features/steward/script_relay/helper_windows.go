// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import "github.com/cfgis/cfgms/features/modules/stdlib/script"

// newHelperDir creates the helper directory in the script staging base,
// %ProgramData%\cfgms\script-staging, secured admin-only with
// security.EnsureAdminOnlyDir under the staging lock (script.NewStagingDir).
// base is not used on Windows: the admin-only staging base is the only place a
// helper directory is created.
func newHelperDir(_ string, pattern string, populate func(dir string) error) (string, func(), error) {
	return script.NewStagingDir(pattern, populate)
}
