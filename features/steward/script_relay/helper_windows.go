// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import "github.com/cfgis/cfgms/features/modules/stdlib/script"

// newHelperDir creates the helper directory with script.NewStagingDir. For the
// system context that is in the admin-only script staging base,
// %ProgramData%\cfgms\script-staging, secured with
// security.EnsureAdminOnlyStagingBase under the staging lock and checked
// (security.CheckAdminOnlyTree) once written. For a logged_in_user script (runAs set) it is in the
// user staging base, %ProgramData%\cfgms\script-user-staging, and once written
// the directory grants runAs's SID read and execute only, so the session
// user's PowerShell can load the module through PSModulePath but nobody but an
// administrator can change it. base is not used on Windows.
func newHelperDir(_ string, pattern string, runAs *script.ExecutionUser, populate func(dir string) error) (string, func(), error) {
	return script.NewStagingDir(pattern, runAs, populate)
}
