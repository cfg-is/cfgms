// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package script

import "errors"

// CheckUserCanReach is a POSIX permission check; on Windows nothing is shared
// with the session user (errStagingShareUnsupported), so it always refuses.
func CheckUserCanReach(_ string, _ *ExecutionUser) error {
	return errors.New("sharing files with the logged-in user is not supported on Windows")
}
