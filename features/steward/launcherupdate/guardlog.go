// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"os"
	"path/filepath"
)

// GuardLogPath is <Root>/launchers/guard.log, the log of the guard runs.
// The guard's stderr is not kept by every OS facility that starts it (Task
// Scheduler, launchd), so the guard writes its log here too.
func GuardLogPath(p Paths) string { return filepath.Join(p.Dir(), "guard.log") }

// OpenGuardLog opens guard.log for appending, creating it 0600. It never
// follows a symlink at the log path (POSIX) and does not create launchers/:
// without it no change can be pending. The guard calls it only after it holds
// guard.lock and the launcher directories passed the trust check.
func OpenGuardLog(p Paths) (*os.File, error) {
	// #nosec G304 -- fixed path under the trusted launcher root.
	return os.OpenFile(GuardLogPath(p), os.O_WRONLY|os.O_CREATE|os.O_APPEND|openNoFollow, 0o600)
}
