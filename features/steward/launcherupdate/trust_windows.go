// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

// checkTrustedDirs has no Windows check yet: the launcher root sits under
// Program Files, whose ACL only administrators and SYSTEM can write. The
// Windows slice of epic #6896 decides whether the guard checks the ACL itself.
func checkTrustedDirs(Paths) error { return nil }
