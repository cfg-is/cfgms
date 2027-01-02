// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

// openNoFollow is zero on Windows: launchers\ is private to SYSTEM and
// Administrators (detachedjob.SecurePrivateDir), so no other account can plant
// a link there.
const openNoFollow = 0
