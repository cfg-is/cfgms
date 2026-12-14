// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

// The Windows launcher-guard mechanism is not built yet: Preflight returns
// ErrUnsupported, so a Windows steward never places a launcher or starts a
// guard, and these hooks have nothing to protect.

// checkTrustedDirs has no Windows check yet; see above.
func checkTrustedDirs(Paths) error { return nil }

// securePrivateDir does nothing on Windows yet; see above.
func securePrivateDir(string) error { return nil }

// openNoFollow is zero on Windows: no guard runs there yet (see above).
const openNoFollow = 0
