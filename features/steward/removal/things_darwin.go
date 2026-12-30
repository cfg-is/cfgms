// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package removal

// SystemThings returns how the things of f are checked and removed on this host.
func SystemThings(f Footprint) map[ThingID]Thing {
	return map[ThingID]Thing{
		ThingDeviceKeys: deviceKeysThing(f.IdentityDirs),
		ThingPkgReceipt: receiptThing("/usr/sbin/pkgutil", pkgID),
	}
}
