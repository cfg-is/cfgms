// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package stewardtypes

import "slices"

// A retired key is a setting that no longer exists. The steward drops one from
// its local file and the controller notes one in an upload. The list is here
// because the controller does not import steward packages.

// RetiredKey is the exact path of a retired setting.
type RetiredKey struct {
	Section string
	Name    string
}

// String returns the dotted path of the key.
func (k RetiredKey) String() string { return k.Section + "." + k.Name }

var retiredKeys = []RetiredKey{{Section: "steward", Name: "dna_refresh_interval"}}

// RetiredKeys returns the retired settings.
func RetiredKeys() []RetiredKey { return slices.Clone(retiredKeys) }
