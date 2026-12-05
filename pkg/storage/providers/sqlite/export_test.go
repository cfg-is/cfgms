// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import "time"

// SetProofPurgeInterval lets the external tests shorten the minimum gap between two
// purges of expired proof IDs.
func (s *SQLiteSessionTokenStore) SetProofPurgeInterval(d time.Duration) {
	s.proofPurgeInterval = d
}
