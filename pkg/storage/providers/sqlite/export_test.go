// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"database/sql"
	"time"
)

// OpenDB lets the external tests open a pool the way every provider store does.
func OpenDB(path string) (*sql.DB, error) { return openDB(path) }

// SetProofPurgeInterval lets the external tests shorten the minimum gap between two
// purges of expired proof IDs.
func (s *SQLiteSessionTokenStore) SetProofPurgeInterval(d time.Duration) {
	s.proofPurgeInterval = d
}
