// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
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

// SetSessionPurge lets the external tests shorten the minimum gap between two purges of
// session rows past their absolute expiry and lower the most rows one purge removes. It
// also forgets the time of the last purge, so LastSessionPurge then shows whether a
// write attempted one.
func (s *SQLiteSessionTokenStore) SetSessionPurge(interval time.Duration, batch int) {
	s.sessionPurgeInterval = interval
	s.sessionPurgeBatch = batch
	s.lastSessionPurge.Store(0)
}

// LastSessionPurge returns the unix time of the last purge attempt, zero for none.
func (s *SQLiteSessionTokenStore) LastSessionPurge() int64 { return s.lastSessionPurge.Load() }

// PurgeExpiredSessions runs one unthrottled purge as of now.
func (s *SQLiteSessionTokenStore) PurgeExpiredSessions(ctx context.Context, now time.Time, batch int) (int64, error) {
	return s.purgeExpiredSessions(ctx, now, batch)
}
