// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logstore

import (
	"context"
	"time"
)

// SetPurgeBounds lets a test reach the bounds of a purge with few records.
func (s *Store) SetPurgeBounds(chunk int, records int64, stewards int) {
	s.bounds = purgeBounds{chunk: chunk, records: records, stewards: stewards}
}

// Elapse lets a test go on as if d had passed since the last purge.
func (s *Store) Elapse(d time.Duration) { s.lastPurge.Add(-int64(d / time.Second)) }

// MaybePurge runs a purge when one is due, as Append does after its commit.
func (s *Store) MaybePurge(ctx context.Context) { s.maybePurge(ctx) }
