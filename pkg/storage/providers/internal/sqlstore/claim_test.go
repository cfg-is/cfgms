// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlstore

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

// TestClaimThrough: a claim that is not given stays not given when the stored claim
// cannot be read, so the due time is not fired twice.
func TestClaimThrough(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "claims.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	ctx := context.Background()
	_, err = db.ExecContext(ctx, `CREATE TABLE claims (id TEXT PRIMARY KEY, through INTEGER NOT NULL)`)
	require.NoError(t, err)
	const (
		upsert = `INSERT INTO claims (id, through) VALUES (?, ?)
			ON CONFLICT (id) DO UPDATE SET through = excluded.through WHERE claims.through < ?`
		read       = `SELECT through FROM claims WHERE id = ?`
		unreadable = `SELECT through FROM missing WHERE id = ?`
	)
	due := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	through := due.Add(time.Second)

	claimed, _, err := ClaimThrough(ctx, db, upsert, read, "a", due, through)
	require.NoError(t, err)
	assert.True(t, claimed)

	claimed, at, err := ClaimThrough(ctx, db, upsert, read, "a", due, due.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, claimed)
	assert.True(t, through.Equal(at))

	claimed, at, err = ClaimThrough(ctx, db, upsert, unreadable, "a", due, due.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, claimed)
	assert.True(t, due.Equal(at))

	_, _, err = ClaimThrough(ctx, db, upsert, read, "", due, through)
	require.Error(t, err)
	_, _, err = ClaimThrough(ctx, db, `INSERT INTO missing VALUES (?, ?, ?)`, read, "a", due, through)
	require.Error(t, err)
}
