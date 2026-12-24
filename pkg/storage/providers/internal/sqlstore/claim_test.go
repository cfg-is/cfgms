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

	claimed, at, err = ClaimThrough(ctx, db, `INSERT INTO claims SELECT ?1, ?2 WHERE ?3 < 0`, read, "gone", due, through)
	require.NoError(t, err)
	assert.False(t, claimed)
	assert.True(t, through.Equal(at), "no trigger: nothing is left to claim")
	claimed, at, err = ClaimThrough(ctx, db, `INSERT INTO claims SELECT ?1, ?2 WHERE ?3 < 0`, read, "a", due.Add(time.Hour), due.Add(2*time.Hour))
	require.NoError(t, err)
	assert.False(t, claimed)
	assert.True(t, due.Add(2*time.Hour).Equal(at), "an earlier claim outlived its trigger")

	_, _, err = ClaimThrough(ctx, db, upsert, read, "", due, through)
	require.Error(t, err)
	_, _, err = ClaimThrough(ctx, db, `INSERT INTO missing VALUES (?, ?, ?)`, read, "a", due, through)
	require.Error(t, err)
}

// TestDeleteWithClaim: the trigger and its claim go together or not at all.
func TestDeleteWithClaim(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "claims.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	ctx := context.Background()
	for _, stmt := range []string{
		`CREATE TABLE triggers (id TEXT PRIMARY KEY)`, `CREATE TABLE claims (id TEXT PRIMARY KEY)`,
		`INSERT INTO triggers VALUES ('a')`, `INSERT INTO claims VALUES ('a'), ('b')`,
	} {
		_, err = db.ExecContext(ctx, stmt)
		require.NoError(t, err)
	}
	const deleteTrigger, deleteClaim = `DELETE FROM triggers WHERE id = ?`, `DELETE FROM claims WHERE id = ?`
	rows := func() (n int) {
		require.NoError(t, db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM triggers) + (SELECT COUNT(*) FROM claims)`).Scan(&n))
		return n
	}

	_, err = DeleteWithClaim(ctx, db, deleteTrigger, `DELETE FROM missing WHERE id = ?`, "a")
	require.Error(t, err)
	assert.Equal(t, 3, rows(), "a claim that cannot be deleted keeps the trigger")

	found, err := DeleteWithClaim(ctx, db, deleteTrigger, deleteClaim, "a")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, 1, rows())

	found, err = DeleteWithClaim(ctx, db, deleteTrigger, deleteClaim, "b")
	require.NoError(t, err)
	assert.False(t, found, "no such trigger")
	assert.Zero(t, rows(), "a claim left without a trigger goes too")
}
