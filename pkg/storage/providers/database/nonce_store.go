// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database implements NonceStore using PostgreSQL (Issue #3755, ADR-031
// amendment to ADR-011).
package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Compile-time assertion.
var _ business.SealedNonceStore = (*DatabaseNonceStore)(nil)

// expiredNonceBatch is how many expired nonces one statement deletes.
const expiredNonceBatch = 1000

// DatabaseNonceStore implements business.NonceStore using PostgreSQL.
type DatabaseNonceStore struct {
	db *sql.DB
}

// NewDatabaseNonceStore initialises the schema on the given shared connection
// pool and returns a ready-to-use NonceStore.
func NewDatabaseNonceStore(db *sql.DB, config map[string]interface{}) (*DatabaseNonceStore, error) {
	store := &DatabaseNonceStore{db: db}
	if err := store.initSchema(); err != nil {
		return nil, fmt.Errorf("database: failed to initialise nonce schema: %w", err)
	}
	return store, nil
}

func (s *DatabaseNonceStore) initSchema() error {
	ctx := context.Background()
	const lockID = 71934864 // advisory lock ID unique to refresh_nonces schema
	if _, err := s.db.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return fmt.Errorf("database: failed to acquire nonce schema lock: %w", err)
	}
	defer func() { _, _ = s.db.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockID) }()
	return NewDatabaseSchemas().CreateRefreshNoncesTable(ctx, s.db)
}

// Close is a no-op — DatabaseProvider.Close() owns the shared pool's lifecycle.
func (s *DatabaseNonceStore) Close() error {
	return nil
}

// PutNonce implements business.NonceStore.PutNonce.
func (s *DatabaseNonceStore) PutNonce(ctx context.Context, key string, entry []byte, ttl time.Duration) error {
	if key == "" {
		return fmt.Errorf("database: nonce key cannot be empty")
	}
	expiresAt := time.Now().UTC().Add(ttl)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO refresh_nonces (key, entry, expires_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (key) DO UPDATE SET entry = EXCLUDED.entry, expires_at = EXCLUDED.expires_at`,
		key, entry, expiresAt,
	)
	if err != nil {
		return fmt.Errorf("database: failed to store nonce: %w", err)
	}
	return nil
}

// GetAndConsumeNonce implements business.NonceStore.GetAndConsumeNonce.
// DELETE ... RETURNING is a single atomic statement: concurrent callers racing
// on the same key — including callers on different controller nodes — can
// never both observe found=true.
func (s *DatabaseNonceStore) GetAndConsumeNonce(ctx context.Context, key string) ([]byte, bool, error) {
	row := s.db.QueryRowContext(ctx, `
		DELETE FROM refresh_nonces WHERE key = $1 AND expires_at > $2 RETURNING entry`,
		key, time.Now().UTC(),
	)
	var entry []byte
	if err := row.Scan(&entry); err != nil {
		if err == sql.ErrNoRows {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("database: failed to consume nonce: %w", err)
	}
	return entry, true, nil
}

// RemoveNoncesExpiredBefore implements business.NonceStore. It deletes in batches, each
// its own transaction, and skips rows another statement holds, so nodes that remove at
// the same time do not wait for each other. A key that is stored again meanwhile is kept.
func (s *DatabaseNonceStore) RemoveNoncesExpiredBefore(ctx context.Context, before time.Time) (int64, error) {
	var removed int64
	for {
		res, err := s.db.ExecContext(ctx, `
			DELETE FROM refresh_nonces WHERE expires_at < $1 AND key IN (
				SELECT key FROM refresh_nonces WHERE expires_at < $1
				ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)`,
			before.UTC(), expiredNonceBatch,
		)
		if err != nil {
			return removed, fmt.Errorf("database: failed to remove expired nonces: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return removed, fmt.Errorf("database: failed to count removed nonces: %w", err)
		}
		removed += n
		if n < expiredNonceBatch {
			return removed, nil
		}
	}
}

// SealedNoncesAllowed implements business.SealedNonceStore. Unlike the formats that
// contractSteps names, encrypted nonces raise no floor: an entry lives for minutes, so a
// rollback leaves nothing behind that the previous version needs.
func (s *DatabaseNonceStore) SealedNoncesAllowed(ctx context.Context) (bool, error) {
	below, err := nodesBelow(ctx, s.db, sealedNonceReaderVersion)
	if err != nil {
		return false, fmt.Errorf("database: look for nodes that do not read encrypted nonces: %w", err)
	}
	return len(below) == 0, nil
}
