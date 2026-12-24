// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/sqlstore"
)

// SQLiteSessionTokenStore implements pkg/session.Store using SQLite.
// The primary key is SHA-256(token) hex; the raw token is never stored or logged.
// Multiple rows may share a session_id (current token + prior-token grace slot after Renew).
// Delete removes all rows for a session_id, making revocation visible across restarts and nodes.
type SQLiteSessionTokenStore struct {
	db *sql.DB

	// lastProofPurge is the unix time of the last purge of expired proof IDs;
	// proofPurgeInterval is the minimum gap between two purges.
	lastProofPurge     atomic.Int64
	proofPurgeInterval time.Duration

	// lastSessionPurge is the unix time of the last purge of rows past their absolute
	// expiry; sessionPurgeInterval is the minimum gap between two such purges and
	// sessionPurgeBatch the most rows one purge removes (a test may lower both).
	lastSessionPurge     atomic.Int64
	sessionPurgeInterval time.Duration
	sessionPurgeBatch    int
}

const (
	// defaultProofPurgeInterval bounds how often ReserveProofID sweeps expired proof IDs.
	defaultProofPurgeInterval = 30 * time.Second
	// defaultSessionPurgeInterval bounds how often Set and Rotate sweep rows past their
	// absolute expiry, and defaultSessionPurgeBatch how many rows one sweep removes.
	defaultSessionPurgeInterval = 30 * time.Second
	defaultSessionPurgeBatch    = 1000
)

// Compile-time assertion.
var _ session.Store = (*SQLiteSessionTokenStore)(nil)

// NewSessionTokenStore wraps an already-opened, schema-initialised *sql.DB as a session.Store.
// The caller retains ownership of db and must call db.Close() when done.
func NewSessionTokenStore(db *sql.DB) *SQLiteSessionTokenStore {
	return &SQLiteSessionTokenStore{
		db:                   db,
		proofPurgeInterval:   defaultProofPurgeInterval,
		sessionPurgeInterval: defaultSessionPurgeInterval,
		sessionPurgeBatch:    defaultSessionPurgeBatch,
	}
}

// Close closes the underlying database connection. Only call this when the
// store owns its *sql.DB exclusively (i.e. created via CreateSessionTokenStore,
// not via NewSessionTokenStore with a shared handle).
func (s *SQLiteSessionTokenStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// Set creates the Session under the given token hash (SHA-256 hex); it is used only
// when a session is first issued. The raw token is never passed to this method;
// callers must hash via session.HashToken. Writes to an existing session must use
// Update so they cannot resurrect a revoked session. A successful Set may purge rows
// past their absolute expiry (see purgeExpiredSessions).
func (s *SQLiteSessionTokenStore) Set(ctx context.Context, tokenHash string, sess *session.Session) error {
	if err := s.upsert(ctx, tokenHash, sess, false); err != nil {
		return err
	}
	s.maybePurgeExpiredSessions(ctx)
	return nil
}

// Update writes to an existing session (activity sync, token rotation, elevation).
// The write is a single INSERT ... SELECT ... WHERE EXISTS statement, so the live-row
// check and the write are one atomic statement under SQLite's writer serialization:
// a concurrent Delete of the same session either runs first (no row is written and
// ErrSessionNotFound is returned) or after (and removes the row).
// hash_expires_at is left untouched on conflict so a grace expiry stamped by
// StampGraceExpiry is not erased by a subsequent LastActivity sync.
func (s *SQLiteSessionTokenStore) Update(ctx context.Context, tokenHash string, sess *session.Session) error {
	return s.upsert(ctx, tokenHash, sess, true)
}

// sqlExecer is the write surface shared by *sql.DB and *sql.Tx.
type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *SQLiteSessionTokenStore) upsert(ctx context.Context, tokenHash string, sess *session.Session, requireLive bool) error {
	return upsertOn(ctx, s.db, tokenHash, sess, requireLive)
}

func upsertOn(ctx context.Context, db sqlExecer, tokenHash string, sess *session.Session, requireLive bool) error {
	var lastProvenAt interface{}
	if !sess.LastProvenAt.IsZero() {
		lastProvenAt = formatTime(sess.LastProvenAt)
	}
	guard := ""
	if requireLive {
		guard = ` AND EXISTS (SELECT 1 FROM session_token_records
			WHERE session_id = ? AND (hash_expires_at IS NULL OR hash_expires_at > ?))`
	}
	args := []interface{}{
		tokenHash,
		sess.ID,
		sess.PrincipalID,
		sess.ConnectionName,
		sess.TenantID,
		formatTime(sess.IssuedAt),
		formatTime(sess.LastActivity),
		formatTime(sess.AbsoluteExpiresAt),
		int(sess.Assurance),
		sess.BoundIP,
		lastProvenAt,
		sess.CredentialID,
		sess.LoginCredentialID,
		sess.RootScoped,
		sess.Channel,
		sess.CSRFTokenHash,
		sess.KeyThumbprint,
		sess.KeyAlgorithm,
	}
	if requireLive {
		args = append(args, sess.ID, formatTime(time.Now().UTC()))
	}
	// key_thumbprint and key_algorithm are absent from the DO UPDATE list on purpose: a
	// session's device key is written when its row is inserted and never changed by an
	// update of that row.
	// The static query fragments above are constants; all values are bound parameters.
	result, err := db.ExecContext(ctx, `
		INSERT INTO session_token_records
			(token_hash, session_id, principal_id, connection_name, tenant_id,
			 issued_at, last_activity, absolute_expires_at, hash_expires_at,
			 assurance, bound_ip, last_proven_at, credential_id, login_credential_id, root_scoped, channel, csrf_token_hash,
			 key_thumbprint, key_algorithm)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE 1 = 1`+guard+`
		ON CONFLICT(token_hash) DO UPDATE SET
			session_id          = excluded.session_id,
			principal_id        = excluded.principal_id,
			connection_name     = excluded.connection_name,
			tenant_id           = excluded.tenant_id,
			issued_at           = excluded.issued_at,
			last_activity       = excluded.last_activity,
			absolute_expires_at = excluded.absolute_expires_at,
			assurance           = excluded.assurance,
			bound_ip            = excluded.bound_ip,
			last_proven_at      = excluded.last_proven_at,
			credential_id       = excluded.credential_id,
			login_credential_id = excluded.login_credential_id,
			root_scoped         = excluded.root_scoped,
			channel             = excluded.channel,
			csrf_token_hash     = excluded.csrf_token_hash`, args...)
	if err != nil {
		return fmt.Errorf("sqlite: session token write failed: %w", err)
	}
	if requireLive {
		if n, _ := result.RowsAffected(); n == 0 {
			return session.ErrSessionNotFound
		}
	}
	return nil
}

// Rotate atomically makes newHash the session's current token and records prevExpiry
// as the grace expiry of prevHash. The transaction's first statement is the guarded
// UPDATE of prevHash (it matches only while prevHash is the session's current token),
// so the transaction takes SQLite's write lock before reading anything and is
// serialized with a concurrent Delete of the same session: Delete either commits first
// (the UPDATE matches no row and nothing is written) or after (and removes both rows).
// A successful Rotate may purge rows past their absolute expiry after its commit.
func (s *SQLiteSessionTokenStore) Rotate(ctx context.Context, prevHash, newHash string, sess *session.Session, prevExpiry time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: session token rotate: begin failed: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(ctx, `
		UPDATE session_token_records SET hash_expires_at = ?
		WHERE token_hash = ? AND session_id = ? AND hash_expires_at IS NULL`,
		formatTime(prevExpiry.UTC()), prevHash, sess.ID)
	if err != nil {
		return fmt.Errorf("sqlite: session token rotate failed: %w", err)
	}
	if n, _ := result.RowsAffected(); n == 0 {
		var one int
		err := tx.QueryRowContext(ctx, `
			SELECT 1 FROM session_token_records
			WHERE session_id = ? AND (hash_expires_at IS NULL OR hash_expires_at > ?) LIMIT 1`,
			sess.ID, formatTime(time.Now().UTC())).Scan(&one)
		if err == sql.ErrNoRows {
			return session.ErrSessionNotFound
		}
		if err != nil {
			return fmt.Errorf("sqlite: session token rotate: liveness check failed: %w", err)
		}
		return session.ErrTokenRotated
	}
	if err := upsertOn(ctx, tx, newHash, sess, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: session token rotate: commit failed: %w", err)
	}
	s.maybePurgeExpiredSessions(ctx)
	return nil
}

// Get returns the Session for the given token hash.
// Returns ErrSessionNotFound when the hash is absent (including after Delete)
// or when the hash has passed its per-hash expiry set by StampGraceExpiry.
func (s *SQLiteSessionTokenStore) Get(ctx context.Context, tokenHash string) (*session.Session, error) {
	return s.queryLiveSession(ctx, "get", `
		SELECT session_id, principal_id, connection_name, tenant_id,
		       issued_at, last_activity, absolute_expires_at,
		       assurance, bound_ip, last_proven_at, credential_id, login_credential_id, root_scoped, channel, csrf_token_hash,
		       key_thumbprint, key_algorithm
		FROM session_token_records
		WHERE token_hash = ?
		  AND (hash_expires_at IS NULL OR hash_expires_at > ?)`, tokenHash)
}

// GetByID returns any live session record for the given session ID.
// Used by Revoke's cache-miss branch to verify a session's Channel before deleting it.
// Returns ErrSessionNotFound when no non-expired record exists for id.
func (s *SQLiteSessionTokenStore) GetByID(ctx context.Context, id string) (*session.Session, error) {
	return s.queryLiveSession(ctx, "get by id", `
		SELECT session_id, principal_id, connection_name, tenant_id,
		       issued_at, last_activity, absolute_expires_at,
		       assurance, bound_ip, last_proven_at, credential_id, login_credential_id, root_scoped, channel, csrf_token_hash,
		       key_thumbprint, key_algorithm
		FROM session_token_records
		WHERE session_id = ?
		  AND (hash_expires_at IS NULL OR hash_expires_at > ?)
		LIMIT 1`, id)
}

// queryLiveSession runs a single-row session SELECT whose second placeholder is the
// current time, and decodes it. op names the lookup in the wrapped error text.
func (s *SQLiteSessionTokenStore) queryLiveSession(ctx context.Context, op, query string, arg any) (*session.Session, error) {
	now := formatTime(time.Now().UTC())
	var sess session.Session
	var issuedAt, lastActivity, absoluteExpiresAt string
	var assurance int
	var lastProvenAt sql.NullString
	var credentialID []byte
	var loginCredentialID []byte
	err := s.db.QueryRowContext(ctx, query, arg, now).Scan(
		&sess.ID, &sess.PrincipalID, &sess.ConnectionName, &sess.TenantID,
		&issuedAt, &lastActivity, &absoluteExpiresAt,
		&assurance, &sess.BoundIP, &lastProvenAt, &credentialID, &loginCredentialID, &sess.RootScoped, &sess.Channel, &sess.CSRFTokenHash,
		&sess.KeyThumbprint, &sess.KeyAlgorithm,
	)
	if err == sql.ErrNoRows {
		return nil, session.ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: session token %s failed: %w", op, err)
	}
	sess.IssuedAt = parseTime(issuedAt)
	sess.LastActivity = parseTime(lastActivity)
	sess.AbsoluteExpiresAt = parseTime(absoluteExpiresAt)
	sess.Assurance = session.AssuranceLevel(assurance)
	if lastProvenAt.Valid && lastProvenAt.String != "" {
		sess.LastProvenAt = parseTime(lastProvenAt.String)
	}
	if len(credentialID) > 0 {
		sess.CredentialID = credentialID
	}
	if len(loginCredentialID) > 0 {
		sess.LoginCredentialID = loginCredentialID
	}
	return &sess, nil
}

// Delete removes all token-hash rows associated with the given session ID,
// invalidating the current token and any in-grace prior token simultaneously.
// Returns ErrSessionNotFound when no rows matched (session was not in the store).
func (s *SQLiteSessionTokenStore) Delete(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx,
		`DELETE FROM session_token_records WHERE session_id = ?`, id)
	if err != nil {
		return fmt.Errorf("sqlite: session token delete failed: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return session.ErrSessionNotFound
	}
	return nil
}

// ListAll returns one Session per unique session_id, de-duplicating rows that share
// a session_id (current token + grace slot). Grace-expired rows (hash_expires_at < now)
// are excluded. The returned slice is ordered by insertion order (ascending rowid).
// ListAll does not filter by session idle/absolute expiry; the caller (Manager.List) does.
func (s *SQLiteSessionTokenStore) ListAll(ctx context.Context) ([]*session.Session, error) {
	now := formatTime(time.Now().UTC())
	rows, err := s.db.QueryContext(ctx, `
		SELECT token_hash, session_id, principal_id, connection_name, tenant_id,
		       issued_at, last_activity, absolute_expires_at,
		       assurance, bound_ip, last_proven_at, credential_id, login_credential_id, root_scoped, channel, csrf_token_hash,
		       key_thumbprint, key_algorithm
		FROM session_token_records
		WHERE hash_expires_at IS NULL OR hash_expires_at > ?
		ORDER BY rowid`, now)
	if err != nil {
		return nil, fmt.Errorf("sqlite: session token list failed: %w", err)
	}
	defer func() { _ = rows.Close() }()

	seen := make(map[string]struct{})
	var sessions []*session.Session
	for rows.Next() {
		var tokenHash string
		var sess session.Session
		var issuedAt, lastActivity, absoluteExpiresAt string
		var assurance int
		var lastProvenAt sql.NullString
		var credentialID []byte
		var loginCredentialID []byte
		if err := rows.Scan(
			&tokenHash, &sess.ID, &sess.PrincipalID, &sess.ConnectionName, &sess.TenantID,
			&issuedAt, &lastActivity, &absoluteExpiresAt,
			&assurance, &sess.BoundIP, &lastProvenAt, &credentialID, &loginCredentialID, &sess.RootScoped, &sess.Channel, &sess.CSRFTokenHash,
			&sess.KeyThumbprint, &sess.KeyAlgorithm,
		); err != nil {
			return nil, fmt.Errorf("sqlite: session token list scan failed: %w", err)
		}
		if _, dup := seen[sess.ID]; dup {
			continue
		}
		seen[sess.ID] = struct{}{}
		sess.IssuedAt = parseTime(issuedAt)
		sess.LastActivity = parseTime(lastActivity)
		sess.AbsoluteExpiresAt = parseTime(absoluteExpiresAt)
		sess.Assurance = session.AssuranceLevel(assurance)
		if lastProvenAt.Valid && lastProvenAt.String != "" {
			sess.LastProvenAt = parseTime(lastProvenAt.String)
		}
		if len(credentialID) > 0 {
			sess.CredentialID = credentialID
		}
		if len(loginCredentialID) > 0 {
			sess.LoginCredentialID = loginCredentialID
		}
		cp := sess
		sessions = append(sessions, &cp)
	}
	return sessions, rows.Err()
}

// StampGraceExpiry sets the per-hash expiry on a prior-token grace entry.
// Rotate stamps the rotated-away hash atomically with writing its successor; this
// method remains for administrative use and tests.
func (s *SQLiteSessionTokenStore) StampGraceExpiry(ctx context.Context, tokenHash string, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE session_token_records SET hash_expires_at = ? WHERE token_hash = ?`,
		formatTime(expiresAt.UTC()), tokenHash)
	return err
}

// ReserveProofID records id as used until expiresAt and reports whether this call was
// the first to record it. The insert and the check are one statement: the row is
// inserted, or an existing row whose expiry has passed is taken over, and the
// affected-row count tells the two outcomes from "already recorded". SQLite serializes
// writers, so of two calls with the same id before expiresAt exactly one gets true.
// An expiresAt that is not after the store's clock is refused with (false, nil) and
// nothing is recorded. Expired ids are purged at most once per proofPurgeInterval.
func (s *SQLiteSessionTokenStore) ReserveProofID(ctx context.Context, id string, expiresAt time.Time) (bool, error) {
	if id == "" {
		return false, errors.New("sqlite: session proof id reserve: empty id")
	}
	now := time.Now().UTC()
	if !expiresAt.After(now) {
		// An expired proof is never recorded: this store's clock decides. Compared as
		// times, not as formatted text, which is not ordered at sub-second precision.
		return false, nil
	}
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO session_proof_ids (proof_id, expires_at) VALUES (?, ?)
		ON CONFLICT(proof_id) DO UPDATE SET expires_at = excluded.expires_at
		WHERE session_proof_ids.expires_at <= ?`,
		id, expiresAt.UnixNano(), now.UnixNano())
	if err != nil {
		return false, fmt.Errorf("sqlite: session proof id reserve failed: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: session proof id reserve: rows affected: %w", err)
	}
	s.purgeProofIDs(ctx, now)
	return n == 1, nil
}

// purgeProofIDs deletes expired proof IDs, at most once per proofPurgeInterval per store.
func (s *SQLiteSessionTokenStore) purgeProofIDs(ctx context.Context, now time.Time) {
	if !sqlstore.PurgeDue(&s.lastProofPurge, s.proofPurgeInterval, defaultProofPurgeInterval, now.Unix()) {
		return
	}
	// Best-effort: a failed purge only leaves expired rows for the next one and must
	// not fail the reservation that already succeeded.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM session_proof_ids WHERE expires_at <= ?`, now.UnixNano()); err != nil {
		logging.ForComponent("storage_sqlite").Warn("Failed to purge expired session proof ids",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// maybePurgeExpiredSessions runs purgeExpiredSessions at most once per
// sessionPurgeInterval per store. It is best-effort: a failure is logged and leaves the
// rows for a later purge, and never changes the result of the Set or Rotate that ran it.
func (s *SQLiteSessionTokenStore) maybePurgeExpiredSessions(ctx context.Context) {
	now := time.Now()
	if !sqlstore.PurgeDue(&s.lastSessionPurge, s.sessionPurgeInterval, defaultSessionPurgeInterval, now.Unix()) {
		return
	}
	batch := s.sessionPurgeBatch
	if batch <= 0 {
		batch = defaultSessionPurgeBatch
	}
	if _, err := s.purgeExpiredSessions(ctx, now, batch); err != nil {
		logging.ForComponent("storage_sqlite").Warn("Failed to purge expired session tokens",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// purgeExpiredSessions removes at most batch rows whose absolute expiry is before now
// and returns how many it removed. All rows of a session share its absolute expiry, so
// they all become removable together (a batch may still split them over two purges), and
// a rotated-away row of a live session stays until then (Update keeps a row's
// hash_expires_at on conflict, so removing it earlier would let a later Update write
// that hash again as a current one).
//
// absolute_expires_at is RFC 3339 text with trailing zeros trimmed: ordered as text
// across whole seconds, not inside one ("...:05Z" sorts after "...:05.5Z"). The cutoff
// is therefore now truncated to its second, without fraction or zone, so a row matches
// only when its second is before now's; a row that expires within the current second
// waits for a later purge and a row whose expiry is still ahead is never removed.
func (s *SQLiteSessionTokenStore) purgeExpiredSessions(ctx context.Context, now time.Time, batch int) (int64, error) {
	cutoff := now.UTC().Format("2006-01-02T15:04:05")
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM session_token_records WHERE token_hash IN (
			SELECT token_hash FROM session_token_records
			WHERE absolute_expires_at < ?
			LIMIT ?)`, cutoff, batch)
	if err != nil {
		return 0, fmt.Errorf("sqlite: session token purge failed: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlite: session token purge: rows affected: %w", err)
	}
	return n, nil
}
