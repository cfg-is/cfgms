// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/pkg/logging"
)

// managedSession tracks the rolling-token state for a single live session.
// mu serialises Renew calls so two concurrent prior-token requests cannot
// each trigger a rotation (compare-and-swap semantics without atomic ops).
type managedSession struct {
	mu          sync.Mutex
	session     *Session
	currentHash string
	prevHash    string    // non-empty during the GraceWindow following a Renew
	prevExpiry  time.Time // absolute time after which prevHash is rejected; zero when prevHash is ""
	revoked     bool
}

// manager implements Manager using a pluggable Store and an injectable clock.
type manager struct {
	cfg     Config
	store   Store
	clockFn func() time.Time

	mu       sync.RWMutex
	sessions map[string]*managedSession // key = session ID
	byHash   map[string]*managedSession // key = token hash (current or prev)
}

// NewManager creates a Manager that delegates persistence to store.
// Pass time.Now as clockFn in production; inject a fixed or advancing clock in tests.
func NewManager(cfg Config, store Store, clockFn func() time.Time) Manager {
	if clockFn == nil {
		clockFn = time.Now
	}
	return &manager{
		cfg:      cfg,
		store:    store,
		clockFn:  clockFn,
		sessions: make(map[string]*managedSession),
		byHash:   make(map[string]*managedSession),
	}
}

// Issue mints a new session for the given principal. It returns the live Session
// record and an opaque 43-char base64url bearer token. The controller stores only
// SHA-256(token); the raw token is returned once and never persisted.
func (m *manager) Issue(ctx context.Context, principalID, connectionName, tenantID string) (*Session, string, error) {
	return m.IssueWith(ctx, IssueParams{PrincipalID: principalID, ConnectionName: connectionName, TenantID: tenantID})
}

// IssueBound mints a session that records the WebAuthn credentials it derives from at
// creation (Issue #5199). See the Manager interface doc comment.
func (m *manager) IssueBound(ctx context.Context, principalID, connectionName, tenantID string, rootScoped bool, loginCredentialID, credentialID []byte) (*Session, string, error) {
	return m.IssueWith(ctx, IssueParams{
		PrincipalID: principalID, ConnectionName: connectionName, TenantID: tenantID,
		RootScoped: rootScoped, LoginCredentialID: loginCredentialID, CredentialID: credentialID,
	})
}

// IssueRootScoped mints a new session for tenantID (the deployment's root tenant)
// marked RootScoped (ADR-025 Amendment 1 A1.3, Issue #4665). See the Manager
// interface doc comment for the caller-verification contract.
func (m *manager) IssueRootScoped(ctx context.Context, principalID, connectionName, tenantID string) (*Session, string, error) {
	return m.IssueWith(ctx, IssueParams{PrincipalID: principalID, ConnectionName: connectionName, TenantID: tenantID, RootScoped: true})
}

// IssueWith mints a session from params, binding params.Key when it is set. See the
// Manager interface doc comment.
func (m *manager) IssueWith(ctx context.Context, params IssueParams) (*Session, string, error) {
	if err := m.checkIssueKey(params.Key); err != nil {
		return nil, "", err
	}
	token, err := GenerateToken()
	if err != nil {
		return nil, "", err
	}
	hash := HashToken(token)
	sess := m.newSession(params)
	ms := &managedSession{
		session:     sess,
		currentHash: hash,
	}
	m.mu.Lock()
	m.sessions[sess.ID] = ms
	m.byHash[hash] = ms
	m.mu.Unlock()
	if err := m.store.Set(ctx, hash, sess); err != nil {
		m.mu.Lock()
		delete(m.sessions, sess.ID)
		delete(m.byHash, hash)
		m.mu.Unlock()
		return nil, "", err
	}
	out := *sess
	return &out, token, nil
}

// newSession builds the record of a session issued from params. The set-once fields
// are compared with the stored row on every cache hit (mergeStored). A durable store
// keeps timestamps to the microsecond (a Postgres timestamptz column), so they start
// at that precision here; otherwise the cached copy never equals its own row and
// every request after issue is refused.
func (m *manager) newSession(params IssueParams) *Session {
	now := m.clockFn().Round(time.Microsecond)
	sess := &Session{
		ID:                uuid.New().String(),
		PrincipalID:       params.PrincipalID,
		ConnectionName:    params.ConnectionName,
		TenantID:          params.TenantID,
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(m.cfg.AbsoluteTimeout).Round(time.Microsecond),
		// All Manager-issued sessions are human sessions. Assurance starts at Basic;
		// it is upgraded to Strong by a successful WebAuthn assertion (later story).
		Assurance:  AssuranceBasic,
		RootScoped: params.RootScoped,
		Channel:    m.cfg.Channel,
	}
	if len(params.LoginCredentialID) > 0 {
		sess.LoginCredentialID = append([]byte(nil), params.LoginCredentialID...)
	}
	if len(params.CredentialID) > 0 {
		sess.CredentialID = append([]byte(nil), params.CredentialID...)
	}
	if params.Key != nil {
		sess.KeyThumbprint = params.Key.Thumbprint
		sess.KeyAlgorithm = params.Key.Algorithm
	}
	return sess
}

// loadFromStore attempts to load a session from the durable store on in-memory cache miss.
// This supports sessions that survived a controller restart or were issued by another node.
// After loading, the session is registered in the in-memory index so subsequent calls are fast.
// Returns nil when the session is not found, deleted from the store, or belongs to a different
// channel — foreign-channel records are never registered into this manager's in-memory maps,
// preventing cross-channel state pollution (Issue #3310).
func (m *manager) loadFromStore(ctx context.Context, hash string) *managedSession {
	sess, err := m.store.Get(ctx, hash)
	if err != nil {
		return nil // not found, revoked, or store error — treat as absent
	}
	// Reject sessions that were not issued by this manager's channel, including
	// back-filled records with an empty channel. Never register them into memory.
	if sess.Channel != m.cfg.Channel {
		return nil
	}
	// A request without a valid proof for this session must not change this node's
	// memory: the key check runs before the session is registered, and a refusal
	// answers as an unknown token.
	if m.checkKey(ctx, sess, hash) != nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Double-check: another goroutine may have registered this hash while we were in the store.
	if existing, ok := m.byHash[hash]; ok {
		return existing
	}
	// If a managedSession for this session ID already exists (e.g., loaded via another hash
	// such as the grace-window token), reuse it to keep revocation state consistent.
	if existing, ok := m.sessions[sess.ID]; ok {
		m.byHash[hash] = existing
		return existing
	}
	// First time loading this session: create a new managedSession from store data.
	// After a restart, any prior-token grace window has long expired (restart > 30s grace),
	// so we treat the loaded hash as the current token.
	ms := &managedSession{
		session:     sess,
		currentHash: hash,
	}
	m.byHash[hash] = ms
	m.sessions[sess.ID] = ms
	return ms
}

// verifyInStore confirms the durable store still holds hash. Another node's Revoke
// deletes every hash of the session, so a miss for a hash whose session has no live
// row left means remote revocation: ms is marked revoked and ErrSessionRevoked is
// returned. A miss for a hash while the session still has a live row means that hash
// was rotated away and its recorded grace expiry has elapsed: ErrSessionExpired, with
// ms left live. A store error while checking is returned without marking ms revoked.
// The check fails closed: a store error is never proof the session is still live.
// The caller must hold ms.mu.
func (m *manager) verifyInStore(ctx context.Context, hash string, ms *managedSession) error {
	stored, err := m.store.Get(ctx, hash)
	if err == nil {
		if hash == ms.prevHash {
			// A grace-window token's row predates the rotation; it holds older
			// values for mutable and set-once fields, so nothing is merged from it.
			return nil
		}
		return mergeStored(ms, stored)
	}
	if !errors.Is(err, ErrSessionNotFound) && !errors.Is(err, ErrSessionRevoked) {
		return fmt.Errorf("session: verify store record: %w", err)
	}
	if _, idErr := m.store.GetByID(ctx, ms.session.ID); idErr == nil {
		return ErrSessionExpired
	} else if !errors.Is(idErr, ErrSessionNotFound) {
		return idErr
	}
	ms.revoked = true
	return ErrSessionRevoked
}

// mergeStored folds the mutable fields another node may have committed under the
// same token into ms's cached session, so a later decision or write-back never
// overwrites them with a stale copy. Immutable fields are never merged; a stored row
// whose immutable fields differ from the cached ones fails with ErrSessionNotFound.
// Assurance, CredentialID, BoundIP and LastProvenAt are taken from the store as a
// unit, CSRFTokenHash likewise (Issue #6321), and LastActivity as the later of the two.
// The caller must hold ms.mu.
func mergeStored(ms *managedSession, stored *Session) error {
	cur := ms.session
	if stored == nil {
		return nil
	}
	if !sameImmutableFields(stored, cur) {
		return ErrSessionNotFound
	}
	cur.Assurance = stored.Assurance
	cur.CredentialID = append([]byte(nil), stored.CredentialID...)
	cur.BoundIP = stored.BoundIP
	cur.LastProvenAt = stored.LastProvenAt
	cur.CSRFTokenHash = stored.CSRFTokenHash
	if stored.LastActivity.After(cur.LastActivity) {
		cur.LastActivity = stored.LastActivity
	}
	return nil
}

// sameImmutableFields reports whether stored and cur agree on every field that is set
// once at issuance and never changes, i.e. whether they describe the same session.
func sameImmutableFields(stored, cur *Session) bool {
	return stored.ID == cur.ID && stored.PrincipalID == cur.PrincipalID &&
		stored.TenantID == cur.TenantID && stored.IssuedAt.Equal(cur.IssuedAt) &&
		stored.AbsoluteExpiresAt.Equal(cur.AbsoluteExpiresAt) &&
		bytes.Equal(stored.LoginCredentialID, cur.LoginCredentialID) &&
		stored.RootScoped == cur.RootScoped && stored.Channel == cur.Channel &&
		stored.KeyThumbprint == cur.KeyThumbprint && stored.KeyAlgorithm == cur.KeyAlgorithm
}

// updateStore writes ms's session under hash to an existing store record. When the
// store reports the session is gone (revoked on this or another node) it marks ms
// revoked and returns ErrSessionRevoked. Other store errors are best-effort and
// ignored, matching the in-memory state being authoritative on this node.
// The caller must hold ms.mu.
func (m *manager) updateStore(ctx context.Context, hash string, ms *managedSession) error {
	err := m.store.Update(ctx, hash, ms.session)
	if errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionRevoked) {
		ms.revoked = true
		return ErrSessionRevoked
	}
	return nil
}

// Validate authenticates the bearer token and returns the live session, updating
// LastActivity. It returns ErrSessionExpired or ErrSessionRevoked on failure.
// Prior-token grace entries (within GraceWindow after a Renew) are also accepted
// but do NOT update LastActivity (the renewed token owns the idle TTL).
//
// Validate falls back to the durable store on cache miss (supporting restart survival
// and cross-node validation) and verifies the store record on every call so that a
// revocation issued on another node propagates immediately.
func (m *manager) Validate(ctx context.Context, token string) (*Session, error) {
	hash := HashToken(token)
	ms := m.lookup(ctx, hash)
	if ms == nil {
		return nil, ErrSessionNotFound
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	// Channel guard, then the device key check, both before any state is read: a
	// caller without the key gets the same answer whatever the session's state is
	// (revoked, expired, live) and causes no side effect.
	if err := m.guardChannelAndKey(ctx, ms.session, hash); err != nil {
		return nil, err
	}
	if ms.revoked {
		return nil, ErrSessionRevoked
	}
	// Cross-node revocation: verify the store still holds this token hash.
	if err := m.verifyInStore(ctx, hash, ms); err != nil {
		return nil, err
	}
	now := m.clockFn()
	if now.After(ms.session.AbsoluteExpiresAt) {
		return nil, ErrSessionExpired
	}
	needsSync, err := m.touch(ms, hash, now)
	if err != nil {
		return nil, err
	}
	if m.applyContinuity(ctx, ms.session, now) || needsSync {
		// Sync to the durable store (persists LastActivity and/or downgrade). Update
		// refuses to write when the session was revoked since the check above, so a
		// concurrent Revoke on another node cannot be undone by this write.
		if err := m.updateStore(ctx, hash, ms); err != nil {
			return nil, err
		}
	}
	out := *ms.session
	return &out, nil
}

// lookup finds the managed session for a token hash: the in-memory index first, then
// the durable store (restart survival and cross-node use). It returns nil when the
// session is unknown.
func (m *manager) lookup(ctx context.Context, hash string) *managedSession {
	m.mu.RLock()
	ms := m.byHash[hash]
	m.mu.RUnlock()
	if ms == nil {
		ms = m.loadFromStore(ctx, hash)
	}
	return ms
}

// guardChannelAndKey rejects a session not issued by this manager's channel, including
// back-filled records with an empty Channel, and then applies the device key check.
// The channel check is defense in depth for the in-memory path; the primary rejection
// happens in loadFromStore (Issue #3310).
func (m *manager) guardChannelAndKey(ctx context.Context, sess *Session, hash string) error {
	if sess.Channel != m.cfg.Channel {
		return ErrSessionChannelMismatch
	}
	return m.checkKey(ctx, sess, hash)
}

// touch applies the idle and grace checks for the presented hash and bumps
// LastActivity on the current-token path. It reports whether the session needs a store
// sync. The prior token only passes the grace-window check: the renewed token owns the
// idle TTL. The caller must hold ms.mu.
func (m *manager) touch(ms *managedSession, hash string, now time.Time) (bool, error) {
	if hash == ms.prevHash {
		if !ms.prevExpiry.IsZero() && now.After(ms.prevExpiry) {
			return false, ErrSessionExpired
		}
		return false, nil
	}
	if now.After(ms.session.LastActivity.Add(m.cfg.IdleTimeout)) {
		return false, ErrSessionExpired
	}
	ms.session.LastActivity = now
	return true, nil
}

// applyContinuity runs the device-continuity check (ADR-021 Decision 3/5, Issue #2788)
// and reports whether it downgraded sess. Only AssuranceStrong sessions have
// continuity state to lose; AssuranceBasic sessions are never downgraded further.
// The caller must hold the session's mutex.
func (m *manager) applyContinuity(ctx context.Context, sess *Session, now time.Time) bool {
	if sess.Assurance != AssuranceStrong {
		return false
	}
	currentIP := SourceIPFromContext(ctx)
	// Decision 5: a source-IP change is an immediate downgrade, never a hard lock.
	// Compare against BoundIP (last proof), not session issuance IP.
	downgrade := currentIP != "" && sess.BoundIP != "" && currentIP != sess.BoundIP
	// Re-proof cadence: if LastProvenAt is set and the silent-proof interval has
	// elapsed, attempt silent re-proof. No WebAuthn assertion is present in this
	// call (the assertion path is a later story), so the attempt always falls back to
	// AssuranceBasic. When CredentialID is nil, proof is structurally impossible
	// regardless of the timer.
	if !downgrade && m.cfg.SilentReproofInterval > 0 && !sess.LastProvenAt.IsZero() {
		downgrade = now.Sub(sess.LastProvenAt) > m.cfg.SilentReproofInterval
	}
	if downgrade {
		sess.Assurance = AssuranceBasic
		sess.LastProvenAt = time.Time{}
	}
	return downgrade
}

// Renew re-issues a fresh TTL'd token for an active session (rolling token model).
// If token is the current token a new token is generated, the current token moves
// to the grace slot, and the new token is returned. If token is already in the
// grace slot (concurrent prior-token request), no rotation occurs and the returned
// new-token string is empty — the caller should not overwrite any X-Session-Token
// header the client may have already received.
//
// Renew falls back to the durable store on cache miss (supporting restart survival
// and cross-node renewal).
func (m *manager) Renew(ctx context.Context, token string) (*Session, string, error) {
	hash := HashToken(token)
	ms := m.lookup(ctx, hash)
	if ms == nil {
		return nil, "", ErrSessionNotFound
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	// The device key check runs before any state is read, so a caller without the key
	// gets the same answer whatever the session's state is and changes nothing.
	if err := m.checkKey(ctx, ms.session, hash); err != nil {
		return nil, "", err
	}
	if ms.revoked {
		return nil, "", ErrSessionRevoked
	}
	// Cross-node revocation: a node with a stale in-memory copy must not rotate a
	// session another node has revoked.
	if err := m.verifyInStore(ctx, hash, ms); err != nil {
		return nil, "", err
	}
	now := m.clockFn()
	if now.After(ms.session.AbsoluteExpiresAt) {
		return nil, "", ErrSessionExpired
	}
	// Prior-token path: idempotent — don't double-rotate.
	if hash == ms.prevHash {
		if !ms.prevExpiry.IsZero() && now.After(ms.prevExpiry) {
			return nil, "", ErrSessionExpired
		}
		out := *ms.session
		return &out, "", nil
	}
	// Current-token path: check idle TTL.
	if now.After(ms.session.LastActivity.Add(m.cfg.IdleTimeout)) {
		return nil, "", ErrSessionExpired
	}
	return m.rotate(ctx, ms, hash, now)
}

// rotate generates a new token for ms and commits the rotation to the shared store
// first. The store records the new token as current and stamps the presented one with
// its grace expiry in one atomic step, so the bound holds on every node and across
// restarts, and a revoked session is never recreated.
// The caller must hold ms.mu.
func (m *manager) rotate(ctx context.Context, ms *managedSession, hash string, now time.Time) (*Session, string, error) {
	newToken, err := GenerateToken()
	if err != nil {
		return nil, "", err
	}
	newHash := HashToken(newToken)
	updated := *ms.session
	updated.LastActivity = now
	prevExpiry := now.Add(m.cfg.GraceWindow)
	switch err := m.store.Rotate(ctx, hash, newHash, &updated, prevExpiry); {
	case errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionRevoked):
		ms.revoked = true
		return nil, "", ErrSessionRevoked
	case errors.Is(err, ErrTokenRotated):
		// Another node already rotated this token and it is still inside its grace
		// slot (verified by the caller): idempotent, no second rotation.
		out := *ms.session
		return &out, "", nil
	case err != nil:
		return nil, "", err
	}
	ms.session.LastActivity = now
	m.applyRotation(ms, hash, newHash, prevExpiry)
	out := *ms.session
	return &out, newToken, nil
}

// applyRotation records a committed rotation in memory: prevHash moves to the grace
// slot (evicting the older grace entry) and newHash becomes current.
// The caller must hold ms.mu.
func (m *manager) applyRotation(ms *managedSession, prevHash, newHash string, prevExpiry time.Time) {
	m.mu.Lock()
	if ms.prevHash != "" && ms.prevHash != prevHash {
		delete(m.byHash, ms.prevHash)
	}
	ms.prevHash = prevHash
	ms.prevExpiry = prevExpiry
	ms.currentHash = newHash
	m.byHash[newHash] = ms
	m.mu.Unlock()
}

// evict drops every in-memory index entry for ms so its next lookup reloads from
// the shared store. The caller must hold ms.mu.
func (m *manager) evict(ms *managedSession) {
	m.mu.Lock()
	for h, e := range m.byHash {
		if e == ms {
			delete(m.byHash, h)
		}
	}
	delete(m.sessions, ms.session.ID)
	m.mu.Unlock()
}

// List returns copies of all currently-live sessions. A session is live if it is not
// revoked, not absolute-expired, and not idle-expired — the same three checks Validate
// applies. Tenant scoping is the caller's responsibility. Results are copies so callers
// cannot mutate manager-internal state through the returned pointers.
//
// When the in-memory session map is empty (e.g., immediately after a controller restart),
// List falls back to the durable store so the admin session listing survives restarts.
func (m *manager) List(ctx context.Context) ([]*Session, error) {
	now := m.clockFn()
	// Snapshot the managedSession pointers under m.mu, then release m.mu BEFORE
	// acquiring any per-session ms.mu. Holding m.mu while taking ms.mu would invert
	// the lock order used by Renew (ms.mu then m.mu), producing an ABBA deadlock
	// under concurrent List/Renew on the same session.
	m.mu.RLock()
	snapshot := make([]*managedSession, 0, len(m.sessions))
	for _, ms := range m.sessions {
		snapshot = append(snapshot, ms)
	}
	hasInMemory := len(m.sessions) > 0
	m.mu.RUnlock()

	seen := make(map[string]struct{}, len(snapshot))
	out := make([]*Session, 0, len(snapshot))
	for _, ms := range snapshot {
		ms.mu.Lock()
		live := !ms.revoked &&
			ms.session.Channel == m.cfg.Channel &&
			now.Before(ms.session.AbsoluteExpiresAt) &&
			now.Before(ms.session.LastActivity.Add(m.cfg.IdleTimeout))
		var copy *Session
		if live {
			c := *ms.session
			copy = &c
		}
		ms.mu.Unlock()
		if copy != nil {
			seen[copy.ID] = struct{}{}
			out = append(out, copy)
		}
	}

	// After a restart the in-memory map is empty; fall back to the durable store
	// so that existing sessions are visible before their owners re-validate.
	// Filter to this manager's channel — the store holds sessions from all channels,
	// and back-filled empty-channel records must be excluded (Issue #3310).
	if !hasInMemory {
		stored, err := m.store.ListAll(ctx)
		if err == nil {
			for _, sess := range stored {
				if _, dup := seen[sess.ID]; dup {
					continue
				}
				if sess.Channel != m.cfg.Channel {
					continue
				}
				live := now.Before(sess.AbsoluteExpiresAt) &&
					now.Before(sess.LastActivity.Add(m.cfg.IdleTimeout))
				if live {
					seen[sess.ID] = struct{}{}
					c := *sess
					out = append(out, &c)
				}
			}
		}
	}

	return out, nil
}

// Elevate atomically upgrades a live session to AssuranceStrong (ADR-021 Amendment 2,
// Issue #2965). It sets Assurance=Strong, BoundIP=sourceIP, CredentialID=credentialID,
// LastProvenAt=now, and rotates the session token. The prior token stays valid for
// GraceWindow so concurrent in-flight requests complete cleanly, but a pre-elevation
// stolen cookie is severed as soon as the grace window elapses.
//
// The session identity (ID) and any CSRF binding keyed on that ID are preserved through
// the rotation. Elevate is looked up by session ID, not by token, because the caller
// (the step-up assertion handler) knows the session ID from context.
func (m *manager) Elevate(ctx context.Context, sessionID string, credentialID []byte, sourceIP string) (*Session, string, error) {
	m.mu.RLock()
	ms := m.sessions[sessionID]
	m.mu.RUnlock()
	if ms == nil {
		return nil, "", ErrSessionNotFound
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.revoked {
		return nil, "", ErrSessionRevoked
	}
	now := m.clockFn()
	if now.After(ms.session.AbsoluteExpiresAt) {
		return nil, "", ErrSessionExpired
	}
	if now.After(ms.session.LastActivity.Add(m.cfg.IdleTimeout)) {
		return nil, "", ErrSessionExpired
	}
	newToken, err := GenerateToken()
	if err != nil {
		return nil, "", err
	}
	newHash := HashToken(newToken)
	updated := *ms.session
	updated.Assurance = AssuranceStrong
	updated.BoundIP = sourceIP
	updated.CredentialID = credentialID
	if len(updated.LoginCredentialID) == 0 {
		updated.LoginCredentialID = credentialID
	}
	updated.LastProvenAt = now
	updated.LastActivity = now
	prevHash := ms.currentHash
	prevExpiry := now.Add(m.cfg.GraceWindow)
	switch err := m.store.Rotate(ctx, prevHash, newHash, &updated, prevExpiry); {
	case errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionRevoked):
		ms.revoked = true
		return nil, "", ErrSessionRevoked
	case errors.Is(err, ErrTokenRotated):
		// Another node rotated the token since this node last saw it: this node's
		// view is stale. Drop it so the next request reloads the current token.
		m.evict(ms)
		return nil, "", ErrSessionExpired
	case err != nil:
		return nil, "", err
	}
	*ms.session = updated
	m.applyRotation(ms, prevHash, newHash, prevExpiry)
	out := *ms.session
	return &out, newToken, nil
}

// GetByID returns the live session record for the given session ID without requiring the
// bearer token. It consults the in-memory cache first and falls back to the durable store
// on a miss (supporting post-restart lookups before Validate re-populates the cache).
//
// Returns ErrSessionNotFound when no live session exists for id, including when the
// session is revoked, idle/absolute-expired, or belongs to a different channel — the same
// non-disclosure posture as Revoke so a caller cannot distinguish absence from cross-channel
// or cross-tenant hits.
func (m *manager) GetByID(ctx context.Context, id string) (*Session, error) {
	m.mu.RLock()
	ms := m.sessions[id]
	m.mu.RUnlock()
	if ms != nil {
		ms.mu.Lock()
		defer ms.mu.Unlock()
		if ms.revoked {
			return nil, ErrSessionNotFound
		}
		if ms.session.Channel != m.cfg.Channel {
			return nil, ErrSessionNotFound
		}
		now := m.clockFn()
		if now.After(ms.session.AbsoluteExpiresAt) || now.After(ms.session.LastActivity.Add(m.cfg.IdleTimeout)) {
			return nil, ErrSessionNotFound
		}
		// A cache hit alone cannot see a revocation made on another node: confirm the
		// session still has a live row in the shared store.
		if _, storeErr := m.store.GetByID(ctx, id); storeErr != nil {
			if errors.Is(storeErr, ErrSessionNotFound) {
				ms.revoked = true
				return nil, ErrSessionNotFound
			}
			return nil, fmt.Errorf("session: verify store record: %w", storeErr)
		}
		out := *ms.session
		return &out, nil
	}
	// Cache miss — fall back to the durable store.
	stored, err := m.store.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if stored.Channel != m.cfg.Channel {
		return nil, ErrSessionNotFound
	}
	out := *stored
	return &out, nil
}

// RevokeAllForPrincipal revokes every session belonging to principalID by querying
// the durable store directly via Store.ListAll and Store.Delete. It never consults
// the in-memory cache because the caller (offboarding, in a later story) needs a
// correctness guarantee across a cluster deployment: sessions issued on other nodes
// are only visible in the shared store, not in this node's in-memory map.
//
// Returns the count of sessions successfully deleted. Returns a non-nil error only
// if the initial ListAll call fails. Delete failures on individual sessions are
// logged and do not stop the remaining deletions (best-effort, matching the
// precedent of revokeWebSessionsForPrincipal).
func (m *manager) RevokeAllForPrincipal(ctx context.Context, principalID string) (int, error) {
	all, err := m.store.ListAll(ctx)
	if err != nil {
		return 0, fmt.Errorf("session: RevokeAllForPrincipal: ListAll: %w", err)
	}

	// Deduplicate by session ID: the store contract requires dedup but we guard
	// defensively in case a store implementation returns multiple rows for the same
	// session (e.g., current token hash + grace-window prior-token hash).
	seen := make(map[string]struct{})
	revoked := 0
	for _, sess := range all {
		if sess == nil || sess.PrincipalID != principalID {
			continue
		}
		if _, dup := seen[sess.ID]; dup {
			continue
		}
		seen[sess.ID] = struct{}{}

		if delErr := m.store.Delete(ctx, sess.ID); delErr != nil {
			if !errors.Is(delErr, ErrSessionNotFound) {
				slog.WarnContext(ctx, "session: RevokeAllForPrincipal: delete failed",
					"session_id", logging.SanitizeLogValue(sess.ID),
					"error", logging.SanitizeLogValue(delErr.Error()))
			}
			continue
		}

		// Mirror revocation in this node's in-memory map so that concurrent
		// in-flight requests on this node see the revocation immediately without
		// waiting for the store-check in Validate.
		m.mu.RLock()
		ms := m.sessions[sess.ID]
		m.mu.RUnlock()
		if ms != nil {
			ms.mu.Lock()
			ms.revoked = true
			ms.mu.Unlock()
		}
		revoked++
	}
	return revoked, nil
}

// Revoke invalidates the session identified by id by deleting all its token-hash
// records from the durable store, so revocation is visible to every node that shares
// the store: the Validate store-check detects the missing record and returns
// ErrSessionRevoked on any node's next request. Revoke returns nil only when the
// session has no durable record left; after that, Validate and Renew on this node
// return ErrSessionRevoked. When the store delete fails, Revoke returns the error and
// leaves the session as live on this node as it is in the store, so the caller may
// retry.
//
// After a controller restart the in-memory index is empty; Revoke falls back to the
// durable store so administrative revocation works before any Validate re-populates
// the cache. Returns ErrSessionNotFound when the session is in neither the cache nor
// the store.
func (m *manager) Revoke(ctx context.Context, id string) error {
	m.mu.RLock()
	ms := m.sessions[id]
	m.mu.RUnlock()
	if ms == nil {
		// Cache miss — load the session record to verify its channel before deleting.
		// Without this check the cache-miss branch would delete any session by ID,
		// regardless of which manager issued it (Issue #3310).
		stored, err := m.store.GetByID(ctx, id)
		if err != nil {
			// Propagates ErrSessionNotFound when the session has no records.
			return err
		}
		if stored.Channel != m.cfg.Channel {
			// Return the same sentinel as a genuinely absent session, disclosing
			// nothing about the session existing on another channel.
			return ErrSessionNotFound
		}
		return m.store.Delete(ctx, id)
	}
	// Cache hit: verify channel before revoking to close the cache-hit cross-channel path.
	ms.mu.Lock()
	if ms.session.Channel != m.cfg.Channel {
		ms.mu.Unlock()
		return ErrSessionNotFound
	}
	defer ms.mu.Unlock()
	// The delete runs under ms.mu, as Validate's store calls do, so no request on this
	// node passes between a successful delete and the in-memory mark. ErrSessionNotFound
	// means another node already deleted the records: the session is gone either way.
	if err := m.store.Delete(ctx, id); err != nil && !errors.Is(err, ErrSessionNotFound) {
		return err
	}
	ms.revoked = true
	return nil
}

// BindCSRFTokenHash sets the CSRF token hash on the session and persists it with
// Store.Update, so a revoked session returns ErrSessionNotFound and is never
// resurrected (Issue #6321). The session must be known to this node (issued here or
// loaded by Validate); an unknown ID returns ErrSessionNotFound.
func (m *manager) BindCSRFTokenHash(ctx context.Context, sessionID, tokenHash string) error {
	m.mu.RLock()
	ms := m.sessions[sessionID]
	m.mu.RUnlock()
	if ms == nil {
		return ErrSessionNotFound
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.revoked {
		return ErrSessionNotFound
	}
	updated := *ms.session
	updated.CSRFTokenHash = tokenHash
	err := m.store.Update(ctx, ms.currentHash, &updated)
	switch {
	case errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionRevoked):
		ms.revoked = true
		return ErrSessionNotFound
	case err != nil:
		return fmt.Errorf("session: bind CSRF token hash: %w", err)
	}
	ms.session.CSRFTokenHash = tokenHash
	return nil
}
