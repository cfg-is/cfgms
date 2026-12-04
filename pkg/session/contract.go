// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package session defines the foundational contracts for cfg admin sessions
// (zero-standing-privilege model, ADR-014).
//
// This package is a Direct Provider (no interfaces/ subdirectory). Manager and Store
// are defined here; their implementations land in Story #4 of epic #2213.
package session

import (
	"context"
	"errors"
	"time"
)

// ErrNotAdmin is returned when the caller presents credentials that are not admin-level mTLS.
var ErrNotAdmin = errors.New("session: caller is not an admin principal")

// ErrSessionExpired is returned when the session has exceeded its idle or absolute timeout.
var ErrSessionExpired = errors.New("session: session has expired")

// ErrSessionRevoked is returned when the session has been explicitly revoked.
var ErrSessionRevoked = errors.New("session: session has been revoked")

// ErrSessionNotFound is returned when the requested session does not exist in the store.
var ErrSessionNotFound = errors.New("session: session not found")

// ErrSessionChannelMismatch is returned when a session's recorded channel does not
// match the validating manager's own channel (Issue #3310, ADR-014 §2).
// The middleware maps this to the same generic 401 as an absent or invalid token,
// disclosing nothing about whether a session exists on another channel.
var ErrSessionChannelMismatch = errors.New("session: session channel mismatch")

// ErrTokenRotated is returned by Store.Rotate when the presented token hash is no
// longer the session's current token: another rotation already moved it into its
// grace slot (or past it). The session itself is still live.
var ErrTokenRotated = errors.New("session: token has already been rotated")

// ErrSessionProofInvalid is returned when a device-bound session (ADR-014 Amendment 1)
// is presented without a proof from its key, with a proof from another key or of
// another algorithm, or with a proof whose one-time ID was already used. It is also
// returned for a session with no key when Config.RequireKeyBinding is set. The
// middleware maps it to the same generic 401 as an unknown token.
var ErrSessionProofInvalid = errors.New("session: device key proof missing or invalid")

// ErrKeyAlgorithmNotAllowed is returned at issuance when the device key's algorithm
// is not in Config.KeyAlgorithms (ADR-014 Amendment 1, A1.5).
var ErrKeyAlgorithmNotAllowed = errors.New("session: device key algorithm is not allowed")

// Session is the runtime record for a cfg admin session (ADR-014 §2).
// ID holds the opaque session identifier (not the bearer token; that is never stored).
// AbsoluteExpiresAt is measured from the original connect, capping even continuously-active sessions.
//
// Device-continuity fields (ADR-021 Decision 3, Issue #2788) are additive: they are
// zero-valued for sessions that predate this story and for sessions that have never
// undergone a strong-factor proof. Middleware reads Assurance from this struct rather
// than hardcoding AssuranceBasic so that upgrades (WebAuthn assertion — later story)
// and downgrades (IP change, proof expiry) are reflected on every request.
type Session struct {
	ID                string
	ConnectionName    string
	PrincipalID       string
	TenantID          string
	IssuedAt          time.Time
	LastActivity      time.Time
	AbsoluteExpiresAt time.Time

	// Assurance is the current identity assurance level. Set to AssuranceBasic for
	// newly issued sessions; upgraded to AssuranceStrong by a successful WebAuthn
	// assertion (later story); downgraded back to AssuranceBasic on IP change or
	// when the silent-proof interval has elapsed without a fresh proof.
	Assurance AssuranceLevel
	// CredentialID is the WebAuthn credential ID that established AssuranceStrong.
	// Nil/empty when no device-bound proof has been recorded for this session.
	CredentialID []byte
	// LoginCredentialID is the WebAuthn credential ID of the first elevation, which
	// for a web session is the passkey that logged it in. It is set once and never
	// changed by a later step-up, so revoking that passkey can end the session.
	LoginCredentialID []byte
	// BoundIP is the source IP at the last successful strong-factor proof.
	// Empty until the first proof. IP-change detection compares the current request
	// IP against this value — not the IP at original session issuance.
	BoundIP string
	// LastProvenAt is the wall-clock time of the last successful strong-factor proof.
	// Zero until the first proof. Used to enforce the SilentReproofInterval cadence.
	LastProvenAt time.Time
	// RootScoped marks this session as belonging to a root-scoped SaaS-operator
	// principal (ADR-025 Amendment 1 A1.3), a distinct and narrower category than an
	// ordinary root superadmin session — both carry the deployment's root tenant as
	// TenantID (Issue #4665), but only a RootScoped session is subject to ADR-025
	// Decision 1's root<->MSP boundary. Set only by IssueRootScoped, never inferred
	// from TenantID and never mutable after issuance. An empty TenantID never means
	// root.
	RootScoped bool
	// Channel is the issuing-channel identity for this session (Issue #3310, ADR-014 §2).
	// Set by manager.issue from Config.Channel at issuance time; never mutable after
	// issuance. "cli" for sessions issued by the cfg-CLI session manager, "web" for the
	// browser-cookie session manager. Sessions predating this field carry an empty channel
	// and are rejected by Validate and List rather than grandfathered.
	Channel string
	// CSRFTokenHash is the hex SHA-256 of the web session's session-bound CSRF token
	// (Issue #6321); empty when none is bound. Only the hash is ever stored, mirroring
	// the SHA-256(token) rule for the session token itself. It lives on the durable
	// session record so any controller node accepts the token for the whole session
	// lifetime. Set only by Manager.BindCSRFTokenHash; preserved by Renew and Elevate.
	CSRFTokenHash string
	// KeyThumbprint is the RFC 7638 SHA-256 JWK thumbprint (base64url, no padding) of
	// the device key this session is bound to, and KeyAlgorithm its JWS algorithm
	// (ADR-014 Amendment 1, A1.3). Both are set once at issuance from
	// IssueParams.Key and never change: Renew, Elevate and every store write carry
	// them forward. Both are empty for a session with no device key (a browser
	// session). Validate and Renew accept a session with a key only together with a
	// Proof from that key in the context (WithProof).
	KeyThumbprint string
	KeyAlgorithm  string
}

// Config holds the lifecycle tunables for cfg admin sessions (ADR-014 §3).
// Use DefaultConfig() to obtain the ratified defaults.
type Config struct {
	// IdleTimeout is the maximum idle gap before the session lapses.
	IdleTimeout time.Duration
	// AbsoluteTimeout is the hard cap measured from the original connect.
	AbsoluteTimeout time.Duration
	// GraceWindow is the time-only window during which the prior token remains valid
	// after a renewal (tolerates racing requests from a stateless CLI; see ADR-014 §3).
	GraceWindow time.Duration
	// SilentReproofInterval is the maximum duration AssuranceStrong can be held without
	// a fresh device proof. After this interval, the session is downgraded to
	// AssuranceBasic unless a valid WebAuthn assertion is provided (ADR-021 Decision 3,
	// "Remaining tunables"). Zero disables the interval check.
	SilentReproofInterval time.Duration
	// Channel is this manager's issuing-channel identity (Issue #3310, ADR-014 §2).
	// Validate, List, and Revoke scope their operations to sessions whose Channel equals
	// this value, refusing to act across channels. Assigned by SetDurableSessionStore:
	// "cli" for the cfg-CLI manager, "web" for the browser-cookie manager.
	Channel string
	// RequireKeyBinding makes this manager refuse every session that has no device
	// key (ADR-014 Amendment 1, A1.9): issuance without IssueParams.Key fails with
	// ErrSessionProofInvalid, and Validate and Renew answer ErrSessionProofInvalid
	// for a stored session with an empty KeyThumbprint.
	RequireKeyBinding bool
	// KeyAlgorithms is the allowlist of device key algorithms (ADR-014 Amendment 1,
	// A1.5). A nil or empty list means DefaultKeyAlgorithms. Names this package does
	// not know (anything but KeyAlgorithmES256 and KeyAlgorithmES384) are ignored,
	// and a list that names only unknown algorithms allows none. Issuance with a key
	// of another algorithm fails with ErrKeyAlgorithmNotAllowed. Validate and Renew
	// refuse a session bound with an algorithm that is not in the list, so removing
	// an algorithm ends every session that uses it at once.
	KeyAlgorithms []string
}

// DefaultConfig returns the ratified ADR-014 tunables: idle 15m, absolute 8h, grace 30s.
// SilentReproofInterval defaults to 5 minutes per ADR-021 "Remaining tunables" (PO-set).
// Tests lock these values so implementation stories cannot silently drift them.
func DefaultConfig() Config {
	return Config{
		IdleTimeout:           15 * time.Minute,
		AbsoluteTimeout:       8 * time.Hour,
		GraceWindow:           30 * time.Second,
		SilentReproofInterval: 5 * time.Minute,
	}
}

// sourceIPKeyType is unexported so no external package can construct a value of this type,
// preventing context-key aliasing across package boundaries (the standard Go opaque-key idiom).
type sourceIPKeyType struct{}

var sourceIPKey = sourceIPKeyType{}

// WithSourceIP returns a context carrying the client's source IP address.
// Called by the authentication middleware before Manager.Validate to enable
// IP-change detection (ADR-021 Decision 5, Issue #2788).
// Pass only the host portion — not "host:port".
func WithSourceIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, sourceIPKey, ip)
}

// SourceIPFromContext returns the source IP stored by WithSourceIP.
// Returns "" when no IP has been set (Validate skips IP-change detection in that case).
func SourceIPFromContext(ctx context.Context) string {
	if ip, ok := ctx.Value(sourceIPKey).(string); ok {
		return ip
	}
	return ""
}

// Manager is the runtime interface for cfg admin session lifecycle (ADR-014 §2).
// The implementation lives in Story #4 of epic #2213; this definition is the contract
// that all callers in this epic build against.
//
// Issue mints a new session for the given principal + connection (admin mTLS gated by
// the controller). It returns the Session record and an opaque bearer token (32 bytes from
// crypto/rand, base64url). The caller writes the token to the OS-native secret store via
// pkg/secrets/providers/oskeychain; the controller stores only SHA-256(token).
//
// Validate authenticates an incoming request token and returns the live Session, updating
// LastActivity. It returns ErrSessionExpired or ErrSessionRevoked on failure.
//
// Renew re-issues a fresh TTL'd token for an active session (rolling token model). The
// prior token remains valid for the GraceWindow after renewal.
//
// Revoke invalidates a session by ID. Accepts a valid session token or an admin mTLS cert
// so a client holding an expired token can still clean up server-side.
//
// List returns copies of all currently-live sessions across all tenants. A session is live
// if it is not revoked, not absolute-expired, and not idle-expired — the same three checks
// Validate applies. Tenant scoping is the caller's responsibility.
//
// Elevate atomically upgrades an existing session to AssuranceStrong (ADR-021 Amendment 2,
// Issue #2965). It sets Assurance=Strong, BoundIP=sourceIP, CredentialID=credentialID,
// LastProvenAt=now, and rotates the session token — preserving the session ID and CSRF
// binding while invalidating a pre-elevation stolen cookie. The prior token stays valid for
// GraceWindow to let concurrent requests complete cleanly.
type Manager interface {
	Issue(ctx context.Context, principalID, connectionName, tenantID string) (*Session, string, error)
	// IssueRootScoped mints a new session for tenantID — the deployment's root tenant —
	// marked RootScoped (ADR-025 Amendment 1 A1.3) rather than an ordinary root
	// superadmin session (Issue #4665).
	// Only an issuance path that has independently verified the caller is a legitimate
	// root-scoped SaaS operator may call this — never in response to a request-supplied
	// flag, and there is deliberately no method to flip RootScoped on an existing session.
	IssueRootScoped(ctx context.Context, principalID, connectionName, tenantID string) (*Session, string, error)
	// IssueBound mints a session that records, at creation, the WebAuthn credential IDs
	// of the session it derives from (Issue #5199): loginCredentialID and credentialID
	// become LoginCredentialID and CredentialID, so revoking either passkey can end it.
	// rootScoped carries the same caller-verification contract as IssueRootScoped.
	// Elevate remains the only way to set credentials on an existing session.
	IssueBound(ctx context.Context, principalID, connectionName, tenantID string, rootScoped bool, loginCredentialID, credentialID []byte) (*Session, string, error)
	// IssueWith mints a session from params. It is the one issuance path that can
	// bind a device key (params.Key, ADR-014 Amendment 1); Issue, IssueRootScoped and
	// IssueBound are IssueWith without a key. The caller verifies the proof the key
	// came from and spends it with ConsumeProof before it calls IssueWith.
	IssueWith(ctx context.Context, params IssueParams) (*Session, string, error)
	// ConsumeProof records the one-time ID of a verified proof in the shared store and
	// returns ErrSessionProofInvalid when that ID was recorded before, on any node. A
	// proof that this manager already consumed (in Validate, Renew or ConsumeProof) is
	// accepted again without a second write, so one request spends its proof once.
	// Validate and Renew call it themselves for the proof in the context; a handler
	// calls it only for a proof that comes with no session (issuance, login lodge).
	ConsumeProof(ctx context.Context, proof *Proof) error
	Validate(ctx context.Context, token string) (*Session, error)
	Renew(ctx context.Context, token string) (*Session, string, error)
	Revoke(ctx context.Context, id string) error
	List(ctx context.Context) ([]*Session, error)
	Elevate(ctx context.Context, sessionID string, credentialID []byte, sourceIP string) (*Session, string, error)
	// GetByID returns the live session record for the given session ID without requiring
	// the bearer token. Used by object-level authorization checks (e.g. tenant scoping in
	// handleSessionRevoke) that must inspect a session's attributes before acting on it.
	// Returns ErrSessionNotFound when no live session exists for id, including when the
	// session belongs to a different channel (same non-disclosure posture as Revoke).
	GetByID(ctx context.Context, id string) (*Session, error)
	// RevokeAllForPrincipal revokes every session belonging to principalID by querying
	// the durable store directly (never the in-memory cache). This guarantees correctness
	// in a multi-controller-node cluster where sessions may have been issued on a different
	// node: every session visible in the shared store is found and deleted regardless of
	// which node issued it or how long this node has been running.
	//
	// Returns the count of sessions successfully revoked. Returns a non-nil error only
	// if the initial Store.ListAll call fails. Delete failures on individual sessions are
	// logged and do not stop the remaining deletions (best-effort).
	RevokeAllForPrincipal(ctx context.Context, principalID string) (int, error)
	// BindCSRFTokenHash records tokenHash (hex SHA-256 of the session-bound CSRF token)
	// on the session and writes it to the durable store (Issue #6321). It returns
	// ErrSessionNotFound for a session with no live row and never resurrects a revoked
	// session. Call it before Elevate: Elevate rotates the token and leaves the
	// pre-elevation row live for GraceWindow, and copies the bound hash into both rows.
	BindCSRFTokenHash(ctx context.Context, sessionID, tokenHash string) error
}

// Store is the backing store for the session Manager (ADR-014 §2).
// The key for Set/Get is SHA-256(token) encoded as hex — the controller never persists
// the raw token. Delete removes by session ID.
//
// Implementations:
//   - pkg/session.MemStore — in-memory; sessions lost on restart (dev/test default).
//   - pkg/storage/providers/sqlite.SQLiteSessionTokenStore — SQLite; survives restarts
//     for single-node deployments (epic #2735, story #2736).
//   - pkg/storage/providers/database.DatabaseSessionTokenStore — Postgres; shared across
//     all controller nodes in cluster mode so a token issued on node A validates on node B
//     (epic #2735, story #2775). Selected automatically when cfg.HA.IsClusterMode() is true.
//
// Bootstrap wiring (store selection based on deployment mode) lives in
// features/controller/server.initializeSessionStore (stories #2774 and #2775).
//
// Writes are split by intent so a revoked session can never be resurrected:
//   - Set creates a session's first row and is used only by Manager.Issue and
//     Manager.IssueRootScoped.
//   - Update writes to an existing session (activity sync, token rotation, elevation).
//     It succeeds only while the session still has a live row and returns
//     ErrSessionNotFound otherwise. The check and the write are atomic with respect
//     to a concurrent Delete of the same session ID in every implementation.
type Store interface {
	Set(ctx context.Context, tokenHash string, session *Session) error
	// Update upserts tokenHash for an existing session only if session.ID still has a
	// live row; otherwise it returns ErrSessionNotFound and writes nothing. It never
	// changes KeyThumbprint or KeyAlgorithm of a row that already exists for
	// tokenHash: a row's device key is written once, when Set or Rotate creates it.
	Update(ctx context.Context, tokenHash string, session *Session) error
	// Rotate atomically replaces the session's current token. Only if session.ID still
	// has a live row AND prevHash is its current token (no grace expiry recorded), it
	// writes newHash as the new current token with the session's fields and records
	// prevExpiry as the last instant prevHash is accepted. The durable record of which
	// hash is current, and until when each prior hash is valid, is what bounds a
	// rotated-away token on every node and across restarts. It returns
	// ErrSessionNotFound when the session has no live row and ErrTokenRotated when the
	// session is live but prevHash is no longer current; in both cases nothing is
	// written. Atomic with respect to Delete of the same session ID.
	Rotate(ctx context.Context, prevHash, newHash string, session *Session, prevExpiry time.Time) error
	Get(ctx context.Context, tokenHash string) (*Session, error)
	// GetByID returns any live session record for the given session ID.
	// Used by Revoke's cache-miss branch to verify a session's Channel before
	// deleting it, without requiring the caller to know the token hash.
	// Returns ErrSessionNotFound when no non-expired record exists for id.
	GetByID(ctx context.Context, id string) (*Session, error)
	Delete(ctx context.Context, id string) error
	ListAll(ctx context.Context) ([]*Session, error)
	// ReserveProofID records id as used until expiresAt and reports whether this call
	// was the first to record it (ADR-014 Amendment 1, A1.6). The check and the write
	// are one atomic step for every caller that shares the store, on any node: of two
	// calls with the same id before expiresAt, exactly one gets true. It returns
	// false and records nothing when expiresAt is not after the store's own clock:
	// an expired proof is never recorded, so the store's clock (one clock for every
	// node that shares a database) is the last word on when a proof stops being
	// usable, whatever a node's own clock says. An id whose recorded expiry has
	// passed counts as never recorded, and can be reserved again only with an
	// expiry that is still ahead. id is an opaque digest (the Manager derives it
	// from the key thumbprint and the proof's jti); the store drops expired ids by
	// itself.
	ReserveProofID(ctx context.Context, id string, expiresAt time.Time) (bool, error)
}
