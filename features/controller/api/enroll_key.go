// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Epic #6825 (ADR-021 Amendment 14): approved-key enrollment. An agent's software
// authenticator enrolls by a public key an administrator approved, with no enrollment
// link or token. This file holds the whole feature:
//
//   - the approved key as account state, and the comparisons the account-create path
//     and the registration ceremony share;
//   - the account side: the enrollment-request checks and enrollment-state decision of
//     POST /api/v1/accounts, and POST /api/v1/accounts/{username}/enrollment-key/revoke;
//   - the public first-passkey registration routes and the cap on their pending
//     ceremonies:
//
//	POST /api/v1/web/passkey/enroll-key/begin
//	POST /api/v1/web/passkey/enroll-key/finish
//
// Approving a key mints no bearer credential: the key is public and its private half
// stays on the agent host. The signed enrollment request names the account it is for
// and the tenant (or root scope) that account is to be in. The create call refuses it
// for any other username, and the approval refuses it for an account, as the write
// leaves it, in any other tenant or scope, so an administrator who sees a request meant
// for another tenant cannot approve it there, even by creating the same username in
// their own tenant. A version 1 request, which names no tenant, is refused.
//
// The registration routes are public (base router, no session; the router-level
// auth-defense middleware rate limits them). The approved key on the account record
// replaces the token as the authorization; the live WebAuthn challenge stays, so the
// approval alone registers nothing. The request carries three headers:
//
//   - X-Enrollment-Account: the username of the account the key was approved for.
//   - X-Enrollment-Credential: the approved credential ID, base64url, no padding.
//   - X-Enrollment-Ceremony: a client-chosen random nonce, base64url, no padding. The
//     ceremony is stored under hex(SHA-256) of the length-prefixed username, credential
//     ID and nonce, so a third party who holds only the public enrollment request
//     cannot replace or consume the agent's ceremony.
//
// The account is resolved by its username and must approve the credential ID; every
// case with no usable approval gets the same 401, so the routes do not say whether an
// account or an approval exists. An approval expires like an enrollment link, after the
// controller's enrollment link TTL; an expired one authorizes nothing.
//
// A begin that the approval authorizes does tell its caller two things about the
// account: whether it is a root agent account (the options carry the TPM challenge) and
// the account's WebAuthn user handle. This is accepted: both are bound to the request
// the approval names, and a holder of that request could learn them by enrolling.
//
// The credential ID and key are public, so the finish step requires proof that the
// caller holds the private key: the registration must carry an attestation the
// library verified against the credential key, "packed" self attestation (WebAuthn
// §8.2) for an ordinary account and the verified "tpm" attestation for a root agent
// account, with a zero sign count and no backup flags (the CFGMS software
// authenticator sets none). It must also be a CFGMS software authenticator holding the
// approved credential ID and public key. A refusal there, or in the registration
// policy that follows, stores nothing and leaves the approval in place; only a
// successful registration consumes it. The route always applies the
// software-authenticator policy, because it exists only for agent software
// authenticators.

package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

// --- account state: the approved key ---

// metaEnrollmentKey holds the JSON of an account's approved, not yet registered
// enrollment key. It is additive: a node of the previous release ignores it and,
// if it rewrites the record, drops it, which withdraws the approval (fails closed).
const metaEnrollmentKey = "enrollment_key"

// approvedEnrollmentKey is an authenticator public key an administrator approved for
// an account that has no passkey yet. It is public: it authorizes only the key whose
// private half stays on the agent host. It is single use: a successful registration
// removes it, and so does a credential added to the account by any other route.
//
// It expires like an enrollment link: ExpiresAt is the approval time plus the
// controller's enrollment link TTL. A record without ExpiresAt is expired.
type approvedEnrollmentKey struct {
	CredentialID []byte    `json:"credential_id"`
	PublicKey    []byte    `json:"public_key"` // PKIX DER, P-256
	Fingerprint  string    `json:"fingerprint"`
	ApprovedAt   time.Time `json:"approved_at"`
	ApprovedBy   string    `json:"approved_by"`
	ExpiresAt    time.Time `json:"expires_at"`
	// TenantID and RootScope are the scope the approved request named. An approval
	// authorizes only while they name the account's current tenant (or root scope), so
	// an approval recorded without them (from a version 1 request) or one left on an
	// account that moved since authorizes nothing.
	TenantID  string `json:"tenant_id,omitempty"`
	RootScope bool   `json:"root_scope,omitempty"`
}

// newApprovedEnrollmentKey records req, approved by approvedBy at now and valid for ttl.
func newApprovedEnrollmentKey(req *softauthn.EnrollmentRequest, approvedBy string, now time.Time, ttl time.Duration) *approvedEnrollmentKey {
	return &approvedEnrollmentKey{
		CredentialID: append([]byte(nil), req.CredentialID...),
		PublicKey:    append([]byte(nil), req.PublicKey...),
		Fingerprint:  softauthn.KeyFingerprint(req.PublicKey),
		ApprovedAt:   now.UTC(),
		ApprovedBy:   approvedBy,
		ExpiresAt:    now.UTC().Add(ttl),
		TenantID:     req.TenantID,
		RootScope:    req.RootScope,
	}
}

// expired reports whether the approval no longer authorizes an enrollment at now. A
// record with no expiry (written before approvals expired) is expired.
func (k *approvedEnrollmentKey) expired(now time.Time) bool {
	return k.ExpiresAt.IsZero() || !now.Before(k.ExpiresAt)
}

// authorizes reports whether k is an unexpired approval of credID at now that names
// acct's current tenant, or root scope.
func (k *approvedEnrollmentKey) authorizes(acct *account, credID []byte, now time.Time) bool {
	return k != nil && !k.expired(now) && bytes.Equal(k.CredentialID, credID) &&
		scopeNamesAccount(k.TenantID, k.RootScope, acct)
}

// credentialIDString is the base64url form of the approved credential ID.
func (k *approvedEnrollmentKey) credentialIDString() string {
	return base64.RawURLEncoding.EncodeToString(k.CredentialID)
}

// matches reports whether a verified registration is the approved authenticator: the
// same credential ID and the same public key. The key is compared in PKIX DER form,
// decoded from the COSE key the registration carried.
func (k *approvedEnrollmentKey) matches(cred *WebAuthnCredential) bool {
	if k == nil || cred == nil || !bytes.Equal(k.CredentialID, cred.ID) {
		return false
	}
	der, err := coseKeyPKIX(cred.PublicKey)
	return err == nil && bytes.Equal(der, k.PublicKey)
}

// coseKeyPKIX converts a COSE EC2 P-256 public key to PKIX DER.
func coseKeyPKIX(cose []byte) ([]byte, error) {
	parsed, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return nil, err
	}
	ec, ok := parsed.(webauthncose.EC2PublicKeyData)
	if !ok || webauthncose.COSEEllipticCurve(ec.Curve) != webauthncose.P256 {
		return nil, errors.New("not a P-256 EC2 key")
	}
	if len(ec.XCoord) > 32 || len(ec.YCoord) > 32 {
		return nil, errors.New("coordinate longer than P-256 allows")
	}
	// Uncompressed SEC 1 point; crypto/ecdh refuses a point that is not on the curve.
	point := make([]byte, 65)
	point[0] = 4
	copy(point[33-len(ec.XCoord):33], ec.XCoord)
	copy(point[65-len(ec.YCoord):], ec.YCoord)
	pub, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// setEnrollmentKeyMetadata writes the approved key into account record metadata.
func setEnrollmentKeyMetadata(meta map[string]string, k *approvedEnrollmentKey) {
	if k == nil {
		return
	}
	setMetadataJSON(meta, metaEnrollmentKey, k)
}

// enrollmentKeyFromMetadata restores the approved key, or nil when the record has none
// or it does not decode to a usable key.
func enrollmentKeyFromMetadata(meta map[string]string) *approvedEnrollmentKey {
	var k approvedEnrollmentKey
	decodeMetadataJSON(meta, metaEnrollmentKey, &k)
	if len(k.CredentialID) == 0 || len(k.PublicKey) == 0 {
		return nil
	}
	return &k
}

// --- account side: approval at create, and the revoke route ---

// EnrollmentKeyInfo is the public view of an account's approved, not yet registered
// authenticator key. It carries no secret: the key is public and its private half
// stays on the agent host.
type EnrollmentKeyInfo struct {
	Fingerprint  string    `json:"fingerprint"`
	CredentialID string    `json:"credential_id"` // base64url
	ApprovedAt   time.Time `json:"approved_at"`
	// ExpiresAt is when the approval stops authorizing an enrollment. An expired
	// approval is still shown, and can still be revoked, until it is replaced.
	ExpiresAt time.Time `json:"expires_at"`
}

// info is the response form of the key, nil for no key.
func (k *approvedEnrollmentKey) info() *EnrollmentKeyInfo {
	if k == nil {
		return nil
	}
	return &EnrollmentKeyInfo{
		Fingerprint:  k.Fingerprint,
		CredentialID: k.credentialIDString(),
		ApprovedAt:   k.ApprovedAt,
		ExpiresAt:    k.ExpiresAt,
	}
}

// Error codes of the enrollment-request checks that the tenant binding added.
const (
	// errCodeEnrollmentRequestVersion refuses a version 1 request (made by an older
	// cfg), which names no tenant.
	errCodeEnrollmentRequestVersion = "ENROLLMENT_REQUEST_VERSION"
	// errCodeEnrollmentRequestWrongTenant refuses a request whose tenant (or root
	// scope) is not the account's, as the write leaves it.
	errCodeEnrollmentRequestWrongTenant = "ENROLLMENT_REQUEST_WRONG_TENANT"
	// errCodeEnrollmentRequestScopeChange refuses a write that would approve a request
	// and move the account to another tenant or scope at once: the request would then be
	// checked against the tenant the same write chose, which may be the request's own.
	errCodeEnrollmentRequestScopeChange = "ENROLLMENT_REQUEST_SCOPE_CHANGE"
)

// parseAccountEnrollmentRequest checks the enrollment request of a create-account body
// for the account named username. It returns nil, true when the body carries none. It
// writes the refusal and returns false for a version 1 request, for a request that does
// not verify, for a controller with no WebAuthn relying party, for a request bound to
// another relying party and for a request made for another account. The messages never
// echo the input. It runs with the body validation, before any store read. The tenant
// the request names is checked later, against the account as the write leaves it
// (approveEnrollmentKey).
func (s *Server) parseAccountEnrollmentRequest(w http.ResponseWriter, text, username string) (*softauthn.EnrollmentRequest, bool) {
	if text == "" {
		return nil, true
	}
	parsed, err := softauthn.ParseEnrollmentRequest(text)
	if errors.Is(err, softauthn.ErrEnrollmentRequestVersion) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"The enrollment request was made by an older cfg and names no tenant; make a new request with a current cfg "+
				"('cfg authenticator request')", errCodeEnrollmentRequestVersion)
		return nil, false
	}
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid enrollment request", "INVALID_ENROLLMENT_REQUEST")
		return nil, false
	}
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "WebAuthn is not configured", "WEBAUTHN_NOT_CONFIGURED")
		return nil, false
	}
	if parsed.RPID != wa.Config.RPID {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"The enrollment request was made for a different controller", "ENROLLMENT_REQUEST_WRONG_CONTROLLER")
		return nil, false
	}
	if parsed.Account != username {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"The enrollment request was made for a different account", "ENROLLMENT_REQUEST_WRONG_ACCOUNT")
		return nil, false
	}
	return parsed, true
}

// enrollmentRequestOnly reports whether the account enrolls only by an approved
// enrollment request, never by an enrollment link: its software-authenticator flag is
// set, it has an approved key pending, or it holds a CFGMS software credential. Such an
// account is an agent account, and the link route refuses it
// (checkEnrollmentLinkPreconditions).
func (a *account) enrollmentRequestOnly() bool {
	return a.AllowSoftwareAuthenticator || a.ApprovedKey != nil || a.hasSoftwareCredential()
}

// errCodeEnrollmentRequestRequired refuses a credential reset of an account that
// enrolls only by an enrollment request when the reset carries none.
const errCodeEnrollmentRequestRequired = "ENROLLMENT_REQUEST_REQUIRED"

// errCodeEnrollmentRequestCurrentCredential refuses a re-key whose enrollment request
// names a credential the account holds before the reset: the reset wipes that
// credential, and the re-key must not approve it again.
const errCodeEnrollmentRequestCurrentCredential = "ENROLLMENT_REQUEST_CURRENT_CREDENTIAL"

// decideAccountEnrollment sets the enrollment state of acct, the record a create or
// reset is about to write over existing (nil for a new account), and returns the raw
// link token when one was minted. It runs after every authorization check, so no
// refusal here is an oracle for a caller who may not touch the account. It writes the
// refusal and returns false when the account cannot be put in the requested state.
//
// Invariants: an account never has both an outstanding link and an approved key, and
// an account that enrolls only by an enrollment request (enrollmentRequestOnly) is never
// given a link: a reset of one without a request is refused with 409.
func (s *Server) decideAccountEnrollment(w http.ResponseWriter, acct, existing *account, parsed *softauthn.EnrollmentRequest, reset bool, approvedBy string) (rawToken string, ok bool) {
	switch {
	case parsed != nil:
		if !s.approveEnrollmentKey(w, acct, existing, parsed, approvedBy) {
			return "", false
		}
		neutraliseEnrollmentLink(acct, existing)
		return "", true
	case existing != nil && existing.enrollmentRequestOnly():
		if reset {
			s.writeErrorResponse(w, http.StatusConflict,
				"The account enrolls by an enrollment request; reset its credentials with one",
				errCodeEnrollmentRequestRequired)
			return "", false
		}
		// An upsert must not hand an agent account a link. An approval is made for the
		// account where it is: one that moves the account to another tenant or scope
		// drops it, as it drops the software-authenticator flag, and the administrator
		// approves a request again in the new place. No link is minted either way.
		if existing.ApprovedKey != nil && len(acct.Credentials) == 0 && !accountScopeMoved(existing, acct) {
			acct.ApprovedKey = existing.ApprovedKey
		}
		neutraliseEnrollmentLink(acct, existing)
		return "", true
	}
	return s.applyEnrollmentLinkRule(w, acct, existing)
}

// accountScopeMoved reports whether the write of acct over existing changes the
// account's tenant or its root scope.
func accountScopeMoved(existing, acct *account) bool {
	return existing.TenantID != acct.TenantID || existing.RootScope != acct.RootScope
}

// approveEnrollmentKey records parsed as the approved key of acct, the record about to
// be written over existing (nil for a new account), or writes the refusal. The request
// names this account (parseAccountEnrollmentRequest), and it must name acct's tenant,
// or root scope for a root-scope account, as this write leaves them: on create the
// body's scope (or the caller's own tenant), on an upsert or PUT the existing record. An
// upsert that would also move the account to another tenant or scope is 409
// ENROLLMENT_REQUEST_SCOPE_CHANGE, because the tenant it is checked against would be
// the one the same write chose. A mismatch is 400 ENROLLMENT_REQUEST_WRONG_TENANT,
// naming neither tenant. It runs after every
// authorization check (decideAccountEnrollment), so a caller outside the account's
// scope gets that check's refusal, not this one. A re-key (a reset with a request, on
// POST or PUT) must not approve a credential the account holds before the reset: the
// reset exists to retire that credential, so the agent creates a new authenticator and
// its request.
func (s *Server) approveEnrollmentKey(w http.ResponseWriter, acct, existing *account, parsed *softauthn.EnrollmentRequest, approvedBy string) bool {
	if existing != nil && accountScopeMoved(existing, acct) {
		s.writeErrorResponse(w, http.StatusConflict,
			"An enrollment request cannot be approved in the write that moves the account to another tenant or scope; move the account first",
			errCodeEnrollmentRequestScopeChange)
		return false
	}
	if !enrollmentRequestScopeMatches(parsed, acct) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"The enrollment request was made for an account in a different tenant", errCodeEnrollmentRequestWrongTenant)
		return false
	}
	if len(acct.Credentials) > 0 {
		s.writeErrorResponse(w, http.StatusConflict,
			"The account already holds a passkey; reset its credentials to enroll another", "ALREADY_ENROLLED")
		return false
	}
	if findCredential(existing, parsed.CredentialID) != nil {
		s.writeErrorResponse(w, http.StatusConflict,
			"The enrollment request names the credential this reset removes; create a new authenticator and its enrollment request",
			errCodeEnrollmentRequestCurrentCredential)
		return false
	}
	if acct.credentialIDRevoked(parsed.CredentialID) {
		s.writeErrorResponse(w, http.StatusConflict,
			"This authenticator credential was revoked for the account", "CREDENTIAL_REVOKED")
		return false
	}
	acct.ApprovedKey = newApprovedEnrollmentKey(parsed, approvedBy, time.Now(), s.cfg.Registration.GetEnrollmentLinkTTL())
	return true
}

// enrollmentRequestScopeMatches reports whether the tenant binding of req is acct's:
// root scope for a root-scope account, otherwise exactly its tenant ID.
func enrollmentRequestScopeMatches(req *softauthn.EnrollmentRequest, acct *account) bool {
	return scopeNamesAccount(req.TenantID, req.RootScope, acct)
}

// scopeNamesAccount reports whether a request scope (tenantID, or rootScope) is acct's:
// root scope only for a root-scope account, otherwise its own non-empty tenant.
func scopeNamesAccount(tenantID string, rootScope bool, acct *account) bool {
	if rootScope || acct.RootScope {
		return rootScope && acct.RootScope
	}
	return tenantID != "" && tenantID == acct.TenantID
}

// neutraliseEnrollmentLink keeps a link the existing record had but marks it revoked,
// so the record never holds a usable link beside an approved key.
func neutraliseEnrollmentLink(acct, existing *account) {
	if existing == nil {
		return
	}
	acct.EnrollmentLinkHash = existing.EnrollmentLinkHash
	acct.EnrollmentLinkExpiresAt = existing.EnrollmentLinkExpiresAt
	acct.EnrollmentLinkRevoked = existing.EnrollmentLinkHash != ""
}

// applyEnrollmentLinkRule is the link rule of ADR-021 Amendment 1: mint a single-use,
// TTL-bounded enrollment link only for an account in the zero-authenticator state,
// and neutralise any residual link on an enrolled account (Issue #2974). An enrollment
// link is a bearer credential that registers a first passkey, so minting one against an
// account that already holds passkeys would let its bearer attach an authenticator of
// their own to a fully enrolled, possibly privileged account.
func (s *Server) applyEnrollmentLinkRule(w http.ResponseWriter, acct, existing *account) (rawToken string, ok bool) {
	if len(acct.Credentials) > 0 {
		neutraliseEnrollmentLink(acct, existing)
		return "", true
	}
	raw, tokenHash, err := mintEnrollmentToken()
	if err != nil {
		s.logger.Error("Failed to mint enrollment token", "error", logging.SanitizeLogValue(err.Error()),
			"username", logging.SanitizeLogValue(acct.Username))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to mint enrollment link", "TOKEN_ERROR")
		return "", false
	}
	acct.EnrollmentLinkHash = tokenHash
	acct.EnrollmentLinkExpiresAt = time.Now().UTC().Add(s.cfg.Registration.GetEnrollmentLinkTTL())
	acct.EnrollmentLinkRevoked = false
	return raw, true
}

// addEnrollmentKeyAudit adds the approved-key facts of a create or reset of acct over
// existing (nil for a new account) to the audit details: whether this request approved a
// key (req, the parsed enrollment request, is non-nil) and its fingerprint; the
// fingerprint of a pending key the write carried forward; and the fingerprint of a
// pending key it replaced, by a new approval or by nothing (a move to another scope). A
// link never replaces one: decideAccountEnrollment gives an account with a pending key
// no link. An approval also records the tenant binding the request named
// (request_tenant_id, or request_root_scope true), which the approval matched to the
// account's. The key names avoid the audit redactor's deny-list terms; fingerprints and
// tenant IDs are not secret.
func addEnrollmentKeyAudit(details map[string]interface{}, acct, existing *account, req *softauthn.EnrollmentRequest) map[string]interface{} {
	approved := approvedKeyOf(acct, req)
	details["enrollment_key_approved"] = approved != nil
	if approved != nil {
		details["key_fingerprint"] = approved.Fingerprint
		details["request_root_scope"] = req.RootScope
		if !req.RootScope {
			details["request_tenant_id"] = req.TenantID
		}
	}
	// Without a new approval, the only key acct can hold is the one carried forward.
	carried := approved == nil && acct.ApprovedKey != nil
	if carried {
		details["carried_key_fingerprint"] = acct.ApprovedKey.Fingerprint
	}
	if existing != nil && existing.ApprovedKey != nil && !carried {
		details["replaced_key_fingerprint"] = existing.ApprovedKey.Fingerprint
	}
	return details
}

func init() { RegisterRoutes(registerEnrollmentKeyRoutes) }

// registerEnrollmentKeyRoutes registers the enrollment-key revoke route (Epic #6825).
// It uses the permission and assurance of the link revoke: revoking is an access
// reduction (Strong, no tap).
func registerEnrollmentKeyRoutes(s *Server, api *mux.Router) {
	api.Handle("/accounts/{username}/enrollment-key/revoke",
		s.requirePermission("account", "revoke-enrollment-link")(http.HandlerFunc(s.handleRevokeEnrollmentKey))).Methods("POST")
}

// approvedKeyOf returns the key a create request approved, nil when it approved none.
func approvedKeyOf(acct *account, req *softauthn.EnrollmentRequest) *approvedEnrollmentKey {
	if req == nil {
		return nil
	}
	return acct.ApprovedKey
}

// approvedKeyFingerprint is the fingerprint of acct's approved key, "" for none.
// revokePendingEnrollment hands it a snapshot taken under s.mu, never the shared
// cached record.
func approvedKeyFingerprint(acct *account) string {
	if acct.ApprovedKey == nil {
		return ""
	}
	return acct.ApprovedKey.Fingerprint
}

// handleRevokeEnrollmentKey handles POST /api/v1/accounts/{username}/enrollment-key/revoke.
// It withdraws an approved, not yet registered enrollment key, so the agent's
// authenticator can no longer enroll against the account (Epic #6825).
func (s *Server) handleRevokeEnrollmentKey(w http.ResponseWriter, r *http.Request) {
	s.revokePendingEnrollment(w, r, pendingEnrollmentRevoke{
		route:        "POST /api/v1/accounts/{username}/enrollment-key/revoke",
		what:         "enrollment key",
		noPendingMsg: "No pending enrollment key to revoke",
		noPendingErr: "NO_PENDING_ENROLLMENT_KEY",
		pending:      func(a *account) bool { return a.ApprovedKey != nil },
		apply:        func(a *account) { a.ApprovedKey = nil },
		auditAction:  "account.enrollment_key.revoked",
		auditDetails: func(a *account) map[string]interface{} {
			return map[string]interface{}{"key_fingerprint": approvedKeyFingerprint(a)}
		},
		response: func(a *account) map[string]interface{} {
			return map[string]interface{}{"fingerprint": approvedKeyFingerprint(a)}
		},
		logMessage: "Enrollment key revoked",
	})
}

// --- registration: the public enroll-key routes ---

const (
	enrollmentCredentialHeader = "X-Enrollment-Credential" // #nosec G101 -- HTTP header name, not a credential
	enrollmentCeremonyHeader   = "X-Enrollment-Ceremony"
	enrollmentAccountHeader    = "X-Enrollment-Account"

	maxEnrollmentCredentialIDLen = 1023
	minEnrollmentCeremonyLen     = 16
	maxEnrollmentCeremonyLen     = 64

	errCodeEnrollmentKeyNotApproved = "ENROLLMENT_KEY_NOT_APPROVED"
	errCodeEnrollmentKeyMismatch    = "ENROLLMENT_KEY_MISMATCH"
	errCodeEnrollmentProofRequired  = "ENROLLMENT_PROOF_REQUIRED"
	errCodeSoftwareAuthRequired     = "SOFTWARE_AUTHENTICATOR_REQUIRED"

	// Reasons on the registrationDeniedAction audit event for the refusals this route
	// adds to the shared policy refusals.
	reasonEnrollmentKeyMismatch         = "enrollment_key_mismatch"
	reasonEnrollmentKeySoftwareRequired = "enrollment_key_software_authenticator_required"
	reasonEnrollmentKeyProofRequired    = "enrollment_key_proof_required"
	reasonEnrollmentKeyAuthenticator    = "enrollment_key_authenticator_state"

	// Attestation formats that prove possession of the credential key on this route.
	attestationFormatPacked = "packed"
)

// enrollKeyRequest is the decoded header set of an approved-key enrollment request.
type enrollKeyRequest struct {
	username   string
	credID     []byte
	ceremonyID string // key of the pending ceremony
}

// decodeEnrollHeader decodes a base64url (no padding) header value whose decoded length
// is within [minLen, maxLen].
func decodeEnrollHeader(value string, minLen, maxLen int) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) < minLen || len(raw) > maxLen {
		return nil, false
	}
	return raw, true
}

// enrollKeyCeremonyID is the hex SHA-256 of the username, the credential ID and the
// nonce, each prefixed by its length as a 4-byte big-endian integer, so no two
// different triples hash the same input.
func enrollKeyCeremonyID(username string, credID, nonce []byte) string {
	h := sha256.New()
	for _, part := range [][]byte{[]byte(username), credID, nonce} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)&0xffffffff)) // parts are header-bounded
		h.Write(n[:])
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// parseEnrollKeyRequest reads and validates the three enrollment headers. It answers
// 400 and returns ok == false when any is missing or malformed.
func (s *Server) parseEnrollKeyRequest(w http.ResponseWriter, r *http.Request) (*enrollKeyRequest, bool) {
	credID, ok := decodeEnrollHeader(r.Header.Get(enrollmentCredentialHeader), 1, maxEnrollmentCredentialIDLen)
	if !ok {
		s.writeErrorResponse(w, http.StatusBadRequest,
			enrollmentCredentialHeader+" header is required", "MISSING_ENROLLMENT_CREDENTIAL")
		return nil, false
	}
	nonce, ok := decodeEnrollHeader(r.Header.Get(enrollmentCeremonyHeader), minEnrollmentCeremonyLen, maxEnrollmentCeremonyLen)
	if !ok {
		s.writeErrorResponse(w, http.StatusBadRequest,
			enrollmentCeremonyHeader+" header is required", "INVALID_ENROLLMENT_CEREMONY")
		return nil, false
	}
	username := r.Header.Get(enrollmentAccountHeader)
	if validateUsername(username) != nil {
		// The message names the header only; it never echoes the submitted value.
		s.writeErrorResponse(w, http.StatusBadRequest,
			enrollmentAccountHeader+" header is required", "MISSING_ENROLLMENT_ACCOUNT")
		return nil, false
	}
	return &enrollKeyRequest{
		username:   username,
		credID:     credID,
		ceremonyID: enrollKeyCeremonyID(username, credID, nonce),
	}, true
}

// approvesEnrollmentKey reports whether acct may still enroll under the approved key
// credID at now: it is enabled, holds no credential yet and its unexpired approval names
// credID and the account's current tenant (or root scope).
func (acct *account) approvesEnrollmentKey(credID []byte, now time.Time) bool {
	return acct != nil && !acct.Disabled && len(acct.Credentials) == 0 &&
		acct.ApprovedKey.authorizes(acct, credID, now)
}

// writeEnrollmentKeyNotApproved is the one answer for a request that no usable approval
// stands behind, so the response does not say whether the account or the approval exists.
func (s *Server) writeEnrollmentKeyNotApproved(w http.ResponseWriter, status int) {
	s.writeErrorResponse(w, status, "Enrollment key is not approved", errCodeEnrollmentKeyNotApproved)
}

// approvedKeyAccount resolves the account named by req by its username with one read of
// the durable store, in every tenant (a root-scope account is stored under the system
// tenant) and never from the account cache, so an approval withdrawn by another node or
// request is honoured, and an existing and an unknown account each cost one store
// read. It answers and returns ok == false for a store error and for every case with no
// usable approval of req.credID.
func (s *Server) approvedKeyAccount(w http.ResponseWriter, r *http.Request, req *enrollKeyRequest) (*account, bool) {
	acct, err := s.loadAccountFromStore(r.Context(), req.username, "")
	if err != nil {
		s.logger.Error("Failed to look up account for approved-key enrollment",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	if !acct.approvesEnrollmentKey(req.credID, time.Now()) {
		s.writeEnrollmentKeyNotApproved(w, http.StatusUnauthorized)
		return nil, false
	}
	return acct, true
}

// handleEnrollKeyBegin handles POST /api/v1/web/passkey/enroll-key/begin. It resolves
// the account by the username header, requires it to approve the credential ID, reserves
// a pending-ceremony slot (per account and in total), starts a registration ceremony with
// a fresh challenge and stores it under the ceremony ID, bound to the account ID. The
// slot is reserved before the ceremony starts, so a begin past a cap does no work, not
// even a root agent account's EK-chain verification; a begin that fails after the
// reservation gives it back.
func (s *Server) handleEnrollKeyBegin(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}
	req, ok := s.parseEnrollKeyRequest(w, r)
	if !ok {
		return
	}
	acct, ok := s.approvedKeyAccount(w, r, req)
	if !ok {
		return
	}
	slot, out := s.reserveEnrollKeyBegin(r.Context(), acct.ID)
	if out != passkeyLoginStored {
		s.writeEnrollKeyBeginRefused(w, out)
		return
	}
	// A root agent account gets its TPM challenge here, as on the link route.
	creation, sessionData, tpm, ok := s.beginRegistration(w, r, wa, acct, buildWebauthnUser(acct))
	if !ok {
		s.releaseEnrollKeyReservation(r.Context(), slot)
		return
	}
	body, err := withEnrollKeyScope(creation, acct)
	if err != nil {
		s.releaseEnrollKeyReservation(r.Context(), slot)
		s.logger.Error("Enroll-key registration options could not be encoded",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to begin WebAuthn registration", "WEBAUTHN_BEGIN_ERROR")
		return
	}
	if out := s.storeEnrollKeySession(r.Context(), req.ceremonyID, &webAuthnPendingSession{
		data:          *sessionData,
		expires:       time.Now().Add(webAuthnSessionTTL),
		binding:       acct.ID,
		tpmActivation: tpm,
	}, slot); out != passkeyLoginStored {
		s.writeEnrollKeyBeginRefused(w, out)
		return
	}
	s.logger.Info("Approved-key enrollment ceremony started",
		"account_id", logging.SanitizeLogValue(acct.ID))
	s.writeResponse(w, http.StatusOK, body)
}

// enrollKeyScope is the "cfgmsEnrollment" member of the enroll-key begin options: the
// tenant of the account the approval is for, or root scope. The agent shows it before it
// registers and refuses a scope other than the one its request named; that agent-side
// check is a second one, the controller's approval check is the gate
// (approveEnrollmentKey).
//
// The route is public, and this tells a caller the tenant of the account. It answers
// only a begin that an unexpired approval of the exact credential ID authorizes, and
// that approval was refused unless the account is in the tenant the signed enrollment
// request names, so it says nothing that the public request did not already say.
type enrollKeyScope struct {
	TenantID  string `json:"tenant_id,omitempty"`
	RootScope bool   `json:"root_scope,omitempty"`
}

// withEnrollKeyScope returns the creation options object with one extra top-level
// member, "cfgmsEnrollment", the scope of acct. A browser-style consumer ignores unknown
// members.
func withEnrollKeyScope(creation any, acct *account) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(creation)
	if err != nil {
		return nil, err
	}
	body := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	scope := enrollKeyScope{RootScope: acct.RootScope}
	if !acct.RootScope {
		scope.TenantID = acct.TenantID
	}
	if body["cfgmsEnrollment"], err = json.Marshal(scope); err != nil {
		return nil, err
	}
	return body, nil
}

// writeEnrollKeyBeginRefused answers a begin the ceremony caps or stores refused. The
// per-account cap answers as the total cap does.
func (s *Server) writeEnrollKeyBeginRefused(w http.ResponseWriter, out passkeyLoginStoreResult) {
	switch out {
	case passkeyLoginStoreClientCapped, passkeyLoginStoreGlobalCapped:
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Too many pending enrollment ceremonies — try again later", "CEREMONY_CAPACITY")
	default:
		s.writeCeremonyUnavailable(w)
	}
}

// takeEnrollKeyCeremony consumes the pending ceremony named by req (single use, taken on
// every attempt). It answers and returns ok == false when there is none, it expired, or
// the ceremony store is unavailable.
func (s *Server) takeEnrollKeyCeremony(w http.ResponseWriter, r *http.Request, req *enrollKeyRequest) (*webAuthnPendingSession, bool) {
	pending, out := s.takeEnrollKeySession(r.Context(), req.ceremonyID)
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return nil, false
	}
	if out != ceremonyOK || pending.binding == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active enrollment session — call begin first", "NO_ACTIVE_ENROLLMENT")
		return nil, false
	}
	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Enrollment session expired — restart with begin", "SESSION_EXPIRED")
		return nil, false
	}
	return pending, true
}

// loadApprovedAccount reads the account with id from the durable store and requires its
// unexpired approval to still name credID and the account's current scope, and the
// account to be enabled. It answers with
// status (401 at the start of finish, 410 when the approval went away or expired since)
// and returns ok == false otherwise.
func (s *Server) loadApprovedAccount(w http.ResponseWriter, r *http.Request, id string, credID []byte, status int) (*account, bool) {
	acct, err := s.loadAccountByIDFresh(r.Context(), id)
	if err != nil {
		s.logger.Error("Failed to load account for approved-key enrollment finish",
			"account_id", logging.SanitizeLogValue(id),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to verify account state", "STORE_ERROR")
		return nil, false
	}
	if acct == nil || acct.Disabled || !acct.ApprovedKey.authorizes(acct, credID, time.Now()) {
		s.writeEnrollmentKeyNotApproved(w, status)
		return nil, false
	}
	return acct, true
}

// refuseEnrollKeyCredential audits a registration this route refuses after the library
// verified it, and answers. Nothing is stored and the approval stays.
func (s *Server) refuseEnrollKeyCredential(w http.ResponseWriter, r *http.Request, acct *account, stored *WebAuthnCredential, reason string, status int, message, code string) {
	s.auditSoftwareAuthenticatorRefused(r.Context(), acct, stored, reason)
	s.logger.Warn("Approved-key enrollment refused",
		"account_id", logging.SanitizeLogValue(acct.ID),
		"reason", logging.SanitizeLogValue(reason))
	s.writeErrorResponse(w, status, message, code)
}

// enrollKeyProofReason names why a verified registration does not prove possession of
// the credential key, or returns "" when it does. A root agent account's registration
// must carry the TPM attestation the controller verified; any other account's must
// carry "packed" self attestation, which the library verified as a signature by the
// credential key over this ceremony's challenge. Either way the sign count is zero and
// the backup flags are clear, as the CFGMS software authenticator always sends them.
func enrollKeyProofReason(acct *account, cred *WebAuthnCredential) string {
	if cred.SignCount != 0 || cred.BackupEligible || cred.BackupState {
		return reasonEnrollmentKeyAuthenticator
	}
	if rootAgentSession(acct) {
		if cred.AttestationFormat != tpmAttestationFormat || !cred.tpmAttested() {
			return reasonEnrollmentKeyProofRequired
		}
		return ""
	}
	if cred.AttestationFormat != attestationFormatPacked || !cred.selfAttested {
		return reasonEnrollmentKeyProofRequired
	}
	return ""
}

// checkApprovedKeyCredential requires the verified registration to prove possession of
// the credential key and to be a CFGMS software authenticator holding the approved
// credential ID and public key. It refuses and returns false otherwise.
func (s *Server) checkApprovedKeyCredential(w http.ResponseWriter, r *http.Request, acct *account, stored *WebAuthnCredential) bool {
	if reason := enrollKeyProofReason(acct, stored); reason != "" {
		s.refuseEnrollKeyCredential(w, r, acct, stored, reason, http.StatusForbidden,
			"The registration does not prove possession of the approved key", errCodeEnrollmentProofRequired)
		return false
	}
	switch {
	case !stored.isSoftwareAuthenticator():
		s.refuseEnrollKeyCredential(w, r, acct, stored, reasonEnrollmentKeySoftwareRequired, http.StatusForbidden,
			"Only a software authenticator can enroll by an approved key", errCodeSoftwareAuthRequired)
	case !acct.ApprovedKey.matches(stored):
		s.refuseEnrollKeyCredential(w, r, acct, stored, reasonEnrollmentKeyMismatch, http.StatusForbidden,
			"The registered authenticator is not the approved key", errCodeEnrollmentKeyMismatch)
	default:
		return true
	}
	return false
}

// handleEnrollKeyFinish handles POST /api/v1/web/passkey/enroll-key/finish. The ceremony
// is consumed on every attempt. The account is loaded by the ceremony's binding, the
// library verifies the response, the credential must prove possession of the approved
// key and be that key, and the registration is persisted by compare-and-swap with the
// approval consumed.
func (s *Server) handleEnrollKeyFinish(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}
	req, ok := s.parseEnrollKeyRequest(w, r)
	if !ok {
		return
	}
	pending, ok := s.takeEnrollKeyCeremony(w, r, req)
	if !ok {
		return
	}
	acct, ok := s.loadApprovedAccount(w, r, pending.binding, req.credID, http.StatusUnauthorized)
	if !ok {
		return
	}
	stored, ok := s.finishRegistration(w, r, wa, acct, pending)
	if !ok || !s.checkApprovedKeyCredential(w, r, acct, stored) {
		return
	}
	s.completeEnrollKey(w, r, acct, req.credID, stored)
}

// completeEnrollKey persists a verified approved-key registration. It reloads the
// account from the durable store for the compare-and-swap, requires the approval to be
// unchanged (410 when it was revoked meanwhile), applies the enrollment preconditions
// (which leave the approval in place on refusal), then stores the credential with the
// approval consumed.
func (s *Server) completeEnrollKey(w http.ResponseWriter, r *http.Request, acct *account, credID []byte, stored *WebAuthnCredential) {
	fresh, ok := s.loadApprovedAccount(w, r, acct.ID, credID, http.StatusGone)
	if !ok {
		return
	}
	// The approval may have been revoked and replaced since finish began; only the key
	// that was verified above may be stored.
	if !fresh.ApprovedKey.matches(stored) {
		s.writeEnrollmentKeyNotApproved(w, http.StatusGone)
		return
	}
	if !s.checkEnrollmentPreconditions(w, r, fresh, stored) {
		return
	}
	fingerprint := fresh.ApprovedKey.Fingerprint
	updated := *fresh
	updated.Credentials = []WebAuthnCredential{*stored}
	updated.ApprovedKey = nil
	if !s.persistRegisteredAccount(w, r, &updated, "",
		"Failed to persist approved-key enrollment credential", "Account was concurrently modified; restart enrollment") {
		return
	}
	s.emitEnrollmentChannelAudit(r.Context(), &updated, base64.RawURLEncoding.EncodeToString(stored.ID), stored,
		enrollmentChannelApprovedKey, fingerprint)
	s.logger.Info("First passkey enrolled by approved key",
		"account_id", logging.SanitizeLogValue(updated.ID),
		"username", logging.SanitizeLogValue(updated.Username))
	s.writeResponse(w, http.StatusCreated, WebAuthnRegisterFinishResponse{
		CredentialID: stored.ID,
		Label:        stored.Label,
		RegisteredAt: stored.RegisteredAt,
	})
}

// --- the caps on pending enroll-key ceremonies ---

const (
	// maxPendingEnrollKeySessions caps concurrent pending approved-key enrollment
	// ceremonies. Begin is reachable before authentication and every new nonce starts a
	// new ceremony, so without a cap a caller who knows one approval could grow
	// s.passkeyEnrollKeySessions without limit inside the 5-minute ceremony TTL. Agent
	// enrollments are rare next to logins, so the cap is a tenth of the login cap.
	maxPendingEnrollKeySessions = maxPendingPasskeyLoginSessions / 10

	// maxPendingEnrollKeySessionsPerAccount caps the pending ceremonies of one account.
	// The enrollment request is public, so whoever holds it can begin ceremonies; this
	// cap keeps one holder from filling the total cap and blocking every other agent's
	// enrollment. An agent needs one ceremony at a time; four leave room for retries.
	maxPendingEnrollKeySessionsPerAccount = 4

	// enrollKeyBeginKey is the RateCounterStore key that counts enroll-key begins per
	// ceremony TTL in ClusterMode; enrollKeyBeginAccountKeyPrefix plus the account ID
	// counts one account's.
	enrollKeyBeginKey              = "enroll-key-begin:global"
	enrollKeyBeginAccountKeyPrefix = "enroll-key-begin:account:"
)

// enrollKeySessionCapacity returns the effective pending-ceremony cap. A zero
// s.passkeyEnrollKeySessionCap (the default) means maxPendingEnrollKeySessions; tests
// shrink it to exercise the cap.
func (s *Server) enrollKeySessionCapacity() int64 {
	if s.passkeyEnrollKeySessionCap > 0 {
		return int64(s.passkeyEnrollKeySessionCap)
	}
	return maxPendingEnrollKeySessions
}

// enrollKeyReservation is the pending-ceremony capacity one enroll-key begin holds: on a
// single node a slot of the total gauge and accountSlot, the account's gauge; in
// ClusterMode one counted begin on the account's key and one on the total key, named by
// the store windows they were counted in.
type enrollKeyReservation struct {
	accountSlot *atomic.Int64

	accountKey                  string
	accountWindow, globalWindow int64
}

// reserveEnrollKeyBegin reserves capacity for one pending ceremony of the account
// accountID, first against the per-account cap and then against the total cap; a refused
// total reservation gives the per-account one back. It returns
// passkeyLoginStoreClientCapped or passkeyLoginStoreGlobalCapped, reserving nothing, when
// a cap is reached, and passkeyLoginStoreUnavailable when the shared counter store cannot
// be used.
//
// On a single node the caps count pending ceremonies: take, the expiry sweep and a begin
// that replaces a ceremony under the same ID give the slots back. In ClusterMode, as for
// the passkey login begin, a finish on another node cannot release a node-local gauge, so
// the caps count begins per ceremony TTL on the shared RateCounterStore, less the begins
// given back in the same window: a begin refused here or failing before its ceremony is
// stored is given back; a stored one counts for the rest of its window.
func (s *Server) reserveEnrollKeyBegin(ctx context.Context, accountID string) (*enrollKeyReservation, passkeyLoginStoreResult) {
	if s.webAuthnClusterMode() {
		return s.reserveClusterEnrollKeyBegin(ctx, accountID)
	}
	raw, _ := s.passkeyEnrollKeyPendingByAcct.LoadOrStore(accountID, new(atomic.Int64))
	slot := raw.(*atomic.Int64)
	if !reservePendingSlot(slot, maxPendingEnrollKeySessionsPerAccount) {
		return nil, passkeyLoginStoreClientCapped
	}
	if !reservePendingSlot(&s.passkeyEnrollKeyPending, s.enrollKeySessionCapacity()) {
		releasePendingSlot(slot)
		return nil, passkeyLoginStoreGlobalCapped
	}
	// The ceremony keeps the counter it reserved on, so its release lands there even if
	// the sweep has since dropped a zeroed map entry (see sweepZeroedClientCounters).
	return &enrollKeyReservation{accountSlot: slot}, passkeyLoginStored
}

// reserveClusterEnrollKeyBegin is reserveEnrollKeyBegin in ClusterMode.
func (s *Server) reserveClusterEnrollKeyBegin(ctx context.Context, accountID string) (*enrollKeyReservation, passkeyLoginStoreResult) {
	if s.rateCounterStore == nil {
		s.logger.Error("Enroll-key begin cap unavailable: rate counter store not wired")
		return nil, passkeyLoginStoreUnavailable
	}
	res := &enrollKeyReservation{accountKey: enrollKeyBeginAccountKeyPrefix + accountID}
	var capped bool
	var err error
	res.accountWindow, capped, err = s.countEnrollKeyBegin(ctx, res.accountKey, maxPendingEnrollKeySessionsPerAccount)
	if err == nil && capped {
		return nil, passkeyLoginStoreClientCapped
	}
	if err == nil {
		res.globalWindow, capped, err = s.countEnrollKeyBegin(ctx, enrollKeyBeginKey, s.enrollKeySessionCapacity())
		if err == nil && capped {
			s.giveBackEnrollKeyBegin(ctx, res.accountKey, res.accountWindow)
			return nil, passkeyLoginStoreGlobalCapped
		}
	}
	if err != nil {
		s.giveBackEnrollKeyBegin(ctx, res.accountKey, res.accountWindow)
		s.logger.Error("Enroll-key begin cap unavailable",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, passkeyLoginStoreUnavailable
	}
	return res, passkeyLoginStored
}

// enrollKeyGivenBackKey is the RateCounterStore key counting the begins on key given
// back in the window named windowID (the store's window start, Unix nanoseconds).
// RateCounterStore has no decrement, so a give-back is counted on its own key.
func enrollKeyGivenBackKey(key string, windowID int64) string {
	return key + ":given-back:" + strconv.FormatInt(windowID, 10)
}

// countEnrollKeyBegin counts one begin on key in its window and reports whether the
// begins of that window, less those given back, exceed limit. A begin over the limit,
// or one whose give-backs cannot be read, is given back at once. windowID names the
// window the begin was counted in, for a later give-back.
func (s *Server) countEnrollKeyBegin(ctx context.Context, key string, limit int64) (windowID int64, capped bool, err error) {
	n, windowStart, err := s.rateCounterStore.IncrementWindow(ctx, key, webAuthnSessionTTL)
	if err != nil {
		return 0, false, err
	}
	windowID = windowStart.UnixNano()
	given, _, _, err := s.rateCounterStore.Peek(ctx, enrollKeyGivenBackKey(key, windowID), webAuthnSessionTTL)
	if err != nil {
		s.giveBackEnrollKeyBegin(ctx, key, windowID)
		return 0, false, err
	}
	if int64(n)-min(int64(given), int64(n)) > limit {
		s.giveBackEnrollKeyBegin(ctx, key, windowID)
		return 0, true, nil
	}
	return windowID, false, nil
}

// giveBackEnrollKeyBegin gives back one begin counted on key in the window named
// windowID; a no-op for windowID zero (nothing counted). A store failure is logged and
// leaves the begin counting, which only errs towards refusing.
func (s *Server) giveBackEnrollKeyBegin(ctx context.Context, key string, windowID int64) {
	if windowID == 0 {
		return
	}
	_, _, err := s.rateCounterStore.Increment(context.WithoutCancel(ctx),
		enrollKeyGivenBackKey(key, windowID), webAuthnSessionTTL)
	if err != nil {
		s.logger.Warn("Enroll-key begin give-back not recorded; the begin keeps counting",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// releaseEnrollKeyReservation gives back the capacity res holds, for a begin that
// stores no ceremony.
func (s *Server) releaseEnrollKeyReservation(ctx context.Context, res *enrollKeyReservation) {
	if res == nil {
		return
	}
	if s.webAuthnClusterMode() {
		s.giveBackEnrollKeyBegin(ctx, res.accountKey, res.accountWindow)
		s.giveBackEnrollKeyBegin(ctx, enrollKeyBeginKey, res.globalWindow)
		return
	}
	releasePendingSlot(&s.passkeyEnrollKeyPending)
	releasePendingSlot(res.accountSlot)
}

// storeEnrollKeySession stores sess under ceremonyID with the capacity res reserved. In
// ClusterMode it returns passkeyLoginStoreUnavailable, giving the reservation back, when
// the shared ceremony store fails. On a single node the session keeps its account slot,
// released with the ceremony, and a ceremony it replaces under the same ID gives its
// slots back.
func (s *Server) storeEnrollKeySession(ctx context.Context, ceremonyID string, sess *webAuthnPendingSession, res *enrollKeyReservation) passkeyLoginStoreResult {
	if s.webAuthnClusterMode() {
		if s.putClusterCeremony(ctx, ceremonyPrefixEnrollKey, ceremonyID, sess.toWire(), webAuthnSessionTTL) != ceremonyOK {
			s.releaseEnrollKeyReservation(ctx, res)
			return passkeyLoginStoreUnavailable
		}
		return passkeyLoginStored
	}
	sess.accountSlot = res.accountSlot
	if replaced, ok := s.passkeyEnrollKeySessions.Swap(ceremonyID, sess); ok {
		s.releaseEnrollKeySlot(replaced)
	}
	return passkeyLoginStored
}

// takeEnrollKeySession removes and returns the pending ceremony for ceremonyID,
// releasing its slots. Single use: a second call for the same ID, on any node in
// ClusterMode, returns ceremonyNotFound.
func (s *Server) takeEnrollKeySession(ctx context.Context, ceremonyID string) (*webAuthnPendingSession, ceremonyOutcome) {
	if s.webAuthnClusterMode() {
		return s.takePendingSession(ctx, &s.passkeyEnrollKeySessions, ceremonyPrefixEnrollKey, ceremonyID)
	}
	raw, ok := s.passkeyEnrollKeySessions.LoadAndDelete(ceremonyID)
	if !ok {
		return nil, ceremonyNotFound
	}
	s.releaseEnrollKeySlot(raw)
	sess, ok := raw.(*webAuthnPendingSession)
	if !ok {
		return nil, ceremonyNotFound
	}
	return sess, ceremonyOK
}

// releaseEnrollKeySlot releases the total slot and, when one was reserved, the account
// slot held by a removed s.passkeyEnrollKeySessions value. It has the sweep's onDelete
// signature.
func (s *Server) releaseEnrollKeySlot(value any) {
	releasePendingSlot(&s.passkeyEnrollKeyPending)
	if sess, ok := value.(*webAuthnPendingSession); ok && sess.accountSlot != nil {
		releasePendingSlot(sess.accountSlot)
	}
}
