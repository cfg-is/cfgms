// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac/authdefense"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	notifif "github.com/cfgis/cfgms/pkg/notification/interfaces"
	"github.com/cfgis/cfgms/pkg/registration"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// RegistrationRequest represents the steward registration request
type RegistrationRequest struct {
	Token string `json:"token"`

	// Device identity fields (Issue #2095, ADR-010 §1): stable across mTLS cert rotations.
	DeviceID           string `json:"device_id,omitempty"`            // 64-char lowercase hex SHA-256 of the key bytes (raw Ed25519 key, or PKIX DER for ecdsa-p256)
	IdentityKeyPub     string `json:"identity_key_pub,omitempty"`     // base64: raw 32-byte Ed25519 key, or PKIX DER for ecdsa-p256
	KeyProtectionLevel string `json:"key_protection_level,omitempty"` // "file" or "tpm"
	KeyAlgorithm       string `json:"key_algorithm,omitempty"`        // "ed25519" (default when absent) or "ecdsa-p256" (ADR-011 Amendment 3)

	// CloneOf is the steward ID of the device this one reports being copied from
	// (ADR-034 §4). Informational only: validated against the token's tenant and
	// recorded for the operator, never used for an approval, tenant or
	// authorization decision.
	CloneOf string `json:"clone_of,omitempty"`

	// CloneReason says why the steward reports a prior identity (ADR-034). Only
	// "broken_trust" is recognised: it admits the steward as a locked (tampered)
	// new identity after the approval hook approves. Any other value is ignored.
	CloneReason string `json:"clone_reason,omitempty"`

	// CSRPEM is a PEM-encoded CERTIFICATE REQUEST over a keypair the steward
	// generates locally (Issue #3780). The controller signs this public key into
	// the steward's mTLS client certificate; the matching private key never
	// crosses the wire.
	CSRPEM string `json:"csr_pem,omitempty"`

	// Best-effort identity hints seeded into initial DNA so the controller is not
	// blind to connected stewards before their first DNA sync (Issue #2640).
	// Registration succeeds even when these fields are absent.
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
}

// RegistrationResponse represents the steward registration response for an approved registration.
type RegistrationResponse struct {
	StewardID        string `json:"steward_id"`
	TenantID         string `json:"tenant_id"`
	Group            string `json:"group"`
	ControllerURL    string `json:"controller_url"`
	TransportAddress string `json:"transport_address"`

	// Certificate information (required for production mTLS). No client_key field:
	// the steward generates its keypair locally and submits a CSR; the controller
	// never generates or sees a private key for this credential (Issue #3780).
	ClientCert string `json:"client_cert,omitempty"`
	CACert     string `json:"ca_cert,omitempty"`

	// IssuerChain is the PEM-concatenated chain from ClientCert's direct issuer up
	// to (but not including) CACert (Issue #3778). Empty when the controller's cert
	// manager is backed by a root-only CA (self-hosted default); populated when it
	// is backed by an imported regional intermediate.
	IssuerChain string `json:"issuer_chain,omitempty"`

	// Controller's server certificate (public key) for configuration signature verification
	ServerCert string `json:"server_cert,omitempty"`

	// Story #377: Dedicated config signing certificate (separated architecture)
	SigningCert string `json:"signing_cert,omitempty"`
}

// RegistrationPendingResponse is returned with HTTP 202 when a registration is quarantined
// pending operator approval. It contains no certificate fields — cert issuance is gated on
// the approval decision (Issue #1693).
type RegistrationPendingResponse struct {
	PendingID string `json:"pending_id"`
	StewardID string `json:"steward_id"`
	TenantID  string `json:"tenant_id"`
	Group     string `json:"group"`
	Status    string `json:"status"`
}

// PendingRegistration represents a quarantined steward awaiting admin approval in list responses.
type PendingRegistration struct {
	PendingID string `json:"pending_id"`
	StewardID string `json:"steward_id"`
	TenantID  string `json:"tenant_id"`
	SourceIP  string `json:"source_ip"`
	// Hostname is self-reported by the steward and unauthenticated; display only.
	Hostname string `json:"hostname,omitempty"`
	// KeyFingerprint is the hex SHA-256 of the CSR public key, computed by the
	// controller. Empty for entries created before the field existed.
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	// CloneOf is the original steward ID when the device registered as a copy of
	// an existing one (ADR-034 §4). Informational; empty otherwise.
	CloneOf      string    `json:"clone_of,omitempty"`
	RegisteredAt time.Time `json:"registered_at"`
}

// maxHostnameHintLen caps the stored steward-supplied hostname (RFC 1035 limit).
const maxHostnameHintLen = 253

// sanitizeHostnameHint cleans the steward-supplied hostname hint: drops
// non-printable runes and markup-significant characters, trims whitespace and
// caps the length. Real hostnames never contain these characters.
func sanitizeHostnameHint(h string) string {
	var b strings.Builder
	for _, r := range h {
		if !unicode.IsPrint(r) || strings.ContainsRune("<>&\"'`", r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxHostnameHintLen {
		out = out[:maxHostnameHintLen]
		for !utf8.ValidString(out) {
			out = out[:len(out)-1]
		}
	}
	return out
}

// maxCloneOfLen caps the steward-supplied clone_of value. Steward IDs are far
// shorter; anything longer cannot name a real steward.
const maxCloneOfLen = 128

// validatedCloneOf returns cloneOf when it names an existing steward that
// belongs to tenantID, the tenant of the registration token, and "" otherwise.
// A value that fails any check is dropped without an error or any difference in
// the response, so one tenant cannot probe another tenant's steward IDs. The
// result is informational only and never feeds an authorization decision.
func (s *Server) validatedCloneOf(ctx context.Context, cloneOf, tenantID string) string {
	if cloneOf == "" || len(cloneOf) > maxCloneOfLen || s.stewardStore == nil {
		return ""
	}
	for _, r := range cloneOf {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return ""
		}
	}
	rec, err := s.stewardStore.GetSteward(ctx, cloneOf)
	if err != nil || rec == nil || rec.TenantID != tenantID {
		return ""
	}
	return rec.ID
}

// registrationTokenUsable refuses a registration whose token is revoked or
// expired, or that names a banned identity as the one it was copied from (a ban
// is sticky, Issue #5667). On false the response has been written.
func (s *Server) registrationTokenUsable(w http.ResponseWriter, r *http.Request, req RegistrationRequest, token *registration.Token) bool {
	refuse := func(logMsg, httpMsg string, code int, result business.AuditResult, details map[string]interface{}) bool {
		s.logger.Warn(logMsg, "token_prefix", logging.RedactedID(req.Token))
		// emitRegistrationAudit calls logging.RedactedID internally; raw token is not stored
		s.emitRegistrationAudit(r.Context(), req.Token, token.TenantID, "unknown",
			business.AuditEventSecurityEvent, "registration_rejected",
			result, business.AuditSeverityCritical, details)
		http.Error(w, httpMsg, code)
		return false
	}
	switch {
	case token.Revoked:
		return refuse("Attempted use of revoked token", "Registration token has been revoked",
			http.StatusUnauthorized, business.AuditResultFailure, nil)
	case token.ExpiresAt != nil && token.ExpiresAt.Before(time.Now()):
		return refuse("Attempted use of expired token", "Registration token has expired",
			http.StatusUnauthorized, business.AuditResultFailure, nil)
	case s.cloneOfIsBanned(r.Context(), req.CloneOf, token.TenantID):
		return refuse("Registration names a banned identity as clone_of", "Registration refused",
			http.StatusForbidden, business.AuditResultDenied, map[string]interface{}{"reason": "clone_of_banned"})
	}
	// A registration naming a steward as the one it was copied from, inside the
	// watch window of that steward's repair, is a use of its retired credentials.
	// The registration itself proceeds unchanged (Issue #5727).
	s.contestOnCloneOf(r.Context(), req.CloneOf, token.TenantID)
	return true
}

// cloneOfIsBanned reports whether cloneOf names a revoked (banned) steward in
// tenantID. Like validatedCloneOf it only matches within the token's tenant, so a
// value naming another tenant's steward behaves as if it named nothing.
func (s *Server) cloneOfIsBanned(ctx context.Context, cloneOf, tenantID string) bool {
	id := s.validatedCloneOf(ctx, cloneOf, tenantID)
	if id == "" {
		return false
	}
	rec, err := s.stewardStore.GetSteward(ctx, id)
	return err == nil && rec != nil && rec.Status == business.StewardStatusRevoked
}

// csrKeyFingerprint returns the lowercase hex SHA-256 of the CSR's public key
// (DER SubjectPublicKeyInfo). Never derived from private key material.
func csrKeyFingerprint(csr *x509.CertificateRequest) string {
	sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// RegistrationStatusResponse is returned by GET /api/v1/registration/status/{pending_id}.
// For terminal-approved (claimed) entries it includes the full cert bundle; other states
// include only Status.
type RegistrationStatusResponse struct {
	Status string `json:"status"`

	// Populated only when status transitions from "approved" to "claimed":
	StewardID        string `json:"steward_id,omitempty"`
	TenantID         string `json:"tenant_id,omitempty"`
	Group            string `json:"group,omitempty"`
	ControllerURL    string `json:"controller_url,omitempty"`
	TransportAddress string `json:"transport_address,omitempty"`
	ClientCert       string `json:"client_cert,omitempty"`
	CACert           string `json:"ca_cert,omitempty"`
	IssuerChain      string `json:"issuer_chain,omitempty"`
	ServerCert       string `json:"server_cert,omitempty"`
	SigningCert      string `json:"signing_cert,omitempty"`
}

// denyRegistrationRequest is the optional request body for the deny endpoint.
type denyRegistrationRequest struct {
	Reason string `json:"reason,omitempty"`
}

// listPendingInScope lists pending registrations visible to a caller bound to
// callerTenant. An empty callerTenant (root) keeps the store's all-tenants read;
// the root read scope and crossing rules then decide per entry. Otherwise it reads
// every tenant in callerTenant's subtree (itself plus ParentID descendants, via
// tenantSubtreeIDs, which fails closed to callerTenant alone) and merges the rows
// by RegisteredAt ascending, the store's ordering contract. Only subtree rows are
// read; the store keeps exact-tenant semantics.
func (s *Server) listPendingInScope(ctx context.Context, callerTenant string) ([]*business.PendingRegistrationEntry, error) {
	if callerTenant == "" {
		return s.pendingStore.ListPending(ctx, "")
	}
	var merged []*business.PendingRegistrationEntry
	for id := range s.tenantSubtreeIDs(ctx, callerTenant) {
		entries, err := s.pendingStore.ListPending(ctx, id)
		if err != nil {
			return nil, err
		}
		merged = append(merged, entries...)
	}
	sort.SliceStable(merged, func(i, j int) bool {
		if !merged[i].RegisteredAt.Equal(merged[j].RegisteredAt) {
			return merged[i].RegisteredAt.Before(merged[j].RegisteredAt)
		}
		return merged[i].PendingID < merged[j].PendingID
	})
	return merged, nil
}

// handleListPendingRegistrations handles GET /api/v1/registration/pending.
// Returns all quarantined stewards awaiting operator approval. A root-scoped
// operator sees root's own entries, and a client tenant's only under a crossing.
// Tenant-scoped callers (API-key principals) see their own tenant's entries and
// those of every descendant tenant; unscoped (mTLS admin, callerTenant == "")
// retain global visibility.
func (s *Server) handleListPendingRegistrations(w http.ResponseWriter, r *http.Request) {
	if s.pendingStore == nil {
		http.Error(w, "registration store unavailable", http.StatusServiceUnavailable)
		return
	}
	callerTenant := s.callerTenantID(r)
	entries, err := s.listPendingInScope(r.Context(), callerTenant)
	if err != nil {
		s.logger.Error("Failed to list pending registrations", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to list pending registrations", http.StatusInternalServerError)
		return
	}

	// A boundary-subject root caller sees root's own pending registrations and
	// those of tenants under a crossing; the store lists every tenant for root.
	readScope := s.tenantReadScope(r, "GET /api/v1/registration/pending")
	defer readScope.LogSummary()
	pending := make([]PendingRegistration, 0, len(entries))
	for _, e := range entries {
		if readScope.Skips(e.TenantID) {
			continue
		}
		pending = append(pending, PendingRegistration{
			PendingID:      e.PendingID,
			StewardID:      e.StewardID,
			TenantID:       e.TenantID,
			SourceIP:       e.SourceIP,
			Hostname:       e.Hostname,
			KeyFingerprint: e.KeyFingerprint,
			CloneOf:        e.CloneOf,
			RegisteredAt:   e.RegisteredAt,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(pending); err != nil {
		s.logger.Error("Failed to encode pending registrations", "error", err)
	}
}

// scopedPendingEntry loads the pending entry a management verb names and checks it
// against the caller's tenant scope. It answers 404 for a missing entry or one outside
// the caller's subtree (no existence disclosure), and returns false once the response
// is written.
//
// Issue #4336: this reads ctxkeys.TenantScope directly rather than callerTenantID/
// isWithinTenantScope — an unset scope (a plumbing bug that lost the caller's tenant)
// must be refused, not treated as unrestricted the way an empty callerTenant string was.
func (s *Server) scopedPendingEntry(w http.ResponseWriter, r *http.Request, pendingID, route string) (*business.PendingRegistrationEntry, bool) {
	entry, err := s.pendingStore.GetPendingByID(r.Context(), pendingID)
	if err != nil {
		if err == business.ErrPendingRegistrationNotFound {
			http.Error(w, "pending registration not found", http.StatusNotFound)
			return nil, false
		}
		s.logger.Error("Failed to look up pending registration", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to look up pending registration", http.StatusInternalServerError)
		return nil, false
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, entry.TenantID, route); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, entry.TenantID) {
			http.Error(w, "pending registration not found", http.StatusNotFound)
		}
		return nil, false
	}
	return entry, true
}

// handleApproveRegistration handles POST /api/v1/registration/{id}/approve.
// Marks the pending entry as approved; no cert is generated here (generate-on-claim).
// Returns 404 when the entry's tenant is outside the caller's subtree (no existence disclosure).
func (s *Server) handleApproveRegistration(w http.ResponseWriter, r *http.Request) {
	pendingID := mux.Vars(r)["id"]
	if s.pendingStore == nil {
		http.Error(w, "registration store unavailable", http.StatusServiceUnavailable)
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	entry, ok := s.scopedPendingEntry(w, r, pendingID, "POST /api/v1/registration/{id}/approve")
	if !ok {
		return
	}
	// A locked admission already holds a credential and a (tampered) record; an
	// ordinary approval would claim a second one for the same identity. It is
	// resolved only by link or ban.
	if s.isLockedAdmission(r.Context(), entry) {
		http.Error(w, "registration was admitted locked; link it to its previous identity or ban it", http.StatusConflict)
		return
	}
	if s.refusedByStatus(r.Context(), entry) {
		http.Error(w, "the steward of this registration is revoked or deregistered", http.StatusConflict)
		return
	}
	if err := s.pendingStore.UpdateStatus(r.Context(), pendingID, business.PendingRegistrationStatusApproved); err != nil {
		// Issue #3895: GetPendingByID above already confirmed the entry exists, so
		// a guard-loss error here means a concurrent request (claim, or another
		// approve/deny) already transitioned it away from "pending" — a conflict,
		// not a fresh not-found.
		if err == business.ErrPendingRegistrationNotFound {
			http.Error(w, "pending registration was modified concurrently; reload and retry", http.StatusConflict)
			return
		}
		s.logger.Error("Failed to approve pending registration", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to approve registration", http.StatusInternalServerError)
		return
	}
	s.logger.Info("Steward registration approved (awaiting claim)", "pending_id", logging.SanitizeLogValue(pendingID))
	s.emitRegistrationManagementAudit(r, principal.ID, "registration.approved",
		map[string]interface{}{"pending_id": pendingID, "tenant_id": entry.TenantID})
	w.WriteHeader(http.StatusOK)
}

// handleDenyRegistration handles POST /api/v1/registration/{id}/deny.
// Marks the pending entry as denied; no certs are issued.
// Returns 404 when the entry's tenant is outside the caller's subtree (no existence disclosure).
func (s *Server) handleDenyRegistration(w http.ResponseWriter, r *http.Request) {
	pendingID := mux.Vars(r)["id"]
	if s.pendingStore == nil {
		http.Error(w, "registration store unavailable", http.StatusServiceUnavailable)
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	entry, ok := s.scopedPendingEntry(w, r, pendingID, "POST /api/v1/registration/{id}/deny")
	if !ok {
		return
	}
	// The deny reason is optional, so an absent body is not an error. A body that
	// is present but malformed is: the reason ends up in the audit record, and
	// dropping it silently would lose it with no diagnostic trace.
	var req denyRegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		s.logger.Warn("Rejected malformed deny-registration body",
			"pending_id", logging.SanitizeLogValue(pendingID),
			"error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := s.pendingStore.UpdateStatus(r.Context(), pendingID, business.PendingRegistrationStatusDenied); err != nil {
		// Issue #3895: GetPendingByID above already confirmed the entry exists, so
		// a guard-loss error here means a concurrent request (claim, or another
		// approve/deny) already transitioned it away from "pending" — a conflict,
		// not a fresh not-found.
		if err == business.ErrPendingRegistrationNotFound {
			http.Error(w, "pending registration was modified concurrently; reload and retry", http.StatusConflict)
			return
		}
		s.logger.Error("Failed to deny pending registration", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to deny registration", http.StatusInternalServerError)
		return
	}
	s.logger.Info("Steward registration denied",
		"pending_id", logging.SanitizeLogValue(pendingID),
		"reason", logging.SanitizeLogValue(req.Reason))
	s.emitRegistrationManagementAudit(r, principal.ID, "registration.denied",
		map[string]interface{}{"pending_id": pendingID, "tenant_id": entry.TenantID, "reason": req.Reason})
	w.WriteHeader(http.StatusOK)
}

// handleRegistrationStatus handles GET /api/v1/registration/status/{pending_id}.
// Auth: Bearer <regToken> header; token must belong to the same tenant as the pending entry.
// State machine: pending→200 status, approved→claim+cert+200, claimed→410, denied/expired→200 status.
func (s *Server) handleRegistrationStatus(w http.ResponseWriter, r *http.Request) {
	pendingID := mux.Vars(r)["pending_id"]

	if s.pendingStore == nil || s.registrationTokenStore == nil {
		http.Error(w, "registration service unavailable", http.StatusServiceUnavailable)
		return
	}

	// Extract Bearer token from Authorization header.
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		http.Error(w, "Authorization: Bearer <token> required", http.StatusUnauthorized)
		return
	}
	tokenStr := strings.TrimPrefix(authHeader, "Bearer ")

	// Validate the registration token.
	token, err := s.registrationTokenStore.GetToken(r.Context(), tokenStr)
	if err != nil {
		http.Error(w, "Invalid or expired registration token", http.StatusUnauthorized)
		return
	}

	// Retrieve the pending entry.
	entry, err := s.pendingStore.GetPendingByID(r.Context(), pendingID)
	if err != nil {
		if err == business.ErrPendingRegistrationNotFound {
			http.Error(w, "pending registration not found", http.StatusNotFound)
			return
		}
		s.logger.Error("Failed to retrieve pending registration", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to retrieve pending registration", http.StatusInternalServerError)
		return
	}

	// Bind the bearer token to this exact pending entry without persisting the
	// bearer secret. Accept the raw comparison only for pre-migration rows.
	tokenLookupKey := business.RegistrationTokenLookupKey(tokenStr)
	if entry.TokenStr != tokenLookupKey && entry.TokenStr != tokenStr {
		http.Error(w, "forbidden: token does not match pending entry", http.StatusForbidden)
		return
	}
	if !token.IsValid() {
		http.Error(w, "Registration token is revoked or expired", http.StatusUnauthorized)
		return
	}

	// Tenant isolation: a token from a different tenant cannot observe this entry.
	if entry.TenantID != token.TenantID {
		http.Error(w, "forbidden: token tenant does not match pending entry tenant", http.StatusForbidden)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	switch entry.Status {
	case business.PendingRegistrationStatusPending:
		// #nosec G117 -- this status-only instance carries no cert fields; no
		// credential is serialized on the pending branch.
		_ = json.NewEncoder(w).Encode(RegistrationStatusResponse{Status: "pending"})

	case business.PendingRegistrationStatusApproved:
		// Issue #3471: the story excluded this handler as read-only; that exclusion
		// does not hold for this branch, which is the second half of enrollment —
		// it transitions the entry to "claimed" and mints a client certificate.
		// Gate the claim, not the whole endpoint: status polling stays available on
		// a non-authoritative controller, but no fleet trust is granted from one.
		// The steward retries the poll, so a 503 here is recoverable and the entry
		// stays "approved" for the authoritative controller to serve.
		// Generate-on-claim: persist "claimed" + claimed_at BEFORE generating the cert so
		// a restart between this step and the response cannot yield a second cert.
		// The UPDATE has AND status = 'approved', so a concurrent poll racing this one
		// will get RowsAffected = 0 (returned as ErrPendingRegistrationNotFound), which
		// we surface as 410 Gone rather than 500, preventing double cert issuance.
		if err := s.pendingStore.UpdateStatus(r.Context(), pendingID, business.PendingRegistrationStatusClaimed); err != nil {
			if err == business.ErrPendingRegistrationNotFound {
				// Already claimed by a concurrent poll.
				w.WriteHeader(http.StatusGone)
				return
			}
			s.logger.Error("Failed to mark pending entry as claimed", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
			http.Error(w, "Failed to claim registration", http.StatusInternalServerError)
			return
		}
		resp, err := s.buildClaimResponse(r.Context(), entry, tokenStr)
		if err != nil {
			s.answerFailedClaimOfRegistration(w, entry, err)
			return
		}
		w.WriteHeader(http.StatusOK)
		// #nosec G117 -- this authenticated, tenant-bound, atomically one-time claim
		// response carries the signed client certificate; no private key is ever
		// generated or held by the controller for this credential (Issue #3780).
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			s.logger.Error("Failed to encode registration status response", "error", logging.SanitizeLogValue(err.Error()))
		}

	case business.PendingRegistrationStatusClaimed:
		w.WriteHeader(http.StatusGone)

	case business.PendingRegistrationStatusDenied:
		// #nosec G117 -- this status-only instance carries no cert fields.
		_ = json.NewEncoder(w).Encode(RegistrationStatusResponse{Status: "denied"})

	case business.PendingRegistrationStatusExpired:
		// #nosec G117 -- this status-only instance carries no cert fields.
		_ = json.NewEncoder(w).Encode(RegistrationStatusResponse{Status: "expired"})

	default:
		// #nosec G117 -- this status-only instance carries no cert fields.
		_ = json.NewEncoder(w).Encode(RegistrationStatusResponse{Status: entry.Status})
	}
}

// errClaimDeviceIDConflict is returned by buildClaimResponse when the claimed
// pending entry asserts a device_id already held by a different steward in the
// same tenant. Surfaced as HTTP 409 by handleRegistrationStatus.
var errClaimDeviceIDConflict = errors.New("device_id already registered in this tenant")

// errClaimStewardIDConflict is returned by buildClaimResponse when the pending
// entry's StewardID is already held by a different device — a steward ID
// collision. Surfaced as HTTP 409 by handleRegistrationStatus.
var errClaimStewardIDConflict = errors.New("steward ID already claimed by a different device")

// generateStewardID returns a collision-resistant steward identifier.
// The ID embeds the given timestamp for readability and 8 cryptographically random
// bytes (64 bits of entropy) so that concurrent registrations on any platform —
// including Windows, where the wall clock has substantially coarser granularity than
// Linux — cannot share an ID regardless of timer resolution.
func generateStewardID(now time.Time) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate steward ID: %w", err)
	}
	return fmt.Sprintf("steward-%d-%s", now.UnixNano(), hex.EncodeToString(b)), nil
}

// buildClaimResponse generates the cert and builds the RegistrationStatusResponse.
// Mirrors the approved path in handleRegister (lines ~286–365).
func (s *Server) buildClaimResponse(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr string) (*RegistrationStatusResponse, error) {
	if s.certManager == nil {
		return nil, fmt.Errorf("certificate manager not initialized")
	}

	existed, err := s.recordClaimedSteward(ctx, entry, tokenStr)
	if err != nil {
		return nil, err
	}

	// Re-fetch the token to obtain Group and ControllerURL.
	tok, err := s.registrationTokenStore.GetToken(ctx, tokenStr)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve token for claim: %w", err)
	}

	validityDays := s.clientCertValidityDays()

	// Sign the exact CSR the steward submitted with the original registration POST
	// (Issue #3780) — the controller never generates or sees a private key for
	// this credential.
	csr, err := parseAndVerifyCSR(entry.CSRPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse claimed certificate signing request: %w", err)
	}

	if err := s.checkClaimAllowed(ctx, entry, tokenStr, existed); err != nil {
		return nil, err
	}

	clientCert, err := s.certManager.SignClientCertificateRequest(csr.PublicKey, &cert.ClientCertConfig{
		CommonName:   entry.StewardID,
		Organization: "CFGMS Stewards",
		ClientID:     entry.StewardID,
		ValidityDays: validityDays,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to generate client certificate: %w", err)
	}

	// The credential now exists: record its serial before any fallible step so a
	// later failure cannot leave an issued certificate without an audit record.
	// emitRegistrationAudit calls logging.RedactedID internally; raw token is not stored.
	s.emitRegistrationAudit(ctx, tokenStr, entry.TenantID, entry.StewardID,
		business.AuditEventAuthentication, "registration_claimed",
		business.AuditResultSuccess, business.AuditSeverityHigh,
		map[string]interface{}{
			"steward_id":  entry.StewardID,
			"tenant_id":   entry.TenantID,
			"cert_serial": clientCert.SerialNumber,
		})
	if err := s.recordIssuedStewardCertificate(ctx, stewardCertificateOf(clientCert)); err != nil {
		return nil, err
	}

	caCert, err := s.certManager.GetCACertificate()
	if err != nil || len(caCert) == 0 {
		return nil, fmt.Errorf("CA certificate unavailable: %w", err)
	}

	var serverCert []byte
	if s.signerCertSerial != "" {
		certPEM, _, err := s.certManager.ExportCertificate(s.signerCertSerial, false, false)
		if err == nil && len(certPEM) > 0 {
			serverCert = certPEM
		}
	}

	transportAddr, err := s.getTransportAddress()
	if err != nil {
		return nil, fmt.Errorf("transport address unavailable: %w", err)
	}

	resp := &RegistrationStatusResponse{
		Status:           business.PendingRegistrationStatusClaimed,
		StewardID:        entry.StewardID,
		TenantID:         entry.TenantID,
		Group:            tok.Group,
		ControllerURL:    tok.ControllerURL,
		TransportAddress: transportAddr,
		ClientCert:       string(clientCert.CertificatePEM),
		CACert:           string(caCert),
		IssuerChain:      string(clientCert.IssuerChainPEM),
		ServerCert:       string(serverCert),
	}

	// Always provide the dedicated signing certificate (separated architecture is mandatory)
	if s.certManager != nil {
		if signingCertPEM, sigErr := s.certManager.GetSigningCertificate(); sigErr == nil && len(signingCertPEM) > 0 {
			resp.SigningCert = string(signingCertPEM)
			resp.ServerCert = string(signingCertPEM)
		}
	}

	if err := s.checkSignedClaim(ctx, entry, tokenStr, clientCert.SerialNumber); err != nil {
		return nil, err
	}

	// Promote steward to registered in the fleet registry and persist the status
	// to durable DNA storage so LoadFromStorage warm-loads it after a restart
	// (Issue #3403).
	if err := s.controllerService.UpdateStewardStatusDurable(entry.StewardID, entry.TenantID, "registered"); err != nil {
		s.logger.Warn("Failed to update steward status to registered after claim",
			"steward_id", logging.SanitizeLogValue(entry.StewardID), "error", logging.SanitizeLogValue(err.Error()))
	}

	s.logger.Info("Generated client certificate for claimed registration",
		"pending_id", logging.SanitizeLogValue(entry.PendingID),
		"steward_id", logging.SanitizeLogValue(entry.StewardID),
		"validity_days", validityDays)

	return resp, nil
}

// recordClaimedSteward checks that no other steward of the tenant holds the claimed
// device and writes the steward's durable record. It reports whether the record already
// existed before this claim.
func (s *Server) recordClaimedSteward(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr string) (existed bool, err error) {
	if s.stewardStore == nil {
		return false, nil
	}
	// Tenant-scoped duplicate-device_id guard for the quarantine→approve→claim
	// route (ADR-010 §1). handleRegister gates its direct-approval write with the
	// same lookup, but that check cannot cover this route: no StewardRecord exists
	// at register time, so two enrollments asserting one device_id both pass it and
	// both reach a write here. Their pending IDs differ — pendingRegistrationID
	// hashes the token together with the device identity — and neither the
	// non-unique device_id index nor RegisterSteward (which reports only a primary
	// key collision) rejects the second record. Two records sharing a device_id
	// within one tenant break the revocation gate in handlers_registration_refresh.go:
	// a record still in "registered" state alongside a revoked sibling lets the
	// revoked holder pass that gate. entry.TenantID is authenticated here (derived
	// from the registration token), so the lookup is tenant-scoped — it can never
	// match a different tenant's collision, only this one's. Run the check before
	// the certificate is minted so a colliding claim gets no credential either.
	if s.deviceHeldByAnotherSteward(ctx, entry) {
		return false, s.refuseClaimedDevice(ctx, entry, tokenStr, "Duplicate DeviceID at registration claim within tenant")
	}

	// Durably record the steward in the fleet store at enrollment — before any
	// gRPC check-in (Issue #3403). A steward in this state is fully described
	// (identity, tenant, enrollment timestamp) and distinguishable from a steward
	// that has connected (status: "active") or gone silent (status: "lost").
	//
	// This write is deliberately ordered BEFORE the certificate is minted. The
	// lookup above is check-then-act and two concurrent claims asserting one
	// device_id can both pass it; only the unique index on (tenant_id, device_id)
	// decides a winner. Writing first means the loser is rejected while it still
	// has no credential — minting first would hand out a certificate and then
	// discard it, leaving an issued cert with no steward record behind it.
	//
	// ErrStewardAlreadyExists is benign: the same steward was written twice by a
	// concurrent poll of one pending entry. ErrStewardDeviceIDConflict is not — it
	// is a different steward holding this device_id, and it fails the claim.
	storeErr := s.stewardStore.RegisterSteward(ctx, &business.StewardRecord{
		ID:                 entry.StewardID,
		TenantID:           entry.TenantID,
		Hostname:           entry.Hostname,
		Platform:           entry.Platform,
		Status:             business.StewardStatusRegistered,
		RegisteredAt:       entry.RegisteredAt,
		LastSeen:           time.Now().UTC(),
		DeviceID:           entry.DeviceID,
		IdentityKeyPub:     entry.IdentityKeyPub,
		KeyProtectionLevel: entry.KeyProtectionLevel,
		KeyAlgorithm:       entry.KeyAlgorithm,
	})
	switch {
	case errors.Is(storeErr, business.ErrStewardDeviceIDConflict):
		return false, s.refuseClaimedDevice(ctx, entry, tokenStr, "Duplicate DeviceID rejected by unique index at registration claim")
	case errors.Is(storeErr, business.ErrStewardAlreadyExists):
		return true, s.checkClaimedStewardID(ctx, entry, tokenStr)
	case storeErr != nil:
		s.logger.Error("Failed to persist steward record to fleet store at enrollment",
			"steward_id", logging.SanitizeLogValue(entry.StewardID),
			"error", logging.SanitizeLogValue(storeErr.Error()))
	}
	return false, nil
}

// deviceHeldByAnotherSteward reports whether a live steward of the entry's tenant other
// than the entry's own holds the claimed device.
func (s *Server) deviceHeldByAnotherSteward(ctx context.Context, entry *business.PendingRegistrationEntry) bool {
	if entry.DeviceID == "" {
		return false
	}
	existing, err := s.stewardStore.GetStewardByDeviceIDForTenant(ctx, entry.DeviceID, entry.TenantID)
	// A deregistered match no longer holds the device (Issue #4534): device
	// lookups return a live record ahead of deregistered ones, so a
	// deregistered result means no live steward holds this device_id.
	return err == nil && existing != nil && existing.ID != entry.StewardID &&
		existing.Status != business.StewardStatusDeregistered
}

// refuseClaimedDevice logs message and audits a claim whose device another steward of the
// tenant holds, and returns errClaimDeviceIDConflict.
func (s *Server) refuseClaimedDevice(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr, message string) error {
	s.logger.Warn(message,
		"pending_id", logging.SanitizeLogValue(entry.PendingID),
		"steward_id", logging.SanitizeLogValue(entry.StewardID),
		"device_id", logging.SanitizeLogValue(entry.DeviceID),
		"tenant_id", logging.SanitizeLogValue(entry.TenantID))
	s.auditRefusedClaim(ctx, entry, tokenStr, "duplicate device_id in tenant", "")
	return errClaimDeviceIDConflict
}

// checkClaimedStewardID decides on a claim whose steward ID already has a record.
//
// A concurrent claim poll or retry wrote this record first. This is benign
// when the same device re-claims its own approved entry. However, if two
// registrations were assigned the same StewardID (steward ID collision) the
// existing record belongs to a different device — refuse the claim so no
// second certificate is issued. Key on DeviceID: the same steward re-claiming
// has the same DeviceID; a colliding registration has a different one.
func (s *Server) checkClaimedStewardID(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr string) error {
	if entry.DeviceID == "" {
		return nil
	}
	existing, err := s.stewardStore.GetSteward(ctx, entry.StewardID)
	if err != nil || existing == nil || existing.DeviceID == entry.DeviceID {
		return nil
	}
	s.logger.Warn("Steward ID collision: existing record holds a different device",
		"steward_id", logging.SanitizeLogValue(entry.StewardID),
		"pending_device_id", logging.SanitizeLogValue(entry.DeviceID))
	s.auditRefusedClaim(ctx, entry, tokenStr, "steward ID collision", "")
	return errClaimStewardIDConflict
}

// checkClaimAllowed reads the record of the claimed steward directly before its
// certificate is signed. When the status check refuses, the refusal is audited and the
// error is a *stewardStatusError. A record that cannot be read is an error too, whether or
// not one is known to exist. A steward that has no record passes, for example when the
// write at this claim failed.
func (s *Server) checkClaimAllowed(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr string, existed bool) error {
	if s.stewardStore == nil {
		return nil
	}
	err := s.checkStoredStatus(ctx, entry.StewardID)
	s.recordClaimStatusRefusal(ctx, entry, tokenStr, err)
	if !existed && errors.Is(err, business.ErrStewardNotFound) {
		return nil
	}
	return err
}

// checkSignedClaim repeats the status check after the certificate with the given serial
// was signed. Its error is a *stewardStatusError. A failed lookup is let through here,
// because checkClaimAllowed has just read the record.
func (s *Server) checkSignedClaim(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr, serial string) error {
	if s.stewardStore == nil {
		return nil
	}
	err := withSignedSerial(s.checkStoredStatus(ctx, entry.StewardID), serial)
	if s.recordClaimStatusRefusal(ctx, entry, tokenStr, err) {
		return err
	}
	return nil
}

// recordClaimStatusRefusal logs and audits err when it is a *stewardStatusError, and
// reports whether it is one.
func (s *Server) recordClaimStatusRefusal(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr string, err error) bool {
	var statusErr *stewardStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	s.logger.Warn("Registration claim refused by the steward status",
		"pending_id", logging.SanitizeLogValue(entry.PendingID),
		"steward_id", logging.SanitizeLogValue(entry.StewardID),
		"status", logging.SanitizeLogValue(string(statusErr.record.Status)))
	s.auditRefusedClaim(ctx, entry, tokenStr, string(statusErr.record.Status), statusErr.signedSerial)
	return true
}

// auditRefusedClaim records a refused claim of a registration entry with its reason and
// the serial of the certificate, when one was signed.
func (s *Server) auditRefusedClaim(ctx context.Context, entry *business.PendingRegistrationEntry, tokenStr, reason, signedSerial string) {
	details := map[string]interface{}{"rejection_reason": reason}
	if signedSerial != "" {
		details["withheld_cert_serial"] = signedSerial
	}
	// emitRegistrationAudit calls logging.RedactedID internally; raw token is not stored
	s.emitRegistrationAudit(ctx, tokenStr, entry.TenantID, entry.StewardID,
		business.AuditEventSecurityEvent, "registration_rejected",
		business.AuditResultDenied, business.AuditSeverityCritical, details)
}

// answerFailedClaimOfRegistration writes the response for an approved entry that gave no
// certificate. The entry stays "claimed": the enrollment is burned rather than left
// retryable.
func (s *Server) answerFailedClaimOfRegistration(w http.ResponseWriter, entry *business.PendingRegistrationEntry, err error) {
	var statusErr *stewardStatusError
	switch {
	case errors.Is(err, errClaimDeviceIDConflict) || errors.Is(err, errClaimStewardIDConflict):
		http.Error(w, "device_id already registered in this tenant", http.StatusConflict)
	case errors.As(err, &statusErr):
		http.Error(w, "the steward of this registration is "+string(statusErr.record.Status), http.StatusConflict)
	default:
		s.logger.Error("Failed to generate cert for claimed registration",
			"pending_id", logging.SanitizeLogValue(entry.PendingID), "steward_id", logging.SanitizeLogValue(entry.StewardID), "error", logging.SanitizeLogValue(err.Error()))
		// The steward must re-register if the certificate was not received.
		http.Error(w, "Failed to generate client certificate", http.StatusInternalServerError)
	}
}

// tenantListFilterForScope resolves the tenant filter to pass to a per-tenant
// ListPending call from the caller's ctxkeys.TenantScope (Issue #4336): a
// root-scoped caller sees every tenant (the store's existing "" == no filter
// convention, matching handleApproveByCIDR/handleApproveByCIDRPreview's
// pre-existing behavior), a tenant-scoped caller is pinned to its own subtree, and
// an unset scope is refused outright (ok=false) rather than falling through to the
// root-scoped "" filter — the exact "empty tenant means root" ambiguity this story
// exists to close.
func (s *Server) tenantListFilterForScope(r *http.Request) (tenantFilter string, ok bool) {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	switch {
	case scope.IsRoot(): //architecture:allow-root-scope -- bulk approval selection; each entry passes tenantAccessFilter
		return "", true
	case scope.IsTenant() && scope.Path() != "":
		return scope.Path(), true
	default:
		return "", false
	}
}

// approveAllResponse is the JSON body returned by approve-all and approve-by-cidr.
type approveAllResponse struct {
	Approved int `json:"approved"`
}

// approveByCIDRRequest is the request body for POST /api/v1/registration/approve-by-cidr.
type approveByCIDRRequest struct {
	CIDR string `json:"cidr"`
}

// handleApproveAllRegistrations handles POST /api/v1/registration/approve-all.
// Approves every entry currently in "pending" status and returns the count.
// Idempotent: entries already approved/claimed/denied are skipped without error.
// Tenant-scoped callers approve only within their own tenant subtree.
func (s *Server) handleApproveAllRegistrations(w http.ResponseWriter, r *http.Request) {
	if s.pendingStore == nil {
		http.Error(w, "registration store unavailable", http.StatusServiceUnavailable)
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	callerTenant := s.callerTenantID(r)
	entries, err := s.listPendingInScope(r.Context(), callerTenant)
	if err != nil {
		s.logger.Error("Failed to list pending registrations for approve-all", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to list pending registrations", http.StatusInternalServerError)
		return
	}

	// Bulk: entries the caller may not act on — for a root caller subject to the
	// ADR-025 boundary, a tenant below root it holds no crossing for — are skipped
	// (Issue #4665).
	mayApprove := s.tenantAccessFilter(r, "POST /api/v1/registration/approve-all")
	approved := s.approveBulk(r.Context(), entries, mayApprove, nil)

	s.logger.Info("Bulk approve-all completed", "approved", approved)
	s.emitRegistrationManagementAudit(r, principal.ID, "registration.approve_all",
		map[string]interface{}{"approved_count": approved})
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(approveAllResponse{Approved: approved}); err != nil {
		s.logger.Error("Failed to encode approve-all response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// handleApproveByCIDR handles POST /api/v1/registration/approve-by-cidr.
// Filters pending entries by source IP containment in the given CIDR (evaluated in Go,
// not delegated to storage) and approves matching entries. Returns the count approved.
// Tenant-scoped callers approve only within their own tenant subtree.
func (s *Server) handleApproveByCIDR(w http.ResponseWriter, r *http.Request) {
	if s.pendingStore == nil {
		http.Error(w, "registration store unavailable", http.StatusServiceUnavailable)
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	var req approveByCIDRRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CIDR == "" {
		http.Error(w, "cidr is required", http.StatusBadRequest)
		return
	}

	_, ipNet, err := net.ParseCIDR(req.CIDR)
	if err != nil {
		http.Error(w, "invalid CIDR", http.StatusBadRequest)
		return
	}

	callerTenant, ok := s.tenantListFilterForScope(r)
	if !ok {
		http.Error(w, "forbidden: tenant scope required", http.StatusForbidden)
		return
	}
	entries, err := s.listPendingInScope(r.Context(), callerTenant)
	if err != nil {
		s.logger.Error("Failed to list pending registrations for approve-by-cidr", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to list pending registrations", http.StatusInternalServerError)
		return
	}

	// Bulk: entries the caller may not act on are skipped (Issue #4665).
	mayApprove := s.tenantAccessFilter(r, "POST /api/v1/registration/approve-by-cidr")
	approved := s.approveBulk(r.Context(), entries, mayApprove, ipNet)

	s.logger.Info("CIDR bulk approve completed",
		"cidr", logging.SanitizeLogValue(req.CIDR), "approved", approved)
	s.emitRegistrationManagementAudit(r, principal.ID, "registration.approve_by_cidr",
		map[string]interface{}{"cidr": req.CIDR, "approved_count": approved})
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(approveAllResponse{Approved: approved}); err != nil {
		s.logger.Error("Failed to encode approve-by-cidr response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// approveBulk approves each entry a bulk verb may approve (see bulkApprovable) and, when
// ipNet is set, whose source IP lies inside it. An entry that fails to update is logged
// and skipped. It returns the number approved.
func (s *Server) approveBulk(ctx context.Context, entries []*business.PendingRegistrationEntry, mayApprove func(string) bool, ipNet *net.IPNet) int {
	approved := 0
	for _, e := range entries {
		if !s.bulkApprovable(ctx, e, mayApprove) || (ipNet != nil && !entryInCIDR(e, ipNet)) {
			continue
		}
		if err := s.pendingStore.UpdateStatus(ctx, e.PendingID, business.PendingRegistrationStatusApproved); err != nil {
			s.logger.Error("Failed to approve pending registration in bulk",
				"pending_id", logging.SanitizeLogValue(e.PendingID), "error", logging.SanitizeLogValue(err.Error()))
			continue
		}
		approved++
	}
	return approved
}

// bulkApprovable reports whether a bulk approval may approve e: it is pending,
// in a tenant the caller may act on, not a locked admission (which only link or ban
// resolves), and passes the status check.
func (s *Server) bulkApprovable(ctx context.Context, e *business.PendingRegistrationEntry, mayApprove func(string) bool) bool {
	return e.Status == business.PendingRegistrationStatusPending && mayApprove(e.TenantID) &&
		!s.isLockedAdmission(ctx, e) && !s.refusedByStatus(ctx, e)
}

// entryInCIDR reports whether e's source IP parses and falls inside ipNet.
func entryInCIDR(e *business.PendingRegistrationEntry, ipNet *net.IPNet) bool {
	ip := net.ParseIP(e.SourceIP)
	return ip != nil && ipNet.Contains(ip)
}

// approveByCIDRPreviewResponse is returned by GET /api/v1/registration/approve-by-cidr/preview.
type approveByCIDRPreviewResponse struct {
	Count      int      `json:"count"`
	PendingIDs []string `json:"pending_ids"`
	SourceIPs  []string `json:"source_ips"`
}

// handleApproveByCIDRPreview handles GET /api/v1/registration/approve-by-cidr/preview.
// Returns a dry-run preview of pending entries whose source IP falls in the given CIDR,
// without mutating any state. Requires the ?cidr= query parameter.
// Scoped callers see only their own tenant subtree.
// The caller must show this preview to the operator before the mutating POST is allowed.
func (s *Server) handleApproveByCIDRPreview(w http.ResponseWriter, r *http.Request) {
	if s.pendingStore == nil {
		http.Error(w, "registration store unavailable", http.StatusServiceUnavailable)
		return
	}

	cidr := r.URL.Query().Get("cidr")
	if cidr == "" {
		http.Error(w, "cidr query parameter is required", http.StatusBadRequest)
		return
	}

	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		http.Error(w, "invalid CIDR", http.StatusBadRequest)
		return
	}

	callerTenant, ok := s.tenantListFilterForScope(r)
	if !ok {
		http.Error(w, "forbidden: tenant scope required", http.StatusForbidden)
		return
	}
	entries, err := s.listPendingInScope(r.Context(), callerTenant)
	if err != nil {
		s.logger.Error("Failed to list pending registrations for approve-by-cidr preview", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Failed to list pending registrations", http.StatusInternalServerError)
		return
	}

	// The preview shows exactly what approve-by-cidr would approve, so it applies
	// the same per-entry decision (Issue #4665).
	mayApprove := s.tenantAccessFilter(r, "POST /api/v1/registration/approve-by-cidr")
	pendingIDs := make([]string, 0)
	sourceIPs := make([]string, 0)
	for _, e := range entries {
		if !s.bulkApprovable(r.Context(), e, mayApprove) || !entryInCIDR(e, ipNet) {
			continue
		}
		pendingIDs = append(pendingIDs, e.PendingID)
		sourceIPs = append(sourceIPs, e.SourceIP)
	}

	s.logger.Info("CIDR bulk approve preview",
		"cidr", logging.SanitizeLogValue(cidr), "matched", len(pendingIDs))
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(approveByCIDRPreviewResponse{
		Count:      len(pendingIDs),
		PendingIDs: pendingIDs,
		SourceIPs:  sourceIPs,
	}); err != nil {
		s.logger.Error("Failed to encode approve-by-cidr preview response", "error", err)
	}
}

// isValidDeviceID returns true if id is exactly 64 lowercase hex characters.
// The DeviceID is the SHA-256 fingerprint of the steward's Ed25519 identity key (ADR-010 §1).
func isValidDeviceID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// registerAdmission carries the validated state of one registration request
// between the stages of handleRegister.
type registerAdmission struct {
	req       RegistrationRequest
	token     *registration.Token
	stewardID string
	keyAlg    KeyAlgorithm
	keyBytes  []byte
	claimID   string
	csr       *x509.CertificateRequest
	attrs     map[string]string
}

// decodeRegisterRequest parses the request body and sanitises the hostname.
// It writes the error response and returns false on failure.
func (s *Server) decodeRegisterRequest(w http.ResponseWriter, r *http.Request) (RegistrationRequest, bool) {
	var req RegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.logger.Warn("Failed to parse registration request", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return req, false
	}

	// The hostname is a steward-supplied, unauthenticated hint (Issue #4598):
	// sanitise once here so the DNA attributes and the pending entry both carry
	// the cleaned value.
	req.Hostname = sanitizeHostnameHint(req.Hostname)
	return req, true
}

// resolveRegisterToken checks the token format and store, then reads the token
// metadata (tenant, group, controller URL) and confirms it is usable.
func (s *Server) resolveRegisterToken(w http.ResponseWriter, r *http.Request, req RegistrationRequest) (*registration.Token, bool) {
	if req.Token == "" {
		http.Error(w, "Registration token is required", http.StatusBadRequest)
		return nil, false
	}

	s.logger.Info("Processing steward registration request", "token_prefix", logging.RedactedID(req.Token))

	if s.registrationTokenStore == nil {
		s.logger.Error("Registration token store not available")
		http.Error(w, "Registration service unavailable", http.StatusInternalServerError)
		return nil, false
	}

	token, err := s.registrationTokenStore.GetToken(r.Context(), req.Token)
	if err != nil {
		s.logger.Warn("Invalid registration token", "error", logging.SanitizeLogValue(err.Error()))
		// emitRegistrationAudit calls logging.RedactedID internally; raw token is not stored
		s.emitRegistrationAudit(r.Context(), req.Token, "unknown", "unknown",
			business.AuditEventSecurityEvent, "registration_rejected",
			business.AuditResultFailure, business.AuditSeverityCritical, nil)
		http.Error(w, "Invalid or expired registration token", http.StatusUnauthorized)
		return nil, false
	}

	if !s.registrationTokenUsable(w, r, req, token) {
		return nil, false
	}
	return token, true
}

// validateRegisterIdentity validates the device identity fields (Issue #2095,
// ADR-010 §1) and fills the key algorithm, key bytes and claim ID of adm.
func validateRegisterIdentity(w http.ResponseWriter, adm *registerAdmission) bool {
	req := adm.req
	if !isValidDeviceID(req.DeviceID) {
		http.Error(w, "device_id is required and must be a 64-character lowercase hex string", http.StatusBadRequest)
		return false
	}
	keyAlg, algOK := normalizeKeyAlgorithm(req.KeyAlgorithm)
	if !algOK {
		http.Error(w, "key_algorithm must be \"ed25519\" or \"ecdsa-p256\"", http.StatusBadRequest)
		return false
	}
	identityKeyBytes, keyErr := base64.StdEncoding.DecodeString(req.IdentityKeyPub)
	if keyErr != nil {
		http.Error(w, "identity_key_pub is required and must be base64-encoded", http.StatusBadRequest)
		return false
	}
	if _, parseErr := parseDevicePublicKey(keyAlg, identityKeyBytes); parseErr != nil {
		http.Error(w, "identity_key_pub is not a valid public key for key_algorithm "+string(keyAlg)+
			" (ed25519: raw 32-byte key; ecdsa-p256: PKIX DER on P-256)", http.StatusBadRequest)
		return false
	}
	// The DeviceID is SHA-256 of the key bytes for both algorithms (ADR-010 §1,
	// ADR-011 Amendment 3).
	if req.DeviceID != deviceIDForKey(identityKeyBytes) {
		http.Error(w, "device_id must be the lowercase hex SHA-256 of the identity_key_pub bytes", http.StatusBadRequest)
		return false
	}
	adm.keyAlg = keyAlg
	adm.keyBytes = identityKeyBytes
	adm.claimID = registrationClaimID(req.DeviceID, identityKeyBytes)
	return true
}

// validateRegisterCSR validates the CSR (Issue #3780): the steward generates its
// mTLS keypair locally and submits only the public half. Rejected before any
// store write, mirroring the credential-request lodge endpoint's same two checks
// (handlers_credential_requests.go handleLodgeCredentialRequest).
func (s *Server) validateRegisterCSR(w http.ResponseWriter, adm *registerAdmission) bool {
	if adm.req.CSRPEM == "" {
		http.Error(w, "csr_pem is required", http.StatusBadRequest)
		return false
	}
	if containsPrivateKeyMaterial(adm.req.CSRPEM) {
		http.Error(w, "private key material is not accepted", http.StatusBadRequest)
		return false
	}
	csr, csrErr := parseAndVerifyCSR(adm.req.CSRPEM)
	if csrErr != nil {
		s.logger.Warn("Rejected invalid certificate signing request at registration",
			"error", logging.SanitizeLogValue(csrErr.Error()))
		http.Error(w, "invalid certificate signing request", http.StatusBadRequest)
		return false
	}
	adm.csr = csr
	return true
}

// rejectDuplicateDeviceID rejects a duplicate DeviceID within the same tenant.
// Cross-tenant collision is allowed — each tenant namespace is independent
// (matching the tenant-isolation pattern at line ~221). token.TenantID is
// authenticated (derived from the registration token), so the lookup is
// tenant-scoped and cannot match a different tenant's collision. It writes the
// 409 response and returns true when the registration is a duplicate.
func (s *Server) rejectDuplicateDeviceID(w http.ResponseWriter, r *http.Request, adm *registerAdmission) bool {
	if s.stewardStore == nil {
		return false
	}
	req, token, keyAlg := adm.req, adm.token, adm.keyAlg
	existing, lookupErr := s.stewardStore.GetStewardByDeviceIDForTenant(r.Context(), req.DeviceID, token.TenantID)
	if lookupErr != nil || existing == nil ||
		existing.Status == business.StewardStatusDeregistered { // Issue #4534: decommissioned devices may re-enroll
		return false
	}
	if storedAlg, ok := normalizeKeyAlgorithm(existing.KeyAlgorithm); !ok || storedAlg != keyAlg {
		s.emitRefreshAudit(r.Context(), req.DeviceID, token.TenantID,
			business.AuditEventSecurityEvent, "registration_rejected",
			business.AuditResultDenied, business.AuditSeverityCritical,
			map[string]interface{}{
				"reason":                "key_algorithm_change",
				"stored_key_algorithm":  string(storedAlg),
				"request_key_algorithm": string(keyAlg),
			})
	}
	s.logger.Warn("Duplicate DeviceID registration attempt within tenant",
		"device_id", logging.SanitizeLogValue(req.DeviceID),
		"tenant_id", logging.SanitizeLogValue(token.TenantID))
	http.Error(w, "device_id already registered in this tenant", http.StatusConflict)
	return true
}

// admitRegistration runs the registration approval hook (Issue #422). Hook
// failures must not grant unrestricted access. Quarantine keeps certificate
// issuance behind an explicit operator decision while preserving a recoverable
// path for a legitimate steward when the admission service is unavailable.
// It returns true when the request was answered (rejected or quarantined) and
// false when it was approved and issuance should continue.
func (s *Server) admitRegistration(w http.ResponseWriter, r *http.Request, adm *registerAdmission) bool {
	token := adm.token
	input := RegistrationInput{
		Token:    token,
		SourceIP: extractSourceIP(r, s.trustedProxies),
	}
	decision, reason, hookErr := s.approvalHook.Evaluate(r.Context(), input)
	if hookErr != nil {
		s.logger.Warn("Registration approval hook error, quarantining",
			"error", logging.SanitizeLogValue(hookErr.Error()),
			"tenant_id", logging.SanitizeLogValue(token.TenantID))
		decision = DecisionQuarantine
		reason = "admission service unavailable"
	}
	switch decision {
	case DecisionReject:
		// The reason originates in an approval workflow, which reaches
		// modules and external APIs, so it is untrusted text of the
		// controller's own making. It belongs in the durable audit record —
		// access-controlled and attributable — not in the application log,
		// which is the broader-exposure surface. The log records only that a
		// bounded reason exists, so an operator knows where to look.
		s.logger.Warn("Registration rejected by approval workflow",
			"tenant_id", logging.SanitizeLogValue(token.TenantID),
			"has_reason", reason != "")
		// emitRegistrationAudit calls logging.RedactedID internally; raw token is not stored
		s.emitRegistrationAudit(r.Context(), adm.req.Token, token.TenantID, adm.stewardID,
			business.AuditEventSecurityEvent, "registration_rejected",
			business.AuditResultDenied, business.AuditSeverityCritical,
			map[string]interface{}{"rejection_reason": reason})
		http.Error(w, "Registration rejected", http.StatusForbidden)
		return true
	case DecisionQuarantine:
		s.quarantineRegistration(w, r, adm, reason)
		return true
	}
	return false
}

// quarantineRegistration answers a quarantine decision with 202 and no cert —
// cert issuance is gated on approval (Issue #1693). The pending entry is stored
// durably instead of in an in-memory sync.Map (Issue #1696).
func (s *Server) quarantineRegistration(w http.ResponseWriter, r *http.Request, adm *registerAdmission, reason string) {
	req, token, stewardID, claimID := adm.req, adm.token, adm.stewardID, adm.claimID
	if s.pendingStore == nil {
		s.logger.Error("Cannot quarantine registration without durable pending store",
			"tenant_id", logging.SanitizeLogValue(token.TenantID))
		http.Error(w, "Registration admission service unavailable", http.StatusServiceUnavailable)
		return
	}

	quarantineTransportAddr, taErr := s.getTransportAddress()
	if taErr != nil {
		s.logger.Error("Transport address not configured; steward cannot reconnect after approval",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", taErr)
		http.Error(w, "Server misconfiguration: transport address not configured", http.StatusInternalServerError)
		return
	}

	created, claimErr := s.registrationTokenStore.ClaimToken(r.Context(), req.Token, claimID)
	if claimErr != nil {
		s.logger.Error("Failed to atomically claim registration token", "error", logging.SanitizeLogValue(claimErr.Error()))
		http.Error(w, "Registration service unavailable", http.StatusServiceUnavailable)
		return
	}

	// The pending ID is derived from the token and the device identity
	// rather than from the clock, so a retrying device can be handed back
	// its own entry. A perennial token quarantines many devices at once,
	// so a by-token lookup here could return a different device's entry.
	pendingID := pendingRegistrationID(req.Token, claimID)
	if !created {
		s.answerLostQuarantineClaim(w, r, adm, pendingID)
		return
	}

	pendingEntry := s.newQuarantinePendingEntry(r, adm, pendingID)
	if !s.persistPendingRegistration(w, r, adm, pendingEntry) {
		return
	}

	s.logger.Info("Registration quarantined by approval workflow",
		"tenant_id", logging.SanitizeLogValue(token.TenantID),
		"pending_id", logging.SanitizeLogValue(pendingID))
	if err := s.controllerService.RegisterStewardWithAttributes(stewardID, token.TenantID, quarantineTransportAddr, "quarantined", adm.attrs); err != nil {
		s.logger.Error("Failed to register quarantined steward in controller service",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
	}

	s.emitQuarantineAudits(r.Context(), req, pendingEntry, reason)
	s.writePendingRegistrationResponse(w, pendingEntry, token.Group)
}

// answerLostQuarantineClaim answers a retry whose token claim already exists: it
// hands back the device's own live pending entry, else reports the conflict.
func (s *Server) answerLostQuarantineClaim(w http.ResponseWriter, r *http.Request, adm *registerAdmission, pendingID string) {
	existing, existingErr := s.pendingStore.GetPendingByID(r.Context(), pendingID)
	if existingErr == nil && existing != nil &&
		(existing.Status == business.PendingRegistrationStatusPending ||
			existing.Status == business.PendingRegistrationStatusApproved) {
		s.writePendingRegistrationResponse(w, existing, adm.token.Group)
		return
	}
	http.Error(w, "Registration token claim is already in progress or completed", http.StatusConflict)
}

// clientCertValidityDays returns the configured client certificate validity,
// defaulting to 365 days.
func (s *Server) clientCertValidityDays() int {
	if s.cfg.Certificate != nil && s.cfg.Certificate.ClientCertValidityDays > 0 {
		return s.cfg.Certificate.ClientCertValidityDays
	}
	return 365
}

// newQuarantinePendingEntry builds the durable pending entry for a quarantined
// registration.
func (s *Server) newQuarantinePendingEntry(r *http.Request, adm *registerAdmission, pendingID string) *business.PendingRegistrationEntry {
	req, token := adm.req, adm.token
	return &business.PendingRegistrationEntry{
		PendingID:          pendingID,
		StewardID:          adm.stewardID,
		TenantID:           token.TenantID,
		TokenStr:           req.Token,
		SourceIP:           extractSourceIP(r, s.trustedProxies),
		RegisteredAt:       time.Now().UTC(),
		ExpiresAt:          time.Now().UTC().Add(5 * 24 * time.Hour),
		Status:             business.PendingRegistrationStatusPending,
		DeviceID:           req.DeviceID,
		IdentityKeyPub:     adm.keyBytes,
		KeyProtectionLevel: req.KeyProtectionLevel,
		KeyAlgorithm:       req.KeyAlgorithm,
		CSRPEM:             req.CSRPEM,
		Hostname:           req.Hostname,
		Platform:           req.OS,
		KeyFingerprint:     csrKeyFingerprint(adm.csr),
		CloneOf:            s.validatedCloneOf(r.Context(), req.CloneOf, token.TenantID),
	}
}

// persistPendingRegistration stores the pending entry, releasing the token claim
// and writing the 503 response when the store fails.
func (s *Server) persistPendingRegistration(w http.ResponseWriter, r *http.Request, adm *registerAdmission, entry *business.PendingRegistrationEntry) bool {
	err := s.pendingStore.AddPending(r.Context(), entry)
	if err == nil {
		return true
	}
	if releaseErr := s.registrationTokenStore.ReleaseTokenClaim(r.Context(), adm.req.Token, adm.claimID); releaseErr != nil {
		s.logger.Error("Failed to release registration token claim after pending-store failure",
			"pending_id", logging.SanitizeLogValue(entry.PendingID), "error", logging.SanitizeLogValue(releaseErr.Error()))
	}
	s.logger.Error("Failed to persist pending registration",
		"pending_id", logging.SanitizeLogValue(entry.PendingID), "steward_id", logging.SanitizeLogValue(adm.stewardID), "error", logging.SanitizeLogValue(err.Error()))
	http.Error(w, "Registration admission service unavailable", http.StatusServiceUnavailable)
	return false
}

// signRegisterCert signs the steward's CSR and records the certificate, releasing the
// token claim and writing the 500 response when either fails.
func (s *Server) signRegisterCert(w http.ResponseWriter, r *http.Request, adm *registerAdmission, validityDays int) (*cert.Certificate, bool) {
	stewardID := adm.stewardID
	clientCert, err := s.certManager.SignClientCertificateRequest(adm.csr.PublicKey, &cert.ClientCertConfig{
		CommonName:   stewardID,
		Organization: "CFGMS Stewards",
		ClientID:     stewardID,
		ValidityDays: validityDays,
	})
	if err == nil {
		err = s.recordIssuedStewardCertificate(r.Context(), stewardCertificateOf(clientCert))
	}
	if err == nil {
		return clientCert, true
	}
	if releaseErr := s.registrationTokenStore.ReleaseTokenClaim(r.Context(), adm.req.Token, adm.claimID); releaseErr != nil {
		s.logger.Error("Failed to release registration token claim after certificate failure",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(releaseErr.Error()))
	}
	s.logger.Error("Failed to generate client certificate", "error", logging.SanitizeLogValue(err.Error()), "steward_id", logging.SanitizeLogValue(stewardID))
	http.Error(w, "Failed to generate client certificate", http.StatusInternalServerError)
	return nil, false
}

// issueRegisterCredentials builds the approved response: connection details, the
// mTLS client certificate and the CA/signing material. Every fallible
// prerequisite is resolved before the token is claimed, so failures up to the
// claim are safe for the steward to retry. It returns the response, the issued
// certificate serial and false if an error response was written.
func (s *Server) issueRegisterCredentials(w http.ResponseWriter, r *http.Request, adm *registerAdmission, stewardID string) (resp RegistrationResponse, clientSerial string, ok bool) {
	req, token, claimID := adm.req, adm.token, adm.claimID

	approveTransportAddr, taErr := s.getTransportAddress()
	if taErr != nil {
		s.logger.Error("Transport address not configured; steward cannot connect after registration",
			"steward_id", stewardID, "error", taErr)
		http.Error(w, "Server misconfiguration: transport address not configured", http.StatusInternalServerError)
		return resp, "", false
	}
	resp = RegistrationResponse{
		StewardID:        stewardID,
		TenantID:         token.TenantID,
		Group:            token.Group,
		ControllerURL:    token.ControllerURL,
		TransportAddress: approveTransportAddr,
	}

	// Story #294 Phase 3: Generate client certificates for mTLS (REQUIRED)
	// Certificate generation is mandatory - mTLS required for production security
	if s.certManager == nil {
		s.logger.Error("Certificate manager not initialized", "steward_id", stewardID)
		http.Error(w, "Server misconfiguration: Certificate manager unavailable", http.StatusInternalServerError)
		return resp, "", false
	}

	validityDays := s.clientCertValidityDays()

	// Get CA certificate (required for certificate chain validation)
	caCert, err := s.certManager.GetCACertificate()
	if err != nil || len(caCert) == 0 {
		s.logger.Error("Failed to get CA certificate", "error", logging.SanitizeLogValue(err.Error()), "steward_id", stewardID)
		http.Error(w, "CA certificate unavailable", http.StatusInternalServerError)
		return resp, "", false
	}

	// Get server certificate (public key) for configuration signature verification
	serverCert := s.signerCertPEMFor(stewardID)

	// A broken-trust admission is checked against its per-token cap before it
	// consumes the token claim; the approval hook has already approved it.
	if req.CloneReason == cloneReasonBrokenTrust && !s.lockedAdmissionAllowed(w, r, req, token, stewardID) {
		return resp, "", false
	}
	if !s.claimRegisterToken(w, r, req.Token, claimID) {
		return resp, "", false
	}

	clientCert, ok := s.signRegisterCert(w, r, adm, validityDays)
	if !ok {
		return resp, "", false
	}

	// Return certificates in response (ALWAYS - required for mTLS). No private key
	// is ever generated by the controller for this credential (Issue #3780).
	resp.ClientCert = string(clientCert.CertificatePEM)
	resp.CACert = string(caCert)
	resp.IssuerChain = string(clientCert.IssuerChainPEM)
	resp.ServerCert = string(serverCert) // For config signature verification (backward compat)

	// Always provide the dedicated signing certificate (separated architecture is mandatory)
	s.attachSigningCert(&resp, stewardID)

	s.logger.Info("Generated client certificate for steward",
		"steward_id", stewardID,
		"validity_days", validityDays)
	return resp, clientCert.SerialNumber, true
}

// claimRegisterToken is the REST issuance boundary. For a given device identity
// exactly one caller can create the durable claim, even across controller
// processes, so a concurrent retry cannot obtain a second private
// key/certificate. The token itself stays valid for the rest of the fleet
// (Issue #1690). It writes the error response and returns false when the claim
// was not obtained.
func (s *Server) claimRegisterToken(w http.ResponseWriter, r *http.Request, tokenStr, claimID string) bool {
	created, claimErr := s.registrationTokenStore.ClaimToken(r.Context(), tokenStr, claimID)
	if claimErr != nil {
		s.logger.Error("Failed to atomically claim registration token", "error", logging.SanitizeLogValue(claimErr.Error()))
		http.Error(w, "Registration service unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !created {
		http.Error(w, "Registration token claim is already in progress or completed", http.StatusConflict)
		return false
	}
	return true
}

// recordRegisteredSteward registers the approved steward with the controller
// service and persists its device identity to the durable StewardStore so the S3b
// PoP verification gate (registration-refresh) has a stored public key to verify
// against (Issue #2095). Without that write, record.IdentityKeyPub is empty and
// refresh verification is impossible.
func (s *Server) recordRegisteredSteward(r *http.Request, adm *registerAdmission, transportAddr string, lockedAdmit bool) {
	req, token, stewardID := adm.req, adm.token, adm.stewardID
	registeredStatus := business.StewardStatusRegistered
	if lockedAdmit {
		registeredStatus = business.StewardStatusTampered
	}
	if err := s.controllerService.RegisterStewardWithAttributes(stewardID, token.TenantID, transportAddr, string(registeredStatus), adm.attrs); err != nil {
		s.logger.Error("Failed to register steward in controller service",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
	}

	if s.stewardStore == nil || lockedAdmit {
		return
	}
	now := time.Now().UTC()
	if storeErr := s.stewardStore.RegisterSteward(r.Context(), &business.StewardRecord{
		ID:                 stewardID,
		TenantID:           token.TenantID,
		Status:             registeredStatus,
		RegisteredAt:       now,
		LastSeen:           now,
		DeviceID:           req.DeviceID,
		IdentityKeyPub:     adm.keyBytes,
		KeyProtectionLevel: req.KeyProtectionLevel,
		KeyAlgorithm:       req.KeyAlgorithm,
		Hostname:           req.Hostname,
		Platform:           req.OS,
	}); storeErr != nil {
		s.logger.Error("Failed to persist device identity to steward store",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"device_id", logging.SanitizeLogValue(req.DeviceID),
			"error", logging.SanitizeLogValue(storeErr.Error()))
	}
}

// handleRegister handles steward registration via REST API
// POST /api/v1/register
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	// Only allow POST
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	req, ok := s.decodeRegisterRequest(w, r)
	if !ok {
		return
	}
	token, ok := s.resolveRegisterToken(w, r, req)
	if !ok {
		return
	}

	stewardID, idErr := generateStewardID(time.Now())
	if idErr != nil {
		s.logger.Error("Failed to generate steward ID", "error", logging.SanitizeLogValue(idErr.Error()))
		http.Error(w, "Registration service unavailable", http.StatusInternalServerError)
		return
	}

	// Build initial DNA attributes from best-effort identity hints (Issue #2640).
	// Hostname and OS are optional; registration succeeds when absent.
	adm := &registerAdmission{req: req, token: token, stewardID: stewardID, attrs: initialStewardAttrs(req)}

	// Log token use without exposing the bearer value.
	s.logger.Info("Token used for registration",
		"token_prefix", logging.RedactedID(req.Token),
		"tenant_id", logging.SanitizeLogValue(token.TenantID),
		"steward_id", stewardID)

	if !validateRegisterIdentity(w, adm) || !s.validateRegisterCSR(w, adm) {
		return
	}
	if s.rejectDuplicateDeviceID(w, r, adm) || s.admitRegistration(w, r, adm) {
		return
	}

	resp, certSerial, ok := s.issueRegisterCredentials(w, r, adm, stewardID)
	if !ok {
		return
	}

	s.logger.Info("Steward registered successfully",
		"steward_id", stewardID,
		"tenant_id", logging.SanitizeLogValue(token.TenantID),
		"group", logging.SanitizeLogValue(token.Group))

	lockedAdmit := req.CloneReason == cloneReasonBrokenTrust
	if lockedAdmit {
		// The locked record and its pending entry are written before the response
		// carries the credential: a failure here hands the steward nothing.
		if !s.admitLockedIdentity(w, r, req, token, adm.claimID, stewardID, adm.keyBytes, certSerial, adm.csr) {
			return
		}
	}
	s.recordRegisteredSteward(r, adm, resp.TransportAddress, lockedAdmit)

	// emitRegistrationAudit calls logging.RedactedID internally; raw token is not stored
	s.emitRegistrationAudit(r.Context(), req.Token, token.TenantID, stewardID,
		business.AuditEventAuthentication, "steward_registered",
		business.AuditResultSuccess, business.AuditSeverityLow, nil)

	// Return response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// #nosec G117 -- successful authenticated registration returns the signed
	// client certificate; no private key is ever generated or held by the
	// controller for this credential (Issue #3780).
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error("Failed to encode registration response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// initialStewardAttrs builds the initial DNA attributes from the best-effort
// identity hints (Issue #2640). Hostname and OS are optional; nil when both are
// absent.
func initialStewardAttrs(req RegistrationRequest) map[string]string {
	if req.Hostname == "" && req.OS == "" {
		return nil
	}
	attrs := make(map[string]string)
	if req.Hostname != "" {
		attrs["hostname"] = req.Hostname
	}
	if req.OS != "" {
		attrs["os"] = req.OS
	}
	return attrs
}

// emitQuarantineAudits records a quarantined registration and, when the entry
// names an old identity, that a copy of it was queued.
func (s *Server) emitQuarantineAudits(ctx context.Context, req RegistrationRequest, pendingEntry *business.PendingRegistrationEntry, reason string) {
	// emitRegistrationAudit calls logging.RedactedID internally; raw token is not stored
	quarantineDetails := map[string]interface{}{"quarantined": true, "reason": reason}
	if req.CloneReason == cloneReasonBrokenTrust {
		// Quarantine still queues with no credential; the declared reason is
		// kept for the operator, who decides on the pending entry.
		quarantineDetails["clone_reason"] = cloneReasonBrokenTrust
	}
	s.emitRegistrationAudit(ctx, req.Token, pendingEntry.TenantID, pendingEntry.StewardID,
		business.AuditEventAuthentication, "registration_quarantined",
		business.AuditResultSuccess, business.AuditSeverityHigh,
		quarantineDetails)
	if pendingEntry.CloneOf != "" {
		s.emitRegistrationAudit(ctx, req.Token, pendingEntry.TenantID, pendingEntry.StewardID,
			business.AuditEventSecurityEvent, "steward_clone_registration_queued",
			business.AuditResultSuccess, business.AuditSeverityMedium,
			map[string]interface{}{"clone_of": pendingEntry.CloneOf, "pending_id": pendingEntry.PendingID})
	}
}

// signerCertPEMFor returns the signer certificate a registering steward uses for
// configuration signature verification, or nil when it cannot be exported.
func (s *Server) signerCertPEMFor(stewardID string) []byte {
	if s.signerCertSerial == "" {
		s.logger.Warn("Signer certificate serial not available (signer may not be initialized)",
			"steward_id", stewardID)
		return nil
	}
	if s.certManager == nil {
		s.logger.Warn("Certificate manager unavailable, cannot provide server cert for signature verification",
			"steward_id", stewardID)
		return nil
	}
	certPEM, _, err := s.certManager.ExportCertificate(s.signerCertSerial, false, false)
	if err != nil || len(certPEM) == 0 {
		errText := "empty certificate"
		if err != nil {
			errText = err.Error()
		}
		s.logger.Warn("Failed to export signer certificate from cert manager",
			"error", logging.SanitizeLogValue(errText), "steward_id", stewardID, "cert_serial", s.signerCertSerial)
		return nil
	}
	s.logger.Info("Providing signer certificate to steward for signature verification",
		"steward_id", stewardID,
		"cert_serial", s.signerCertSerial)
	return certPEM
}

// attachSigningCert sets the dedicated signing certificate on a registration
// response (separated architecture is mandatory); it also serves as ServerCert.
func (s *Server) attachSigningCert(resp *RegistrationResponse, stewardID string) {
	if s.certManager == nil {
		return
	}
	signingCertPEM, sigErr := s.certManager.GetSigningCertificate()
	if sigErr != nil || len(signingCertPEM) == 0 {
		s.logger.Warn("Failed to get signing certificate for registration response",
			"error", sigErr, "steward_id", stewardID)
		return
	}
	resp.SigningCert = string(signingCertPEM)
	resp.ServerCert = string(signingCertPEM)
	s.logger.Info("Providing dedicated signing certificate to steward",
		"steward_id", stewardID)
}

// registrationClaimID binds a REST claim to the stable device identity without
// storing either the device identifier or public key in the token-claim table.
func registrationClaimID(deviceID string, identityKey []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(deviceID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(identityKey)
	return hex.EncodeToString(h.Sum(nil))
}

// pendingRegistrationID derives a quarantine entry's identifier from the token
// and the claiming device, so the same device retrying the same token addresses
// the same entry and a second device on that token gets its own. Neither the
// bearer token nor the device identity is recoverable from the result.
func pendingRegistrationID(tokenStr, claimID string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(business.RegistrationTokenLookupKey(tokenStr)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(claimID))
	return "pending-" + hex.EncodeToString(h.Sum(nil))
}

func (s *Server) writePendingRegistrationResponse(w http.ResponseWriter, entry *business.PendingRegistrationEntry, group string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	if err := json.NewEncoder(w).Encode(RegistrationPendingResponse{
		PendingID: entry.PendingID,
		StewardID: entry.StewardID,
		TenantID:  entry.TenantID,
		Group:     group,
		Status:    entry.Status,
	}); err != nil {
		s.logger.Error("Failed to encode pending registration response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// getTransportAddress returns the unified transport address for steward connections.
// Returns an error if ListenAddr is a wildcard bind ("0.0.0.0:4433", "[::]:4433" or
// ":4433") and neither transport.external_address nor CFGMS_EXTERNAL_HOSTNAME gives
// an address to dial.
func (s *Server) getTransportAddress() (string, error) {
	return s.cfg.Transport.ResolveAdvertisedAddress()
}

// extractSourceIP returns the source IP from the HTTP request.
// It honors X-Forwarded-For only when the TCP peer (r.RemoteAddr) is within
// trustedProxies. The chain is evaluated from right to left so a client-supplied
// leftmost value cannot bypass source controls when a trusted proxy appends the
// real upstream address. When trustedProxies is empty, the peer is untrusted, or
// the chain is malformed, the TCP peer address is used.
func extractSourceIP(r *http.Request, trustedProxies []net.IPNet) string {
	peerHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peerHost = host
	}

	peerIP := net.ParseIP(peerHost)
	if peerIP == nil || !isTrustedProxyIP(peerIP, trustedProxies) {
		return peerHost
	}

	xffValues := r.Header.Values("X-Forwarded-For")
	if len(xffValues) == 0 {
		return peerHost
	}
	xff := strings.Join(xffValues, ",")
	hops := strings.Split(xff, ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := net.ParseIP(strings.TrimSpace(hops[i]))
		if hop == nil {
			return peerHost
		}
		if !isTrustedProxyIP(hop, trustedProxies) {
			return hop.String()
		}
	}

	// Every forwarded hop is trusted. The leftmost entry is the originating
	// trusted peer and remains the most specific available source identity.
	return net.ParseIP(strings.TrimSpace(hops[0])).String()
}

func isTrustedProxyIP(ip net.IP, trustedProxies []net.IPNet) bool {
	for i := range trustedProxies {
		if trustedProxies[i].Contains(ip) {
			return true
		}
	}
	return false
}

// clientIPKey is the single per-IP throttle key resolver for the controller
// API. It resolves the client address through trusted_proxies (extractSourceIP)
// and normalises it with authdefense.IPKey, so IPv6 clients are bucketed by
// their /64 and IPv4 clients per address. Every per-IP auth throttle — the
// auth-defense middleware and the passkey-login, step-up elevation and
// operator-payload-sign throttles — keys on this value so none can drift.
// s.trustedProxies is read per request, never captured at construction.
func (s *Server) clientIPKey(r *http.Request) string {
	return authdefense.IPKey(extractSourceIP(r, s.trustedProxies))
}

// serverIPExtractor adapts Server.clientIPKey to authdefense.IPExtractor.
type serverIPExtractor struct {
	s *Server
}

func (e serverIPExtractor) Extract(r *http.Request) string {
	return e.s.clientIPKey(r)
}

// emitRegistrationManagementAudit records an audit event for a registration management action
// (approve, deny, approve-all, approve-by-cidr). It is a no-op when auditManager is nil.
func (s *Server) emitRegistrationManagementAudit(r *http.Request, actorID, action string, extras map[string]interface{}) {
	if s.auditManager == nil {
		return
	}
	callerTenant := s.callerTenantID(r)
	tenantID := callerTenant
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	// audit.Manager rejects an event with no resource: name the pending entry when
	// the action targets one, otherwise the action itself (bulk approvals).
	resourceID := action
	if pendingID, ok := extras["pending_id"].(string); ok && pendingID != "" {
		resourceID = pendingID
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventSystemAccess).
		Action(action).
		User(actorID, business.AuditUserTypeHuman).
		Resource("registration", resourceID, "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityHigh)
	for k, v := range extras {
		b = b.Detail(k, v)
	}
	auditCtx, cancel := detachedAuditContext(r.Context())
	defer cancel()
	if err := s.auditManager.RecordEvent(auditCtx, b); err != nil {
		s.logger.Warn("Failed to emit registration management audit event",
			"error", logging.SanitizeLogValue(err.Error()), "action", action)
	}
}

// emitRegistrationAudit records a registration audit event. It is a no-op when auditManager is nil.
func (s *Server) emitRegistrationAudit(
	ctx context.Context,
	tokenStr, tenantID, stewardID string,
	eventType business.AuditEventType,
	action string,
	result business.AuditResult,
	severity business.AuditSeverity,
	extras map[string]interface{},
) {
	if s.auditManager == nil {
		return
	}
	tokenPrefix := logging.RedactedID(tokenStr)
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(eventType).
		Action(action).
		User(stewardID, business.AuditUserTypeSystem).
		Resource("steward", stewardID, "").
		Result(result).
		Severity(severity).
		Detail("token_prefix", tokenPrefix)
	for k, v := range extras {
		b = b.Detail(k, v)
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	if err := s.auditManager.RecordEvent(auditCtx, b); err != nil {
		s.logger.Warn("Failed to emit registration audit event", "error", logging.SanitizeLogValue(err.Error()), "action", action)
	}
}

const (
	// cloneReasonBrokenTrust is the only recognised clone_reason: the steward
	// declares its trust in its previous identity broken and asks to be admitted
	// as a new, locked identity (ADR-034).
	cloneReasonBrokenTrust = "broken_trust"

	// defaultLockedAdmissionTokenCap bounds the pending locked admissions one
	// registration token can have outstanding.
	defaultLockedAdmissionTokenCap = 5

	// lockedAdmissionNotifyWindow is the per-token window in which locked
	// admissions share one administrator notification.
	lockedAdmissionNotifyWindow = time.Hour

	auditActionLockedAdmission         = "steward_locked_admission"
	auditActionLockedAdmissionNotified = "steward_locked_admission_notified"
)

// lockedAdmissionState holds the node-local settings and notification window for
// broken-trust admissions.
type lockedAdmissionState struct {
	mu   sync.Mutex
	cap  int
	last map[string]time.Time
}

func (l *lockedAdmissionState) tokenCap() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cap > 0 {
		return l.cap
	}
	return defaultLockedAdmissionTokenCap
}

// claimNotify reports whether this admission owns the notification for tokenKey's
// current window, and starts the window when it does. Expired windows are
// dropped so the map stays bounded.
func (l *lockedAdmissionState) claimNotify(tokenKey string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if at, ok := l.last[tokenKey]; ok && now.Sub(at) < lockedAdmissionNotifyWindow {
		return false
	}
	if l.last == nil {
		l.last = make(map[string]time.Time)
	}
	for k, at := range l.last {
		if now.Sub(at) >= lockedAdmissionNotifyWindow {
			delete(l.last, k)
		}
	}
	l.last[tokenKey] = now
	return true
}

// SetLockedAdmissionTokenCap sets how many pending locked admissions one
// registration token may have outstanding; n <= 0 restores the default of 5.
func (s *Server) SetLockedAdmissionTokenCap(n int) {
	s.lockedAdmission.mu.Lock()
	defer s.lockedAdmission.mu.Unlock()
	s.lockedAdmission.cap = n
}

// pendingLockedForToken counts the pending registrations of one token whose
// steward record is locked (tampered). The count comes from the pending store
// by token lookup key, so it holds across controller nodes and restarts.
func (s *Server) pendingLockedForToken(ctx context.Context, tenantID, rawToken string) (int, error) {
	pending, err := s.pendingStore.ListPending(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	key := business.RegistrationTokenLookupKey(rawToken)
	n := 0
	for _, p := range pending {
		if p.TokenStr != key {
			continue
		}
		rec, getErr := s.stewardStore.GetSteward(ctx, p.StewardID)
		if getErr == nil && rec != nil && rec.Status == business.StewardStatusTampered {
			n++
		}
	}
	return n, nil
}

// lockedAdmissionAllowed runs before the token claim of a broken-trust
// admission: both stores must be present and the token under its cap. On false
// the response has been written.
func (s *Server) lockedAdmissionAllowed(w http.ResponseWriter, r *http.Request, req RegistrationRequest, token *registration.Token, stewardID string) bool {
	if s.stewardStore == nil || s.pendingStore == nil {
		s.logger.Error("Cannot admit a locked identity without durable steward and pending stores",
			"tenant_id", logging.SanitizeLogValue(token.TenantID))
		http.Error(w, "Registration admission service unavailable", http.StatusServiceUnavailable)
		return false
	}
	n, err := s.pendingLockedForToken(r.Context(), token.TenantID, req.Token)
	if err != nil {
		s.logger.Error("Failed to count pending locked admissions", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "Registration admission service unavailable", http.StatusServiceUnavailable)
		return false
	}
	if limit := s.lockedAdmission.tokenCap(); n >= limit {
		s.logger.Warn("Locked admission refused: per-token cap reached",
			"token_prefix", logging.RedactedID(req.Token), "cap", limit)
		s.emitRegistrationAudit(r.Context(), req.Token, token.TenantID, stewardID,
			business.AuditEventSecurityEvent, "registration_rejected",
			business.AuditResultDenied, business.AuditSeverityHigh,
			map[string]interface{}{"reason": "locked_admission_cap", "pending_locked": n, "cap": limit})
		http.Error(w, "Too many locked registrations are pending for this token", http.StatusTooManyRequests)
		return false
	}
	return true
}

// pendingCloneExists reports whether a pending entry in tenantID already names
// oldID as the identity it was copied from.
func (s *Server) pendingCloneExists(ctx context.Context, tenantID, oldID string) (bool, error) {
	pending, err := s.pendingStore.ListPending(ctx, tenantID)
	if err != nil {
		return false, err
	}
	for _, p := range pending {
		if p.CloneOf == oldID {
			return true, nil
		}
	}
	return false, nil
}

// admitLockedIdentity writes the locked steward record (tampered) and its pending
// registration entry for a broken-trust admission whose credential has just been
// signed. The claimed old ID is kept only when it names a real steward of the
// token's tenant and no other pending entry already names it; otherwise the copy
// is admitted with no old ID and the response is the same. On false the
// response has been written, the credential revoked and the token claim released.
func (s *Server) admitLockedIdentity(w http.ResponseWriter, r *http.Request, req RegistrationRequest, token *registration.Token,
	claimID, stewardID string, identityKey []byte, certSerial string, csr *x509.CertificateRequest) bool {
	ctx := r.Context()
	fail := func(logMsg string, err error) bool {
		s.logger.Error(logMsg, "steward_id", stewardID, "error", logging.SanitizeLogValue(err.Error()))
		if revErr := s.certManager.Revoke(certSerial); revErr != nil {
			s.logger.Error("Failed to revoke credential of a failed locked admission",
				"steward_id", stewardID, "error", logging.SanitizeLogValue(revErr.Error()))
		}
		if relErr := s.registrationTokenStore.ReleaseTokenClaim(ctx, req.Token, claimID); relErr != nil {
			s.logger.Error("Failed to release registration token claim after locked admission failure",
				"steward_id", stewardID, "error", logging.SanitizeLogValue(relErr.Error()))
		}
		http.Error(w, "Registration admission service unavailable", http.StatusServiceUnavailable)
		return false
	}

	cloneOf, duplicate, err := s.lockedAdmissionCloneOf(ctx, req.CloneOf, token.TenantID)
	if err != nil {
		return fail("Failed to check for an existing pending identity", err)
	}

	now := time.Now().UTC()
	if err := s.stewardStore.RegisterSteward(ctx, &business.StewardRecord{
		ID:                 stewardID,
		TenantID:           token.TenantID,
		Hostname:           req.Hostname,
		Platform:           req.OS,
		Status:             business.StewardStatusTampered,
		RegisteredAt:       now,
		LastSeen:           now,
		DeviceID:           req.DeviceID,
		IdentityKeyPub:     identityKey,
		KeyProtectionLevel: req.KeyProtectionLevel,
		KeyAlgorithm:       req.KeyAlgorithm,
	}); err != nil {
		return fail("Failed to persist locked steward record", err)
	}
	pendingID := pendingRegistrationID(req.Token, claimID)
	if err := s.pendingStore.AddPending(ctx, &business.PendingRegistrationEntry{
		PendingID:          pendingID,
		StewardID:          stewardID,
		TenantID:           token.TenantID,
		TokenStr:           req.Token,
		SourceIP:           extractSourceIP(r, s.trustedProxies),
		RegisteredAt:       now,
		ExpiresAt:          now.Add(5 * 24 * time.Hour),
		Status:             business.PendingRegistrationStatusPending,
		DeviceID:           req.DeviceID,
		IdentityKeyPub:     identityKey,
		KeyProtectionLevel: req.KeyProtectionLevel,
		KeyAlgorithm:       req.KeyAlgorithm,
		CSRPEM:             req.CSRPEM,
		Hostname:           req.Hostname,
		Platform:           req.OS,
		KeyFingerprint:     csrKeyFingerprint(csr),
		CloneOf:            cloneOf,
	}); err != nil {
		if _, tErr := s.stewardStore.TransitionStewardStatus(ctx, stewardID, business.StewardStatusDeregistered, business.StewardStatusTampered); tErr != nil {
			s.logger.Error("Failed to retire locked record after pending-store failure",
				"steward_id", stewardID, "error", logging.SanitizeLogValue(tErr.Error()))
		}
		return fail("Failed to persist locked pending registration", err)
	}

	s.recordLockedAdmission(ctx, token, req.Token, stewardID, map[string]interface{}{
		"clone_reason":    cloneReasonBrokenTrust,
		"clone_of":        cloneOf,
		"duplicate_claim": duplicate,
		"pending_id":      pendingID,
	})
	return true
}

// lockedAdmissionCloneOf resolves the old ID a broken-trust admission keeps: the
// claimed ID only when it names a real steward of tenantID and no other pending
// entry already names it. duplicate reports the second case.
func (s *Server) lockedAdmissionCloneOf(ctx context.Context, claimed, tenantID string) (cloneOf string, duplicate bool, err error) {
	cloneOf = s.validatedCloneOf(ctx, claimed, tenantID)
	if cloneOf == "" {
		return "", false, nil
	}
	exists, err := s.pendingCloneExists(ctx, tenantID, cloneOf)
	if err != nil {
		return "", false, err
	}
	if exists {
		// One pending identity per old ID: the repeat claim is admitted like
		// any locked copy without an old ID, so the caller learns nothing.
		return "", true, nil
	}
	return cloneOf, false, nil
}

// recordLockedAdmission audits a completed locked admission and, when it owns
// the token's notification window, announces it to the tenant administrators.
func (s *Server) recordLockedAdmission(ctx context.Context, token *registration.Token, rawToken, stewardID string, details map[string]interface{}) {
	tokenKey := business.RegistrationTokenLookupKey(rawToken)
	notifyOwner := s.lockedAdmission.claimNotify(tokenKey, time.Now())
	details["notification"] = "aggregated"
	if notifyOwner {
		details["notification"] = "queued"
	}
	s.emitRegistrationAudit(ctx, rawToken, token.TenantID, stewardID,
		business.AuditEventSecurityEvent, auditActionLockedAdmission,
		business.AuditResultSuccess, business.AuditSeverityHigh, details)
	s.logger.Warn("Steward admitted locked (broken trust)",
		"steward_id", stewardID, "tenant_id", logging.SanitizeLogValue(token.TenantID))
	if notifyOwner {
		s.announceLockedAdmission(ctx, token, rawToken, stewardID)
	}
}

// announceLockedAdmission sends the one notification of the token's window, off
// the request path, and audits its outcome.
func (s *Server) announceLockedAdmission(parent context.Context, token *registration.Token, rawToken, stewardID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), stewardTamperNotifyTimeout)
	s.crossingNotifyWG.Add(1)
	go func() {
		defer s.crossingNotifyWG.Done()
		defer cancel()
		outcome, source := s.notifyTenantAdmins(ctx, emailRuleOwningMSPWithPlatformFallback, token.TenantID, func() bool { return true },
			func(contacts []string) notifif.Message {
				label := headerSafe(token.Label)
				return notifif.Message{
					To:      contacts,
					Subject: "Locked steward admission in tenant " + headerSafe(token.TenantID),
					Body: fmt.Sprintf("A steward registered with a valid registration token, reporting that its trust in its previous identity is broken, and was admitted locked.\n\n"+
						"Tenant: %s\nToken: %s\nSteward: %s\n\nIt receives no configuration, commands or bundles until an operator links it to its previous identity or bans it. "+
						"Further locked admissions on this token in the next hour are not announced separately.\n",
						headerSafe(token.TenantID), label, headerSafe(stewardID)),
				}
			})
		if s.auditManager == nil {
			return
		}
		b := audit.NewEventBuilder().
			Tenant(token.TenantID).
			Type(business.AuditEventSecurityEvent).
			Action(auditActionLockedAdmissionNotified).
			User(stewardID, business.AuditUserTypeSystem).
			Resource("steward", stewardID, "").
			Result(business.AuditResultSuccess).
			Severity(business.AuditSeverityMedium).
			Detail("token_prefix", logging.RedactedID(rawToken)).
			Detail("notification", outcome).
			Detail("sender", string(source))
		if err := s.auditManager.RecordEvent(ctx, b); err != nil {
			s.logger.Warn("Failed to record locked admission notification audit event",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}()
}

// isLockedAdmission reports whether the pending entry belongs to a steward that
// was admitted locked: its record exists and is tampered.
func (s *Server) isLockedAdmission(ctx context.Context, entry *business.PendingRegistrationEntry) bool {
	if s.stewardStore == nil {
		return false
	}
	rec, err := s.stewardStore.GetSteward(ctx, entry.StewardID)
	return err == nil && rec != nil && rec.Status == business.StewardStatusTampered
}

// refusedByStatus reports whether the status check refuses the steward that the pending
// entry names. An unreadable record reports false: the claim checks the status itself.
func (s *Server) refusedByStatus(ctx context.Context, entry *business.PendingRegistrationEntry) bool {
	var statusErr *stewardStatusError
	return errors.As(s.checkStoredStatus(ctx, entry.StewardID), &statusErr)
}

// maxConnectionReportBodyBytes bounds the body of a steward connection report.
const maxConnectionReportBodyBytes = 4 << 10

// stewardConnectionReportResponse is the answer to a connection report, inside the success envelope.
type stewardConnectionReportResponse struct {
	// Recorded is false when the controller needs no report now.
	Recorded bool `json:"recorded"`
}

// handleStewardConnectionReport handles POST /api/v1/public/steward-connection-report: a
// steward that cannot open its control connection reports why. The caller is identified by
// its mTLS client certificate only, as in handleGetStewardRevocationManifest; the report
// is about the certificate's CommonName and nothing in the body names a steward.
func (s *Server) handleStewardConnectionReport(w http.ResponseWriter, r *http.Request) {
	if s.controllerService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Controller service not available", "SERVICE_UNAVAILABLE")
		return
	}
	if _, err := s.stewardTenantFromPeerCertificate(r); errors.Is(err, errNotRegisteredSteward) {
		s.writeErrorResponse(w, http.StatusForbidden,
			"A registered steward mTLS certificate is required", "FORBIDDEN")
		return
	} else if err != nil {
		// Not a 403: after one the steward sends no report for an hour.
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Steward certificate could not be checked", "SERVICE_UNAVAILABLE")
		return
	}
	// Without a certificate manager the revocation of the certificate was not checked.
	if s.certManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Certificate manager not available", "SERVICE_UNAVAILABLE")
		return
	}
	var report struct {
		Code    string `json:"code"`
		Address string `json:"address"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConnectionReportBodyBytes))
	if err != nil || json.Unmarshal(body, &report) != nil || report.Code == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid connection report", "INVALID_REQUEST")
		return
	}

	stewardID := r.TLS.PeerCertificates[0].Subject.CommonName
	recorded, err := s.controllerService.RecordConnectionFailure(r.Context(), stewardID, report.Code, report.Address)
	if err != nil {
		s.writeConnectionReportError(w, r, stewardID, err)
		return
	}
	s.writeSuccessResponse(w, stewardConnectionReportResponse{Recorded: recorded})
}

// writeConnectionReportError answers a connection report of stewardID that failed with err.
func (s *Server) writeConnectionReportError(w http.ResponseWriter, r *http.Request, stewardID string, err error) {
	switch {
	case errors.Is(err, service.ErrConnectionReportTooSoon):
		w.Header().Set("Retry-After", strconv.Itoa(int(service.ConnectionReportMinInterval/time.Second)))
		s.writeErrorResponse(w, http.StatusTooManyRequests, "Connection report sent too soon", "RATE_LIMITED")
	case errors.Is(err, business.ErrStewardNotFound):
		s.writeErrorResponse(w, http.StatusForbidden,
			"A registered steward mTLS certificate is required", "FORBIDDEN")
	case r.Context().Err() != nil:
		// The steward went away; there is nobody to answer.
	default:
		s.logger.Error("Failed to record steward connection report",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to record connection report", "INTERNAL_ERROR")
	}
}
