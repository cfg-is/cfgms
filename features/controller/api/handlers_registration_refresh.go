// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// refreshNonceEntry is the value stored in the durable NonceStore keyed by
// "refresh-nonce:<device_id>" (Issue #3755, ADR-031 amendment to ADR-011).
type refreshNonceEntry struct {
	NonceBytes []byte    `json:"nonce_bytes"`
	ServerTS   uint64    `json:"server_ts"` // Unix nanoseconds; encoded BE-uint64 in the PoP message
	IssuedAt   time.Time `json:"issued_at"` // wall-clock time for the 60s expiry check
}

// nonce store constants (ADR-010 §2).
const (
	refreshNonceKeyPrefix = "refresh-nonce:"
	nonceTTL              = 65 * time.Second // store TTL; IssuedAt check enforces 60s
	nonceMaxAge           = 60 * time.Second // enforced window for IssuedAt
)

// ---- Request / response types -----------------------------------------------

// RefreshChallengeRequest is the optional body for the challenge endpoint.
type RefreshChallengeRequest struct {
	TenantID string `json:"tenant_id,omitempty"`
}

// RefreshChallengeResponse is returned by POST /api/v1/stewards/{device_id}/refresh/challenge.
type RefreshChallengeResponse struct {
	Nonce    string `json:"nonce"`     // base64url-encoded 32-byte random value
	ServerTS uint64 `json:"server_ts"` // Unix nanoseconds when the nonce was issued
}

// RefreshCompleteRequest is the body for the complete endpoint.
type RefreshCompleteRequest struct {
	TenantID  string `json:"tenant_id"`
	Nonce     string `json:"nonce"`     // base64url nonce from challenge response
	IssuedAt  int64  `json:"issued_at"` // server_ts from challenge (Unix nanoseconds)
	Signature string `json:"signature"` // base64url signature over PoP message (ed25519, or ASN.1 DER ecdsa-p256)
	// KeyAlgorithm is the device key algorithm the steward signed with: "ed25519"
	// or "ecdsa-p256"; absent means ed25519 (ADR-011 Amendment 3). It must equal
	// the stored algorithm for the device.
	KeyAlgorithm string            `json:"key_algorithm,omitempty"`
	Provenance   map[string]string `json:"provenance,omitempty"`

	// CSRPEM is a PEM-encoded CERTIFICATE REQUEST over a fresh keypair the steward
	// generates locally for the renewed credential (Issue #3781). The controller signs
	// this public key into the renewed mTLS client certificate; the matching private
	// key never crosses the wire.
	CSRPEM string `json:"csr_pem,omitempty"`

	// RepairID marks the completion of an operator-requested repair of a tampered
	// steward (the signed RepairRequest's repair_id). The fields below are used
	// only with it: the steward rotates its identity key, proving possession with
	// both the old and the new key over (steward ID, repair_id, new public key,
	// CSR). The nonce, issued_at and signature fields are not used.
	RepairID            string `json:"repair_id,omitempty"`
	NewIdentityKeyPub   string `json:"new_identity_key_pub,omitempty"`   // base64url
	NewIdentityKeyAlg   string `json:"new_identity_key_alg,omitempty"`   // "ed25519" or "ecdsa-p256"
	NewIdentityKeyLevel string `json:"new_identity_key_level,omitempty"` // "file", "tpm" or "secure-enclave"
	OldKeyProof         string `json:"old_key_proof,omitempty"`          // base64url signature by the current identity key
	NewKeyProof         string `json:"new_key_proof,omitempty"`          // base64url signature by the new identity key
}

// RefreshCompleteResponse is returned by POST /api/v1/stewards/{device_id}/refresh/complete.
type RefreshCompleteResponse struct {
	Status    string `json:"status"`
	PendingID string `json:"pending_id,omitempty"` // set when queued for approval
	// Certificate fields: populated only on the auto-accept path
	ClientCert  string `json:"client_cert,omitempty"`
	CACert      string `json:"ca_cert,omitempty"`
	IssuerChain string `json:"issuer_chain,omitempty"` // Issue #3778: chain from ClientCert's direct issuer up to (not including) CACert
	SigningCert string `json:"signing_cert,omitempty"` // leaf first, then its own issuer chain up to (not including) CACert
	ServerCert  string `json:"server_cert,omitempty"`  // the leaf of signing_cert; matches initial registration response field name

	// Identity fields, set with the certificate, so a steward that re-admits with
	// its device key after losing its stored identity record can rebuild it
	// (Issue #4532).
	StewardID        string `json:"steward_id,omitempty"`
	TenantID         string `json:"tenant_id,omitempty"`
	TransportAddress string `json:"transport_address,omitempty"`
}

// RefreshClaimRequest is the body of POST /api/v1/stewards/{device_id}/refresh/claim:
// a fresh challenge's proof-of-possession plus the pending refresh to collect
// (Issue #4532).
type RefreshClaimRequest struct {
	PendingID string `json:"pending_id"`
	Nonce     string `json:"nonce"`     // base64url nonce from challenge response
	IssuedAt  int64  `json:"issued_at"` // server_ts from challenge (Unix nanoseconds)
	Signature string `json:"signature"` // base64url signature over PoP message (ed25519, or ASN.1 DER ecdsa-p256)
	// KeyAlgorithm is the device key algorithm the steward signed with; absent
	// means ed25519 (ADR-011 Amendment 3). It must equal the stored algorithm.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`

	// Provenance is the host attributes the steward collected on this machine.
	// When the claim delivers an operator-approved refresh they become the
	// steward's new provenance baseline (ADR-034 §2): a legitimate hardware
	// change re-baselines through an operator, never automatically.
	Provenance map[string]string `json:"provenance,omitempty"`
}

// ---- Steward status check ---------------------------------------------------

// refreshStatusRefusals holds the refusal text of each steward status that the
// handshake does not accept. The status is also the audited reason.
var refreshStatusRefusals = map[business.StewardStatus]string{
	business.StewardStatusRevoked:      "device is revoked",
	business.StewardStatusDeregistered: "device is deregistered",
}

// refuseRefreshByStatus is the status check of the refresh handshake. It answers 403
// with an audit event for a status in refreshStatusRefusals and reports whether it did.
// On 404 a steward registers again by itself; on 403 it does not. extras are added to
// the details of the audit event.
func (s *Server) refuseRefreshByStatus(w http.ResponseWriter, r *http.Request, record *business.StewardRecord, deviceID, action string, extras map[string]interface{}) bool {
	message, refused := refreshStatusRefusals[record.Status]
	if !refused {
		return false
	}
	details := map[string]interface{}{"decision": "denied", "reason": string(record.Status)}
	for k, v := range extras {
		details[k] = v
	}
	s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
		business.AuditEventSecurityEvent, action,
		business.AuditResultDenied, business.AuditSeverityCritical, details)
	s.writeStatusError(w, http.StatusForbidden, message)
	return true
}

// stewardStatusError reports a status in refreshStatusRefusals, read after the caller's
// first status check.
type stewardStatusError struct {
	record *business.StewardRecord // as read by checkStoredStatus

	// signedSerial is the serial of the certificate that was signed before the status was
	// read; empty when nothing was signed.
	signedSerial string
}

func (e *stewardStatusError) Error() string {
	return "steward is " + string(e.record.Status)
}

// checkStoredStatus reads the steward's durable record again, for a step that comes
// after the first status check. It returns a *stewardStatusError for a status in
// refreshStatusRefusals, and another error when the record cannot be read.
func (s *Server) checkStoredStatus(ctx context.Context, stewardID string) error {
	if s.stewardStore == nil {
		return fmt.Errorf("steward store unavailable")
	}
	current, err := s.stewardStore.GetSteward(ctx, stewardID)
	if err != nil {
		return fmt.Errorf("failed to read the steward record again: %w", err)
	}
	if _, refused := refreshStatusRefusals[current.Status]; refused {
		return &stewardStatusError{record: current}
	}
	return nil
}

// refuseRefreshByError answers a step that stopped with a stewardStatusError as
// refuseRefreshByStatus does, and reports whether it did. The audit event names the
// serial of the certificate when one was signed.
func (s *Server) refuseRefreshByError(w http.ResponseWriter, r *http.Request, err error, deviceID, action string, extras map[string]interface{}) bool {
	var statusErr *stewardStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	details := map[string]interface{}{}
	if statusErr.signedSerial != "" {
		details["withheld_cert_serial"] = statusErr.signedSerial
	}
	for k, v := range extras {
		details[k] = v
	}
	return s.refuseRefreshByStatus(w, r, statusErr.record, deviceID, action, details)
}

// withSignedSerial notes the serial of the signed certificate in err when it is a
// stewardStatusError.
func withSignedSerial(err error, serial string) error {
	var statusErr *stewardStatusError
	if errors.As(err, &statusErr) {
		statusErr.signedSerial = serial
	}
	return err
}

// refuseStoredRefresh repeats the status check right after refresh request pendingID was
// written; it must follow the write. When the check refuses, it answers 403, expires the
// request and reports true. When the record cannot be read the request stays, because
// each later step checks the status itself. signedSerial names the certificate that the
// request holds, or is empty.
func (s *Server) refuseStoredRefresh(w http.ResponseWriter, r *http.Request, stewardID, deviceID, pendingID, signedSerial, action string) bool {
	err := withSignedSerial(s.checkStoredStatus(r.Context(), stewardID), signedSerial)
	if err == nil {
		return false
	}
	if !s.refuseRefreshByError(w, r, err, deviceID, action, map[string]interface{}{"pending_id": logging.SanitizeLogValue(pendingID)}) {
		s.logger.Warn("Failed to check the steward after writing its refresh request",
			"pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	s.expireRefresh(r.Context(), pendingID)
	return true
}

// refuseEarlierRegistration handles a request that is older than the registration of the
// device's steward when the device has an earlier, deregistered record. It expires the
// request, answers 409 and reports true. The age alone does not decide, because a storage
// migration writes every record anew with a later registration time. The registration time
// is cut to the second to allow for a small clock difference between two nodes.
func (s *Server) refuseEarlierRegistration(w http.ResponseWriter, r *http.Request, record *business.StewardRecord, entry *business.PendingRefreshEntry) bool {
	if !entry.CreatedAt.Before(record.RegisteredAt.Truncate(time.Second)) {
		return false
	}
	earlier, err := s.stewardStore.ListStewardsByStatus(r.Context(), business.StewardStatusDeregistered)
	if err != nil {
		s.logger.Error("Failed to look up earlier stewards of the device for refresh approval",
			"pending_id", logging.SanitizeLogValue(entry.PendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to get steward")
		return true
	}
	if !slices.ContainsFunc(earlier, func(old *business.StewardRecord) bool {
		return old.DeviceID == entry.DeviceID && old.TenantID == entry.TenantID
	}) {
		return false
	}
	s.expireRefresh(r.Context(), entry.PendingID)
	s.emitRefreshAudit(r.Context(), entry.DeviceID, record.TenantID,
		business.AuditEventSecurityEvent, "refresh_admin_approve_rejected",
		business.AuditResultDenied, business.AuditSeverityHigh,
		map[string]interface{}{"decision": "denied", "reason": "earlier_registration", "pending_id": logging.SanitizeLogValue(entry.PendingID)})
	s.writeStatusError(w, http.StatusConflict, "refresh request was made before the device registered again")
	return true
}

// ---- Handlers ---------------------------------------------------------------

// handleRefreshChallenge handles POST /api/v1/stewards/{device_id}/refresh/challenge.
// The steward's status is the authoritative pre-nonce gate: a status that the handshake
// does not accept receives 403 before any nonce is generated (ADR-010 §3
// revocation-before-PoP invariant).
//
// Pre-authentication credential-refresh handshake (ADR-010 §2): {device_id} is
// caller-asserted but unauthenticated at this point — there is no principal,
// session, or API key on this route, and no caller tenant to scope against. The
// nonce this issues is inert on its own; ownership is established afterward, in
// handleRefreshComplete, by proof-of-possession against the resolved device's
// stored Ed25519 public key, not by a request-supplied tenant field.
//
//architecture:allow-unscoped-tenant-read -- pre-authentication handshake, no caller tenant established yet (Issue #4336)
func (s *Server) handleRefreshChallenge(w http.ResponseWriter, r *http.Request) {
	deviceID := mux.Vars(r)["device_id"]

	var req RefreshChallengeRequest
	_ = json.NewDecoder(r.Body).Decode(&req) // body is optional; TenantID defaults to "" if absent or malformed

	if s.stewardStore == nil {
		s.emitUnauthenticatedRefreshAudit(r.Context(), deviceID, req.TenantID,
			business.AuditEventSystemEvent, "refresh_challenge_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "steward_store_unavailable"})
		s.writeStatusError(w, http.StatusServiceUnavailable, "steward store unavailable")
		return
	}

	record, err := s.stewardStore.GetStewardByDeviceID(r.Context(), deviceID)
	if err != nil {
		if err == business.ErrStewardNotFound {
			s.emitUnauthenticatedRefreshAudit(r.Context(), deviceID, req.TenantID,
				business.AuditEventSecurityEvent, "refresh_challenge_rejected",
				business.AuditResultFailure, business.AuditSeverityMedium,
				map[string]interface{}{"decision": "rejected", "reason": "unknown_device"})
			s.writeStatusError(w, http.StatusNotFound, "device not found")
			return
		}
		s.logger.Error("Failed to look up steward by device ID", "device_id", logging.SanitizeLogValue(deviceID), "error", logging.SanitizeLogValue(err.Error()))
		s.emitUnauthenticatedRefreshAudit(r.Context(), deviceID, req.TenantID,
			business.AuditEventSystemEvent, "refresh_challenge_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "store_error"})
		s.writeStatusError(w, http.StatusInternalServerError, "failed to look up device")
		return
	}

	// Status gate — MUST be checked before generating any nonce.
	if s.refuseRefreshByStatus(w, r, record, deviceID, "refresh_challenge_rejected", nil) {
		return
	}

	// req.TenantID is unauthenticated (caller-asserted, optional body field on a
	// pre-authentication endpoint) and is never used for a security decision —
	// see the package doc on GetStewardByDeviceID. It is retained only for audit
	// context on the emitRefreshAudit calls in this handler.
	if s.nonceStore == nil {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_challenge_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "nonce_store_unavailable"})
		s.writeStatusError(w, http.StatusServiceUnavailable, "nonce store unavailable")
		return
	}

	challenge, ok := s.issueRefreshNonce(w, r, record, deviceID)
	if !ok {
		return
	}

	s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
		business.AuditEventAuthentication, "refresh_challenge_issued",
		business.AuditResultSuccess, business.AuditSeverityLow, nil)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(challenge); err != nil {
		s.logger.Error("Failed to encode challenge response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// issueRefreshNonce generates the challenge nonce for deviceID and stores it for its
// single use. On false the response has been written.
func (s *Server) issueRefreshNonce(w http.ResponseWriter, r *http.Request, record *business.StewardRecord, deviceID string) (RefreshChallengeResponse, bool) {
	// Generate 32-byte cryptographically random nonce.
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		s.logger.Error("Failed to generate refresh nonce", "error", logging.SanitizeLogValue(err.Error()))
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_challenge_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "nonce_generation_failed"})
		s.writeStatusError(w, http.StatusInternalServerError, "failed to generate challenge")
		return RefreshChallengeResponse{}, false
	}

	issuedAt := time.Now().UTC()
	issuedAtNanos := issuedAt.UnixNano()
	if issuedAtNanos <= 0 {
		s.writeStatusError(w, http.StatusInternalServerError, "failed to issue challenge")
		return RefreshChallengeResponse{}, false
	}
	// #nosec G115 -- current UTC UnixNano is checked positive above; the
	// conversion is lossless through time.Time's supported 2262 limit.
	serverTS := uint64(issuedAtNanos)

	nonceKey := refreshNonceKeyPrefix + deviceID
	entryBytes, err := json.Marshal(&refreshNonceEntry{
		NonceBytes: nonceBytes,
		ServerTS:   serverTS,
		IssuedAt:   issuedAt,
	})
	if err != nil {
		s.logger.Error("Failed to marshal nonce entry", "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to issue challenge")
		return RefreshChallengeResponse{}, false
	}
	if err := s.nonceStore.PutNonce(r.Context(), nonceKey, entryBytes, nonceTTL); err != nil {
		s.logger.Error("Failed to store nonce", "error", logging.SanitizeLogValue(err.Error()))
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_challenge_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "store_write_failed"})
		s.writeStatusError(w, http.StatusInternalServerError, "failed to issue challenge")
		return RefreshChallengeResponse{}, false
	}
	return RefreshChallengeResponse{
		Nonce:    base64.RawURLEncoding.EncodeToString(nonceBytes),
		ServerTS: serverTS,
	}, true
}

// handleRefreshComplete handles POST /api/v1/stewards/{device_id}/refresh/complete.
// Gate order (ADR-010 §3): (1) lookup, (2) steward status, (3) CSR validation,
// (4) nonce, (5) IssuedAt, (6) consume nonce, (7) PoP verify, (8) lifecycle
// policy, (9) issue cert or queue. Audit is emitted before WriteHeader on every
// outcome. CSR validation (Issue #3781) is a pure request-format check —
// device-independent — but runs after revocation so a rejection there never
// depends on whether the caller also bothered to send a well-formed CSR
// (mirrors the existing revoked-before-PoP invariant: the security-relevant
// gates never take a back seat to format checks). There is no caller-asserted
// cross-tenant gate: identity is confirmed by PoP verification against the
// resolved record's IdentityKeyPub, not by a request field (Issue #4350).
//
// Pre-authentication credential-refresh handshake (ADR-010 §2/§3): {device_id} is
// caller-asserted but unauthenticated until gate (7) below verifies
// proof-of-possession against the resolved device's stored Ed25519 public key.
// There is no principal, session, or API key on this route and therefore no
// caller tenant to scope against; record.TenantID (the device's OWN tenant,
// resolved from the store, never from a request field) is what every downstream
// audit call and policy lookup uses.
//
//architecture:allow-unscoped-tenant-read -- pre-authentication handshake, no caller tenant established until PoP verifies (Issue #4336)
func (s *Server) handleRefreshComplete(w http.ResponseWriter, r *http.Request) {
	deviceID := mux.Vars(r)["device_id"]

	var req RefreshCompleteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeStatusError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if s.stewardStore == nil {
		s.writeStatusError(w, http.StatusServiceUnavailable, "steward store unavailable")
		return
	}

	// A repair completion is a distinct request shape with its own gate order.
	if req.RepairID != "" {
		s.handleRepairComplete(w, r, deviceID, &req)
		return
	}

	// Gate (1): lookup → 404
	record, err := s.stewardStore.GetStewardByDeviceID(r.Context(), deviceID)
	if err != nil {
		if err == business.ErrStewardNotFound {
			s.emitUnauthenticatedRefreshAudit(r.Context(), deviceID, req.TenantID,
				business.AuditEventSecurityEvent, "refresh_rejected",
				business.AuditResultFailure, business.AuditSeverityMedium,
				map[string]interface{}{"decision": "rejected", "reason": "unknown_device"})
			// A refresh for the device ID a repair retired, signed by the retired
			// key, is a use of retired credentials (Issue #5727). Without a valid
			// signature it stays the audited refusal above: the device ID is the
			// hash of a public key and not a secret, so it alone must never change
			// state. The response is the same either way.
			s.contestOnRetiredDevice(r.Context(), deviceID, func(tomb *repairRetiredEntry) bool {
				return s.retiredRefreshSigned(deviceID, tomb, &req)
			})
			s.writeStatusError(w, http.StatusNotFound, "device not found")
			return
		}
		s.logger.Error("Failed to look up steward by device ID", "device_id", logging.SanitizeLogValue(deviceID), "error", logging.SanitizeLogValue(err.Error()))
		s.emitUnauthenticatedRefreshAudit(r.Context(), deviceID, req.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "store_error"})
		s.writeStatusError(w, http.StatusInternalServerError, "failed to look up device")
		return
	}

	// Gate (2): steward status — PoPVerifier must NEVER be called after a refusal here.
	if s.refuseRefreshByStatus(w, r, record, deviceID, "refresh_rejected", nil) {
		return
	}

	// req.TenantID is unauthenticated (caller-asserted, optional body field on a
	// pre-authentication endpoint) and is never used for a security decision —
	// see the package doc on GetStewardByDeviceID. It is retained only for audit
	// context on the emitRefreshAudit calls in this handler. Identity is instead
	// confirmed below by proof-of-possession against record.IdentityKeyPub.

	// Gate (3): CSR validation (Issue #3781).
	if !s.validateRefreshCSR(w, req.CSRPEM) {
		return
	}

	// Gates (4)-(7): nonce, IssuedAt, consume, proof-of-possession.
	if !s.verifyRefreshProof(w, r, record, deviceID, req.Nonce, req.Signature, req.KeyAlgorithm, req.IssuedAt) {
		return
	}

	// Gate (8): lifecycle gate
	s.routeRefreshByLifecycle(w, r, record, deviceID, &req)
}

// validateRefreshCSR is gate (3) of /refresh/complete: the steward generates its
// renewed mTLS keypair locally and submits only the public half (Issue #3781). It
// is rejected before any nonce operation or certificate is signed, mirroring the
// registration handler's same two checks (handlers_registration.go handleRegister).
// It writes the error response and returns false when the CSR is unusable. The
// repair completion shares it.
func (s *Server) validateRefreshCSR(w http.ResponseWriter, csrPEM string) bool {
	if csrPEM == "" {
		s.writeStatusError(w, http.StatusBadRequest, "csr_pem is required")
		return false
	}
	if containsPrivateKeyMaterial(csrPEM) {
		s.writeStatusError(w, http.StatusBadRequest, "private key material is not accepted")
		return false
	}
	if _, err := parseAndVerifyCSR(csrPEM); err != nil {
		s.logger.Warn("Rejected invalid certificate signing request at refresh complete",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusBadRequest, "invalid certificate signing request")
		return false
	}
	return true
}

// routeRefreshByLifecycle is gate (8) of /refresh/complete: archived records
// always queue for an operator, every other status (tampered included) consults
// the tenant's refresh policy (require_approval when no policy store is set).
func (s *Server) routeRefreshByLifecycle(w http.ResponseWriter, r *http.Request, record *business.StewardRecord, deviceID string, req *RefreshCompleteRequest) {
	needsApproval, err := s.refreshNeedsApproval(r.Context(), record.ID)
	if err != nil {
		s.logger.Error("Failed to read whether a refresh needs an approval", "steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "store_error"})
		s.writeStatusError(w, http.StatusInternalServerError, "failed to look up device")
		return
	}
	switch {
	case record.Status == business.StewardStatusArchived || needsApproval && record.Status != business.StewardStatusTampered:
		// Archived, or rotated and not approved since: add pending refresh and return 202 —
		// policy is skipped.
		s.handleRefreshQueueEntry(w, r, record, deviceID, req.Provenance, req.CSRPEM, 0, 0, "archived")

	default:
		// every other status that gate (2) lets through — consult
		// policy. A tampered steward renews under the same rules as any other
		// (Issue #5673): the tampered state adds no queueing reason, keeps its
		// status through issuance, and receives a certificate-only response.
		if s.refreshPolicyStore == nil {
			// No policy store: default to require_approval.
			s.handleRefreshQueueEntry(w, r, record, deviceID, req.Provenance, req.CSRPEM, 0, 0, "no_policy_store")
			return
		}
		policy, err := s.refreshPolicyStore.GetPolicy(r.Context(), record.TenantID)
		if err != nil {
			s.logger.Error("Failed to get refresh policy", "tenant_id", logging.SanitizeLogValue(record.TenantID), "error", logging.SanitizeLogValue(err.Error()))
			s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
				business.AuditEventSystemEvent, "refresh_error",
				business.AuditResultError, business.AuditSeverityMedium,
				map[string]interface{}{"reason": "policy_store_error"})
			s.writeStatusError(w, http.StatusInternalServerError, "failed to get refresh policy")
			return
		}
		s.handleRefreshByPolicy(w, r, record, deviceID, req.Provenance, req.CSRPEM, policy)
	}
}

// verifyRefreshProof runs the shared nonce and proof-of-possession gates (4)-(7)
// of the refresh handshake for record, the device resolved from the path: the
// challenge nonce must exist and is consumed, IssuedAt must be fresh, and the
// signature must verify against record.IdentityKeyPub. It writes the error
// response and returns false on any failure. Used by /refresh/complete and
// /refresh/claim.
func (s *Server) verifyRefreshProof(w http.ResponseWriter, r *http.Request, record *business.StewardRecord, deviceID, nonceB64, sigB64, reqKeyAlgorithm string, issuedAt int64) bool {
	if s.nonceStore == nil {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "nonce_store_unavailable"})
		s.writeStatusError(w, http.StatusServiceUnavailable, "nonce store unavailable")
		return false
	}

	// Gates (4) and (6): nonce absent/expired → 401; found → consumed atomically
	// in the same store call (Issue #3755, ADR-031). A separate peek-then-delete
	// would reopen the cross-node race this store exists to close, so lookup and
	// consume collapse into one GetAndConsumeNonce call — deleted regardless of
	// the outcome of the gates below, exactly as the prior cache.Delete did.
	nonceKey := refreshNonceKeyPrefix + deviceID
	rawEntry, found, err := s.nonceStore.GetAndConsumeNonce(r.Context(), nonceKey)
	if err != nil {
		s.logger.Error("Failed to consume nonce", "error", logging.SanitizeLogValue(err.Error()))
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "store_read_failed"})
		s.writeStatusError(w, http.StatusInternalServerError, "internal error reading challenge")
		return false
	}
	if !found {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_rejected",
			business.AuditResultFailure, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "nonce_not_found"})
		s.writeStatusError(w, http.StatusUnauthorized, "challenge expired or not found")
		return false
	}
	var nonce refreshNonceEntry
	if err := json.Unmarshal(rawEntry, &nonce); err != nil {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "nonce_type_error"})
		s.writeStatusError(w, http.StatusInternalServerError, "internal error reading challenge")
		return false
	}

	// Algorithm gate (ADR-011 Amendment 3): after the nonce is consumed and before
	// any signature verification, the algorithm the request names must equal the
	// stored one. A change (in either direction) is a downgrade attempt and
	// answers 401, the same as an invalid signature.
	storedAlg, storedOK := normalizeKeyAlgorithm(record.KeyAlgorithm)
	reqAlg, reqOK := normalizeKeyAlgorithm(reqKeyAlgorithm)
	if !storedOK || !reqOK || storedAlg != reqAlg {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_rejected",
			business.AuditResultFailure, business.AuditSeverityCritical,
			map[string]interface{}{
				"reason":                "key_algorithm_mismatch",
				"stored_key_algorithm":  string(storedAlg),
				"request_key_algorithm": logging.SanitizeLogValue(reqKeyAlgorithm),
			})
		s.writeStatusError(w, http.StatusUnauthorized, "proof-of-possession verification failed")
		return false
	}

	// Gate (5): IssuedAt > 60s → 401
	issuedAtTime := time.Unix(0, issuedAt)
	if time.Since(issuedAtTime) > nonceMaxAge {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_rejected",
			business.AuditResultFailure, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "nonce_expired_issuedAt"})
		s.writeStatusError(w, http.StatusUnauthorized, "challenge nonce has expired")
		return false
	}

	// Decode nonce and signature bytes from base64url.
	nonceBytes, sigBytes, reason := decodeRefreshProof(nonceB64, sigB64)
	if reason != "" {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_rejected",
			business.AuditResultFailure, business.AuditSeverityMedium,
			map[string]interface{}{"reason": reason})
		s.writeStatusError(w, http.StatusUnauthorized, refreshProofDecodeMessages[reason])
		return false
	}

	// Gate (7): PoP verify — message = sha256(nonce_bytes || device_id_utf8 || server_ts_be_uint64)
	pubKey, keyErr := parseDevicePublicKey(storedAlg, record.IdentityKeyPub)
	if keyErr != nil {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_rejected",
			business.AuditResultDenied, business.AuditSeverityHigh,
			map[string]interface{}{"reason": "no_identity_key"})
		s.writeStatusError(w, http.StatusForbidden, "device has no identity key registered")
		return false
	}

	if !s.popVerifier.Verify(storedAlg, pubKey, refreshPoPMessage(nonceBytes, deviceID, nonce.ServerTS), sigBytes) {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_rejected",
			business.AuditResultFailure, business.AuditSeverityCritical,
			map[string]interface{}{"reason": "invalid_pop"})
		s.writeStatusError(w, http.StatusUnauthorized, "proof-of-possession verification failed")
		return false
	}

	return true
}

// refreshProofDecodeMessages are the response texts of the decodeRefreshProof
// refusal reasons.
var refreshProofDecodeMessages = map[string]string{
	"invalid_nonce_encoding":     "invalid nonce encoding",
	"invalid_signature_encoding": "invalid signature encoding",
}

// decodeRefreshProof decodes the base64url nonce and signature of a refresh
// proof. The third result is the refusal reason, empty when both decode.
func decodeRefreshProof(nonceB64, sigB64 string) ([]byte, []byte, string) {
	nonceBytes, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, nil, "invalid_nonce_encoding"
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, nil, "invalid_signature_encoding"
	}
	return nonceBytes, sigBytes, ""
}

// refreshPoPMessage is the message a refresh proof-of-possession signs:
// sha256(nonce_bytes || device_id_utf8 || server_ts_be_uint64).
func refreshPoPMessage(nonceBytes []byte, deviceID string, serverTS uint64) []byte {
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], serverTS)
	h := sha256.New()
	h.Write(nonceBytes)
	h.Write([]byte(deviceID))
	h.Write(tsBytes[:])
	return h.Sum(nil)
}

// retiredRefreshSigned reports whether a refresh addressed to the device ID a
// repair retired is signed by the retired key recorded in tomb (Issue #5727).
//
// The challenge endpoint issues no nonce for a retired device ID (the old
// identity can no longer start a refresh), so the proof cannot be bound to a
// stored challenge. It is the refresh proof message over the caller's nonce and
// its IssuedAt as the timestamp, and IssuedAt must be fresh: a valid signature by
// the retired key over a timestamp inside nonceMaxAge proves the retired key was
// used just now. A replay of a captured request inside that window only reports
// the same genuine use again, and the contested audit is rate limited. The
// algorithm the request names must equal the recorded one.
func (s *Server) retiredRefreshSigned(deviceID string, tomb *repairRetiredEntry, req *RefreshCompleteRequest) bool {
	alg, ok := retiredRefreshAlgorithm(tomb, req)
	if !ok || !freshIssuedAt(req.IssuedAt) {
		return false
	}
	nonceBytes, sig, reason := decodeRefreshProof(req.Nonce, req.Signature)
	if reason != "" || len(nonceBytes) != 32 || len(sig) == 0 {
		return false
	}
	pub, err := parseDevicePublicKey(alg, tomb.OldKeyPub)
	if err != nil {
		return false
	}
	// #nosec G115 -- freshIssuedAt rejects a non-positive IssuedAt.
	return s.popVerifier.Verify(alg, pub, refreshPoPMessage(nonceBytes, deviceID, uint64(req.IssuedAt)), sig)
}

// retiredRefreshAlgorithm returns the recorded algorithm of the retired key when
// the request names the same one.
func retiredRefreshAlgorithm(tomb *repairRetiredEntry, req *RefreshCompleteRequest) (KeyAlgorithm, bool) {
	alg, ok := normalizeKeyAlgorithm(tomb.OldKeyAlg)
	reqAlg, reqOK := normalizeKeyAlgorithm(req.KeyAlgorithm)
	return alg, ok && reqOK && alg == reqAlg
}

// freshIssuedAt reports whether issuedAt (Unix nanoseconds) is positive and
// within nonceMaxAge of now, in either direction.
func freshIssuedAt(issuedAt int64) bool {
	if issuedAt <= 0 {
		return false
	}
	age := time.Since(time.Unix(0, issuedAt))
	return age <= nonceMaxAge && age >= -nonceMaxAge
}

// handleRefreshClaim handles POST /api/v1/stewards/{device_id}/refresh/claim: a
// steward whose refresh was queued for approval collects the outcome (Issue
// #4532). Before this endpoint an approved refresh was signed and stored but
// never delivered, so under require_approval a steward re-queued forever.
//
// Identity is proven exactly as for /refresh/complete — a fresh challenge nonce
// signed with the device identity key — and the pending entry must belong to
// that device. Outcomes: 200 with the certificate bundle (once; the entry is
// then marked claimed), 202 still pending, 403 rejected, revoked or deregistered,
// 404 unknown, expired, already claimed or signed for another steward of the
// device — the steward then starts a new refresh.
//
//architecture:allow-unscoped-tenant-read -- pre-authentication handshake, no caller tenant established until PoP verifies (Issue #4336)
func (s *Server) handleRefreshClaim(w http.ResponseWriter, r *http.Request) {
	deviceID := mux.Vars(r)["device_id"]

	var req RefreshClaimRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PendingID == "" {
		s.writeStatusError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if s.stewardStore == nil || s.pendingRefreshStore == nil {
		s.writeStatusError(w, http.StatusServiceUnavailable, "refresh stores unavailable")
		return
	}

	record, err := s.stewardStore.GetStewardByDeviceID(r.Context(), deviceID)
	if err != nil {
		if err == business.ErrStewardNotFound {
			s.writeStatusError(w, http.StatusNotFound, "device not found")
			return
		}
		s.logger.Error("Failed to look up steward by device ID", "device_id", logging.SanitizeLogValue(deviceID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to look up device")
		return
	}
	if s.refuseRefreshByStatus(w, r, record, deviceID, "refresh_claim_rejected", nil) {
		return
	}
	if !s.verifyRefreshProof(w, r, record, deviceID, req.Nonce, req.Signature, req.KeyAlgorithm, req.IssuedAt) {
		return
	}

	entry, err := s.pendingRefreshStore.GetPendingRefreshByID(r.Context(), req.PendingID)
	if err != nil {
		if err == business.ErrPendingRefreshNotFound {
			s.writeStatusError(w, http.StatusNotFound, "pending refresh not found")
			return
		}
		s.logger.Error("Failed to get pending refresh", "pending_id", logging.SanitizeLogValue(req.PendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to get pending refresh")
		return
	}
	// The entry must belong to the device that just proved possession; another
	// device's pending ID is indistinguishable from an unknown one.
	if entry.DeviceID != deviceID || entry.TenantID != record.TenantID {
		s.writeStatusError(w, http.StatusNotFound, "pending refresh not found")
		return
	}

	switch entry.Status {
	case business.PendingRefreshStatusPending:
		if time.Now().UTC().After(entry.ExpiresAt) {
			s.writeStatusError(w, http.StatusNotFound, "pending refresh expired")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		if err := json.NewEncoder(w).Encode(RefreshCompleteResponse{Status: "queued", PendingID: entry.PendingID}); err != nil {
			s.logger.Error("Failed to encode refresh claim response", "error", logging.SanitizeLogValue(err.Error()))
		}
	case business.PendingRefreshStatusApproved:
		s.deliverApprovedRefresh(w, r, record, deviceID, entry, req.Provenance)
	case business.PendingRefreshStatusRejected:
		s.writeStatusError(w, http.StatusForbidden, "refresh rejected")
	default: // expired, claimed
		s.writeStatusError(w, http.StatusNotFound, "pending refresh not available")
	}
}

// deliverApprovedRefresh answers a claim with the certificate bundle of an approved
// refresh, once.
func (s *Server) deliverApprovedRefresh(w http.ResponseWriter, r *http.Request, record *business.StewardRecord, deviceID string, entry *business.PendingRefreshEntry, provenance map[string]string) {
	if len(entry.ClaimBundle) == 0 {
		s.writeStatusError(w, http.StatusInternalServerError, "approved refresh has no certificate bundle")
		return
	}
	// The certificate names the steward it was signed for. The device can belong to
	// another steward now, when it registered again.
	if !bundleIsForSteward(entry.ClaimBundle, record.ID) {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_claim_rejected",
			business.AuditResultDenied, business.AuditSeverityHigh,
			map[string]interface{}{"decision": "denied", "reason": "steward_mismatch", "pending_id": logging.SanitizeLogValue(entry.PendingID)})
		s.writeStatusError(w, http.StatusNotFound, "pending refresh not available")
		return
	}
	// The proof took time since the gate, so the record is read again before the bundle
	// is taken.
	if err := s.checkStoredStatus(r.Context(), record.ID); err != nil {
		s.answerFailedClaim(w, r, deviceID, entry.PendingID, err)
		return
	}
	// Compare-and-swap approved -> claimed: of two racing claims exactly one
	// receives the bundle; the other sees it as already collected.
	claimed, err := s.pendingRefreshStore.ClaimApprovedRefresh(r.Context(), entry.PendingID)
	if err != nil {
		s.logger.Error("Failed to mark refresh claimed", "pending_id", logging.SanitizeLogValue(entry.PendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to claim refresh")
		return
	}
	if !claimed {
		s.writeStatusError(w, http.StatusNotFound, "pending refresh not available")
		return
	}
	s.rebaselineProvenance(r.Context(), record, deviceID, entry.PendingID, provenance)
	s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
		business.AuditEventAuthentication, "refresh_claimed",
		business.AuditResultSuccess, business.AuditSeverityMedium,
		map[string]interface{}{"pending_id": logging.SanitizeLogValue(entry.PendingID)})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// #nosec G117 -- the stored bundle is the signed client certificate set
	// produced at approval; it carries no private key (Issue #3781).
	if _, err := w.Write(entry.ClaimBundle); err != nil {
		s.logger.Error("Failed to write refresh claim bundle", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// answerFailedClaim answers a claim whose steward could not be confirmed directly
// before the delivery: the refusal of the status check, 500 when the record
// cannot be read. The request stays approved in the second case.
func (s *Server) answerFailedClaim(w http.ResponseWriter, r *http.Request, deviceID, pendingID string, err error) {
	if s.refuseRefreshByError(w, r, err, deviceID, "refresh_claim_rejected",
		map[string]interface{}{"pending_id": logging.SanitizeLogValue(pendingID)}) {
		return
	}
	s.logger.Error("Failed to check the steward before the refresh claim",
		"pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
	s.writeStatusError(w, http.StatusInternalServerError, "failed to claim refresh")
}

// bundleIsForSteward reports whether the client certificate of a stored claim bundle
// was signed for stewardID. It reads the certificate, because a
// certificate-only bundle has no steward ID field.
func bundleIsForSteward(bundle []byte, stewardID string) bool {
	var resp RefreshCompleteResponse
	if err := json.Unmarshal(bundle, &resp); err != nil {
		return false
	}
	leaf, err := cert.ParseCertificateFromPEM([]byte(resp.ClientCert))
	return err == nil && leaf.Subject.CommonName == stewardID
}

// maxProvenanceAttrs and maxProvenanceValueLen bound a caller-supplied
// provenance map before it is stored as a baseline.
const (
	maxProvenanceAttrs    = 16
	maxProvenanceValueLen = 1024
)

// rebaselineProvenance records the attributes a steward presented when it
// collected an operator-approved refresh as its new provenance baseline. DNA
// fields are dropped; with no usable attributes the existing baseline is kept.
// A store failure is logged and audited but does not withhold the certificate
// the operator already approved.
func (s *Server) rebaselineProvenance(ctx context.Context, record *business.StewardRecord, deviceID, pendingID string, provenance map[string]string) {
	if len(provenance) == 0 || len(provenance) > maxProvenanceAttrs {
		return
	}
	bounded := make(map[string]string, len(provenance))
	for k, v := range provenance {
		if len(v) > maxProvenanceValueLen {
			continue
		}
		bounded[k] = v
	}
	attrs := registration.NormalizeProvenance(bounded)
	if attrs == nil {
		return
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		return
	}
	if err := s.stewardStore.SetStewardProvenance(ctx, record.ID, string(raw)); err != nil {
		s.logger.Error("Failed to re-baseline steward provenance", "steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
		s.emitRefreshAudit(ctx, deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "provenance_rebaseline_failed"})
		return
	}
	s.emitRefreshAudit(ctx, deviceID, record.TenantID,
		business.AuditEventSecurityEvent, "steward_provenance_rebaselined",
		business.AuditResultSuccess, business.AuditSeverityMedium,
		map[string]interface{}{"pending_id": logging.SanitizeLogValue(pendingID), "reason": "operator_approved_refresh"})
}

// handleRefreshByPolicy applies the per-tenant policy gate for non-archived stewards.
func (s *Server) handleRefreshByPolicy(
	w http.ResponseWriter, r *http.Request,
	record *business.StewardRecord, deviceID string,
	provenance map[string]string, csrPEM string, policy *business.RefreshPolicy,
) {
	switch policy.Mode {
	case "reject":
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSecurityEvent, "refresh_rejected",
			business.AuditResultDenied, business.AuditSeverityHigh,
			map[string]interface{}{"reason": "policy_reject", "decision": "rejected"})
		s.writeStatusError(w, http.StatusForbidden, "refresh rejected by tenant policy")

	case "auto_accept":
		// Only compare provenance when a baseline exists. A missing baseline (first
		// refresh after initial registration) is not evidence of device change —
		// the check is skipped and the cert is issued immediately.
		if record.LastProvenanceJSON != "" {
			pm := registration.ProvenanceMatcher{}
			result := pm.FuzzyMatch(registration.NormalizeStoredProvenance(record.LastProvenanceJSON), registration.NormalizeProvenance(provenance))
			if result.Score < registration.ProvenanceMatchThreshold {
				// Demote to require_approval (demote-only invariant).
				s.handleRefreshQueueEntry(w, r, record, deviceID, provenance, csrPEM,
					result.MatchedFields, result.TotalFields, "auto_accept_demoted")
				return
			}
		}
		// No stored provenance baseline, or sufficient provenance match: issue cert immediately.
		resp, _, err := s.buildRefreshResponse(r.Context(), record, csrPEM, false)
		if s.refuseRefreshByError(w, r, err, deviceID, "refresh_rejected", nil) {
			return
		}
		if err != nil {
			s.logger.Error("Failed to issue refresh certificate", "steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
			s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
				business.AuditEventSystemEvent, "refresh_error",
				business.AuditResultError, business.AuditSeverityMedium,
				map[string]interface{}{"reason": "cert_issuance_failed"})
			s.writeStatusError(w, http.StatusInternalServerError, "failed to issue certificate")
			return
		}
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventAuthentication, "refresh_cert_issued",
			business.AuditResultSuccess, business.AuditSeverityLow,
			map[string]interface{}{"decision": "approved", "reason": "auto_accept"})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// #nosec G117 -- authenticated refresh returns the signed client certificate;
		// no private key is ever generated or held by the controller for this
		// credential (Issue #3781).
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			s.logger.Error("Failed to encode refresh complete response", "error", logging.SanitizeLogValue(err.Error()))
		}

	default: // require_approval (and unknown modes)
		s.handleRefreshQueueEntry(w, r, record, deviceID, provenance, csrPEM, 0, 0, "require_approval")
	}
}

// handleRefreshQueueEntry writes a pending refresh record and responds with 202.
func (s *Server) handleRefreshQueueEntry(
	w http.ResponseWriter, r *http.Request,
	record *business.StewardRecord, deviceID string,
	_ map[string]string, csrPEM string, matchedFields, totalFields int, reason string,
) {
	if s.pendingRefreshStore == nil {
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "pending_store_unavailable"})
		s.writeStatusError(w, http.StatusServiceUnavailable, "pending refresh store unavailable")
		return
	}

	// One open request per device (Issue #4532): a steward that files a new
	// request (it lost its pending state, or its earlier request expired)
	// supersedes its own open one, so repeated re-admission attempts never grow
	// the approval queue.
	s.supersedeOpenRefreshes(r.Context(), deviceID, record.TenantID)

	pendingID := fmt.Sprintf("refresh-%d", time.Now().UnixNano())
	entry := &business.PendingRefreshEntry{
		PendingID:               pendingID,
		DeviceID:                deviceID,
		TenantID:                record.TenantID,
		SourceIP:                extractSourceIP(r, s.trustedProxies),
		CSRPEM:                  csrPEM,
		ProvenanceMatchedFields: matchedFields,
		ProvenanceTotalFields:   totalFields,
		Status:                  business.PendingRefreshStatusPending,
		CreatedAt:               time.Now().UTC(),
		ExpiresAt:               time.Now().UTC().Add(7 * 24 * time.Hour),
	}
	if err := s.pendingRefreshStore.AddPendingRefresh(r.Context(), entry); err != nil {
		s.logger.Error("Failed to add pending refresh", "steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
		s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
			business.AuditEventSystemEvent, "refresh_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"reason": "pending_store_write_failed"})
		s.writeStatusError(w, http.StatusInternalServerError, "failed to queue refresh request")
		return
	}
	if s.refuseStoredRefresh(w, r, record.ID, deviceID, pendingID, "", "refresh_rejected") {
		return
	}

	s.emitRefreshAudit(r.Context(), deviceID, record.TenantID,
		business.AuditEventAuthentication, "refresh_queued",
		business.AuditResultSuccess, business.AuditSeverityMedium,
		map[string]interface{}{
			"pending_id": pendingID,
			"decision":   "queued",
			"reason":     reason,
		})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	// #nosec G117 -- this queued response contains only status and pending ID; the
	// RefreshCompleteResponse type carries no private-key field at all (Issue #3781).
	if err := json.NewEncoder(w).Encode(RefreshCompleteResponse{
		Status:    "queued",
		PendingID: pendingID,
	}); err != nil {
		s.logger.Error("Failed to encode refresh queued response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// supersedeOpenRefreshes expires deviceID's open pending refreshes in tenantID.
// Best-effort: a failure leaves an extra entry for an operator to see, never a
// refusal of the new request.
func (s *Server) supersedeOpenRefreshes(ctx context.Context, deviceID, tenantID string) {
	s.expireRefreshes(ctx, deviceID, tenantID, business.PendingRefreshStatusPending)
}

// refreshExpiryTimeout bounds the work of expireDeviceRefreshes.
const refreshExpiryTimeout = 10 * time.Second

// expireDeviceRefreshes expires the pending and approved refresh requests of record's
// device in record.TenantID. record is a steward that was just deregistered, or that just
// left this tenant with a move; nil, or one without a device ID, has no requests. When
// another steward of the tenant that is not deregistered holds the device, the requests count as that
// steward's and stay. The steward's own change is stored by then, so the end of the HTTP
// request does not stop it. Best-effort: a failure is logged only.
func (s *Server) expireDeviceRefreshes(ctx context.Context, record *business.StewardRecord) {
	if s.pendingRefreshStore == nil || record == nil || record.DeviceID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshExpiryTimeout)
	defer cancel()
	holder, err := s.stewardStore.GetStewardByDeviceIDForTenant(ctx, record.DeviceID, record.TenantID)
	if err == nil && holder.Status != business.StewardStatusDeregistered {
		return
	}
	s.expireRefreshes(ctx, record.DeviceID, record.TenantID,
		business.PendingRefreshStatusPending, business.PendingRefreshStatusApproved)
}

// expireRefreshes sets deviceID's refresh requests in tenantID that are in one of
// the given statuses to expired. A failure is logged.
func (s *Server) expireRefreshes(ctx context.Context, deviceID, tenantID string, statuses ...string) {
	entries, err := s.pendingRefreshStore.ListPendingRefresh(ctx, tenantID)
	if err != nil {
		s.logger.Warn("Failed to list refresh requests to expire", "device_id", logging.SanitizeLogValue(deviceID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	for _, e := range entries {
		if e.DeviceID != deviceID || !slices.Contains(statuses, e.Status) {
			continue
		}
		s.expireRefresh(ctx, e.PendingID)
	}
}

// expireRefresh sets one refresh request to expired. A failure is logged.
func (s *Server) expireRefresh(ctx context.Context, pendingID string) {
	if err := s.pendingRefreshStore.UpdateRefreshStatus(ctx, pendingID, business.PendingRefreshStatusExpired); err != nil {
		s.logger.Warn("Failed to expire refresh request", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// buildRefreshClaimResponse is buildRefreshResponse for a refresh that an operator has approved,
// or for the completion of a repair that an operator has asked for.
func (s *Server) buildRefreshClaimResponse(ctx context.Context, record *business.StewardRecord, csrPEM string) (*RefreshCompleteResponse, string, error) {
	return s.buildRefreshResponse(ctx, record, csrPEM, true)
}

// buildRefreshResponse signs the steward-submitted CSR into a new mTLS
// certificate for a steward that has passed the registration-refresh gate
// (Issue #3781). Mirrors the cert issuance in buildClaimResponse — the
// controller never generates or sees a private key for this credential.
// The returned serial is non-empty whenever signing succeeded, even if a later
// step returned an error, so callers can audit the issuance regardless.
// The error is a *stewardStatusError when the stored status changed after the caller's
// check. The serial is empty when nothing was signed. The caller uses the certificate
// only when the error is nil. approved says that an operator has approved this refresh.
func (s *Server) buildRefreshResponse(ctx context.Context, record *business.StewardRecord, csrPEM string, approved bool) (*RefreshCompleteResponse, string, error) {
	if s.certManager == nil {
		return nil, "", fmt.Errorf("certificate manager not initialized")
	}

	issue, err := s.issueRefreshCertificate(ctx, record, csrPEM)
	issue.approved = approved
	clientCert, serial := issue.certificate, issue.serial
	if err != nil {
		return nil, serial, err
	}
	validityDays := s.clientCertValidityDays()

	caCert, err := s.certManager.GetCACertificate()
	if err != nil || len(caCert) == 0 {
		s.revokeUnusedCertificate(serial, "the CA certificate is not available")
		return nil, serial, fmt.Errorf("CA certificate unavailable: %w", err)
	}

	// A tampered steward renews so it never goes dark, but receives the new client
	// certificate and its issuer chain only: no CA, signing certificate, server
	// certificate, transport address or identity fields (Issue #5673). The
	// tampered state is never written here; only an operator restore or ban
	// clears it.
	// The gate read may be stale: re-check the durable record so a steward that
	// became tampered meanwhile also gets the narrow response.
	if record.Status == business.StewardStatusTampered || s.stewardIsTampered(ctx, record.ID) {
		if err := s.releaseRefreshCertificate(ctx, record, issue, s.checkStoredStatus(ctx, record.ID)); err != nil {
			return nil, serial, err
		}
		s.emitRefreshAudit(ctx, record.DeviceID, record.TenantID,
			business.AuditEventAuthentication, auditActionTamperRenewal,
			business.AuditResultSuccess, business.AuditSeverityHigh,
			map[string]interface{}{"steward_id": record.ID, "cert_serial": serial})
		s.logger.Info("Issued refresh certificate to tampered steward",
			"steward_id", logging.SanitizeLogValue(record.ID),
			"validity_days", validityDays)
		return &RefreshCompleteResponse{
			Status:      "approved",
			ClientCert:  string(clientCert.CertificatePEM),
			IssuerChain: string(clientCert.IssuerChainPEM),
		}, serial, nil
	}

	resp := &RefreshCompleteResponse{
		Status:      "approved",
		ClientCert:  string(clientCert.CertificatePEM),
		CACert:      string(caCert),
		IssuerChain: string(clientCert.IssuerChainPEM),
		StewardID:   record.ID,
		TenantID:    record.TenantID,
	}
	// Best-effort: a steward that still has its identity record keeps its stored
	// transport address when this is empty.
	if transportAddr, addrErr := s.getTransportAddress(); addrErr == nil {
		resp.TransportAddress = transportAddr
	}

	s.attachRefreshSigningCert(resp)

	if err := s.releaseRefreshCertificate(ctx, record, issue, s.restoreRegisteredStatusAfterRefresh(ctx, record)); err != nil {
		return nil, serial, err
	}

	s.logger.Info("Issued refresh certificate",
		"steward_id", logging.SanitizeLogValue(record.ID),
		"validity_days", validityDays)

	return resp, serial, nil
}

// attachRefreshSigningCert puts the current signing certificate and its issuer chain into resp.
func (s *Server) attachRefreshSigningCert(resp *RefreshCompleteResponse) {
	leafPEM, bundlePEM, err := s.currentSigningCertBundle()
	resp.SigningCert = string(bundlePEM)
	resp.ServerCert = string(leafPEM) // matches initial registration response field name
	if err != nil {
		s.logger.Warn("Refresh response lacks the signing certificate or its issuer chain",
			"steward_id", logging.SanitizeLogValue(resp.StewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// refreshIssue is the certificate of a refresh that is not handed out yet.
type refreshIssue struct {
	certificate *cert.Certificate
	serial      string // set whenever the signature succeeded, also when the certificate is not used
	rotation    int    // the count of the steward's rotations before the signature
	approved    bool   // an operator has approved the refresh
	locked      bool   // the refresh was accepted for a locked steward, which needs no approval
}

// claim lets the refresh name its certificate in the entry of the steward, in the state the entry
// has now. An approval takes away the mark that the next refresh needs one.
func (i refreshIssue) claim(entry *currentStewardCertificate) error {
	if entry.Rotation != i.rotation || entry.ApprovalRequired && !i.approved && !i.locked {
		return errStewardChangedDuringRefresh
	}
	if i.approved {
		entry.ApprovalRequired = false
	}
	return nil
}

// issueRefreshCertificate signs csrPEM for the steward of record, records the certificate and
// then checks that the steward is still the one the refresh was accepted for. In that order a
// revocation either finds the certificate or has changed the steward before the check. The
// caller names the certificate as the last one issued when nothing can withhold it any more
// (releaseRefreshCertificate).
func (s *Server) issueRefreshCertificate(ctx context.Context, record *business.StewardRecord, csrPEM string) (refreshIssue, error) {
	rotation, err := s.rotationCount(ctx, record.ID)
	issue := refreshIssue{rotation: rotation, locked: record.Status == business.StewardStatusTampered}
	if err != nil {
		return issue, err
	}
	clientCert, err := s.signRefreshCertificate(ctx, record.ID, csrPEM)
	if err != nil {
		return issue, err
	}
	issue.certificate, issue.serial = clientCert, clientCert.SerialNumber
	if err := s.recordSignedStewardCertificate(ctx, stewardCertificateOf(clientCert)); err != nil {
		return issue, err
	}
	err = s.checkRotationCount(ctx, record.ID, issue.rotation)
	if err == nil {
		err = s.checkRefreshStands(ctx, record)
	}
	if err != nil {
		s.revokeUnusedCertificate(issue.serial, "the steward changed while it was issued")
		return issue, err
	}
	return issue, nil
}

// releaseRefreshCertificate is the last step before a refresh hands out the certificate of issue.
// refusal is the answer of the last check of the steward. When it is nil, no rotation has started
// since the signature and no operator has revoked the certificate, the certificate is named as the
// last one issued to the steward. Otherwise it is withheld and revoked, and a steward that was archived when
// the refresh was accepted is archived again.
func (s *Server) releaseRefreshCertificate(ctx context.Context, record *business.StewardRecord, issue refreshIssue, refusal error) error {
	if refusal != nil {
		s.revokeUnusedCertificate(issue.serial, "the steward changed while it was issued")
		s.archiveAfterWithheldRefresh(ctx, record)
		return withSignedSerial(refusal, issue.serial)
	}
	revoked, err := s.certManager.IsRevoked(issue.serial)
	switch {
	case err != nil:
		s.revokeUnusedCertificate(issue.serial, "its revocation could not be read")
		err = fmt.Errorf("failed to read the revocation of the certificate: %w", err)
	case revoked:
		err = errRevokedDuringRefresh
	default:
		err = s.nameIssuedStewardCertificate(ctx, stewardCertificateOf(issue.certificate), issue.claim)
	}
	if err != nil {
		s.archiveAfterWithheldRefresh(ctx, record)
	}
	return err
}

// errStewardChangedDuringRefresh is returned when an operator rotated the steward's credentials or
// bound it to another device while its refresh ran. The steward asks again and gets the answer for
// its new state.
var errStewardChangedDuringRefresh = errors.New("the steward's credentials were rotated or it was bound to another device while the certificate was issued")

// errRevokedDuringRefresh is returned when an operator revoked the new certificate while the
// refresh ran.
var errRevokedDuringRefresh = errors.New("the certificate was revoked while it was issued")

// checkRotationCount reports errStewardChangedDuringRefresh when a rotation of the steward has
// started since the count was rotation.
func (s *Server) checkRotationCount(ctx context.Context, stewardID string, rotation int) error {
	current, err := s.rotationCount(ctx, stewardID)
	if err == nil && current != rotation {
		err = errStewardChangedDuringRefresh
	}
	return err
}

// checkRefreshStands compares the stored steward with record, the state the refresh was accepted for.
func (s *Server) checkRefreshStands(ctx context.Context, record *business.StewardRecord) error {
	current, err := s.stewardStore.GetSteward(ctx, record.ID)
	if err != nil {
		return fmt.Errorf("failed to read the steward record again: %w", err)
	}
	archived := current.Status == business.StewardStatusArchived && record.Status != business.StewardStatusArchived
	if archived || current.DeviceID != record.DeviceID || !bytes.Equal(current.IdentityKeyPub, record.IdentityKeyPub) {
		return errStewardChangedDuringRefresh
	}
	return nil
}

// signRefreshCertificate signs the public key of csrPEM into a client certificate for
// stewardID. The steward's durable record is read directly before the signature
// (checkStoredStatus).
func (s *Server) signRefreshCertificate(ctx context.Context, stewardID, csrPEM string) (*cert.Certificate, error) {
	csr, err := parseAndVerifyCSR(csrPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse refresh certificate signing request: %w", err)
	}
	if err := s.checkStoredStatus(ctx, stewardID); err != nil {
		return nil, err
	}
	clientCert, err := s.certManager.SignClientCertificateRequest(csr.PublicKey, &cert.ClientCertConfig{
		CommonName:   stewardID,
		Organization: "CFGMS Stewards",
		ClientID:     stewardID,
		ValidityDays: s.clientCertValidityDays(),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign client certificate: %w", err)
	}
	return clientCert, nil
}

// currentSigningCertBundle returns the current signing certificate alone and
// followed by its own issuer chain, the form push_signing_cert carries. The chain
// differs from the client certificate's when the intermediate CA was rotated after
// the signing certificate was issued, and the steward needs it to verify the leaf
// against its pinned root. When only the chain is unavailable it returns the leaf
// in both forms with the error.
func (s *Server) currentSigningCertBundle() (leafPEM, bundlePEM []byte, err error) {
	current, err := s.certManager.GetCurrentCertForPurpose(cert.PurposeSigning)
	if err != nil {
		return nil, nil, fmt.Errorf("current signing certificate: %w", err)
	}
	bundlePEM, _, err = s.certManager.ExportCertificate(current.SerialNumber, false, true)
	if err != nil {
		return current.CertificatePEM, current.CertificatePEM, fmt.Errorf("export signing certificate: %w", err)
	}
	return current.CertificatePEM, bundlePEM, nil
}

// restoreRegisteredStatusAfterRefresh promotes the steward of record back to
// registered after refresh certificate issuance, in the durable store and then in
// this node's registry entry. The durable store decides: the entry changes only when
// the record did. It returns a *stewardStatusError when the record did not change
// because of its status; any other failure is logged only.
func (s *Server) restoreRegisteredStatusAfterRefresh(ctx context.Context, record *business.StewardRecord) error {
	if s.stewardStore == nil {
		return nil
	}
	// This must be written to the PERSISTENT steward store, because the
	// registration-refresh lifecycle gate reads status via
	// stewardStore.GetStewardByDeviceID. Updating only the in-memory service registry
	// (below) leaves an admin-approved *archived* steward looking archived to the next
	// challenge, so it re-queues indefinitely and only converges via slow background
	// reconciliation (Issue #2098: TestFleetRegistrationRefresh/Archived).
	//
	// Never resurrect a revoked or deregistered record that changed after the
	// lifecycle gate read it (Issue #4851). An archived record is restored only when the
	// refresh was accepted for an archived steward.
	from := []business.StewardStatus{business.StewardStatusRegistered, business.StewardStatusActive,
		business.StewardStatusLost, business.StewardStatusDormant}
	if record.Status == business.StewardStatusArchived {
		from = append(from, business.StewardStatusArchived)
	}
	restored, err := s.stewardStore.TransitionStewardStatus(ctx, record.ID, business.StewardStatusRegistered, from...)
	if err != nil {
		s.logger.Warn("Failed to persist steward status after refresh cert issuance",
			"steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
	if !restored {
		var statusErr *stewardStatusError
		if errors.As(s.checkStoredStatus(ctx, record.ID), &statusErr) {
			return statusErr
		}
		return s.checkRefreshStands(ctx, record)
	}
	// A lock set since the transition stays in the entry too.
	if s.controllerService != nil && !s.stewardIsTampered(ctx, record.ID) {
		if err := s.controllerService.UpdateStewardStatus(record.ID, "registered"); err != nil {
			s.logger.Warn("Failed to update steward status after refresh cert issuance",
				"steward_id", logging.SanitizeLogValue(record.ID), "error", logging.SanitizeLogValue(err.Error()))
		}
	}
	return nil
}

// stewardIsTampered reports whether the durable record of stewardID is tampered.
// It fails closed: a read error reports true, so callers keep the tampered
// handling. Only a missing store reports false.
func (s *Server) stewardIsTampered(ctx context.Context, stewardID string) bool {
	if s.stewardStore == nil {
		return false
	}
	rec, err := s.stewardStore.GetSteward(ctx, stewardID)
	if err != nil || rec == nil {
		return true
	}
	return rec.Status == business.StewardStatusTampered
}

// ---- Admin request / response types -----------------------------------------

// AdminRefreshApproveRequest is the optional body for the admin approve endpoint.
type AdminRefreshApproveRequest struct {
	Reason string `json:"reason,omitempty"`
}

// AdminRefreshApproveResponse is returned by POST /api/v1/stewards/refresh/{pending_id}/approve.
type AdminRefreshApproveResponse struct {
	Status      string `json:"status"`
	PendingID   string `json:"pending_id"`
	ClientCert  string `json:"client_cert,omitempty"`
	CACert      string `json:"ca_cert,omitempty"`
	IssuerChain string `json:"issuer_chain,omitempty"`
	SigningCert string `json:"signing_cert,omitempty"`
}

// AdminRefreshRejectRequest is the body for the admin reject endpoint.
type AdminRefreshRejectRequest struct {
	Reason string `json:"reason,omitempty"`
}

// AdminRefreshPolicyRequest is the body for PUT /api/v1/tenants/{id}/refresh-policy.
type AdminRefreshPolicyRequest struct {
	Mode            string `json:"mode"`
	MaxDormancyDays *int   `json:"max_dormancy_days,omitempty"`
}

// AdminRefreshPolicyResponse is returned by GET /api/v1/tenants/{id}/refresh-policy.
type AdminRefreshPolicyResponse struct {
	TenantID        string `json:"tenant_id"`
	Mode            string `json:"mode"`
	MaxDormancyDays *int   `json:"max_dormancy_days,omitempty"`
}

// APIPendingRefreshEntry is the wire representation of a pending refresh entry.
type APIPendingRefreshEntry struct {
	PendingID string `json:"pending_id"`
	DeviceID  string `json:"device_id"`
	// Hostname is the steward-reported hostname for DeviceID within TenantID;
	// empty when the device is unknown. Untrusted — render as text only.
	Hostname                string    `json:"hostname"`
	TenantID                string    `json:"tenant_id"`
	SourceIP                string    `json:"source_ip"`
	ProvenanceMatchedFields int       `json:"provenance_matched_fields"`
	ProvenanceTotalFields   int       `json:"provenance_total_fields"`
	Status                  string    `json:"status"`
	CreatedAt               time.Time `json:"created_at"`
	ExpiresAt               time.Time `json:"expires_at"`
}

// pendingRefreshHostname resolves the steward hostname for a pending refresh
// entry. The lookup is scoped to the entry's own tenant, so a device_id shared
// with another tenant's steward never leaks that tenant's hostname. Returns ""
// when the store is unavailable or the device is unknown.
func (s *Server) pendingRefreshHostname(ctx context.Context, e *business.PendingRefreshEntry) string {
	if s.stewardStore == nil {
		return ""
	}
	record, err := s.stewardStore.GetStewardByDeviceIDForTenant(ctx, e.DeviceID, e.TenantID)
	if err != nil || record == nil {
		return ""
	}
	return record.Hostname
}

// ---- Admin handlers ----------------------------------------------------------

// handleListPendingRefreshes handles GET /api/v1/stewards/refresh/pending.
// Requires "refresh:list-pending" permission.
func (s *Server) handleListPendingRefreshes(w http.ResponseWriter, r *http.Request) {
	if s.pendingRefreshStore == nil {
		s.writeStatusError(w, http.StatusServiceUnavailable, "pending refresh store unavailable")
		return
	}

	// TenantID is always taken from the authenticated context for scoped callers;
	// unscoped admins may use the query param to filter. The store is read
	// unfiltered for a scoped caller and narrowed by the shared read decision: a
	// scoped caller sees its own tenant and every descendant, and a root caller
	// subject to the ADR-025 boundary sees only root-tenant and crossing-covered
	// entries (Issue #4715).
	readScope := s.tenantReadScope(r, "GET /api/v1/stewards/refresh/pending")
	tenantID := r.URL.Query().Get("tenant_id")
	if callerTenantScope(r).IsTenant() {
		tenantID = ""
	}

	entries, err := s.pendingRefreshStore.ListPendingRefresh(r.Context(), tenantID)
	if err != nil {
		s.logger.Error("Failed to list pending refreshes", "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to list pending refreshes")
		return
	}
	scoped := make([]*business.PendingRefreshEntry, 0, len(entries))
	for _, e := range entries {
		if readScope.Allows(e.TenantID) {
			scoped = append(scoped, e)
		}
	}
	entries = scoped
	readScope.LogSummary()

	out := make([]APIPendingRefreshEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, APIPendingRefreshEntry{
			PendingID:               e.PendingID,
			DeviceID:                e.DeviceID,
			Hostname:                s.pendingRefreshHostname(r.Context(), e),
			TenantID:                e.TenantID,
			SourceIP:                e.SourceIP,
			ProvenanceMatchedFields: e.ProvenanceMatchedFields,
			ProvenanceTotalFields:   e.ProvenanceTotalFields,
			Status:                  e.Status,
			CreatedAt:               e.CreatedAt,
			ExpiresAt:               e.ExpiresAt,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		s.logger.Error("Failed to encode pending refreshes", "error", err)
	}
}

// loadPendingRefreshForAdmin loads the pending refresh an admin decision names.
// It writes the 503, 404 or 500 response and reports false when the entry cannot
// be loaded; failLog is the log message for an unexpected store error.
func (s *Server) loadPendingRefreshForAdmin(w http.ResponseWriter, r *http.Request, pendingID, failLog string) (*business.PendingRefreshEntry, bool) {
	if s.pendingRefreshStore == nil {
		s.writeStatusError(w, http.StatusServiceUnavailable, "pending refresh store unavailable")
		return nil, false
	}

	entry, err := s.pendingRefreshStore.GetPendingRefreshByID(r.Context(), pendingID)
	if err != nil {
		if err == business.ErrPendingRefreshNotFound {
			s.writeStatusError(w, http.StatusNotFound, "pending refresh not found")
			return nil, false
		}
		s.logger.Error(failLog, "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to get pending refresh")
		return nil, false
	}
	return entry, true
}

// handleApproveRefresh handles POST /api/v1/stewards/refresh/{pending_id}/approve.
// Generates a cert bundle for the steward, stores it, sets status to approved, and
// emits an audit event. The cert bundle is returned to the caller and stored for
// delivery on the steward's next poll.
func (s *Server) handleApproveRefresh(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	pendingID := mux.Vars(r)["pending_id"]

	var req AdminRefreshApproveRequest
	_ = json.NewDecoder(r.Body).Decode(&req)

	entry, ok := s.loadPendingRefreshForAdmin(w, r, pendingID, "Failed to get pending refresh")
	if !ok {
		return
	}

	// Cross-tenant: a scoped caller may only approve refreshes within their tenant hierarchy.
	callerTenant := callerTenantFilter(r.Context())
	if callerTenant != "" { //architecture:allow-root-scope -- tenant-scoped callers only; a root caller passes authorizeTenantAccess below, refused as 404 like every other outcome
		if !s.tenantSubtreeContains(r.Context(), callerTenant, entry.TenantID) {
			// 404 to avoid disclosing existence of pending refreshes across tenants.
			s.writeStatusError(w, http.StatusNotFound, "pending refresh not found")
			return
		}
	}

	// ADR-025 Decision 1 root-scoped boundary (Issue #3303): the route path carries
	// {pending_id}, not a tenant ID, so requirePermission's extractBoundaryTenantFromRequest
	// returns "" and the middleware root-scoped crossing check is skipped entirely. Enforce
	// the boundary inline using the resolved entry.TenantID after the record is loaded.
	// Existence-oracle stance: all denial outcomes (no tenantManager, tenantAuthNeedsCrossing,
	// tenantAuthDenied) return 404 "pending refresh not found" — the same response as the
	// tenant-scoped case above and the ErrPendingRefreshNotFound path — so the endpoint never
	// discloses pending-refresh existence across tenant boundaries to a root-scoped caller.
	// "Root-scoped" is the boundary's own predicate (GlobalScope for an account-bound
	// principal, Issue #4337), so a bound root-scope caller without the marker is covered.
	if subjectToTenantCrossingBoundary(principal) {
		if s.tenantManager == nil {
			s.writeStatusError(w, http.StatusNotFound, "pending refresh not found")
			return
		}
		if s.authorizeTenantAccess(r.Context(), principal, entry.TenantID) != tenantAuthAllowed {
			s.writeStatusError(w, http.StatusNotFound, "pending refresh not found")
			return
		}
	}

	// Authorization above runs before the status check so an unauthorized caller
	// gets the same 404 for an entry in any status (Issue #5315).
	record, ok := s.approvableSteward(w, r, entry)
	if !ok {
		return
	}

	certResp, certSerial, err := s.buildRefreshClaimResponse(r.Context(), record, entry.CSRPEM)
	if certSerial != "" {
		// Audit the issuance before any fallible step that follows signing.
		issuedDetails := map[string]interface{}{
			"pending_id":  logging.SanitizeLogValue(pendingID),
			"device_id":   logging.SanitizeLogValue(entry.DeviceID),
			"tenant_id":   logging.SanitizeLogValue(entry.TenantID),
			"cert_serial": logging.SanitizeLogValue(certSerial),
		}
		s.emitOperatorAudit(r, principal, entry.TenantID, business.AuditEventAuthentication,
			"refresh_admin_cert_issued", "steward", entry.DeviceID,
			business.AuditResultSuccess, business.AuditSeverityHigh, issuedDetails)
	}
	if err != nil {
		s.answerFailedApproval(w, r, entry, err)
		return
	}

	// #nosec G117 -- the claim bundle is stored only in the pending-refresh
	// secure store for one-time authenticated retrieval; it is not logged.
	bundle, err := json.Marshal(certResp)
	if err != nil {
		s.logger.Error("Failed to marshal claim bundle", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "internal error serializing cert bundle")
		return
	}

	if !s.storeApprovedRefresh(w, r, record, entry, bundle, certSerial) {
		return
	}

	details := map[string]interface{}{
		"pending_id": logging.SanitizeLogValue(pendingID),
		"device_id":  logging.SanitizeLogValue(entry.DeviceID),
		"tenant_id":  logging.SanitizeLogValue(entry.TenantID),
		"decision":   "approved",
		"reason":     logging.SanitizeLogValue(req.Reason),
	}
	s.emitOperatorAudit(r, principal, entry.TenantID, business.AuditEventAuthentication,
		"refresh_admin_approved", "steward", entry.DeviceID,
		business.AuditResultSuccess, business.AuditSeverityHigh, details)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// #nosec G117 -- an authenticated administrator approved this delivery of the
	// signed client certificate; no private key is ever generated or held by the
	// controller for this credential (Issue #3781).
	if err := json.NewEncoder(w).Encode(AdminRefreshApproveResponse{
		Status:      "approved",
		PendingID:   pendingID,
		ClientCert:  certResp.ClientCert,
		CACert:      certResp.CACert,
		IssuerChain: certResp.IssuerChain,
		SigningCert: certResp.SigningCert,
	}); err != nil {
		s.logger.Error("Failed to encode approve response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// approvableSteward returns the steward whose pending refresh entry may be approved now.
// The caller has authorized entry.TenantID. On false the response has been written. The
// status check is the one of the challenge and complete paths.
func (s *Server) approvableSteward(w http.ResponseWriter, r *http.Request, entry *business.PendingRefreshEntry) (*business.StewardRecord, bool) {
	if s.stewardStore == nil {
		s.writeStatusError(w, http.StatusServiceUnavailable, "steward store unavailable")
		return nil, false
	}
	if entry.Status != business.PendingRefreshStatusPending {
		s.refuseEndedRefresh(w, r, entry)
		return nil, false
	}
	record, ok := s.loadStewardForApproval(w, r, entry)
	if !ok {
		return nil, false
	}
	if s.refuseRefreshByStatus(w, r, record, entry.DeviceID, "refresh_admin_approve_rejected",
		map[string]interface{}{"pending_id": logging.SanitizeLogValue(entry.PendingID)}) {
		return nil, false
	}
	return record, !s.refuseEarlierRegistration(w, r, record, entry)
}

// refuseEndedRefresh answers the approval of a refresh that is not pending: with the
// refusal of the status check when it applies to the device's steward, and 409 otherwise.
func (s *Server) refuseEndedRefresh(w http.ResponseWriter, r *http.Request, entry *business.PendingRefreshEntry) {
	record, err := s.stewardStore.GetStewardByDeviceIDForTenant(r.Context(), entry.DeviceID, entry.TenantID)
	if err == nil && s.refuseRefreshByStatus(w, r, record, entry.DeviceID, "refresh_admin_approve_rejected",
		map[string]interface{}{"pending_id": logging.SanitizeLogValue(entry.PendingID)}) {
		return
	}
	s.writeStatusError(w, http.StatusConflict, "refresh request is not in pending state")
}

// storeApprovedRefresh stores the certificate bundle of an approved refresh and marks
// the entry approved. On false the response has been written.
func (s *Server) storeApprovedRefresh(w http.ResponseWriter, r *http.Request, record *business.StewardRecord, entry *business.PendingRefreshEntry, bundle []byte, serial string) bool {
	pendingID := entry.PendingID
	// The certificate is current already, so a caller that goes away does not stop its delivery.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	if err := s.pendingRefreshStore.StoreClaimBundle(r.Context(), pendingID, bundle); err != nil {
		s.logger.Error("Failed to store claim bundle", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to store claim bundle")
		return false
	}
	if err := s.pendingRefreshStore.UpdateRefreshStatus(r.Context(), pendingID, business.PendingRefreshStatusApproved); err != nil {
		s.logger.Error("Failed to update refresh status to approved", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to update refresh status")
		return false
	}
	return !s.refuseStoredRefresh(w, r, record.ID, entry.DeviceID, pendingID, serial, "refresh_admin_approve_rejected")
}

// answerFailedApproval writes the response for an approval that issued no usable
// certificate: the refusal of the status check, or 500.
func (s *Server) answerFailedApproval(w http.ResponseWriter, r *http.Request, entry *business.PendingRefreshEntry, err error) {
	if s.refuseRefreshByError(w, r, err, entry.DeviceID, "refresh_admin_approve_rejected",
		map[string]interface{}{"pending_id": logging.SanitizeLogValue(entry.PendingID)}) {
		return
	}
	s.logger.Error("Failed to build refresh cert for approval", "pending_id", logging.SanitizeLogValue(entry.PendingID), "error", logging.SanitizeLogValue(err.Error()))
	s.emitRefreshAudit(r.Context(), entry.DeviceID, entry.TenantID,
		business.AuditEventSystemEvent, "refresh_admin_approve_error",
		business.AuditResultError, business.AuditSeverityMedium,
		map[string]interface{}{"pending_id": logging.SanitizeLogValue(entry.PendingID), "reason": "cert_issuance_failed"})
	s.writeStatusError(w, http.StatusInternalServerError, "failed to issue certificate")
}

// loadStewardForApproval loads the steward record that a pending refresh belongs to.
// The caller has authorized entry.TenantID. On false the response has been written.
func (s *Server) loadStewardForApproval(w http.ResponseWriter, r *http.Request, entry *business.PendingRefreshEntry) (*business.StewardRecord, bool) {
	// entry.TenantID is authorized by the caller (same-tenant/ancestor check and, for a
	// root-scoped caller, authorizeTenantAccess), so the lookup is tenant-scoped —
	// a device_id collision with a different tenant's steward can never be
	// returned here (Issue #4350).
	record, err := s.stewardStore.GetStewardByDeviceIDForTenant(r.Context(), entry.DeviceID, entry.TenantID)
	if err != nil {
		if err == business.ErrStewardNotFound {
			s.emitRefreshAudit(r.Context(), entry.DeviceID, entry.TenantID,
				business.AuditEventSystemEvent, "refresh_admin_approve_error",
				business.AuditResultError, business.AuditSeverityMedium,
				map[string]interface{}{"pending_id": logging.SanitizeLogValue(entry.PendingID), "reason": "steward_not_found"})
			s.writeStatusError(w, http.StatusNotFound, "steward not found")
			return nil, false
		}
		s.logger.Error("Failed to get steward for refresh approval", "device_id", logging.SanitizeLogValue(entry.DeviceID), "error", logging.SanitizeLogValue(err.Error()))
		s.emitRefreshAudit(r.Context(), entry.DeviceID, entry.TenantID,
			business.AuditEventSystemEvent, "refresh_admin_approve_error",
			business.AuditResultError, business.AuditSeverityMedium,
			map[string]interface{}{"pending_id": logging.SanitizeLogValue(entry.PendingID), "reason": "store_error"})
		s.writeStatusError(w, http.StatusInternalServerError, "failed to get steward")
		return nil, false
	}
	return record, true
}

// handleRejectRefresh handles POST /api/v1/stewards/refresh/{pending_id}/reject.
// Sets status to rejected and emits an audit event.
func (s *Server) handleRejectRefresh(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	pendingID := mux.Vars(r)["pending_id"]

	var req AdminRefreshRejectRequest
	_ = json.NewDecoder(r.Body).Decode(&req)

	entry, ok := s.loadPendingRefreshForAdmin(w, r, pendingID, "Failed to get pending refresh for rejection")
	if !ok {
		return
	}

	// Authorization runs before the status check so an unauthorized caller gets the
	// same 404 for an entry in any status (Issue #5315).
	// Cross-tenant: a scoped caller may only reject refreshes within their tenant hierarchy.
	if !s.isAuthorizedForTenant(r.Context(), callerTenantScope(r), entry.TenantID, "POST /api/v1/stewards/refresh/{pending_id}/reject") {
		s.writeStatusError(w, http.StatusNotFound, "pending refresh not found")
		return
	}

	if entry.Status != business.PendingRefreshStatusPending {
		s.writeStatusError(w, http.StatusConflict, "refresh request is not in pending state")
		return
	}

	if err := s.pendingRefreshStore.UpdateRefreshStatus(r.Context(), pendingID, business.PendingRefreshStatusRejected); err != nil {
		s.logger.Error("Failed to update refresh status to rejected", "pending_id", logging.SanitizeLogValue(pendingID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to update refresh status")
		return
	}

	details := map[string]interface{}{
		"pending_id": logging.SanitizeLogValue(pendingID),
		"device_id":  logging.SanitizeLogValue(entry.DeviceID),
		"tenant_id":  logging.SanitizeLogValue(entry.TenantID),
		"decision":   "rejected",
		"reason":     logging.SanitizeLogValue(req.Reason),
	}
	s.emitOperatorAudit(r, principal, entry.TenantID, business.AuditEventSecurityEvent,
		"refresh_admin_rejected", "steward", entry.DeviceID,
		business.AuditResultDenied, business.AuditSeverityMedium, details)

	w.WriteHeader(http.StatusOK)
}

// handleGetRefreshPolicy handles GET /api/v1/tenants/{tenant_path}/refresh-policy.
func (s *Server) handleGetRefreshPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := mux.Vars(r)["tenant_path"]

	// Cross-tenant: a scoped caller may only read policy for their own tenant hierarchy.
	callerTenant := callerTenantFilter(r.Context())
	if callerTenant != "" { //architecture:allow-root-scope -- tenant-path route; requirePermission's boundary gate applies the crossing to a root caller
		if !s.tenantSubtreeContains(r.Context(), callerTenant, tenantID) {
			s.writeStatusError(w, http.StatusNotFound, "tenant not found")
			return
		}
	}

	if s.refreshPolicyStore == nil {
		s.writeStatusError(w, http.StatusServiceUnavailable, "refresh policy store unavailable")
		return
	}

	policy, err := s.refreshPolicyStore.GetPolicy(r.Context(), tenantID)
	if err != nil {
		s.logger.Error("Failed to get refresh policy", "tenant_id", logging.SanitizeLogValue(tenantID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeStatusError(w, http.StatusInternalServerError, "failed to get refresh policy")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(AdminRefreshPolicyResponse{
		TenantID:        policy.TenantID,
		Mode:            policy.Mode,
		MaxDormancyDays: policy.MaxDormancyDays,
	}); err != nil {
		s.logger.Error("Failed to encode refresh policy", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// refreshPolicyChangeDetails builds the audit details of a refresh-policy write:
// the requested mode and dormancy and, when a policy already exists, the values it
// replaces. The caller has checked that refreshPolicyStore is set.
func (s *Server) refreshPolicyChangeDetails(ctx context.Context, tenantID string, req AdminRefreshPolicyRequest) map[string]interface{} {
	details := map[string]interface{}{
		"tenant_id": tenantID,
		"new_mode":  req.Mode,
	}
	if req.MaxDormancyDays != nil {
		details["new_max_dormancy_days"] = *req.MaxDormancyDays
	}
	if old, getErr := s.refreshPolicyStore.GetPolicy(ctx, tenantID); getErr == nil && old != nil {
		details["old_mode"] = old.Mode
		if old.MaxDormancyDays != nil {
			details["old_max_dormancy_days"] = *old.MaxDormancyDays
		}
	}
	return details
}

// handleSetRefreshPolicy handles PUT /api/v1/tenants/{tenant_path}/refresh-policy.
func (s *Server) handleSetRefreshPolicy(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	tenantID := mux.Vars(r)["tenant_path"]

	// Cross-tenant: a scoped caller may only write policy for their own tenant hierarchy.
	callerTenant := callerTenantFilter(r.Context())
	if callerTenant != "" { //architecture:allow-root-scope -- tenant-path route; requirePermission's boundary gate applies the crossing to a root caller
		if !s.tenantSubtreeContains(r.Context(), callerTenant, tenantID) {
			s.writeStatusError(w, http.StatusNotFound, "tenant not found")
			return
		}
	}

	var req AdminRefreshPolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeStatusError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	switch req.Mode {
	case "auto_accept", "require_approval", "reject":
	default:
		s.writeStatusError(w, http.StatusBadRequest, "invalid mode: must be auto_accept, require_approval, or reject")
		return
	}

	if s.refreshPolicyStore == nil {
		s.writeStatusError(w, http.StatusServiceUnavailable, "refresh policy store unavailable")
		return
	}

	policy := &business.RefreshPolicy{
		TenantID:        tenantID,
		Mode:            req.Mode,
		MaxDormancyDays: req.MaxDormancyDays,
	}
	details := s.refreshPolicyChangeDetails(r.Context(), tenantID, req)
	if err := s.refreshPolicyStore.SetPolicy(r.Context(), policy); err != nil {
		s.logger.Error("Failed to set refresh policy", "tenant_id", logging.SanitizeLogValue(tenantID), "error", logging.SanitizeLogValue(err.Error()))
		s.emitOperatorAudit(r, principal, tenantID, business.AuditEventConfiguration,
			"refresh_policy.changed", "refresh_policy", tenantID,
			business.AuditResultFailure, business.AuditSeverityHigh, details)
		s.writeStatusError(w, http.StatusInternalServerError, "failed to set refresh policy")
		return
	}

	s.emitOperatorAudit(r, principal, tenantID, business.AuditEventConfiguration,
		"refresh_policy.changed", "refresh_policy", tenantID,
		business.AuditResultSuccess, business.AuditSeverityHigh, details)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(AdminRefreshPolicyResponse{
		TenantID:        tenantID,
		Mode:            req.Mode,
		MaxDormancyDays: req.MaxDormancyDays,
	}); err != nil {
		s.logger.Error("Failed to encode refresh policy response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// unauthenticatedRefreshActor is the fixed audit actor for refresh events
// emitted before the steward record is resolved.
const unauthenticatedRefreshActor = "unauthenticated-refresh"

// emitUnauthenticatedRefreshAudit records a refresh audit event for a request
// whose device could not be resolved. Nothing the caller supplied is trusted
// as identity: the event lands in the system tenant under a fixed actor, and the
// asserted device ID and tenant are carried only as sanitized detail fields.
func (s *Server) emitUnauthenticatedRefreshAudit(
	ctx context.Context,
	assertedDeviceID, assertedTenantID string,
	eventType business.AuditEventType,
	action string,
	result business.AuditResult,
	severity business.AuditSeverity,
	extras map[string]interface{},
) {
	if s.auditManager == nil {
		return
	}
	b := audit.NewEventBuilder().
		Tenant(audit.SystemTenantID).
		Type(eventType).
		Action(action).
		User(unauthenticatedRefreshActor, business.AuditUserTypeSystem).
		Resource("steward", "unresolved", "").
		Result(result).
		Severity(severity).
		Detail("asserted_device_id", logging.SanitizeLogValue(assertedDeviceID)).
		Detail("asserted_tenant_id", logging.SanitizeLogValue(assertedTenantID))
	for k, v := range extras {
		b = b.Detail(k, v)
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	if err := s.auditManager.RecordEvent(auditCtx, b); err != nil {
		s.logger.Warn("Failed to emit refresh audit event", "error", logging.SanitizeLogValue(err.Error()), "action", action)
	}
}

// emitRefreshAudit records a registration-refresh audit event.
// It is a no-op when auditManager is nil.
// Must be called BEFORE WriteHeader on every code path.
func (s *Server) emitRefreshAudit(
	ctx context.Context,
	deviceID, tenantID string,
	eventType business.AuditEventType,
	action string,
	result business.AuditResult,
	severity business.AuditSeverity,
	extras map[string]interface{},
) {
	if s.auditManager == nil {
		return
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(eventType).
		Action(action).
		User(deviceID, business.AuditUserTypeSystem).
		Resource("steward", deviceID, "").
		Result(result).
		Severity(severity).
		Detail("device_id", deviceID).
		Detail("tenant_id", tenantID)
	for k, v := range extras {
		b = b.Detail(k, v)
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	if err := s.auditManager.RecordEvent(auditCtx, b); err != nil {
		s.logger.Warn("Failed to emit refresh audit event", "error", logging.SanitizeLogValue(err.Error()), "action", action)
	}
}
