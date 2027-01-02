// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #3695: WebAuthn operator-payload signing — lets a browser-only operator (no mTLS
// bundle) sign an operatorpayload.Envelope (ADR-021 Amendment 2 cross-reference).
//
// Routes (operator-payload:sign permission, AssuranceStrong minimum):
//
//	POST /api/v1/operator-payload/sign/begin
//	     Resolves Targets via the same tenant-scoped selector resolution as
//	     POST /api/v1/fleet/resolve, builds the Envelope (server fills Nonce + ExpiresAt),
//	     computes operatorpayload.ChallengeHash(envelope) — sha256 over a domain-separated
//	     preimage, never over bare CanonicalBytes — and issues a WebAuthn assertion
//	     challenge equal to that hash, so a successful assertion is a signature over the
//	     exact envelope, not an unrelated proof-of-presence value collected elsewhere.
//
//	POST /api/v1/operator-payload/sign/finish
//	     Verifies the authenticator assertion against the server-stored envelope/challenge,
//	     applying the same single-use-session and sign-count-advancement discipline as
//	     handleStepUpFinish (handlers_webauthn_elevate.go), and returns the signed envelope:
//	     the envelope, its hash, and the raw assertion (authenticatorData, clientDataJSON,
//	     signature, credential ID).
//
// This is a distinct operation from step-up elevation: it never changes a session's
// assurance level, and it never dispatches or executes anything — it only produces a
// signed envelope for a caller (S8, out of scope here) to submit for execution.
//
// Security properties enforced here (mirroring handlers_webauthn_elevate.go):
//   - Session bound: the pending ceremony is keyed by web session ID, never by account or
//     username, so a second concurrent browser tab cannot consume another tab's ceremony.
//   - Server-side credential resolution: the account is loaded from context principal ID —
//     never from a client-supplied username or credential hint. A forged assertion signed
//     by a WebAuthn key not registered to the authenticated caller's own account is rejected
//     because ValidateLogin only trusts credentials already stored on that account.
//   - Single-use challenge: the sign session is deleted (LoadAndDelete) at the start of
//     every finish call, preventing replay of a captured begin response.
//   - Sign-count advancement: if either the stored or response sign count is nonzero, the
//     response count must strictly exceed the stored count (W3C WebAuthn §7.2 step 21).
//   - Per-session and per-IP throttle with backoff (no hard lockout), reusing
//     elevateBackoff's schedule.
//   - Nonce generation is crypto/rand only (generateOperatorPayloadSignNonce) — never a
//     counter, timestamp, or UUID — so two begin calls for an otherwise-identical envelope
//     always produce different challenges.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// operatorPayloadSignNonceBytes is the raw byte length of the server-generated nonce
// (Issue #3695 AC): read from crypto/rand at the call site in
// generateOperatorPayloadSignNonce below, never a counter/timestamp/UUID. 32 bytes matches
// protocol.CreateChallenge's own randomness budget and comfortably exceeds the 16-byte AC floor.
const operatorPayloadSignNonceBytes = 32

// operatorPayloadSignExpiryTTL bounds how long a signed envelope remains valid for a
// downstream execution consumer (S8) to submit. Independent of webAuthnSessionTTL, which
// bounds the pending *ceremony* (begin→finish) instead.
const operatorPayloadSignExpiryTTL = 5 * time.Minute

// operatorPayloadSignThrottleKeyPrefix namespaces recordSignFailure/checkSignThrottle's
// keys within s.rateCounterStore's shared table (Issue #3896), so this throttle's
// "session:<id>"/"ip:<addr>" keys never collide with an unrelated counter sharing
// the same store.
const operatorPayloadSignThrottleKeyPrefix = "operator-payload-sign:"

// operatorPayloadSignThrottleWindow is the fixed window the shared counter tracks
// failures within when s.rateCounterStore is set (Issue #3896). Sized to comfortably
// exceed elevateBackoff's longest cooldown tier (10 minutes) so a determined attacker
// cannot outlast the window mid-schedule and reset back to an unthrottled count.
const operatorPayloadSignThrottleWindow = 15 * time.Minute

// generateOperatorPayloadSignNonce returns a hex-encoded nonce read directly from
// crypto/rand — never a counter, timestamp, or UUID (Issue #3695 AC: asserted directly
// against this call site by TestGenerateOperatorPayloadSignNonce_SourceUsesCryptoRand).
func generateOperatorPayloadSignNonce() (string, error) {
	buf := make([]byte, operatorPayloadSignNonceBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// OperatorPayloadSignBeginRequest is the JSON body for POST /api/v1/operator-payload/sign/begin.
type OperatorPayloadSignBeginRequest struct {
	// Selector is a features/controller/fleet/selector expression resolved server-side into the frozen
	// Envelope.Targets list — never accepted as a pre-resolved target list from the client.
	Selector string `json:"selector"`
	Content  []byte `json:"content"`
	Shell    string `json:"shell"`
	// ExecutionContext is the account the script runs as: "system", "logged_in_user" or
	// empty. It is bound into the signed Envelope so the steward can compare it with the
	// delivered command.
	ExecutionContext string `json:"execution_context,omitempty"`
	// LibraryRun, when set, asks for a person's signature over one run now of a
	// library script (Epic #6900) instead of an inline payload: Content and Shell
	// must then be empty, and the server builds them (signLibraryRunPayload).
	LibraryRun *OperatorPayloadSignLibraryRun `json:"library_run,omitempty"`

	// runTenant is set by the server, never decoded: the run tenant of a library_run
	// (the tenant the execute names with ?tenant=, or the caller's), in which the
	// selector resolves (runTenantTargets).
	runTenant string
}

// OperatorPayloadSignLibraryRun names a run now of a library script to sign: the
// script, the exact version and the parameter values given as run inputs. The
// version resolves as POST /api/v1/workflows/script-run-<id>/execute resolves it,
// with the same ?tenant= and ?origin= addressing.
type OperatorPayloadSignLibraryRun struct {
	ScriptID   string            `json:"script_id"`
	Version    string            `json:"version"`
	Parameters map[string]string `json:"parameters,omitempty"`
}

// OperatorPayloadSignedEnvelope is the JSON view of an operatorpayload.Envelope returned to
// the caller — identical field set to what was hashed into the WebAuthn challenge.
type OperatorPayloadSignedEnvelope struct {
	Content          []byte    `json:"content"`
	Shell            string    `json:"shell"`
	Targets          []string  `json:"targets"`
	Nonce            string    `json:"nonce"`
	ExpiresAt        time.Time `json:"expires_at"`
	ExecutionContext string    `json:"execution_context,omitempty"`
}

func toSignedEnvelopeView(e operatorpayload.Envelope) OperatorPayloadSignedEnvelope {
	return OperatorPayloadSignedEnvelope{
		Content:          e.Content,
		Shell:            e.Shell,
		Targets:          e.Targets,
		Nonce:            e.Nonce,
		ExpiresAt:        e.ExpiresAt,
		ExecutionContext: e.ExecutionContext,
	}
}

// OperatorPayloadSignBeginResponse is the JSON response from POST /api/v1/operator-payload/sign/begin.
type OperatorPayloadSignBeginResponse struct {
	Assertion    *protocol.CredentialAssertion `json:"assertion"`
	Envelope     OperatorPayloadSignedEnvelope `json:"envelope"`
	EnvelopeHash string                        `json:"envelope_hash"` // hex operatorpayload.ChallengeHash(envelope); == assertion.publicKey.challenge
}

// OperatorPayloadSignFinishResponse is the JSON response from POST /api/v1/operator-payload/sign/finish.
type OperatorPayloadSignFinishResponse struct {
	Envelope     OperatorPayloadSignedEnvelope `json:"envelope"`
	EnvelopeHash string                        `json:"envelope_hash"`
	// Raw assertion fields (Issue #3695 AC) — the caller needs these to hand the signed
	// envelope to a downstream execution consumer (S8) that verifies the assertion itself.
	AuthenticatorData []byte `json:"authenticator_data"`
	ClientDataJSON    []byte `json:"client_data_json"`
	Signature         []byte `json:"signature"`
	CredentialID      []byte `json:"credential_id"`
}

// handleOperatorPayloadSignBegin handles POST /api/v1/operator-payload/sign/begin.
//
// Resolves req.Selector to a frozen Targets list via the same tenant-scoped resolution as
// handleResolveSelector (resolveSelectorFilter), builds the Envelope with a server-generated
// Nonce and ExpiresAt, and issues a WebAuthn assertion challenge equal to
// operatorpayload.ChallengeHash(envelope) — so finishing the ceremony proves
// possession of a registered WebAuthn key AND signs this exact envelope in one step.
//
// Gated by the "operator-payload:sign" permission (requirePermission, registered by Issue
// #3687 at {Min: session.AssuranceStrong}) before this handler ever runs.
func (s *Server) handleOperatorPayloadSignBegin(w http.ResponseWriter, r *http.Request) {

	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	principal, sessID, acct, ok := s.loadCeremonyAccount(w, r, "Operator-payload sign begin", signSessionRequiredMsg)
	if !ok {
		return
	}
	// Issue #6143: only credentials the software-authenticator policy permits.
	permitted, _ := s.permittedAccountView(r.Context(), acct)
	if len(permitted.Credentials) == 0 {
		s.writeErrorResponse(w, http.StatusConflict,
			"No WebAuthn credentials registered — enroll a passkey first", "NO_CREDENTIALS")
		return
	}

	req, ok := s.decodeSignBeginRequest(w, r)
	if !ok {
		return
	}

	envelope, ok := s.buildSignEnvelope(w, r, principal, req, "POST /api/v1/operator-payload/sign/begin")
	if !ok {
		return
	}
	targets := envelope.Targets

	// Domain-separated challenge preimage (operatorpayload.ChallengeHash): the hash is
	// taken over a tagged message, never over bare CanonicalBytes, so an assertion
	// collected during any other ceremony at this relying party cannot be replayed as an
	// operator-payload authorization. The steward recomputes the identical value.
	hash, err := operatorpayload.ChallengeHash(envelope)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_ENVELOPE")
		return
	}

	user := buildWebauthnUser(permitted)

	assertion, sessionData, err := wa.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithChallenge(hash[:]))
	if err != nil {
		s.logger.Error("Operator-payload sign begin: BeginLogin failed",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to begin sign ceremony", "WEBAUTHN_BEGIN_ERROR")
		return
	}

	if out := s.putPayloadSignSession(r.Context(), sessID, &operatorPayloadSignSession{
		data:      *sessionData,
		expires:   time.Now().Add(webAuthnSessionTTL),
		accountID: principal.ID,
		envelope:  envelope,
		hash:      hash,
	}); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return
	}

	s.logger.Info("WebAuthn operator-payload sign ceremony started",
		"principal_id", logging.SanitizeLogValue(principal.ID),
		"session_id", logging.SanitizeLogValue(sessID),
		"target_count", len(targets))

	s.writeResponse(w, http.StatusOK, OperatorPayloadSignBeginResponse{
		Assertion:    assertion,
		Envelope:     toSignedEnvelopeView(envelope),
		EnvelopeHash: hex.EncodeToString(hash[:]),
	})
}

// buildSignEnvelope builds the envelope a person signs for req: Targets resolved
// from req.Selector (signEnvelopeTargets: for an inline payload the same
// tenant-scoped resolution as POST /api/v1/fleet/resolve, for a library run the run
// tenant's devices only), each matched steward's tenant authorized for the caller
// (route names the request in the audit), the tenant's blast-radius bound applied
// (the run tenant's for a library run), a server-generated Nonce and the ExpiresAt
// the server sets. It writes the refusal and returns false.
func (s *Server) buildSignEnvelope(w http.ResponseWriter, r *http.Request, principal *Principal, req OperatorPayloadSignBeginRequest,
	route string) (operatorpayload.Envelope, bool) {
	results, ok := s.signEnvelopeTargets(w, r, req, route)
	if !ok {
		return operatorpayload.Envelope{}, false
	}
	if len(results) == 0 {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"selector matched no stewards", "NO_TARGETS_MATCHED")
		return operatorpayload.Envelope{}, false
	}
	// The signed envelope authorizes a payload on every matched steward: each
	// one's tenant must pass the caller's tenant decision, crossing included,
	// before the target list is frozen into it (Issue #4665).
	if !s.authorizeFleetTargets(w, r, results, route) {
		return operatorpayload.Envelope{}, false
	}
	targets := make([]string, 0, len(results))
	for _, res := range results {
		targets = append(targets, res.ID)
	}

	// Blast-radius bound (Issue #3698): a hard reject where Targets is resolved and
	// frozen into the envelope that gets signed, before any signing credential
	// exists (the person has not signed yet), so the audit record for a rejection
	// here carries no credential_id: an operator attempting to exceed the bound is
	// itself the signal, whichever credential they would have used. The route that
	// consumes the signature applies the bound again.
	// A library run is bounded by its run tenant's bound, as its execute is.
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	if req.runTenant != "" {
		tenantID = req.runTenant
	}
	if maxTargets := s.resolveMaxTargetsForTenant(r.Context(), tenantID); len(targets) > maxTargets {
		s.emitOperatorPayloadDispatchAudit(r.Context(), tenantID, principal.ID, payloadOf(operatorpayload.Envelope{Content: req.Content, Shell: req.Shell}),
			"", targets, "", business.AuditResultDenied,
			fmt.Sprintf("resolved target count %d exceeds tenant bound of %d", len(targets), maxTargets))
		s.writeErrorResponse(w, http.StatusBadRequest,
			fmt.Sprintf("resolved target count %d exceeds the maximum of %d targets allowed for this tenant", len(targets), maxTargets),
			"BLAST_RADIUS_EXCEEDED")
		return operatorpayload.Envelope{}, false
	}

	nonce, err := generateOperatorPayloadSignNonce()
	if err != nil {
		s.logger.Error("Operator-payload envelope: nonce generation failed",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to generate nonce", "NONCE_ERROR")
		return operatorpayload.Envelope{}, false
	}

	return operatorpayload.Envelope{
		Content:          req.Content,
		Shell:            req.Shell,
		Targets:          targets,
		Nonce:            nonce,
		ExpiresAt:        time.Now().Add(operatorPayloadSignExpiryTTL),
		ExecutionContext: req.ExecutionContext,
	}, true
}

// handleOperatorPayloadSignFinish handles POST /api/v1/operator-payload/sign/finish.
//
// Verifies the authenticator assertion response against the server-stored envelope/challenge
// using the same single-use-session and sign-count-advancement discipline as
// handleStepUpFinish, then returns the signed envelope alongside the raw assertion fields.
//
// A per-session and per-IP throttle with exponential backoff guards against brute-force
// attempts, reusing elevateBackoff's schedule via s.operatorPayloadSignThrottle.
func (s *Server) handleOperatorPayloadSignFinish(w http.ResponseWriter, r *http.Request) {

	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	principal, sessID, acct, ok := s.loadCeremonyAccount(w, r, "Operator-payload sign finish", signSessionRequiredMsg)
	if !ok {
		return
	}

	pending, ok := s.takeSignPending(w, r, sessID, principal.ID)
	if !ok {
		return
	}

	sourceIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	ipKey := s.clientIPKey(r) // Issue #4573: trusted-proxy-aware, IPv6 /64-bucketed

	if s.signThrottled(w, sessID, ipKey, sourceIP) {
		return
	}

	// Issue #6143: acct stays the full record for the sign-count persist below.
	permitted, _ := s.permittedAccountView(r.Context(), acct)
	user := buildWebauthnUser(permitted)

	body, err := readAllAndClose(r)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Failed to read request body", "INVALID_BODY")
		return
	}

	parsedResponse, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		s.logger.Warn("Operator-payload sign finish: failed to parse assertion",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"session_id", logging.SanitizeLogValue(sessID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.recordSignFailures(sessID, ipKey)
		s.writeErrorResponse(w, http.StatusBadRequest,
			"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return
	}

	// Full server-side assertion verification: challenge (against the server-stored session
	// value, never the client-echoed field), origin, RP-ID, and ECDSA/RS256 signature. Only
	// credentials already stored on this account (server-resolved via principal.ID) are
	// trusted, so an assertion signed by a key not registered to the caller is rejected here
	// regardless of how plausible the accompanying envelope looks.
	credential, err := wa.ValidateLogin(user, pending.data, parsedResponse)
	if err != nil {
		s.logger.Warn("Operator-payload sign finish: assertion verification failed",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"session_id", logging.SanitizeLogValue(sessID),
			"source_ip", logging.SanitizeLogValue(sourceIP),
			"error", logging.SanitizeLogValue(err.Error()))
		s.recordSignFailures(sessID, ipKey)
		s.auditSignFinishFailure(r.Context(), acct, principal.ID, pending, parsedResponse.RawID)
		s.writeErrorResponse(w, http.StatusBadRequest,
			"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return
	}

	// Sign-count advancement check (W3C WebAuthn §7.2 step 21) — identical discipline to
	// handleStepUpFinish.
	newSignCount := credential.Authenticator.SignCount
	storedCount := storedSignCount(acct, credential.ID)
	if !signCountAdvances(storedCount, newSignCount) {
		s.logger.Warn("Operator-payload sign finish: sign count not advancing — potential authenticator clone",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"session_id", logging.SanitizeLogValue(sessID),
			"stored_count", storedCount,
			"response_count", newSignCount)
		s.recordSignFailures(sessID, ipKey)
		s.auditSignFinishFailure(r.Context(), acct, principal.ID, pending, credential.ID)
		s.writeErrorResponse(w, http.StatusBadRequest,
			"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return
	}

	// Persist the advanced sign count; non-fatal on failure (see persistAdvancedSignCount).
	s.persistAdvancedSignCount(r.Context(), acct, credential.ID, newSignCount, principal.ID, "Operator-payload sign finish")

	s.logger.Info("WebAuthn operator-payload sign successful",
		"principal_id", logging.SanitizeLogValue(principal.ID),
		"session_id", logging.SanitizeLogValue(sessID),
		"credential_id", logging.SanitizeLogValue(string(credential.ID)),
		"source_ip", logging.SanitizeLogValue(sourceIP))

	// Audit the completed sign (Issue #3698): the blast-radius bound already gated
	// Targets at begin, so a signed envelope reaching this point has always passed it —
	// this record is the "accepted" half of the dispatch trail for the WebAuthn path,
	// now naming the concrete credential the begin-time rejection could not.
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	s.emitOperatorPayloadDispatchAudit(r.Context(), tenantID, principal.ID, payloadOf(pending.envelope),
		hex.EncodeToString(credential.ID), pending.envelope.Targets, "", business.AuditResultSuccess, "",
		auditDetail{Key: "execution_context", Value: pending.envelope.ExecutionContext})

	s.writeResponse(w, http.StatusOK, OperatorPayloadSignFinishResponse{
		Envelope:          toSignedEnvelopeView(pending.envelope),
		EnvelopeHash:      hex.EncodeToString(pending.hash[:]),
		AuthenticatorData: []byte(parsedResponse.Raw.AssertionResponse.AuthenticatorData),
		ClientDataJSON:    []byte(parsedResponse.Raw.AssertionResponse.ClientDataJSON),
		Signature:         []byte(parsedResponse.Raw.AssertionResponse.Signature),
		CredentialID:      parsedResponse.RawID,
	})
}

// takeSignPending loads and unconditionally deletes the pending sign session (single-use
// enforcement), requires that the principal that began the ceremony is the one finishing it
// (bind at begin, check at finish) and that it has not expired. On refusal it writes the
// response and returns ok=false.
func (s *Server) takeSignPending(w http.ResponseWriter, r *http.Request, sessID, principalID string) (*operatorPayloadSignSession, bool) {
	pending, out := s.takePayloadSignSession(r.Context(), sessID)
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return nil, false
	}
	if out != ceremonyOK || (pending.accountID != "" && pending.accountID != principalID) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active sign session — call begin first", "NO_ACTIVE_SIGN_SESSION")
		return nil, false
	}
	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Sign session expired — restart with begin", "SESSION_EXPIRED")
		return nil, false
	}
	return pending, true
}

// auditSignFinishFailure records a sign assertion that did not verify when the credential
// it named is a CFGMS software authenticator (Issue #6144): denied when the policy refuses
// it, failed otherwise. The event is the dispatch event the success path writes.
func (s *Server) auditSignFinishFailure(ctx context.Context, acct *account, principalID string, pending *operatorPayloadSignSession, credentialID []byte) {
	tenantID, _ := ctx.Value(ctxkeys.TenantID).(string)
	s.auditDispatchCredentialFailure(ctx, acct, tenantID, principalID, payloadOf(pending.envelope), credentialID,
		pending.envelope.Targets, auditDetail{Key: "execution_context", Value: pending.envelope.ExecutionContext})
}

// signSessionRequiredMsg is the 400 message for a sign request without a web session.
const signSessionRequiredMsg = "Operator-payload signing requires a cookie-authenticated web session"

// loadCeremonyAccount resolves the caller's principal, cookie-session ID and full
// account record shared by the sign and step-up handlers. On any failure it writes the
// response and returns ok=false. op names the handler in log lines; sessionRequiredMsg
// is the 400 message when the request is not cookie-authenticated.
func (s *Server) loadCeremonyAccount(w http.ResponseWriter, r *http.Request, op, sessionRequiredMsg string) (principal *Principal, sessID string, acct *account, ok bool) {
	principal, _ = r.Context().Value(principalContextKey).(*Principal)
	if principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"Authentication required", "AUTHENTICATION_REQUIRED")
		return nil, "", nil, false
	}

	sessID, _ = r.Context().Value(webSessionIDContextKey).(string)
	if sessID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			sessionRequiredMsg, "SESSION_REQUIRED")
		return nil, "", nil, false
	}

	acct, err := s.getAccountByID(r.Context(), principal.ID)
	if err != nil {
		s.logger.Error(op+": failed to load account",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to load account", "STORE_ERROR")
		return nil, "", nil, false
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusNotFound,
			"Account not found", "ACCOUNT_NOT_FOUND")
		return nil, "", nil, false
	}
	return principal, sessID, acct, true
}

// decodeSignBeginRequest decodes and validates the sign begin request body; for a
// library_run it also builds the content and shell (libraryRunSignRequest). On any
// failure it writes the response and returns ok=false.
func (s *Server) decodeSignBeginRequest(w http.ResponseWriter, r *http.Request) (req OperatorPayloadSignBeginRequest, ok bool) {
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return req, false
	}
	if req.LibraryRun != nil {
		return s.libraryRunSignRequest(w, r, req)
	}
	if req.Shell == operatorpayload.LibraryRunShell {
		// The library-run content is built by the server from the script library
		// (library_run), never taken from a client.
		s.writeErrorResponse(w, http.StatusBadRequest,
			"shell "+operatorpayload.LibraryRunShell+" is reserved for a library_run request", "RESERVED_SHELL")
		return req, false
	}
	if len(req.Content) == 0 {
		s.writeErrorResponse(w, http.StatusBadRequest, "content is required", "MISSING_CONTENT")
		return req, false
	}
	if req.Shell == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "shell is required", "MISSING_SHELL")
		return req, false
	}
	switch req.ExecutionContext {
	case "", string(scriptmodule.ExecutionContextSystem), string(scriptmodule.ExecutionContextLoggedInUser):
	default:
		s.writeErrorResponse(w, http.StatusBadRequest,
			"execution_context must be \"system\", \"logged_in_user\" or empty", "INVALID_EXECUTION_CONTEXT")
		return req, false
	}
	return req, true
}

// signThrottled applies the per-session and per-IP sign throttles. When either is
// active it writes the 429 response and returns true.
func (s *Server) signThrottled(w http.ResponseWriter, sessID, ipKey, sourceIP string) bool {
	return s.ceremonyThrottled(w, "Operator-payload sign finish", s.checkSignThrottle,
		signSessionThrottleKey(sessID), signIPThrottleKey(ipKey), sessID, ipKey, sourceIP)
}

// checkSignThrottle returns (true, retryAfter) when key is currently throttled, or
// (false, 0) when the call may proceed. Thread-safe. Mirrors checkElevateThrottle but reads
// s.operatorPayloadSignThrottle so the two ceremonies' failure counters never collide.
//
// When s.rateCounterStore is set (ClusterMode, Issue #3896), the failure count is read
// from the shared, cluster-visible counter instead: the fleet-wide count is checked
// directly, without clusterBudgetDivisor's per-process-count-scaled-by-node-count
// approximation. Peek's window-remaining is used to cap the reported retry-after —
// elevateBackoff's schedule gives the tier's cooldown length but not the timestamp of
// the specific failure that most recently advanced it, so a caller is never told to
// wait longer than the shared record can possibly still apply.
//
// The shared counter can only ever add a block, never remove one: whenever it does not
// itself block — no open window, a count below the first backoff tier, or a Peek error —
// this falls through to the in-memory s.operatorPayloadSignThrottle path below rather
// than returning not-blocked. That fall-through is what makes recordSignFailure's own
// fallback enforceable: every failure it records in memory (because Increment errored, or
// because the store declined the key at its capacity backstop) is recorded precisely when
// the shared counter cannot see it, so reading only the shared counter would drop those
// failures and disable the throttle outright for the duration of an outage. A store
// outage alone still never blocks anyone — an outage writes no in-memory records for
// sessions that have not failed — so this remains defense-in-depth against brute force
// rather than a fleet-wide lockout of the ceremony.
func (s *Server) checkSignThrottle(key string) (blocked bool, retryAfter time.Duration) {
	if s.rateCounterStore != nil {
		count, windowRemaining, found, err := s.rateCounterStore.Peek(
			context.Background(), operatorPayloadSignThrottleKeyPrefix+key, operatorPayloadSignThrottleWindow)
		if err == nil && found {
			if delay := elevateBackoff(count); delay > 0 {
				if windowRemaining < delay {
					return true, windowRemaining
				}
				return true, delay
			}
		}
	}

	raw, ok := s.operatorPayloadSignThrottle.Load(key)
	if !ok {
		return false, 0
	}
	rec, ok := raw.(*elevateThrottleRecord)
	if !ok {
		return false, 0
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !rec.nextAllowed.IsZero() && time.Now().Before(rec.nextAllowed) {
		return true, time.Until(rec.nextAllowed)
	}
	return false, 0
}

// recordSignFailure increments the failure counter for key. Mirrors recordElevateFailure
// but reads s.operatorPayloadSignThrottle.
//
// When s.rateCounterStore is set (ClusterMode, Issue #3896), the failure is recorded
// against the shared, cluster-visible counter, so an attacker spreading failed attempts
// across controller nodes accumulates one fleet-wide count instead of one undercounted
// tally per node — the durable replacement for clusterBudgetDivisor's
// even-distribution approximation (Issue #3761), which an adversary deliberately
// targeting one node could defeat. A counter-store error — including the store
// declining a new key at its tracked-key capacity backstop — falls back to the
// in-memory path below rather than silently dropping the failure; checkSignThrottle
// reads that path whenever the shared counter does not itself block, so a record
// written here is always enforced.
func (s *Server) recordSignFailure(key string) {
	if s.rateCounterStore != nil {
		if _, _, err := s.rateCounterStore.Increment(
			context.Background(), operatorPayloadSignThrottleKeyPrefix+key, operatorPayloadSignThrottleWindow); err == nil {
			return
		}
	}

	raw, _ := s.operatorPayloadSignThrottle.LoadOrStore(key, &elevateThrottleRecord{})
	rec := raw.(*elevateThrottleRecord)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.fails++
	rec.lastFailure = time.Now()
	delay := elevateBackoff(rec.fails)
	if delay > 0 {
		rec.nextAllowed = time.Now().Add(delay)
	}
}

// readAllAndClose reads the full request body and closes it, matching
// protocol.ParseCredentialRequestResponse's own drain-and-close contract so the raw bytes
// remain available for our own parse (protocol.ParseCredentialRequestResponseBytes) via
// wa.ValidateLogin instead of wa.FinishLogin — needed to recover the raw assertion fields
// (authenticatorData, clientDataJSON, signature) for the finish response.
func readAllAndClose(r *http.Request) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	return io.ReadAll(r.Body)
}

// signEnvelopeTargets resolves req.Selector into the stewards an envelope names. A
// library run (req.runTenant set) resolves it in its run tenant only
// (runTenantTargets), as the run step selects its devices; any other payload
// resolves it in the caller's tenant subtree (resolveSelectorFilter). A deregistered or
// revoked steward is never one of them (fleet.OnlyReachable): naming only such stewards
// matches nothing. It writes the refusal and returns false.
func (s *Server) signEnvelopeTargets(w http.ResponseWriter, r *http.Request, req OperatorPayloadSignBeginRequest, route string) ([]fleet.StewardResult, bool) {
	if req.runTenant != "" {
		return s.runTenantTargets(w, r, req.Selector, req.runTenant, route)
	}
	filter, rerr := s.resolveSelectorFilter(r, req.Selector, route)
	if rerr != nil {
		s.writeSelectorResolveError(w, rerr)
		return nil, false
	}
	results, err := s.searchFleetForAction(w, r, filter, route)
	if err != nil {
		s.logger.Error("Operator-payload envelope: fleet query failed",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve targets", "INTERNAL_ERROR")
		return nil, false
	}
	return fleet.OnlyReachable(results), true
}

// runTenantTargets resolves selectorExpr into the stewards of runTenant only, as a
// run now's script step selects its devices (features/workflow/nodes
// runStepTargets): a selector that names a tenant is refused, the query is held to
// runTenant exactly (never its subtree, so a person of a parent tenant who runs in
// a child signs only the child's devices), and a device named with id: that is not
// a device of runTenant is refused, never dropped. It writes the refusal and
// returns false.
func (s *Server) runTenantTargets(w http.ResponseWriter, r *http.Request, selectorExpr, runTenant, route string) ([]fleet.StewardResult, bool) {
	if selectorExpr == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "selector is required: use 'all' to match all stewards", "MISSING_SELECTOR")
		return nil, false
	}
	filter, tenantPath, err := selector.Parse(selectorExpr)
	switch {
	case err != nil:
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_SELECTOR")
		return nil, false
	case tenantPath != "":
		s.writeErrorResponse(w, http.StatusBadRequest,
			"a library run selects devices inside its run tenant: the selector never names a tenant (use ?tenant= to run in another tenant)",
			"INVALID_SELECTOR")
		return nil, false
	}
	filter.TenantID = runTenant
	results, err := s.searchFleetForAction(w, r, filter, route)
	if err != nil {
		s.logger.Error("Library run envelope: fleet query failed",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve targets", "INTERNAL_ERROR")
		return nil, false
	}
	inTenant := make([]fleet.StewardResult, 0, len(results))
	found := make(map[string]bool, len(results))
	for _, res := range results {
		if res.TenantID == runTenant {
			inTenant = append(inTenant, res)
			found[res.ID] = true
		}
	}
	for _, id := range filter.IDs {
		if !found[id] {
			s.writeErrorResponse(w, http.StatusBadRequest,
				"the selector names a device that is not a device of the run tenant", "NO_TARGETS_MATCHED")
			return nil, false
		}
	}
	return fleet.OnlyReachable(inTenant), true
}
