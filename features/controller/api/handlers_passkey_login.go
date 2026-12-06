// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2993: passkey-only web login (ADR-021 Amendment 1, ADR-018 §3, §4).
//
// Routes (registered on the base router with authDefense.Middleware):
//
//	POST /api/v1/web/passkey/login/begin
//	     Pre-session CSRF checked (double-submit). Optional body: PasskeyLoginBeginRequest.
//	     Returns a WebAuthn discoverable-login assertion challenge; sets __Host-cfgms_passkey_ceremony
//	     (HttpOnly) cookie. The username field (if provided) is stored as a session hint only —
//	     the response is always a discoverable challenge (no allowCredentials) regardless of
//	     whether the username exists or has enrolled credentials. This prevents account and
//	     credential enumeration: all three cases (unknown, unenrolled, enrolled) return the
//	     same response shape (Issue #2993 AC).
//
//	POST /api/v1/web/passkey/login/finish
//	     Verifies the authenticator assertion (always via FinishDiscoverableLogin). On success:
//	       - Issues a session immediately at AssuranceStrong (ADR-021 Decision 3).
//	       - Sets __Host-cfgms_session (HttpOnly) and __Host-cfgms_csrf (non-HttpOnly) cookies.
//	       - Revokes any prior session cookie (session-fixation defence).
//	       - Emits web.passkey.login.success audit event.
//	     On failure: emits web.passkey.login.failure audit event.
//
// Security properties:
//   - No username/credential enumeration: begin always returns a discoverable challenge.
//   - Per-account and per-IP throttle on failures (no hard lockout).
//   - SameSite=Strict on the ceremony cookie provides CSRF protection for the finish endpoint.
//   - Session-fixation defence: an existing __Host-cfgms_session is revoked before a new one is issued.
//   - Issued session revoked on Elevate or CSRF-generation failure (no orphaned Basic sessions).
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// generateCeremonyID returns a 32-byte cryptographically random identifier, base64url-encoded.
// Used to key pending passkey login sessions in passkeyLoginSessions.
func generateCeremonyID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// handlePasskeyLoginBegin handles POST /api/v1/web/passkey/login/begin.
//
// Always issues a discoverable (usernameless) WebAuthn assertion challenge regardless of
// whether a username is provided in the request body. An optional username is stored as a
// session hint for per-account throttle accounting and audit — it is never used to populate
// allowCredentials, so the response is indistinguishable for enrolled, unenrolled, and
// non-existent accounts (Issue #2993 AC: no account-enumeration oracle).
func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	s.mu.RLock()
	mgr := s.webSessionManager
	s.mu.RUnlock()
	if mgr == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Session manager not configured", "SESSION_UNAVAILABLE")
		return
	}

	// Pre-session CSRF double-submit check (ADR-018 §3): the browser must echo the
	// __Host-cfgms_csrf_pre cookie value as the X-CSRF-Token header. Both must be present and
	// equal (constant-time). This guards against CSRF on the login form POST itself.
	csrfCookie, cookieErr := r.Cookie(cookieCSRFPre)
	csrfHeader := r.Header.Get(headerCSRFToken)
	if cookieErr != nil || csrfCookie.Value == "" || csrfHeader == "" ||
		subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(csrfHeader)) != 1 {
		s.writeErrorResponse(w, http.StatusForbidden,
			"CSRF token missing or mismatched", "CSRF_MISMATCH")
		return
	}

	// Decode the optional request body. Cap at 4 KB to prevent unbounded reads.
	var req PasskeyLoginBeginRequest
	if r.Body != nil {
		limited := io.LimitReader(r.Body, 4096)
		_ = json.NewDecoder(limited).Decode(&req)
	}

	// Validate username format if provided; this does not disclose account existence.
	if req.Username != "" {
		if validateErr := validateUsername(req.Username); validateErr != nil {
			s.writeErrorResponse(w, http.StatusBadRequest, validateErr.Error(), "INVALID_USERNAME")
			return
		}
	}

	// Always use discoverable (resident-key) flow. This produces a uniform response for
	// all callers — the shape does not change based on account existence or credential
	// enrollment, closing the account-enumeration oracle (Issue #2993 AC).
	assertion, sessionData, err := wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.logger.Error("Passkey login begin: BeginDiscoverableLogin failed",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to begin passkey login", "WEBAUTHN_BEGIN_ERROR")
		return
	}

	ceremonyID, genErr := generateCeremonyID()
	if genErr != nil {
		s.logger.Error("Passkey login begin: failed to generate ceremony ID",
			"error", logging.SanitizeLogValue(genErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to generate ceremony ID", "CEREMONY_GEN_ERROR")
		return
	}

	// Issue #4572: per-client then global pending-ceremony caps; refuse rather than grow memory.
	switch s.storePasskeyLoginSession(r.Context(), ceremonyID, &passkeyLoginSession{
		data:         *sessionData,
		expires:      time.Now().Add(passkeyLoginCeremonyMaxAge * time.Second),
		accountID:    req.Username,
		discoverable: true,
		clientKey:    s.clientIPKey(r),
	}) {
	case passkeyLoginStoreClientCapped:
		s.writeErrorResponse(w, http.StatusTooManyRequests,
			"Too many pending login ceremonies from this client — try again later", "CEREMONY_RATE_LIMITED")
		return
	case passkeyLoginStoreGlobalCapped:
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Too many pending login ceremonies — try again later", "CEREMONY_CAPACITY")
		return
	case passkeyLoginStoreUnavailable:
		s.writeCeremonyUnavailable(w)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     cookiePasskeyCeremony,
		Value:    ceremonyID,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
		MaxAge:   passkeyLoginCeremonyMaxAge,
	})

	s.writeResponse(w, http.StatusOK, assertion)
}

// handlePasskeyLoginFinish handles POST /api/v1/web/passkey/login/finish.
//
// Verifies the authenticator assertion via FinishDiscoverableLogin (always, matching the
// discoverable begin). Resolves the account from the userHandle provided by the authenticator
// (stored as account UUID at registration time). On success issues a session at
// AssuranceStrong (ADR-021 Decision 3) and revokes any pre-existing session cookie to
// defend against session fixation.
func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	s.mu.RLock()
	mgr := s.webSessionManager
	s.mu.RUnlock()
	if mgr == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Session manager not configured", "SESSION_UNAVAILABLE")
		return
	}

	pending, ok := s.takePendingPasskeyLogin(w, r)
	if !ok {
		return
	}

	sourceIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	ipKey := s.clientIPKey(r) // Issue #4573: trusted-proxy-aware, IPv6 /64-bucketed

	if !s.passkeyLoginClientAllowed(w, r, pending, ipKey) {
		return
	}

	// Always use FinishDiscoverableLogin (matches the always-discoverable begin).
	// The handler resolves the account from the authenticator-provided userHandle,
	// which the authenticator stores as the account UUID at registration time.
	var acct *account
	var assertedID []byte // the credential ID the assertion named, set once the library has parsed it
	credential, finishErr := wa.FinishDiscoverableLogin(s.passkeyLoginUserResolver(r.Context(), &acct, &assertedID), pending.data, r)
	if finishErr != nil {
		s.logger.Warn("Passkey login finish: FinishDiscoverableLogin failed",
			"source_ip", logging.SanitizeLogValue(sourceIP),
			"error", logging.SanitizeLogValue(finishErr.Error()))
		s.rejectPasskeyLoginVerification(w, r, pending, acct, assertedID, ipKey)
		return
	}

	acct, ok = s.verifyPasskeyLoginAccount(w, r, acct, credential, ipKey, sourceIP)
	if !ok {
		return
	}

	proof, ok := s.passkeyLoginProof(w, r, mgr, acct, credential.ID, ipKey)
	if !ok {
		return
	}
	elevatedSess, ok := s.issuePasskeyLoginSession(w, r, mgr, acct, credential.ID, sourceIP, proof)
	if !ok {
		return
	}
	// Issue #6519: the login succeeded, so its begin no longer counts against the
	// per-client cap. Reached only after the assertion verified and the session issued.
	s.creditPasskeyLoginSuccess(pending)

	s.emitWebLoginAudit(r.Context(), acct.Username, acct.TenantID, "web.passkey.login.success", business.AuditResultSuccess,
		withDeviceBoundDetail(softwareAuthenticatorAuditDetails(acct, credential.ID), elevatedSess))
	s.logger.Info("Passkey login successful",
		"username", logging.SanitizeLogValue(acct.Username),
		"source_ip", logging.SanitizeLogValue(sourceIP))

	s.writeResponse(w, http.StatusOK, s.webPrincipalResponse(r.Context(), acct, elevatedSess.AbsoluteExpiresAt))
}

const (
	// auditKeyDeviceBound marks a login-success event whose session carries a device key.
	auditKeyDeviceBound = "device_bound"
	// auditReasonInvalidProof is the failure reason of a login whose DPoP proof was refused.
	auditReasonInvalidProof = "invalid_dpop_proof"
	// auditReasonMissingProof is the failure reason of a software-authenticator login
	// (cfg --authenticator) that carried no DPoP proof.
	auditReasonMissingProof = "missing_dpop_proof"
)

// withDeviceBoundDetail adds the device_bound detail (the session carries a device key,
// ADR-014 Amendment 1) to the details of a login-success event. details may be nil.
func withDeviceBoundDetail(details map[string]interface{}, sess *session.Session) map[string]interface{} {
	if details == nil {
		details = map[string]interface{}{}
	}
	details[auditKeyDeviceBound] = sess.KeyThumbprint != ""
	return details
}

// passkeyLoginProof verifies and spends the DPoP proof of a login finish whose assertion
// verified. It returns nil, true for a browser login that carries no proof. A login
// whose asserting credential is a software authenticator is a cfg --authenticator login
// and must carry a proof (ADR-014 Amendment 1, A1.1): without one it is refused as an
// invalid proof is. A proof that is invalid or was used before is refused with the 401
// already written; the login counts as failed in the throttles and the audit log, as any
// late refusal does.
func (s *Server) passkeyLoginProof(w http.ResponseWriter, r *http.Request, mgr session.Manager, acct *account, credID []byte, ipKey string) (*session.Proof, bool) {
	proof, ok := s.issuanceProof(w, r, mgr)
	reason := auditReasonInvalidProof
	if ok && proof == nil && softwareCredential(acct, credID) {
		s.writeProofRefusal(w)
		ok, reason = false, auditReasonMissingProof
	}
	if ok {
		return proof, true
	}
	if ipKey != "" {
		s.recordPasskeyLoginFailure("ip:" + ipKey)
	}
	s.recordPasskeyLoginFailure("account:" + acct.Username)
	s.emitWebLoginAudit(r.Context(), acct.Username, acct.TenantID, "web.passkey.login.failure", business.AuditResultFailure,
		mergePasskeyLoginFailureDetails(softwareAuthenticatorAuditDetails(acct, credID), reason, ipKey))
	return nil, false
}

// softwareCredential reports whether credID names a credential of acct that is a
// software authenticator (the AAGUID label cfg --authenticator registers with).
func softwareCredential(acct *account, credID []byte) bool {
	cred := registeredCredential(acct, credID)
	return cred != nil && cred.isSoftwareAuthenticator()
}

// webPrincipalResponse builds the body that tells the web console who the signed-in
// principal is. The passkey login finish response and GET /api/v1/web/session both
// build it here, so a session read after a page reload carries exactly the values the
// login response carried and the two cannot drift.
func (s *Server) webPrincipalResponse(ctx context.Context, acct *account, expiresAt time.Time) PasskeyLoginFinishResponse {
	return PasskeyLoginFinishResponse{
		OK:        true,
		Username:  acct.Username,
		TenantID:  s.accountPrincipalTenant(ctx, acct),
		RootScope: acct.RootScope,
		ExpiresAt: expiresAt,
	}
}

// takePendingPasskeyLogin binds the finish call to its begin call via the ceremony cookie,
// consumes the pending session (single use) and checks its expiry. It writes the rejection
// and returns false when the call must stop.
func (s *Server) takePendingPasskeyLogin(w http.ResponseWriter, r *http.Request) (*passkeyLoginSession, bool) {
	// Bind this finish call to the begin call via the ceremony cookie.
	ceremonyCookie, cookieErr := r.Cookie(cookiePasskeyCeremony)
	if cookieErr != nil || ceremonyCookie.Value == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active login session — call begin first", "NO_ACTIVE_LOGIN_SESSION")
		return nil, false
	}
	ceremonyID := ceremonyCookie.Value

	// Load and unconditionally delete the pending session (single-use enforcement).
	pending, out := s.takePasskeyLoginSession(r.Context(), ceremonyID)
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return nil, false
	}
	if out != ceremonyOK {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active login session — call begin first", "NO_ACTIVE_LOGIN_SESSION")
		return nil, false
	}

	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Login session expired — restart with begin", "SESSION_EXPIRED")
		return nil, false
	}
	return pending, true
}

// passkeyLoginClientAllowed applies the cluster-mode client binding and the per-IP and
// per-account throttles to a consumed pending session. It writes the rejection and
// returns false when the call must stop.
func (s *Server) passkeyLoginClientAllowed(w http.ResponseWriter, r *http.Request, pending *passkeyLoginSession, ipKey string) bool {
	// Issue #4527: bind at begin, check at finish. In ClusterMode the ceremony must be
	// finished by the client that began it (the entry is already consumed).
	if s.webAuthnClusterMode() && pending.clientKey != "" && pending.clientKey != ipKey {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active login session — call begin first", "NO_ACTIVE_LOGIN_SESSION")
		return false
	}

	// Per-IP throttle check (fast rejection without account resolution).
	if ipKey != "" {
		if blocked, _ := s.checkPasskeyLoginThrottle("ip:" + ipKey); blocked {
			s.emitWebLoginAudit(r.Context(), "", "", "web.passkey.login.failure", business.AuditResultFailure,
				passkeyLoginFailureDetails(auditReasonThrottledIP, ipKey))
			s.writeErrorResponse(w, http.StatusTooManyRequests,
				"Too many failed attempts — try again later", "THROTTLED")
			return false
		}
	}

	// Per-account throttle check using the username hint from begin (if provided).
	if pending.accountID != "" {
		if blocked, _ := s.checkPasskeyLoginThrottle("account:" + pending.accountID); blocked {
			s.emitWebLoginAudit(r.Context(), pending.accountID, "", "web.passkey.login.failure", business.AuditResultFailure,
				passkeyLoginFailureDetails(auditReasonThrottledAccount, ipKey))
			s.writeErrorResponse(w, http.StatusTooManyRequests,
				"Too many failed attempts — try again later", "THROTTLED")
			return false
		}
	}
	return true
}

// passkeyLoginFailureDetails returns the audit details of a failed web passkey login that
// carry no account-specific fields: the failure reason and the sanitised source IP key.
func passkeyLoginFailureDetails(reason, ipKey string) map[string]interface{} {
	d := map[string]interface{}{auditKeyReason: reason}
	if ipKey != "" {
		d[auditKeySourceIP] = logging.SanitizeLogValue(ipKey)
	}
	return d
}

// mergePasskeyLoginFailureDetails returns details (which may be nil) plus the source IP and,
// when reason is non-empty and details carries none of its own (softwareAuthenticatorFailedUse
// sets one on a denial), the failure reason.
func mergePasskeyLoginFailureDetails(details map[string]interface{}, reason, ipKey string) map[string]interface{} {
	d := passkeyLoginFailureDetails(reason, ipKey)
	if reason == "" {
		delete(d, auditKeyReason)
	}
	for k, v := range details {
		d[k] = v
	}
	return d
}

// passkeyLoginUserResolver returns the FinishDiscoverableLogin user handler. It resolves
// the account from the authenticator-provided userHandle and stores it in *resolved,
// and the credential ID the assertion named in *assertedID (Issue #6144: a failed login
// is attributed to that credential even though the library never returned it).
func (s *Server) passkeyLoginUserResolver(ctx context.Context, resolved **account, assertedID *[]byte) func(rawID, userHandle []byte) (webauthn.User, error) {
	return func(rawID, userHandle []byte) (webauthn.User, error) {
		if len(userHandle) == 0 {
			return nil, fmt.Errorf("blank user handle")
		}
		found, err := s.getAccountByID(ctx, string(userHandle))
		if err != nil || found == nil {
			return nil, err
		}
		*resolved = found
		*assertedID = append([]byte(nil), rawID...)
		// Issue #6143: the library may only match a credential the policy permits;
		// *resolved keeps the full record for the sign-count persist path.
		view, _ := s.permittedAccountView(ctx, found)
		return buildWebauthnUser(view), nil
	}
}

// rejectPasskeyLoginVerification records a failed assertion against the throttles and the
// audit log and writes the verification error. acct is nil when the assertion failed
// before the user-handler callback resolved an account. assertedID is the credential ID
// the assertion named (nil when none was read): a software authenticator the policy does
// not permit is audited as denied, any other failed use as a failure, both carrying the
// software-authenticator fields when the credential is one of acct's.
func (s *Server) rejectPasskeyLoginVerification(w http.ResponseWriter, r *http.Request, pending *passkeyLoginSession, acct *account, assertedID []byte, ipKey string) {
	if ipKey != "" {
		s.recordPasskeyLoginFailure("ip:" + ipKey)
	}
	if pending.accountID != "" {
		s.recordPasskeyLoginFailure("account:" + pending.accountID)
	}
	// Emit failure audit. Account identity may be unknown if the assertion failed
	// before the user-handler callback was reached.
	auditUsername := pending.accountID
	if acct != nil {
		auditUsername = acct.Username
	}
	result, details, _ := s.softwareAuthenticatorFailedUse(r.Context(), acct, assertedID)
	// A failure that names no account of ours records why: the credential (or its user
	// handle) is unknown. A known account's failure keeps its existing attribution, where a
	// reason marks only a policy refusal.
	if acct == nil {
		details = mergePasskeyLoginFailureDetails(details, auditReasonUnknownCredential, ipKey)
	} else {
		details = mergePasskeyLoginFailureDetails(details, "", ipKey)
	}
	s.emitWebLoginAudit(r.Context(), auditUsername, "", "web.passkey.login.failure", result, details)
	s.writeErrorResponse(w, http.StatusBadRequest,
		"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
}

// rejectNonAdvancingSignCount applies the sign-count advancement check (W3C WebAuthn §7.2
// step 21). A non-advancing count suggests an authenticator clone; it records the failure,
// writes the rejection and returns true.
func (s *Server) rejectNonAdvancingSignCount(w http.ResponseWriter, r *http.Request, acct *account, credential *webauthn.Credential, ipKey, sourceIP string) bool {
	newSignCount := credential.Authenticator.SignCount
	var storedSignCount uint32
	for _, c := range acct.Credentials {
		if string(c.ID) == string(credential.ID) {
			storedSignCount = c.SignCount
			break
		}
	}
	if (storedSignCount == 0 && newSignCount == 0) || newSignCount > storedSignCount {
		return false
	}
	s.logger.Warn("Passkey login finish: sign count not advancing — potential authenticator clone",
		"source_ip", logging.SanitizeLogValue(sourceIP),
		"stored_count", storedSignCount,
		"response_count", newSignCount)
	if ipKey != "" {
		s.recordPasskeyLoginFailure("ip:" + ipKey)
	}
	s.recordPasskeyLoginFailure("account:" + acct.Username)
	s.emitWebLoginAudit(r.Context(), acct.Username, acct.TenantID, "web.passkey.login.failure", business.AuditResultFailure,
		softwareAuthenticatorAuditDetails(acct, credential.ID))
	s.writeErrorResponse(w, http.StatusBadRequest,
		"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
	return true
}

// verifyPasskeyLoginAccount runs the post-verification account checks: sign-count
// advancement, the disabled-account check and the compare-and-swap sign-count record. It
// returns the account to issue the session for, or writes the rejection and returns false.
func (s *Server) verifyPasskeyLoginAccount(w http.ResponseWriter, r *http.Request, acct *account, credential *webauthn.Credential, ipKey, sourceIP string) (*account, bool) {
	if s.rejectNonAdvancingSignCount(w, r, acct, credential, ipKey, sourceIP) {
		return nil, false
	}

	// Issue #3126: check whether the account is disabled before issuing a session.
	// VerifyCredential returns ErrInvalidWebCredential for disabled accounts.
	// The error message is deliberately identical to the WebAuthn verification error
	// so the response does not disclose the reason for rejection.
	if credErr := s.VerifyCredential(acct); credErr != nil {
		s.recordPasskeyLoginFailure("account:" + acct.Username)
		s.emitWebLoginAudit(r.Context(), acct.Username, acct.TenantID, "web.passkey.login.failure", business.AuditResultFailure,
			softwareAuthenticatorAuditDetails(acct, credential.ID))
		s.writeErrorResponse(w, http.StatusBadRequest,
			"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}

	// Issue #5066: reload the account and record the sign count with compare-and-swap so
	// a revoke or disable that landed while the assertion was in flight is never undone.
	freshAcct, recordErr := s.recordAssertionSignCount(r.Context(), acct, credential.ID, credential.Authenticator.SignCount, acct.Username)
	if recordErr != nil && !errors.Is(recordErr, errAssertionRefused) {
		// Store failure while writing: cryptographic verification succeeded and the
		// reload confirmed the credential is still valid, so proceed with login.
		s.logger.Error("Passkey login finish: failed to persist sign count",
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(recordErr.Error()))
	} else if recordErr != nil {
		s.logger.Warn("Passkey login finish: account changed during assertion, refusing login",
			"source_ip", logging.SanitizeLogValue(sourceIP),
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(recordErr.Error()))
		s.recordPasskeyLoginFailure("account:" + acct.Username)
		s.emitWebLoginAudit(r.Context(), acct.Username, acct.TenantID, "web.passkey.login.failure", business.AuditResultFailure,
			softwareAuthenticatorAuditDetails(acct, credential.ID))
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}
	if freshAcct != nil {
		acct = freshAcct
	}
	return acct, true
}

// issuePasskeyLoginSession revokes any pre-existing session cookie, issues a Basic session,
// mints the CSRF token and binds its hash to the session, elevates it to Strong and sets
// the response cookies. On failure it revokes the issued session, writes the error and
// returns false. It returns the elevated session.
func (s *Server) issuePasskeyLoginSession(w http.ResponseWriter, r *http.Request, mgr session.Manager, acct *account, credID []byte, sourceIP string, proof *session.Proof) (*session.Session, bool) {
	revokeFixatedSession(r, mgr, proof)

	// Issue a Basic session, then immediately elevate to Strong (ADR-021 Decision 3).
	// A login-time passkey assertion is phishing-resistant and earns Strong directly.
	issuedSess, issueErr := s.issueLoginSession(r.Context(), mgr, acct, proof)
	if issueErr != nil {
		s.refuseLoginIssue(w, acct, issueErr)
		return nil, false
	}

	// Mint a session-bound CSRF token for subsequent state-mutating requests and bind
	// its SHA-256 hash to the durable session record (Issue #6321). This must happen
	// BEFORE Elevate: Elevate rotates the session token and leaves the pre-elevation row
	// live for GraceWindow, and a store GetByID may return either row. Binding first
	// lets Elevate copy the hash into both rows.
	csrfToken, csrfErr := generateCSRFToken()
	if csrfErr == nil {
		csrfSum := sha256.Sum256([]byte(csrfToken))
		csrfErr = mgr.BindCSRFTokenHash(r.Context(), issuedSess.ID, hex.EncodeToString(csrfSum[:]))
	}
	if csrfErr != nil {
		s.logger.Error("Passkey login finish: failed to generate or bind CSRF token",
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(csrfErr.Error()))
		_ = mgr.Revoke(r.Context(), issuedSess.ID)
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to generate CSRF token", "CSRF_GEN_ERROR")
		return nil, false
	}

	elevatedSess, newToken, elevateErr := mgr.Elevate(r.Context(), issuedSess.ID, credID, sourceIP)
	if elevateErr != nil {
		s.logger.Error("Passkey login finish: failed to elevate session",
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(elevateErr.Error()))
		_ = mgr.Revoke(r.Context(), issuedSess.ID)
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to elevate session", "SESSION_ELEVATION_ERROR")
		return nil, false
	}

	setPasskeyLoginCookies(w, newToken, csrfToken)
	return elevatedSess, true
}

// revokeFixatedSession is the session-fixation defence: it revokes any pre-existing
// session cookie before a new session is issued. Best-effort — a revocation failure does
// not abort the login. A session with a device key is found only with a proof from that
// key; one the caller cannot prove is left alone, as an invalid cookie is.
func revokeFixatedSession(r *http.Request, mgr session.Manager, proof *session.Proof) {
	sessionCookie, cErr := r.Cookie(cookieWebSession)
	if cErr != nil || sessionCookie.Value == "" {
		return
	}
	ctx := r.Context()
	if proof != nil {
		ctx = session.WithProof(ctx, proof)
	}
	if sess, valErr := mgr.Validate(ctx, sessionCookie.Value); valErr == nil {
		_ = mgr.Revoke(r.Context(), sess.ID)
	}
}

// issueLoginSession issues the Basic web session of a passkey login, bound to the device
// key of proof when there is one.
func (s *Server) issueLoginSession(ctx context.Context, mgr session.Manager, acct *account, proof *session.Proof) (*session.Session, error) {
	params := session.IssueParams{
		PrincipalID:    acct.ID,
		ConnectionName: "web",
		TenantID:       s.accountPrincipalTenant(ctx, acct),
	}
	if proof != nil {
		key := proof.Key()
		params.Key = &key
	}
	sess, _, err := mgr.IssueWith(ctx, params)
	return sess, err
}

// refuseLoginIssue writes the refusal for a session that could not be issued: the proof
// refusal when the device key is not accepted, else the session error.
func (s *Server) refuseLoginIssue(w http.ResponseWriter, acct *account, issueErr error) {
	if errors.Is(issueErr, session.ErrKeyAlgorithmNotAllowed) || errors.Is(issueErr, session.ErrSessionProofInvalid) {
		s.writeProofRefusal(w)
		return
	}
	s.logger.Error("Passkey login finish: failed to issue session",
		"username", logging.SanitizeLogValue(acct.Username),
		"error", logging.SanitizeLogValue(issueErr.Error()))
	s.writeErrorResponse(w, http.StatusInternalServerError,
		"Failed to issue session", "SESSION_ERROR")
}

// setPasskeyLoginCookies sets the session and CSRF cookies and clears the single-use
// ceremony and pre-session CSRF cookies.
func setPasskeyLoginCookies(w http.ResponseWriter, sessionToken, csrfToken string) {
	// Set the session cookie (HttpOnly — JS must not read the session token).
	http.SetCookie(w, &http.Cookie{
		Name:     cookieWebSession,
		Value:    sessionToken,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
	})

	// Set the CSRF cookie (NOT HttpOnly — JS reads it to set X-CSRF-Token on mutations).
	// #nosec G124 -- this double-submit CSRF cookie must be readable by browser
	// code; Secure and SameSite=Strict prevent transport and cross-site exposure.
	http.SetCookie(w, &http.Cookie{
		Name:     cookieCSRFSession,
		Value:    csrfToken,
		HttpOnly: false,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
	})

	// Clear the ceremony and pre-CSRF cookies (single-use; no longer needed).
	http.SetCookie(w, &http.Cookie{
		Name:     cookiePasskeyCeremony,
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	// #nosec G124 -- the pre-session CSRF deletion cookie intentionally mirrors
	// the readable cookie's attributes so the browser removes the correct cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     cookieCSRFPre,
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// checkPasskeyLoginThrottle returns (true, retryAfter) when the key is currently throttled,
// or (false, 0) when the call may proceed. In ClusterMode the failure count is
// cluster-shared (Issue #4527, see throttleBlocked).
func (s *Server) checkPasskeyLoginThrottle(key string) (blocked bool, retryAfter time.Duration) {
	return s.throttleBlocked(&s.passkeyLoginThrottle, passkeyLoginThrottleKeyPrefix, key)
}

// recordPasskeyLoginFailure increments the failure counter for key and sets the
// next-allowed timestamp. Reuses the elevateBackoff schedule — the throttle policy is
// identical to step-up. In ClusterMode the failure is counted on the shared
// RateCounterStore (Issue #4527).
func (s *Server) recordPasskeyLoginFailure(key string) {
	s.recordThrottleFailure(&s.passkeyLoginThrottle, passkeyLoginThrottleKeyPrefix, key)
}

// errAssertionRefused marks a verified assertion that must not be honoured because the
// account or credential changed (or a write could not be settled) while it was in flight.
var errAssertionRefused = errors.New("assertion refused: account changed during verification")

// recordAssertionSignCount applies a verified assertion's sign count to the account
// (Issue #5066). It reloads the account from the store, refuses when the account is gone,
// disabled, or no longer holds the credential that signed, applies the count to that fresh
// copy, and writes it with persistAccountCAS. A lost swap reloads and retries once; a second
// loss refuses. Nothing is written on any refusal, so a removed credential or the disabled
// flag can never be undone. On success the cache is updated with the new version.
//
// Refusals wrap errAssertionRefused. Any other error is a store failure; the returned
// account is then the freshly validated copy (without the new count) when one was loaded.
func (s *Server) recordAssertionSignCount(ctx context.Context, acct *account, credID []byte, newSignCount uint32, createdBy string) (*account, error) {
	const maxAttempts = 2
	for attempt := 0; attempt < maxAttempts; attempt++ {
		fresh, err := s.loadAccountFromStore(ctx, acct.Username, accountStorageTenant(acct.TenantID))
		if err != nil {
			return nil, fmt.Errorf("%w: reload failed: %v", errAssertionRefused, err)
		}
		if fresh == nil || fresh.ID != acct.ID {
			return nil, fmt.Errorf("%w: account no longer exists", errAssertionRefused)
		}
		if fresh.Disabled {
			return nil, fmt.Errorf("%w: account disabled", errAssertionRefused)
		}
		idx := -1
		for i, c := range fresh.Credentials {
			if bytes.Equal(c.ID, credID) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("%w: credential no longer registered", errAssertionRefused)
		}
		stored := fresh.Credentials[idx].SignCount
		if (stored > 0 || newSignCount > 0) && newSignCount <= stored {
			return nil, fmt.Errorf("%w: sign count already advanced", errAssertionRefused)
		}

		updated := *fresh
		updated.Credentials = make([]WebAuthnCredential, len(fresh.Credentials))
		copy(updated.Credentials, fresh.Credentials)
		updated.Credentials[idx].SignCount = newSignCount

		newVersion, ok, err := s.persistAccountCAS(ctx, &updated, createdBy)
		if err != nil {
			return fresh, err
		}
		if ok {
			updated.Version = newVersion
			s.cacheAccount(&updated)
			return &updated, nil
		}
	}
	return nil, fmt.Errorf("%w: concurrent writes kept winning", errAssertionRefused)
}
