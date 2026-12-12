// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2493: web logout endpoint with pre-session CSRF and audit (ADR-018 §3, §4).
// Issue #2993: password login removed — login is now passkey-only (see handlers_passkey_login.go).
//
// Endpoints registered on the base router (TierPublic); the base router's
// auth-defense middleware (s.router.Use(s.authDefense.Middleware)) covers them:
//
//	GET  /api/v1/web/csrf   — issues the ADR-018 §3 pre-session CSRF cookie
//	POST /api/v1/web/logout — session-CSRF-checked; server-side revocation + cookie clearing
//
// Registered on the authenticated /api/v1 subrouter (routes_web_session.go):
//
//	GET  /api/v1/web/session — the signed-in web session's own principal
package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Cookie and header names for the web-session CSRF mechanism (ADR-018 §3).
const (
	cookieWebSession  = "__Host-cfgms_session"  // HttpOnly; set on login, cleared on logout
	cookieCSRFSession = "__Host-cfgms_csrf"     // session-bound; non-HttpOnly so JS can read it
	cookieCSRFPre     = "__Host-cfgms_csrf_pre" // pre-session; single-use, gates the login POST
	headerCSRFToken   = "X-CSRF-Token"
	preCSRFMaxAge     = 10 * 60 // 10 minutes TTL for the pre-session CSRF cookie
)

// generateCSRFToken returns 32 crypto/rand bytes encoded as base64url without padding.
func generateCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// handleGetWebCSRF handles GET /api/v1/web/csrf (ADR-018 §3).
// Issues a short-lived pre-session CSRF token in a Secure;SameSite=Strict cookie.
// The browser echoes this value as X-CSRF-Token on the login POST (double-submit pattern).
// Safe method; no authentication required.
func (s *Server) handleGetWebCSRF(w http.ResponseWriter, r *http.Request) {
	tok, err := generateCSRFToken()
	if err != nil {
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to generate CSRF token", "CSRF_GEN_ERROR")
		return
	}
	// #nosec G124 -- the pre-session CSRF cookie is deliberately readable by
	// browser code for double-submit; Secure and SameSite=Strict are required.
	http.SetCookie(w, &http.Cookie{
		Name:     cookieCSRFPre,
		Value:    tok,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Path:     "/",
		MaxAge:   preCSRFMaxAge,
	})
	s.writeSuccessResponse(w, map[string]interface{}{"ok": true})
}

// handleWebLogout handles POST /api/v1/web/logout (ADR-018 §4).
// CSRF-checked (session-bound X-CSRF-Token required). Revokes the server-side
// session so subsequent cookie use returns 401. Always clears both cookies. The
// answer is 200 only when the session was revoked; when its durable record cannot
// be deleted the answer is 503 SERVICE_UNAVAILABLE, the session stays live, and a
// logout with the same session cookie and CSRF token can be sent again.
func (s *Server) handleWebLogout(w http.ResponseWriter, r *http.Request) {
	if s.webSessionManager == nil {
		clearWebSessionCookies(w)
		s.writeSuccessResponse(w, map[string]interface{}{"ok": true})
		return
	}

	// Read session cookie — no cookie means nothing to revoke.
	sessionCookie, cookieErr := r.Cookie(cookieWebSession)
	if cookieErr != nil {
		clearWebSessionCookies(w)
		s.writeSuccessResponse(w, map[string]interface{}{"ok": true})
		return
	}

	// Validate the session.
	sess, valErr := s.webSessionManager.Validate(s.withRequestProof(r.Context(), r, sessionCookie.Value), sessionCookie.Value)
	if valErr != nil {
		clearWebSessionCookies(w)
		errCode := "SESSION_INVALID"
		switch {
		case errors.Is(valErr, session.ErrSessionRevoked):
			errCode = "SESSION_REVOKED"
		case errors.Is(valErr, session.ErrSessionExpired):
			errCode = "SESSION_EXPIRED"
		}
		s.writeErrorResponse(w, http.StatusUnauthorized, "Session expired or invalid", errCode)
		return
	}

	// CSRF check: X-CSRF-Token header must match the session-bound token (stored as a hash on the durable session record).
	if !s.webCSRFTokenValid(r.Context(), sess.ID, r.Header.Get(headerCSRFToken)) {
		s.writeErrorResponse(w, http.StatusForbidden, "CSRF token mismatch", "CSRF_MISMATCH")
		return
	}

	// Revoke the session; its durable record, and the CSRF token hash on it, is deleted.
	// ErrSessionNotFound means another node deleted the record after Validate: the
	// session is gone, so the logout succeeded.
	revErr := s.webSessionManager.Revoke(r.Context(), sess.ID)
	clearWebSessionCookies(w)
	if revErr != nil && !errors.Is(revErr, session.ErrSessionNotFound) {
		// The record survives and the session is still live; the caller must not be
		// told the session ended, so it can send the logout again.
		s.logger.Warn("Web logout: failed to revoke session",
			"session_id", logging.SanitizeLogValue(sess.ID),
			"error", logging.SanitizeLogValue(revErr.Error()))
		s.emitWebLoginAudit(r.Context(), sess.PrincipalID, sess.TenantID, "web.logout", business.AuditResultFailure)
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Session could not be ended; retry the logout", "SERVICE_UNAVAILABLE")
		return
	}

	s.emitWebLoginAudit(r.Context(), sess.PrincipalID, sess.TenantID, "web.logout", business.AuditResultSuccess)
	s.logger.Info("Web logout",
		"principal_id", logging.SanitizeLogValue(sess.PrincipalID),
		"session_id", logging.SanitizeLogValue(sess.ID),
		"remote_addr", logging.SanitizeLogValue(r.RemoteAddr))

	s.writeSuccessResponse(w, map[string]interface{}{"ok": true})
}

// handleGetWebSession handles GET /api/v1/web/session.
//
// It returns the principal behind the caller's cookie web session, in the same shape
// (and through the same helper) as the passkey login finish response, so the web
// console can restore its principal after a page reload or deep link. The session
// cookie is HttpOnly, so the UI has no other way to learn it.
//
// Read-only and self-scope: no permission guard and no assurance minimum, because a
// session may always read its own identity. The body carries no permission list and no
// session or CSRF identifier. A request that is not cookie-authenticated (API key,
// mTLS, Bearer session) is refused with 401 SESSION_REQUIRED rather than answered with
// a synthesised principal; a session or account that cannot be loaded is a 401 with the
// same non-distinguishing body the authentication middleware uses.
func (s *Server) handleGetWebSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	principal, _ := ctx.Value(principalContextKey).(*Principal)
	if principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}

	sessID, _ := ctx.Value(webSessionIDContextKey).(string)
	if sessID == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"A cookie-authenticated web session is required", "SESSION_REQUIRED")
		return
	}

	s.mu.RLock()
	mgr := s.webSessionManager
	s.mu.RUnlock()
	if mgr == nil {
		s.writeWebSessionInvalid(w)
		return
	}

	sess, err := mgr.GetByID(ctx, sessID)
	if err != nil || sess == nil {
		s.logger.Warn("Web session read: session not found",
			"session_id", logging.SanitizeLogValue(sessID),
			"error", logging.SanitizeLogValue(errorText(err)))
		s.writeWebSessionInvalid(w)
		return
	}

	acct, err := s.getAccountByID(ctx, principal.ID)
	if err != nil || acct == nil {
		s.logger.Warn("Web session read: account not found",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(errorText(err)))
		s.writeWebSessionInvalid(w)
		return
	}

	s.writeResponse(w, http.StatusOK, s.webPrincipalResponse(ctx, acct, sess.AbsoluteExpiresAt))
}

// writeWebSessionInvalid writes the 401 the authentication middleware uses for a session
// token that does not resolve, so a failed session read does not say which part failed.
func (s *Server) writeWebSessionInvalid(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusUnauthorized, "Invalid session token", "INVALID_SESSION_TOKEN")
}

// errorText returns err's message, or "" for a nil error (a lookup that found nothing).
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// clearWebSessionCookies expires both the session and CSRF cookies (Max-Age=0).
// __Host-cfgms_session is HttpOnly (mirrors login-time design); __Host-cfgms_csrf is not (JS reads it).
func clearWebSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{cookieWebSession, cookieCSRFSession} {
		// #nosec G124 -- __Host-cfgms_csrf is intentionally readable for double-submit;
		// __Host-cfgms_session remains HttpOnly and both deletion cookies are Secure/Strict.
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			MaxAge:   -1, // serialised as Max-Age=0 → delete
			Path:     "/",
			Secure:   true,
			HttpOnly: name == cookieWebSession,
			SameSite: http.SameSiteStrictMode,
		})
	}
}

// unauthenticatedPrincipalID is the audit user ID recorded for a web-login event that has
// no resolved account (a throttled client, an unknown credential, a blank user handle).
// The audit store refuses an empty user ID, so such an event would otherwise be dropped,
// and these are the failures that matter most for detection. The principal is recorded as
// business.AuditUserTypeAPI: an unauthenticated API client, not a human account.
const unauthenticatedPrincipalID = "unauthenticated"

// Audit detail keys and reasons for a failed web passkey login.
const (
	auditKeySourceIP = "source_ip"

	auditReasonThrottledIP       = "throttled_ip"
	auditReasonThrottledAccount  = "throttled_account"
	auditReasonUnknownCredential = "unknown_credential"
)

// emitWebLoginAudit records a web-login lifecycle audit event.
// Fields: sanitized username, tenant, outcome. Credential material is never included.
// An empty username (no resolved account) is recorded as unauthenticatedPrincipalID so the
// audit store never sees an empty user ID.
// details are optional extra fields (a passkey login passes softwareAuthenticatorAuditDetails).
// No-op when auditManager is nil.
func (s *Server) emitWebLoginAudit(ctx context.Context, username, tenantID, action string, result business.AuditResult, details ...map[string]interface{}) {
	if s.auditManager == nil {
		return
	}
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	// Severity is outcome-aware: success (including logout) is Low; failure/denial is High.
	severity := business.AuditSeverityHigh
	if result == business.AuditResultSuccess {
		severity = business.AuditSeverityLow
	}
	userID := logging.SanitizeLogValue(username)
	userType := business.AuditUserTypeHuman
	if userID == "" {
		userID = unauthenticatedPrincipalID
		userType = business.AuditUserTypeAPI
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventAuthentication).
		Action(action).
		User(userID, userType).
		Resource("web-session", userID, "").
		Result(result).
		Severity(severity)
	for _, d := range details {
		b = b.Details(d)
	}
	if err := s.auditManager.RecordEvent(ctx, b); err != nil {
		s.logger.Warn("Failed to emit web login audit event",
			"action", action,
			"username", userID,
			"error", logging.SanitizeLogValue(err.Error()))
	}
}
