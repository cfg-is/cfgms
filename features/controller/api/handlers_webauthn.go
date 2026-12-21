// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2782: WebAuthn passkey / FIDO2 registration endpoints.
// Issue #2783: WebAuthn credential list and revoke endpoints (cfg CLI bootstrap).
// Issue #2966: first-passkey enrollment via single-use magic link (ADR-021 Amendment 1).
// Issue #2992: backup passkey self-service UI; IDOR fix; server-side anti-lockout guard.
//
// Routes (register: webauthn:register permission, AssuranceStrong;
//
//	        list:     webauthn:list permission, no assurance requirement;
//	        revoke:   webauthn:revoke permission, AssuranceStrong):
//
//		POST /api/v1/accounts/{username}/webauthn/register/begin
//		     Returns PublicKeyCredentialCreationOptions (the WebAuthn challenge).
//		     Cookie-auth principals are self-scoped to their own account.
//
//		POST /api/v1/accounts/{username}/webauthn/register/finish
//		     Verifies the authenticator response, persists the credential.
//		     Cookie-auth principals are self-scoped to their own account.
//
//		GET  /api/v1/accounts/{username}/webauthn/credentials
//		     Lists registered credentials for the account (public metadata only).
//		     Cookie-auth principals are self-scoped to their own account.
//
//		PATCH /api/v1/accounts/{username}/webauthn/credentials/{credential_id}
//		     Renames a credential (webauthn:rename, AssuranceStrong; Issue #4626).
//
//		POST /api/v1/accounts/{username}/webauthn/revoke/{credential_id}
//		     Removes a specific credential. credential_id is base64url-encoded.
//		     Cookie-auth principals are self-scoped and cannot remove their last credential.
//
// Enrollment routes (Issue #2966; no assurance requirement — token IS the credential;
// registered on the BASE router, not under the authenticated api subrouter):
//
//	POST /api/v1/web/passkey/enroll/begin
//	     Header: X-Enrollment-Token: <raw-hex-token>
//	     Verifies the token, begins WebAuthn registration ceremony self-scoped to the
//	     account the token identifies (never a caller-supplied username).
//
//	POST /api/v1/web/passkey/enroll/finish
//	     Header: X-Enrollment-Token: <raw-hex-token>
//	     Body: WebAuthn PublicKeyCredential JSON
//	     Verifies WebAuthn response, enforces zero-credential CAS precondition, appends
//	     credential, and atomically consumes the token. Token not reusable after this.
//
// Server-side verification enforces: challenge freshness (5-min TTL, server-stored),
// single-use (session deleted on every finish attempt), origin match, RP-ID match,
// and cryptographic attestation verification — all via the go-webauthn/webauthn
// library. No WebAuthn primitive is hand-rolled.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// webAuthnPendingSession holds an in-progress WebAuthn registration ceremony state
// server-side. Stored in s.webAuthnSessions (sync.Map; the cluster NonceStore in
// ClusterMode, Issue #4527) keyed by username. It is
// single-use (deleted on every finish attempt, success or failure) and expires after
// webAuthnSessionTTL — preventing replay of stale begin responses.
type webAuthnPendingSession struct {
	data    webauthn.SessionData
	expires time.Time

	// binding records who began the ceremony (acting principal ID for register and
	// presence, account ID for first-passkey enrolment). Finish refuses a different
	// actor. Issue #4527. Empty only for sessions stored without a binding.
	binding string

	// action is the guarded request a presence ceremony authorizes (Issue #5142,
	// ADR-021 Amendment 7). Set only by handlePresenceBegin; handlePresenceFinish
	// copies it onto the minted presenceTokenRecord.
	action *presenceActionBinding

	// relayRequestID is the CLI presence-relay request ID named at begin. Finish
	// refuses a different (or missing/extra) ID so a relay request attaches only to
	// the ceremony the relay started.
	relayRequestID string

	// tpmActivation is set only by a registration begin for a root agent account
	// (Issue #6227, ADR-021 Amendment 12): the verified attestation key and EK identity
	// and the one-time secret the TPM must recover. It lives and dies with this
	// single-use session; finish refuses a ceremony that carries none for such an
	// account.
	tpmActivation *tpmActivationState

	// accountSlot is the per-account pending counter an approved-key enrollment begin
	// reserved on (Epic #6825), released with the ceremony. Node-local only; nil for
	// every other ceremony and in ClusterMode.
	accountSlot *atomic.Int64
}

// presenceActionBinding names the one guarded request a presence token may satisfy.
type presenceActionBinding struct {
	Method       string `json:"method"`
	Path         string `json:"path"`
	BodyHash     string `json:"body_hash"`
	PermissionID string `json:"permission_id"`
}

// canonicalRequestTarget returns the escaped (percent-encoded) path plus the query
// string with parameters URL-decoded and sorted by key (values keep their order), so a
// presence token is bound to the target tenant/resource chosen by query parameters as
// well as the path. The path stays escaped because the decoded form cannot tell
// "/a%2Fb" from "/a/b". A query url.ParseQuery rejects is kept raw; that form is
// reached only for a request at use, because canonicalizeBindingTarget refuses a binding
// target with such a query, so no binding it accepted can equal it.
func canonicalRequestTarget(escapedPath, rawQuery string) string {
	if rawQuery == "" {
		return escapedPath
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return escapedPath + "?" + rawQuery
	}
	if len(q) == 0 {
		return escapedPath
	}
	return escapedPath + "?" + q.Encode()
}

// canonicalizeBindingTarget brings a client-supplied request target ("/path?query") to
// the form checkPresenceAction computes at use: the path part is parsed the way
// net/http parses a request line and taken as (*url.URL).EscapedPath(), so "/a b" and
// "/a%20b" bind identically and "/a%2Fb" stays distinct from "/a/b". ok is false for a
// target that is not an absolute path or does not parse, and for a query url.ParseQuery
// rejects (a ";" separator, a bad percent-escape): a handler that reads r.URL.Query()
// drops every pair that fails to parse, so such a binding would name a parameter with no
// effect on the request it authorizes.
func canonicalizeBindingTarget(target string) (canonical string, ok bool) {
	path, rawQuery, _ := strings.Cut(target, "?")
	if !strings.HasPrefix(path, "/") {
		return "", false
	}
	u, err := url.ParseRequestURI(path)
	if err != nil {
		return "", false
	}
	if _, err := url.ParseQuery(rawQuery); err != nil {
		return "", false
	}
	return canonicalRequestTarget(u.EscapedPath(), rawQuery), true
}

// valid reports whether every field of the binding is populated. BodyHash is the
// hex SHA-256 of the request body (of the empty string for a bodyless request), so
// it is never legitimately empty.
func (b *presenceActionBinding) valid() bool {
	return b != nil && b.Method != "" && b.Path != "" && b.BodyHash != "" && b.PermissionID != ""
}

// webauthnUser adapts an account to the go-webauthn/webauthn User interface.
type webauthnUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webauthnUser) WebAuthnName() string                       { return u.name }
func (u *webauthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// buildWebauthnUser converts an account into the webauthn.User the library expects.
// Existing credentials are included so BeginRegistration can populate excludeCredentials.
func buildWebauthnUser(acct *account) *webauthnUser {
	creds := make([]webauthn.Credential, 0, len(acct.Credentials))
	for _, c := range acct.Credentials {
		transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transport))
		for _, t := range c.Transport {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		creds = append(creds, webauthn.Credential{
			ID:        c.ID,
			PublicKey: c.PublicKey,
			Transport: transports,
			Flags: webauthn.CredentialFlags{
				BackupEligible: c.BackupEligible,
				BackupState:    c.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				SignCount: c.SignCount,
			},
		})
	}
	return &webauthnUser{
		id:          []byte(acct.ID),
		name:        acct.Username,
		displayName: acct.Username,
		credentials: creds,
	}
}

// resolveAccountForCredentials enforces caller-scoping for the credential
// management surface (Issue #2992). Cookie-auth principals (human accounts,
// ADR-021 Amendment 1) may only operate on their own account — IDOR prevention.
// mTLS and API-key principals retain admin-level access via the path {username}.
//
// Returns (account, principal, true) on success, or writes an error response and
// returns (nil, nil, false).
func (s *Server) resolveAccountForCredentials(w http.ResponseWriter, r *http.Request) (*account, *Principal, bool) {
	pathUsername := mux.Vars(r)["username"]
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	isCookieAuth, _ := r.Context().Value(cookieAuthContextKey).(bool)

	if isCookieAuth && principal != nil {
		// Self-service path (human account): resolve from session, not path.
		// Session PrincipalID is the account's UUID; getAccountByID looks it up.
		acct, err := s.getAccountByID(r.Context(), principal.ID)
		if err != nil {
			s.logger.Error("Failed to resolve account for credential operation",
				"principal_id", logging.SanitizeLogValue(principal.ID),
				"error", logging.SanitizeLogValue(err.Error()))
			s.writeErrorResponse(w, http.StatusInternalServerError,
				"Failed to look up account", "STORE_ERROR")
			return nil, nil, false
		}
		if acct == nil {
			s.writeErrorResponse(w, http.StatusNotFound,
				"Account not found", "ACCOUNT_NOT_FOUND")
			return nil, nil, false
		}
		// IDOR rejection: path username must match the session-bound account.
		if pathUsername != acct.Username {
			s.writeErrorResponse(w, http.StatusForbidden,
				"Access denied: passkey operations are scoped to your own account", "FORBIDDEN")
			return nil, nil, false
		}
		return acct, principal, true
	}

	// Admin (mTLS / API-key) path: use path username directly.
	if err := validateUsername(pathUsername); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_USERNAME")
		return nil, nil, false
	}
	acct, err := s.getAccount(r.Context(), pathUsername)
	if err != nil {
		s.logger.Error("Failed to resolve account for credential operation",
			"username", logging.SanitizeLogValue(pathUsername),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to look up account", "STORE_ERROR")
		return nil, nil, false
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusNotFound,
			"Account not found", "ACCOUNT_NOT_FOUND")
		return nil, nil, false
	}
	// Issue #4334: tenant containment. Unlike the cookie-auth path above (self-scoped
	// by construction), an mTLS/API-key admin names the target account by path
	// username, with no tenant check at all — a tenant-scoped admin could otherwise
	// register, list, or revoke WebAuthn credentials for any tenant's account. Not
	// found and out-of-scope return the same response so this surface cannot be used
	// to probe for account existence across tenants.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	// A root-scope operator account is reachable only by a root-scope caller. A
	// tenant-scoped caller — including one bound to the root tenant itself, such as
	// an API key created without tenant_id — must never register, list, rename or
	// revoke a root operator's passkeys: doing so would let it enroll a credential
	// and sign in as the root operator. Same response as not-found.
	if acct.RootScope && !scope.IsRoot() { //architecture:allow-root-scope -- denies non-root callers a root-scope account; a root caller still goes through tenantAccessForScope below
		s.writeErrorResponse(w, http.StatusNotFound,
			"Account not found", "ACCOUNT_NOT_FOUND")
		return nil, nil, false
	}
	// A root-scope account is stored under a system sentinel but belongs to the root
	// tenant, so a root operator reaches its own passkeys without a crossing.
	ownerTenant := s.accountPrincipalTenant(r.Context(), acct)
	if access := s.tenantAccessForScope(r.Context(), scope, ownerTenant, "/api/v1/accounts/{username}/webauthn/*"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, ownerTenant) {
			s.writeErrorResponse(w, http.StatusNotFound,
				"Account not found", "ACCOUNT_NOT_FOUND")
		}
		return nil, nil, false
	}
	return acct, principal, true
}

// handleWebAuthnRegisterBegin handles
// POST /api/v1/accounts/{username}/webauthn/register/begin.
//
// Generates a WebAuthn challenge and returns PublicKeyCredentialCreationOptions.
// The challenge is stored server-side (never trusted from the client); the
// client MUST embed it in clientDataJSON and return it in the finish step.
//
// Cookie-auth principals are self-scoped: the target account is resolved from the
// session, not the path parameter (Issue #2992 IDOR fix).
func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	acct, beginPrincipal, ok := s.resolveAccountForRegistration(w, r)
	if !ok {
		return
	}
	username := acct.Username
	beginActor := ""
	if beginPrincipal != nil {
		beginActor = beginPrincipal.ID
	}

	user := buildWebauthnUser(acct)

	creation, sessionData, tpm, ok := s.beginRegistration(w, r, wa, acct, user)
	if !ok {
		return
	}

	// Store the session server-side, single-use, time-bounded.
	// The authoritative challenge lives in sessionData.Challenge — the server's
	// copy is what FinishRegistration verifies against.
	if out := s.putPendingSession(r.Context(), &s.webAuthnSessions, ceremonyPrefixRegister, username, &webAuthnPendingSession{
		data:    *sessionData,
		expires: time.Now().Add(webAuthnSessionTTL),
		binding: beginActor,

		tpmActivation: tpm,
	}, webAuthnSessionTTL); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return
	}

	s.logger.Info("WebAuthn registration ceremony started",
		"username", logging.SanitizeLogValue(username))

	s.writeResponse(w, http.StatusOK, creation)
}

// handleWebAuthnRegisterFinish handles
// POST /api/v1/accounts/{username}/webauthn/register/finish.
//
// Verifies the authenticator response via the library (challenge match against
// the server-stored value, origin match, RP-ID match, attestation/signature),
// then persists the credential on the account record.
//
// Any extra fields in the request body (including a client-supplied "assurance"
// or "level" claim) are silently ignored by the library's JSON parser — the server
// never reads them. AssuranceStrong is assigned because a WebAuthn authenticator
// was cryptographically verified, never from a caller-asserted claim (ADR-021 §D1).
//
// Cookie-auth principals are self-scoped: the target account is resolved from the
// session, not the path parameter (Issue #2992 IDOR fix). An audit event is emitted
// on success.
func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	acct, principal, ok := s.resolveAccountForRegistration(w, r)
	if !ok {
		return
	}
	username := acct.Username

	actingPrincipalID := ""
	if principal != nil {
		actingPrincipalID = principal.ID
	}

	// Load and unconditionally delete the pending session (single-use enforcement).
	// A second finish attempt returns NO_ACTIVE_REGISTRATION because the session
	// is already consumed, regardless of whether the first attempt succeeded.
	pending, out := s.takePendingSession(r.Context(), &s.webAuthnSessions, ceremonyPrefixRegister, username)
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return
	}
	// Bind at begin, check at finish (Issue #4527): the acting principal must be the
	// one that began. The entry is already consumed either way.
	if out != ceremonyOK || (pending.binding != "" && pending.binding != actingPrincipalID) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active registration session — call begin first", "NO_ACTIVE_REGISTRATION")
		return
	}

	// Server-side challenge freshness enforcement: reject sessions past their TTL.
	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Registration session expired — restart with begin", "SESSION_EXPIRED")
		return
	}

	// Full server-side verification via the library and, for a root agent account, of the
	// TPM attestation. The server assigns AssuranceStrong to this credential because a
	// WebAuthn authenticator was cryptographically verified — not because the client
	// supplied any assurance claim (ADR-021 Decision 1).
	storedCred, ok := s.finishRegistration(w, r, wa, acct, pending)
	if !ok {
		return
	}
	stored := *storedCred

	// Reload from the durable store (not the cache) so a concurrent admin change
	// made since the request began is not overwritten, then write with
	// compare-and-swap keyed on the version just read (Issue #5158).
	freshAcct, err := s.loadAccountFromStore(r.Context(), acct.Username, accountStorageTenant(acct.TenantID))
	if err != nil {
		s.logger.Error("Failed to reload account for credential registration",
			"username", logging.SanitizeLogValue(username),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to reload account state", "STORE_ERROR")
		return
	}
	if !s.checkReloadedAccountForRegistration(w, r, acct, freshAcct, &stored) {
		return
	}

	updatedAcct := *freshAcct
	updatedAcct.Credentials = append(append([]WebAuthnCredential(nil), freshAcct.Credentials...), stored)
	if !s.persistRegisteredAccount(w, r, &updatedAcct, actingPrincipalID,
		"Failed to persist WebAuthn credential", "Account was concurrently modified; retry the registration") {
		return
	}

	s.logger.Info("WebAuthn credential registered",
		"username", logging.SanitizeLogValue(username),
		"label", stored.Label)

	// Audit: record passkey addition (Issue #2992).
	s.emitPasskeyAddedAudit(r.Context(), &updatedAcct, base64.RawURLEncoding.EncodeToString(stored.ID), actingPrincipalID, &stored)

	// Response contains only the credential ID and metadata — no private-key-adjacent
	// material (the server never holds the authenticator private key).
	s.writeResponse(w, http.StatusCreated, WebAuthnRegisterFinishResponse{
		CredentialID: stored.ID,
		Label:        stored.Label,
		RegisteredAt: stored.RegisteredAt,
	})
}

// checkReloadedAccountForRegistration vets the account record reloaded from the
// durable store before an admin-route credential is persisted: it must still be the
// account the request began with, enabled, not have revoked this authenticator, stay
// within the caller's permission ceiling (refuseRegisterEscalation), and pass the
// software-authenticator policy (Issue #6140), which is evaluated on the reloaded
// record. It writes the refusal and returns false when registration must
// not proceed.
func (s *Server) checkReloadedAccountForRegistration(w http.ResponseWriter, r *http.Request, acct, freshAcct *account, stored *WebAuthnCredential) bool {
	switch {
	case freshAcct == nil:
		s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
	case freshAcct.ID != acct.ID:
		// Deleted and recreated under the same username since the request began.
		s.writeErrorResponse(w, http.StatusConflict,
			"Account was concurrently modified; retry the registration", "ACCOUNT_MODIFIED")
	case freshAcct.Disabled:
		s.writeErrorResponse(w, http.StatusForbidden, "Account is disabled", "ACCOUNT_DISABLED")
	case freshAcct.credentialIDRevoked(stored.ID):
		// Re-adding a revoked ID would revive the sessions its revocation ended (Issue #5166).
		s.writeErrorResponse(w, http.StatusConflict,
			"This authenticator was revoked and cannot be registered again", "CREDENTIAL_REVOKED")
	case s.refuseRegisterEscalation(w, r, freshAcct):
		// The account may have been broadened since begin: the ceiling holds on the record
		// the credential is written to.
	default:
		return s.enforceSoftwareAuthenticatorPolicy(w, r, freshAcct, stored)
	}
	return false
}

// resolveAccountForRegistration is resolveAccountForCredentials for the register begin
// and finish routes, with the permission ceiling of refuseRegisterEscalation applied to
// the resolved account. It writes the refusal and returns ok=false when the registration
// must not proceed.
func (s *Server) resolveAccountForRegistration(w http.ResponseWriter, r *http.Request) (*account, *Principal, bool) {
	acct, principal, ok := s.resolveAccountForCredentials(w, r)
	if !ok || s.refuseRegisterEscalation(w, r, acct) {
		return nil, nil, false
	}
	return acct, principal, true
}

// refuseRegisterEscalation applies the account create/reset permission ceiling
// (refuseCredentialEscalation) to a passkey registration on the admin path, where the
// caller names the target account by path username. A passkey registered there signs in
// as the target, so a caller may only register one on an account whose breadth it holds
// itself: a tenant account holding webauthn:register cannot add its key to a broader
// account in its tenant and sign in as it (Epic #6576). An implicit-admin root caller
// holds every breadth and is unaffected. A cookie-authenticated caller registers on its
// own account only (resolveAccountForCredentials), so the ceiling does not apply there.
// It writes 403 PERMISSION_ESCALATION and returns true when the registration must stop.
func (s *Server) refuseRegisterEscalation(w http.ResponseWriter, r *http.Request, target *account) bool {
	if isCookieAuthenticated(r) {
		return false
	}
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	return s.refuseCredentialEscalation(w, principal, target)
}

// checkEnrollmentLinkPreconditions vets a registration on the enrollment-link route,
// before the link is consumed. A link never enrolls an agent: it refuses a CFGMS
// software authenticator for any account, and any credential for an account whose
// software-authenticator flag is set, which enrolls only by an approved key
// (enroll_key.go). The refusal is audited with reasonEnrollmentLink and leaves the
// link outstanding. Otherwise it applies checkEnrollmentPreconditions. It writes the
// refusal and returns false when enrollment must not proceed.
func (s *Server) checkEnrollmentLinkPreconditions(w http.ResponseWriter, r *http.Request, freshAcct *account, stored *WebAuthnCredential) bool {
	if !stored.isSoftwareAuthenticator() && !freshAcct.AllowSoftwareAuthenticator {
		return s.checkEnrollmentPreconditions(w, r, freshAcct, stored)
	}
	s.auditSoftwareAuthenticatorRefused(r.Context(), freshAcct, stored, reasonEnrollmentLink)
	s.logger.Warn("Enrollment link registration refused: agent enrollment needs an approved key",
		"account_id", logging.SanitizeLogValue(freshAcct.ID))
	s.writeErrorResponse(w, http.StatusForbidden,
		"An enrollment link cannot register a software authenticator or enroll this account",
		errCodeSoftwareAuthenticatorNotAllowed)
	return false
}

// checkEnrollmentPreconditions vets the reloaded account for a first-passkey
// enrollment before the link or the approval is consumed: it must have no credential
// yet, must not have revoked this authenticator, and must pass the
// software-authenticator policy (Issue #6140). The enrollment-link route reaches it
// through checkEnrollmentLinkPreconditions; the approved-key route calls it directly.
// It writes the refusal and returns false when enrollment must not proceed.
func (s *Server) checkEnrollmentPreconditions(w http.ResponseWriter, r *http.Request, freshAcct *account, stored *WebAuthnCredential) bool {
	switch {
	case len(freshAcct.Credentials) != 0:
		// Another finish raced ahead (impossible via this path due to LoadAndDelete, but
		// guards against future code paths or direct-store mutations).
		s.writeErrorResponse(w, http.StatusConflict,
			"Account already has enrolled credentials", "ALREADY_ENROLLED")
	case freshAcct.credentialIDRevoked(stored.ID):
		s.writeErrorResponse(w, http.StatusConflict,
			"This authenticator was revoked and cannot be registered again", "CREDENTIAL_REVOKED")
	default:
		return s.enforceSoftwareAuthenticatorPolicy(w, r, freshAcct, stored)
	}
	return false
}

// getWebAuthn returns the configured WebAuthn instance, or nil when not configured.
// Handlers return 503 when this returns nil.
func (s *Server) getWebAuthn() *webauthn.WebAuthn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.webAuthn
}

// SetWebAuthn configures the WebAuthn relying-party instance for the registration
// endpoints. Call after New() but before Start(). When nil, the registration
// endpoints return 503.
//
// The RPID must be the effective domain of the controller (e.g. "example.com");
// RPOrigins must list the fully qualified origins permitted (e.g. "https://example.com").
func (s *Server) SetWebAuthn(wa *webauthn.WebAuthn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.webAuthn = wa
}

// NewWebAuthnFromConfig creates a webauthn.WebAuthn instance from the provided values.
// Returns an error when rpID is empty, rpOrigins is empty, or any origin is not HTTPS.
// There is no local-development bypass: an insecure origin is refused unconditionally,
// because a plausible-looking exception here would make a phishing-resistant
// authenticator verify against the wrong origin (Issue #3713).
// Intended for use during controller startup and in integration tests.
func NewWebAuthnFromConfig(rpID, rpDisplayName string, rpOrigins []string) (*webauthn.WebAuthn, error) {
	if rpID == "" {
		return nil, fmt.Errorf("webauthn config invalid: rp_id must not be empty")
	}
	if len(rpOrigins) == 0 {
		return nil, fmt.Errorf("webauthn config invalid: rp_origins must not be empty")
	}
	for _, origin := range rpOrigins {
		if !strings.HasPrefix(origin, "https://") {
			return nil, fmt.Errorf("webauthn config invalid: origin %q must use https", origin)
		}
	}

	cfg := &webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpDisplayName,
		RPOrigins:     rpOrigins,
	}
	wa, err := webauthn.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("webauthn config invalid: %w", err)
	}
	return wa, nil
}

// handlePresenceBegin handles POST /api/v1/webauthn/presence/begin.
//
// Issues a WebAuthn assertion challenge scoped to the authenticated principal's
// credentials. The client must call this before performing a presence-gated action:
// every permission whose permissionAssurance entry has RequireUserPresence: true,
// minus the routes in that entry's PresenceExemptRoutes.
// A tenant assurance-policy override can also require presence for a permission.
//
// userVerification is always "required" — this is the one place where the
// authenticator gesture must be visible to the user (ADR-021 Decision 4).
// Contrast with silent continuity proofs (a separate story) which use "discouraged".
//
// Design choice: separate endpoint (not folded into the existing login/register flow)
// because presence is not a session-minting ceremony — it produces a short-lived
// single-use token rather than a session token, and its session key space is
// separate (webAuthnPresenceSessions, keyed by principalID, not username).
//
// Account lookup fix (Issue #4287): resolves the account via getAccountByID, not
// getAccount. principal.ID is the account's internal ID (uuid.New(), set by
// extractAdminPrincipal/the session and cookie auth branches in middleware.go for
// every BOUND principal — mTLS cert binding, cfg-CLI session, web-session cookie) —
// never the username getAccount expects. Calling getAccount(ctx, principal.ID) here
// 404'd every real presence ceremony run by a bound account; only the unbound
// bootstrap-fallback admin (whose principal.ID happens to be the certificate's
// CommonName, coincidentally username-shaped) could ever reach past it, which is why
// this went unnoticed by principal-scoped unit tests that set Principal.ID directly to
// a fabricated username. handlePresenceFinish carries the identical fix.
func (s *Server) handlePresenceBegin(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}

	// Presence ceremonies are only meaningful for principals with registered credentials.
	acct, err := s.getAccountByID(r.Context(), principal.ID)
	if err != nil {
		s.logger.Error("Failed to look up account for presence begin",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to look up account", "STORE_ERROR")
		return
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusNotFound,
			"Account not found — WebAuthn credential required for presence ceremony", "ACCOUNT_NOT_FOUND")
		return
	}
	// Issue #6143: only credentials the software-authenticator policy permits.
	permitted, _ := s.permittedAccountView(r.Context(), acct)
	if len(permitted.Credentials) == 0 {
		s.writeErrorResponse(w, http.StatusConflict,
			"No WebAuthn credentials registered — enroll a passkey first", "NO_CREDENTIALS")
		return
	}

	action, ok := s.decodePresenceBinding(w, r)
	if !ok {
		return
	}

	user := buildWebauthnUser(permitted)

	// BeginLogin with userVerification=required: the authenticator MUST verify the
	// user (PIN, biometric) — "discouraged" or "preferred" are insufficient here.
	assertion, sessionData, err := wa.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.logger.Error("WebAuthn BeginLogin failed for presence ceremony",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to begin presence ceremony", "WEBAUTHN_BEGIN_ERROR")
		return
	}

	// Store server-side, single-use, time-bounded (same TTL as registration sessions).
	if out := s.putPendingSession(r.Context(), &s.webAuthnPresenceSessions, ceremonyPrefixPresence, principal.ID, &webAuthnPendingSession{
		data:    *sessionData,
		expires: time.Now().Add(webAuthnSessionTTL),
		binding: principal.ID,
		action:  action,

		relayRequestID: r.URL.Query().Get(cliPresenceRequestIDParam),
	}, webAuthnSessionTTL); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return
	}

	s.logger.Info("WebAuthn presence ceremony started",
		"principal_id", logging.SanitizeLogValue(principal.ID))

	s.writeResponse(w, http.StatusOK, assertion)
}

// cliPresenceRequestIDParam is the query parameter carrying the CLI presence-relay
// request ID (Issue #4287) that a browser-side ceremony is completing. When present,
// handlePresenceFinish copies that request's action binding (method, path, body hash,
// permission) onto the minted presenceTokenRecord verbatim — never from anything the
// browser itself supplies — and hands the token to the durable request record for the
// waiting CLI to collect. See handlers_cli_presence.go's package doc comment for why
// the binding is trustworthy: it was written by the CLI's own authenticated lodge
// call, not by this browser request.
const cliPresenceRequestIDParam = "cli_presence_request_id"

// handlePresenceFinish handles POST /api/v1/webauthn/presence/finish.
//
// Verifies the authenticator assertion response and, on success, mints a short-lived
// single-use presence token (presenceTokenTTL) that the client passes in the
// X-Presence-Token header on the guarded action request. requirePermission consumes
// the token atomically (LoadAndDelete), so replay is impossible.
//
// Security properties:
//   - Challenge freshness: server-stored session data is deleted on every finish attempt
//     (LoadAndDelete), preventing replay of a stale begin response.
//   - Single-use: the presence token is consumed on first use by requirePermission.
//   - Short TTL: presenceTokenTTL (30 s) bounds the window for a hijacked session to
//     replay a presence proof — even if the session continuity is intact.
//   - Scope: the token is bound to the principal ID that ran the ceremony. requirePermission
//     rejects the token with a step-up 401 if the acting principal differs from
//     record.principalID (ADR-021 Decision 4) — presence proved by principal A can never
//     satisfy the gate for principal B's action. The gate is single-use + TTL + principal binding.
//   - Action binding (Issue #4287, ADR-021 Amendment 7): when the caller names a CLI
//     presence-relay request via cliPresenceRequestIDParam, the minted token additionally
//     carries that request's method/path/body-hash/permission, and requirePermission
//     rejects it outright for any other request. Without that query parameter (the
//     browser step-up flow, StepUpModal.tsx) the token carries the action named in the
//     begin body (Issue #5142); a ceremony begun without one is refused at finish.
//
// requirePermission checks the minted token on every route whose permissionAssurance
// entry has RequireUserPresence: true (minus its PresenceExemptRoutes).
func (s *Server) handlePresenceFinish(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}

	acct, ok := s.loadPresenceFinishAccount(w, r, principal)
	if !ok {
		return
	}

	cliPresenceReq, ok := s.resolveCliPresenceRequest(w, r, principal)
	if !ok {
		return
	}

	// Load and unconditionally delete the pending session (single-use enforcement).
	pending, out := s.takePendingSession(r.Context(), &s.webAuthnPresenceSessions, ceremonyPrefixPresence, principal.ID)
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return
	}
	if out != ceremonyOK || (pending.binding != "" && pending.binding != principal.ID) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active presence session — call begin first", "NO_ACTIVE_PRESENCE_SESSION")
		return
	}

	if s.rejectPresenceRelayMismatch(w, r, principal, pending) {
		return
	}

	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Presence session expired — restart with begin", "SESSION_EXPIRED")
		return
	}

	permitted, _ := s.permittedAccountView(r.Context(), acct) // Issue #6143
	user := buildWebauthnUser(permitted)

	// Full server-side assertion verification: challenge, origin, RP-ID, signature.
	// The library enforces userVerification=required (set at begin time) via SessionData.
	credential, assertedID, err := finishLoginWithCredentialID(wa, user, pending.data, r)
	if err != nil {
		s.logger.Warn("WebAuthn FinishLogin failed for presence ceremony",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.auditSoftwareAuthenticatorFailure(r.Context(), acct, assertedID, presenceAuditActionFailure)
		s.writeErrorResponse(w, http.StatusBadRequest,
			"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return
	}

	if cliPresenceReq == nil && !pending.action.valid() {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Presence ceremony was begun without an action binding", "PRESENCE_BINDING_REQUIRED")
		return
	}

	token, tokenHash, ok := s.mintPresenceToken(w, principal.ID)
	if !ok {
		return
	}
	record := newPresenceTokenRecord(principal.ID, cliPresenceReq, pending.action)
	if out := s.putPresenceToken(r.Context(), tokenHash, record); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return
	}

	if cliPresenceReq != nil && !s.approveCliPresenceRequest(w, r, cliPresenceReq, principal, token, tokenHash) {
		return
	}

	s.auditCredentialUseSuccess(r.Context(), acct, credential.ID, presenceAuditActionSuccess)
	s.logger.Info("Presence token minted",
		"principal_id", logging.SanitizeLogValue(principal.ID),
		"permission_id", logging.SanitizeLogValue(record.boundPermissionID))

	s.writeResponse(w, http.StatusOK, WebAuthnPresenceFinishResponse{
		PresenceToken: token,
		ExpiresIn:     int(presenceTokenTTL.Seconds()),
	})
}

// mintPresenceToken mints a 32-byte cryptographically random presence token and returns
// it with its hash. On failure it writes the response and returns ok=false.
func (s *Server) mintPresenceToken(w http.ResponseWriter, principalID string) (token, tokenHash string, ok bool) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		s.logger.Error("Failed to generate presence token",
			"principal_id", logging.SanitizeLogValue(principalID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to generate presence token", "TOKEN_GEN_ERROR")
		return "", "", false
	}
	token = base64.RawURLEncoding.EncodeToString(tokenBytes)
	return token, hashPresenceToken(token), true
}

// newPresenceTokenRecord builds the record a minted presence token is stored under. With
// a CLI presence request (Issue #4287, ADR-021 Amendment 7) the token is bound to the exact
// action the CLI lodged — copied verbatim from the durable request record, never from
// anything the browser request supplied directly. Otherwise (Issue #5142) the browser
// step-up flow binds it to the action named at begin. No unbound token is ever minted.
func newPresenceTokenRecord(principalID string, cliPresenceReq *pendingCliPresenceRequest, action *presenceActionBinding) *presenceTokenRecord {
	record := &presenceTokenRecord{
		principalID: principalID,
		expires:     time.Now().Add(presenceTokenTTL),
	}
	if cliPresenceReq != nil {
		record.boundMethod = cliPresenceReq.Method
		record.boundPath = cliPresenceReq.Path
		record.boundBodyHash = cliPresenceReq.BodyHash
		record.boundPermissionID = cliPresenceReq.PermissionID
		return record
	}
	record.boundMethod = action.Method
	record.boundPath = action.Path
	record.boundBodyHash = action.BodyHash
	record.boundPermissionID = action.PermissionID
	return record
}

// decodePresenceBinding reads the optional action binding from the presence begin
// body. Issue #5142: the browser step-up flow names the guarded request it is about
// to retry. An absent body is allowed here because the CLI presence relay begins
// without one (its binding comes from the lodged request at finish); finish refuses
// to mint a token when neither source supplied a binding. On a malformed or invalid
// binding it writes the 400 response and returns ok=false.
func (s *Server) decodePresenceBinding(w http.ResponseWriter, r *http.Request) (action *presenceActionBinding, ok bool) {
	if r.Body == nil {
		return nil, true
	}
	var in presenceActionBinding
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	err := dec.Decode(&in)
	if err == io.EOF {
		return nil, true
	}
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Invalid presence begin body", "INVALID_REQUEST")
		return nil, false
	}
	if !in.valid() {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Presence binding requires method, path, body_hash and permission_id", "INVALID_REQUEST")
		return nil, false
	}
	target, pathOK := canonicalizeBindingTarget(in.Path)
	if !pathOK {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Presence binding path must be an absolute request path", "INVALID_REQUEST")
		return nil, false
	}
	in.Method = strings.ToUpper(in.Method)
	in.Path = target
	return &in, true
}

// loadPresenceFinishAccount loads the principal's account for the presence finish
// handler. On failure it writes the response and returns ok=false.
func (s *Server) loadPresenceFinishAccount(w http.ResponseWriter, r *http.Request, principal *Principal) (*account, bool) {
	acct, err := s.getAccountByID(r.Context(), principal.ID)
	if err != nil {
		s.logger.Error("Failed to look up account for presence finish",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusNotFound,
			"Account not found", "ACCOUNT_NOT_FOUND")
		return nil, false
	}
	return acct, true
}

// resolveCliPresenceRequest resolves the CLI presence-relay request (if any) named by
// the request's query parameter. Issue #4287: it runs before the single-use WebAuthn
// session is consumed — an unknown/expired/mismatched-account request must fail before
// the ceremony is spent, not after. It returns (nil, true) when no request is named; on
// failure it writes the response and returns ok=false.
func (s *Server) resolveCliPresenceRequest(w http.ResponseWriter, r *http.Request, principal *Principal) (*pendingCliPresenceRequest, bool) {
	reqID := r.URL.Query().Get(cliPresenceRequestIDParam)
	if reqID == "" {
		return nil, true
	}
	cliPresenceReq, cpErr := s.getCliPresenceRequestByID(r.Context(), reqID)
	if cpErr != nil {
		s.logger.Error("Failed to look up cli-presence request for presence finish",
			"error", logging.SanitizeLogValue(cpErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to look up presence request", "STORE_ERROR")
		return nil, false
	}
	if cliPresenceReq == nil || cliPresenceReq.Status != cliPresenceRequestStatusPending ||
		time.Now().UTC().After(cliPresenceReq.ExpiresAt) {
		s.writeErrorResponse(w, http.StatusNotFound,
			"Presence request not found or expired", "REQUEST_NOT_FOUND")
		return nil, false
	}
	// Desired State 3 [REQUIRED TEST]: the browser session running this ceremony
	// must resolve to the same account that lodged the request — never a
	// different one, even if that other account also holds AssuranceStrong.
	if cliPresenceReq.LodgedByPrincipalID != principal.ID {
		s.writeErrorResponse(w, http.StatusForbidden,
			"Presence request was lodged by a different account", "REQUEST_ACCOUNT_MISMATCH")
		return nil, false
	}
	return cliPresenceReq, true
}

// rejectPresenceRelayMismatch refuses a finish whose relay request ID differs from the
// one the ceremony was begun with, writing the 403 response and returning true. The take
// of the pending session is the only read the stores offer, so a refused mismatch puts
// the ceremony back: the legitimate finish must still be possible afterwards.
func (s *Server) rejectPresenceRelayMismatch(w http.ResponseWriter, r *http.Request, principal *Principal, pending *webAuthnPendingSession) bool {
	if pending.relayRequestID == r.URL.Query().Get(cliPresenceRequestIDParam) {
		return false
	}
	if remaining := time.Until(pending.expires); remaining > 0 {
		if restoreOut := s.putPendingSession(r.Context(), &s.webAuthnPresenceSessions, ceremonyPrefixPresence, principal.ID, pending, remaining); restoreOut != ceremonyOK {
			s.logger.Warn("Failed to restore presence ceremony after request mismatch",
				"principal_id", logging.SanitizeLogValue(principal.ID))
		}
	}
	s.writeErrorResponse(w, http.StatusForbidden,
		"Presence request does not belong to this ceremony", "REQUEST_CEREMONY_MISMATCH")
	return true
}

// approveCliPresenceRequest hands the minted token to the durable request record for the
// waiting CLI's collect poll (mirrors handleApproveCliLoginRequest minting a session onto
// pendingCliLoginRequest). Issue #4287. Best-effort revert of the just-minted token if the
// persist fails, so a persist failure never strands an unreachable-but-live token; in that
// case it writes the 500 response and returns false.
func (s *Server) approveCliPresenceRequest(w http.ResponseWriter, r *http.Request, cliPresenceReq *pendingCliPresenceRequest, principal *Principal, token, tokenHash string) bool {
	now := time.Now().UTC()
	cliPresenceReq.Status = cliPresenceRequestStatusApproved
	cliPresenceReq.ApprovedAt = &now
	cliPresenceReq.ApprovedBy = principal.ID
	cliPresenceReq.PresenceToken = token
	if err := s.persistCliPresenceRequest(r.Context(), cliPresenceReq); err != nil {
		s.logger.Error("Failed to persist cli-presence approval",
			"request_id", logging.SanitizeLogValue(cliPresenceReq.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.discardPresenceToken(r.Context(), tokenHash)
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to complete presence request", "STORE_ERROR")
		return false
	}
	s.logger.Info("Cli-presence request approved",
		"request_id", logging.SanitizeLogValue(cliPresenceReq.ID),
		"principal_id", logging.SanitizeLogValue(principal.ID))
	s.emitCliPresenceAudit(r.Context(), "cli_presence.approved", principal.ID, business.AuditUserTypeHuman,
		cliPresenceReq.ID, business.AuditResultSuccess, business.AuditSeverityHigh)
	return true
}

// handleWebAuthnListCredentials handles
// GET /api/v1/accounts/{username}/webauthn/credentials.
//
// Returns public metadata for all WebAuthn credentials registered to the account.
// The public key bytes are omitted from the response — only the credential ID,
// label, transport hints, registration timestamp, and last-used timestamp are
// returned (sufficient for display and for identifying a credential to revoke).
//
// Cookie-auth principals are self-scoped: the target account is resolved from the
// session, not the path parameter (Issue #2992 IDOR fix).
func (s *Server) handleWebAuthnListCredentials(w http.ResponseWriter, r *http.Request) {
	acct, _, ok := s.resolveAccountForCredentials(w, r)
	if !ok {
		return
	}

	currentCred := s.currentSessionCredentialID(r)

	infos := make([]WebAuthnCredentialInfo, 0, len(acct.Credentials))
	for _, c := range acct.Credentials {
		infos = append(infos, WebAuthnCredentialInfo{
			DeviceType:   passkeyDeviceType(c.Transport),
			Synced:       c.BackupState,
			AAGUID:       hex.EncodeToString(c.AAGUID),
			Software:     c.isSoftwareAuthenticator(),
			TPMAttested:  c.tpmAttested(),
			SyncCapable:  c.BackupEligible,
			Current:      len(currentCred) > 0 && bytes.Equal(currentCred, c.ID),
			ID:           base64.RawURLEncoding.EncodeToString(c.ID),
			Label:        c.Label,
			Transport:    c.Transport,
			RegisteredAt: c.RegisteredAt,
			LastUsedAt:   c.LastUsedAt,
		})
	}

	s.writeResponse(w, http.StatusOK, WebAuthnListResponse{
		Username:    acct.Username,
		Credentials: infos,
	})
}

// passkeyDeviceType derives a coarse device type from stored transport hints.
// Attachment and AAGUID are not stored, so this is a heuristic: it says nothing
// about whether the credential is synced (that comes only from BackupState).
func passkeyDeviceType(transports []string) string {
	var platform, security, hybrid bool
	for _, t := range transports {
		switch t {
		case "internal":
			platform = true
		case "usb", "nfc", "ble":
			security = true
		case "hybrid":
			hybrid = true
		}
	}
	switch {
	case platform:
		return passkeyDevicePlatform
	case security:
		return passkeyDeviceSecurityKey
	case hybrid:
		return passkeyDevicePhoneOther
	default:
		return passkeyDeviceUnknown
	}
}

// currentSessionCredentialID returns the credential ID that last proved the
// caller's cookie web session, or nil when the caller has no web session
// (Bearer, API-key, mTLS) or the session recorded no credential.
func (s *Server) currentSessionCredentialID(r *http.Request) []byte {
	sessID, _ := r.Context().Value(webSessionIDContextKey).(string)
	if sessID == "" || s.webSessionManager == nil {
		return nil
	}
	sess, err := s.webSessionManager.GetByID(r.Context(), sessID)
	if err != nil || sess == nil {
		return nil
	}
	return sess.CredentialID
}

// sanitizePasskeyLabel trims, strips control characters and caps the label at
// maxPasskeyLabelLen runes. The label is display text only.
func sanitizePasskeyLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, label)
	label = strings.TrimSpace(label)
	if rs := []rune(label); len(rs) > maxPasskeyLabelLen {
		label = string(rs[:maxPasskeyLabelLen])
	}
	return label
}

// handleWebAuthnRenameCredential handles
// PATCH /api/v1/accounts/{username}/webauthn/credentials/{credential_id}.
//
// Updates the display label of one credential (Issue #4626). Account scoping is
// identical to revoke: cookie-auth principals are self-scoped, admin callers are
// tenant-contained by resolveAccountForCredentials. Persisted via compare-and-swap.
func (s *Server) handleWebAuthnRenameCredential(w http.ResponseWriter, r *http.Request) {
	acct, principal, ok := s.resolveAccountForCredentials(w, r)
	if !ok {
		return
	}

	credIDBytes, err := base64.RawURLEncoding.DecodeString(mux.Vars(r)["credential_id"])
	if err != nil || len(credIDBytes) == 0 {
		s.writeErrorResponse(w, http.StatusBadRequest, "credential_id must be base64url encoded", "INVALID_CREDENTIAL_ID")
		return
	}

	var req WebAuthnRenameRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return
	}
	newLabel := sanitizePasskeyLabel(req.Label)
	if newLabel == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "label is required", "INVALID_LABEL")
		return
	}

	actingPrincipalID := ""
	if principal != nil {
		actingPrincipalID = principal.ID
	}

	freshAcct, err := s.loadAccountFromStore(r.Context(), acct.Username, accountStorageTenant(acct.TenantID))
	if err != nil {
		s.logger.Error("Failed to reload account for credential rename",
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to reload account state", "STORE_ERROR")
		return
	}
	if freshAcct == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
		return
	}

	updatedAcct := *freshAcct
	updatedAcct.Credentials = make([]WebAuthnCredential, len(freshAcct.Credentials))
	copy(updatedAcct.Credentials, freshAcct.Credentials)
	found := false
	oldLabel := ""
	for i := range updatedAcct.Credentials {
		if bytes.Equal(updatedAcct.Credentials[i].ID, credIDBytes) {
			found = true
			oldLabel = updatedAcct.Credentials[i].Label
			updatedAcct.Credentials[i].Label = newLabel
			break
		}
	}
	if !found {
		s.writeErrorResponse(w, http.StatusNotFound, "Credential not found on this account", "CREDENTIAL_NOT_FOUND")
		return
	}

	newVersion, swapped, persistErr := s.persistAccountCAS(r.Context(), &updatedAcct, actingPrincipalID)
	if persistErr != nil {
		s.logger.Error("Failed to persist credential rename",
			"username", logging.SanitizeLogValue(freshAcct.Username),
			"error", logging.SanitizeLogValue(persistErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to persist credential rename", "STORE_ERROR")
		return
	}
	if !swapped {
		s.writeErrorResponse(w, http.StatusConflict,
			"Account was concurrently modified; retry the rename", "ACCOUNT_MODIFIED")
		return
	}
	updatedAcct.Version = newVersion
	s.cacheAccount(&updatedAcct)

	s.logger.Info("WebAuthn credential renamed",
		"username", logging.SanitizeLogValue(freshAcct.Username),
		"acting_principal", logging.SanitizeLogValue(actingPrincipalID))
	s.emitPasskeyRenamedAudit(r.Context(), &updatedAcct, base64.RawURLEncoding.EncodeToString(credIDBytes), oldLabel, newLabel, actingPrincipalID)

	w.WriteHeader(http.StatusNoContent)
}

// emitPasskeyRenamedAudit records a passkey-renamed audit event with the old and new label.
func (s *Server) emitPasskeyRenamedAudit(ctx context.Context, acct *account, credentialID, oldLabel, newLabel, actingPrincipalID string) {
	if s.auditManager == nil {
		return
	}
	tenantID := acct.TenantID
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	details := map[string]interface{}{
		"credential_id": logging.SanitizeLogValue(credentialID),
		"old_label":     logging.SanitizeLogValue(oldLabel),
		"new_label":     logging.SanitizeLogValue(newLabel),
	}
	if actingPrincipalID != acct.ID {
		details["acting_principal"] = logging.SanitizeLogValue(actingPrincipalID)
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventSystemAccess).
		Action("account.passkey_renamed").
		User(acct.ID, business.AuditUserTypeHuman).
		Resource("account", logging.SanitizeLogValue(acct.Username), "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityLow).
		Details(details)
	if err := s.auditManager.RecordEvent(ctx, b); err != nil {
		s.logger.Warn("Failed to emit passkey_renamed audit event",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// enrollmentTokenHeader is the HTTP request header that carries the single-use
// enrollment magic-link token for first-passkey enrollment (Issue #2966).
// The raw token (hex-encoded, 160-bit) is presented here; the server computes
// SHA-256 and compares in constant time against the stored hash.
const enrollmentTokenHeader = "X-Enrollment-Token"

// reloadEnrollmentAccount re-reads acct from the durable store for the enrollment begin
// and returns the fresh record (acct itself when the store has none). On a store error
// it answers 500 and returns ok == false.
func (s *Server) reloadEnrollmentAccount(w http.ResponseWriter, r *http.Request, acct *account) (*account, bool) {
	fresh, err := s.loadAccountFromStore(r.Context(), acct.Username, accountStorageTenant(acct.TenantID))
	if err != nil {
		s.logger.Error("Failed to verify account state for enrollment begin",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to look up account", "STORE_ERROR")
		return nil, false
	}
	if fresh == nil {
		return acct, true
	}
	return fresh, true
}

// finishRegistration is the verification both registration-finish handlers share: the
// library verifies the response body against the pending session (challenge, origin,
// RP ID, attestation), a root agent account's TPM attestation is verified and recorded,
// and the credential record is built. The optional label comes from the query string,
// not the request body, which the library consumed. On failure it audits where
// applicable, answers and returns ok == false.
func (s *Server) finishRegistration(w http.ResponseWriter, r *http.Request, wa *webauthn.WebAuthn, acct *account, pending *webAuthnPendingSession) (*WebAuthnCredential, bool) {
	credential, err := wa.FinishRegistration(buildWebauthnUser(acct), pending.data, r)
	if err != nil {
		s.logger.Warn("WebAuthn FinishRegistration verification failed",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.auditRegistrationVerifyFailure(r.Context(), acct, pending)
		s.writeErrorResponse(w, http.StatusBadRequest,
			"WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}
	stored := newStoredCredential(credential, logging.SanitizeLogValue(r.URL.Query().Get("label")), time.Now().UTC())
	if !s.applyTPMAttestation(w, r, acct, pending, credential, &stored) {
		return nil, false
	}
	return &stored, true
}

// persistRegisteredAccount writes the account with its new credential by
// compare-and-swap, adopts the new version and refreshes the cache. On a store error it
// answers 500 (logging failMsg) and on a lost race 409 (conflictMsg), returning false.
//
// Every registration route adds its credential through here, so here the account's
// approved enrollment key is withdrawn (Epic #6825): an approval authorizes only a
// first passkey, and one left beside a credential would come back to life when that
// credential is revoked.
func (s *Server) persistRegisteredAccount(w http.ResponseWriter, r *http.Request, updated *account, actingPrincipalID, failMsg, conflictMsg string) bool {
	updated.ApprovedKey = nil
	newVersion, swapped, err := s.persistAccountCAS(r.Context(), updated, actingPrincipalID)
	if err != nil {
		s.logger.Error(failMsg,
			"account_id", logging.SanitizeLogValue(updated.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to persist credential", "STORE_ERROR")
		return false
	}
	if !swapped {
		s.writeErrorResponse(w, http.StatusConflict, conflictMsg, "ACCOUNT_MODIFIED")
		return false
	}
	updated.Version = newVersion
	s.cacheAccount(updated)
	return true
}

// handlePasskeyEnrollBegin handles POST /api/v1/web/passkey/enroll/begin.
//
// The caller presents the raw enrollment token in X-Enrollment-Token. The server:
//  1. Looks up the account by token hash (never by caller-supplied username).
//  2. Verifies the token is unexpired and not revoked.
//  3. Starts a WebAuthn registration ceremony scoped to that account.
//  4. Stores the pending session keyed by tokenHash (not username) so the finish
//     step can find it without trusting any caller-supplied identity.
//
// This route is on the BASE router (public) — the token IS the auth credential.
func (s *Server) handlePasskeyEnrollBegin(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	rawToken := r.Header.Get(enrollmentTokenHeader)
	if rawToken == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			enrollmentTokenHeader+" header is required", "MISSING_ENROLLMENT_TOKEN")
		return
	}

	// Resolve account by token — never by a caller-supplied path variable.
	// This prevents the cross-account credential injection described in the issue.
	acct, err := s.getAccountByEnrollmentToken(r.Context(), rawToken)
	if err != nil {
		s.logger.Error("Failed to look up account for enrollment begin",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to look up account", "STORE_ERROR")
		return
	}
	if acct == nil {
		// No account with this token or token does not exist.
		// Return the same error as invalid/expired to prevent account enumeration.
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"Invalid or expired enrollment token", "TOKEN_INVALID")
		return
	}

	// The token lookup may be served from the cache; re-read the durable store so a
	// disable committed by another node or request is honoured.
	fresh, ok := s.reloadEnrollmentAccount(w, r, acct)
	if !ok {
		return
	}
	acct = fresh

	// A disabled account must not gain a credential (containment control).
	if acct.Disabled || !verifyEnrollmentToken(acct, rawToken) {
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"Invalid or expired enrollment token", "TOKEN_INVALID")
		return
	}

	user := buildWebauthnUser(acct)

	creation, sessionData, tpm, ok := s.beginRegistration(w, r, wa, acct, user)
	if !ok {
		return
	}

	// Key the ceremony by tokenHash, not username. This decouples the session lookup
	// from any caller-supplied identity at finish time (self-scoping invariant).
	tokenHash := hashEnrollmentToken(rawToken)
	if out := s.putPendingSession(r.Context(), &s.passkeyEnrollSessions, ceremonyPrefixEnroll, tokenHash, &webAuthnPendingSession{
		data:    *sessionData,
		expires: time.Now().Add(webAuthnSessionTTL),
		binding: acct.ID,

		tpmActivation: tpm,
	}, webAuthnSessionTTL); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return
	}

	s.logger.Info("Passkey enrollment ceremony started",
		"account_id", logging.SanitizeLogValue(acct.ID))

	s.writeResponse(w, http.StatusOK, creation)
}

// handlePasskeyEnrollFinish handles POST /api/v1/web/passkey/enroll/finish.
//
// The caller presents X-Enrollment-Token and the WebAuthn registration response body.
// The server:
//  1. Loads and atomically deletes the pending ceremony (single-use enforcement).
//  2. Verifies the WebAuthn response cryptographically.
//  3. Reloads the account from the durable store (for CAS freshness).
//  4. Under the CAS precondition: token still valid + zero registered credentials,
//     and the credential is neither a CFGMS software authenticator nor for an account
//     with the software-authenticator flag set (checkEnrollmentLinkPreconditions).
//  5. Appends the credential, marks the token consumed, persists, audits.
//
// The LoadAndDelete on passkeyEnrollSessions is the primary concurrency gate: only one
// finish request per ceremony can succeed (the second gets NO_ACTIVE_ENROLLMENT). The
// store-fresh reload at step 3 guards against admin-mediated mutations between begin and
// finish (TOCTOU hardening — ADR-021 Amendment 1 security property 3).
func (s *Server) handlePasskeyEnrollFinish(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}

	rawToken := r.Header.Get(enrollmentTokenHeader)
	if rawToken == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			enrollmentTokenHeader+" header is required", "MISSING_ENROLLMENT_TOKEN")
		return
	}

	tokenHash := hashEnrollmentToken(rawToken)

	// LoadAndDelete is the single-use gate: only the first finish call succeeds.
	pending, out := s.takePendingSession(r.Context(), &s.passkeyEnrollSessions, ceremonyPrefixEnroll, tokenHash)
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return
	}
	if out != ceremonyOK {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active enrollment session — call begin first", "NO_ACTIVE_ENROLLMENT")
		return
	}

	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Enrollment session expired — restart with begin", "SESSION_EXPIRED")
		return
	}

	// Resolve account by token for WebAuthn user construction.
	// We look up from cache here; CAS reload from store follows below.
	acct, err := s.getAccountByEnrollmentToken(r.Context(), rawToken)
	if err != nil {
		s.logger.Error("Failed to look up account for enrollment finish",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to look up account", "STORE_ERROR")
		return
	}
	if acct == nil || acct.Disabled || !verifyEnrollmentToken(acct, rawToken) {
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"Enrollment token is no longer valid", "TOKEN_INVALID")
		return
	}
	// Bind at begin, check at finish (Issue #4527): the ceremony began for this account.
	if pending.binding != "" && pending.binding != acct.ID {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active enrollment session — call begin first", "NO_ACTIVE_ENROLLMENT")
		return
	}

	// Full library-level WebAuthn verification (challenge, origin, RP-ID, attestation)
	// and, for a root agent account, of the TPM attestation.
	storedCred, ok := s.finishRegistration(w, r, wa, acct, pending)
	if !ok {
		return
	}
	stored := *storedCred

	// CAS reload: re-read from the durable store (not cache) to detect any
	// admin-mediated mutations that occurred between begin and finish.
	// Combined with LoadAndDelete above, this closes the TOCTOU window.
	freshAcct, freshErr := s.loadAccountFromStore(r.Context(), acct.Username, accountStorageTenant(acct.TenantID))
	if freshErr != nil {
		s.logger.Error("CAS reload failed for enrollment finish",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(freshErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to verify account state", "STORE_ERROR")
		return
	}
	if freshAcct == nil || freshAcct.Disabled || !verifyEnrollmentToken(freshAcct, rawToken) {
		// Token was revoked or expired by an admin between begin and finish.
		s.writeErrorResponse(w, http.StatusGone,
			"Enrollment token is no longer valid", "TOKEN_INVALID")
		return
	}
	if !s.checkEnrollmentLinkPreconditions(w, r, freshAcct, &stored) {
		return
	}

	// Precondition satisfied. Build updated account: append credential, consume token.
	updatedAcct := *freshAcct
	updatedAcct.Credentials = []WebAuthnCredential{stored}
	updatedAcct.EnrollmentLinkRevoked = true

	if !s.persistRegisteredAccount(w, r, &updatedAcct, "",
		"Failed to persist enrollment credential", "Account was concurrently modified; restart enrollment") {
		return
	}

	// Audit: record account, credential ID, and delivery channel.
	credIDStr := base64.RawURLEncoding.EncodeToString(stored.ID)
	s.emitEnrollmentAudit(r.Context(), &updatedAcct, credIDStr, &stored)
	s.logger.Info("First passkey enrolled via magic link",
		"account_id", logging.SanitizeLogValue(updatedAcct.ID),
		"username", logging.SanitizeLogValue(updatedAcct.Username))

	s.writeResponse(w, http.StatusCreated, WebAuthnRegisterFinishResponse{
		CredentialID: stored.ID,
		Label:        stored.Label,
		RegisteredAt: stored.RegisteredAt,
	})
}

// registrationAuditDetails adds the authenticator facts recorded at registration
// to an audit event's details. software_authenticator reflects a self-asserted
// AAGUID: it labels the credential and is not proof of what produced it.
func registrationAuditDetails(details map[string]interface{}, cred *WebAuthnCredential) map[string]interface{} {
	details["aaguid"] = hex.EncodeToString(cred.AAGUID)
	details["attestation_format"] = cred.AttestationFormat
	details["software_authenticator"] = cred.isSoftwareAuthenticator()
	if cred.tpmAttested() {
		tpmAuditDetails(details, cred.TPMAttestation)
	}
	return details
}

// Delivery channels recorded on a first-passkey enrollment audit event.
const (
	enrollmentChannelMagicLink   = "magic_link"
	enrollmentChannelApprovedKey = "approved_key"
)

// emitEnrollmentAudit records a first-passkey enrollment audit event for the
// enrollment-link route.
func (s *Server) emitEnrollmentAudit(ctx context.Context, acct *account, credentialID string, cred *WebAuthnCredential) {
	s.emitEnrollmentChannelAudit(ctx, acct, credentialID, cred, enrollmentChannelMagicLink, "")
}

// emitEnrollmentChannelAudit records a first-passkey enrollment audit event for the
// delivery channel that authorized it. keyFingerprint is the approved key's fingerprint
// on the approved-key channel and empty otherwise.
func (s *Server) emitEnrollmentChannelAudit(ctx context.Context, acct *account, credentialID string, cred *WebAuthnCredential, channel, keyFingerprint string) {
	if s.auditManager == nil {
		return
	}
	tenantID := acct.TenantID
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	details := map[string]interface{}{
		"credential_id":    logging.SanitizeLogValue(credentialID),
		"delivery_channel": channel,
	}
	if keyFingerprint != "" {
		details["key_fingerprint"] = logging.SanitizeLogValue(keyFingerprint)
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventSystemAccess).
		Action("account.passkey_enrolled").
		User(acct.ID, business.AuditUserTypeHuman).
		Resource("account", logging.SanitizeLogValue(acct.Username), "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityHigh).
		Details(registrationAuditDetails(details, cred))
	if err := s.auditManager.RecordEvent(ctx, b); err != nil {
		s.logger.Warn("Failed to emit enrollment audit event",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// handleWebAuthnRevokeCredential handles
// POST /api/v1/accounts/{username}/webauthn/revoke/{credential_id}.
//
// Removes the named credential from the account. credential_id is the base64url-encoded
// credential ID as returned by the list endpoint. Returns 404 when the credential is not
// found on the account; returns 204 on success.
//
// Self-lockout guard (Issue #2992, ADR-021 Amendment 1): cookie-auth principals
// (human accounts) cannot remove their last passkey — doing so would lock them out,
// because they have no mTLS cert fallback. mTLS/API-key principals are exempt: they retain
// alternative access paths (ADR-021 §7) and may revoke the last credential.
//
// Atomicity: the last-credential check and removal are a single compare-and-swap
// (CompareAndSwapSecret, Issue #3775), with a fresh store reload beforehand. This
// prevents two concurrent revokes — on this node or a different one — from each
// seeing the pre-removal count and racing to zero.
//
// Cookie-auth principals are also self-scoped: the target account is resolved from the
// session, not the path parameter (Issue #2992 IDOR fix).
func (s *Server) handleWebAuthnRevokeCredential(w http.ResponseWriter, r *http.Request) {
	// Phase 1: IDOR check and credential ID parsing (outside the CAS critical section).
	acct, principal, ok := s.resolveAccountForCredentials(w, r)
	if !ok {
		return
	}
	isCookieAuth, _ := r.Context().Value(cookieAuthContextKey).(bool)

	credIDParam := mux.Vars(r)["credential_id"]
	if credIDParam == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "credential_id is required", "INVALID_CREDENTIAL_ID")
		return
	}
	credIDBytes, err := base64.RawURLEncoding.DecodeString(credIDParam)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "credential_id must be base64url encoded", "INVALID_CREDENTIAL_ID")
		return
	}

	actingPrincipalID := ""
	if principal != nil {
		actingPrincipalID = principal.ID
	}

	// Phase 2: compare-and-set critical section — fresh reload, last-credential
	// check, persist via CompareAndSwapSecret keyed on the version just read. This
	// ensures that no two concurrent revokes — on this node or a different one —
	// can both see the pre-removal count, both pass the last-credential guard, and
	// both persist zero credentials (Issue #3775).
	freshAcct, freshErr := s.loadAccountFromStore(r.Context(), acct.Username, accountStorageTenant(acct.TenantID))
	if freshErr != nil {
		s.logger.Error("Failed to reload account for credential revocation",
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(freshErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to reload account state", "STORE_ERROR")
		return
	}
	if freshAcct == nil {
		s.writeErrorResponse(w, http.StatusNotFound,
			"Account not found", "ACCOUNT_NOT_FOUND")
		return
	}

	remaining, found := credentialsWithout(freshAcct.Credentials, credIDBytes)
	if !found {
		s.writeRevokedCredentialNotFound(w, r, freshAcct, actingPrincipalID)
		return
	}

	// Anti-lockout guard: cookie-auth (human account) principals cannot remove
	// their last passkey. They have no mTLS cert fallback (ADR-021 §7 does not apply
	// to human accounts — only to mTLS-authenticated principals). Recovery requires
	// an admin-initiated account reset.
	if isCookieAuth && len(remaining) == 0 {
		s.writeErrorResponse(w, http.StatusConflict,
			"Cannot remove the last passkey — add a backup passkey first, or request an admin reset to recover account access",
			"LAST_CREDENTIAL")
		return
	}

	updatedAcct := *freshAcct
	updatedAcct.Credentials = remaining
	// Issue #5166: remember the revoked ID so it cannot be registered again.
	updatedAcct.RevokedCredentialIDs = append(append([][]byte(nil), freshAcct.RevokedCredentialIDs...), credIDBytes)
	// On a disabled account the write also removes the credential from its deleted-account
	// record, if any (persistAccountCAS); when that fails the error answers 500 and a retry
	// completes it (the !found branch above).
	newVersion, ok, persistErr := s.persistAccountCAS(r.Context(), &updatedAcct, actingPrincipalID)
	if persistErr != nil {
		s.logger.Error("Failed to persist credential revocation",
			"username", logging.SanitizeLogValue(freshAcct.Username),
			"error", logging.SanitizeLogValue(persistErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to persist credential revocation", "STORE_ERROR")
		return
	}
	if !ok {
		// Lost the race: a concurrent revoke (or any other account write) already
		// changed this account between the reload above and this compare-and-set.
		s.writeErrorResponse(w, http.StatusConflict,
			"Account was concurrently modified; retry the revocation", "ACCOUNT_MODIFIED")
		return
	}
	updatedAcct.Version = newVersion
	s.cacheAccount(&updatedAcct)

	s.logger.Info("WebAuthn credential revoked",
		"username", logging.SanitizeLogValue(freshAcct.Username),
		"acting_principal", logging.SanitizeLogValue(actingPrincipalID))

	// Emit revoke audit (Issue #2992).
	s.emitPasskeyRevokedAudit(r.Context(), &updatedAcct, base64.RawURLEncoding.EncodeToString(credIDBytes), actingPrincipalID)

	w.WriteHeader(http.StatusNoContent)
}

// credentialsWithout is creds without the credential id, and whether creds held it.
func credentialsWithout(creds []WebAuthnCredential, id []byte) ([]WebAuthnCredential, bool) {
	found := false
	remaining := make([]WebAuthnCredential, 0, len(creds))
	for _, c := range creds {
		if bytes.Equal(c.ID, id) {
			found = true
			continue
		}
		remaining = append(remaining, c)
	}
	return remaining, found
}

// writeRevokedCredentialNotFound answers a credential revoke whose credential acct does
// not hold: 404 CREDENTIAL_NOT_FOUND. It may be the retry of a revocation whose account
// write succeeded but whose deleted-account record update failed, so the removal is
// carried into the record first (narrowDeletedAccountRecord); when that fails it
// answers 500.
func (s *Server) writeRevokedCredentialNotFound(w http.ResponseWriter, r *http.Request, acct *account, by string) {
	if narrowErr := s.narrowDeletedAccountRecord(r.Context(), acct, by); narrowErr != nil {
		s.logger.Error("Failed to carry a credential revocation into the deleted-account record",
			"username", logging.SanitizeLogValue(acct.Username),
			"error", logging.SanitizeLogValue(narrowErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to persist credential revocation", "STORE_ERROR")
		return
	}
	s.writeErrorResponse(w, http.StatusNotFound,
		"Credential not found on this account", "CREDENTIAL_NOT_FOUND")
}

// emitPasskeyAddedAudit records a passkey-added audit event (Issue #2992).
// Called after a successful additional registration (not first-enrollment — that is
// covered by emitEnrollmentAudit). actingPrincipalID is the session principal UUID,
// which may differ from acct.ID when an mTLS admin adds a credential on behalf of a user.
func (s *Server) emitPasskeyAddedAudit(ctx context.Context, acct *account, credentialID, actingPrincipalID string, cred *WebAuthnCredential) {
	s.emitPasskeyAudit(ctx, acct, credentialID, actingPrincipalID, "passkey_added", business.AuditSeverityMedium, cred)
}

// emitPasskeyRevokedAudit records a passkey-revoked audit event (Issue #2992).
// actingPrincipalID is the session principal UUID, which may differ from acct.ID when
// an mTLS admin revokes a credential on behalf of a user.
func (s *Server) emitPasskeyRevokedAudit(ctx context.Context, acct *account, credentialID, actingPrincipalID string) {
	s.emitPasskeyAudit(ctx, acct, credentialID, actingPrincipalID, "passkey_revoked", business.AuditSeverityHigh, nil)
}

// emitPasskeyAudit records an account.<event> audit event for a credential change.
// The added and revoked events differ only in event name and severity; cred is
// the newly registered credential for the added event and nil for revocation.
func (s *Server) emitPasskeyAudit(ctx context.Context, acct *account, credentialID, actingPrincipalID, event string, severity business.AuditSeverity, cred *WebAuthnCredential) {
	if s.auditManager == nil {
		return
	}
	tenantID := acct.TenantID
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	details := map[string]interface{}{
		"credential_id": logging.SanitizeLogValue(credentialID),
	}
	if actingPrincipalID != acct.ID {
		details["acting_principal"] = logging.SanitizeLogValue(actingPrincipalID)
	}
	if cred != nil {
		registrationAuditDetails(details, cred)
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventSystemAccess).
		Action("account."+event).
		User(acct.ID, business.AuditUserTypeHuman).
		Resource("account", logging.SanitizeLogValue(acct.Username), "").
		Result(business.AuditResultSuccess).
		Severity(severity).
		Details(details)
	if err := s.auditManager.RecordEvent(ctx, b); err != nil {
		s.logger.Warn("Failed to emit "+event+" audit event",
			"account_id", logging.SanitizeLogValue(acct.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}
