// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/fleet"
	tenantsecurity "github.com/cfgis/cfgms/features/tenant/security"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// contextKey is a custom type for context keys to avoid collisions
type contextKey string

const (
	// Context keys
	apiKeyContextKey       contextKey = "api_key"
	authDecisionContextKey contextKey = "auth_decision"
	principalContextKey    contextKey = "principal"
	// targetTenantContextKey carries the explicitly requested target tenant for the
	// isolation check. Set by test helpers or upstream middleware; takes precedence
	// over URL-derived tenant. Empty means same-tenant (no cross-tenant check).
	targetTenantContextKey contextKey = "target_tenant"
	// cookieAuthContextKey is set to true when authentication succeeds via the
	// __Host-cfgms_session cookie (Issue #2493: CSRF middleware uses this to distinguish
	// cookie-authenticated requests from Bearer/API-key/mTLS requests).
	cookieAuthContextKey contextKey = "cookie_authenticated"
	// webSessionIDContextKey carries the session ID of a cookie-authenticated
	// web session. Set alongside cookieAuthContextKey (Issue #2493: CSRF token lookup).
	webSessionIDContextKey contextKey = "web_session_id"
	// authSessionContextKey carries the authSessionRef of the session (Bearer or web
	// cookie) that authenticated the request, so long-lived handlers can re-check it.
	authSessionContextKey contextKey = "auth_session_ref"
	// authRecheckContextKey carries the credential re-check for principals that
	// authenticate without a session (admin mTLS certificate, API key), so long-lived
	// handlers can end a stream whose credential was revoked, disabled or expired.
	authRecheckContextKey contextKey = "auth_recheck"
	// principalRefreshContextKey carries the principalRefresh that re-derives the
	// request's principal from its credential's source of truth, so long-lived
	// handlers can re-run the route's permission and tenant decision (authzRecheck).
	principalRefreshContextKey contextKey = "principal_refresh"

	// presenceTokenHeader is the HTTP request header that carries a short-lived,
	// single-use presence token minted by POST /api/v1/webauthn/presence/finish.
	// RequireUserPresence-gated routes consume this token via requirePermission.
	// ADR-021 Decision 4: presence must be proven fresh per action, not per session.
	presenceTokenHeader = "X-Presence-Token"
)

// hashPresenceToken returns the hex-encoded SHA-256 digest of the raw token value.
// Presence tokens are stored by hash (not plaintext) so the sync.Map is safe to
// inspect under a debugger or profiler without revealing usable token material.
func hashPresenceToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// hashRequestBodyForPresenceBinding returns the hex-encoded SHA-256 digest of r's
// body, and restores r.Body so the downstream handler can still read it in full
// (Issue #4287). A nil body hashes as the empty byte string, matching what the CLI
// hashes for a bodyless request at lodge time.
func hashRequestBodyForPresenceBinding(r *http.Request) (string, error) {
	if r.Body == nil {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:]), nil
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return "", err
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(data))
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Principal represents an authenticated entity — either an mTLS admin cert, an API key,
// a cfg-CLI Bearer session (ADR-014), or a web session cookie (ADR-018).
//
// Assurance is the identity assurance level (ADR-021 Decision 1). It governs auth-strength
// gating: Assurance >= AssuranceBasic covers the three human-authenticated paths (mTLS admin
// cert, cfg-CLI Bearer session, web session cookie); AssuranceMachine covers API-key principals.
//
// GlobalScope is a separate, orthogonal axis that controls tenant visibility (Issue #2787).
// It is true for principals that have cross-tenant (fleet-wide) read access and false for
// principals confined to their own tenant subtree. Today every human-authenticated principal
// has GlobalScope=true and every machine-authenticated principal has GlobalScope=false —
// these happen to correlate, but they model different questions. A future tenant-scoped web
// account type (Assurance=AssuranceBasic, GlobalScope=false) is confined by GlobalScope
// regardless of its assurance level; a strongly-authenticated but tenant-scoped service account
// (Assurance=AssuranceStrong, GlobalScope=false) would pass AssuranceStrong-gated routes but
// still be confined to its tenant. The two signals MUST NOT be collapsed back into one.
// See ADR-021 Context §"It is load-bearing on an unwritten assumption".
// AuthChannel records how a Principal was authenticated. The zero value is
// AuthChannelUnknown and is refused wherever a specific channel is required.
type AuthChannel int

const (
	AuthChannelUnknown         AuthChannel = iota
	AuthChannelWebCookie                   // browser session cookie
	AuthChannelCfgBearer                   // cfg CLI Bearer session
	AuthChannelMTLS                        // mTLS admin certificate
	AuthChannelAPIKey                      // API key
	AuthChannelRelay                       // steward relay script principal
	AuthChannelAutomationGrant             // automation grant credential (ADR-036 section 3)
)

type Principal struct {
	// Channel is the authentication channel that produced this principal.
	Channel      AuthChannel
	ID           string
	Name         string
	Assurance    session.AssuranceLevel
	GlobalScope  bool      // true → cross-tenant visibility; false → confined to TenantID subtree
	LastProvenAt time.Time // time of last strong-factor proof; set by mTLS path (others: follow-on story)
	Permissions  []string
	TenantID     string
	// RunOrigin is the origin of the run whose relay grant a relay principal serves,
	// set only by the relay handler from the grant (a copy, never shared). A workflow
	// the script starts through the relay carries it, so it stops when that origin
	// is revoked. Nil for every other principal.
	RunOrigin *business.RunOrigin
	// CredentialKind is the durable kind of the API key behind this principal, copied
	// from the key record by apiKeyPrincipal (Issue #6066). Empty for every other
	// principal and for an ordinary key. Gate on isRolloutCredential, never on Permissions.
	CredentialKind string
	// Cert-auth fields — non-empty only for mTLS principals (Assurance == AssuranceStrong, H3)
	CertSerial      string
	CertFingerprint string
	CertNotAfter    time.Time
	// AuthenticatorCount is the number of WebAuthn credentials registered for this principal's
	// account. Set at Principal-build time for cookie-authenticated sessions only (Issue #2965).
	// Zero for mTLS/API-key principals. -1 indicates the account could not be loaded.
	// Confinement middleware and routing layers use this to distinguish "no passkeys" (0)
	// from "unknown" (-1) or "has passkeys" (>0) without a per-request store query.
	AuthenticatorCount int
	// RootScoped marks a principal as a root-scoped SaaS-operator (ADR-025 Amendment 1
	// A1.3), a distinct and narrower category than an unscoped superadmin. Both present
	// TenantID == "" — that field alone MUST NOT be read as root scope — but only a
	// RootScoped principal is subject to ADR-025 Decision 1's root<->MSP boundary
	// (isCallerAuthorizedForTenant in handlers_tenants.go). Set from an explicit signal
	// only: cert.HasRootScopeMarker for mTLS admin certs, Session.RootScoped for cfg-CLI
	// Bearer sessions, or — for both the Bearer and web-cookie session paths — a
	// phishing-resistant assertion (Assurance >= AssuranceStrong) for an account whose
	// RootScope flag is set (ADR-025 Amendment 4 A4.1), re-derived on every request by
	// rootScopeFromAssertion. Always false for API-key and relay principals.
	RootScoped bool
	// ImplicitAdmin marks a principal as having unrestricted permission breadth (ADR-025
	// Amendment 3). Exactly three construction sites set this: mTLS admin certs bound to a
	// root-scope account (extractAdminPrincipal), CLI Bearer sessions with no bound account
	// or a root-scope account, and root-scope web accounts. An admin certificate with no
	// bound account never sets it. A root-scope account that carries the
	// AllowSoftwareAuthenticator flag never receives it on any of these paths, session or
	// bound admin certificate: its principal is RootAgent instead. All other principals —
	// API keys, relay principals, tenant-scoped accounts, zero-valued Principal{} — are
	// denied any permission unless it appears in Permissions verbatim.
	//
	// A zero-valued Principal{} (ImplicitAdmin==false, Permissions==nil) is denied every
	// permission by construction. Previously, Permissions==nil served as the implicit-admin
	// marker; that sentinel made a zero-valued principal unintentionally privileged.
	ImplicitAdmin bool
	// RootAgent marks every principal of a root-scope account that carries the
	// AllowSoftwareAuthenticator flag (Issue #6225, ADR-021 Amendment 11): a session
	// principal, and the certificate principal of an admin certificate bound to that
	// account (Issue #6690). It replaces ImplicitAdmin for that account, whichever
	// credential authenticated: hasPermission grants only rootAgentPermissions.
	// GlobalScope, AccountBound and RootScoped are unchanged, so the ADR-025 tenant
	// crossing boundary treats the principal exactly like any other root account.
	RootAgent bool
	// AccountBound is true when this principal was resolved from a durable account record
	// (extractAdminPrincipal's bound-cert branch, or a Bearer/web session with a resolvable
	// account) rather than an unbound principal (Issue #4337, ADR-025 Amendment 5). It is the
	// signal subjectToTenantCrossingBoundary uses to decide whether GlobalScope
	// (acct.RootScope, durable) or RootScoped (per-credential, and for sessions re-derived
	// from the current request's assurance) governs the ADR-025 root<->MSP crossing boundary
	// for this principal: GlobalScope only when AccountBound, because for an unbound
	// principal GlobalScope carries no account-level root-scope signal at all (it merely
	// mirrors tenant emptiness for an unbound session) — see authorizeTenantAccess's doc
	// comment. An admin certificate with no bound account is never AccountBound and holds
	// no permission (ADR-025 Amendment 3).
	AccountBound bool
}

// rootScopeFromAssertion derives the ADR-025 Amendment 4 A4.1 explicit root-scope
// marker for a session-authenticated principal from two facts alone: the bound
// account's RootScope flag and the session's current assurance being phishing-resistant
// (AssuranceStrong — a passkey login or a WebAuthn step-up elevation). It is never
// inferred from TenantID being empty, from GlobalScope, or from ImplicitAdmin.
//
// Deliberately recomputed by the caller on every request rather than cached on the
// session record: an assurance downgrade (ADR-021 Decision 5, source-IP change) or an
// administrative clearing of the account's RootScope flag must stop conferring the
// marker on the very next request, not at session expiry (ADR-025 Amendment 4 A4.3).
func rootScopeFromAssertion(acct *account, assurance session.AssuranceLevel) bool {
	return acct != nil && acct.RootScope && assurance >= session.AssuranceStrong
}

// loggingMiddleware logs HTTP requests
func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Wrap the response writer to capture status code
		wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		// Process request
		next.ServeHTTP(wrapped, r)

		// Log the request
		duration := time.Since(start)
		s.logger.Info("HTTP request",
			"method", r.Method,
			"path", logging.SanitizeLogValue(redactCredentialPath(r.URL.Path)),
			"status", wrapped.statusCode,
			"duration", duration,
			"remote_addr", logging.SanitizeLogValue(r.RemoteAddr),
			"user_agent", logging.SanitizeLogValue(r.Header.Get("User-Agent")),
		)
	})
}

// responseWriter wraps http.ResponseWriter to capture status code
type responseWriter struct {
	http.ResponseWriter
	statusCode int
	hijacked   bool // set once the connection is taken over (WebSocket); the signals middleware skips latency for it
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

// Hijack implements http.Hijacker so that WebSocket upgrade handlers can take
// over the raw TCP connection even when the ResponseWriter is wrapped by the
// logging middleware. Without this, gorilla/websocket's Upgrade() fails because
// the type assertion w.(http.Hijacker) returns false on the wrapped writer.
func (rw *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := rw.ResponseWriter.(http.Hijacker); ok {
		conn, buf, err := h.Hijack()
		if err == nil {
			rw.hijacked = true
		}
		return conn, buf, err
	}
	return nil, nil, fmt.Errorf("responseWriter: underlying ResponseWriter does not implement http.Hijacker")
}

// corsMiddleware handles CORS headers
// H-AUTH-3: Validate origin against allowed origins list (security audit finding)
func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Add("Vary", "Origin")
		}

		// Check if origin is in allowed list
		allowed := false
		if s.corsConfig != nil && origin != "" {
			for _, allowedOrigin := range s.corsConfig.AllowedOrigins {
				if origin == allowedOrigin {
					allowed = true
					break
				}
			}
		}

		// Only set CORS headers if origin is allowed
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
			w.Header().Set("Access-Control-Expose-Headers", "X-Total-Count, "+stewardsUndecidedHeader+", "+stewardsUndecidedByTagsHeader)
		}

		// Handle preflight requests
		if r.Method == "OPTIONS" {
			if allowed {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}

		next.ServeHTTP(w, r)
	})
}

// securityHeadersMiddleware applies browser and intermediary hardening to every
// public response, including early authentication, rate-limit, and error paths.
func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := w.Header()
		headers.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("X-Frame-Options", "DENY")
		headers.Set("Referrer-Policy", "no-referrer")
		// Passkeys (publickey-credentials-get/create) must stay allowed: do not deny them.
		headers.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), interest-cohort=()")
		headers.Set("Cross-Origin-Opener-Policy", "same-origin")
		headers.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			headers.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// notFoundHandler returns the handler wired to s.router.NotFoundHandler for unmatched
// routes (Issue #4183, DAST 10035/10049). gorilla/mux only builds the router.Use()
// middleware chain when a route matches (mux.Router.Match skips it whenever MatchErr !=
// nil), so NotFoundHandler is never reached by securityHeadersMiddleware via Use() —
// it must be wrapped directly here instead. Cache-Control: no-store is forced
// unconditionally, not gated on the "/api/" prefix the way securityHeadersMiddleware
// gates it for matched routes: this handler by construction never serves anything but a
// 404 body, so there is no path under it that is ever legitimately cacheable.
func (s *Server) notFoundHandler() http.Handler {
	inner := s.securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// mux reports ErrNotFound rather than ErrMethodMismatch when a method
			// mismatch happens inside a nested /api/v1 subrouter, so recover the
			// 405 here by probing which methods the path does serve (Issue #5022).
			if allowed := s.allowedMethodsForPath(r); len(allowed) > 0 {
				w.Header().Set("Allow", strings.Join(allowed, ", "))
				s.writeErrorResponse(w, http.StatusMethodNotAllowed, "Method not allowed", "METHOD_NOT_ALLOWED")
				return
			}
			s.writeErrorResponse(w, http.StatusNotFound, "Not found", "NOT_FOUND")
			return
		}
		http.NotFound(w, r)
	}))
	// Use() middleware never runs for an unmatched route, so the API request
	// signals (Issue #6055) are recorded here, under the "other" route class.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveWithSignals(w, r, routeClassOther, inner)
	})
}

// allowedMethodsForPath returns the methods for which the root router has a real
// route matching r's path. It is only consulted after the router found no route
// for r's own method.
func (s *Server) allowedMethodsForPath(r *http.Request) []string {
	var allowed []string
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if m == r.Method {
			continue
		}
		probe := r.Clone(r.Context())
		probe.Method = m
		var match mux.RouteMatch
		if s.router.Match(probe, &match) && match.MatchErr == nil {
			allowed = append(allowed, m)
		}
	}
	return allowed
}

// methodNotAllowedHandler is the router.MethodNotAllowedHandler counterpart to
// notFoundHandler (Issue #4183) — same unreachable-by-Use() gap, same fix.
func (s *Server) methodNotAllowedHandler() http.Handler {
	inner := s.securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.writeErrorResponse(w, http.StatusMethodNotAllowed, "Method not allowed", "METHOD_NOT_ALLOWED")
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveWithSignals(w, r, routeClassOther, inner)
	})
}

// contentTypeMiddleware sets appropriate content type headers
func (s *Server) contentTypeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set default content type for API responses
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
		}

		next.ServeHTTP(w, r)
	})
}

// accountPrincipalBreadth returns the Permissions and ImplicitAdmin of a principal
// resolved from acct; rootAgent is rootAgentSession(acct). The certificate principal
// and the session principal refresh share it, so the two cannot disagree:
//   - root agent account: non-nil empty permissions, no ImplicitAdmin (hasPermission
//     grants rootAgentPermissions through Principal.RootAgent);
//   - any other root-scope account: implicit admin; Permissions is nil — ImplicitAdmin
//     is the gate (ADR-025 Amendment 3);
//   - tenant-scoped account: a copy of its own permissions.
func accountPrincipalBreadth(acct *account, rootAgent bool) (permissions []string, implicitAdmin bool) {
	switch {
	case rootAgent:
		return []string{}, false
	case acct.RootScope:
		return nil, true
	default:
		return append([]string{}, acct.Permissions...), false
	}
}

// extractAdminPrincipal inspects r.TLS.PeerCertificates[0] for the CFGMS admin extension.
// Returns a non-nil *Principal when the cert carries the admin marker AND is not revoked.
// Chain verification is done at the TLS layer (VerifyClientCertIfGiven + ClientCAs).
// Returns nil when no cert is presented, the cert lacks the admin marker, the cert
// serial is in the revoked-serials list (Story D: C2 fix), the cert is bound to a
// disabled account, or the account-lookup store is unavailable (fail closed).
//
// Resolution rule (ADR-025 Amendment 3 — a certificate authenticates, an account authorizes):
//   - Bound, active account: principal derives from account (ID, TenantID, GlobalScope,
//     Permissions). RootScoped derives from cert.HasRootScopeMarker alone — never from
//     the account (ADR-025 A2.1/A2.2). A root-scope account is ImplicitAdmin, unless it
//     carries the AllowSoftwareAuthenticator flag: then the principal is RootAgent with a
//     non-nil empty Permissions and no ImplicitAdmin (ADR-021 Amendment 11, Decision 4).
//   - Bound, disabled account: returns nil.
//   - Account lookup error: returns nil (fail closed).
//   - No binding found: a principal with a non-nil empty Permissions, ImplicitAdmin false,
//     GlobalScope false and an empty TenantID. It holds no permission; the denial is
//     audited and names the local bootstrap-admin recovery path.
func (s *Server) extractAdminPrincipal(r *http.Request) *Principal {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	peerCert := r.TLS.PeerCertificates[0]
	if !cert.HasAdminMarker(peerCert) {
		return nil
	}
	return s.principalFromAdminCert(r.Context(), peerCert, true)
}

// principalFromAdminCert resolves the principal for an admin-marked peer certificate
// (everything extractAdminPrincipal does after its TLS peer checks). recordUse is true
// only for a request that authenticates with the certificate: it records the binding's
// last use and emits the unbound-certificate denial audit. A keepalive re-check passes
// false so a tick never writes either.
func (s *Server) principalFromAdminCert(ctx context.Context, peerCert *x509.Certificate, recordUse bool) *Principal {
	serial := peerCert.SerialNumber.String()
	// Story D: C2 fix — check revocation on every cert-auth request.
	// certManager may be nil in OSS deployments that haven't initialised cert management.
	if s.certManager != nil {
		revoked, err := s.certManager.IsRevoked(serial)
		if err != nil {
			// Fail closed: a revocation-store outage must not be interpreted as
			// "not revoked" — that would let a serial the operator believes is
			// revoked keep authenticating (Issue #3852).
			s.logger.Error("Revocation check failed; failing closed",
				"cert_serial", logging.SanitizeLogValue(serial),
				"error", logging.SanitizeLogValue(err.Error()))
			return nil
		}
		if revoked {
			return nil
		}
	}
	fpSum := sha256.Sum256(peerCert.Raw)
	fp := hex.EncodeToString(fpSum[:])

	// ADR-025 Amendment 3: resolve the principal from the account bound to this serial.
	acct, err := s.getAccountByCertSerial(ctx, serial)
	if err != nil {
		// Fail closed: a store outage must not be read as "no binding" — the certificate
		// may well be bound to an account whose scope cannot be verified right now.
		s.logger.Error("Cert serial account lookup failed; failing closed",
			"cert_serial", logging.SanitizeLogValue(serial),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	if acct != nil {
		if acct.Disabled {
			// Disabled account: reject. Disabling the account renders its
			// certificates inert (ADR-025 Amendment 3); the certificate must not
			// be read as unbound and handled like one.
			return nil
		}
		// Bound, active account: derive the principal from account fields.
		// Principal.ID is the account's ID — never the certificate CommonName.
		// RootScoped derives from cert.HasRootScopeMarker alone (ADR-025 A2.1/A2.2);
		// account.RootScope is the field that feeds GlobalScope, not the ADR-025 marker.
		//
		// Issue #3715: the certificate has now fully passed authentication (revoked and
		// disabled-account rejections are both behind us) — record the use. Every earlier
		// return in this function is a rejection and must not reach this line.
		if recordUse {
			s.recordCertBindingUse(acct.Username, acct.TenantID, serial)
		}

		// Issue #6690 (ADR-021 Amendment 11, Decision 4): the limit keys on the account
		// flag, so a certificate bound to a flagged root-scope account is a RootAgent
		// principal like its sessions, never an implicit admin.
		rootAgent := rootAgentSession(acct)
		permissions, implicitAdmin := accountPrincipalBreadth(acct, rootAgent)
		return &Principal{
			Channel:         AuthChannelMTLS,
			ID:              acct.ID,
			Name:            "mtls-admin:" + acct.Username,
			Assurance:       session.AssuranceStrong,
			GlobalScope:     acct.RootScope,
			TenantID:        s.accountPrincipalTenant(ctx, acct),
			CertSerial:      serial,
			CertFingerprint: fp,
			CertNotAfter:    peerCert.NotAfter,
			// RootScoped is read from an explicit certificate extension (ADR-025 A2.1/A2.2) —
			// never derived from account.RootScope or TenantID being empty.
			RootScoped:    cert.HasRootScopeMarker(peerCert),
			Permissions:   permissions,
			ImplicitAdmin: implicitAdmin,
			RootAgent:     rootAgent,
			// AccountBound: resolved from a durable account record (Issue #4337) — makes
			// GlobalScope (acct.RootScope) the authoritative ADR-025 crossing-boundary signal
			// for this principal, even if the bound certificate itself predates the
			// RootScoped extension or the two ever diverge.
			AccountBound: true,
		}
	}

	// No binding found (ADR-025 Amendment 3): the certificate authenticates and confers
	// nothing. Permissions is a non-nil empty slice, ImplicitAdmin and GlobalScope are
	// false and TenantID is empty, so every permission check fails closed and
	// refuseUnscopedPrincipal answers the request with the unbound-certificate error.
	// Recovery is local: `bootstrap-admin` on the controller host binds a fresh certificate.
	if recordUse {
		s.emitUnboundAdminCertDenied(serial, peerCert.Subject.CommonName)
	}

	return &Principal{
		Channel:         AuthChannelMTLS,
		ID:              peerCert.Subject.CommonName,
		Name:            "mtls-admin:" + peerCert.Subject.CommonName,
		Assurance:       session.AssuranceStrong,
		Permissions:     []string{},
		CertSerial:      serial,
		CertFingerprint: fp,
		CertNotAfter:    peerCert.NotAfter,
		// RootScoped is read from an explicit certificate extension (ADR-025 Amendment 1
		// A1.3) and stays a property of the certificate (Amendment 3); on its own it
		// grants nothing.
		RootScoped: cert.HasRootScopeMarker(peerCert),
	}
}

// certBindingLastUsedCoalesceWindow bounds how often a busy certificate's last-used
// timestamp is persisted to durable storage. Every authenticated mTLS admin request
// reaches recordCertBindingUse, so without coalescing this would turn every request on
// the authentication hot path into a store write (Issue #3715).
const certBindingLastUsedCoalesceWindow = 5 * time.Minute

// certBindingLastUsedKeyPrefix namespaces the durable record of certificate-binding
// last-used timestamps, keyed per account username and stored INDEPENDENTLY of the
// account record itself (Issue #3715).
//
// This separation is deliberate, not incidental. The account record also carries
// Disabled, Permissions, TenantID, RootScope, and Credentials; a read-modify-write of
// that whole blob on the authentication hot path — reading it once, then persisting a
// copy some time later from a background goroutine, with s.mu deliberately not held
// across the store call — races any concurrent admin action that also mutates the
// account (disable, permission change, credential reset). If a disable's own persist
// lands in the store in between this call's read and its write, this call's write can
// silently overwrite it, un-disabling the account. That is not an acceptable trade-off
// for an observability timestamp: "Recording use must never affect whether a request is
// authorised" (Issue #3715 out-of-scope note) is a hard requirement, not a best-effort
// one. Storing last-used data in its own record, addressed only by username, means a
// write here can never touch — and therefore can never regress — any security-relevant
// account field. The only residual race is against another last-used write for a
// different serial on the same account, which is accepted (see persistCertBindingLastUsed).
// The trailing "-" (not ":") is deliberate: this key is written as a filename by the
// flatfile-backed secret store, and ":" is legal in a POSIX filename but illegal on
// Windows (NTFS reserves it as the alternate-data-stream separator) — a colon here
// made every write of this key fail on Windows while passing on Linux (Issue #3715
// merge-queue diagnosis, 2026-08-28). "-" matches the separator every sibling prefix
// in this package already uses (enrolmentTokenKeyPrefix, credentialRequestKeyPrefix,
// accountKeyPrefix) and is filename-safe on every supported platform. "/" is
// deliberately avoided too — see findCertBindingLastUsedRecord for why a slash in a
// composed key is unsafe for multi-level tenants.
const certBindingLastUsedKeyPrefix = "cert-binding-last-used-"

const (
	// certBindingLastUsedTag is the store tag carried by every last-used record; it is
	// the coarse filter for the metadata lookup that locates one (see
	// findCertBindingLastUsedRecord).
	certBindingLastUsedTag = "cert-binding-last-used"

	// certBindingLastUsedSecretType is the secret_type metadata value that, together
	// with the username metadata field, identifies exactly one record within a tenant.
	certBindingLastUsedSecretType = "cert_binding_last_used"

	// certBindingLastUsedUsernameKey is the metadata field the record is looked up by.
	certBindingLastUsedUsernameKey = "username"

	// certBindingLastUsedSerialPrefix namespaces the serial -> RFC3339 timestamp entries
	// inside the record's metadata map, keeping them disjoint from the identifying
	// fields above so a serial can never collide with (or be mistaken for) one.
	certBindingLastUsedSerialPrefix = "serial:"
)

// certBindingLastUsedStoreKey returns the secret-store write key for username's
// certificate-binding last-used record. Reads never compose this key with a tenant
// prefix — see findCertBindingLastUsedRecord.
func certBindingLastUsedStoreKey(username string) string {
	return certBindingLastUsedKeyPrefix + username
}

// certBindingLastUsedSerialKey returns the metadata key holding serial's timestamp.
func certBindingLastUsedSerialKey(serial string) string {
	return certBindingLastUsedSerialPrefix + serial
}

// findCertBindingLastUsedRecord locates username's certificate-binding last-used record
// within storageTenant, returning (nil, nil) when none exists.
//
// The record is resolved by metadata filter, never by composing a "tenant/key" string for
// GetSecret: GetSecret takes a single key and splits it on the FIRST slash to recover the
// tenant, so for a multi-level tenant such as root/msp-a/client-1 — the documented CFGMS
// tenancy shape — "root/msp-a/client-1/cert-binding-last-used-alice" resolves to tenant
// "root" with name "msp-a/client-1/cert-binding-last-used-alice". That is a different
// record in a different tenant's namespace than the one StoreSecret wrote (StoreSecret
// takes TenantID as a separate field, so the write path is unaffected by the split).
// Reading through that composition would silently return not-found for every multi-level
// tenant: the listing would report "never used" for a certificate in daily use, and the
// read-merge-write below would drop every other serial's timestamp on each write.
// loadAccountFromStore resolves account records the same way for the same reason.
func (s *Server) findCertBindingLastUsedRecord(ctx context.Context, username, storageTenant string) (*secretsif.SecretMetadata, error) {
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		TenantID: storageTenant,
		Tags:     []string{certBindingLastUsedTag},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: certBindingLastUsedSecretType,
			certBindingLastUsedUsernameKey:  username,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list certificate binding last-used records: %w", err)
	}
	// Re-check the identifying fields rather than trusting the filter: providers differ in
	// how much of SecretFilter they honour, and returning another tenant's or another
	// account's record here would cross exactly the boundary this lookup exists to keep.
	for _, m := range metas {
		if m == nil {
			continue
		}
		if m.TenantID == storageTenant && m.Metadata[certBindingLastUsedUsernameKey] == username {
			return m, nil
		}
	}
	return nil, nil
}

// recordCertBindingUse asynchronously records that serial was just used to authenticate
// on username's account (Issue #3715). It MUST be called only after extractAdminPrincipal
// has fully resolved a bound, active-account principal — every rejection branch (revoked
// serial, disabled account) returns before reaching this call, and the unbound-certificate
// branch never calls it either, so a rejected or unbound request produces zero store writes.
//
// Coalesced to at most one store write per certBindingLastUsedCoalesceWindow per serial,
// tracked in s.certBindingLastUsedThrottle independently of s.mu — a busy credential
// therefore produces occasional writes, not one per request.
//
// Runs in its own goroutine so the authentication hot path is never blocked by a store
// call, and s.mu is never held across the store call inside persistCertBindingLastUsed
// (which does not touch s.mu or the account cache at all — see certBindingLastUsedKeyPrefix).
// A failed persist is logged, rate-limited by the same coalescing window, but never fails
// the request that triggered it — recording use is an observability signal, not part of
// the authorization decision.
//
// Tracked in s.certBindingLastUsedWG so Close() can wait for in-flight goroutines to
// finish before secretStore is closed underneath them.
func (s *Server) recordCertBindingUse(username, tenantID, serial string) {
	now := time.Now().UTC()
	if last, ok := s.certBindingLastUsedThrottle.Load(serial); ok {
		if now.Sub(last.(time.Time)) < certBindingLastUsedCoalesceWindow {
			return
		}
	}
	// Issue #6326: once Close() has begun, nothing new starts — a persist that
	// began after teardown cancelled the shutdown context would only race
	// secretStore.Close(). The last-used timestamp is an observability signal, so
	// skipping it during shutdown loses nothing that authorization depends on.
	shutdownCtx := s.shutdownContext()
	if shutdownCtx.Err() != nil {
		return
	}
	s.certBindingLastUsedThrottle.Store(serial, now)

	s.certBindingLastUsedWG.Add(1)
	go func() {
		defer s.certBindingLastUsedWG.Done()
		// Derived from the server-owned shutdown context (Issue #6326) so Close()
		// cancels an in-flight write instead of waiting out the 30 s bound.
		ctx, cancel := context.WithTimeout(shutdownCtx, 30*time.Second)
		defer cancel()
		if ctx.Err() != nil {
			return
		}
		err := s.persistCertBindingLastUsed(ctx, username, tenantID, serial, now)
		if err != nil {
			s.logger.Warn("Failed to persist certificate binding last-used timestamp",
				"username", logging.SanitizeLogValue(username),
				"serial", logging.SanitizeLogValue(serial),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		if s.onCertBindingLastUsedPersisted != nil {
			s.onCertBindingLastUsedPersisted(username, serial, err)
		}
	}()
}

// persistCertBindingLastUsed merges serial -> usedAt into username's durable
// certificate-binding last-used record (see certBindingLastUsedKeyPrefix for why this is
// a separate record rather than a field updated in place on the account). It never reads
// or writes s.accounts, so it never touches s.mu and cannot race any account mutation.
//
// Known, accepted race: two authenticated certificates on the same account recording use
// concurrently can race this read-merge-write against each other, and the loser's
// timestamp for its (different) serial can be dropped. This is confined entirely to this
// observability record — it can never touch account security fields — and self-heals on
// the next authenticated request for the dropped serial within the coalescing window.
func (s *Server) persistCertBindingLastUsed(ctx context.Context, username, tenantID, serial string, usedAt time.Time) error {
	if s.secretStore == nil {
		return nil
	}
	storageTenant := accountStorageTenant(tenantID)

	// Identifying fields are rewritten on every store so the record stays locatable by
	// findCertBindingLastUsedRecord regardless of which write created it.
	uses := map[string]string{
		secretsif.MetadataKeySecretType: certBindingLastUsedSecretType,
		certBindingLastUsedUsernameKey:  username,
	}
	existing, err := s.findCertBindingLastUsedRecord(ctx, username, storageTenant)
	if err != nil {
		return err
	}
	if existing != nil {
		// Carry forward only the serial entries; the identifying fields are set above.
		for k, v := range existing.Metadata {
			if strings.HasPrefix(k, certBindingLastUsedSerialPrefix) {
				uses[k] = v
			}
		}
	}

	uses[certBindingLastUsedSerialKey(serial)] = usedAt.Format(time.RFC3339)

	return s.secretStore.StoreSecret(ctx, &secretsif.SecretRequest{
		Key:         certBindingLastUsedStoreKey(username),
		TenantID:    storageTenant,
		Description: "certificate binding last-used timestamps",
		Tags:        []string{certBindingLastUsedTag},
		Metadata:    uses,
	})
}

// loadCertBindingLastUsed reads username's durable certificate-binding last-used record
// and returns it as serial -> timestamp. Returns (nil, nil) when no certificate on this
// account has ever recorded a use (including when secretStore is nil).
func (s *Server) loadCertBindingLastUsed(ctx context.Context, username, tenantID string) (map[string]time.Time, error) {
	if s.secretStore == nil {
		return nil, nil
	}
	record, err := s.findCertBindingLastUsedRecord(ctx, username, accountStorageTenant(tenantID))
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, nil
	}
	uses := make(map[string]time.Time, len(record.Metadata))
	for k, ts := range record.Metadata {
		serial, isSerialEntry := strings.CutPrefix(k, certBindingLastUsedSerialPrefix)
		if !isSerialEntry {
			continue // identifying field (secret_type, username), not a recorded use
		}
		parsed, parseErr := time.Parse(time.RFC3339, ts)
		if parseErr != nil {
			continue // corrupt/unparseable entry — skip rather than fail the whole lookup
		}
		uses[serial] = parsed
	}
	return uses, nil
}

// emitUnboundAdminCertDenied logs the admin.unbound_cert_denied event. Called every time
// an admin-marked mTLS certificate with no bound account authenticates: it is denied
// everything (ADR-025 Amendment 3), and a stale bundle being presented after its account
// was deleted, or a bundle issued before binding existed, is worth seeing.
func (s *Server) emitUnboundAdminCertDenied(serial, commonName string) {
	s.logger.Warn("admin.unbound_cert_denied: mTLS admin certificate is not bound to an account; granting no permissions (ADR-025 Amendment 3)",
		"event_type", "admin.unbound_cert_denied",
		"auth_path", "mtls-unbound",
		"cert_serial", logging.SanitizeLogValue(serial),
		"cert_cn", logging.SanitizeLogValue(commonName),
	)
}

// principalTenantScope is the ctxkeys.TenantScope for an authenticated
// principal (Issue #4665). A principal is root-scoped only by its explicit
// GlobalScope flag — a root-scope account (any credential) — and otherwise
// confined to its tenant. Proof strength is a
// separate layer: requirePermission still applies permissionAssurance, so
// AssuranceStrong permissions still force a WebAuthn step-up. A principal with
// neither flag nor tenant gets an empty-path tenant scope, which
// ctxkeys.TenantRestriction and isAuthorizedForTenant refuse.
func principalTenantScope(p *Principal) ctxkeys.TenantScope {
	if p != nil && p.GlobalScope {
		return ctxkeys.NewRootScope()
	}
	if p == nil {
		return ctxkeys.NewTenantScope("")
	}
	return ctxkeys.NewTenantScope(p.TenantID)
}

// accountPrincipalTenant is the identity tenant of a principal resolved from
// acct (Issue #4665): a root-scope account is bound to the deployment's root
// tenant, a tenant account to its own tenant.
func (s *Server) accountPrincipalTenant(ctx context.Context, acct *account) string {
	if acct.RootScope {
		return s.rootTenantID(ctx)
	}
	return acct.TenantID
}

// tenantSubtreeContains reports whether resourceTenant is callerTenant itself or
// one of its descendants in the tenant manager's ParentID ancestry (ADR-025
// Amendment 1: a tenant ID is a single DNS-label token, so containment is never a
// string-prefix test). It fails closed: a nil tenant manager, an empty ID, an
// unknown tenant, a dangling ParentID or any lookup error all deny.
func (s *Server) tenantSubtreeContains(ctx context.Context, callerTenant, resourceTenant string) bool {
	ok, err := s.tenantSubtreeContainsErr(ctx, callerTenant, resourceTenant)
	if err != nil {
		s.logger.Warn("Tenant ancestry lookup failed; denying",
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	return ok
}

// tenantSubtreeContainsErr is tenantSubtreeContains for a caller that must tell a
// failed lookup from a tenant outside the subtree.
func (s *Server) tenantSubtreeContainsErr(ctx context.Context, callerTenant, resourceTenant string) (bool, error) {
	if callerTenant == "" || resourceTenant == "" {
		return false, nil
	}
	if resourceTenant == callerTenant {
		return true, nil
	}
	if s.tenantManager == nil {
		return false, nil
	}
	return s.tenantManager.IsTenantAncestor(ctx, callerTenant, resourceTenant)
}

// tenantSubtreeSet is the set of tenant IDs in a caller's subtree (the caller
// itself plus every ParentID descendant), resolved once so a list handler can
// filter N records without N ancestry lookups.
type tenantSubtreeSet map[string]struct{}

// Contains reports whether tenantID is in the set. An empty ID is never contained.
func (t tenantSubtreeSet) Contains(tenantID string) bool {
	if tenantID == "" {
		return false
	}
	_, ok := t[tenantID]
	return ok
}

// tenantSubtreeIDs resolves callerTenant's subtree by walking GetChildTenants from
// callerTenant. The set always contains callerTenant itself; an empty callerTenant
// yields an empty set. A nil tenant manager or a failed walk yields only the
// callerTenant (fail closed: descendants are not granted on error).
func (s *Server) tenantSubtreeIDs(ctx context.Context, callerTenant string) tenantSubtreeSet {
	set, err := s.tenantSubtreeIDsErr(ctx, callerTenant)
	if err != nil {
		s.logger.Warn("Tenant subtree walk failed; descendants not granted",
			"error", logging.SanitizeLogValue(err.Error()))
		return tenantSubtreeSet{callerTenant: {}}
	}
	return set
}

// tenantSubtreeIDsErr is tenantSubtreeIDs for a caller that must know when the walk
// failed (for example to refuse, rather than narrow, a check that needs the whole
// subtree): a failed walk returns the error and no set.
func (s *Server) tenantSubtreeIDsErr(ctx context.Context, callerTenant string) (tenantSubtreeSet, error) {
	set := tenantSubtreeSet{}
	if callerTenant == "" {
		return set, nil
	}
	set[callerTenant] = struct{}{}
	if s.tenantManager == nil {
		return set, nil
	}
	queue := []string{callerTenant}
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		children, err := s.tenantManager.GetChildTenants(ctx, parent)
		if err != nil {
			return nil, err
		}
		for _, c := range children {
			if c == nil || c.ID == "" {
				continue
			}
			if _, seen := set[c.ID]; seen {
				continue
			}
			set[c.ID] = struct{}{}
			queue = append(queue, c.ID)
		}
	}
	return set, nil
}

// scopeFilterToTenantSubtree scopes f to tenantID's subtree: TenantSubtree is the
// tenant itself and TenantSubtreeIDs its ParentID descendants, resolved once per
// request. A failed or unavailable resolution leaves only the tenant itself
// (fail closed). An empty tenantID leaves the filter unrestricted.
func (s *Server) scopeFilterToTenantSubtree(ctx context.Context, f *fleet.Filter, tenantID string) {
	f.TenantSubtree = tenantID
	f.TenantSubtreeIDs = s.tenantDescendantIDs(ctx, tenantID)
}

// scopeFilterToTenantSubtreeErr is scopeFilterToTenantSubtree for a caller that must
// refuse, rather than narrow, when the subtree cannot be resolved: f is unchanged on
// error.
func (s *Server) scopeFilterToTenantSubtreeErr(ctx context.Context, f *fleet.Filter, tenantID string) error {
	set, err := s.tenantSubtreeIDsErr(ctx, tenantID)
	if err != nil {
		return err
	}
	f.TenantSubtree, f.TenantSubtreeIDs = tenantID, set.descendants(tenantID)
	return nil
}

// descendants returns the IDs in the set other than tenantID itself.
func (t tenantSubtreeSet) descendants(tenantID string) []string {
	var ids []string
	for id := range t {
		if id != tenantID {
			ids = append(ids, id)
		}
	}
	return ids
}

// tenantDescendantIDs returns the IDs of tenantID's ParentID descendants,
// excluding tenantID itself, for layers that take the tenant and its resolved
// descendants as separate inputs. It is empty when tenantID is empty, the tenant
// manager is unavailable or the walk fails (fail closed).
func (s *Server) tenantDescendantIDs(ctx context.Context, tenantID string) []string {
	return s.tenantSubtreeIDs(ctx, tenantID).descendants(tenantID)
}

// isWithinTenantScope reports whether resourceTenant is within callerTenant's
// authorized subtree. An empty callerTenant (mTLS admin with no tenant scope)
// has unrestricted access and always returns true; otherwise it defers to
// tenantSubtreeContains.
func (s *Server) isWithinTenantScope(ctx context.Context, callerTenant, resourceTenant string) bool {
	if callerTenant == "" {
		return true
	}
	return s.tenantSubtreeContains(ctx, callerTenant, resourceTenant)
}

// tenantAccessForScope answers "may this caller act on resourceTenant" for the
// explicit three-state ctxkeys.TenantScope (Issue #4316). It is the fail-closed
// replacement for comparing an empty tenant string by hand: unlike
// Server.isWithinTenantScope(""), the unset state here is never treated as unrestricted.
//
// route identifies the HTTP route for the denial log (pass the route template or
// r.URL.Path, never a resource ID) so a denial is traceable to the endpoint that
// produced it.
//
//   - Unset scope (context never carried an explicit TenantScope, or a tenant scope
//     was built with an empty path) always denies and logs the reason — this is
//     exactly the plumbing-bug signature the type exists to catch: a lookup that
//     read the wrong context key, or a context.Background() call that dropped the
//     request's scope. Silently treating it as "no restriction" is the defect this
//     story closes.
//   - Root scope allows, except for a principal subject to ADR-025 Decision 1's
//     root<->MSP crossing boundary (subjectToTenantCrossingBoundary): it is judged by
//     authorizeTenantAccess, so a record owned by a tenant below root needs an active
//     grant or break-glass crossing and yields tenantAuthNeedsCrossing without one.
//     Routes that name a stored record by ID (an account, a token, a registration, a
//     run) carry no tenant in the request, so requirePermission's boundary gate cannot
//     see the record's tenant; this is the one place every such route passes through
//     (Issue #4665).
//   - Tenant scope defers to tenantSubtreeContains: the caller's own tenant or a
//     ParentID descendant, resolved through the tenant manager and failing closed.
//
// A caller that can respond to the request writes the crossing challenge for
// tenantAuthNeedsCrossing (writeTenantCrossingIfNeeded) and its own not-found or
// forbidden response for tenantAuthDenied.
func (s *Server) tenantAccessForScope(ctx context.Context, scope ctxkeys.TenantScope, resourceTenant, route string) tenantAuthDecision {
	switch {
	case scope.IsRoot():
		principal, _ := ctx.Value(principalContextKey).(*Principal)
		if !subjectToTenantCrossingBoundary(principal) {
			return tenantAuthAllowed
		}
		var decision tenantAuthDecision
		if s.tenantManager == nil {
			// No ancestry source wired: root's own records stay reachable and every
			// other tenant fails closed exactly as if no crossing were active,
			// matching authorizeRootScopedTenantAccess's nil-store stance.
			decision = tenantAuthNeedsCrossing
			if resourceTenant == "" || resourceTenant == s.rootTenantID(ctx) {
				decision = tenantAuthAllowed
			}
		} else {
			decision = s.authorizeTenantAccess(ctx, principal, resourceTenant)
		}
		if decision != tenantAuthAllowed {
			s.logger.Info("Root-scoped tenant access refused at the crossing boundary",
				"route", logging.SanitizeLogValue(route),
				"principal_id", logging.SanitizeLogValue(principal.ID),
				"resource_tenant", logging.SanitizeLogValue(resourceTenant),
				"needs_crossing", strconv.FormatBool(decision == tenantAuthNeedsCrossing),
			)
		}
		return decision
	case scope.IsTenant() && scope.Path() != "":
		if s.tenantSubtreeContains(ctx, scope.Path(), resourceTenant) {
			return tenantAuthAllowed
		}
		s.logger.Warn("Tenant scope authorization denied",
			"route", logging.SanitizeLogValue(route),
			"reason", "resource_outside_caller_subtree",
		)
		return tenantAuthDenied
	default:
		// Covers both the unset zero value and a tenant scope with an empty path
		// (see NewTenantScope's doc comment on why the latter is treated as unset).
		s.logger.Warn("Tenant scope authorization denied",
			"route", logging.SanitizeLogValue(route),
			"reason", "unset_scope",
		)
		return tenantAuthDenied
	}
}

// isAuthorizedForTenant is the boolean form of tenantAccessForScope, for a caller
// with no response to shape: anything short of tenantAuthAllowed — including a
// missing crossing — is a refusal.
func (s *Server) isAuthorizedForTenant(ctx context.Context, scope ctxkeys.TenantScope, resourceTenant, route string) bool {
	return s.tenantAccessForScope(ctx, scope, resourceTenant, route) == tenantAuthAllowed
}

// writeTenantCrossingIfNeeded writes the ADR-025 crossing challenge when decision is
// tenantAuthNeedsCrossing and reports whether it did; the caller writes its own
// refusal otherwise.
func (s *Server) writeTenantCrossingIfNeeded(w http.ResponseWriter, decision tenantAuthDecision, resourceTenant string) bool {
	if decision != tenantAuthNeedsCrossing {
		return false
	}
	s.writeTenantCrossingChallenge(w, resourceTenant)
	return true
}

// refuseUnscopedPrincipal refuses, at the authentication edge, a principal that
// is neither root (GlobalScope) nor bound to a tenant, and reports whether it did
// (ADR-025 Amendment 7, Issue #4665). Every credential path calls it before the
// principal reaches a handler, so "no tenant" can never be read further in as
// "every tenant" — the scope a handler sees is always root or a real tenant.
func (s *Server) refuseUnscopedPrincipal(w http.ResponseWriter, principal *Principal) bool {
	if principal != nil && (principal.GlobalScope || principal.TenantID != "") {
		return false
	}
	if isUnboundAdminCertPrincipal(principal) {
		s.writeUnboundAdminCertError(w)
		return true
	}
	id := ""
	if principal != nil {
		id = principal.ID
	}
	s.logger.Warn("Authenticated principal has no tenant scope; refused",
		"principal_id", logging.SanitizeLogValue(id))
	s.writeErrorResponse(w, http.StatusForbidden, "Credential is not bound to a tenant", "NO_TENANT_SCOPE")
	return true
}

// unboundAdminCertMessage is the whole of what a caller authenticated by an unbound admin
// certificate is told: that the certificate is not bound, and the one recovery path.
const unboundAdminCertMessage = "This certificate is not bound to an account. " +
	"Run `bootstrap-admin` on the controller host to issue a bound certificate."

// isUnboundAdminCertPrincipal reports whether principal was authenticated by an
// admin-marked mTLS certificate that has no bound account (ADR-025 Amendment 3). Every
// principal extractAdminPrincipal builds from an account has AccountBound set.
func isUnboundAdminCertPrincipal(principal *Principal) bool {
	return principal != nil && principal.Channel == AuthChannelMTLS && !principal.AccountBound
}

// writeUnboundAdminCertError answers a request authenticated by an unbound admin
// certificate with 403 ADMIN_CERT_UNBOUND, naming the local recovery path.
func (s *Server) writeUnboundAdminCertError(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusForbidden, unboundAdminCertMessage, "ADMIN_CERT_UNBOUND")
}

// hasHeaderCredentials reports whether the request carries an API key, a Bearer token
// or a DPoP-scheme session token header.
func hasHeaderCredentials(r *http.Request) bool {
	if r.Header.Get("X-API-Key") != "" {
		return true
	}
	authorization := r.Header.Get("Authorization")
	return strings.HasPrefix(authorization, "Bearer ") || isDPoPScheme(authorization)
}

// accountHoldsCredential reports whether id is a non-empty credential ID present
// on the account.
// A software-authenticator credential counts only while softwareCredentialsPermitted
// is true (Issue #6143); any other credential is unaffected by that flag. On a root
// agent account a credential with no recorded TPM attestation never counts (Issue #6227).
func accountHoldsCredential(acct *account, id []byte, softwareCredentialsPermitted bool) bool {
	if len(id) == 0 {
		return false
	}
	for i := range acct.Credentials {
		if bytes.Equal(acct.Credentials[i].ID, id) {
			return credentialUsable(acct, &acct.Credentials[i], softwareCredentialsPermitted)
		}
	}
	return false
}

// requestAPIKey returns the API key presented on the request: the X-API-Key header,
// or else the Authorization Bearer token. It returns "" when neither is present.
func requestAPIKey(r *http.Request) string {
	if presentedKey := r.Header.Get("X-API-Key"); presentedKey != "" {
		return presentedKey
	}
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimPrefix(authHeader, "Bearer ")
	}
	return ""
}

// apiKeyExpired reports whether key carries an expiry that now is past.
func apiKeyExpired(key *APIKey, now time.Time) bool {
	return key.ExpiresAt != nil && now.After(*key.ExpiresAt)
}

// authSourceOutcome is what one credential source decided about a request.
type authSourceOutcome int

const (
	// authSourceSkipped: the request carries no credential of this source; the next
	// source is tried.
	authSourceSkipped authSourceOutcome = iota
	// authSourceRejected: the source answered the request with an error response; no
	// later source runs and the handler is not reached.
	authSourceRejected
	// authSourceAuthenticated: the request the source returned carries the resolved
	// principal and its context; the handler runs with it.
	authSourceAuthenticated
)

// serveIfAuthenticated runs next with req only when the source authenticated the
// request. A rejected source has already written its response.
func serveIfAuthenticated(next http.Handler, w http.ResponseWriter, req *http.Request, outcome authSourceOutcome) {
	if outcome == authSourceAuthenticated {
		next.ServeHTTP(w, req)
	}
}

// authenticationMiddleware validates incoming requests via mTLS admin cert or API key.
// States: (a) admin-marked cert only → admin principal; (b) admin-marked cert + header → 400;
// (c) cert without admin marker → fall through to API-key auth; (d) no cert → API-key auth.
// M-AUTH-1: Load API keys from secret store on-demand if not in cache.
// Issue #1675: relay-injected principals bypass normal auth when relayPrincipalKey is set.
//
// The credential sources are tried in a fixed order, first match wins: relay principal,
// mTLS admin certificate, automation grant, Bearer session token, web session cookie,
// API key. Each is its own method returning authSourceSkipped (not this source's
// credential), authSourceRejected (response written) or authSourceAuthenticated.
//
// The check of a session writes, so a request that only reads passes the change gate for
// the time of the check; one that can change something has passed it already
// (changeGateMiddleware).
func (s *Server) authenticationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if canChange(r) || !presentsSession(r) {
			s.authenticate(next).ServeHTTP(w, r)
			return
		}
		leave, ok := s.passChangeGate(w, r)
		if !ok {
			return
		}
		defer leave()
		s.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			leave()
			next.ServeHTTP(w, r)
		})).ServeHTTP(w, r)
	})
}

// authenticate tries the credential sources, see authenticationMiddleware.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if req, outcome := s.authenticateRelayPrincipal(w, r); outcome != authSourceSkipped {
			serveIfAuthenticated(next, w, req, outcome)
			return
		}

		// H2: mTLS-presented identity always wins.
		if req, outcome := s.authenticateAdminCert(w, r); outcome != authSourceSkipped {
			serveIfAuthenticated(next, w, req, outcome)
			return
		}

		// State (c)/(d): no admin cert presented.

		// Automation grant (ADR-036 section 3): a Bearer token with the grant prefix is
		// handled only by the grant store. A refused grant credential is a 401 and never
		// falls through to the session or API-key paths below.
		if credential, ok := bearerGrantCredential(r); ok {
			s.authenticateAutomationGrant(w, r, credential, next)
			return
		}

		if req, outcome := s.authenticateBearerSession(w, r); outcome != authSourceSkipped {
			serveIfAuthenticated(next, w, req, outcome)
			return
		}

		if req, outcome := s.authenticateWebCookie(w, r); outcome != authSourceSkipped {
			serveIfAuthenticated(next, w, req, outcome)
			return
		}

		req, outcome := s.authenticateAPIKey(w, r)
		serveIfAuthenticated(next, w, req, outcome)
	})
}

// authenticateRelayPrincipal accepts a principal pre-validated by RelayHandler after
// its grant check (Issue #1675). The relayPrincipalKey is set only in the relay handler
// after LookupGrant succeeds, so this path can only be reached via an internal
// in-process call, never from the network. The principalContextKey is also set by the
// relay handler before calling ServeHTTP, so the context already carries both keys.
func (s *Server) authenticateRelayPrincipal(w http.ResponseWriter, r *http.Request) (*http.Request, authSourceOutcome) {
	injected, ok := r.Context().Value(relayPrincipalKey).(*Principal)
	if !ok || injected == nil {
		return r, authSourceSkipped
	}
	// principalContextKey is already set by the relay handler; just proceed.
	if s.refuseUnscopedPrincipal(w, injected) || s.refuseUnlockedRelayPrincipal(w, r, injected) {
		return r, authSourceRejected
	}
	return r, authSourceAuthenticated
}

// refuseUnlockedRelayPrincipal refuses a relay-channel principal whose request is not
// locked to exactly its own tenant (ctxkeys.WithExactTenantLock), and reports whether it did.
func (s *Server) refuseUnlockedRelayPrincipal(w http.ResponseWriter, r *http.Request, p *Principal) bool {
	if p.Channel != AuthChannelRelay {
		return false
	}
	if locked, ok := ctxkeys.ExactTenantLock(r.Context()); ok && locked == p.TenantID {
		return false
	}
	s.logger.Warn("Relay principal without its tenant lock; refused",
		"principal_id", logging.SanitizeLogValue(p.ID))
	s.writeErrorResponse(w, http.StatusForbidden, "Credential is not bound to a tenant", "NO_TENANT_SCOPE")
	return true
}

// authenticateAdminCert authenticates a verified mTLS admin certificate. A request that
// also carries an API key or Bearer header is rejected (H2/L5).
func (s *Server) authenticateAdminCert(w http.ResponseWriter, r *http.Request) (*http.Request, authSourceOutcome) {
	adminPrincipal := s.extractAdminPrincipal(r)
	if adminPrincipal == nil {
		return r, authSourceSkipped
	}
	// H2/L5: Conflicting credentials — cert AND header present → reject.
	if hasHeaderCredentials(r) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Conflicting credentials: mTLS admin cert and API key header cannot both be present",
			"CONFLICTING_CREDENTIALS")
		return r, authSourceRejected
	}
	// Cert-auth success: set principal context and proceed.
	if s.refuseUnscopedPrincipal(w, adminPrincipal) {
		return r, authSourceRejected
	}
	ctx := context.WithValue(r.Context(), principalContextKey, adminPrincipal)
	ctx = context.WithValue(ctx, ctxkeys.UserIDKey, logging.SanitizeLogValue(adminPrincipal.ID))
	ctx = context.WithValue(ctx, ctxkeys.TenantID, adminPrincipal.TenantID)
	// Sole call site for ctxkeys.NewRootScope (via scopeForVerifiedAdminCert),
	// enforced by ctxkeys' restricted-caller architecture test (Issue #4316).
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, principalTenantScope(adminPrincipal))
	ctx = context.WithValue(ctx, authRecheckContextKey, s.adminCertRecheck(r.TLS.PeerCertificates[0]))
	ctx = context.WithValue(ctx, principalRefreshContextKey, s.adminCertRefresh(r.TLS.PeerCertificates[0]))
	return r.WithContext(ctx), authSourceAuthenticated
}

// sessionTokenLen is the exact length of a session token: base64.RawURLEncoding of 32
// bytes = 43 chars (no padding), length-distinguishable from API keys, which use
// base64url with padding: 44 chars.
const sessionTokenLen = 43

// sessionBearerToken returns the session credential of the Authorization header, the
// scheme it came with, and whether the request presents one. A DPoP-scheme header is
// always a session credential (ADR-014 Amendment 1, A1.4), whatever its length; a
// Bearer one only when it has the length of a session token, so API keys fall through.
func sessionBearerToken(r *http.Request) (token string, dpopScheme, present bool) {
	authHeader := r.Header.Get("Authorization")
	if rest, ok := hasAuthScheme(authHeader, dpop.AuthScheme); ok {
		return rest, true, true
	}
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return "", false, false
	}
	token = strings.TrimPrefix(authHeader, "Bearer ")
	return token, false, len(token) == sessionTokenLen
}

// writeSessionValidationError answers a failed session Validate with a 401 whose code
// distinguishes a revoked from an expired from an otherwise invalid token. A refused
// device key proof (session.ErrSessionProofInvalid) takes the default branch on
// purpose: it must be indistinguishable from an unknown token.
func (s *Server) writeSessionValidationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, session.ErrSessionRevoked):
		s.writeErrorResponse(w, http.StatusUnauthorized, "Session has been revoked", "SESSION_REVOKED")
	case errors.Is(err, session.ErrSessionExpired):
		s.writeErrorResponse(w, http.StatusUnauthorized, "Session has expired", "SESSION_EXPIRED")
	default:
		s.writeErrorResponse(w, http.StatusUnauthorized, "Invalid session token", "INVALID_SESSION_TOKEN")
	}
}

// renewSession renews the session behind token to reset its idle TTL. It returns the
// new token to publish, or "" when none is issued (prior-token grace path, or a Renew
// error that stays soft: the next request is re-validated). A session revoked between
// Validate and Renew (on any node), or whose device key proof Renew refuses, must not
// proceed: ok is false and the same 401 as an
// invalid token has been written.
func (s *Server) renewSession(ctx context.Context, w http.ResponseWriter, mgr session.Manager, token string) (newToken string, ok bool) {
	_, newToken, renewErr := mgr.Renew(ctx, token)
	if errors.Is(renewErr, session.ErrSessionRevoked) || errors.Is(renewErr, session.ErrSessionNotFound) ||
		errors.Is(renewErr, session.ErrSessionProofInvalid) {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Invalid session token", "INVALID_SESSION_TOKEN")
		return "", false
	}
	if renewErr != nil {
		return "", true
	}
	return newToken, true
}

// validateAndRenewSession validates the session behind token and renews it, writing the
// 401 itself when either step refuses. The source IP is passed for IP-change detection
// (ADR-021 Decision 5; SplitHostPort errors are ignored, an empty host disables the
// detection). withProof attaches the request's verified DPoP proof (ADR-014 Amendment 1):
// a session with a device key is refused without a matching one, and a session with none
// ignores it. The verified proof is returned (nil when none) so the caller can put it
// in the request context: the manager spent its one-time ID, and a handler further on
// (POST /api/v1/sessions) must reuse it rather than spend the same ID again.
// beforeRenew, when not nil, runs on the validated session before it is renewed: when it
// returns false it has written the refusal, and the session is neither renewed nor
// changed in any other way.
func (s *Server) validateAndRenewSession(w http.ResponseWriter, r *http.Request, mgr session.Manager, token string, withProof bool, beforeRenew func(*session.Session) bool) (sess *session.Session, newToken string, proof *session.Proof, ok bool) {
	sourceIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	ctx := session.WithSourceIP(r.Context(), sourceIP)
	if withProof {
		proof, _ = s.requestProof(r, token)
		if proof != nil {
			ctx = session.WithProof(ctx, proof)
		}
	}
	sess, err := mgr.Validate(ctx, token)
	if err != nil {
		s.writeSessionValidationError(w, err)
		return nil, "", nil, false
	}
	if beforeRenew != nil && !beforeRenew(sess) {
		return nil, "", nil, false
	}
	newToken, ok = s.renewSession(ctx, w, mgr, token)
	return sess, newToken, proof, ok
}

// sessionPrincipalScope is the tenant scope and permissions a session principal
// carries.
type sessionPrincipalScope struct {
	tenantID      string
	globalScope   bool
	implicitAdmin bool
	// rootAgent is set instead of implicitAdmin for a root-scope account carrying the
	// software-authenticator flag (Issue #6225); permissions is then empty and
	// hasPermission grants rootAgentPermissions only.
	rootAgent   bool
	permissions []string
}

// accountSessionScope resolves the scope of a session principal from its live bound
// account: ImplicitAdmin is only set for a root-scope account (ADR-025 Amendment 3),
// and permissions is always non-nil. Tenant-scoped accounts are least-privilege
// operators: their configured RBAC grants are enforced verbatim (Issue #2919).
func (s *Server) accountSessionScope(ctx context.Context, acct *account) sessionPrincipalScope {
	scope := sessionPrincipalScope{
		tenantID:    s.accountPrincipalTenant(ctx, acct),
		globalScope: acct.RootScope,
		permissions: []string{},
	}
	if rootAgentSession(acct) {
		// Issue #6225 (ADR-021 Amendment 11): a flagged root-scope account is an agent
		// account with a fixed allowlist, not a platform administrator. The flag alone
		// decides this, so it holds for every credential and whatever the root-agent
		// setting says.
		scope.rootAgent = true
		return scope
	}
	if acct.RootScope {
		// Root-scope accounts are platform administrators: they hold every permission,
		// exactly as the mTLS-admin and CLI-session principals do. This is not an
		// authorization hole — permission breadth and proof strength are separate
		// layers, and this one only decides breadth. requirePermission still applies
		// permissionAssurance immediately afterwards, so the AssuranceStrong
		// permissions still force a WebAuthn step-up and the RequireUserPresence ones
		// still demand a fresh single-use presence token. Enumerating all IDs per
		// account instead would add no assurance gate that is not already applied, and
		// would silently strip an administrator of any permission introduced after
		// their account was created.
		scope.implicitAdmin = true
		return scope
	}
	scope.permissions = append(scope.permissions, acct.Permissions...)
	return scope
}

// authenticateBearerSession authenticates a session token (Issue #2232): a Bearer token
// of exactly sessionTokenLen chars, attempted only when a sessionManager is wired.
//
// Contract:
//   - Token present, 43 chars, manager wired, valid   → admin Principal from session + X-Session-Token header
//   - Token present, 43 chars, manager wired, invalid → 401 (no fallthrough to API-key)
//   - Token present, non-43 chars OR manager nil       → fall through to API-key path
func (s *Server) authenticateBearerSession(w http.ResponseWriter, r *http.Request) (*http.Request, authSourceOutcome) {
	mgr := s.sessionManager
	if mgr == nil {
		return r, authSourceSkipped
	}
	bearerToken, dpopScheme, ok := sessionBearerToken(r)
	if !ok {
		return r, authSourceSkipped
	}
	if dpopScheme && len(bearerToken) != sessionTokenLen {
		// A DPoP-scheme credential never reaches the API-key path; one that cannot be a
		// session token is refused like an unknown one, without asking the manager.
		s.writeSessionValidationError(w, session.ErrSessionNotFound)
		return r, authSourceRejected
	}
	// Renew the session to reset idle TTL; set X-Session-Token when a new token is
	// issued (empty string = prior-token grace path, no new token to publish). The raw
	// new token is never logged. Only the DPoP scheme carries a proof: a bound token
	// sent as Bearer is refused by the manager (A1.4).
	sess, newToken, proof, ok := s.validateAndRenewSession(w, r, mgr, bearerToken, dpopScheme, nil)
	if !ok {
		return r, authSourceRejected
	}
	if newToken != "" {
		w.Header().Set("X-Session-Token", newToken)
	}
	// An unbound session (no account: minted for an admin-certificate principal) is
	// root only by an explicit signal — the RootScoped marker, or a tenant equal to the
	// deployment's root tenant — and then carries that root tenant (Issue #4665).
	rootTenant := s.rootTenantID(r.Context())
	acct, ok := s.resolveBearerSessionAccount(w, r, sess)
	if !ok {
		return r, authSourceRejected
	}
	scope := s.bearerSessionScope(r.Context(), sess, acct, rootTenant)
	if bearerSessionScopeless(acct, scope) {
		s.writeErrorResponse(w, http.StatusUnauthorized,
			"Session has no tenant scope; reconnect to obtain a new session", "SESSION_SCOPE_INVALID")
		return r, authSourceRejected
	}
	sessionPrincipal := bearerSessionPrincipal(sess, acct, scope)
	if s.refuseUnscopedPrincipal(w, sessionPrincipal) {
		return r, authSourceRejected
	}
	ctx := session.WithProof(context.WithValue(r.Context(), principalContextKey, sessionPrincipal), proof)
	ctx = context.WithValue(ctx, ctxkeys.UserIDKey, logging.SanitizeLogValue(sess.PrincipalID))
	ctx = context.WithValue(ctx, ctxkeys.TenantID, scope.tenantID)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, principalTenantScope(sessionPrincipal))
	ctx = context.WithValue(ctx, authSessionContextKey, authSessionRef{manager: mgr, id: sess.ID})
	ctx = context.WithValue(ctx, principalRefreshContextKey, s.sessionPrincipalRefresh(sessionPrincipal, sess.RootScoped))
	return r.WithContext(ctx), authSourceAuthenticated
}

// resolveBearerSessionAccount looks up the account bound to sess and refuses the
// session when that account no longer vouches for it. It returns a nil account for a
// session with no bound account (certificate-derived CLI session), and ok false once a
// response has been written.
func (s *Server) resolveBearerSessionAccount(w http.ResponseWriter, r *http.Request, sess *session.Session) (*account, bool) {
	acct, acctErr := s.getAccountByID(r.Context(), sess.PrincipalID)
	if acctErr != nil {
		// Fail closed. The bound account is the authority for this principal's
		// permissions, tenant scope and disabled status, so a lookup failure
		// (secret-store/SOPS error, git storage error, ListSecrets failure, context
		// deadline) must not be treated as "no account found": the no-account fallback
		// sets ImplicitAdmin: true (the default for certificate-derived sessions), which
		// would skip the Issue #3126 disabled check and restore session-derived scope
		// over the authoritative account values — every containment control would
		// degrade precisely when the store is unhealthy. A principal with no bound
		// account (certificate-derived CLI session) returns (nil, nil), not an error,
		// so those sessions never reach this branch.
		s.logger.Error("Account lookup failed for session token; failing closed",
			"principal_id", logging.SanitizeLogValue(sess.PrincipalID),
			"error", logging.SanitizeLogValue(acctErr.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Authorization data is temporarily unavailable", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	// Issue #6143: a CLI-login session approved with a software credential ends when the
	// policy stops permitting it (unresolved root tenant fails closed).
	softwarePermitted, _ := s.softwareCredentialsUsable(r.Context(), acct)
	if cliLoginSessionRefused(sess, acct, softwarePermitted) {
		s.endBearerSession(w, r, sess, "Failed to revoke cli-login session with a revoked credential")
		return nil, false
	}
	if acct != nil && acct.Disabled {
		// Disabled account: reject with the same 401 a revoked session gets.
		s.endBearerSession(w, r, sess, "Failed to revoke session of disabled account")
		return nil, false
	}
	return acct, true
}

// cliLoginSessionRefused reports whether sess is a CLI-login session that must end:
// CLI-login sessions live only while the passkeys that approved them exist (Issue
// #5199). Revoking a passkey is how a phished account is contained, so a legacy CLI
// session with no recorded credential is refused too (fail closed; the user re-runs CLI
// login once) rather than kept until expiry. A missing account is refused the same way.
// Sessions from POST /api/v1/sessions use other connection names and are unaffected.
func cliLoginSessionRefused(sess *session.Session, acct *account, softwareCredentialsPermitted bool) bool {
	if sess.ConnectionName != cliLoginConnectionName {
		return false
	}
	return acct == nil ||
		!accountHoldsCredential(acct, sess.LoginCredentialID, softwareCredentialsPermitted) ||
		(len(sess.CredentialID) > 0 && !accountHoldsCredential(acct, sess.CredentialID, softwareCredentialsPermitted))
}

// endBearerSession answers a refused Bearer session with SESSION_REVOKED. Best-effort
// revocation ensures the token is rejected on subsequent requests by
// sessionManager.Validate, but a revocation failure (logged as failureMsg) does not
// affect this request's 401 (same pattern as the web-cookie branch).
func (s *Server) endBearerSession(w http.ResponseWriter, r *http.Request, sess *session.Session, failureMsg string) {
	if revokeErr := s.sessionManager.Revoke(r.Context(), sess.ID); revokeErr != nil {
		s.logger.Warn(failureMsg,
			"session_id", logging.SanitizeLogValue(sess.ID),
			"error", logging.SanitizeLogValue(revokeErr.Error()))
	}
	s.writeErrorResponse(w, http.StatusUnauthorized, "Session has been revoked", "SESSION_REVOKED")
}

// bearerSessionScope derives the scope of a Bearer session principal. GlobalScope
// mirrors the session's actual scope (Issue #3194): unscoped sessions (TenantID=="",
// matching an unscoped mTLS admin cert) receive cross-tenant visibility; tenant-scoped
// sessions are confined to their subtree. Fail-closed: explicit scope → GlobalScope=false.
//
// Issue #3576: if an account is bound to this session's PrincipalID, TenantID,
// GlobalScope and Permissions are re-resolved from that live account on every request —
// mirroring the web-cookie branch's per-request account recheck (Issue #3311). When no
// account is found, all three fall back to their session-derived defaults: no bound
// account → certificate-derived or root-scope session → implicit admin, with a non-nil
// permissions (ADR-025 Amendment 3).
func (s *Server) bearerSessionScope(ctx context.Context, sess *session.Session, acct *account, rootTenant string) sessionPrincipalScope {
	if acct != nil {
		return s.accountSessionScope(ctx, acct)
	}
	scope := sessionPrincipalScope{
		tenantID:      sess.TenantID,
		globalScope:   sess.RootScoped || (rootTenant != "" && sess.TenantID == rootTenant),
		implicitAdmin: true,
		permissions:   []string{},
	}
	if scope.globalScope {
		scope.tenantID = rootTenant
	}
	return scope
}

// bearerSessionScopeless reports whether a session has no scope at all: an unbound
// session with an empty tenant, the pre-#4665 form.
func bearerSessionScopeless(acct *account, scope sessionPrincipalScope) bool {
	return acct == nil && !scope.globalScope && scope.tenantID == ""
}

// bearerSessionPrincipal builds a Principal from session state. Assurance is read
// directly from the session so that IP-change downgrades (ADR-021 Decision 5) and future
// WebAuthn upgrades are reflected on every request rather than fixed at issuance.
func bearerSessionPrincipal(sess *session.Session, acct *account, scope sessionPrincipalScope) *Principal {
	return &Principal{
		Channel:       AuthChannelCfgBearer,
		ID:            sess.PrincipalID,
		Name:          "session:" + logging.SanitizeLogValue(sess.PrincipalID),
		Assurance:     sess.Assurance,
		LastProvenAt:  sess.LastProvenAt,
		GlobalScope:   scope.globalScope,
		Permissions:   scope.permissions,
		TenantID:      scope.tenantID,
		ImplicitAdmin: scope.implicitAdmin,
		RootAgent:     scope.rootAgent,
		// AccountBound: true only when a live account was resolved for
		// sess.PrincipalID (Issue #4337) — the no-account fallback keeps
		// globalScope's sess.TenantID=="" default, which is not an account-level
		// root-scope signal and must not be read as one by
		// subjectToTenantCrossingBoundary.
		AccountBound: acct != nil,
		// RootScoped is true when either the session's own explicit marker
		// (ADR-025 Amendment 1 A1.3, set only by session.Manager.IssueRootScoped
		// and immutable thereafter) is set, or this request's phishing-resistant
		// assertion against the bound account qualifies (ADR-025 Amendment 4
		// A4.1, re-derived every request). Never derived from TenantID or
		// GlobalScope.
		RootScoped: sess.RootScoped || rootScopeFromAssertion(acct, sess.Assurance),
	}
}

// authenticateWebCookie authenticates browser clients via the __Host-cfgms_session
// HttpOnly+Secure+SameSite=Strict cookie (Issue #2492, ADR-018 §1,2). Credential
// precedence (security B5.2): any header credential (Bearer or API key) or admin mTLS
// ALWAYS wins — when a header credential is present the cookie is ignored entirely (not
// validated, not renewed, no Set-Cookie emitted). This source only fires when no header
// credential is present, ensuring existing Bearer/API-key/mTLS clients are
// byte-identical.
func (s *Server) authenticateWebCookie(w http.ResponseWriter, r *http.Request) (*http.Request, authSourceOutcome) {
	mgr := s.webSessionManager
	if mgr == nil || hasHeaderCredentials(r) {
		return r, authSourceSkipped
	}
	cookie, cookieErr := r.Cookie(cookieWebSession)
	if cookieErr != nil {
		return r, authSourceSkipped
	}
	// Rolling renewal: refresh the cookie so the idle TTL resets on every authenticated
	// response (ADR-018 §1). When the session is already in the grace window (prior
	// token), Renew returns newToken == "" — do not overwrite a Set-Cookie the client
	// already received. The account behind the session is read once, between Validate
	// and Renew, so a session that must be refused whatever the account says is refused
	// before it is renewed (webSessionKeyGate).
	var webAcct *account
	var webAcctErr error
	webSess, newToken, proof, ok := s.validateAndRenewSession(w, r, mgr, cookie.Value, true,
		s.webSessionKeyGate(w, r, &webAcct, &webAcctErr))
	if !ok {
		return r, authSourceRejected
	}
	if newToken != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     cookieWebSession,
			Value:    newToken,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
			Path:     "/",
		})
	}
	// A web session lives only while the passkeys behind it exist (Issue #5166): the
	// account is the proof, so every request resolves it. A lookup error fails closed
	// with 503 and leaves the session intact (the error may be transient); a missing
	// account proves no credential and ends the session.
	if webAcctErr != nil {
		s.logger.Error("Web session account lookup failed",
			"session_id", logging.SanitizeLogValue(webSess.ID),
			"error", logging.SanitizeLogValue(webAcctErr.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"Authorization data is temporarily unavailable", "SERVICE_UNAVAILABLE")
		return r, authSourceRejected
	}
	// Issue #6143: a web session created by a software-authenticator login ends when the
	// policy stops permitting the credential (unresolved root tenant fails closed).
	softwarePermitted, _ := s.softwareCredentialsUsable(r.Context(), webAcct)
	if reason := webSessionRefusal(webSess, webAcct, softwarePermitted); reason != "" {
		s.endWebSession(w, r, webSess, reason)
		return r, authSourceRejected
	}
	scope := s.accountSessionScope(r.Context(), webAcct)
	webPrincipal := webSessionPrincipal(webSess, webAcct, scope, softwarePermitted)
	if s.refuseUnscopedPrincipal(w, webPrincipal) {
		return r, authSourceRejected
	}
	ctx := session.WithProof(context.WithValue(r.Context(), principalContextKey, webPrincipal), proof)
	ctx = context.WithValue(ctx, ctxkeys.UserIDKey, logging.SanitizeLogValue(webSess.PrincipalID))
	ctx = context.WithValue(ctx, ctxkeys.TenantID, scope.tenantID)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, principalTenantScope(webPrincipal))
	// Issue #2493: mark this request as cookie-authenticated so csrfMiddleware can
	// enforce the session-bound CSRF check on unsafe methods.
	ctx = context.WithValue(ctx, cookieAuthContextKey, true)
	ctx = context.WithValue(ctx, webSessionIDContextKey, webSess.ID)
	ctx = context.WithValue(ctx, authSessionContextKey, authSessionRef{manager: mgr, id: webSess.ID})
	ctx = context.WithValue(ctx, principalRefreshContextKey, s.sessionPrincipalRefresh(webPrincipal, false))
	return r.WithContext(ctx), authSourceAuthenticated
}

// webSessionKeyGate returns the step authenticateWebCookie runs between Validate and
// Renew. It loads the session's account into *acct and *acctErr (the one account read of
// the request). A web session with no device key whose login credential is a software
// authenticator is a cfg --authenticator session opened before such sessions had to be
// device-bound (ADR-014 Amendment 1, A1.1): it is refused on every request with the
// answer an unknown cookie gets (A1.9), and is neither renewed nor revoked, so every
// later request gets that same answer until it expires. A browser session (any other
// login credential) needs no key. A failed lookup or a missing account is left to the
// caller, which handles it after the renewal as before.
func (s *Server) webSessionKeyGate(w http.ResponseWriter, r *http.Request, acct **account, acctErr *error) func(*session.Session) bool {
	return func(sess *session.Session) bool {
		*acct, *acctErr = s.getAccountByID(r.Context(), sess.PrincipalID)
		if *acctErr != nil || *acct == nil || sess.KeyThumbprint != "" ||
			!softwareCredential(*acct, sess.LoginCredentialID) {
			return true
		}
		s.writeSessionValidationError(w, session.ErrSessionNotFound)
		return false
	}
}

// webSessionRefusal returns why a web session must end, or "" when the bound account
// still vouches for it. A missing account proves no credential. An administratively
// disabled account loses access immediately, not at session expiry (Issue #3126). Both
// the login passkey and the last proving passkey must still be on the account; an empty
// ID is refused, because passkey login, the only issuer of web sessions, always records
// both.
func webSessionRefusal(webSess *session.Session, acct *account, softwareCredentialsPermitted bool) string {
	switch {
	case acct == nil:
		return "unbound"
	case acct.Disabled:
		return "disabled-account"
	case !accountHoldsCredential(acct, webSess.LoginCredentialID, softwareCredentialsPermitted) ||
		!accountHoldsCredential(acct, webSess.CredentialID, softwareCredentialsPermitted):
		return "revoked-passkey"
	}
	return ""
}

// endWebSession revokes the web session server-side (best effort) so the rejection is
// durable, and answers with the same 401 for every reason: the response must not
// distinguish "disabled", "passkey revoked" and "revoked".
func (s *Server) endWebSession(w http.ResponseWriter, r *http.Request, webSess *session.Session, reason string) {
	if revokeErr := s.webSessionManager.Revoke(r.Context(), webSess.ID); revokeErr != nil {
		s.logger.Warn("Failed to revoke "+logging.SanitizeLogValue(reason)+" web session",
			"session_id", logging.SanitizeLogValue(webSess.ID),
			"error", logging.SanitizeLogValue(revokeErr.Error()))
	}
	s.writeErrorResponse(w, http.StatusUnauthorized, "Session has been revoked", "SESSION_REVOKED")
}

// webSessionPrincipal builds the Principal of a web session, mirroring the Bearer
// session principal. Assurance and LastProvenAt are read from session state so that
// IP-change downgrades and WebAuthn upgrades (Issue #2965) are reflected on every
// request (ADR-021 Decision 3/5).
func webSessionPrincipal(webSess *session.Session, webAcct *account, scope sessionPrincipalScope, softwareCredentialsPermitted bool) *Principal {
	return &Principal{
		Channel:            AuthChannelWebCookie,
		ID:                 webSess.PrincipalID,
		Name:               "web-session:" + logging.SanitizeLogValue(webSess.PrincipalID),
		Assurance:          webSess.Assurance,
		LastProvenAt:       webSess.LastProvenAt,
		GlobalScope:        scope.globalScope,
		Permissions:        scope.permissions,
		TenantID:           scope.tenantID,
		AuthenticatorCount: webAcct.usableCredentialCount(softwareCredentialsPermitted),
		ImplicitAdmin:      scope.implicitAdmin,
		RootAgent:          scope.rootAgent,
		// RootScoped is derived per request from the bound account's RootScope
		// flag and this session's current assurance being phishing-resistant
		// (ADR-025 Amendment 4 A4.1) — never stored on the session record, never
		// inferred from TenantID or GlobalScope. This is the browser-path half of
		// the asymmetry Amendment 4 closes: before this, a root-scope web session
		// never carried the marker at all and was therefore unconfined by the
		// Decision 1 root<->MSP boundary (A4.2).
		RootScoped: rootScopeFromAssertion(webAcct, webSess.Assurance),
		// AccountBound: true only when webAcct actually resolved (Issue #4337) —
		// mirrors the Bearer-session branch's acct != nil signal.
		AccountBound: webAcct != nil,
	}
}

// authenticateAPIKey authenticates the X-API-Key or Bearer API key. It is the last
// source: a request with no credential at all ends here as MISSING_API_KEY.
func (s *Server) authenticateAPIKey(w http.ResponseWriter, r *http.Request) (*http.Request, authSourceOutcome) {
	presentedKey := requestAPIKey(r)
	if presentedKey == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized, "API key required", "MISSING_API_KEY")
		return r, authSourceRejected
	}

	// A grant credential is never an API key: the prefix is reserved for the grant path.
	if strings.HasPrefix(presentedKey, automationGrantCredentialPrefix) {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Invalid API key", "INVALID_API_KEY")
		return r, authSourceRejected
	}

	keyInfo, cached, ok := s.lookupRequestKey(w, r, presentedKey)
	if !ok {
		return r, authSourceRejected
	}

	// Check if key is expired
	now := s.apiKeyNow()
	if apiKeyExpired(keyInfo, now) {
		s.writeErrorResponse(w, http.StatusUnauthorized, "API key expired", "EXPIRED_API_KEY")
		return r, authSourceRejected
	}

	keyInfo, ok = s.revalidateRequestAPIKey(w, r, presentedKey, keyInfo, cached, now)
	if !ok {
		return r, authSourceRejected
	}

	// Convert API key to Principal for uniform authorization handling.
	principal := apiKeyPrincipal(keyInfo)

	if s.refuseUnscopedPrincipal(w, principal) {
		return r, authSourceRejected
	}

	// Add key info and principal to request context
	ctx := context.WithValue(r.Context(), apiKeyContextKey, keyInfo)
	ctx = context.WithValue(ctx, principalContextKey, principal)
	ctx = context.WithValue(ctx, ctxkeys.UserIDKey, keyInfo.ID)
	ctx = context.WithValue(ctx, ctxkeys.TenantID, keyInfo.TenantID)
	// API-key principals are never root-scoped (Issue #4316): NewRootScope is
	// reserved for a verified mTLS admin certificate.
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(keyInfo.TenantID))
	tracker := s.newAPIKeyTracker(keyInfo)
	ctx = context.WithValue(ctx, authRecheckContextKey, authRecheck(tracker.live))
	ctx = context.WithValue(ctx, principalRefreshContextKey, tracker.refresh())
	return r.WithContext(ctx), authSourceAuthenticated
}

// lookupRequestKey finds the key in the memory cache, then (M-AUTH-1) the secret
// store. cached reports a memory-cache hit. ok is false once a 401 has been written.
func (s *Server) lookupRequestKey(w http.ResponseWriter, r *http.Request, presentedKey string) (keyInfo *APIKey, cached, ok bool) {
	// Check memory cache first
	s.mu.RLock()
	keyInfo, cached = s.keyCache[presentedKey]
	s.mu.RUnlock()
	if cached {
		return keyInfo, true, true
	}

	// M-AUTH-1: If not in cache, try to load from secret store
	loadedKey, err := s.loadKeyEntryFromStore(r.Context(), presentedKey)
	if err != nil {
		s.logger.Debug("Failed to load API key from store", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusUnauthorized, "Invalid API key", "INVALID_API_KEY")
		return nil, false, false
	}
	return loadedKey, false, true
}

// revalidateRequestAPIKey re-reads a cached, store-backed key when it is older than
// apiKeyRevalidateInterval. Issue #4574: the secret store is the source of truth, so a
// key deleted on another controller node stops authenticating here within that bound.
// See apiKeyMaxStaleness for how a store outage is handled. ok is false once a response
// has been written.
func (s *Server) revalidateRequestAPIKey(w http.ResponseWriter, r *http.Request, presentedKey string, keyInfo *APIKey, cached bool, now time.Time) (*APIKey, bool) {
	if !cached || keyInfo.recordRef == "" || now.Sub(keyInfo.validatedAt) < apiKeyRevalidateInterval {
		return keyInfo, true
	}
	refreshed, err := s.revalidateCachedAPIKey(r.Context(), presentedKey, keyInfo, now)
	switch {
	case err == nil:
		return refreshed, true
	case errors.Is(err, errAPIKeyRevoked):
		s.logger.Info("Cached API key no longer in secret store; evicted",
			"id", logging.SanitizeLogValue(keyInfo.ID),
			"tenant_id", logging.SanitizeLogValue(keyInfo.TenantID))
		s.writeErrorResponse(w, http.StatusUnauthorized, "Invalid API key", "INVALID_API_KEY")
		return nil, false
	case now.Sub(keyInfo.validatedAt) < apiKeyMaxStaleness:
		s.logger.Warn("API key re-validation failed; serving cached entry within the staleness bound",
			"id", logging.SanitizeLogValue(keyInfo.ID),
			"last_validated", keyInfo.validatedAt.Format(time.RFC3339),
			"error", logging.SanitizeLogValue(err.Error()))
		return keyInfo, true
	default:
		s.logger.Error("API key re-validation failed past the staleness bound; refusing request",
			"id", logging.SanitizeLogValue(keyInfo.ID),
			"last_validated", keyInfo.validatedAt.Format(time.RFC3339),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"API key could not be validated; retry later", "KEY_VALIDATION_UNAVAILABLE")
		return nil, false
	}
}

// errAPIKeyRevoked reports that a cached API key's durable record is gone from the
// secret store (deleted, or expired out of it) — Issue #4574.
var errAPIKeyRevoked = errors.New("API key no longer present in secret store")

// readAPIKeyRecord reads one API key's record directly by its store path (Issue
// #4574): never a listing. It returns (nil, nil) — "no usable key" — when the record
// does not exist, has expired, cannot be decrypted or parsed, or is not an API-key
// record. Only a storage-unavailable error is returned, and only that kind is
// eligible for the apiKeyMaxStaleness grace in authenticateMiddleware.
func (s *Server) readAPIKeyRecord(ctx context.Context, tenantID, keyHash string) (*secretsif.Secret, error) {
	var rec *secretsif.Secret
	var err error
	if acc, ok := s.secretStore.(secretsif.TenantSecretAccessor); ok {
		// The tenant is known (from the index or the cache entry): address the
		// record explicitly, with no reference resolution involved.
		rec, err = acc.GetTenantSecret(ctx, tenantID, keyHash)
	} else {
		// SecretStore lookup path (tenant + key hash), not the credential itself.
		rec, err = s.secretStore.GetSecret(ctx, keyRecordRef(tenantID, keyHash))
	}
	if err != nil {
		switch {
		case errors.Is(err, secretsif.ErrSecretNotFound), errors.Is(err, secretsif.ErrSecretExpired):
			return nil, nil
		case errors.Is(err, secretsif.ErrSecretUndecryptable):
			// The record exists but is unusable; retrying cannot fix it, so it is
			// treated as absent (fail closed) rather than as a store outage.
			s.logger.Warn("API key record cannot be decrypted; treating key as revoked",
				"tenant_id", logging.SanitizeLogValue(tenantID))
			return nil, nil
		}
		// Anything else is the store being unavailable (I/O, timeout, context).
		return nil, err
	}
	if rec.Metadata[secretsif.MetadataKeySecretType] != string(secretsif.SecretTypeAPIKey) {
		return nil, nil
	}
	return rec, nil
}

// keyFromRecord builds the cache entry for apiKey from its secret-store record.
func keyFromRecord(apiKey string, rec *secretsif.Secret, validatedAt time.Time) *APIKey {
	return &APIKey{
		ID:          rec.Metadata["id"],
		Key:         apiKey, // Store plaintext key in memory for fast lookup
		Name:        rec.Description,
		Permissions: parsePermissions(rec.Metadata["permissions"]),
		CreatedAt:   rec.CreatedAt,
		ExpiresAt:   rec.ExpiresAt,
		TenantID:    rec.TenantID,
		Kind:        rec.Metadata[metadataKeyCredentialKind],
		RoleID:      rec.Metadata[metadataKeyRoleID],
		recordRef:   rec.Key,
		validatedAt: validatedAt,
	}
}

// M-AUTH-1: loadKeyEntryFromStore loads an API key from the secret store and caches it.
// Issue #4574: the key's tenant comes from the API-key index (no tenant name is
// assumed), and the record itself is then read directly. An unknown key costs no store
// access unless the index is older than apiKeyIndexMissRefreshFloor.
func (s *Server) loadKeyEntryFromStore(ctx context.Context, apiKey string) (*APIKey, error) {
	keyHash := hashAPIKey(apiKey)
	entry, found, err := s.locateKeyEntry(ctx, keyHash)
	if err != nil {
		return nil, fmt.Errorf("API key index refresh failed: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("API key not found in secret store")
	}
	rec, err := s.readAPIKeyRecord(ctx, entry.TenantID, keyHash)
	if err != nil {
		return nil, fmt.Errorf("API key read failed: %w", err)
	}
	if rec == nil {
		s.apiKeyIdx.remove(keyHash)
		return nil, fmt.Errorf("API key not found in secret store")
	}

	keyInfo := keyFromRecord(apiKey, rec, s.apiKeyNow())

	// Cache in memory for future requests — unless this node deleted the key while
	// the record was being read (see cacheAPIKeyUnlessDeleted).
	if !s.cacheAPIKeyUnlessDeleted(apiKey, keyHash, keyInfo) {
		return nil, fmt.Errorf("API key not found in secret store")
	}

	s.logger.Debug("Loaded API key from secret store",
		"id", logging.SanitizeLogValue(keyInfo.ID),
		"tenant_id", logging.SanitizeLogValue(keyInfo.TenantID))

	return keyInfo, nil
}

// revalidateCachedAPIKey re-reads a cached, store-backed key's record directly (Issue
// #4574). On success the cache entry is replaced with one refreshed from the record
// and stamped validated at now. When the record is gone the entry is evicted and
// errAPIKeyRevoked is returned. Any other error leaves the cache untouched and is
// returned for the caller to weigh against apiKeyMaxStaleness.
func (s *Server) revalidateCachedAPIKey(ctx context.Context, apiKey string, cached *APIKey, now time.Time) (*APIKey, error) {
	rec, err := s.readAPIKeyRecord(ctx, cached.TenantID, cached.recordRef)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		s.mu.Lock()
		delete(s.keyCache, apiKey)
		s.mu.Unlock()
		s.apiKeyIdx.remove(cached.recordRef)
		return nil, errAPIKeyRevoked
	}

	refreshed := keyFromRecord(apiKey, rec, now)
	if !s.cacheAPIKeyUnlessDeleted(apiKey, cached.recordRef, refreshed) {
		s.mu.Lock()
		delete(s.keyCache, apiKey)
		s.mu.Unlock()
		return nil, errAPIKeyRevoked
	}
	return refreshed, nil
}

// writeErrorResponse writes a standardized error response
func (s *Server) writeErrorResponse(w http.ResponseWriter, statusCode int, message, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	errorResponse := ErrorResponse{
		Error: &APIError{
			Code:    code,
			Message: message,
		},
		Timestamp: time.Now().UTC(),
	}

	s.encodeJSONBody(w, errorResponse, "error")
}

// writeStatusError writes the JSON ErrorResponse for handlers that report a bare
// status and fixed message (Issue #5022). The code is derived from the status;
// message must be a fixed string, never a wrapped internal error.
func (s *Server) writeStatusError(w http.ResponseWriter, statusCode int, message string) {
	code := strings.ToUpper(strings.ReplaceAll(http.StatusText(statusCode), " ", "_"))
	s.writeErrorResponse(w, statusCode, message, code)
}

// encodeJSONBody serializes payload to w and reports an encode failure instead of
// discarding it. Every rejection path in this file routes through here so that a
// truncated or unwritable security response is visible in the logs — the same
// treatment writeResponse gives the success path. bodyKind names the response shape
// (e.g. "error", "step_up_required") so the log identifies which path failed without
// echoing the payload.
//
// The header and status have already been written by the caller at this point, so
// there is no second response to send; logging is the only remaining action.
func (s *Server) encodeJSONBody(w http.ResponseWriter, payload interface{}, bodyKind string) {
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		s.logger.Error("Failed to encode response",
			"body_kind", bodyKind,
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// writeSuccessResponse writes a standardized success response
func (s *Server) writeSuccessResponse(w http.ResponseWriter, data interface{}) {
	s.writeResponse(w, http.StatusOK, data)
}

// writeResponse writes a standardized API response
func (s *Server) writeResponse(w http.ResponseWriter, statusCode int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	response := APIResponse{
		Data:      data,
		Timestamp: time.Now().UTC(),
	}

	s.encodeJSONBody(w, response, "success")
}

// AuthorizationDecision contains the result of an authorization check
type AuthorizationDecision struct {
	Granted         bool                   `json:"granted"`
	PermissionID    string                 `json:"permission_id"`
	Resource        string                 `json:"resource"`
	Action          string                 `json:"action"`
	Decision        string                 `json:"decision"`
	Reason          string                 `json:"reason"`
	CheckedAt       time.Time              `json:"checked_at"`
	DurationMs      int64                  `json:"duration_ms"`
	SubjectID       string                 `json:"subject_id"`
	TenantID        string                 `json:"tenant_id"`
	ConditionalVars map[string]interface{} `json:"conditional_vars,omitempty"`
}

// tenantCrossingRemedyPermissions lists the ADR-025 Decision 2 endpoints whose handlers
// own the root-scoped decision themselves, so requirePermission's boundary check must not
// pre-empt them:
//
//   - tenant:crossing-break-glass is the remedy for lacking a crossing. Gating it on
//     already holding one would make the boundary unopenable — a root-scoped operator
//     could never obtain a first crossing, and ADR-025 Decision 2(b) would be dead code.
//   - tenant:crossing-approve-break-glass is the second half of that remedy: the approving
//     root-scoped operator holds no crossing into the tenant either, so the boundary gate
//     would make a pending break-glass unapprovable.
//   - tenant:crossing-grant refuses every root-scoped caller outright
//     (handlers_tenant_crossing.go, ROOT_SCOPED_CANNOT_GRANT) because a grant is the MSP's
//     consent, never the operator's self-dealing. That refusal is strictly stricter than a
//     crossing check, and a challenge here would advertise a remedy that does not unlock
//     the endpoint.
//
// tenant:crossing-list is deliberately absent: reading an MSP's crossing history is
// ordinary tenant-scoped data and its handler already applies authorizeTenantAccess.
var tenantCrossingRemedyPermissions = map[string]bool{
	"tenant:crossing-break-glass":         true,
	"tenant:crossing-approve-break-glass": true,
	"tenant:crossing-grant":               true,
}

// enrollmentConfinementMiddleware blocks cookie-authenticated web sessions whose
// principal has zero enrolled passkeys (AuthenticatorCount == 0) from all api routes.
//
// A zero-passkey session can ONLY redeem a first-passkey enrollment link; that redemption
// path is on the BASE router (/api/v1/web/passkey/enroll/begin|finish), not the api
// subrouter, so this middleware does not apply to it — by construction.
//
// mTLS admin and API-key principals are not cookie-authenticated (cookieAuthContextKey
// is false), so they pass through regardless of AuthenticatorCount. AuthenticatorCount==-1
// (account-load failure) is also blocked: fail-closed is safer than fail-open when the
// session's enrollable state cannot be determined.
//
// This middleware MUST run BEFORE requirePermission (added earlier in the chain) so
// that confinement is enforced even when the principal holds the required permission.
func (s *Server) enrollmentConfinementMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookieAuth, _ := r.Context().Value(cookieAuthContextKey).(bool)
		if cookieAuth {
			principal, _ := r.Context().Value(principalContextKey).(*Principal)
			if principal != nil && principal.AuthenticatorCount <= 0 {
				// Zero or unknown authenticator count on a cookie-auth session.
				s.writeErrorResponse(w, http.StatusForbidden,
					"Account has no passkey enrolled — redeem your enrollment link first",
					"ENROLLMENT_REQUIRED")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requirePermission creates middleware that enforces specific permission requirements.
// Implicit-admin principals (ImplicitAdmin: true) are authorized for every permission,
// a RootAgent principal for rootAgentPermissions only; all other principals are held to
// their Permissions slice verbatim, except that a passkey account principal holds the
// passkeyCeremonyPermissions.
//
// The returned handler runs these stages in order, each of which writes its own
// rejection and reports whether to continue: the permission, the assurance floor, the
// user-presence token, the ADR-025 root<->MSP boundary and tenant isolation. The order is
// part of the contract: a caller is told about the first gate it fails.
func (s *Server) requirePermission(resourceType, action string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return permissionGate(func(w http.ResponseWriter, r *http.Request) {
			// Fail closed when the authorization service was not wired.
			if s.rbacService == nil {
				s.serveWithoutAuthorizationService(w)
				return
			}

			pr, ok := s.newPermissionRequest(w, r, resourceType, action)
			if !ok {
				return
			}

			if s.checkPermissionHeld(w, r, pr) &&
				s.resolveAssuranceRequirementFor(w, r, pr) &&
				s.checkAssuranceFloor(w, r, pr) &&
				s.checkUserPresence(w, r, pr) &&
				s.checkTenantCrossingBoundary(w, r, pr) &&
				s.checkTenantIsolation(w, r, pr) {
				s.grantPermission(w, r, pr, next)
			}
		})
	}
}

// permissionGate is the handler type requirePermission returns. It behaves exactly as
// an http.HandlerFunc; the distinct type lets relayRouteGuard recognise a route whose
// registered handler is a permission gate (mux.Route.GetHandler).
type permissionGate func(http.ResponseWriter, *http.Request)

// ServeHTTP calls g(w, r).
func (g permissionGate) ServeHTTP(w http.ResponseWriter, r *http.Request) { g(w, r) }

// permissionRequest is the per-request state the requirePermission stages share.
type permissionRequest struct {
	resourceType string
	action       string
	principal    *Principal
	userID       string
	tenantID     string
	resource     string
	permissionID string

	// Set by resolveAssuranceRequirementFor.
	assuranceReq   Requirement
	assuranceFound bool
	// machineAllowed: AllowMachine (code-only opt-in, never set by assurance-policy
	// overrides) lets an API-key principal that holds the permission skip both the Min
	// floor and the presence check. Human principals are unaffected. RBAC and tenant
	// scoping still apply.
	machineAllowed bool
	// relayListed: a script relay principal whose permission list names the
	// permission skips the Min floor and the presence check (Epic #6900). The list
	// is its run's content permission list: the account that added an item held it
	// and gave a presence tap for that edit, and a later editor may keep the item
	// without holding it. RBAC (the list itself), the exact-tenant lock and tenant
	// scoping still apply; anything not listed is 403.
	relayListed bool
}

// floorsLifted reports whether the Min floor and the presence check do not apply
// to pr: an AllowMachine permission for an API-key principal, or a permission on a
// relay principal's list.
func (pr *permissionRequest) floorsLifted() bool {
	return pr.machineAllowed || pr.relayListed
}

// relayListsPermission reports whether p is a script relay principal whose own
// permission list names permissionID exactly.
func relayListsPermission(p *Principal, permissionID string) bool {
	if p == nil || p.Channel != AuthChannelRelay || p.ImplicitAdmin || p.RootAgent {
		return false
	}
	for _, listed := range p.Permissions {
		if listed == permissionID {
			return true
		}
	}
	return false
}

// serveWithoutAuthorizationService refuses a request with 503 when the authorization
// service was not wired. Every principal is refused, a relay principal included:
// without the service there is no assurance, presence or tenant isolation check.
func (s *Server) serveWithoutAuthorizationService(w http.ResponseWriter) {
	s.logger.Error("RBAC service not available; denying request")
	s.writeErrorResponse(w, http.StatusServiceUnavailable,
		"Authorization service unavailable", "AUTHORIZATION_UNAVAILABLE")
}

// newPermissionRequest reads the authenticated principal (set by authenticationMiddleware)
// and builds the request state; it writes 401 and reports false when there is none.
func (s *Server) newPermissionRequest(w http.ResponseWriter, r *http.Request, resourceType, action string) (*permissionRequest, bool) {
	principal, ok := r.Context().Value(principalContextKey).(*Principal)
	if !ok {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return nil, false
	}

	userID, _ := r.Context().Value(ctxkeys.UserIDKey).(string)
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)

	return &permissionRequest{
		resourceType: resourceType,
		action:       action,
		principal:    principal,
		userID:       userID,
		tenantID:     tenantID,
		// Resource identifier from URL path variables.
		resource:     s.buildResourceIdentifier(r, resourceType),
		permissionID: s.buildPermissionID(resourceType, action),
	}, true
}

// denyAuthorization builds a DENY decision for pr with reason and audits it.
func (s *Server) denyAuthorization(r *http.Request, pr *permissionRequest, reason string) *AuthorizationDecision {
	decision := &AuthorizationDecision{
		Granted:      false,
		PermissionID: pr.permissionID,
		Resource:     pr.resource,
		Action:       pr.action,
		Decision:     "DENY",
		Reason:       reason,
		CheckedAt:    time.Now(),
		SubjectID:    pr.userID,
		TenantID:     pr.tenantID,
	}
	s.auditAuthorizationDecision(r, decision)
	return decision
}

// checkPermissionHeld writes 403 unless the principal holds the permission.
func (s *Server) checkPermissionHeld(w http.ResponseWriter, r *http.Request, pr *permissionRequest) bool {
	if s.hasPermission(pr.principal, pr.permissionID) {
		return true
	}
	decision := s.denyAuthorization(r, pr, "Principal lacks required permission: "+pr.permissionID)
	if pr.principal != nil && pr.principal.RootAgent {
		s.auditRootAgentRefusal(r, pr.principal, reasonRootAgentPermissionNotAllowed, pr.permissionID)
	}
	if isUnboundAdminCertPrincipal(pr.principal) {
		s.writeUnboundAdminCertError(w)
		return false
	}
	s.writeAuthorizationError(w, "Insufficient permissions", "INSUFFICIENT_PERMISSIONS", decision)
	return false
}

// resolveAssuranceRequirementFor looks up the assurance requirement for the permission
// (ADR-021 Decision 2) once the principal is known to hold it. resolveAssuranceRequirement
// composes the global floor with any per-tenant overrides declared by ancestors of
// tenantID (root→leaf), taking the max of all Min values and OR-ing RequireUserPresence
// (ADR-021, Issue #2839). It writes 503 and reports false when the overrides cannot be read.
func (s *Server) resolveAssuranceRequirementFor(w http.ResponseWriter, r *http.Request, pr *permissionRequest) bool {
	if err := s.loadAssuranceRequirement(r.Context(), pr); err != nil {
		s.logger.Error("Failed to resolve assurance requirement",
			"permission_id", logging.SanitizeLogValue(pr.permissionID),
			"tenant_id", logging.SanitizeLogValue(pr.tenantID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Authorization data is temporarily unavailable", "SERVICE_UNAVAILABLE")
		return false
	}
	return true
}

// loadAssuranceRequirement sets pr's assurance requirement, and whether a machine
// principal is allowed past it, from resolveAssuranceRequirement. It writes nothing.
func (s *Server) loadAssuranceRequirement(ctx context.Context, pr *permissionRequest) error {
	req, found, err := s.resolveAssuranceRequirement(ctx, pr.tenantID, pr.permissionID)
	if err != nil {
		return err
	}
	pr.assuranceReq = req
	pr.assuranceFound = found
	pr.machineAllowed = found && req.AllowMachine && pr.principal.Assurance == session.AssuranceMachine
	pr.relayListed = relayListsPermission(pr.principal, pr.permissionID)
	return nil
}

// assuranceFloorMet reports whether pr's principal passes checkAssuranceFloor without a
// challenge, once loadAssuranceRequirement has run.
func assuranceFloorMet(pr *permissionRequest) bool {
	return !pr.assuranceFound || pr.floorsLifted() || pr.principal.Assurance >= pr.assuranceReq.Min
}

// checkAssuranceFloor (ADR-021 Decision 2) verifies the principal's assurance level meets
// the minimum for the route. This replaces requireTier(TierMTLSOnly) entirely. An API-key
// principal below the floor gets a plain 403 because it can never step up; every other
// caller gets a step-up challenge (ADR-021 Decision 6).
func (s *Server) checkAssuranceFloor(w http.ResponseWriter, r *http.Request, pr *permissionRequest) bool {
	req := pr.assuranceReq
	if assuranceFloorMet(pr) {
		return true
	}
	decision := s.denyAuthorization(r, pr,
		fmt.Sprintf("Insufficient assurance: %s < %s required for %s", pr.principal.Assurance, req.Min, pr.permissionID))

	if pr.principal.Assurance == session.AssuranceMachine {
		// API-key principals can never step up; send a plain 403.
		s.writeAuthorizationError(w, "Insufficient permissions", "INSUFFICIENT_PERMISSIONS", decision)
		return false
	}
	// All other callers (AssuranceBasic+) receive a step-up challenge (ADR-021 Decision 6).
	levelName := req.Min.String()
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`CFGMS-StepUp realm="cfgms", required="%s"`, levelName))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	s.encodeJSONBody(w, struct {
		Error             string `json:"error"`
		RequiredAssurance string `json:"required_assurance"`
	}{
		Error:             "step_up_required",
		RequiredAssurance: levelName,
	}, "step_up_required")
	return false
}

// writePresenceChallenge writes the 401 step-up challenge that names the gated
// permission (Issue #4287) so a CLI-side step-up handler can lodge a CLI presence-relay
// request bound to it. body is the JSON payload, encoded under errorCode.
func (s *Server) writePresenceChallenge(w http.ResponseWriter, levelName, permissionID, errorCode string, body interface{}) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`CFGMS-StepUp realm="cfgms", required="%s", presence="required", permission="%s"`, levelName, permissionID))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	s.encodeJSONBody(w, body, errorCode)
}

// writePresenceRejection is writePresenceChallenge for a presence token that was
// presented and refused, answering with errorCode.
func (s *Server) writePresenceRejection(w http.ResponseWriter, levelName, permissionID, errorCode string) {
	s.writePresenceChallenge(w, levelName, permissionID, errorCode, struct {
		Error            string `json:"error"`
		PresenceRequired bool   `json:"presence_required"`
	}{
		Error:            errorCode,
		PresenceRequired: true,
	})
}

// checkUserPresence (ADR-021 Decision 4) requires a fresh per-action WebAuthn assertion
// for catastrophic permissions (RequireUserPresence: true in permissionAssurance).
// This runs only after the assurance check has confirmed the principal holds at least
// req.Min assurance, so AssuranceMachine principals are already rejected there (they never
// reach this gate). The presence token was minted by POST /api/v1/webauthn/presence/finish
// and is passed in X-Presence-Token. It is single-use (taken atomically) and short-lived
// (presenceTokenTTL). Continuity / LastProvenAt alone is insufficient — a hijacked-but-
// continuous session cannot fake a present human (ADR-021 Decision 4 threat model).
func (s *Server) checkUserPresence(w http.ResponseWriter, r *http.Request, pr *permissionRequest) bool {
	req := pr.assuranceReq
	if !pr.assuranceFound || pr.floorsLifted() || !req.RequireUserPresence || presenceExemptForRequest(r, req) ||
		signedRunExemptForRequest(r, pr.principal, req) {
		return true
	}
	levelName := req.Min.String()

	presenceToken := r.Header.Get(presenceTokenHeader)
	if presenceToken == "" {
		// No presence token: step-up challenge including presence="required" (ADR-021 Decision 6).
		s.writePresenceChallenge(w, levelName, pr.permissionID, "step_up_required", struct {
			Error             string `json:"error"`
			RequiredAssurance string `json:"required_assurance"`
			PresenceRequired  bool   `json:"presence_required"`
		}{
			Error:             "step_up_required",
			RequiredAssurance: levelName,
			PresenceRequired:  true,
		})
		return false
	}

	record, ok := s.takeLivePresenceToken(w, r, pr, levelName, presenceToken)
	if !ok || !s.checkPresencePrincipal(w, pr, levelName, record) || !s.checkPresenceAction(w, r, pr, levelName, record) {
		return false
	}

	s.logger.Debug("Presence token accepted",
		"principal_id", logging.SanitizeLogValue(pr.principal.ID),
		"permission_id", logging.SanitizeLogValue(pr.permissionID),
	)
	return true
}

// takeLivePresenceToken validates and atomically consumes the token (single-use), so a
// token that is then refused for any reason cannot be retried. It writes the rejection and
// reports false when the store is unavailable or the token is unknown or expired.
func (s *Server) takeLivePresenceToken(w http.ResponseWriter, r *http.Request, pr *permissionRequest, levelName, presenceToken string) (*presenceTokenRecord, bool) {
	tokenHash := hashPresenceToken(presenceToken)
	record, tokenOutcome := s.takePresenceToken(r.Context(), tokenHash)
	if tokenOutcome == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return nil, false
	}
	if tokenOutcome != ceremonyOK {
		// Token not found (already used, never issued, or tampered).
		s.writePresenceRejection(w, levelName, pr.permissionID, "presence_token_invalid")
		return nil, false
	}
	if time.Now().After(record.expires) {
		// Expired token (already removed from the store above).
		s.writePresenceRejection(w, levelName, pr.permissionID, "presence_token_expired")
		return nil, false
	}
	return record, true
}

// checkPresencePrincipal binds the presence proof to the acting principal (ADR-021
// Decision 4): the token is only valid for the principal that ran the WebAuthn ceremony.
// A proof performed by principal A must never satisfy the gate for principal B's
// catastrophic action. The token was already consumed, so a mismatch cannot be retried
// with the same token.
func (s *Server) checkPresencePrincipal(w http.ResponseWriter, pr *permissionRequest, levelName string, record *presenceTokenRecord) bool {
	if record.principalID == pr.principal.ID {
		return true
	}
	s.logger.Warn("Presence token principal mismatch",
		"token_principal_id", logging.SanitizeLogValue(record.principalID),
		"request_principal_id", logging.SanitizeLogValue(pr.principal.ID),
		"permission_id", logging.SanitizeLogValue(pr.permissionID),
	)
	s.writePresenceRejection(w, levelName, pr.permissionID, "presence_token_principal_mismatch")
	return false
}

// checkPresenceAction enforces the action binding (Issues #4287, #5142, ADR-021
// Amendment 7): every presence token carries the exact method/path/body-hash/permission
// of the one request its gesture authorized, whether minted through the CLI presence
// relay or the browser step-up flow. A token with an empty binding is refused for every
// RequireUserPresence permission.
func (s *Server) checkPresenceAction(w http.ResponseWriter, r *http.Request, pr *permissionRequest, levelName string, record *presenceTokenRecord) bool {
	bodyHash, hashErr := hashRequestBodyForPresenceBinding(r)
	if hashErr != nil {
		s.logger.Error("Failed to read request body for presence binding check",
			"error", logging.SanitizeLogValue(hashErr.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError,
			"Failed to verify presence token", "PRESENCE_TOKEN_BINDING_ERROR")
		return false
	}
	if record.boundPermissionID != "" && record.boundMethod == r.Method &&
		record.boundPath == canonicalRequestTarget(r.URL.EscapedPath(), r.URL.RawQuery) && record.boundBodyHash == bodyHash &&
		record.boundPermissionID == pr.permissionID {
		return true
	}
	s.logger.Warn("Presence token action-binding mismatch",
		"token_permission_id", logging.SanitizeLogValue(record.boundPermissionID),
		"permission_id", logging.SanitizeLogValue(pr.permissionID),
	)
	s.writePresenceRejection(w, levelName, pr.permissionID, "presence_token_action_mismatch")
	return false
}

// checkTenantCrossingBoundary applies the ADR-025 Decision 1 root<->MSP boundary for
// principals subject to it.
//
// This must sit outside the tenant-isolation check: a boundary-subject principal presents
// GlobalScope == true (its TenantID is the root tenant, Issue #4665), and that check runs
// only for !GlobalScope principals, so it is structurally unreachable for it. Enforcing the
// boundary only inside the handlers that happen to call authorizeTenantAccess left every
// other tenant-targeting route open — tenant:manage's suspend and config-source/test, and
// the per-tenant refresh-policy and assurance-policy endpoints — letting a root-scoped
// SaaS-operator suspend an MSP tenant or drive a config-source test against that tenant's
// git credential with no active grant and no break-glass record. Checking here covers every
// current and future tenant-targeting route by construction rather than by
// handler-by-handler discipline.
//
// subjectToTenantCrossingBoundary (not principal.RootScoped directly, Issue #4337):
// RootScoped alone would let a bound root-scope account's session silently skip this entire
// check — and the GlobalScope-gated tenant-isolation check — the moment its current
// assurance drops below phishing-resistant, since RootScoped's session-path derivation is
// re-evaluated against that assurance on every request while the account's actual scope has
// not changed.
func (s *Server) checkTenantCrossingBoundary(w http.ResponseWriter, r *http.Request, pr *permissionRequest) bool {
	if !subjectToTenantCrossingBoundary(pr.principal) || tenantCrossingRemedyPermissions[pr.permissionID] {
		return true
	}
	targetTenant := s.extractBoundaryTenantFromRequest(r, pr.resourceType)
	if targetTenant == "" {
		return true
	}
	switch s.authorizeTenantAccess(r.Context(), pr.principal, targetTenant) {
	case tenantAuthAllowed:
		// Root itself, or a tenant covered by an active crossing.
		return true
	case tenantAuthNeedsCrossing:
		s.denyAuthorization(r, pr, "Root-scoped principal has no active tenant crossing for target tenant")
		// The tenant is real and inside root's own subtree, so a challenge
		// discloses nothing this caller cannot already learn, and it is the
		// only way a legitimate break-glass invocation learns its remedy
		// (ADR-025 Decision 3).
		s.writeTenantCrossingChallenge(w, targetTenant)
	default:
		isoDecision := s.denyAuthorization(r, pr, "Target tenant is outside the root-scoped principal's boundary")
		// Same existence-oracle stance as handleGetTenant/handleUpdateTenant:
		// a tenant outside root's subtree must not be distinguishable from one
		// that does not exist.
		if pr.resourceType == "tenant" {
			s.writeErrorResponse(w, http.StatusNotFound, "tenant not found", "TENANT_NOT_FOUND")
			return false
		}
		s.writeAuthorizationError(w, "Cross-tenant access denied", "CROSS_TENANT_ACCESS_DENIED", isoDecision)
	}
	return false
}

// checkTenantIsolation enforces tenant isolation for tenant-scoped (non-global) principals.
func (s *Server) checkTenantIsolation(w http.ResponseWriter, r *http.Request, pr *permissionRequest) bool {
	principal := pr.principal
	s.mu.RLock()
	engine := s.isolationEngine
	s.mu.RUnlock()
	if principal.GlobalScope || principal.TenantID == "" {
		return true
	}
	targetTenant := s.extractTargetTenantFromRequest(r, pr.resourceType)
	if !s.targetTenantInScope(r.Context(), pr, targetTenant) {
		isoDecision := s.denyAuthorization(r, pr, "Target tenant is outside principal tenant subtree")
		// tenant:read, tenant:update and tenant:manage (suspend, config-source/test)
		// all resolve a single tenant by ID and must return an identical 404 for
		// "doesn't exist" and "exists but out of my subtree" (ADR-025 existence-oracle
		// prevention, Issue #3125; extended to tenant:manage by Issue #3181 and to
		// tenant:billing-read by ADR-025 Amendment 6) — a 403
		// here would let a caller distinguish the two cases via status code alone,
		// before ever reaching the handler's own isCallerAuthorizedForTenant check.
		if pr.resourceType == "tenant" && (pr.action == "read" || pr.action == "update" || pr.action == "manage" || pr.action == "billing-read") {
			s.writeErrorResponse(w, http.StatusNotFound, "tenant not found", "TENANT_NOT_FOUND")
			return false
		}
		s.writeAuthorizationError(w, "Cross-tenant access denied", "CROSS_TENANT_ACCESS_DENIED", isoDecision)
		return false
	}
	return s.checkIsolationEngine(w, r, pr, engine, targetTenant)
}

// targetTenantInScope reports whether targetTenant is inside the tenant-scoped principal's
// reach. Real tenant IDs are flat, ParentID-linked tokens, never hierarchical paths, so
// subtree containment resolves through the tenant manager's ancestry. The tenant resource
// type additionally honours the ADR-025 crossing boundary via isCallerAuthorizedForTenant.
func (s *Server) targetTenantInScope(ctx context.Context, pr *permissionRequest, targetTenant string) bool {
	switch {
	case targetTenant == "" || targetTenant == pr.principal.TenantID:
		return true
	case pr.resourceType == "tenant":
		return s.isCallerAuthorizedForTenant(ctx, pr.principal, targetTenant)
	default:
		return s.tenantSubtreeContains(ctx, pr.principal.TenantID, targetTenant)
	}
}

// checkIsolationEngine asks the tenant isolation engine, when one is wired, to validate a
// tenant-scoped principal's access to another tenant.
func (s *Server) checkIsolationEngine(w http.ResponseWriter, r *http.Request, pr *permissionRequest, engine *tenantsecurity.TenantIsolationEngine, targetTenant string) bool {
	if engine == nil || targetTenant == "" || targetTenant == pr.principal.TenantID {
		return true
	}
	isoResp, isoErr := engine.ValidateTenantAccess(r.Context(), &tenantsecurity.TenantAccessRequest{
		SubjectID:       pr.principal.ID,
		SubjectTenantID: pr.principal.TenantID,
		TargetTenantID:  targetTenant,
		ResourceID:      pr.resource,
		AccessLevel:     tenantsecurity.CrossTenantLevelRead,
	})
	if isoErr == nil && isoResp != nil && isoResp.Granted {
		return true
	}
	isoDecision := s.denyAuthorization(r, pr, "Cross-tenant access denied by isolation engine")
	s.writeAuthorizationError(w, "Cross-tenant access denied", "CROSS_TENANT_ACCESS_DENIED", isoDecision)
	return false
}

// grantPermission records the ALLOW decision on the request context, audits it and hands
// the request to next: the principal holds the permission and passed every gate.
func (s *Server) grantPermission(w http.ResponseWriter, r *http.Request, pr *permissionRequest, next http.Handler) {
	principal := pr.principal
	reason := "API key has required permission: " + pr.permissionID
	if principal.Assurance >= session.AssuranceBasic {
		reason = "principal assurance sufficient for full access"
	}
	decision := &AuthorizationDecision{
		Granted:      true,
		PermissionID: pr.permissionID,
		Resource:     pr.resource,
		Action:       pr.action,
		Decision:     "ALLOW",
		Reason:       reason,
		CheckedAt:    time.Now(),
		SubjectID:    pr.userID,
		TenantID:     pr.tenantID,
	}

	// Add decision to context
	ctx := context.WithValue(r.Context(), authDecisionContextKey, decision)

	s.logger.Debug("Access granted",
		"subject_id", logging.SanitizeLogValue(pr.userID),
		"assurance_sufficient", principal.Assurance >= session.AssuranceBasic,
		"permission_id", logging.SanitizeLogValue(pr.permissionID),
		"resource", logging.SanitizeLogValue(pr.resource),
	)

	// Audit the authorization decision
	s.auditAuthorizationDecision(r, decision)

	next.ServeHTTP(w, r.WithContext(ctx))
}

// buildResourceIdentifier constructs a resource identifier from the request
func (s *Server) buildResourceIdentifier(r *http.Request, resourceType string) string {
	vars := mux.Vars(r)

	switch resourceType {
	case "steward":
		if stewardID := vars["id"]; stewardID != "" {
			return "steward:" + stewardID
		}
		return "steward:*"
	case "certificate":
		if serial := vars["serial"]; serial != "" {
			return "certificate:" + serial
		}
		return "certificate:*"
	case "rbac":
		if id := vars["id"]; id != "" {
			return "rbac:" + id
		}
		return "rbac:*"
	case "api-key":
		if id := vars["id"]; id != "" {
			return "api-key:" + id
		}
		return "api-key:*"
	case "monitoring":
		return "monitoring:*"
	default:
		return resourceType + ":*"
	}
}

// buildPermissionID constructs a permission ID from resource type and action
func (s *Server) buildPermissionID(resourceType, action string) string {
	return resourceType + ":" + action
}

// generateRequestID generates a unique request ID for tracing
func (s *Server) generateRequestID() string {
	return uuid.New().String()
}

// writeAuthorizationError writes a 403 carrying only the code, message and missing permission_id
func (s *Server) writeAuthorizationError(w http.ResponseWriter, message, code string, decision *AuthorizationDecision) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)

	errorResponse := ErrorResponse{
		Error: &APIError{
			Code:    code,
			Message: message,
			// Only the missing permission is disclosed; the full decision (subject,
			// tenant, reason, timing) is recorded by auditAuthorizationDecision.
			Details: map[string]interface{}{
				"permission_id": decision.PermissionID,
			},
		},
		Timestamp: time.Now().UTC(),
	}

	s.encodeJSONBody(w, errorResponse, "authorization_error")
}

// auditAuthorizationDecision logs authorization decisions for security auditing (H3).
func (s *Server) auditAuthorizationDecision(r *http.Request, decision *AuthorizationDecision) {
	auditFields := map[string]interface{}{
		"event_type":     "api_authorization",
		"timestamp":      decision.CheckedAt.UTC().Format(time.RFC3339Nano),
		"subject_id":     logging.SanitizeLogValue(decision.SubjectID),
		"tenant_id":      logging.SanitizeLogValue(decision.TenantID),
		"permission_id":  logging.SanitizeLogValue(decision.PermissionID),
		"resource":       logging.SanitizeLogValue(decision.Resource),
		"action":         logging.SanitizeLogValue(decision.Action),
		"decision":       logging.SanitizeLogValue(decision.Decision),
		"granted":        decision.Granted,
		"reason":         logging.SanitizeLogValue(decision.Reason),
		"duration_ms":    decision.DurationMs,
		"request_path":   logging.SanitizeLogValue(redactCredentialPath(r.URL.Path)),
		"request_method": logging.SanitizeLogValue(r.Method),
		"remote_addr":    logging.SanitizeLogValue(r.RemoteAddr),
		"user_agent":     logging.SanitizeLogValue(r.Header.Get("User-Agent")),
		"request_id":     logging.SanitizeLogValue(s.getRequestID(r)),
		"severity":       s.getAuditSeverity(decision),
	}

	// H3: Include auth method and cert details in audit log. CertSerial is only
	// populated for mTLS principals (Assurance == AssuranceStrong), making it a
	// more precise discriminator than the general assurance level here.
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if principal != nil && principal.CertSerial != "" {
		auditFields["auth_method"] = "cert"
		auditFields["cert_serial"] = logging.SanitizeLogValue(principal.CertSerial)
		auditFields["cert_fingerprint"] = logging.SanitizeLogValue(principal.CertFingerprint)
		auditFields["cert_not_after"] = principal.CertNotAfter.UTC().Format(time.RFC3339)
	} else {
		auditFields["auth_method"] = "api_key"
	}
	// Issue #4337: the ADR-025 crossing boundary now binds on the account's durable
	// GlobalScope rather than the assurance-gated RootScoped marker, so a crossing made
	// from a lower-assurance session no longer shows up as a difference in *whether* the
	// boundary engaged. Recording the assurance level here is what keeps that fact visible
	// after the fact instead of losing it.
	if principal != nil {
		auditFields["assurance"] = principal.Assurance.String()
	}

	if decision.ConditionalVars != nil {
		auditFields["conditional_vars"] = logging.SanitizeFieldsRecursive(decision.ConditionalVars)
	}

	if decision.Granted {
		s.logger.Info("Authorization audit", flattenFieldsToKV(auditFields)...)
	} else {
		s.logger.Warn("Authorization audit - access denied", flattenFieldsToKV(auditFields)...)
	}
}

// flattenFieldsToKV converts a map to a sorted flat key/value slice for variadic logger calls.
// Keys are sorted alphabetically to make log output deterministic.
func flattenFieldsToKV(fields map[string]interface{}) []interface{} {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]interface{}, 0, 2*len(fields))
	for _, k := range keys {
		out = append(out, k, fields[k])
	}
	return out
}

// getRequestID extracts or generates a request ID for audit correlation
func (s *Server) getRequestID(r *http.Request) string {
	// Check if request ID was set by upstream proxy/load balancer
	if reqID := r.Header.Get("X-Request-ID"); reqID != "" {
		return reqID
	}
	if reqID := r.Header.Get("X-Correlation-ID"); reqID != "" {
		return reqID
	}

	// Generate one if not present
	return s.generateRequestID()
}

// getAuditSeverity determines audit severity based on authorization decision
func (s *Server) getAuditSeverity(decision *AuthorizationDecision) string {
	if !decision.Granted {
		// Failed authorization attempts are high severity
		if strings.Contains(decision.Reason, "Cross-tenant") {
			return "CRITICAL" // Cross-tenant violations are critical
		}
		return "HIGH" // Regular permission denials are high
	}

	// Successful authorizations for sensitive resources
	if strings.Contains(decision.PermissionID, "delete") ||
		strings.Contains(decision.PermissionID, "admin") ||
		strings.Contains(decision.Resource, "rbac") {
		return "MEDIUM" // Sensitive operations get medium severity
	}

	return "LOW" // Regular authorized operations
}

// hasPermission checks whether principal has permissionID.
//
// The three platform-administrator principal types — mTLS admin certs bound to a
// root-scope account, CLI Bearer sessions (no bound account or root-scope account), and
// root-scope web accounts — carry ImplicitAdmin: true (ADR-025 Amendment 3). A
// root-scope account that carries the AllowSoftwareAuthenticator flag is the exception
// on every one of these paths: its principal, from a session or from a bound admin
// certificate, is RootAgent and holds rootAgentPermissions only (ADR-021 Amendment 11).
// All other principals — API keys, relay principals, tenant-scoped accounts, and a
// zero-valued Principal{} — have ImplicitAdmin: false and are held to their Permissions
// slice verbatim. The two passkey ceremony permissions (passkeyCeremonyPermissions) are
// the exception: a principal of a passkey account holds them, and no other principal
// does, whatever its Permissions slice lists (Epic #6576). Holding them confers nothing
// else: what the tap then authorizes is decided by the guarded route's own permission and
// tenant checks.
//
// This decides permission BREADTH only, never proof strength. requirePermission
// consults permissionAssurance immediately after this returns, so an implicit admin
// is still forced through a WebAuthn step-up for AssuranceStrong permissions and a
// fresh single-use presence token for RequireUserPresence ones. Widening breadth here
// cannot widen the assurance gate.
//
// A zero-valued Principal{} is denied every permission by construction: ImplicitAdmin
// is false and Permissions is nil (empty range). The prior Permissions==nil sentinel
// made a zero-valued principal unintentionally privileged; that hazard is removed.
//
// C1: "*" is treated as a literal permission name — it will not match any real permissionID.
func (s *Server) hasPermission(principal *Principal, permissionID string) bool {
	if principal == nil {
		return false
	}
	if principal.RootAgent {
		// Issue #6225: a flagged root agent holds only the named allowlist.
		return rootAgentPermitted(permissionID)
	}
	if principal.ImplicitAdmin {
		return true
	}
	if passkeyCeremonyPermissions[permissionID] {
		return s.passkeyAccountPrincipal(principal)
	}
	for _, p := range principal.Permissions {
		if p == permissionID {
			return true
		}
	}
	return false
}

// passkeyAccountPrincipal reports whether p is a principal of an account, resolved from
// the durable account record on a channel a person signs in on: a web session, a cfg
// session or a bound admin certificate. Such a principal holds the two passkey ceremony
// permissions; the ceremony handlers still need a passkey the software-authenticator
// policy permits on that account, and the guarded route still checks its own permission
// and tenant. API keys, automation grants, relay principals and any principal built
// without an account never hold them.
//
// hasPermission has already answered for root-scope accounts (implicit admin) and the
// root agent, so p here is a tenant-scoped account. One whose tenant is the root tenant
// itself, or is unknown, does not hold them: its tenant scope covers every MSP tenant
// with no ADR-025 crossing (tenantAccessForScope), so a tap there would open a reach into
// every tenant that root-scope accounts only have inside a crossing (Epic #6576).
func (s *Server) passkeyAccountPrincipal(p *Principal) bool {
	if !p.AccountBound || p.Assurance < session.AssuranceBasic || p.GlobalScope || p.TenantID == "" {
		return false
	}
	switch p.Channel {
	case AuthChannelWebCookie, AuthChannelCfgBearer, AuthChannelMTLS:
	default:
		return false
	}
	root := s.rootTenantID(context.Background())
	return root != "" && p.TenantID != root
}

// csrfMiddleware enforces session-bound double-submit CSRF for unsafe HTTP methods on
// cookie-authenticated requests (ADR-018 §3, security A5.3). Must run after
// authenticationMiddleware so the cookie-auth context key is set.
//
//   - Safe methods (GET, HEAD) are always exempt.
//   - Requests authenticated via Bearer token, API key, or mTLS are exempt (no cookie).
//   - Cookie-authenticated requests for POST/PUT/PATCH/DELETE must supply X-CSRF-Token
//     matching the per-session token, whose SHA-256 hash is stored on the durable
//     session record so every controller node accepts it (constant-time compare).
//
// This is the only middleware that enforces CSRF for the api subrouter. The
// login and logout endpoints on the base router enforce their own CSRF checks inline.
func (s *Server) csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Safe methods are always exempt.
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		// Bearer/API-key/mTLS requests are never CSRF-checked (security A5.2).
		if !isCookieAuthenticated(r) {
			next.ServeHTTP(w, r)
			return
		}
		// Retrieve the session ID set by authenticationMiddleware on cookie-auth success.
		sessID, _ := r.Context().Value(webSessionIDContextKey).(string)
		if !s.webCSRFTokenValid(r.Context(), sessID, r.Header.Get(headerCSRFToken)) {
			s.writeErrorResponse(w, http.StatusForbidden, "CSRF token mismatch", "CSRF_MISMATCH")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// webCSRFTokenValid reports whether csrfToken is the CSRF token bound to the live web
// session sessID. The session's durable record carries SHA-256(token) (Issue #6321), so
// the answer is the same on every controller node and across restarts. A missing or
// revoked session, a session with no bound hash, an empty token and a mismatch all
// return false. A session issued by a controller that predates the durable hash carries
// none and is refused on unsafe methods until the user logs in again.
func (s *Server) webCSRFTokenValid(ctx context.Context, sessID, csrfToken string) bool {
	if csrfToken == "" || sessID == "" || s.webSessionManager == nil {
		return false
	}
	sess, err := s.webSessionManager.GetByID(ctx, sessID)
	if err != nil || sess == nil || sess.CSRFTokenHash == "" {
		return false
	}
	sum := sha256.Sum256([]byte(csrfToken))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(sess.CSRFTokenHash)) == 1
}

// isCookieAuthenticated reports whether this request was authenticated via the
// __Host-cfgms_session HttpOnly cookie (set by authenticationMiddleware on cookie-auth success).
func isCookieAuthenticated(r *http.Request) bool {
	v, _ := r.Context().Value(cookieAuthContextKey).(bool)
	return v
}

// extractTargetTenantFromRequest returns the tenant being targeted by this request,
// used by the isolation engine to detect cross-tenant access. Resolution order:
//  1. targetTenantContextKey in context (set by tests or upstream middleware).
//  2. URL path variable "tenant_id".
//  3. URL path variable "id" when resourceType == "tenant".
//
// Returns "" when no explicit target tenant is present (caller treats as same-tenant).
func (s *Server) extractTargetTenantFromRequest(r *http.Request, resourceType string) string {
	if t, ok := r.Context().Value(targetTenantContextKey).(string); ok && t != "" {
		return t
	}
	vars := mux.Vars(r)
	if t := vars["tenant_id"]; t != "" {
		return t
	}
	if resourceType == "tenant" {
		if t := vars["id"]; t != "" {
			return t
		}
	}
	return ""
}

// extractBoundaryTenantFromRequest returns the tenant a request acts on for the ADR-025
// Decision 1 boundary check, extending extractTargetTenantFromRequest with the
// "tenant_path" path variable. The per-tenant refresh-policy and assurance-policy routes
// (routes_tenants.go) name their target tenant under that variable, so they resolve to ""
// through the isolation-engine extractor and were invisible to any middleware scope check.
//
// It is a separate function rather than a widening of extractTargetTenantFromRequest
// because the tenant-scoped block that consumes the latter answers a cross-tenant denial
// with 403 CROSS_TENANT_ACCESS_DENIED, whereas those two handlers already enforce the same
// boundary for tenant-scoped callers and answer with 404 to avoid disclosing that the
// tenant exists. Routing them through the 403 path would trade one isolation gap for an
// existence oracle.
func (s *Server) extractBoundaryTenantFromRequest(r *http.Request, resourceType string) string {
	if t := s.extractTargetTenantFromRequest(r, resourceType); t != "" {
		return t
	}
	if boundaryTenantIDResources[resourceType] {
		if t := mux.Vars(r)["id"]; t != "" {
			return t
		}
	}
	return mux.Vars(r)["tenant_path"]
}

// boundaryTenantIDResources are the permission resource types other than "tenant"
// whose routes name a tenant in the {id} path variable. The boundary check reads {id}
// for them so a root-scoped caller without a crossing is stopped before the handler
// (notification: /tenants/{id}/email-sender, Issue #6243). It is read for the
// boundary check only: the isolation engine keeps answering a tenant-scoped caller's
// cross-tenant request through the handler's 404.
var boundaryTenantIDResources = map[string]bool{"notification": true}

// resolveAssuranceRequirement composes the global permissionAssurance floor with any
// per-tenant overrides declared along the root→leaf path to tenantID (ADR-021, Issue #2839).
//
// Resolution rules:
//   - Min takes the maximum seen across [global floor, ancestor overrides, tenant override].
//   - RequireUserPresence is true if true anywhere in the chain (OR, never cleared).
//
// When assurancePolicyStore or tenantStore is nil, or tenantID is empty, the method
// returns the global floor unchanged — preserving today's exact behavior in unit tests
// that build a bare Server without these stores.
//
// A GetTenantPath or GetPolicy error is returned to the caller with no requirement: the
// global floor is only a lower bound, and a tenant may have raised a permission that is
// absent from the global map purely through a policy override, so falling back to it
// would silently drop that tenant's stricter policy. Callers must fail closed.
func (s *Server) resolveAssuranceRequirement(ctx context.Context, tenantID, permissionID string) (Requirement, bool, error) {
	floor, found := permissionAssurance[permissionID]
	// A tenant override never applies to a passkey ceremony: the tap and the step-up are
	// how every other requirement is met (an override on them could only lock the
	// subtree out of both), and handleSetAssurancePolicy refuses new ones, so one stored
	// before that refusal is ignored here (Epic #6576).
	if s.assurancePolicyStore == nil || s.tenantStore == nil || tenantID == "" || passkeyCeremonyPermissions[permissionID] {
		return floor, found, nil
	}

	path, err := s.tenantStore.GetTenantPath(ctx, tenantID)
	if err != nil {
		return Requirement{}, false, fmt.Errorf("get tenant path: %w", err)
	}

	result := floor
	for _, t := range path {
		policy, err := s.assurancePolicyStore.GetPolicy(ctx, t)
		if err != nil {
			return Requirement{}, false, fmt.Errorf("get assurance policy: %w", err)
		}
		result, found = applyAssuranceOverrides(result, found, policy.Overrides, permissionID)
	}
	return result, found, nil
}

// applyAssuranceOverrides raises result by every override in overrides that applies to
// permissionID, and reports found as true when one did. An override only ever raises:
// the higher Min wins, and an override that demands presence also withdraws the built-in
// exemptions. overrideAppliesTo matches the exact ID and any pre-rename ID for the same
// operation, so a stored override survives a permission-ID rename instead of silently
// dropping the admin's raised bar (Issue #3574).
func applyAssuranceOverrides(result Requirement, found bool, overrides []business.AssurancePolicyOverride, permissionID string) (Requirement, bool) {
	for _, ov := range overrides {
		if !overrideAppliesTo(ov.PermissionID, permissionID) {
			continue
		}
		found = true
		if ov.MinOverride != nil {
			if ovMin := session.AssuranceLevel(*ov.MinOverride); ovMin > result.Min {
				result.Min = ovMin
			}
		}
		if ov.RequireUserPresence {
			result.RequireUserPresence = true
			result.PresenceExemptRoutes = nil
			result.SignedRunRoutes = nil
		}
	}
	return result, found
}

// authSessionRef identifies the session that authenticated a request and the manager
// that owns it. Principals authenticated without a session (mTLS, API key) carry none.
type authSessionRef struct {
	manager session.Manager
	id      string
}

// stillLive reports whether the session behind ref is still live according to
// the shared store (manager.GetByID consults it even on an in-memory cache hit).
func (ref authSessionRef) stillLive(ctx context.Context) bool {
	_, err := ref.manager.GetByID(ctx, ref.id)
	return err == nil
}

// authRecheck reports whether the credential that authenticated a request is still
// valid. It is called repeatedly, from one goroutine, by long-lived handlers.
type authRecheck func(ctx context.Context) bool

// requestAuthRecheck returns the re-check for whichever credential authenticated r
// (session, API key or admin mTLS certificate), or nil when none was recorded.
func requestAuthRecheck(r *http.Request) authRecheck {
	if ref, ok := r.Context().Value(authSessionContextKey).(authSessionRef); ok {
		return ref.stillLive
	}
	if rc, ok := r.Context().Value(authRecheckContextKey).(authRecheck); ok {
		return rc
	}
	return nil
}

// adminCertRecheck re-validates an admin mTLS credential: the certificate must be
// unexpired and unrevoked and its bound account, if any, enabled. Every uncertain
// outcome (a revocation or account store error) fails closed.
func (s *Server) adminCertRecheck(peerCert *x509.Certificate) authRecheck {
	serial := peerCert.SerialNumber.String()
	notAfter := peerCert.NotAfter
	return func(ctx context.Context) bool {
		if time.Now().After(notAfter) {
			return false
		}
		if s.certManager != nil {
			if revoked, err := s.certManager.IsRevoked(serial); err != nil || revoked {
				return false
			}
		}
		acct, err := s.getAccountByCertSerial(ctx, serial)
		if err != nil {
			return false
		}
		return acct == nil || !acct.Disabled
	}
}

// signedRunExemptForRequest reports whether the presence check of req is replaced,
// for this request, by the person's run signature its handler requires: the matched
// route is listed in req.SignedRunRoutes and principal must sign the run of the
// workflow the route's {id} names (personMustSignRun, the predicate the handler
// applies). It fails closed as presenceExemptForRequest does.
func signedRunExemptForRequest(r *http.Request, principal *Principal, req Requirement) bool {
	if len(req.SignedRunRoutes) == 0 || !matchedRouteListed(r, req.SignedRunRoutes) {
		return false
	}
	return personMustSignRun(principal, mux.Vars(r)["id"])
}

// presenceExemptForRequest reports whether the matched route is listed in
// req.PresenceExemptRoutes. It fails closed: with no current route (a wrapper
// called without a router) or an unreadable template, nothing is exempt.
func presenceExemptForRequest(r *http.Request, req Requirement) bool {
	return len(req.PresenceExemptRoutes) > 0 && matchedRouteListed(r, req.PresenceExemptRoutes)
}

// matchedRouteListed reports whether "<METHOD> <path template>" of the request's
// matched route is in routes. With no current route or an unreadable template it
// is false.
func matchedRouteListed(r *http.Request, routes []string) bool {
	route := mux.CurrentRoute(r)
	if route == nil {
		return false
	}
	tmpl, err := route.GetPathTemplate()
	if err != nil || tmpl == "" {
		return false
	}
	return slices.Contains(routes, r.Method+" "+tmpl)
}

const (
	// changePauseWait is how long a request waits for the end of a pause before it is
	// refused. It leaves the larger part of the 15 seconds in which the HTTP servers
	// answer (WriteTimeout in Server.Start) for the request itself. The refusal has as
	// long again to reach the client.
	changePauseWait = 5 * time.Second

	// changeDrainLimit is how long PauseChanges waits for the changes in progress.
	changeDrainLimit = 10 * time.Second

	// changePauseRetryAfter is the Retry-After of a refused request.
	changePauseRetryAfter = 30 * time.Second
)

// PauseChanges stops the requests that can write to the controller's database: those that
// can change something (canChange), and the check of a session, which writes. It returns
// once the ones in progress are over. Until resume is called, a new one waits for a moment
// and is then refused with 503 and Retry-After, and nothing of it is carried out later.
// Other requests go on.
//
// When a change takes too long to wait for, or ctx ends, PauseChanges returns an error
// (changegate.ErrInProgress or that of ctx) and nothing is paused.
func (s *Server) PauseChanges(ctx context.Context) (resume func(), err error) {
	return s.changes.Pause(ctx, changeDrainLimit)
}

// changeGateMiddleware applies the pause of PauseChanges to the requests that can change
// something. authenticationMiddleware applies it to the check of a session.
func (s *Server) changeGateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !canChange(r) {
			next.ServeHTTP(w, r)
			return
		}
		if leave, ok := s.passChangeGate(w, r); ok {
			defer leave()
			next.ServeHTTP(w, r)
		}
	})
}

// passChangeGate passes the gate or answers the request with a refusal.
func (s *Server) passChangeGate(w http.ResponseWriter, r *http.Request) (leave func(), ok bool) {
	if leave = s.changes.Enter(r.Context(), changePauseWait); leave != nil {
		return leave, true
	}
	// The body may have taken most of the time in which the server answers. A writer without
	// a deadline, as in a test, needs none.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(changePauseWait))
	w.Header().Set("Retry-After", strconv.Itoa(int(changePauseRetryAfter.Seconds())))
	s.writeErrorResponse(w, http.StatusServiceUnavailable,
		"The controller is not accepting changes at the moment. This request was not carried out; send it again later",
		"CHANGES_PAUSED")
	return nil, false
}

// registrationStatusPath is the prefix of the one read that changes something without a
// session: the poll of an approved registration claims it (handleRegistrationStatus).
const registrationStatusPath = "/api/v1/registration/status/"

// canChange reports whether r can change something by itself, apart from its session.
func canChange(r *http.Request) bool {
	switch r.Method {
	case http.MethodOptions:
		return false
	case http.MethodGet, http.MethodHead:
		return strings.HasPrefix(r.URL.Path, registrationStatusPath)
	default:
		return true
	}
}

// presentsSession reports whether r carries a session credential, valid or not, that
// authenticate looks at: a cookie beside a header credential is not one.
func presentsSession(r *http.Request) bool {
	if _, _, present := sessionBearerToken(r); present {
		return true
	}
	if hasHeaderCredentials(r) {
		return false
	}
	_, err := r.Cookie(cookieWebSession)
	return err == nil
}
