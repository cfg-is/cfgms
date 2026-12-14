// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// webLoginUser is the account the test controller resolves a discoverable
// assertion's userHandle to.
type webLoginUser struct {
	id    []byte
	creds []webauthn.Credential
}

func (u *webLoginUser) WebAuthnID() []byte                         { return u.id }
func (u *webLoginUser) WebAuthnName() string                       { return "operator" }
func (u *webLoginUser) WebAuthnDisplayName() string                { return "Operator" }
func (u *webLoginUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// webLoginServer is a test controller that implements the passkey login, logout and
// session-or-CSRF rules of features/controller/api over TLS, and verifies the login
// assertion with the real go-webauthn discoverable-login verification.
type webLoginServer struct {
	srv  *httptest.Server
	url  string // https://localhost:<port>: go-webauthn requires a domain RP ID
	cert *x509.Certificate
	wa   *webauthn.WebAuthn
	user *webLoginUser

	mu         sync.Mutex
	ceremonies map[string]webauthn.SessionData
	live       map[string]string // session token -> csrf token
	revoked    map[string]bool
	issued     []string // every secret value this server handed out
	requests   int
	finishes   int
	logouts    int
	logoutCSRF []bool // whether each logout carried the session's CSRF token

	beginRPID     string // when set, the begin response names this rpId
	failLogout    bool   // logout answers 500 and revokes nothing
	commandStatus int    // status the command endpoint answers after auth (default 200)
	commandBody   string // body of a non-200 command answer
	finishMessage string // when set, finish answers 401 with this error text

	// Session cookie rotation, as renewSession does: every authenticated answer of a
	// renewing endpoint sets a new session cookie value; the prior value stays valid for
	// grace only, and a request with a prior value neither rotates nor extends.
	grace     time.Duration
	prior     map[string]priorCookie
	expiresAt time.Time      // expires_at of the login finish answer
	paths     map[string]int // requests per path
	// commandRefuseBody is the 401 body the command endpoint answers, even to a live
	// session, to the next commandRefuseLeft requests (negative: to every request). It
	// is checked before authentication, so a refused request does not rotate the cookie.
	commandRefuseBody string
	commandRefuseLeft int
	clearOn401        bool // a 401 of the command endpoint also clears the session cookie

	logoutInvalid bool                    // logout answers 401 SESSION_INVALID and revokes nothing
	logoutStepUp  bool                    // logout answers a CFGMS-StepUp 401 (code SESSION_REVOKED)
	logoutBody    string                  // when set, logout answers 401 with this raw body
	logoutCookies []string                // the session cookie value each logout request carried
	commandCookie []string                // the session cookie value each command request carried
	beforeLogout  func(s *webLoginServer) // runs once, under mu, before the next logout is handled
	beforeFinish  func(s *webLoginServer) // runs once, under mu, before the next login finish is handled
	// beforeCommand runs once, under mu, when the next command request (or guarded
	// presence request, see presenceController.session) arrives, before it is
	// authenticated: the client has already read the entry and sent its cookie. It must
	// not call anything that locks the server.
	beforeCommand func(s *webLoginServer)
	// holdCommand runs once, outside mu, right after beforeCommand: other requests are
	// served while it runs, and the held request is authenticated after it returns.
	holdCommand  func()
	unauthorized map[string]int // 401 answers written through writeUnauthorized, per path

	// Device binding (ADR-014 Amendment 1), as the controller applies it: login finish
	// requires a valid proof and binds the new session to its key; every request with a
	// session cookie requires a valid proof from that key, and is otherwise answered as a
	// request with an unknown cookie on that route.
	verifier *proofVerifier
	bound    map[string]string   // current session token -> key thumbprint
	proofs   map[string][]string // per path: the thumbprint of each request accepted with a valid proof
	// finishRefused counts login finishes answered 401 INVALID_DPOP_PROOF.
	finishRefused int
}

// configure changes the server's behaviour under its lock: every flag above is read by
// the handler under mu, so tests never set one directly.
func (s *webLoginServer) configure(fn func(s *webLoginServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

// priorCookie is a rotated-away session cookie value and the value it was rotated to.
type priorCookie struct {
	current string
	until   time.Time
}

const (
	webLoginCommandPath       = "/api/v1/things"
	webLoginStewardConfigPath = "/api/v1/stewards/steward-1/config"
	webLoginTokenListPath     = "/api/v1/registration/tokens"
	webLoginSigningCredPath   = "/api/v1/signing-credential/request"
)

func newWebLoginServer(t *testing.T) *webLoginServer {
	t.Helper()
	s := &webLoginServer{
		ceremonies:   map[string]webauthn.SessionData{},
		live:         map[string]string{},
		revoked:      map[string]bool{},
		prior:        map[string]priorCookie{},
		paths:        map[string]int{},
		unauthorized: map[string]int{},
		verifier:     newProofVerifier(),
		bound:        map[string]string{},
		proofs:       map[string][]string{},
		grace:        30 * time.Second,
		expiresAt:    time.Now().Add(12 * time.Hour).UTC().Truncate(time.Second),
		user:         &webLoginUser{id: []byte("user-handle-0123456789")},
	}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	tlsCert, leaf := newLocalhostTLSCert(t)
	s.cert = leaf
	s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	s.url = strings.Replace(s.srv.URL, "127.0.0.1", "localhost", 1)

	wa, err := webauthn.New(&webauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "CFGMS test",
		RPOrigins:     []string{s.url},
	})
	require.NoError(t, err)
	s.wa = wa
	return s
}

// newLocalhostTLSCert generates a self-signed certificate for localhost at test time.
func newLocalhostTLSCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

func (s *webLoginServer) caPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.cert.Raw}))
}

func (s *webLoginServer) secret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	v := base64.RawURLEncoding.EncodeToString(b)
	s.issued = append(s.issued, v)
	return v
}

func (s *webLoginServer) setCookie(w http.ResponseWriter, name, value string, httpOnly bool) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", Secure: true,
		HttpOnly: httpOnly, SameSite: http.SameSiteStrictMode,
	})
}

func (s *webLoginServer) reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (s *webLoginServer) fail(w http.ResponseWriter, status int, msg string) {
	s.reply(w, status, map[string]string{"error": msg})
}

// codeEnvelope is the controller's API error body {"error":{"code":C,"message":M}}.
func codeEnvelope(code, message string) string {
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"code": code, "message": message}})
	return string(b)
}

// refuseCommands makes the command endpoint answer 401 with body to the next n requests
// (n < 0: all of them); it returns the setter for configure.
func refuseCommands(body string, n int) func(s *webLoginServer) {
	return func(s *webLoginServer) { s.commandRefuseBody, s.commandRefuseLeft = body, n }
}

// writeUnauthorized answers 401 with a raw JSON body and counts it for r's path.
// Callers hold mu.
func (s *webLoginServer) writeUnauthorized(w http.ResponseWriter, r *http.Request, body string) {
	s.unauthorized[r.URL.Path]++
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, body)
}

// sessionUnauthorized answers the 401 of a command-style endpoint for a request without
// a valid session, with the controller's code (writeSessionValidationError,
// authenticateWebCookie, authenticateAPIKey): MISSING_API_KEY without a session cookie
// (no cookie source applies and the API-key source is the last one),
// SESSION_EXPIRED past the grace window, SESSION_REVOKED for an ended session and
// INVALID_SESSION_TOKEN for an unknown value. Callers hold mu.
func (s *webLoginServer) sessionUnauthorized(w http.ResponseWriter, r *http.Request) {
	code, message := "MISSING_API_KEY", "API key required"
	if c, err := r.Cookie(webSessionCookieName); err == nil {
		switch _, _, rc := s.resolve(c.Value); rc {
		case "SESSION_EXPIRED":
			code, message = rc, "Session has expired"
		case "SESSION_REVOKED":
			code, message = rc, "Session has been revoked"
		default:
			code, message = "INVALID_SESSION_TOKEN", "Invalid session token"
		}
	}
	s.writeUnauthorized(w, r, codeEnvelope(code, message))
}

// refusalChallenge is a response header of a refused command request, distinctive
// enough to prove a 401 reaches the caller unchanged; it is not a step-up challenge.
const refusalChallenge = `Bearer realm="cfgms"`

// csrfOfCookie returns the CSRF token of the live session a cookie value names (the
// current value or one within its grace window), "" for an ended or unknown session.
func (s *webLoginServer) csrfOfCookie(value string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, _, code := s.resolve(value)
	if code != "" {
		return ""
	}
	return s.live[current]
}

// cookieValue is the request's session cookie value, "" without one.
func cookieValue(r *http.Request) string {
	if c, err := r.Cookie(webSessionCookieName); err == nil {
		return c.Value
	}
	return ""
}

func (s *webLoginServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	s.paths[r.URL.Path]++
	s.verifier.writeDate(w)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == webCSRFPath:
		s.noteOptionalProof(r)
		s.setCookie(w, webPreCSRFCookieName, s.secret(), false)
		s.reply(w, http.StatusOK, map[string]any{"data": map[string]bool{"ok": true}})
	case r.Method == http.MethodPost && r.URL.Path == webLoginBeginPath:
		s.begin(w, r)
	case r.Method == http.MethodPost && r.URL.Path == webLoginFinishPath:
		s.finish(w, r)
	case r.Method == http.MethodPost && r.URL.Path == webLogoutPath:
		s.logout(w, r)
	case r.URL.Path == webLoginCommandPath:
		s.command(w, r)
	case r.Method == http.MethodGet && r.URL.Path == webLoginStewardConfigPath:
		s.stewardConfig(w, r)
	case r.Method == http.MethodGet && r.URL.Path == webLoginTokenListPath:
		s.tokenList(w, r)
	case r.Method == http.MethodPost && r.URL.Path == webLoginSigningCredPath:
		s.signingCredential(w, r)
	default:
		http.NotFound(w, r)
	}
}

// noteOptionalProof records the thumbprint of a valid proof on a request that needs
// none (csrf, login begin). Callers hold mu.
func (s *webLoginServer) noteOptionalProof(r *http.Request) {
	if thumbprint, _, err := s.verifier.check(r); err == nil {
		s.proofs[r.URL.Path] = append(s.proofs[r.URL.Path], thumbprint)
	}
}

// proofOK reports whether r carries a valid proof made with the key session is bound
// to, and records the thumbprint for r's path. Callers hold mu.
func (s *webLoginServer) proofOK(r *http.Request, session string) bool {
	thumbprint, _, err := s.verifier.check(r)
	if err != nil || thumbprint == "" || thumbprint != s.bound[session] {
		return false
	}
	s.proofs[r.URL.Path] = append(s.proofs[r.URL.Path], thumbprint)
	return true
}

// thumbprintsOf returns the thumbprints of the requests to path accepted with a valid
// proof.
func (s *webLoginServer) thumbprintsOf(path string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.proofs[path]...)
}

// boundTo returns the thumbprint of the key the session a cookie value names (current
// value or one within its grace window) is bound to, "" for an ended or unknown session.
func (s *webLoginServer) boundTo(value string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, _, code := s.resolve(value)
	if code != "" {
		return ""
	}
	return s.bound[current]
}

func (s *webLoginServer) begin(w http.ResponseWriter, r *http.Request) {
	s.noteOptionalProof(r)
	pre, err := r.Cookie(webPreCSRFCookieName)
	hdr := r.Header.Get("X-CSRF-Token")
	if err != nil || pre.Value == "" || hdr == "" || subtle.ConstantTimeCompare([]byte(pre.Value), []byte(hdr)) != 1 {
		s.fail(w, http.StatusForbidden, "CSRF token missing or mismatched")
		return
	}
	assertion, sd, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "begin failed")
		return
	}
	id := s.secret()
	s.ceremonies[id] = *sd
	s.setCookie(w, "__Host-cfgms_passkey_ceremony", id, true)
	if s.beginRPID != "" {
		assertion.Response.RelyingPartyID = s.beginRPID
	}
	s.reply(w, http.StatusOK, map[string]any{"data": assertion})
}

func (s *webLoginServer) finish(w http.ResponseWriter, r *http.Request) {
	s.finishes++
	if hook := s.beforeFinish; hook != nil {
		s.beforeFinish = nil
		hook(s)
	}
	if s.finishMessage != "" {
		s.fail(w, http.StatusUnauthorized, s.finishMessage)
		return
	}
	thumbprint, _, proofErr := s.verifier.check(r)
	if proofErr != nil {
		s.finishRefused++
		w.Header().Set("WWW-Authenticate", `DPoP algs="`+s.verifier.acceptedAlgorithms()+`"`)
		s.writeUnauthorized(w, r, codeEnvelope("INVALID_DPOP_PROOF", "Invalid DPoP proof"))
		return
	}
	c, err := r.Cookie("__Host-cfgms_passkey_ceremony")
	if err != nil {
		s.fail(w, http.StatusBadRequest, "no ceremony")
		return
	}
	sd, ok := s.ceremonies[c.Value]
	delete(s.ceremonies, c.Value)
	if !ok {
		s.fail(w, http.StatusBadRequest, "unknown ceremony")
		return
	}
	_, err = s.wa.FinishDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(handle, s.user.id) {
			return nil, fmt.Errorf("unknown user handle")
		}
		return s.user, nil
	}, sd, r)
	if err != nil {
		s.fail(w, http.StatusUnauthorized, "assertion rejected")
		return
	}
	session, csrf := s.secret(), s.secret()
	s.live[session] = csrf
	s.bound[session] = thumbprint
	s.proofs[r.URL.Path] = append(s.proofs[r.URL.Path], thumbprint)
	s.setCookie(w, webSessionCookieName, session, true)
	s.setCookie(w, webCSRFCookieName, csrf, false)
	s.reply(w, http.StatusOK, map[string]any{"data": map[string]any{"ok": true, "expires_at": s.expiresAt}})
}

// session returns the live session token the request's cookie names: the current
// value, or a rotated-away value within its grace window (resolved to the current one).
// The request must carry a valid proof from the session's key.
func (s *webLoginServer) session(r *http.Request) (string, bool) {
	c, err := r.Cookie(webSessionCookieName)
	if err != nil {
		return "", false
	}
	current, _, code := s.resolve(c.Value)
	if code != "" || !s.proofOK(r, current) {
		return "", false
	}
	return current, true
}

// resolve follows rotated-away values to the current one. viaPrior reports that value
// is not itself the current value. code is "" for a live session, else the code the
// controller answers: SESSION_EXPIRED for a value past its own grace window,
// SESSION_REVOKED for a revoked or logged-out session, SESSION_INVALID for an
// unknown value.
func (s *webLoginServer) resolve(value string) (current string, viaPrior bool, code string) {
	for i := 0; i < 64; i++ {
		p, isPrior := s.prior[value]
		if !isPrior {
			break
		}
		if !time.Now().Before(p.until) {
			return "", false, "SESSION_EXPIRED"
		}
		value, viaPrior = p.current, true
	}
	if s.revoked[value] {
		return "", false, "SESSION_REVOKED"
	}
	if _, ok := s.live[value]; !ok {
		return "", false, "SESSION_INVALID"
	}
	return value, viaPrior, ""
}

// authenticate resolves the request's session and, when the request carried the
// current value, rotates it: the answer sets a new session cookie value.
func (s *webLoginServer) authenticate(w http.ResponseWriter, r *http.Request) (string, bool) {
	c, err := r.Cookie(webSessionCookieName)
	if err != nil {
		return "", false
	}
	current, viaPrior, code := s.resolve(c.Value)
	if code != "" || !s.proofOK(r, current) {
		return "", false
	}
	if viaPrior {
		return current, true
	}
	next := s.rotateLocked(current)
	s.setCookie(w, webSessionCookieName, next, true)
	return next, true
}

// rotateLocked replaces the live value current by a new one; current stays valid for
// the grace window. Callers hold mu.
func (s *webLoginServer) rotateLocked(current string) string {
	next := s.secret()
	s.live[next] = s.live[current]
	delete(s.live, current)
	s.bound[next] = s.bound[current]
	s.prior[current] = priorCookie{current: next, until: time.Now().Add(s.grace)}
	return next
}

// clearSessionCookies sets clearing session and CSRF cookies (Max-Age=0).
func (s *webLoginServer) clearSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{webSessionCookieName, webCSRFCookieName} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, MaxAge: -1})
	}
}

// revoke ends the session whose current or prior cookie value is value.
func (s *webLoginServer) revoke(value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, _, code := s.resolve(value); code == "" {
		value = current
	}
	s.revoked[value] = true
	delete(s.live, value)
}

// expireGrace ends the grace window of every rotated-away cookie value.
func (s *webLoginServer) expireGrace() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireGraceLocked()
}

// expireGraceLocked is expireGrace for callers that hold mu.
func (s *webLoginServer) expireGraceLocked() {
	for k, p := range s.prior {
		p.until = time.Now().Add(-time.Second)
		s.prior[k] = p
	}
}

// runCommandHooks runs the one-shot beforeCommand hook under mu, then the one-shot
// holdCommand with mu released. Callers hold mu; it is held again on return.
func (s *webLoginServer) runCommandHooks() {
	if hook := s.beforeCommand; hook != nil {
		s.beforeCommand = nil
		hook(s)
	}
	if hold := s.holdCommand; hold != nil {
		s.holdCommand = nil
		s.mu.Unlock()
		defer s.mu.Lock()
		hold()
	}
}

// unauthorizedCount returns the number of 401 answers written through
// writeUnauthorized for path.
func (s *webLoginServer) unauthorizedCount(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unauthorized[path]
}

// count returns the number of requests the server received for path.
func (s *webLoginServer) count(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paths[path]
}

// cookiesOf returns a copy of one of the recorded cookie lists.
func (s *webLoginServer) cookiesOf(list *[]string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), *list...)
}

// logoutCSRFs returns whether each logout carried the session's CSRF token.
func (s *webLoginServer) logoutCSRFs() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.logoutCSRF...)
}

// isRevoked reports whether value names a revoked session.
func (s *webLoginServer) isRevoked(value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[value]
}

// isLive reports whether value is the current value of a live session.
func (s *webLoginServer) isLive(value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.live[value]
	return ok && !s.revoked[value]
}

func (s *webLoginServer) csrfOK(r *http.Request, session string) bool {
	h := r.Header.Get("X-CSRF-Token")
	return h != "" && subtle.ConstantTimeCompare([]byte(h), []byte(s.live[session])) == 1
}

func (s *webLoginServer) logout(w http.ResponseWriter, r *http.Request) {
	s.logouts++
	s.logoutCookies = append(s.logoutCookies, cookieValue(r))
	if hook := s.beforeLogout; hook != nil {
		s.beforeLogout = nil
		hook(s)
	}
	if s.logoutBody != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, s.logoutBody)
		return
	}
	if s.logoutStepUp {
		w.Header().Set("WWW-Authenticate", `CFGMS-StepUp realm="cfgms", required="strong"`)
		s.reply(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "SESSION_REVOKED"}})
		return
	}
	c, err := r.Cookie(webSessionCookieName)
	if err != nil {
		s.clearSessionCookies(w)
		s.reply(w, http.StatusOK, map[string]any{"data": map[string]bool{"ok": true}})
		return
	}
	session, _, code := s.resolve(c.Value)
	if code == "" && !s.proofOK(r, session) {
		code = "SESSION_INVALID" // as for an unknown cookie
	}
	if code == "" && s.logoutInvalid {
		code = "SESSION_INVALID" // as for a temporary store failure on a live session
	}
	if code != "" {
		// As handleWebLogout: clearing cookies and the API error envelope with the code.
		s.clearSessionCookies(w)
		s.reply(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{
			"code": code, "message": "Session expired or invalid",
		}})
		return
	}
	csrfOK := s.csrfOK(r, session)
	s.logoutCSRF = append(s.logoutCSRF, csrfOK)
	if !csrfOK {
		s.fail(w, http.StatusForbidden, "CSRF token mismatch")
		return
	}
	if s.failLogout {
		s.fail(w, http.StatusInternalServerError, "revocation failed")
		return
	}
	s.revoked[session] = true
	delete(s.live, session)
	s.reply(w, http.StatusOK, map[string]any{"data": map[string]bool{"ok": true}})
}

func (s *webLoginServer) command(w http.ResponseWriter, r *http.Request) {
	s.commandCookie = append(s.commandCookie, cookieValue(r))
	s.runCommandHooks()
	if s.commandRefuseLeft != 0 {
		if s.commandRefuseLeft > 0 {
			s.commandRefuseLeft--
		}
		w.Header().Set("WWW-Authenticate", refusalChallenge)
		s.writeUnauthorized(w, r, s.commandRefuseBody)
		return
	}
	session, ok := s.authenticate(w, r)
	if !ok {
		if s.clearOn401 {
			s.clearSessionCookies(w)
		}
		s.sessionUnauthorized(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.csrfOK(r, session) {
		s.fail(w, http.StatusForbidden, "CSRF token mismatch")
		return
	}
	if s.commandStatus != 0 && s.commandStatus != http.StatusOK {
		s.reply(w, s.commandStatus, map[string]string{"error": s.commandBody})
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"data": map[string]bool{"ok": true}})
}

// stewardConfig serves the stored config `cfg config diff` fetches.
func (s *webLoginServer) stewardConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(w, r); !ok {
		s.sessionUnauthorized(w, r)
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"data": map[string]any{
		"config": map[string]any{"hostname": "stored-host"},
	}})
}

// tokenList serves `cfg token list` an empty list.
func (s *webLoginServer) tokenList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(w, r); !ok {
		s.sessionUnauthorized(w, r)
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"tokens": []any{}, "total": 0})
}

// stats returns a consistent snapshot of the counters.
func (s *webLoginServer) stats() (requests, finishes, logouts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests, s.finishes, s.logouts
}

func (s *webLoginServer) secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.issued...)
}

// webLoginFixture is a registered software authenticator bound to a webLoginServer,
// with the credential store, session store and command-line state isolated.
type webLoginFixture struct {
	*webLoginServer
	name      string
	configDir string
	sessions  *testSessionStore
}

// newWebLoginFixture creates and registers an authenticator named agent-1 against a
// fresh test controller. mutate edits the record before it is stored.
func newWebLoginFixture(t *testing.T, mutate func(rec *authenticatorRecord, srv *webLoginServer)) *webLoginFixture {
	t.Helper()
	srv := newWebLoginServer(t)

	configDir := t.TempDir()
	overrideCredentialsDir(t, filepath.Join(configDir, "credentials"))
	sessions := newTestSessionStore()
	overrideSessionStore(t, sessions)

	rec, err := newAuthenticatorRecord("agent-1")
	require.NoError(t, err)
	rec.RPID = "localhost"
	rec.Origin = srv.url
	rec.ControllerURL = srv.url
	rec.CACertPEM = srv.caPEM()
	rec.UserHandle = srv.user.id
	rec.Registered = true
	if mutate != nil {
		mutate(rec, srv)
	}

	// Register the credential with the controller through the real ceremony.
	a, err := rec.authenticator()
	require.NoError(t, err)
	creation, sd, err := srv.wa.BeginRegistration(srv.user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification:   protocol.VerificationRequired,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
		}))
	require.NoError(t, err)
	opts, err := json.Marshal(creation)
	require.NoError(t, err)
	body, err := a.Register(opts)
	require.NoError(t, err)
	cred, err := srv.wa.FinishRegistration(srv.user, *sd, httptest.NewRequest(http.MethodPost, "/x", bytes.NewReader(body)))
	require.NoError(t, err)
	srv.user.creds = []webauthn.Credential{*cred}

	store, err := newCredentialStore()
	require.NoError(t, err)
	require.NoError(t, saveAuthenticatorRecord(context.Background(), store, rec))

	// Command-line state is global: restore it after the test.
	origSel, origBundle, origNoBundle, origVerbose := authenticatorSelection, bundlePath, noBundle, verbose
	t.Cleanup(func() {
		authenticatorSelection, bundlePath, noBundle, verbose = origSel, origBundle, origNoBundle, origVerbose
		closeWebSessions()
	})
	authenticatorSelection = "agent-1"
	t.Setenv("CFGMS_API_URL", "")
	t.Setenv("CFGMS_TLS_INSECURE", "")
	t.Setenv(authenticatorEnvVar, "")

	return &webLoginFixture{webLoginServer: srv, name: "agent-1", configDir: configDir, sessions: sessions}
}

// captured is everything a command run printed.
type captured struct {
	stdout, stderr, warn string
}

func (c captured) all() string { return c.stdout + "\n" + c.stderr + "\n" + c.warn }

// runProbeCommand runs a cobra command that resolves a client the way every cfg
// command does (requireSessionOrBundleClient), then POSTs to the test controller's
// command endpoint. Output through cobra, os.Stdout, os.Stderr and the logout
// warning writer is captured. Cobra's finalizers run, as they do for cfg.
func runProbeCommand(t *testing.T, apiURL string) (captured, error) {
	t.Helper()
	return captureCommand(t, func(out io.Writer) error {
		probe := &cobra.Command{
			Use:           "probe",
			SilenceUsage:  true,
			SilenceErrors: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				client, err := requireSessionOrBundleClient(apiURL, false, "")
				if err != nil {
					return err
				}
				return probeRequest(cmd.OutOrStdout(), client)
			},
		}
		probe.SetOut(out)
		probe.SetErr(out)
		probe.SetArgs(nil)
		return probe.Execute()
	})
}

// probeRequest POSTs to the test controller's command endpoint with client.
func probeRequest(out io.Writer, client *APIClient) error {
	resp, err := client.doRequest(context.Background(), http.MethodPost, webLoginCommandPath, strings.NewReader(`{"name":"x"}`))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return client.parseError(resp)
	}
	_, _ = fmt.Fprintln(out, "command ok")
	return nil
}

// runRoot runs cfg with args through the root command, capturing its output the way
// runProbeCommand does. Cobra's finalizers run, as they do for cfg.
func runRoot(t *testing.T, args ...string) (captured, error) {
	t.Helper()
	origLoginURL, origLoginServer, origLoginTLS := loginURL, loginServerName, loginTLSInsecure
	t.Cleanup(func() {
		loginURL, loginServerName, loginTLSInsecure = origLoginURL, origLoginServer, origLoginTLS
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	return captureCommand(t, func(out io.Writer) error {
		rootCmd.SetOut(out)
		rootCmd.SetErr(out)
		rootCmd.SetArgs(args)
		return rootCmd.Execute()
	})
}

// captureCommand runs run with os.Stdout, os.Stderr and the web-session notice writer
// captured; run's writer is cobra's output.
func captureCommand(t *testing.T, run func(out io.Writer) error) (captured, error) {
	t.Helper()
	outDir := t.TempDir()
	stdoutF, err := os.Create(filepath.Join(outDir, "stdout"))
	require.NoError(t, err)
	stderrF, err := os.Create(filepath.Join(outDir, "stderr"))
	require.NoError(t, err)
	var warn, cobraOut bytes.Buffer
	runErr := func() error {
		origOut, origErr, origWarn := os.Stdout, os.Stderr, webSessionWarnWriter
		defer func() { os.Stdout, os.Stderr, webSessionWarnWriter = origOut, origErr, origWarn }()
		os.Stdout, os.Stderr, webSessionWarnWriter = stdoutF, stderrF, &warn
		return run(&cobraOut)
	}()

	require.NoError(t, stdoutF.Close())
	require.NoError(t, stderrF.Close())
	so, err := os.ReadFile(filepath.Join(outDir, "stdout"))
	require.NoError(t, err)
	se, err := os.ReadFile(filepath.Join(outDir, "stderr"))
	require.NoError(t, err)
	out := captured{stdout: string(so) + cobraOut.String(), stderr: string(se), warn: warn.String()}
	if runErr != nil {
		out.stderr += "\nError: " + runErr.Error() // what main prints for a failed command
	}
	return out, runErr
}

// sessionTokens returns the session cookie values the server issued (live or revoked).
func (f *webLoginFixture) sessionTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for tok := range f.live {
		out = append(out, tok)
	}
	for tok := range f.revoked {
		out = append(out, tok)
	}
	return out
}

func TestAuthenticatorFlag_RegisteredOnRoot(t *testing.T) {
	f := rootCmd.PersistentFlags().Lookup("authenticator")
	require.NotNil(t, f, "--authenticator must be a persistent flag on the root command")
	assert.Contains(t, f.Usage, authenticatorEnvVar)
	assert.Empty(t, f.DefValue)
}

func TestSelectedAuthenticator_FlagThenEnv(t *testing.T) {
	orig := authenticatorSelection
	t.Cleanup(func() { authenticatorSelection = orig })

	authenticatorSelection = ""
	t.Setenv(authenticatorEnvVar, "")
	assert.Empty(t, selectedAuthenticator())

	t.Setenv(authenticatorEnvVar, "from-env")
	assert.Equal(t, "from-env", selectedAuthenticator())

	authenticatorSelection = "from-flag"
	assert.Equal(t, "from-flag", selectedAuthenticator(), "the flag wins over the environment")
}

// Required: the login succeeds against a controller that performs the real
// go-webauthn discoverable-login verification, a following unsafe request carries the
// session cookie and a matching X-CSRF-Token, and the same request without the header
// is refused by that server.
func TestAuthenticatorLogin_SessionCookieAndCSRFHeader(t *testing.T) {
	f := newWebLoginFixture(t, nil)

	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	assert.Contains(t, out.stdout, "command ok", "the command's request carried the cookie and a matching X-CSRF-Token")
	_, finishes, _ := f.stats()
	assert.Equal(t, 1, finishes)

	// Same request, no CSRF header: refused by the controller.
	client, closeFn, err := loginDirect(f, false)
	require.NoError(t, err)
	defer closeFn()
	resp, err := client.httpClient.Post(f.url+webLoginCommandPath, "application/json", strings.NewReader(`{}`))
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "the cookie alone must not authorise an unsafe request")

	// And the client's own request, which adds the header, is accepted.
	resp, err = client.doRequest(context.Background(), http.MethodPost, webLoginCommandPath, strings.NewReader(`{}`))
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// Required (no-keychain fallback): after a command that succeeds, and after one that
// fails, the server-side session is gone: it was revoked via POST /api/v1/web/logout
// (with the CSRF header) and replaying the captured cookie is refused.
func TestAuthenticatorLogin_SessionEndedAfterSuccessAndFailure(t *testing.T) {
	cases := map[string]struct {
		status  int
		wantErr bool
	}{
		"command succeeds": {status: http.StatusOK},
		"command fails":    {status: http.StatusInternalServerError, wantErr: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			overrideSessionStore(t, nil) // no OS keychain: the session ends with the command
			f.configure(func(s *webLoginServer) { s.commandStatus = tc.status })
			f.configure(func(s *webLoginServer) { s.commandBody = "boom" })

			out, err := runProbeCommand(t, "")
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err, out.all())
			}

			_, _, logouts := f.stats()
			assert.Equal(t, 1, logouts, "exactly one POST /api/v1/web/logout")
			assert.Equal(t, []bool{true}, f.logoutCSRFs(), "logout carried the session CSRF token")
			tokens := f.sessionTokens()
			require.Len(t, tokens, 1)
			assert.True(t, f.isRevoked(tokens[0]), "the server shows the session revoked")
			assert.Empty(t, f.csrfOfCookie(tokens[0]), "the captured cookie names no live session")
			assert.Equal(t, keychainUnavailableNotice(f.name)+"\n", out.warn,
				"only the keychain notice: a clean logout prints no warning")
		})
	}
}

// Required (no-keychain fallback): a failing logout does not change the command's
// result and prints only a warning that names no cookie or token value.
func TestAuthenticatorLogin_FailingLogoutOnlyWarns(t *testing.T) {
	t.Run("command succeeds", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		overrideSessionStore(t, nil)
		f.configure(func(s *webLoginServer) { s.failLogout = true })

		out, err := runProbeCommand(t, "")
		require.NoError(t, err, "a failed logout must not fail a successful command")
		assert.Contains(t, out.stdout, "command ok")
		assert.Contains(t, out.warn, "Warning")
		assert.Contains(t, out.warn, "500")
		assertNoSecrets(t, f.secrets(), out.all())
	})
	t.Run("command fails", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		overrideSessionStore(t, nil)
		f.configure(func(s *webLoginServer) { s.failLogout = true })
		f.configure(func(s *webLoginServer) { s.commandStatus = http.StatusBadRequest })
		f.configure(func(s *webLoginServer) { s.commandBody = "bad request" })

		out, err := runProbeCommand(t, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bad request", "the command's own error is not replaced by the logout warning")
		assert.NotContains(t, err.Error(), "logout")
		assert.Contains(t, out.warn, "Warning")
	})
	t.Run("controller unreachable", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		overrideSessionStore(t, nil)
		client, closeFn, err := loginDirect(f, false)
		require.NoError(t, err)
		require.NotNil(t, client)
		f.srv.CloseClientConnections()
		f.srv.Close()

		var warn bytes.Buffer
		orig := webSessionWarnWriter
		webSessionWarnWriter = &warn
		t.Cleanup(func() { webSessionWarnWriter = orig })
		closeFn()
		assert.Contains(t, warn.String(), "Warning")
		assertNoSecrets(t, f.secrets(), warn.String())
	})
}

// The close function is idempotent: a second call makes no second logout request.
func TestAuthenticatorLogin_CloseIsIdempotent(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	_, closeFn, err := loginDirect(f, false)
	require.NoError(t, err)
	closeFn()
	closeFn()
	_, _, logouts := f.stats()
	assert.Equal(t, 1, logouts)
}

// Required: an http:// controller URL in the record is refused before any network
// call, no TLS-skip is offered, and certificate verification is on.
func TestAuthenticatorLogin_RefusesHTTPAndNeverSkipsTLSVerification(t *testing.T) {
	t.Run("http controller url in the record", func(t *testing.T) {
		f := newWebLoginFixture(t, func(rec *authenticatorRecord, srv *webLoginServer) {
			rec.ControllerURL = strings.Replace(srv.url, "https://", "http://", 1)
		})
		_, err := runProbeCommand(t, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https")
		requests, _, _ := f.stats()
		assert.Zero(t, requests, "no network call before the refusal")
	})

	t.Run("tls-insecure flag or env is refused", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		_, closeFn, err := loginDirect(f, true)
		require.Error(t, err)
		assert.Nil(t, closeFn)
		assert.Contains(t, err.Error(), "--tls-insecure")

		t.Setenv("CFGMS_TLS_INSECURE", "true")
		_, err = requireSessionOrBundleClient("", true, "")
		require.Error(t, err)
		requests, _, _ := f.stats()
		assert.Zero(t, requests)
	})

	t.Run("an untrusted controller certificate fails the login", func(t *testing.T) {
		f := newWebLoginFixture(t, func(rec *authenticatorRecord, _ *webLoginServer) {
			rec.CACertPEM = "" // system pool: the test controller's certificate is not in it
		})
		_, err := runProbeCommand(t, "")
		require.Error(t, err)
		assert.Contains(t, strings.ToLower(err.Error()), "certificate")
		_, finishes, _ := f.stats()
		assert.Zero(t, finishes, "nothing is signed for an unverified controller")
	})

	t.Run("no cfg flag skips verification with an authenticator", func(t *testing.T) {
		_, err := NewAPIClient(&APIClientConfig{BaseURL: "https://controller.example.test", WebSession: true, TLSInsecure: true})
		require.Error(t, err)
	})
}

// Required: the cookie value and CSRF token never appear in stdout, stderr or
// verbose output, on success or failure.
func TestAuthenticatorLogin_SecretsNeverPrinted(t *testing.T) {
	cases := map[string]func(f *webLoginFixture){
		"success": func(f *webLoginFixture) {},
		"command fails": func(f *webLoginFixture) {
			f.configure(func(s *webLoginServer) { s.commandStatus = http.StatusInternalServerError })
			f.configure(func(s *webLoginServer) { s.commandBody = "command failed" })
		},
		"logout fails": func(f *webLoginFixture) { f.configure(func(s *webLoginServer) { s.failLogout = true }) },
		"command and logout": func(f *webLoginFixture) {
			f.configure(func(s *webLoginServer) { s.commandStatus = http.StatusBadGateway })
			f.configure(func(s *webLoginServer) { s.commandBody = "bad" })
			f.configure(func(s *webLoginServer) { s.failLogout = true })
		},
		"login finish refused": func(f *webLoginFixture) { f.configure(func(s *webLoginServer) { s.finishMessage = "denied" }) },
	}
	for name, setup := range cases {
		for _, isVerbose := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/verbose=%t", name, isVerbose), func(t *testing.T) {
				f := newWebLoginFixture(t, nil)
				setup(f)
				verbose = isVerbose
				out, _ := runProbeCommand(t, "")
				secrets := f.secrets()
				require.NotEmpty(t, secrets)
				assertNoSecrets(t, secrets, out.all())
			})
		}
	}
}

// assertNoSecrets fails when any value the controller issued appears in text.
func assertNoSecrets(t *testing.T, secrets []string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		for _, s := range secrets {
			assert.NotContains(t, text, s, "a cookie or CSRF value leaked")
		}
	}
}

// Required (no-keychain fallback): after the command finishes, no session token,
// cookie value or CSRF value exists in the credentials directory, the session-token
// store or any file under the test config dir.
func TestAuthenticatorLogin_NothingPersisted(t *testing.T) {
	for _, failCommand := range []bool{false, true} {
		t.Run(fmt.Sprintf("command fails=%t", failCommand), func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			overrideSessionStore(t, nil)
			if failCommand {
				f.configure(func(s *webLoginServer) { s.commandStatus = http.StatusInternalServerError })
			}
			before := listFiles(t, f.configDir)

			_, _ = runProbeCommand(t, "")
			secrets := f.secrets()
			require.NotEmpty(t, secrets)

			after := listFiles(t, f.configDir)
			assert.Equal(t, before, after, "the command writes no file")
			for _, p := range after {
				raw, err := os.ReadFile(p)
				require.NoError(t, err)
				for _, s := range secrets {
					assert.False(t, bytes.Contains(raw, []byte(s)), "secret value found in %s", p)
				}
			}

			rec, err := loadSessionToken()
			require.NoError(t, err)
			assert.Nil(t, rec, "no session record in the session-token store")
			f.sessions.mu.Lock()
			assert.Empty(t, f.sessions.secrets, "the session-token store is untouched")
			f.sessions.mu.Unlock()
		})
	}
}

func listFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if !d.IsDir() {
			files = append(files, p)
		}
		return nil
	}))
	return files
}

// Required: --authenticator together with --bundle (or --no-bundle) fails with a clear
// error and makes no network call.
func TestAuthenticatorLogin_ConflictsWithBundleFlags(t *testing.T) {
	cases := map[string]func(){
		"--bundle":    func() { bundlePath = filepath.Join(t.TempDir(), "admin.bundle.yaml") },
		"--no-bundle": func() { noBundle = true },
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			set()
			_, err := runProbeCommand(t, "")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "provide exactly one credential")
			assert.Contains(t, err.Error(), "--authenticator")
			requests, _, _ := f.stats()
			assert.Zero(t, requests)
		})
	}
}

// Required: an unregistered record fails before any network call, naming the remedy.
func TestAuthenticatorLogin_UnregisteredRecordRefused(t *testing.T) {
	f := newWebLoginFixture(t, func(rec *authenticatorRecord, _ *webLoginServer) { rec.Registered = false })
	_, err := runProbeCommand(t, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cfg authenticator enroll")
	requests, _, _ := f.stats()
	assert.Zero(t, requests)
}

func TestAuthenticatorLogin_MissingAuthenticatorRefused(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	authenticatorSelection = "no-such"
	_, err := runProbeCommand(t, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, errAuthenticatorNotFound)
	authenticatorSelection = "bad/name"
	_, err = runProbeCommand(t, "")
	require.Error(t, err)
	requests, _, _ := f.stats()
	assert.Zero(t, requests)
}

// Required: a login assertion is refused client-side when the controller's begin
// response names an rpId different from the record's: nothing is signed or sent.
func TestAuthenticatorLogin_RPIDMismatchRefusedClientSide(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.configure(func(s *webLoginServer) { s.beginRPID = "evil.example" })

	out, err := runProbeCommand(t, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rpId")
	_, finishes, _ := f.stats()
	assert.Zero(t, finishes, "no assertion is sent to the controller")
	assert.Empty(t, f.sessionTokens())
	assertNoSecrets(t, f.secrets(), out.all())
}

// A login the controller rejects fails the command; the server's text is sanitised
// and no session is left behind.
func TestAuthenticatorLogin_FinishRejectedSanitisesServerText(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.configure(func(s *webLoginServer) { s.finishMessage = "denied\nINJECTED line\r\x1b[31m" })

	_, err := runProbeCommand(t, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")
	assert.Contains(t, err.Error(), "denied")
	assert.NotContains(t, err.Error(), "\n")
	assert.NotContains(t, err.Error(), "\r")
	assert.NotContains(t, err.Error(), "\x1b")
	_, _, logouts := f.stats()
	assert.Zero(t, logouts, "no session was issued, so nothing is logged out")
}

// The authenticator is bound to one controller: a different --url / CFGMS_API_URL is
// refused before any network call, the same URL is accepted.
func TestAuthenticatorLogin_APIURLMustMatchRecord(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	_, err := runProbeCommand(t, "https://other.example.test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bound to")
	requests, _, _ := f.stats()
	assert.Zero(t, requests)

	out, err := runProbeCommand(t, f.url+"/")
	require.NoError(t, err, out.all())
}

// CFGMS_AUTHENTICATOR selects the authenticator when --authenticator is not given.
func TestAuthenticatorLogin_EnvSelectsAuthenticator(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	authenticatorSelection = ""
	t.Setenv(authenticatorEnvVar, f.name)

	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	assert.Contains(t, out.stdout, "command ok")
	_, finishes, logouts := f.stats()
	assert.Equal(t, 1, finishes)
	assert.Zero(t, logouts, "the session is stored, not ended")
	assert.NotNil(t, f.storedEntry(t), "the session is stored under the authenticator's key")
}

// Every command that resolves a client through resolveSessionOrBundleClient is
// covered: here the real `cfg token list` runs through the root command with the
// persistent flag and uses the web session for its (safe-method) request.
func TestAuthenticatorFlag_DrivesRealCommandThroughRoot(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	authenticatorSelection = ""

	out, err := runRoot(t, "token", "list", "--authenticator", f.name)
	require.NoError(t, err, out.all())
	assert.Contains(t, out.stdout, "No tokens found.")

	_, finishes, logouts := f.stats()
	assert.Equal(t, 1, finishes, "the persistent flag selected the authenticator")
	assert.Zero(t, logouts, "the session is stored for the next command, not ended")
	assert.NotNil(t, f.storedEntry(t))
	assertNoSecrets(t, f.secrets(), out.all())
}

// `cfg config diff` exits the process directly when it finds differences, which skips
// cobra's finalizers. In the no-keychain fallback the session must already be ended on
// the controller at that point.
func TestAuthenticatorLogin_ConfigDiffEndsSessionBeforeExit(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	overrideSessionStore(t, nil) // no OS keychain: the session ends with the command
	authenticatorSelection = ""

	localCfg := filepath.Join(t.TempDir(), "new.yaml")
	require.NoError(t, os.WriteFile(localCfg, []byte("hostname: local-host\n"), 0o600))

	origExit := exitProcess
	t.Cleanup(func() {
		exitProcess = origExit
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	exitCode, logoutsAtExit, exits := -1, -1, 0
	exitProcess = func(code int) {
		exits++
		exitCode = code
		_, _, logoutsAtExit = f.stats()
	}

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"config", "diff", "steward-1", localCfg, "--authenticator", f.name})
	_ = rootCmd.Execute()

	require.Equal(t, 1, exits, "differences must reach the exit path")
	assert.Equal(t, 1, exitCode)
	assert.Equal(t, 1, logoutsAtExit, "the session is revoked before the process exits")
	for _, tok := range f.sessionTokens() {
		assert.Empty(t, f.csrfOfCookie(tok), "the session cookie names no live session")
	}
	_, _, logouts := f.stats()
	assert.Equal(t, 1, logouts, "the session is ended exactly once")
}

// ── stored authenticator session ─────────────────────────────────────────────

// loginDirect runs the authenticator login ceremony on a new client, as the session
// lifecycle does, and returns the client with the function that ends its session.
func loginDirect(f *webLoginFixture, tlsInsecure bool) (*APIClient, func(), error) {
	s, err := openAuthenticatorSession(context.Background(), f.name, "", tlsInsecure, "")
	if err != nil {
		return nil, nil, err
	}
	client, _, err := s.login(context.Background())
	if err != nil {
		return nil, nil, err
	}
	return client, webSessionCloser(client), nil
}

// storedEntry returns the record stored under the fixture authenticator's key, or nil.
func (f *webLoginFixture) storedEntry(t *testing.T) *sessionRecord {
	t.Helper()
	rec, err := loadSessionRecord(authenticatorSessionKey(f.name))
	require.NoError(t, err)
	return rec
}

// cfgLogin runs `cfg login --authenticator <name>` through the root command.
func (f *webLoginFixture) cfgLogin(t *testing.T, extra ...string) captured {
	t.Helper()
	authenticatorSelection = ""
	out, err := runRoot(t, append([]string{"login", "--authenticator", f.name}, extra...)...)
	require.NoError(t, err, out.all())
	return out
}

func keychainUnavailableNotice(name string) string {
	return fmt.Sprintf("Notice: the OS keychain is unavailable, so the session of authenticator %q is not stored and ends with this command", name)
}

// failingWriteStore is an in-memory store whose writes fail.
type failingWriteStore struct{ *testSessionStore }

func (failingWriteStore) StoreSecret(context.Context, *interfaces.SecretRequest) error {
	return errors.New("keychain write refused")
}

// [REQUIRED TEST] One `cfg login --authenticator`, then three commands through the root
// command reuse the stored session: one login finish, no logout, no further csrf or
// begin request.
func TestAuthenticatorSession_ReusedAcrossCommands(t *testing.T) {
	f := newWebLoginFixture(t, nil)

	out := f.cfgLogin(t)
	assert.Contains(t, out.stdout, fmt.Sprintf("Logged in with authenticator %q (expires %s)", f.name, f.expiresAt.Format(time.RFC3339)))
	csrfAfterLogin, beginAfterLogin := f.count(webCSRFPath), f.count(webLoginBeginPath)
	require.Equal(t, 1, csrfAfterLogin)
	require.Equal(t, 1, beginAfterLogin)

	for i := 0; i < 3; i++ {
		authenticatorSelection = ""
		cmdOut, err := runRoot(t, "token", "list", "--authenticator", f.name)
		require.NoError(t, err, cmdOut.all())
		assert.Contains(t, cmdOut.stdout, "No tokens found.")
		assertNoSecrets(t, f.secrets(), cmdOut.all())
	}

	assert.Equal(t, 3, f.count(webLoginTokenListPath), "all three commands reached the controller")
	assert.Equal(t, 1, f.count(webLoginFinishPath), "exactly one login")
	assert.Zero(t, f.count(webLogoutPath), "no command ends the stored session")
	assert.Equal(t, csrfAfterLogin, f.count(webCSRFPath), "no csrf request after the login")
	assert.Equal(t, beginAfterLogin, f.count(webLoginBeginPath), "no login begin after the login")
	entry := f.storedEntry(t)
	require.NotNil(t, entry)
	assert.True(t, f.isLive(entry.Token), "the entry holds the session's current cookie value")
}

// [REQUIRED TEST] A stored session the controller revoked leads to one fresh login, one
// retry and a stored new session; a controller that answers 401 again after the fresh
// login yields an error and no second login.
func TestAuthenticatorSession_RelogsInOnce(t *testing.T) {
	t.Run("revoked stored session", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		old := f.storedEntry(t)
		require.NotNil(t, old)
		f.revoke(old.Token)

		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, "command ok")
		assert.Equal(t, 2, f.count(webLoginFinishPath), "cfg login, then exactly one fresh login")
		assert.Equal(t, 2, f.count(webLoginCommandPath), "the refused request and exactly one retry")
		assert.Equal(t, 1, f.count(webLogoutPath), "the replaced session is logged out once")

		entry := f.storedEntry(t)
		require.NotNil(t, entry)
		assert.NotEqual(t, old.CSRFToken, entry.CSRFToken, "the new session is stored")
		assert.True(t, f.isLive(entry.Token), "the stored cookie is the new session's current value")
		assert.Contains(t, out.all(), fmt.Sprintf("session SESSION_REVOKED: logged in again with authenticator %q", f.name))
		assert.NotContains(t, out.all(), "bundle")
		assertNoSecrets(t, f.secrets(), out.all())
	})

	t.Run("401 again after the fresh login", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		f.revoke(f.storedEntry(t).Token)
		f.configure(refuseCommands(codeEnvelope("SESSION_EXPIRED", "Session has expired"), -1))

		out, err := runProbeCommand(t, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "Session has expired", "the 401 is returned to the command")
		assert.Equal(t, 2, f.count(webLoginFinishPath), "no second fresh login")
		assert.Equal(t, 2, f.count(webLoginCommandPath), "one retry, no loop")
		assert.NotContains(t, out.all(), "bundle")
	})
}

// [REQUIRED TEST] A renewing response's rotated cookie is written back; a second
// process-equivalent run with only the entry succeeds without logging in, also after
// the grace window of the first value has passed.
func TestAuthenticatorSession_PersistsRotatedCookie(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	first := f.storedEntry(t)
	require.NotNil(t, first)

	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	rotated := f.storedEntry(t)
	require.NotNil(t, rotated)
	assert.NotEqual(t, first.Token, rotated.Token, "the rotated cookie value is written back")
	assert.Equal(t, first.CSRFToken, rotated.CSRFToken, "only the cookie changes")
	assert.True(t, f.isLive(rotated.Token))

	f.expireGrace()
	assert.Empty(t, f.csrfOfCookie(first.Token), "the first value is past its grace window")

	out, err = runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	assert.Equal(t, 1, f.count(webLoginFinishPath), "the second run logs in no more")
	assert.True(t, f.isLive(f.storedEntry(t).Token))
}

// [REQUIRED TEST] A person's bearer record and an authenticator record coexist in one
// store; `cfg disconnect --authenticator` removes only the latter. The plain
// `cfg disconnect` half is TestDisconnect_PersonLeavesAuthenticatorSession.
func TestAuthenticatorSession_CoexistsWithPersonSession(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	person := &sessionRecord{
		Token: "person-token", SessionID: "sess-1", ControllerURL: "https://person.example.test",
		ConnectionName: "person", AbsoluteExpiry: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
	}
	require.NoError(t, storeSessionToken(person))

	authenticatorSelection = ""
	out, err := runRoot(t, "disconnect", "--authenticator", f.name)
	require.NoError(t, err, out.all())
	assert.Contains(t, out.stdout, fmt.Sprintf("Disconnected authenticator %q.", f.name))
	assert.Nil(t, f.storedEntry(t), "the authenticator entry is removed")
	got, err := loadSessionToken()
	require.NoError(t, err)
	assert.Equal(t, person, got, "the person's session is untouched")
	assert.Equal(t, 1, f.count(webLogoutPath))
}

// [REQUIRED TEST] Without an OS keychain every command logs in, its session ends when
// the command finishes, a notice is printed and nothing is persisted.
func TestAuthenticatorSession_KeychainUnavailableFallsBack(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	overrideSessionStore(t, nil)
	before := listFiles(t, f.configDir)

	for i := 1; i <= 2; i++ {
		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
		assert.Contains(t, out.warn, keychainUnavailableNotice(f.name)+"\n")
		assert.Equal(t, 1, strings.Count(out.all(), "Notice:"), "one line")
		assert.Equal(t, i, f.count(webLoginFinishPath), "one login per command")
		assert.Equal(t, i, f.count(webLogoutPath), "the session ends with the command")
		assertNoSecrets(t, f.secrets(), out.all())
	}
	assert.Equal(t, []bool{true, true}, f.logoutCSRFs())
	assert.Equal(t, before, listFiles(t, f.configDir), "no file is written")
	f.sessions.mu.Lock()
	assert.Empty(t, f.sessions.secrets)
	f.sessions.mu.Unlock()
}

// A client whose cookie went stale (past grace) while its request was on its way
// adopts, after the 401, the value another process rotated the entry to, or the newer
// session that replaced the entry: no login. The entry changes after the client's read
// before the request, so the recovery path after a 401 is what is exercised.
func TestAuthenticatorSession_AdoptsEntryRotatedByAnotherProcess(t *testing.T) {
	t.Run("entry rotated by another process", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		stale, err := requireSessionOrBundleClient("", false, "")
		require.NoError(t, err)
		f.rotateEntryBeforeNextCommand(t) // another process rotates the entry meanwhile

		require.NoError(t, probeRequest(io.Discard, stale))
		assert.GreaterOrEqual(t, f.unauthorizedCount(webLoginCommandPath), 1, "the stale value was refused first")
		assert.Equal(t, 2, f.count(webLoginCommandPath), "the refused request and its re-send")
		assert.Equal(t, 1, f.count(webLoginFinishPath), "no login")
		assert.True(t, f.isLive(f.storedEntry(t).Token))
	})

	t.Run("entry replaced by a newer session", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		first := f.storedEntry(t)
		stale, err := requireSessionOrBundleClient("", false, "")
		require.NoError(t, err)

		second := f.directSession(t) // another process's login: other cookie and other CSRF
		require.NotEqual(t, first.CSRFToken, second.CSRFToken)
		f.replaceEntryBeforeNextCommand(t, second, true) // stored, and session 1 ended, meanwhile

		require.NoError(t, probeRequest(io.Discard, stale), "the POST carries the adopted session's CSRF token")
		assert.GreaterOrEqual(t, f.unauthorizedCount(webLoginCommandPath), 1, "session 1 was refused first")
		assert.Equal(t, 2, f.count(webLoginFinishPath), "cfg login and the other process's login: the stale client logged in no more")
		assert.Equal(t, second.CSRFToken, f.storedEntry(t).CSRFToken)
		cookies := f.cookiesOf(&f.commandCookie)
		require.Equal(t, 2, len(cookies), "the refused request and its re-send")
		assert.True(t, second.Token == cookies[1], "the re-send carried session 2")
	})
}

// A 401 that clears the session cookie in the jar is not mistaken for "another
// goroutine recovered": the recovery steps still run (adopt, else log in), instead of
// a bare re-send without a cookie.
func TestAuthenticatorSession_ClearingUnauthorizedStillRecovers(t *testing.T) {
	t.Run("adopts the entry another process rotated", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		stale, err := requireSessionOrBundleClient("", false, "")
		require.NoError(t, err)
		f.rotateEntryBeforeNextCommand(t) // another process rotates the entry meanwhile
		f.configure(func(s *webLoginServer) { s.clearOn401 = true })

		require.NoError(t, probeRequest(io.Discard, stale))
		assert.GreaterOrEqual(t, f.unauthorizedCount(webLoginCommandPath), 1, "the clearing 401 was answered")
		assert.Equal(t, 1, f.count(webLoginFinishPath), "adopted without a login")
	})
	t.Run("logs in when the entry holds the refused session", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		f.revoke(f.storedEntry(t).Token)
		f.configure(func(s *webLoginServer) { s.clearOn401 = true })

		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
		assert.Equal(t, 2, f.count(webLoginFinishPath), "exactly one fresh login")
		assert.Equal(t, 2, f.count(webLoginCommandPath), "the refused request and one retry, no bare re-send")
		assert.True(t, f.isLive(f.storedEntry(t).Token))
	})
}

// A process that still holds session 1 never writes its rotated cookie into an entry
// that a newer login replaced with session 2.
func TestAuthenticatorSession_StaleProcessKeepsNewerEntry(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	stale, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)

	// A newer login stores session 2 while the request of session 1 is on its way;
	// session 1 stays live, so the request is answered and rotates its cookie.
	second := f.directSession(t)
	f.replaceEntryBeforeNextCommand(t, second, false)

	require.NoError(t, probeRequest(io.Discard, stale), "session 1 is still live and rotates")
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath), "session 1 was answered")
	assert.Equal(t, second, f.storedEntry(t), "the newer entry is unchanged")
}

// A failed store write after a login keeps today's behaviour for the command: a
// notice, the session in memory, and the logout when the command finishes.
func TestAuthenticatorSession_StoreWriteFailsFallsBack(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	overrideSessionStore(t, failingWriteStore{newTestSessionStore()})

	out, err := runProbeCommand(t, "")
	require.NoError(t, err, out.all())
	assert.Contains(t, out.stdout, "command ok")
	assert.Contains(t, out.warn, fmt.Sprintf("Notice: could not store the session of authenticator %q (keychain write refused); it ends with this command\n", f.name))
	assert.Equal(t, 1, f.count(webLoginFinishPath))
	assert.Equal(t, 1, f.count(webLogoutPath), "the session ends with the command")
	assert.Equal(t, []bool{true}, f.logoutCSRFs())
}

// The stored entry is used only when it is a web record of this authenticator, bound to
// the record's controller and not past its absolute expiry.
func TestAuthenticatorSession_StoredEntryValidation(t *testing.T) {
	webEntry := func(f *webLoginFixture) *sessionRecord { return f.validEntry(t) }

	t.Run("another controller URL is ignored and deleted", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		entry := webEntry(f)
		entry.ControllerURL = "https://other.example.test"
		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))

		s, err := openAuthenticatorSession(context.Background(), f.name, "", false, "")
		require.NoError(t, err)
		assert.Nil(t, s.storedEntry())
		assert.Nil(t, f.storedEntry(t), "the foreign entry is deleted")
		assert.Zero(t, f.count(webLoginFinishPath))

		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))
		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
		assert.Equal(t, 1, f.count(webLoginFinishPath), "a login replaces it")
		assert.Equal(t, f.url, f.storedEntry(t).ControllerURL)
	})

	t.Run("past absolute expiry leads to a login", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		entry := f.storedEntry(t)
		entry.AbsoluteExpiry = time.Now().Add(-time.Minute)
		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))

		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
		assert.Equal(t, 2, f.count(webLoginFinishPath))
		assert.Equal(t, 1, f.count(webLoginCommandPath), "the expired entry was never sent")
	})

	t.Run("a bearer record under the authenticator key is ignored", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		entry := f.storedEntry(t)
		entry.Kind = ""
		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))

		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
		assert.Equal(t, 2, f.count(webLoginFinishPath))
	})

	t.Run("another authenticator's record is ignored", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		entry := webEntry(f)
		entry.Authenticator = "agent-2"
		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))
		s, err := openAuthenticatorSession(context.Background(), f.name, "", false, "")
		require.NoError(t, err)
		assert.Nil(t, s.storedEntry())
	})
}

// The person path never uses a web record stored under the person's key.
func TestAuthenticatorSession_PersonPathIgnoresWebRecord(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	origSel, origBundle, origNoBundle := authenticatorSelection, bundlePath, noBundle
	t.Cleanup(func() { authenticatorSelection, bundlePath, noBundle = origSel, origBundle, origNoBundle })
	authenticatorSelection, bundlePath, noBundle = "", "", false
	t.Setenv(authenticatorEnvVar, "")
	t.Setenv("CFGMS_ADMIN_BUNDLE", "") // no bundle fallback

	rec := &sessionRecord{
		Kind: sessionKindWeb, Authenticator: "agent-1", Token: "cookie", CSRFToken: "csrf",
		ControllerURL: "https://controller.example.test", AbsoluteExpiry: time.Now().Add(time.Hour),
	}
	require.NoError(t, storeSessionToken(rec))
	loaded, err := loadSessionToken()
	require.NoError(t, err)
	assert.Nil(t, loaded, "every person-path reader sees no session")
	client, err := resolveSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	assert.Nil(t, client, "a web record is not a person's session")
	out := captureStdout(t, func() { require.NoError(t, runDisconnect(disconnectCmd, nil)) })
	assert.Contains(t, out, "No active session.", "plain disconnect ignores it too")
	assert.False(t, personSessionUsable(nil))

	rec.Kind = ""
	bindTestSession(t, rec) // a bearer record is device-bound too
	client, err = resolveSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	require.NotNil(t, client, "the same record as a bearer record is used")
	assert.True(t, client.holdsBearerSession(), "it is sent as the bearer session")
}

// After a re-login the re-sent request still answers a presence challenge with the
// same authenticator, and starts no second recovery.
func TestAuthenticatorSession_StepUpAfterRelogin(t *testing.T) {
	pc := newPresenceController(t)
	pc.f.cfgLogin(t)
	pc.f.revoke(pc.f.storedEntry(t).Token)
	client := pc.authenticatorClient(t)

	resp, err := guardedRequest(client, guardedPresencePath, `{"reason":"approve"}`)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	_, presenceFinishes, ok, guarded, minted := pc.snapshot()
	assert.Equal(t, 2, pc.f.count(webLoginFinishPath), "cfg login, then one re-login")
	assert.Equal(t, 1, presenceFinishes, "the presence challenge was answered once")
	assert.Equal(t, 1, ok)
	require.Len(t, minted, 1)
	assert.Equal(t, []string{"", minted[0]}, guarded, "after the re-login: challenge, then the retry with the token")
}

// Concurrent 401s on one client run exactly one login, and every request succeeds.
func TestAuthenticatorSession_ConcurrentUnauthorizedLogsInOnce(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	f.revoke(f.storedEntry(t).Token)
	var warn bytes.Buffer
	origWarn := webSessionWarnWriter
	webSessionWarnWriter = &lockedWriter{w: &warn}
	t.Cleanup(func() { webSessionWarnWriter = origWarn })

	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)

	const workers = 8
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- probeRequest(io.Discard, client)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}
	assert.Equal(t, 2, f.count(webLoginFinishPath), "cfg login, then exactly one re-login")
	assert.True(t, f.isLive(f.storedEntry(t).Token))
}

// lockedWriter serialises writes from several goroutines.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// ── cfg login --authenticator ────────────────────────────────────────────────

func TestAuthenticatorLoginCmd_StoresSession(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	configDir := withTempConfigDir(t)
	person := &sessionRecord{Token: "person-token", SessionID: "s", ControllerURL: "https://p.example.test",
		AbsoluteExpiry: time.Now().Add(time.Hour).UTC().Truncate(time.Second)}
	require.NoError(t, storeSessionToken(person))

	out := f.cfgLogin(t)
	assert.Contains(t, out.stdout, fmt.Sprintf("Logged in with authenticator %q (expires %s)", f.name, f.expiresAt.Format(time.RFC3339)))
	assertNoSecrets(t, f.secrets(), out.all())

	entry := f.storedEntry(t)
	require.NotNil(t, entry)
	assert.Equal(t, sessionKindWeb, entry.Kind)
	assert.Equal(t, f.name, entry.Authenticator)
	assert.Equal(t, f.url, entry.ControllerURL)
	assert.True(t, entry.AbsoluteExpiry.Equal(f.expiresAt), "absolute expiry comes from expires_at")
	assert.NotEmpty(t, entry.CSRFToken)
	assert.Empty(t, entry.CACertPEM, "URL and CA come from the authenticator record")
	assert.True(t, f.isLive(entry.Token))
	assert.Zero(t, f.count(webLogoutPath))

	got, err := loadSessionToken()
	require.NoError(t, err)
	assert.Equal(t, person, got, "the person's session is untouched")
	_, statErr := os.Stat(filepath.Join(configDir, "cfgms", "connections.json"))
	assert.True(t, os.IsNotExist(statErr), "no connection registry entry is written")
}

func TestAuthenticatorLoginCmd_URL(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	authenticatorSelection = ""
	_, err := runRoot(t, "login", "--authenticator", f.name, "--url", "https://other.example.test")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bound to")
	requests, _, _ := f.stats()
	assert.Zero(t, requests)

	f.cfgLogin(t, "--url", f.url)
	assert.NotNil(t, f.storedEntry(t))
}

func TestAuthenticatorLoginCmd_NoKeychainRefusedBeforeNetwork(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	overrideSessionStore(t, nil)
	authenticatorSelection = ""
	_, err := runRoot(t, "login", "--authenticator", f.name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "log in per command")
	requests, _, _ := f.stats()
	assert.Zero(t, requests)
}

func TestAuthenticatorLoginCmd_StoreFailureEndsSession(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	overrideSessionStore(t, failingWriteStore{newTestSessionStore()})
	authenticatorSelection = ""
	out, err := runRoot(t, "login", "--authenticator", f.name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keychain write refused")
	assert.Equal(t, 1, f.count(webLogoutPath), "the session just created is ended")
	assert.NotContains(t, out.stdout, "Logged in")
}

func TestAuthenticatorLoginCmd_RefusesConflictingFlags(t *testing.T) {
	cases := map[string][]string{
		"--tls-insecure": {"--tls-insecure"},
		"--no-bundle":    {"--no-bundle"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			authenticatorSelection = ""
			_, err := runRoot(t, append([]string{"login", "--authenticator", f.name}, extra...)...)
			require.Error(t, err)
			requests, _, _ := f.stats()
			assert.Zero(t, requests)
		})
	}
}

// ── cfg disconnect --authenticator ───────────────────────────────────────────

func TestAuthenticatorDisconnect(t *testing.T) {
	disconnect := func(t *testing.T, f *webLoginFixture) (captured, error) {
		t.Helper()
		authenticatorSelection = ""
		return runRoot(t, "disconnect", "--authenticator", f.name)
	}

	t.Run("ends the session and removes the entry", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		entry := f.storedEntry(t)

		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, fmt.Sprintf("Disconnected authenticator %q.", f.name))
		assert.Nil(t, f.storedEntry(t))
		assert.Equal(t, []bool{true}, f.logoutCSRFs(), "the logout carried the session's CSRF token")
		assert.False(t, f.isLive(entry.Token))
		assertNoSecrets(t, f.secrets(), out.all())
	})

	t.Run("a refused logout keeps the entry", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		f.configure(func(s *webLoginServer) { s.failLogout = true })

		_, err := disconnect(t, f)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "500")
		assert.NotNil(t, f.storedEntry(t), "disconnect stays retryable")

		f.configure(func(s *webLoginServer) { s.failLogout = false })
		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Nil(t, f.storedEntry(t))
	})

	t.Run("a session the controller already ended", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		f.revoke(f.storedEntry(t).Token)

		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, fmt.Sprintf("Disconnected authenticator %q.", f.name))
		assert.Nil(t, f.storedEntry(t))
		assert.Equal(t, 1, f.count(webLoginFinishPath), "disconnect never logs in")
		assert.Equal(t, 1, f.count(webLogoutPath))
	})

	t.Run("no entry", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, "No active session.")
		requests, _, _ := f.stats()
		assert.Zero(t, requests)
	})

	t.Run("no keychain", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		overrideSessionStore(t, nil)
		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, "No active session.")
	})

	t.Run("an entry the authenticator cannot use is removed without a request", func(t *testing.T) {
		cases := map[string]func(f *webLoginFixture, e *sessionRecord){
			"another controller": func(_ *webLoginFixture, e *sessionRecord) { e.ControllerURL = "https://other.example.test" },
			"another credential": func(_ *webLoginFixture, e *sessionRecord) { e.Credential = "0000" },
			"no credential":      func(_ *webLoginFixture, e *sessionRecord) { e.Credential = "" },
			"bearer kind":        func(_ *webLoginFixture, e *sessionRecord) { e.Kind = "" },
			"another name":       func(_ *webLoginFixture, e *sessionRecord) { e.Authenticator = "agent-2" },
			"incomplete":         func(_ *webLoginFixture, e *sessionRecord) { e.CSRFToken = "" },
		}
		for name, mutate := range cases {
			t.Run(name, func(t *testing.T) {
				f := newWebLoginFixture(t, nil)
				entry := f.validEntry(t)
				mutate(f, entry)
				require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))
				f.assertForeignRemoved(t, disconnect)
			})
		}
		t.Run("undecodable", func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			require.NoError(t, f.sessions.StoreSecret(context.Background(), &interfaces.SecretRequest{
				Key: authenticatorSessionKey(f.name), Value: "not json",
			}))
			f.assertForeignRemoved(t, disconnect)
		})
	})

	t.Run("past its absolute expiry: deleted without a request", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		entry := f.validEntry(t)
		entry.AbsoluteExpiry = time.Now().Add(-time.Minute)
		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))

		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, fmt.Sprintf("Disconnected authenticator %q.", f.name))
		assert.Nil(t, f.storedEntry(t))
		requests, _, _ := f.stats()
		assert.Zero(t, requests)
	})

	t.Run("401 SESSION_EXPIRED: deleted", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		first := f.storedEntry(t)
		out, err := runProbeCommand(t, "") // rotates the cookie
		require.NoError(t, err, out.all())
		f.expireGrace()
		require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), first)) // entry holds the value past its grace

		out, err = disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, fmt.Sprintf("Disconnected authenticator %q.", f.name))
		assert.Nil(t, f.storedEntry(t))
		assert.Equal(t, 1, f.count(webLogoutPath))
	})

	t.Run("401 SESSION_INVALID keeps the entry and errors", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		entry := f.storedEntry(t)
		f.configure(func(s *webLoginServer) { s.logoutInvalid = true })

		out, err := disconnect(t, f)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not confirm that the session ended")
		assert.Contains(t, err.Error(), "the stored entry is kept")
		assert.Contains(t, err.Error(), fmt.Sprintf("cfg login --authenticator %s", f.name))
		assert.NotContains(t, out.stdout, "Disconnected")
		assert.Equal(t, entry, f.storedEntry(t), "the entry is kept")
		assert.True(t, f.isLive(entry.Token))
		assertNoSecrets(t, f.secrets(), out.all())
	})

	t.Run("401 after another process rotated the entry: second logout with the newer value", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		entry := f.storedEntry(t)
		var newer string
		f.configure(func(s *webLoginServer) {
			s.beforeLogout = func(s *webLoginServer) {
				// Another cfg process rotates the cookie and writes it back; the value the
				// disconnect sends is already past its grace.
				newer = s.rotateLocked(entry.Token)
				p := s.prior[entry.Token]
				p.until = time.Now().Add(-time.Second)
				s.prior[entry.Token] = p
				rotated := *entry
				rotated.Token = newer
				assert.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), &rotated))
			}
		})

		out, err := disconnect(t, f)
		require.NoError(t, err, out.all())
		assert.Contains(t, out.stdout, fmt.Sprintf("Disconnected authenticator %q.", f.name))
		assert.Equal(t, 2, f.count(webLogoutPath), "the second logout carried the newer value")
		var rotatedTo string // newer was written under mu
		f.configure(func(*webLoginServer) { rotatedTo = newer })
		assert.True(t, f.isRevoked(rotatedTo), "the session was ended on the controller")
		assert.Nil(t, f.storedEntry(t))
	})

	t.Run("a step-up 401 keeps the entry", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		f.configure(func(s *webLoginServer) { s.logoutStepUp = true })
		_, err := disconnect(t, f)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not confirm")
		assert.NotNil(t, f.storedEntry(t))
	})

	t.Run("tls-insecure is refused before any keychain read", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		t.Setenv("CFGMS_TLS_INSECURE", "true")
		_, err := disconnect(t, f)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--tls-insecure")
		assert.NotNil(t, f.storedEntry(t))
	})
}

// validEntry returns a usable-looking web entry of the fixture authenticator (its
// cookie is not a live session).
func (f *webLoginFixture) validEntry(t *testing.T) *sessionRecord {
	t.Helper()
	rec, err := loadRegisteredAuthenticator(context.Background(), f.name)
	require.NoError(t, err)
	return &sessionRecord{
		Kind: sessionKindWeb, Authenticator: f.name, Credential: authenticatorCredentialDigest(rec),
		Token: "cookie", CSRFToken: "csrf", ControllerURL: f.url, AbsoluteExpiry: time.Now().Add(time.Hour),
	}
}

// assertForeignRemoved runs disconnect against a stored entry the authenticator
// cannot use: it is deleted, the notice says so, and no request is sent.
func (f *webLoginFixture) assertForeignRemoved(t *testing.T, disconnect func(*testing.T, *webLoginFixture) (captured, error)) {
	t.Helper()
	out, err := disconnect(t, f)
	require.NoError(t, err, out.all())
	assert.Contains(t, out.stdout, fmt.Sprintf(
		"Removed a stored session entry of authenticator %q that it cannot use; nothing was ended on the controller.", f.name))
	_, getErr := f.sessions.GetSecret(context.Background(), authenticatorSessionKey(f.name))
	assert.ErrorIs(t, getErr, interfaces.ErrSecretNotFound, "the entry is deleted")
	requests, _, _ := f.stats()
	assert.Zero(t, requests, "no request: the entry's URL and CA are not trusted")
}

// `cfg authenticator delete` also removes the authenticator's stored session.
func TestAuthenticatorDelete_RemovesSessionEntry(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	other := &sessionRecord{Kind: sessionKindWeb, Authenticator: "agent-2", Token: "c", CSRFToken: "x"}
	require.NoError(t, storeSessionRecord(authenticatorSessionKey("agent-2"), other))
	requestsBefore, _, _ := f.stats()

	out, err := runAuthenticator(t, "", "delete", f.name, "--force")
	require.NoError(t, err, out)
	assert.Nil(t, f.storedEntry(t))
	got, err := loadSessionRecord(authenticatorSessionKey("agent-2"))
	require.NoError(t, err)
	assert.Equal(t, other, got, "another authenticator's session is untouched")
	requestsAfter, _, _ := f.stats()
	assert.Equal(t, requestsBefore, requestsAfter, "no network call")
	assertNoSecrets(t, f.secrets(), out)

	// Nothing stored: no output about it, no error.
	_, err = runAuthenticator(t, "", "delete", "agent-2", "--force")
	require.ErrorIs(t, err, errAuthenticatorNotFound)
}

// ── session record compatibility ─────────────────────────────────────────────

func TestSessionRecord_BearerCompatibility(t *testing.T) {
	var rec sessionRecord
	require.NoError(t, json.Unmarshal([]byte(`{"token":"t","session_id":"s","controller_url":"https://c","connection_name":"n","absolute_expiry":"2026-01-02T03:04:05Z"}`), &rec))
	assert.Empty(t, rec.Kind, "a record without kind is a bearer record")
	assert.Equal(t, "t", rec.Token)

	raw, err := json.Marshal(&sessionRecord{Token: "t", SessionID: "s"})
	require.NoError(t, err)
	for _, key := range []string{"kind", "authenticator", "csrf_token"} {
		assert.NotContains(t, string(raw), `"`+key+`"`)
	}
}

func TestSessionRecord_KeyedFunctions(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	key := authenticatorSessionKey("agent-1")
	assert.Equal(t, "cfgms/authenticator-session/agent-1", key)

	rec, err := loadSessionRecord(key)
	require.NoError(t, err)
	assert.Nil(t, rec)
	require.NoError(t, storeSessionRecord(key, &sessionRecord{Kind: sessionKindWeb, Token: "a"}))
	require.NoError(t, updateSessionRecord(key, func(r *sessionRecord) bool { return false }))
	rec, err = loadSessionRecord(key)
	require.NoError(t, err)
	assert.Equal(t, "a", rec.Token, "mutate returning false writes nothing")
	require.NoError(t, updateSessionRecord(key, func(r *sessionRecord) bool { r.Token = "b"; return true }))
	rec, err = loadSessionRecord(key)
	require.NoError(t, err)
	assert.Equal(t, "b", rec.Token)
	require.NoError(t, deleteSessionRecord(key))
	require.NoError(t, deleteSessionRecord(key), "deleting a missing entry is not an error")

	store.mu.Lock()
	assert.Empty(t, store.secrets)
	store.mu.Unlock()

	overrideSessionStore(t, nil)
	assert.ErrorIs(t, storeSessionRecord(key, &sessionRecord{}), errSessionStoreUnavailable)
}

// ── rotation callback ────────────────────────────────────────────────────────

func TestAPIClient_SessionCookieRotationCallback(t *testing.T) {
	srv := newWebLoginServer(t)
	srv.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rotate":
			http.SetCookie(w, &http.Cookie{Name: webSessionCookieName, Value: "rotated", Path: "/", Secure: true})
		case "/same":
			c, _ := r.Cookie(webSessionCookieName)
			http.SetCookie(w, &http.Cookie{Name: webSessionCookieName, Value: c.Value, Path: "/", Secure: true})
		case "/clear":
			http.SetCookie(w, &http.Cookie{Name: webSessionCookieName, Value: "", Path: "/", Secure: true, MaxAge: -1})
		case "/clear-maxage":
			http.SetCookie(w, &http.Cookie{Name: webSessionCookieName, Value: "x", Path: "/", Secure: true, MaxAge: -1})
		}
		w.WriteHeader(http.StatusOK)
	})
	newClient := func(t *testing.T, cb func(string) error) *APIClient {
		t.Helper()
		c, err := NewAPIClient(&APIClientConfig{
			BaseURL: srv.url, CACertPEM: []byte(srv.caPEM()), WebSession: true, DeviceKey: newTestDeviceKey(t),
			WebSessionCookie: "seed", WebCSRFToken: "csrf", OnSessionCookieRotated: cb,
		})
		require.NoError(t, err)
		return c
	}
	get := func(t *testing.T, c *APIClient, path string) {
		t.Helper()
		resp, err := c.doRequest(context.Background(), http.MethodGet, path, nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}

	t.Run("called on a changed value", func(t *testing.T) {
		var got []string
		c := newClient(t, func(v string) error { got = append(got, v); return nil })
		get(t, c, "/rotate")
		assert.Equal(t, []string{"rotated"}, got)
		assert.Equal(t, "rotated", c.sessionCookie(), "the jar holds the rotated value")
	})
	t.Run("not called on an unchanged value", func(t *testing.T) {
		var got []string
		c := newClient(t, func(v string) error { got = append(got, v); return nil })
		get(t, c, "/same")
		assert.Empty(t, got)
	})
	t.Run("not called on a clearing cookie", func(t *testing.T) {
		var got []string
		c := newClient(t, func(v string) error { got = append(got, v); return nil })
		get(t, c, "/clear")
		get(t, c, "/clear-maxage")
		assert.Empty(t, got)
	})
	t.Run("its error never fails the request", func(t *testing.T) {
		calls := 0
		c := newClient(t, func(string) error { calls++; return errors.New("keychain down") })
		get(t, c, "/rotate")
		assert.Equal(t, 1, calls)
	})
}

func TestAPIClient_WebSessionConfigValidation(t *testing.T) {
	base := "https://controller.example.test"
	cases := map[string]*APIClientConfig{
		"seed without web session":                              {BaseURL: base, WebSessionCookie: "c", WebCSRFToken: "x"},
		"callback without web session":                          {BaseURL: base, OnSessionCookieRotated: func(string) error { return nil }},
		"recovery without web session":                          {BaseURL: base, WebSessionRecovery: []func(string) bool{func(string) bool { return false }}},
		"BeforeWebSessionRequest without WebSession is refused": {BaseURL: base, BeforeWebSessionRequest: func() {}},
		"cookie without csrf":                                   {BaseURL: base, WebSession: true, WebSessionCookie: "c"},
		"csrf without cookie":                                   {BaseURL: base, WebSession: true, WebCSRFToken: "x"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NewAPIClient(cfg)
			require.Error(t, err)
		})
	}
	c, err := NewAPIClient(&APIClientConfig{BaseURL: base, WebSession: true, WebSessionCookie: "c", WebCSRFToken: "x", DeviceKey: newTestDeviceKey(t)})
	require.NoError(t, err)
	assert.Equal(t, "c", c.sessionCookie())
	assert.Equal(t, "x", c.webCSRF())
	assert.Equal(t, "x", c.cookieValue(webCSRFCookieName))
}

// ── fix round 1 ──────────────────────────────────────────────────────────────

// A stored session is bound to the authenticator registration it was created with: an
// entry stored before the name was enrolled again (other user handle) or re-created
// (other credential ID) is ignored and deleted, and the command logs in.
func TestAuthenticatorSession_BoundToRegisteredCredential(t *testing.T) {
	cases := map[string]func(rec *authenticatorRecord){
		"re-enrolled for another account": func(rec *authenticatorRecord) { rec.UserHandle = []byte("another-user-handle") },
		"re-created with another key":     func(rec *authenticatorRecord) { rec.CredentialID = []byte("another-credential-id") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			f.cfgLogin(t)
			entry := f.storedEntry(t)
			rec, err := loadRegisteredAuthenticator(context.Background(), f.name)
			require.NoError(t, err)
			assert.Equal(t, authenticatorCredentialDigest(rec), entry.Credential, "the entry names the registration")
			other := *rec
			mutate(&other)
			entry.Credential = authenticatorCredentialDigest(&other) // stored under the other registration
			require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))

			s, err := openAuthenticatorSession(context.Background(), f.name, "", false, "")
			require.NoError(t, err)
			assert.Nil(t, s.storedEntry(), "never used")
			assert.Nil(t, f.storedEntry(t), "deleted on load")

			require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), entry))
			out, err := runProbeCommand(t, "")
			require.NoError(t, err, out.all())
			assert.Equal(t, 2, f.count(webLoginFinishPath), "the command logs in")
			assert.Equal(t, 1, f.count(webLoginCommandPath), "one request: the foreign entry's cookie was never tried first")
			assert.Equal(t, authenticatorCredentialDigest(rec), f.storedEntry(t).Credential)
		})
	}
}

func TestAuthenticatorCredentialDigest_LengthPrefixed(t *testing.T) {
	a := &authenticatorRecord{CredentialID: []byte("ab"), UserHandle: []byte("c")}
	b := &authenticatorRecord{CredentialID: []byte("a"), UserHandle: []byte("bc")}
	assert.NotEqual(t, authenticatorCredentialDigest(a), authenticatorCredentialDigest(b))
	assert.Len(t, authenticatorCredentialDigest(a), 64)
}

// Concurrent requests on one client against the rotating server: the entry ends with
// the client's current cookie, which is live (callbacks never write an older value).
func TestAuthenticatorSession_ConcurrentRotationKeepsNewestCookie(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)

	const workers, perWorker = 8, 5
	errs := make(chan error, workers*perWorker)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				errs <- probeRequest(io.Discard, client)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	entry := f.storedEntry(t)
	assert.Equal(t, client.sessionCookie(), entry.Token, "the entry holds the client's current cookie")
	assert.True(t, f.isLive(entry.Token), "and it is the session's current value")
	assert.Equal(t, 1, f.count(webLoginFinishPath))
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath), "no request carried a refused value")
}

// A second `cfg login --authenticator` ends the session it replaces; a failing logout
// of the replaced session only warns.
func TestAuthenticatorLoginCmd_EndsReplacedSession(t *testing.T) {
	t.Run("ends session 1", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		first := f.storedEntry(t)

		out := f.cfgLogin(t)
		assert.Empty(t, out.warn)
		second := f.storedEntry(t)
		assert.NotEqual(t, first.CSRFToken, second.CSRFToken, "the entry holds session 2")
		assert.Equal(t, 1, f.count(webLogoutPath))
		assert.Equal(t, []bool{true}, f.logoutCSRFs())
		assert.False(t, f.isLive(first.Token), "session 1 is ended")
		assert.True(t, f.isLive(second.Token))
	})
	t.Run("session 1 already ended is silent", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		f.revoke(f.storedEntry(t).Token)
		out := f.cfgLogin(t)
		assert.Empty(t, out.warn)
		assert.True(t, f.isLive(f.storedEntry(t).Token))
	})
	t.Run("a failing logout only warns", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		first := f.storedEntry(t)
		f.configure(func(s *webLoginServer) { s.failLogout = true })

		out := f.cfgLogin(t) // requires success
		assert.Contains(t, out.warn, "Warning: could not end the web session on the controller (logout returned status 500)")
		second := f.storedEntry(t)
		assert.NotEqual(t, first.CSRFToken, second.CSRFToken, "the new entry is kept")
		assert.True(t, f.isLive(second.Token))
		assertNoSecrets(t, f.secrets(), out.all())
	})
}

// Once a re-sent request answered a presence challenge, its result is final: no
// further recovery step (no login) runs for that request.
func TestAuthenticatorSession_OnePresenceCeremonyPerRequest(t *testing.T) {
	pc := newPresenceController(t)
	pc.f.cfgLogin(t)
	stale := pc.authenticatorClient(t)
	// Another process rotates the entry while the guarded request is on its way: the
	// stale value is refused, the re-send after adopting the entry meets the challenge.
	pc.f.rotateEntryBeforeNextCommand(t)
	pc.setRejectTokenPlain(true) // the guarded route answers the token with an ordinary 401

	resp, err := guardedRequest(stale, guardedPresencePath, `{"reason":"approve"}`)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "the step-up result is returned")
	assert.GreaterOrEqual(t, pc.f.unauthorizedCount(guardedPresencePath), 1, "the stale session was refused on the guarded route first")
	_, presenceFinishes, _, _, _ := pc.snapshot()
	assert.Equal(t, 1, presenceFinishes, "one presence ceremony")
	assert.Equal(t, 1, pc.f.count(webLoginFinishPath), "no login after the presence ceremony")
}

// CFGMS_TLS_INSECURE=true is refused on the authenticator path even when the command
// passes a false flag value.
func TestAuthenticatorSession_EnvTLSInsecureRefused(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	t.Setenv("CFGMS_TLS_INSECURE", "true")
	_, err := runProbeCommand(t, "") // passes tlsInsecure=false
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--tls-insecure")
	requests, _, _ := f.stats()
	assert.Zero(t, requests)
}

// failingDeleteStore is an in-memory store whose deletes fail.
type failingDeleteStore struct{ *testSessionStore }

func (failingDeleteStore) DeleteSecret(context.Context, string) error {
	return errors.New("keychain delete refused\nINJECTED")
}

// `cfg authenticator delete` warns, sanitized, when the session entry cannot be
// removed, and still succeeds.
func TestAuthenticatorDelete_SessionEntryRemovalFailureWarns(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	overrideSessionStore(t, failingDeleteStore{newTestSessionStore()})
	out, err := runAuthenticator(t, "", "delete", f.name, "--force")
	require.NoError(t, err, out)
	assert.Contains(t, out, fmt.Sprintf("Warning: could not remove the stored session of authenticator %q: ", f.name))
	assert.Contains(t, out, "keychain delete refused")
	assert.NotContains(t, out, "\nINJECTED")
	assert.Contains(t, out, fmt.Sprintf("Authenticator %q deleted.", f.name))
}

// ── fix round 2 ──────────────────────────────────────────────────────────────

// directSession logs in without storing and returns the web record of the new
// session, as another cfg process would hold it.
func (f *webLoginFixture) directSession(t *testing.T) *sessionRecord {
	t.Helper()
	s, err := openAuthenticatorSession(context.Background(), f.name, "", false, "")
	require.NoError(t, err)
	client, expiry, err := s.login(context.Background())
	require.NoError(t, err)
	// As a second process stores it (storeBoundSession): the key item first; the test
	// writes the record when that process's write is meant to land.
	require.NoError(t, storeDeviceKey(client.currentDeviceKey()))
	return s.record(client, expiry)
}

// The logout of a session that could not be stored is sent exactly once on the reuse
// client: a 401 never runs recovery, so it never adopts and logs out the session
// another cfg process stored in the shared entry.
func TestAuthenticatorSession_LogoutNeverRecovers(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	f.revoke(f.storedEntry(t).Token)

	// The re-login's store write fails: its closer is registered on the reuse client.
	overrideSessionStore(t, failingWriteStore{f.sessions})
	var warn lockedWriter
	var warnBuf bytes.Buffer
	warn.w = &warnBuf
	origWarn := webSessionWarnWriter
	webSessionWarnWriter = &warn
	t.Cleanup(func() { webSessionWarnWriter = origWarn })
	require.NoError(t, probeRequest(io.Discard, client))
	require.Contains(t, warnBuf.String(), "could not store the session")

	// Another process stores its own session in the entry meanwhile.
	overrideSessionStore(t, f.sessions)
	other := f.directSession(t)
	require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), other))
	// The reuse client's session has ended on the controller: its logout answers 401.
	own := client.sessionCookie()
	f.revoke(own)
	logoutsBefore := f.count(webLogoutPath)

	closeWebSessions()

	assert.Equal(t, logoutsBefore+1, f.count(webLogoutPath), "exactly one logout request")
	logoutCookies := f.cookiesOf(&f.logoutCookies)
	require.Equal(t, logoutsBefore+1, len(logoutCookies))
	assert.True(t, own == logoutCookies[logoutsBefore], "the logout carried the client's own session")
	assert.False(t, other.Token == logoutCookies[logoutsBefore], "not the session the other process stored")
	assert.True(t, f.isLive(other.Token), "the other process's session stays live")
	assert.Equal(t, other, f.storedEntry(t), "its entry is unchanged")
	assert.Contains(t, warnBuf.String(), "logout returned status 401")
}

// The entry is deleted after the logout only while it still holds the session that
// was ended: a command that logged in again meanwhile keeps its new session.
func TestAuthenticatorDisconnect_KeepsEntryReplacedDuringLogout(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	first := f.storedEntry(t)
	second := f.directSession(t)
	f.configure(func(s *webLoginServer) {
		s.beforeLogout = func(*webLoginServer) {
			assert.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), second))
		}
	})

	authenticatorSelection = ""
	out, err := runRoot(t, "disconnect", "--authenticator", f.name)
	require.NoError(t, err, out.all())
	assert.Contains(t, out.stdout, fmt.Sprintf("Disconnected authenticator %q.", f.name))
	assert.False(t, f.isLive(first.Token), "session 1 is ended")
	assert.True(t, f.isLive(second.Token), "session 2 is live")
	assert.Equal(t, second, f.storedEntry(t), "the entry still holds session 2")
}

// The code of a logout 401 is read from at most maxWebLoginErrorBytes: an oversized
// answer is an "other 401" (entry kept, error), not "already ended".
func TestAuthenticatorDisconnect_OversizedLogoutAnswer(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	body := `{"error":{"message":"` + strings.Repeat("x", 2*maxWebLoginErrorBytes) + `","code":"SESSION_REVOKED"}}`
	f.configure(func(s *webLoginServer) { s.logoutBody = body })

	err := webLogoutAgainst(t, f)
	assert.False(t, errors.Is(err, errWebSessionAlreadyEnded), "the code past the limit is not read")
	assert.True(t, isLogoutUnauthorized(err))

	authenticatorSelection = ""
	_, err = runRoot(t, "disconnect", "--authenticator", f.name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not confirm that the session ended")
	assert.NotNil(t, f.storedEntry(t), "the entry is kept")
}

// webLogoutAgainst sends one logout with the stored entry's session.
func webLogoutAgainst(t *testing.T, f *webLoginFixture) error {
	t.Helper()
	s, err := openAuthenticatorSession(context.Background(), f.name, "", false, "")
	require.NoError(t, err)
	return s.logout(f.storedEntry(t))
}

// ── a 401 is session recovery only for a session-invalid code ────────────────

// storedRaw returns the raw string stored under the authenticator's key.
func (f *webLoginFixture) storedRaw() string {
	f.sessions.mu.Lock()
	defer f.sessions.mu.Unlock()
	return f.sessions.secrets[authenticatorSessionKey(f.name)]
}

// [REQUIRED TEST] A 401 whose code is not a session-invalid code (other code, no code,
// unreadable or oversized envelope) reaches the caller unchanged and costs the stored
// session nothing: no adopt, no re-send, no login, no logout, entry untouched.
func TestAuthenticatorSession_NonSessionUnauthorizedNoRelogin(t *testing.T) {
	cases := []struct{ name, body string }{
		{"CERTIFICATE_AUTH_REQUIRED", codeEnvelope("CERTIFICATE_AUTH_REQUIRED", "Renewal requires authentication via the certificate being renewed")},
		{"TOKEN_INVALID", codeEnvelope("TOKEN_INVALID", "Token is not valid")},
		{"non-JSON body", "<html>unauthorized</html>"},
		{"JSON without a code", `{"error":"x"}`},
		{"session code after more than 4096 bytes", `{"error":{"message":"` + strings.Repeat("p", 2*maxWebLoginErrorBytes) + `","code":"SESSION_REVOKED"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			f.cfgLogin(t)
			f.configure(refuseCommands(tc.body, -1))
			before := f.storedRaw()
			require.NotEmpty(t, before)

			client, err := requireSessionOrBundleClient("", false, "")
			require.NoError(t, err)
			resp, err := client.doRequest(context.Background(), http.MethodPost, webLoginCommandPath, strings.NewReader(`{"name":"x"}`))
			require.NoError(t, err)
			got, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			assert.Equal(t, tc.body, string(got), "the body comes back byte for byte")
			assert.Equal(t, refusalChallenge, resp.Header.Get("WWW-Authenticate"), "the header comes back too")
			assert.Equal(t, 1, f.count(webLoginCommandPath), "no re-send")

			out, err := runProbeCommand(t, "")
			require.Error(t, err, out.all())
			assert.Equal(t, 2, f.count(webLoginCommandPath), "exactly one request for the command")
			assert.Equal(t, 1, f.count(webLoginFinishPath), "no login after cfg login")
			assert.Zero(t, f.count(webLogoutPath))
			assert.Equal(t, before, f.storedRaw(), "the stored entry is untouched")
			assert.NotContains(t, out.all(), "logged in again")
		})
	}

	t.Run("adopt step is gated too", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		stale, err := requireSessionOrBundleClient("", false, "")
		require.NoError(t, err)
		f.rotateEntryBeforeNextCommand(t) // another process rotates the entry while the request is on its way
		body := codeEnvelope("CERTIFICATE_AUTH_REQUIRED", "Renewal requires authentication via the certificate being renewed")
		f.configure(refuseCommands(body, -1))
		cookie, requests := stale.sessionCookie(), f.count(webLoginCommandPath)

		err = probeRequest(io.Discard, stale)
		require.Error(t, err)
		require.False(t, cookie == f.storedEntry(t).Token, "the entry held a newer value to adopt")
		assert.Equal(t, 1, f.unauthorizedCount(webLoginCommandPath), "the request was refused with the non-session code")
		assert.Equal(t, requests+1, f.count(webLoginCommandPath), "one request, no re-send with an adopted session")
		assert.Equal(t, cookie, stale.sessionCookie(), "nothing adopted")
		assert.Equal(t, 1, f.count(webLoginFinishPath))
	})
}

// [REQUIRED TEST] A fresh login after a session-invalid 401 logs out the session it
// replaces, with the old cookie and CSRF token, before the new session is stored.
func TestAuthenticatorSession_ReloginLogsOutReplacedSession(t *testing.T) {
	// recordCSRFAtLogout notes, at the logout, the CSRF token the entry still holds.
	recordCSRFAtLogout := func(f *webLoginFixture, seen *[]string) {
		f.configure(func(s *webLoginServer) {
			s.beforeLogout = func(*webLoginServer) { // runs under mu: read the store directly
				if rec, err := loadSessionRecord(authenticatorSessionKey(f.name)); err == nil && rec != nil {
					*seen = append(*seen, rec.CSRFToken)
				}
			}
		})
	}
	// Each session-invalid code leads to one fresh login and one logout of the session
	// the entry held; arrange returns that session as the entry holds it.
	cases := []struct {
		code    string
		arrange func(t *testing.T, f *webLoginFixture) *sessionRecord
		ended   bool // the session is reported revoked by the controller afterwards
	}{
		{"SESSION_REVOKED", func(t *testing.T, f *webLoginFixture) *sessionRecord {
			old := f.storedEntry(t)
			f.revoke(old.Token)
			return old
		}, true},
		{"SESSION_EXPIRED", func(t *testing.T, f *webLoginFixture) *sessionRecord {
			first := f.storedEntry(t)
			out, err := runProbeCommand(t, "") // rotates the cookie away from first.Token
			require.NoError(t, err, out.all())
			require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), first)) // the entry holds the stale value
			f.expireGrace()
			// The session stays live under its rotated value: the logout carries the
			// stale value and is answered 401 SESSION_EXPIRED, which ends nothing.
			return first
		}, false},
		{"INVALID_SESSION_TOKEN", func(t *testing.T, f *webLoginFixture) *sessionRecord {
			f.configure(refuseCommands(codeEnvelope("INVALID_SESSION_TOKEN", "Invalid session token"), 1))
			return f.storedEntry(t)
		}, true},
		{"AUTHENTICATION_REQUIRED", func(t *testing.T, f *webLoginFixture) *sessionRecord {
			f.configure(refuseCommands(codeEnvelope("AUTHENTICATION_REQUIRED", "Authentication required"), 1))
			return f.storedEntry(t)
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			f.cfgLogin(t)
			old := tc.arrange(t, f)
			finishes, logouts := f.count(webLoginFinishPath), f.count(webLogoutPath)
			var seen []string
			recordCSRFAtLogout(f, &seen)

			out, err := runProbeCommand(t, "")
			require.NoError(t, err, out.all())
			assert.Equal(t, logouts+1, f.count(webLogoutPath), "exactly one logout")
			assert.Equal(t, finishes+1, f.count(webLoginFinishPath), "one fresh login")
			assert.Equal(t, old.Token, f.cookiesOf(&f.logoutCookies)[logouts], "the logout carried the old cookie")
			assert.Equal(t, []string{old.CSRFToken}, seen, "the entry still held the old session at the logout")
			assert.Contains(t, out.stdout, "command ok")
			assert.NotContains(t, out.all(), "Warning:", "a logout answered 401 SESSION_EXPIRED or SESSION_REVOKED is silent")
			assert.Contains(t, out.all(), fmt.Sprintf("session %s: logged in again with authenticator %q", tc.code, f.name))
			entry := f.storedEntry(t)
			assert.NotEqual(t, old.CSRFToken, entry.CSRFToken, "the new session is stored")
			assert.True(t, f.isLive(entry.Token), "the new session is live")
			if tc.ended {
				// A refusal does not rotate the cookie, so old.Token is the session's current value.
				assert.True(t, f.isRevoked(old.Token), "the controller reports the old session revoked")
			}
			if tc.code == "INVALID_SESSION_TOKEN" || tc.code == "AUTHENTICATION_REQUIRED" {
				assert.Equal(t, []bool{true}, f.logoutCSRFs(), "the logout of the live session carried its CSRF token and succeeded")
			}
		})
	}

	t.Run("a failed logout is reported", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		f.cfgLogin(t)
		old := f.storedEntry(t)
		f.configure(func(s *webLoginServer) { delete(s.live, old.Token) }) // unknown, not revoked

		out, err := runProbeCommand(t, "")
		require.NoError(t, err, out.all())
		assert.Equal(t, 1, f.count(webLogoutPath))
		assert.Equal(t, 2, f.count(webLoginFinishPath))
		assert.Contains(t, out.stdout, "command ok")
		assert.Contains(t, out.all(), "Warning: could not end the web session on the controller")
		assert.Contains(t, out.all(), "session INVALID_SESSION_TOKEN: logged in again")
	})
}

// storeHook is a session store that, after the first write under key, runs after.
type storeHook struct {
	*testSessionStore
	key   string
	mu    sync.Mutex
	armed bool
	wrote string // the record cfg wrote under key
	after func()
}

func (h *storeHook) StoreSecret(ctx context.Context, req *interfaces.SecretRequest) error {
	if err := h.testSessionStore.StoreSecret(ctx, req); err != nil {
		return err
	}
	h.mu.Lock()
	fire := h.armed && req.Key == h.key
	if fire {
		h.armed = false
		h.wrote = req.Value
	}
	h.mu.Unlock()
	if fire {
		h.after()
	}
	return nil
}

// [REQUIRED TEST] A second cfg process whose login is stored right after ours wins:
// our just-created session is logged out and the stored one is adopted by the client.
func TestAuthenticatorSession_ConcurrentReloginAdoptsStored(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	old := f.storedEntry(t)
	other := f.directSession(t) // the second process's session, a real login
	key := authenticatorSessionKey(f.name)

	hook := &storeHook{testSessionStore: f.sessions, key: key}
	hook.after = func() {
		assert.NoError(t, storeSessionRecord(key, other))
	}
	overrideSessionStore(t, hook)
	f.revoke(old.Token)
	hook.mu.Lock()
	hook.armed = true
	hook.mu.Unlock()

	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	out, err := captureCommand(t, func(io.Writer) error {
		if err := probeRequest(io.Discard, client); err != nil {
			return err
		}
		return probeRequest(io.Discard, client)
	})
	require.NoError(t, err, out.all())

	hook.mu.Lock()
	wrote := hook.wrote
	hook.mu.Unlock()
	require.NotEmpty(t, wrote)
	var created sessionRecord
	require.NoError(t, json.Unmarshal([]byte(wrote), &created))
	assert.True(t, f.isRevoked(created.Token), "the session just created is logged out")
	assert.NotEqual(t, other.CSRFToken, created.CSRFToken)
	assert.Equal(t, other.CSRFToken, f.storedEntry(t).CSRFToken, "the entry holds the other session")
	cookies := f.cookiesOf(&f.commandCookie)
	require.Len(t, cookies, 3, "the refused request, its re-send, the second request")
	assert.Equal(t, old.Token, cookies[0])
	assert.Equal(t, other.Token, cookies[1], "the request after recovery carried the stored session")
	assert.Equal(t, other.CSRFToken, f.csrfOfCookie(cookies[1]), "the re-send belongs to the stored session")
	assert.Equal(t, other.CSRFToken, f.csrfOfCookie(cookies[2]), "the second request belongs to the stored session")
	assert.Contains(t, out.all(), fmt.Sprintf("session SESSION_REVOKED: another cfg process logged in again with authenticator %q, its stored session is used", f.name))
	assert.Equal(t, 2, f.count(webLogoutPath), "the replaced session, then the one just created")
	assert.Equal(t, 3, f.count(webLoginFinishPath), "cfg login, the other session, the re-login")
}

// A second cfg process whose login is stored while ours runs keeps its
// entry: the re-login finds a session in the entry that is not the refused one, so it
// neither logs that session out nor overwrites it; it logs out its own new session and
// adopts the stored one.
func TestAuthenticatorSession_ReloginYieldsToSessionStoredDuringLogin(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	old := f.storedEntry(t)
	other := f.directSession(t) // the second process's session, a real login
	key := authenticatorSessionKey(f.name)
	f.revoke(old.Token)
	f.configure(func(s *webLoginServer) {
		s.beforeFinish = func(*webLoginServer) { // under mu: the other process stores its login
			assert.NoError(t, storeSessionRecord(key, other))
		}
	})

	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	out, err := captureCommand(t, func(io.Writer) error {
		if err := probeRequest(io.Discard, client); err != nil {
			return err
		}
		return probeRequest(io.Discard, client)
	})
	require.NoError(t, err, out.all())

	logoutCookies := f.cookiesOf(&f.logoutCookies)
	require.Len(t, logoutCookies, 1, "exactly one logout")
	created := logoutCookies[0]
	assert.NotEqual(t, old.Token, created, "not the refused session")
	assert.NotEqual(t, other.Token, created, "not the stored session")
	assert.True(t, f.isRevoked(created), "the session the re-login created is revoked")
	assert.Equal(t, other.CSRFToken, f.csrfOfCookie(other.Token), "the stored session is still live")
	assert.Equal(t, other.CSRFToken, f.storedEntry(t).CSRFToken, "the entry was never overwritten")
	cookies := f.cookiesOf(&f.commandCookie)
	require.Len(t, cookies, 3, "the refused request, its re-send, the second request")
	assert.Equal(t, other.Token, cookies[1], "the re-send carried the stored session")
	assert.Equal(t, other.CSRFToken, f.csrfOfCookie(cookies[2]), "the second request belongs to the stored session")
	assert.Contains(t, out.all(), fmt.Sprintf("session SESSION_REVOKED: another cfg process logged in again with authenticator %q, its stored session is used", f.name))
	assert.NotContains(t, out.all(), "Warning:")
	assert.Equal(t, 3, f.count(webLoginFinishPath), "cfg login, the other session, the re-login")
}

// ── the read of the stored entry before each request ─────────────────────────

// onNextCommand arms fn as the server's one-shot beforeCommand hook and returns a
// channel that is closed once fn ran. fn runs under the server lock.
func (f *webLoginFixture) onNextCommand(fn func(s *webLoginServer)) <-chan struct{} {
	ran := make(chan struct{})
	f.configure(func(s *webLoginServer) {
		s.beforeCommand = func(s *webLoginServer) {
			fn(s)
			close(ran)
		}
	})
	return ran
}

// requireRan fails the test when the hook behind ran has not run.
func requireRan(t *testing.T, ran <-chan struct{}) {
	t.Helper()
	select {
	case <-ran:
	default:
		t.Fatal("the request never reached the command hook")
	}
}

// rotateEntryBeforeNextCommand stages another cfg process that rotates the session and
// writes the new value to the entry while this client's next request is on its way:
// when the request arrives (after the client's read of the entry), the session's
// current value is rotated, the entry gets the new value and every rotated-away value
// is past its grace window. The arriving request carries the old value and is
// answered 401 SESSION_EXPIRED.
func (f *webLoginFixture) rotateEntryBeforeNextCommand(t *testing.T) {
	t.Helper()
	key := authenticatorSessionKey(f.name)
	f.onNextCommand(func(s *webLoginServer) {
		entry, err := loadSessionRecord(key)
		if !assert.NoError(t, err) || !assert.NotNil(t, entry) {
			return
		}
		entry.Token = s.rotateLocked(entry.Token)
		assert.NoError(t, storeSessionRecord(key, entry))
		s.expireGraceLocked()
	})
}

// replaceEntryBeforeNextCommand stages another cfg process that stores its own session
// next in the entry while this client's next request is on its way. With endHeld the
// session the entry held before is ended on the controller at the same moment.
func (f *webLoginFixture) replaceEntryBeforeNextCommand(t *testing.T, next *sessionRecord, endHeld bool) {
	t.Helper()
	key := authenticatorSessionKey(f.name)
	f.onNextCommand(func(s *webLoginServer) {
		held, err := loadSessionRecord(key)
		if !assert.NoError(t, err) || !assert.NotNil(t, held) {
			return
		}
		assert.NoError(t, storeSessionRecord(key, next))
		if endHeld {
			current := held.Token
			if c, _, code := s.resolve(held.Token); code == "" {
				current = c
			}
			s.revoked[current] = true
			delete(s.live, current)
		}
	})
}

// reuseClient logs in with `cfg login --authenticator` and builds the client of one
// cfg process from the stored entry.
func (f *webLoginFixture) reuseClient(t *testing.T) *APIClient {
	t.Helper()
	f.cfgLogin(t)
	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	return client
}

// lastCommandCookie is the session cookie value the last command request carried.
func (f *webLoginFixture) lastCommandCookie(t *testing.T) string {
	t.Helper()
	cookies := f.cookiesOf(&f.commandCookie)
	require.NotEmpty(t, cookies, "no command request")
	return cookies[len(cookies)-1]
}

// captureWarnings sends the web-session notices to a buffer until the test ends.
func captureWarnings(t *testing.T) *lockedWriter {
	t.Helper()
	w := &lockedWriter{w: &bytes.Buffer{}}
	orig := webSessionWarnWriter
	webSessionWarnWriter = w
	t.Cleanup(func() { webSessionWarnWriter = orig })
	return w
}

// clientWaitTimeout bounds every wait of a test on goroutines that send through a
// client, so that a client that deadlocks fails the test instead of hanging it.
const clientWaitTimeout = 10 * time.Second

// receiveWithin returns the next value from ch (the zero value once ch is closed) and
// fails the test when none arrives within clientWaitTimeout. Call it from the test
// goroutine only.
func receiveWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(clientWaitTimeout):
		t.Fatalf("%s did not finish within %s: the client may be deadlocked", what, clientWaitTimeout)
		var zero T
		return zero
	}
}

// [REQUIRED TEST] A client whose value another cfg process rotated away (past its grace
// window) sends the value that process wrote to the entry: one request, no 401, no
// login.
func TestAuthenticatorSession_SendsEntryValueRotatedByAnotherProcess(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	stale, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	out, err := runProbeCommand(t, "") // another process rotates the entry
	require.NoError(t, err, out.all())
	f.expireGrace()

	stored, requests := f.storedEntry(t).Token, f.count(webLoginCommandPath)
	require.False(t, stale.sessionCookie() == stored, "the client holds a value another process rotated away")
	require.NoError(t, probeRequest(io.Discard, stale))
	assert.Equal(t, requests+1, f.count(webLoginCommandPath), "exactly one request")
	assert.True(t, stored == f.lastCommandCookie(t), "the request carried the value the entry held")
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath), "no request was refused")
	assert.Equal(t, 1, f.count(webLoginFinishPath), "no login")
}

// [REQUIRED TEST] Eight cfg processes of one authenticator, each with its own client,
// send a request at the same moment, five rounds, every rotated-away value past its
// grace window between rounds: every request succeeds and none is refused.
func TestAuthenticatorSession_ParallelProcessesSendNoRotatedAwayCookie(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	const processes, rounds = 8, 5
	clients := make([]*APIClient, processes)
	for i := range clients {
		client, err := requireSessionOrBundleClient("", false, "")
		require.NoError(t, err)
		clients[i] = client
	}

	var failures []error
	refused := make([]int, rounds) // 401 answers of the command endpoint in each round
	for round := 0; round < rounds; round++ {
		before := f.unauthorizedCount(webLoginCommandPath)
		start := make(chan struct{})
		errs := make(chan error, processes)
		var wg sync.WaitGroup
		for _, client := range clients {
			wg.Add(1)
			go func(client *APIClient) {
				defer wg.Done()
				<-start
				if err := probeRequest(io.Discard, client); err != nil {
					errs <- fmt.Errorf("round %d: %w", round+1, err)
				}
			}(client)
		}
		close(start)
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		receiveWithin(t, done, fmt.Sprintf("round %d of the parallel requests", round+1))
		close(errs)
		for err := range errs {
			failures = append(failures, err)
		}
		refused[round] = f.unauthorizedCount(webLoginCommandPath) - before
		f.expireGrace()
	}
	assert.Empty(t, failures, "every request succeeded")
	assert.Equal(t, make([]int, rounds), refused, "no request carried a rotated-away value, in any round")
	assert.Equal(t, processes*rounds, f.count(webLoginCommandPath), "one request each, no re-send")
	assert.Equal(t, 1, f.count(webLoginFinishPath), "no login")
}

// [REQUIRED TEST] A value the client held before is never taken back from the entry:
// after an older value of its session is written to the entry late, the client sends
// its newer value. The older value is past its grace window, so a client that moved
// back would be refused.
func TestAuthenticatorSession_NeverAdoptsAValueItAlreadyHeld(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	f.cfgLogin(t)
	client, err := requireSessionOrBundleClient("", false, "")
	require.NoError(t, err)
	first := f.storedEntry(t)

	require.NoError(t, probeRequest(io.Discard, client))
	newer := client.sessionCookie()
	require.False(t, first.Token == newer, "the first request rotated the value")
	require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), first)) // a late write of the older value
	f.expireGrace()

	require.NoError(t, probeRequest(io.Discard, client))
	cookies := f.cookiesOf(&f.commandCookie)
	require.Equal(t, 2, len(cookies), "one request each, no re-send")
	assert.True(t, newer == cookies[1], "the second request carried the value the client held after the first")
	assert.False(t, first.Token == cookies[1], "not the older value from the entry")
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath))
	assert.Equal(t, 1, f.count(webLoginFinishPath), "no login")
}

// When the read before the request finds nothing it may adopt (keychain unavailable,
// missing entry, foreign entry including an undecodable one, expired entry), the request carries the value the client
// already held, and the read neither deletes nor writes the entry.
func TestAuthenticatorSession_ReadBeforeRequestKeepsHeldValue(t *testing.T) {
	key := authenticatorSessionKey("agent-1")
	// sendsHeld sends one request and asserts it carried held and succeeded.
	sendsHeld := func(t *testing.T, f *webLoginFixture, client *APIClient, held string) {
		t.Helper()
		requests := f.count(webLoginCommandPath)
		require.NoError(t, probeRequest(io.Discard, client))
		assert.Equal(t, requests+1, f.count(webLoginCommandPath), "one request")
		assert.True(t, held == f.lastCommandCookie(t), "the request carried the value the client held")
		assert.Zero(t, f.unauthorizedCount(webLoginCommandPath))
		assert.Equal(t, 1, f.count(webLoginFinishPath), "no login")
	}

	t.Run("keychain unavailable", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		client := f.reuseClient(t)
		held := client.sessionCookie()
		out, err := runProbeCommand(t, "") // another process rotates the entry; held stays in grace
		require.NoError(t, err, out.all())
		require.False(t, held == f.storedEntry(t).Token, "the entry holds a newer value")
		overrideSessionStore(t, nil) // the keychain is gone: the entry cannot be read

		sendsHeld(t, f, client, held)
	})

	t.Run("entry missing", func(t *testing.T) {
		f := newWebLoginFixture(t, nil)
		client := f.reuseClient(t)
		held := client.sessionCookie()
		require.NoError(t, deleteSessionRecord(key))
		ran := f.onNextCommand(func(*webLoginServer) {
			_, getErr := f.sessions.GetSecret(context.Background(), key)
			assert.ErrorIs(t, getErr, interfaces.ErrSecretNotFound, "the read did not recreate the entry")
		})

		sendsHeld(t, f, client, held)
		requireRan(t, ran)
		assert.Nil(t, f.storedEntry(t), "the write-back does not recreate a missing entry either")
	})

	foreign := map[string]func(t *testing.T, f *webLoginFixture){
		"foreign entry: another registration": func(t *testing.T, f *webLoginFixture) {
			entry := f.validEntry(t)
			entry.Credential = strings.Repeat("0", 64)
			require.NoError(t, storeSessionRecord(key, entry))
		},
		"foreign entry: undecodable": func(t *testing.T, f *webLoginFixture) {
			require.NoError(t, f.sessions.StoreSecret(context.Background(), &interfaces.SecretRequest{Key: key, Value: "{not json"}))
		},
		"entry past its absolute expiry holding another value": func(t *testing.T, f *webLoginFixture) {
			out, err := runProbeCommand(t, "") // another process rotates the entry
			require.NoError(t, err, out.all())
			entry := f.storedEntry(t)
			entry.AbsoluteExpiry = time.Now().Add(-time.Minute)
			require.NoError(t, storeSessionRecord(key, entry))
		},
	}
	for name, arrange := range foreign {
		t.Run(name, func(t *testing.T) {
			f := newWebLoginFixture(t, nil)
			client := f.reuseClient(t)
			held := client.sessionCookie()
			arrange(t, f)
			raw := f.storedRaw()
			require.NotEmpty(t, raw)
			ran := f.onNextCommand(func(*webLoginServer) {
				assert.True(t, raw == f.storedRaw(), "the entry is still there, byte-identical, when the request arrives")
			})

			sendsHeld(t, f, client, held)
			requireRan(t, ran)
			assert.NotEmpty(t, f.storedRaw(), "the entry is not deleted")
		})
	}
}

// The read before the request never writes or deletes the entry, also when the client
// adopts the newer value it finds there.
func TestAuthenticatorSession_ReadBeforeRequestNeverWrites(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	client := f.reuseClient(t)
	held := client.sessionCookie()
	out, err := runProbeCommand(t, "") // another process rotates the entry
	require.NoError(t, err, out.all())
	newer := f.storedEntry(t).Token
	require.False(t, held == newer, "the entry holds a newer value")

	// From here on the hook records the first write under the key.
	key := authenticatorSessionKey(f.name)
	hook := &storeHook{testSessionStore: f.sessions, key: key, armed: true, after: func() {}}
	overrideSessionStore(t, hook)
	raw := f.storedRaw()
	require.NotEmpty(t, raw)
	ran := f.onNextCommand(func(*webLoginServer) { // under the server lock: no fixture helper that locks it
		hook.mu.Lock()
		wrote := hook.wrote
		hook.mu.Unlock()
		assert.True(t, wrote == "", "no write between the start of the request and its arrival")
		assert.True(t, raw == f.storedRaw(), "the entry is still there, byte-identical, when the request arrives")
	})
	require.NoError(t, probeRequest(io.Discard, client))
	requireRan(t, ran)
	assert.True(t, newer == f.lastCommandCookie(t), "the client adopted the newer value")
	hook.mu.Lock()
	wrote := hook.wrote
	hook.mu.Unlock()
	assert.True(t, wrote != "", "the hook sees writes: the write-back after the answer was recorded")
}

// A newer session that replaced the entry is adopted before the request: the POST
// carries session 2's cookie and CSRF token, one request, no 401, no login.
func TestAuthenticatorSession_AdoptsReplacedSessionBeforeRequest(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	stale := f.reuseClient(t)
	first := f.storedEntry(t)
	f.cfgLogin(t) // another process logs in again: session 2 replaces session 1
	second := f.storedEntry(t)
	require.False(t, first.CSRFToken == second.CSRFToken, "the entry holds another session")

	require.NoError(t, probeRequest(io.Discard, stale), "the POST carries session 2's CSRF token")
	cookies := f.cookiesOf(&f.commandCookie)
	require.Equal(t, 1, len(cookies), "exactly one request")
	assert.True(t, second.Token == cookies[0], "the request carried session 2's stored value")
	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath))
	assert.Equal(t, 2, f.count(webLoginFinishPath), "the two cfg logins, none by the stale client")
}

// A client that holds a session of its own that could not be stored keeps sending
// it: the session another process stores in the entry is not taken over, stays live
// and its entry unchanged.
func TestAuthenticatorSession_NotStoredSessionIsNotSwapped(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	client := f.reuseClient(t)
	f.revoke(f.storedEntry(t).Token)
	warn := captureWarnings(t)

	overrideSessionStore(t, failingWriteStore{f.sessions}) // the re-login cannot be stored
	require.NoError(t, probeRequest(io.Discard, client))
	warn.mu.Lock()
	notice := warn.w.(*bytes.Buffer).String()
	warn.mu.Unlock()
	require.Contains(t, notice, "could not store the session")
	own := client.webCSRF()

	overrideSessionStore(t, f.sessions)
	other := f.directSession(t)
	require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), other))
	stored := f.storedRaw()

	require.NoError(t, probeRequest(io.Discard, client))
	carried := f.lastCommandCookie(t)
	assert.True(t, own == f.csrfOfCookie(carried), "the request carried the client's own session")
	assert.False(t, other.CSRFToken == f.csrfOfCookie(carried), "not the other process's session")
	assert.True(t, f.isLive(other.Token), "the other session stays live")
	assert.True(t, stored == f.storedRaw(), "its entry is unchanged")
}

// A client that holds a session of its own that could not be stored does not take the
// session another process stored in the entry in the recovery after a session-invalid
// 401 either (adoptStoredEntry): the request fails, and the closer registered for the
// client logs out only the client's own session. The other session stays live and its
// entry unchanged.
func TestAuthenticatorSession_NotStoredClientNeverAdoptsStoredEntryOnRecovery(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	client := f.reuseClient(t)
	f.revoke(f.storedEntry(t).Token)
	warn := captureWarnings(t)

	overrideSessionStore(t, failingWriteStore{f.sessions}) // the re-login cannot be stored
	require.NoError(t, probeRequest(io.Discard, client))
	warn.mu.Lock()
	notice := warn.w.(*bytes.Buffer).String()
	warn.mu.Unlock()
	require.Contains(t, notice, "could not store the session")

	overrideSessionStore(t, f.sessions)
	other := f.directSession(t)
	require.NoError(t, storeSessionRecord(authenticatorSessionKey(f.name), other))
	stored := f.storedRaw()
	f.revoke(client.sessionCookie()) // the client's own session ends on the controller

	// The CSRF token of the session each logout request carried, read when the logout
	// arrives: after it, an ended session names no CSRF token. The hook runs under the
	// server lock, so it resolves the cookie directly.
	var logoutCSRF []string
	var recordLogout func(s *webLoginServer)
	recordLogout = func(s *webLoginServer) {
		csrf := ""
		if current, _, code := s.resolve(s.logoutCookies[len(s.logoutCookies)-1]); code == "" {
			csrf = s.live[current]
		}
		logoutCSRF = append(logoutCSRF, csrf)
		s.beforeLogout = recordLogout
	}
	f.configure(func(s *webLoginServer) { s.beforeLogout = recordLogout })

	require.Error(t, probeRequest(io.Discard, client), "the 401 is not recovered")
	assert.False(t, other.CSRFToken == f.csrfOfCookie(f.lastCommandCookie(t)),
		"the last request did not carry the other process's session")

	closeWebSessions()

	f.configure(func(s *webLoginServer) { s.beforeLogout = nil })
	require.NotEmpty(t, logoutCSRF, "the closer sent a logout")
	for _, csrf := range logoutCSRF {
		assert.False(t, other.CSRFToken == csrf, "no logout carried the other process's session")
	}
	assert.True(t, f.isLive(other.Token), "the other session stays live")
	assert.True(t, stored == f.storedRaw(), "its entry is unchanged")
}

// The late answer of a request sent under session 1 cannot put session 1's rotated
// cookie into the jar after the client adopted session 2 from the entry: the client
// would then hold session 1's cookie beside session 2's CSRF token, and its next POST
// would be refused.
//
// Request A (session 1) is held at the server while the entry gets session 2 and a
// second request B on the same client starts and reads the entry. A is answered
// (rotating session 1) after a fixed hold; then a third request is sent.
func TestAuthenticatorSession_LateAnswerOfReplacedSessionCannotMixSessions(t *testing.T) {
	f := newWebLoginFixture(t, nil)
	client := f.reuseClient(t)
	other := f.directSession(t) // session 2: a real login, not stored yet; session 1 stays live
	key := authenticatorSessionKey(f.name)

	errB := make(chan error, 1)
	f.configure(func(s *webLoginServer) {
		s.beforeCommand = func(*webLoginServer) { // request A arrived, carrying session 1
			assert.NoError(t, storeSessionRecord(key, other))
			go func() { errB <- probeRequest(io.Discard, client) }()
		}
		s.holdCommand = func() { // A waits outside the server lock: B can be served meanwhile
			// The pause only serves to make the test fail for a client without the
			// session gate, whose request B is then answered before A: with the gate, B
			// waits in the client until A's answer is in, so the outcome does not depend
			// on timing.
			time.Sleep(100 * time.Millisecond)
		}
	})

	require.NoError(t, probeRequest(io.Discard, client), "request A")
	require.NoError(t, receiveWithin(t, errB, "request B"), "request B")
	require.NoError(t, probeRequest(io.Discard, client), "the third request: a POST with the held cookie and CSRF token")

	assert.Zero(t, f.unauthorizedCount(webLoginCommandPath), "no 401")
	assert.Equal(t, 3, f.count(webLoginCommandPath), "each request answered once, so none was refused with a 403 either")
	cookies := f.cookiesOf(&f.commandCookie)
	require.Equal(t, 3, len(cookies))
	assert.True(t, other.CSRFToken == f.csrfOfCookie(cookies[1]), "request B belongs to session 2")
	assert.True(t, other.CSRFToken == f.csrfOfCookie(cookies[2]), "the third request belongs to session 2")
	entry := f.storedEntry(t)
	assert.True(t, other.CSRFToken == entry.CSRFToken, "the entry holds session 2")
	assert.True(t, entry.CSRFToken == f.csrfOfCookie(entry.Token), "the entry's cookie belongs to its CSRF token's session")
}

// BeforeWebSessionRequest runs exactly once before every request the client sends: the
// first send, the re-send after a recovery step, a step-up replay (and the presence
// begin and finish requests in between). The logout runs it not at all.
func TestAPIClient_BeforeWebSessionRequestRunsBeforeEverySend(t *testing.T) {
	pc := newPresenceController(t)
	pc.f.cfgLogin(t)
	s, err := openAuthenticatorSession(context.Background(), pc.f.name, "", false, "")
	require.NoError(t, err)
	// arrivals is every request the controller has received: those the web-login
	// server counts, and the presence begin, finish and guarded requests the presence
	// controller serves itself (each counted before it is answered; in this test every
	// one of them is answered on its success path).
	arrivals := func() int {
		requests, _, _ := pc.f.stats()
		begins, finishes, _, guarded, _ := pc.snapshot()
		return requests + len(begins) + finishes + len(guarded)
	}
	base := arrivals()
	// marks has, for each run of the hook, the number of requests the controller had
	// received by then. The client sends one request at a time, so marks 0, 1, ..., n-1
	// with n requests received in all is exactly one run before each request.
	var marks []int
	steps := 0
	cfg := s.seededConfig(pc.f.storedEntry(t))
	cfg.BeforeWebSessionRequest = func() { marks = append(marks, arrivals()-base) }
	cfg.WebSessionRecovery = []func(string) bool{func(string) bool { steps++; return true }}
	client, err := NewAPIClient(cfg)
	require.NoError(t, err)
	auth, err := s.authenticator()
	require.NoError(t, err)
	client.onStepUpRequired = authenticatorStepUpHandler(client, auth)

	require.NoError(t, probeRequest(io.Discard, client), "first send")
	assert.Equal(t, []int{0}, marks)
	assert.Equal(t, 1, arrivals()-base)

	pc.f.configure(refuseCommands(codeEnvelope("SESSION_EXPIRED", "Session has expired"), 1))
	require.NoError(t, probeRequest(io.Discard, client), "refused, recovery step, re-send")
	assert.Equal(t, 1, steps)
	assert.Equal(t, []int{0, 1, 2}, marks)
	assert.Equal(t, 3, arrivals()-base)

	resp, err := guardedRequest(client, guardedPresencePath, `{"reason":"approve"}`)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, _, ok, guarded, _ := pc.snapshot()
	assert.Equal(t, 1, ok)
	assert.Equal(t, 2, len(guarded), "the challenged request and its replay")
	assert.Equal(t, []int{0, 1, 2, 3, 4, 5, 6}, marks, "guarded request, presence begin, presence finish, replay")
	assert.Equal(t, 7, arrivals()-base)

	require.NoError(t, client.webLogout())
	assert.Equal(t, []int{0, 1, 2, 3, 4, 5, 6}, marks, "the logout is sent without the hook")
	assert.Equal(t, 8, arrivals()-base, "the logout reached the controller")
	assert.Equal(t, 1, pc.f.count(webLogoutPath))
}
