// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

const (
	// authenticatorEnvVar selects the authenticator when --authenticator is not given.
	authenticatorEnvVar = "CFGMS_AUTHENTICATOR"

	// Cookie names the controller's passkey login and logout handlers use
	// (features/controller/api/handlers_web_session.go).
	webSessionCookieName = "__Host-cfgms_session"
	webCSRFCookieName    = "__Host-cfgms_csrf"
	webPreCSRFCookieName = "__Host-cfgms_csrf_pre"

	webCSRFPath        = "/api/v1/web/csrf"
	webLoginBeginPath  = "/api/v1/web/passkey/login/begin"
	webLoginFinishPath = "/api/v1/web/passkey/login/finish"
	webLogoutPath      = "/api/v1/web/logout"

	// maxWebLoginResponseBytes bounds every login-ceremony response body read.
	maxWebLoginResponseBytes = 1 << 20
	// maxWebLoginErrorBytes bounds the server text read from a failed ceremony step.
	maxWebLoginErrorBytes = 4096

	webLogoutTimeout = 10 * time.Second

	// webSessionDefaultLifetime is the absolute expiry assumed for a login whose finish
	// answer names none: the controller's web session limit.
	webSessionDefaultLifetime = 12 * time.Hour
)

// authenticatorSelection is the value of the persistent --authenticator flag.
var authenticatorSelection string

// webSessionWarnWriter receives the notices and warnings of the authenticator session
// lifecycle (stderr). Overridable in tests.
var webSessionWarnWriter io.Writer = os.Stderr

var (
	webSessionMu      sync.Mutex
	webSessionClosers []func()
)

func init() {
	rootCmd.PersistentFlags().StringVar(&authenticatorSelection, "authenticator", "",
		"Use this software authenticator's stored session, logging in when there is none or it has lapsed; "+
			"cannot be combined with --bundle or --no-bundle (env: "+authenticatorEnvVar+")")
	// Finalizers run after every executed command, whether RunE succeeded or failed,
	// so a session that could not be stored never outlives the command that logged in.
	cobra.OnFinalize(closeWebSessions)
}

// selectedAuthenticator returns the authenticator named by --authenticator, else by
// CFGMS_AUTHENTICATOR, else "".
func selectedAuthenticator() string {
	if authenticatorSelection != "" {
		return authenticatorSelection
	}
	return os.Getenv(authenticatorEnvVar)
}

// registerWebSessionCloser queues closeFn to run when the current command ends. Its
// only caller is sessionNotStored: a stored session is not ended by a command.
func registerWebSessionCloser(closeFn func()) {
	webSessionMu.Lock()
	defer webSessionMu.Unlock()
	webSessionClosers = append(webSessionClosers, closeFn)
}

// closeWebSessions ends every web session this process could not store, once.
func closeWebSessions() {
	webSessionMu.Lock()
	closers := webSessionClosers
	webSessionClosers = nil
	webSessionMu.Unlock()
	for _, closeFn := range closers {
		closeFn()
	}
}

// refuseConflictingCredential refuses the flag combinations that would make the
// authenticator a second credential or its connection unverified.
func refuseConflictingCredential(tlsInsecure bool) error {
	if bundlePath != "" || noBundle {
		return errors.New("--authenticator cannot be combined with --bundle or --no-bundle: provide exactly one credential")
	}
	if tlsInsecure {
		return errors.New("--tls-insecure cannot be used with --authenticator: a web session is only ever sent to a TLS-verified controller")
	}
	return nil
}

// newWebSessionClient builds a web-session client for rec's controller with an empty
// cookie jar, for a login ceremony: every request of the ceremony carries a proof made
// with key, and the controller binds the session to key at finish.
func newWebSessionClient(rec *authenticatorRecord, controllerURL, serverName string, key *deviceKey) (*APIClient, error) {
	cfg := webSessionClientConfig(rec, controllerURL, serverName)
	cfg.DeviceKey = key
	return NewAPIClient(cfg)
}

// webSessionClientConfig is the web-session client configuration for rec's
// controller: URL and CA always come from the authenticator record.
func webSessionClientConfig(rec *authenticatorRecord, controllerURL, serverName string) *APIClientConfig {
	var caCertPEM []byte
	if rec.CACertPEM != "" {
		caCertPEM = []byte(rec.CACertPEM)
	}
	return &APIClientConfig{
		BaseURL:    controllerURL,
		CACertPEM:  caCertPEM,
		ServerName: serverName,
		WebSession: true,
	}
}

// webSessionCloser returns the idempotent function that ends client's session.
func webSessionCloser(client *APIClient) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			if err := client.webLogout(); err != nil {
				warnLogoutFailed(err)
			}
		})
	}
}

// warnLogoutFailed prints the warning for a logout that did not end the session. It
// names no cookie or token value.
func warnLogoutFailed(err error) {
	_, _ = fmt.Fprintf(webSessionWarnWriter,
		"Warning: could not end the web session on the controller (%s); it ends on its own when it expires\n",
		logging.SanitizeLogValue(err.Error()))
}

// loadRegisteredAuthenticator loads the record for name and requires it to be
// registered with its controller.
func loadRegisteredAuthenticator(ctx context.Context, name string) (*authenticatorRecord, error) {
	if err := validateAuthenticatorName(name); err != nil {
		return nil, err
	}
	store, err := newCredentialStore()
	if err != nil {
		return nil, fmt.Errorf("failed to open credential store: %w", err)
	}
	exists, err := authenticatorExists(ctx, store, name)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, notFoundAuthenticator(name)
	}
	rec, err := loadAuthenticatorRecord(ctx, store, name)
	if err != nil {
		return nil, err
	}
	if !rec.Registered {
		return nil, fmt.Errorf("authenticator %q is not registered with its controller: run 'cfg authenticator request %s --account <username> --tenant-id <tenant>', have an administrator approve the request, then run 'cfg authenticator enroll %s'", name, name, name)
	}
	return rec, nil
}

// authenticatorControllerURL returns the controller URL the record is bound to,
// refusing a record whose URL is not https and an explicit --url / CFGMS_API_URL
// that names a different controller: the authenticator is bound to one controller.
func authenticatorControllerURL(rec *authenticatorRecord, apiURL string) (string, error) {
	u, err := url.Parse(rec.ControllerURL)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("authenticator %q: stored controller URL is not a valid https URL", rec.Name)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("authenticator %q: stored controller URL must be https (got scheme %q): a web session is only ever sent to a TLS-verified controller", rec.Name, u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("authenticator %q: stored controller URL must not contain credentials", rec.Name)
	}
	bound := strings.TrimRight(rec.ControllerURL, "/")
	if apiURL != "" && strings.TrimRight(apiURL, "/") != bound {
		return "", fmt.Errorf("authenticator %q is bound to %s: --url / CFGMS_API_URL must be omitted or equal to it", rec.Name, bound)
	}
	return bound, nil
}

// webPasskeyLogin runs the controller's usernameless passkey login ceremony: fetch
// the pre-session CSRF cookie, begin (double-submit CSRF), sign the challenge with
// auth, finish. On success the client holds the session and CSRF cookies in its
// in-memory jar and sends the session CSRF token on unsafe requests; the session's
// absolute expiry is returned.
func (c *APIClient) webPasskeyLogin(ctx context.Context, auth *softauthn.Authenticator) (expiry time.Time, err error) {
	defer func() {
		if err != nil {
			c.setWebCSRF("")
		}
	}()

	if err = c.webLoginPreSession(ctx); err != nil {
		return time.Time{}, err
	}
	// softauthn refuses options whose rpId is not the record's before it signs.
	assertion, err := c.webLoginSignChallenge(ctx, auth)
	if err != nil {
		return time.Time{}, err
	}
	return c.webLoginFinish(ctx, assertion)
}

// webLoginPreSession fetches the pre-session CSRF cookie and arms the client to echo
// it as X-CSRF-Token on the unsafe begin request, matching the cookie the jar sends
// (double submit).
func (c *APIClient) webLoginPreSession(ctx context.Context) error {
	resp, err := c.doRequest(ctx, http.MethodGet, webCSRFPath, nil)
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := webLoginStepResult("csrf", resp); err != nil {
		return err
	}
	pre := c.cookieValue(webPreCSRFCookieName)
	if pre == "" {
		return errors.New("login failed: controller did not issue a pre-session CSRF token")
	}
	c.setWebCSRF(pre)
	return nil
}

// webLoginSignChallenge begins the discoverable login and signs the controller's
// challenge with auth.
func (c *APIClient) webLoginSignChallenge(ctx context.Context, auth *softauthn.Authenticator) ([]byte, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, webLoginBeginPath, strings.NewReader("{}"))
	if err != nil {
		return nil, fmt.Errorf("login failed: %w", err)
	}
	options, err := webLoginBeginOptions(resp)
	if err != nil {
		return nil, err
	}
	assertion, err := auth.Assert(options)
	if err != nil {
		return nil, fmt.Errorf("login refused: %w", err)
	}
	return assertion, nil
}

// webLoginFinish submits the signed assertion, takes the session's CSRF token from the
// cookies the controller set in the jar, and returns the session's absolute expiry.
func (c *APIClient) webLoginFinish(ctx context.Context, assertion []byte) (time.Time, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, webLoginFinishPath, bytes.NewReader(assertion))
	if err != nil {
		return time.Time{}, fmt.Errorf("login failed: %w", err)
	}
	expiry, err := webLoginFinishExpiry(resp)
	if err != nil {
		return time.Time{}, err
	}
	session := c.sessionCookie()
	csrf := c.cookieValue(webCSRFCookieName)
	if session == "" || csrf == "" {
		return time.Time{}, errors.New("login failed: controller did not issue a web session")
	}
	c.setWebCSRF(csrf)
	return expiry, nil
}

// webLoginFinishExpiry reads data.expires_at (RFC 3339) from a 200 finish answer's API
// envelope; when it is absent, zero or unreadable the session is assumed to live
// webSessionDefaultLifetime. A non-200 answer is an error.
func webLoginFinishExpiry(resp *http.Response) (time.Time, error) {
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, webLoginStepError("finish", resp)
	}
	var env struct {
		Data struct {
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxWebLoginResponseBytes)).Decode(&env); err != nil || env.Data.ExpiresAt.IsZero() {
		return time.Now().Add(webSessionDefaultLifetime), nil
	}
	return env.Data.ExpiresAt, nil
}

// webLoginStepResult drains resp and returns nil for a 200 response, else an error
// carrying the status and sanitized server text.
func webLoginStepResult(step string, resp *http.Response) error {
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebLoginResponseBytes))
		return nil
	}
	return webLoginStepError(step, resp)
}

// webLoginBeginOptions returns the assertion options from the begin response's
// API envelope.
func webLoginBeginOptions(resp *http.Response) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, webLoginStepError("begin", resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWebLoginResponseBytes))
	if err != nil {
		return nil, errors.New("login failed: could not read the controller's login challenge")
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil || len(env.Data) == 0 {
		return nil, errors.New("login failed: the controller's login challenge is malformed")
	}
	return env.Data, nil
}

// webLoginStepError describes a non-200 ceremony response. The server text is
// sanitized and bounded; no cookie or token value is ever included. A 401
// INVALID_DPOP_PROOF answer is a *proofRefusedError naming the algorithms the
// controller accepts, so a login can be repeated with a key of another algorithm
// (withNewDeviceKey).
func webLoginStepError(step string, resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxWebLoginErrorBytes))
	return withProofRefusal(resp, raw, webLoginStepText(step, resp.StatusCode, raw))
}

// webLoginStepText is the error of a non-200 ceremony response whose bounded body is raw.
func webLoginStepText(step string, status int, raw []byte) error {
	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	text := ""
	if json.Unmarshal(raw, &body) == nil {
		text = body.Error
		if text == "" {
			text = body.Message
		}
	}
	if text == "" {
		return fmt.Errorf("login failed at %s (status %d)", step, status)
	}
	return fmt.Errorf("login failed at %s (status %d): %s", step, status, logging.SanitizeLogValue(text))
}

// webLogout ends the session on the controller with the session CSRF token and
// drops everything held in memory. It never returns or prints a cookie or token.
// The logout is sent exactly once, whatever the answer: it never reads the stored
// entry first and never starts session recovery, a step-up or a fallback, so it cannot
// end a session it was not given (for example one another cfg process stored in the
// shared entry).
func (c *APIClient) webLogout() error {
	ctx, cancel := context.WithTimeout(context.Background(), webLogoutTimeout)
	defer cancel()
	defer c.forgetWebSession()

	resp, _, err := c.sendHeld(ctx, apiRequest{method: http.MethodPost, path: webLogoutPath, contentType: "application/json"}, "")
	if err != nil {
		// The transport error can name the URL but never a cookie or header value.
		return fmt.Errorf("logout request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &webLogoutStatusError{
			status: resp.StatusCode,
			stepUp: isStepUpChallenge(resp),
			code:   apiErrorCodeFrom(io.LimitReader(resp.Body, maxWebLoginErrorBytes)),
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebLoginResponseBytes))
	return nil
}

// errWebSessionAlreadyEnded matches (errors.Is) a logout the controller answered 401
// SESSION_EXPIRED or SESSION_REVOKED: the session had already ended there. A 401
// SESSION_INVALID (also answered for a temporary store failure on a live session),
// one without a known code, or a step-up challenge does not match.
var errWebSessionAlreadyEnded = errors.New("the web session has already ended on the controller")

// webLogoutStatusError is a logout answered with a status other than 200.
type webLogoutStatusError struct {
	status int
	code   string // the API error code of the answer, or ""
	stepUp bool   // the answer is a CFGMS-StepUp challenge
}

func (e *webLogoutStatusError) Error() string {
	return fmt.Sprintf("logout returned status %d", e.status)
}

// Is reports a 401 SESSION_EXPIRED or SESSION_REVOKED logout as errWebSessionAlreadyEnded.
func (e *webLogoutStatusError) Is(target error) bool {
	return target == errWebSessionAlreadyEnded && e.status == http.StatusUnauthorized && !e.stepUp &&
		(e.code == "SESSION_EXPIRED" || e.code == "SESSION_REVOKED")
}

// isLogoutUnauthorized reports a logout answered 401.
func isLogoutUnauthorized(err error) bool {
	var statusErr *webLogoutStatusError
	return errors.As(err, &statusErr) && statusErr.status == http.StatusUnauthorized
}

// forgetWebSession drops the CSRF token and cookie jar so the client holds no
// session after logout.
func (c *APIClient) forgetWebSession() {
	c.setWebCSRF("")
	c.httpClient.Jar = nil
}

// webCSRF returns the CSRF token the client sends on unsafe requests.
func (c *APIClient) webCSRF() string {
	c.csrfMu.Lock()
	defer c.csrfMu.Unlock()
	return c.csrfToken
}

// setWebCSRF replaces the CSRF token the client sends on unsafe requests.
func (c *APIClient) setWebCSRF(token string) {
	c.csrfMu.Lock()
	defer c.csrfMu.Unlock()
	c.csrfToken = token
}

// sessionCookie returns the web session cookie value the client holds, or "".
func (c *APIClient) sessionCookie() string {
	if !c.webSession {
		return ""
	}
	return c.cookieValue(webSessionCookieName)
}

// adoptWebSession makes the client hold a newer cookie value of the session it holds,
// or seeds a new client with its first session; the device key stays the one the client
// holds. Taking another stored session goes through adoptBoundWebSession with that
// session's key.
func (c *APIClient) adoptWebSession(session, csrf string) {
	c.adoptBoundWebSession(session, csrf, nil)
}

// adoptBoundWebSession makes the client hold the given web session, bound to key (nil:
// the key the client holds). The session and CSRF cookies go into the existing jar
// (goroutine-safe; the jar is never swapped while requests may be in flight) and the
// CSRF token becomes the header token. The session cookie value counts as held from
// here on (heldSessionCookie). A session other than the one held (other CSRF token or
// other key) is taken only once no request sent under the held one is on its way
// (sessionGate), and its key is switched in the same critical section: a proof is made
// when a request leaves, inside the shared gate, so no request carries one session's
// cookie with the other session's key. A newer cookie value of the same session needs no
// such wait.
func (c *APIClient) adoptBoundWebSession(session, csrf string, key *deviceKey) {
	if csrf != c.webCSRF() || (key != nil && !c.holdsKey(key)) {
		c.sessionGate.Lock()
		defer c.sessionGate.Unlock()
	}
	if key != nil {
		c.setDeviceKey(key)
	}
	c.noteHeldSessionCookie(session)
	if base, err := url.Parse(c.baseURL); err == nil && c.httpClient.Jar != nil {
		// These cookies only seed this client's own jar, which sends them to the https
		// controller URL; HttpOnly and SameSite are browser rules without effect in a Go
		// jar, set so the seed matches the controller's cookie attributes.
		c.httpClient.Jar.SetCookies(base, []*http.Cookie{
			{Name: webSessionCookieName, Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode},
			{Name: webCSRFCookieName, Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode},
		})
	}
	c.setWebCSRF(csrf)
}

// holdsKey reports whether the client's proofs are made with k.
func (c *APIClient) holdsKey(k *deviceKey) bool {
	current := c.currentDeviceKey()
	return current != nil && current.thumbprint == k.thumbprint
}

// cookieValue returns the value of the named cookie the in-memory jar holds for the
// controller, or "".
func (c *APIClient) cookieValue(name string) string {
	if c.httpClient.Jar == nil {
		return ""
	}
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return ""
	}
	for _, ck := range c.httpClient.Jar.Cookies(base) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

// authenticatorSession is the stored web session of one software authenticator, as
// one client of this process holds it. The entry lives in the OS keychain under
// authenticatorSessionKey(name), written only through sessionStoreFn; its controller
// URL and CA always come from the authenticator record.
//
// Every cfg process of the authenticator shares the entry, and the controller rotates
// the session cookie on each request, so the value a client holds goes stale while
// other processes work. The client therefore reads the entry before each request
// (adoptNewerEntry) and sends the newer value another process wrote there: a
// rotated-away value is refused with a 401 once its grace window has passed, and the
// controller counts each such 401 as a failed authentication of the host. The
// recovery steps after a 401 (adoptStoredEntry, loginAgain) remain for an entry that
// changes while a request is on its way and for a session that has really ended. A
// client whose own session could not be stored (notStored) takes the entry in neither
// the read before a request nor the recovery after a 401.
type authenticatorSession struct {
	name          string
	rec           *authenticatorRecord
	controllerURL string
	serverName    string
	key           string
	credential    string // authenticatorCredentialDigest(rec)

	auth   *softauthn.Authenticator // loaded on first use
	client *APIClient               // the client built from the entry (reuse path)

	// mu covers every change of the session the client holds and every write of the
	// entry by this client: the read before a request, rotation write-back, adopting
	// the entry after a 401, re-login.
	mu sync.Mutex
	// loggedIn records that a passkey login ran in this process for client; guarded
	// by mu after startup.
	loggedIn bool
	// notStored records that client holds a session of its own that could not be
	// stored. It ends with this command, so the client no longer takes over what other
	// processes store in the entry. Guarded by mu.
	notStored bool

	// keys holds, by thumbprint, the device key of every login this process ran and of
	// every stored entry whose key it loaded (ADR-014 Amendment 1): a session this
	// process holds can still be logged out after its key item was replaced. Guarded by
	// keyMu, a leaf lock.
	keyMu sync.Mutex
	keys  map[string]*deviceKey
	// entryMu serialises this process's writes of the entry. It is a leaf lock: nothing
	// but the keychain is waited for under it. The clock-offset callback runs while a
	// request holds the shared session gate, so it takes entryMu and no other lock.
	entryMu sync.Mutex
}

// storedEntryState classifies what is stored under one authenticator's key.
type storedEntryState int

const (
	entryMissing storedEntryState = iota // nothing stored, or no keychain
	// entryForeign is stored but not a session of this authenticator's current
	// registration: undecodable, another kind or name, incomplete, bound to another
	// controller or to another credential. It is never used, and loadEntry deletes it.
	entryForeign
	entryExpired // past its absolute expiry
	entryUsable
)

// authenticatorCredentialDigest identifies the registration of rec: hex SHA-256 over
// the length-prefixed credential ID and user handle (neither is a secret). A session
// stored for one registration is never used after the name is enrolled again or
// re-created.
func authenticatorCredentialDigest(rec *authenticatorRecord) string {
	h := sha256.New()
	for _, part := range [][]byte{rec.CredentialID, rec.UserHandle} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// openAuthenticatorSession refuses a conflicting credential, loads the registered
// record and checks its controller URL. Nothing here touches the network or the
// session store.
func openAuthenticatorSession(ctx context.Context, name, apiURL string, tlsInsecure bool, serverName string) (*authenticatorSession, error) {
	if err := refuseConflictingCredential(tlsInsecure); err != nil {
		return nil, err
	}
	rec, err := loadRegisteredAuthenticator(ctx, name)
	if err != nil {
		return nil, err
	}
	controllerURL, err := authenticatorControllerURL(rec, apiURL)
	if err != nil {
		return nil, err
	}
	return &authenticatorSession{
		name:          name,
		rec:           rec,
		controllerURL: controllerURL,
		serverName:    serverName,
		key:           authenticatorSessionKey(name),
		credential:    authenticatorCredentialDigest(rec),
	}, nil
}

// authenticator returns the record's software authenticator, loading it once.
func (s *authenticatorSession) authenticator() (*softauthn.Authenticator, error) {
	if s.auth == nil {
		auth, err := s.rec.authenticator()
		if err != nil {
			return nil, err
		}
		s.auth = auth
	}
	return s.auth, nil
}

// open returns the client for one command: the stored session when it is usable
// (no request at all), else a new login that is stored, or kept for this command
// only when it cannot be stored.
func (s *authenticatorSession) open(ctx context.Context) (*APIClient, error) {
	entry, _, keyLost := s.boundEntry()
	if entry != nil {
		return s.reuse(entry)
	}
	if keyLost {
		// The old session cannot be logged out without its key: it ends at its expiry.
		s.noticeKeyLost("logging in again")
	}
	fresh, expiry, err := s.login(ctx)
	if err != nil {
		return nil, err
	}
	rec := s.record(fresh, expiry)
	if err := s.storeBound(rec); err != nil {
		sessionNotStored(s.name, fresh, err)
		return fresh, nil
	}
	s.loggedIn = true
	return s.reuse(rec)
}

// login runs the passkey login ceremony on a new client with a new device key and
// returns that client, holding the session bound to that key, with the session's
// absolute expiry. A controller that refused the proof because it no longer accepts
// the key's algorithm gets the whole ceremony again with a key of the next algorithm.
func (s *authenticatorSession) login(ctx context.Context) (*APIClient, time.Time, error) {
	auth, err := s.authenticator()
	if err != nil {
		return nil, time.Time{}, err
	}
	var client *APIClient
	var expiry time.Time
	key, err := withNewDeviceKey(func(key *deviceKey) error {
		c, err := newWebSessionClient(s.rec, s.controllerURL, s.serverName, key)
		if err != nil {
			return err
		}
		if expiry, err = c.webPasskeyLogin(ctx, auth); err != nil {
			return err
		}
		client = c
		return nil
	})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("authenticator %q: %w", s.name, err)
	}
	s.remember(key)
	return client, expiry, nil
}

// record is the web record of the session client holds: with the device key the
// session is bound to and the clock offset the client learned.
func (s *authenticatorSession) record(client *APIClient, expiry time.Time) *sessionRecord {
	rec := &sessionRecord{
		Kind:           sessionKindWeb,
		Authenticator:  s.name,
		Credential:     s.credential,
		Token:          client.sessionCookie(),
		CSRFToken:      client.webCSRF(),
		ControllerURL:  s.controllerURL,
		AbsoluteExpiry: expiry,
		ClockOffsetMS:  client.clockOffset().Milliseconds(),
	}
	if key := client.currentDeviceKey(); key != nil {
		rec.KeyThumbprint, rec.KeyAlgorithm = key.thumbprint, key.algorithm
	}
	return rec
}

// storeLogin stores the session of a new login that client holds, with its device key.
func (s *authenticatorSession) storeLogin(client *APIClient, expiry time.Time) error {
	return s.storeBound(s.record(client, expiry))
}

// storeBound stores rec, the record of a new session, and the key item of its device
// key (storeBoundSession: the key item of the record it replaces is removed).
func (s *authenticatorSession) storeBound(rec *sessionRecord) error {
	key, err := s.keyOf(rec)
	if err != nil {
		return err
	}
	s.entryMu.Lock()
	defer s.entryMu.Unlock()
	return storeBoundSession(s.key, rec, key)
}

// remember keeps k as the key of the sessions bound to it, for this process.
func (s *authenticatorSession) remember(k *deviceKey) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.keys == nil {
		s.keys = map[string]*deviceKey{}
	}
	s.keys[k.thumbprint] = k
}

// keyOf returns the device key rec is bound to: one this process holds, else the key
// item rec names. errDeviceKeyUnusable for a record that names no key or whose key
// cannot be loaded.
func (s *authenticatorSession) keyOf(rec *sessionRecord) (*deviceKey, error) {
	s.keyMu.Lock()
	k := s.keys[rec.KeyThumbprint]
	s.keyMu.Unlock()
	if k != nil && k.algorithm == rec.KeyAlgorithm {
		return k, nil
	}
	k, err := sessionDeviceKey(rec)
	if err != nil {
		return nil, err
	}
	s.remember(k)
	return k, nil
}

// noticeKeyLost prints the one line for a stored session whose device key is missing or
// unusable on this device (ADR-014 Amendment 1, A1.8), ending with what happens next.
func (s *authenticatorSession) noticeKeyLost(next string) {
	_, _ = fmt.Fprintf(webSessionWarnWriter,
		"Notice: the stored session of authenticator %q cannot be used on this device (its device key is missing or unusable); %s\n",
		s.name, next)
}

// noteClockOffset is the client's clock-offset callback: the offset goes into the entry
// while it holds the session the client holds (same CSRF token, constant for a
// session's life). It runs inside a request, under the shared session gate, so it
// takes no lock but entryMu.
func (s *authenticatorSession) noteClockOffset(offset time.Duration) {
	csrf := s.client.webCSRF()
	s.entryMu.Lock()
	defer s.entryMu.Unlock()
	_ = updateSessionRecord(s.key, func(rec *sessionRecord) bool {
		if rec.Kind != sessionKindWeb || rec.Authenticator != s.name || rec.CSRFToken != csrf {
			return false
		}
		rec.ClockOffsetMS = offset.Milliseconds()
		return true
	})
}

// entryState classifies a decoded entry. This is the one validation of a stored entry,
// used at startup, on the read before each request, on the recovery re-read and by
// disconnect.
func (s *authenticatorSession) entryState(entry *sessionRecord) storedEntryState {
	switch {
	case entry == nil:
		return entryMissing
	case entry.Kind != sessionKindWeb || entry.Authenticator != s.name || entry.Credential != s.credential:
		return entryForeign
	case strings.TrimRight(entry.ControllerURL, "/") != s.controllerURL:
		return entryForeign
	case entry.Token == "" || entry.CSRFToken == "":
		return entryForeign
	case !time.Now().Before(entry.AbsoluteExpiry):
		return entryExpired
	}
	return entryUsable
}

// loadEntry reads the stored entry and classifies it. A foreign entry is deleted
// (best effort) and never returned. err reports a keychain read failure other than
// an undecodable record, which is foreign.
func (s *authenticatorSession) loadEntry() (*sessionRecord, storedEntryState, error) {
	entry, err := loadSessionRecord(s.key)
	state := s.entryState(entry)
	switch {
	case errors.Is(err, errSessionRecordUndecodable):
		state = entryForeign
	case err != nil:
		return nil, entryMissing, err
	}
	if state == entryForeign {
		_ = deleteSessionRecord(s.key) // it is never used either way
		if entry != nil {
			_ = deleteDeviceKey(entry.KeyThumbprint)
		}
		return nil, entryForeign, nil
	}
	return entry, state, nil
}

// storedEntry returns the stored entry when it is usable and its device key can be
// loaded, else nil.
func (s *authenticatorSession) storedEntry() *sessionRecord {
	entry, _, _ := s.boundEntry()
	return entry
}

// boundEntry returns the stored entry when it is usable, with its device key. keyLost
// reports a usable entry whose key is missing or cannot be used on this device (also
// an entry written before sessions were bound): it is never used (A1.8).
func (s *authenticatorSession) boundEntry() (entry *sessionRecord, key *deviceKey, keyLost bool) {
	entry, state, _ := s.loadEntry()
	if state != entryUsable {
		return nil, nil, false
	}
	key, err := s.keyOf(entry)
	if err != nil {
		return nil, nil, true
	}
	return entry, key, false
}

// seededConfig is the client configuration that holds the stored session entry, bound
// to its device key and starting from its clock offset. For an entry whose key cannot be
// loaded DeviceKey stays nil, and NewAPIClient refuses the configuration: nothing is
// ever sent with that session's cookie.
func (s *authenticatorSession) seededConfig(entry *sessionRecord) *APIClientConfig {
	cfg := webSessionClientConfig(s.rec, s.controllerURL, s.serverName)
	cfg.WebSessionCookie, cfg.WebCSRFToken = entry.Token, entry.CSRFToken
	cfg.DeviceKey, _ = s.keyOf(entry)
	cfg.ClockOffset = time.Duration(entry.ClockOffsetMS) * time.Millisecond
	return cfg
}

// reuse builds the client from entry. The client reads the entry again before each
// request and sends the newer value another cfg process wrote there
// (adoptNewerEntry), writes rotated cookies back to the entry (writeBack, the only
// writer on this path) and recovers from a session-invalid 401 without a human.
func (s *authenticatorSession) reuse(entry *sessionRecord) (*APIClient, error) {
	cfg := s.seededConfig(entry)
	cfg.BeforeWebSessionRequest = s.adoptNewerEntry
	cfg.OnSessionCookieRotated = s.writeBack
	cfg.WebSessionRecovery = []func(code string) bool{s.adoptStoredEntry, s.loginAgain}
	cfg.OnClockOffset = s.noteClockOffset
	client, err := NewAPIClient(cfg)
	if err != nil {
		return nil, err
	}
	s.client = client
	return client, nil
}

// adoptNewerEntry is the read before each request: when the entry holds a usable
// session of this authenticator whose cookie value the client never held, the client
// takes that session (cookie value, CSRF token and device key) and the request carries
// it. An entry whose device key cannot be loaded is never taken. A value
// the client held before is never taken back: the entry lags the jar until writeBack
// has run, and another process may write an older value late. The read never writes or
// deletes the entry. An entry that cannot be read, or is missing, foreign or past its
// absolute expiry, leaves the client as it is; the recovery after a 401 handles it.
func (s *authenticatorSession) adoptNewerEntry() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notStored {
		return
	}
	entry, err := loadSessionRecord(s.key)
	if err != nil || s.entryState(entry) != entryUsable || s.client.heldSessionCookie(entry.Token) {
		return
	}
	key, err := s.keyOf(entry)
	if err != nil {
		return
	}
	s.client.adoptBoundWebSession(entry.Token, entry.CSRFToken, key)
}

// writeBack stores a rotated session cookie value. Only the cookie is replaced, only
// while newValue is still the cookie the client holds (callbacks of concurrent
// requests can run out of order; the entry never gets an older value than the jar),
// and only when the entry still holds the session this client holds (same CSRF
// token, constant for a session's life): a process holding an older session never
// overwrites an entry that a newer login replaced.
func (s *authenticatorSession) writeBack(newValue string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client.sessionCookie() != newValue {
		return nil
	}
	csrf := s.client.webCSRF()
	s.entryMu.Lock()
	defer s.entryMu.Unlock()
	return updateSessionRecord(s.key, func(rec *sessionRecord) bool {
		if rec.Kind != sessionKindWeb || rec.Authenticator != s.name || rec.CSRFToken != csrf {
			return false
		}
		rec.Token = newValue
		return true
	})
}

// webSessionInvalidCode reports whether a 401 with this API error code says that the
// web session the request carried is not valid: the codes of the controller's session
// validation and renewal (writeSessionValidationError and renewSession in
// features/controller/api/middleware.go), and AUTHENTICATION_REQUIRED, answered when no
// authenticated principal reached the handler. Only such a 401 starts session
// recovery. Any other 401 is about the request, not the session, and must not cost
// the stored session.
func webSessionInvalidCode(code string) bool {
	switch code {
	case "SESSION_EXPIRED", "SESSION_REVOKED", "INVALID_SESSION_TOKEN", "AUTHENTICATION_REQUIRED":
		return true
	}
	return false
}

// adoptStoredEntry is recovery step 1, the fallback after a session-invalid 401 for
// what the read before the request (adoptNewerEntry) could not see: another cfg
// process of this authenticator rotated or replaced the session while the request was
// on its way, so the entry now holds a session other than the refused one. A client
// that holds a session of its own that could not be stored (notStored) never takes the
// entry: it returns false without reading it and keeps the session it holds, so the
// closer sessionNotStored registered for it can only log out that session, never the
// one other processes share.
func (s *authenticatorSession) adoptStoredEntry(string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notStored {
		return false
	}
	entry, key, _ := s.boundEntry()
	if entry == nil || entry.Token == s.client.recoveringFrom() {
		return false
	}
	s.client.adoptBoundWebSession(entry.Token, entry.CSRFToken, key)
	return true
}

// loginAgain is recovery step 2: one passkey login per process and client, after a 401
// with the session-invalid code given. The session the client ends up holding goes
// into the original client, so later requests of the command use it.
func (s *authenticatorSession) loginAgain(code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loggedIn {
		return false
	}
	s.loggedIn = true
	refused := s.client.webCSRF()
	fresh, expiry, err := s.login(context.Background())
	if err != nil {
		_, _ = fmt.Fprintf(webSessionWarnWriter, "Warning: could not log in again with authenticator %q: %s\n",
			s.name, logging.SanitizeLogValue(err.Error()))
		return false
	}
	held, outcome, storeErr := s.replaceStoredSession(s.record(fresh, expiry), refused)
	// The key of held is one this process holds: the new login's, or the one loaded
	// with the entry another process stored.
	heldKey, _ := s.keyOf(held)
	s.client.adoptBoundWebSession(held.Token, held.CSRFToken, heldKey)
	_, _ = fmt.Fprintf(webSessionWarnWriter, "session %s: %s\n", logging.SanitizeLogValue(code), outcome)
	if storeErr != nil {
		s.notStored = true
		sessionNotStored(s.name, s.client, storeErr)
	}
	return true
}

// replaceStoredSession puts created, the session of a new login, into the entry in
// place of the refused session (identified by its CSRF token, constant for a session's
// life) and returns the session the client must hold, with the words for the stderr
// line. The refused session is logged out before the write, so no replaced session
// stays live with nothing pointing at it. There is no lock between cfg processes, so
// the entry is read before the write and once more after it: when it holds a session
// that is neither the refused nor the created one, a second process stored its own
// login meanwhile. That session is never logged out or overwritten here; created is
// logged out and the stored session is the one to hold. err is a failed write;
// created is then held for this command only.
func (s *authenticatorSession) replaceStoredSession(created *sessionRecord, refusedCSRF string) (held *sessionRecord, outcome string, err error) {
	previous := s.storedEntry()
	if previous != nil && previous.CSRFToken != refusedCSRF {
		held, outcome = s.yieldTo(previous, created)
		return held, outcome, nil
	}
	if previous != nil {
		s.endReplaced(previous)
	}
	loggedIn := fmt.Sprintf("logged in again with authenticator %q", s.name)
	if err := s.storeBound(created); err != nil {
		return created, loggedIn, err
	}
	if stored := s.storedEntry(); stored != nil && stored.CSRFToken != created.CSRFToken {
		held, outcome = s.yieldTo(stored, created)
		return held, outcome, nil
	}
	return created, loggedIn, nil
}

// yieldTo ends created, this process's new session, in favour of stored, the session
// another cfg process put into the entry, and removes created's key item when this
// process had stored it. created's key is released either way: through its item, or
// directly when it was never stored.
func (s *authenticatorSession) yieldTo(stored, created *sessionRecord) (held *sessionRecord, outcome string) {
	s.endReplaced(created)
	if created.KeyThumbprint != stored.KeyThumbprint {
		if k, err := s.keyOf(created); err == nil {
			releaseUnstoredDeviceKey(k)
		}
	}
	_ = deleteUnnamedKeyItem(created, stored)
	return stored, fmt.Sprintf("another cfg process logged in again with authenticator %q, its stored session is used", s.name)
}

// logout sends the logout for the session entry holds.
func (s *authenticatorSession) logout(entry *sessionRecord) error {
	client, err := NewAPIClient(s.seededConfig(entry))
	if err != nil {
		return err
	}
	return client.webLogout()
}

// end logs the stored session out on the controller and deletes the entry, only when
// the session is proven gone: a 200, or a 401 SESSION_EXPIRED / SESSION_REVOKED. A 401
// first re-reads the entry once: when another cfg process rotated it meanwhile, the
// logout is sent once more with the newer value. Any other 401 or failure keeps the
// entry so the command can be run again.
func (s *authenticatorSession) end(entry *sessionRecord) error {
	if _, err := s.keyOf(entry); err != nil {
		// No logout without a proof from the session's key: nothing is sent.
		s.noticeKeyLost("it is removed here, and the session on the controller ends at its expiry")
		return s.deleteIfStillHolds(entry)
	}
	judged := entry
	err := s.logout(entry)
	if isLogoutUnauthorized(err) {
		if newer := s.storedEntry(); newer != nil && newer.Token != entry.Token {
			judged = newer
			err = s.logout(newer)
		}
	}
	switch {
	case err == nil || errors.Is(err, errWebSessionAlreadyEnded):
		return s.deleteIfStillHolds(judged)
	case isLogoutUnauthorized(err):
		return fmt.Errorf("the controller did not confirm that the session ended (%s); the stored entry is kept: "+
			"run the command again, or run 'cfg login --authenticator %s' to replace the session", err.Error(), s.name)
	}
	return err
}

// deleteIfStillHolds deletes the entry only while it still holds the session ended
// (same CSRF token, constant for a session's life). An entry that meanwhile holds
// another session (a running command logged in again) is left alone. The key item of
// the ended session is removed either way, unless the entry names it.
func (s *authenticatorSession) deleteIfStillHolds(ended *sessionRecord) error {
	s.entryMu.Lock()
	defer s.entryMu.Unlock()
	current, err := loadSessionRecord(s.key)
	if err != nil || current == nil || current.CSRFToken == ended.CSRFToken {
		if err := deleteSessionRecord(s.key); err != nil {
			return err
		}
		current = nil
	}
	return deleteUnnamedKeyItem(ended, current)
}

// deleteUnnamedKeyItem removes the key item of ended unless current, the record the
// entry holds now (nil: none), names the same key.
func deleteUnnamedKeyItem(ended, current *sessionRecord) error {
	if current != nil && current.KeyThumbprint == ended.KeyThumbprint {
		return nil
	}
	return deleteDeviceKey(ended.KeyThumbprint)
}

// endReplaced ends, best effort, a session the entry no longer holds, or is about to
// lose, because a new login replaced it. A session that had already ended is silent;
// any other failure prints the closer's warning.
func (s *authenticatorSession) endReplaced(previous *sessionRecord) {
	if err := s.logout(previous); err != nil && !errors.Is(err, errWebSessionAlreadyEnded) {
		warnLogoutFailed(err)
	}
}

// sessionNotStored keeps a session that could not be stored for this command only:
// one notice on stderr, and the logout when the command finishes.
//
// The session's device key is released after the logout: no keychain item names it.
func sessionNotStored(name string, client *APIClient, err error) {
	if errors.Is(err, errSessionStoreUnavailable) {
		_, _ = fmt.Fprintf(webSessionWarnWriter,
			"Notice: the OS keychain is unavailable, so the session of authenticator %q is not stored and ends with this command\n", name)
	} else {
		_, _ = fmt.Fprintf(webSessionWarnWriter,
			"Notice: could not store the session of authenticator %q (%s); it ends with this command\n",
			name, logging.SanitizeLogValue(err.Error()))
	}
	key := client.currentDeviceKey()
	closeFn := webSessionCloser(client)
	registerWebSessionCloser(func() {
		closeFn()
		releaseUnstoredDeviceKey(key)
	})
}
