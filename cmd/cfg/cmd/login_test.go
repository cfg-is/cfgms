// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── flag / browser override helpers ───────────────────────────────────────────────

// allowTLSInsecureSession satisfies the session-token TLS-insecure confirmation gate
// non-interactively, exactly as an operator who has read and accepted the warning does.
// Every login test below drives runLogin with --tls-insecure against an httptest
// server, so without this the gate — asserted directly by
// TestLogin_TLSInsecureRequiresTypedConfirmation — would stop each of them before the
// first HTTP call. It returns the sink the warning is written to.
func allowTLSInsecureSession(t *testing.T) *strings.Builder {
	t.Helper()
	var out strings.Builder
	origWriter := tlsInsecureWriter
	origTTY := isTTYFn
	tlsInsecureWriter = &out
	isTTYFn = func() bool { return false }
	t.Setenv("CFGMS_TLS_INSECURE_CONFIRM", "yes")
	t.Cleanup(func() {
		tlsInsecureWriter = origWriter
		isTTYFn = origTTY
	})
	return &out
}

func setLoginFlags(t *testing.T) {
	t.Helper()
	withTempConfigDir(t)
	allowTLSInsecureSession(t)
	origURL := loginURL
	origName := loginName
	origTLSInsecure := loginTLSInsecure
	origServerName := loginServerName
	origPollInterval := loginPollInterval
	origWaitTimeout := loginWaitTimeout
	origNoBrowser := loginNoBrowser
	t.Cleanup(func() {
		loginURL = origURL
		loginName = origName
		loginTLSInsecure = origTLSInsecure
		loginServerName = origServerName
		loginPollInterval = origPollInterval
		loginWaitTimeout = origWaitTimeout
		loginNoBrowser = origNoBrowser
	})
	loginURL = ""
	loginName = ""
	loginTLSInsecure = true
	loginServerName = ""
	loginPollInterval = 5 * time.Millisecond
	loginWaitTimeout = 2 * time.Second
	loginNoBrowser = false
}

// capturingBrowserOpener records every URL passed to it and never actually launches a
// browser — tests must never shell out.
type capturingBrowserOpener struct {
	mu   sync.Mutex
	urls []string
}

func (o *capturingBrowserOpener) open(url string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.urls = append(o.urls, url)
	return nil
}

func (o *capturingBrowserOpener) opened() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string{}, o.urls...)
}

func overrideLoginBrowserOpener(t *testing.T) *capturingBrowserOpener {
	t.Helper()
	opener := &capturingBrowserOpener{}
	orig := loginOpenBrowserFn
	loginOpenBrowserFn = opener.open
	t.Cleanup(func() { loginOpenBrowserFn = orig })
	return opener
}

// ── stub controller ────────────────────────────────────────────────────────────────

// loginFlowCapture records what the test controller observed during a login run.
type loginFlowCapture struct {
	mu           sync.Mutex
	lodgeBody    []byte
	collectAuths []string
	// verifier is the controller's proof check (made on first use): lodge and collect
	// both require a valid DPoP proof.
	verifier *proofVerifier
	// lodgeProofs and collectProofs are what each lodge and collect request carried: the
	// thumbprint and algorithm of its valid proof, or empty when it had none.
	lodgeProofs   []loginProofSeen
	collectProofs []loginProofSeen
	// lodgeRefused counts lodge requests refused for their proof.
	lodgeRefused int
	// revokes are the session revocations the controller saw: "DELETE <path>" with the
	// key of the valid proof they carried.
	revokes      []string
	revokeProofs []loginProofSeen
}

// loginProofSeen is the key a request's valid proof was made with.
type loginProofSeen struct{ thumbprint, algorithm string }

func (c *loginFlowCapture) proofs() *proofVerifier {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verifier == nil {
		c.verifier = newProofVerifier()
	}
	return c.verifier
}

// requireProof checks the proof of r as the controller does and answers 401
// INVALID_DPOP_PROOF when it is not valid. It returns the key and whether to go on.
func (c *loginFlowCapture) requireProof(w http.ResponseWriter, r *http.Request) (loginProofSeen, bool) {
	v := c.proofs()
	v.writeDate(w)
	thumbprint, algorithm, err := v.check(r)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("WWW-Authenticate", `DPoP algs="`+v.acceptedAlgorithms()+`"`)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "INVALID_DPOP_PROOF", "message": "invalid proof"}})
		return loginProofSeen{}, false
	}
	return loginProofSeen{thumbprint, algorithm}, true
}

func (c *loginFlowCapture) lodgeSeen() []loginProofSeen {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]loginProofSeen(nil), c.lodgeProofs...)
}

func (c *loginFlowCapture) collectSeen() []loginProofSeen {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]loginProofSeen(nil), c.collectProofs...)
}

func (c *loginFlowCapture) recordCollectAuth(auth string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.collectAuths = append(c.collectAuths, auth)
	return len(c.collectAuths) - 1
}

func (c *loginFlowCapture) getCollectAuths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.collectAuths...)
}

// newLoginFlowServer builds a stub controller for the login command flow: lodge always
// succeeds with requestID/userCode, and collect responds with collectSequence in order
// (the last entry repeats for any call beyond its length).
func newLoginFlowServer(t *testing.T, requestID, userCode string, capt *loginFlowCapture, collectSequence []func(w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/cli-login/lodge", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		seen, ok := capt.requireProof(w, r)
		capt.mu.Lock()
		if !ok {
			capt.lodgeRefused++
			capt.mu.Unlock()
			return
		}
		capt.lodgeBody = body
		capt.lodgeProofs = append(capt.lodgeProofs, seen)
		capt.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"request_id": requestID,
				"user_code":  userCode,
				"expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
			},
		})
	})
	mux.HandleFunc("/api/v1/sessions/", func(w http.ResponseWriter, r *http.Request) {
		seen, ok := capt.requireProof(w, r)
		if !ok {
			return
		}
		capt.mu.Lock()
		capt.revokes = append(capt.revokes, r.Method+" "+r.URL.Path)
		capt.revokeProofs = append(capt.revokeProofs, seen)
		capt.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"revoked": true})
	})
	mux.HandleFunc("/api/v1/cli-login/"+requestID+"/collect", func(w http.ResponseWriter, r *http.Request) {
		idx := capt.recordCollectAuth(r.Header.Get("Authorization"))
		seen, ok := capt.requireProof(w, r)
		if !ok {
			return
		}
		capt.mu.Lock()
		capt.collectProofs = append(capt.collectProofs, seen)
		capt.mu.Unlock()
		if idx >= len(collectSequence) {
			idx = len(collectSequence) - 1
		}
		collectSequence[idx](w)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func collectLoginPending(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"status": "pending"}})
}

func collectLoginDenied(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"status": "denied"}})
}

func collectLoginExpired(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"status": "expired"}})
}

func collectLoginGone(w http.ResponseWriter) {
	w.WriteHeader(http.StatusGone)
}

func collectLoginSuccess(sessionID, token string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"status":          "collected",
				"token":           token,
				"session_id":      sessionID,
				"absolute_expiry": time.Now().Add(8 * time.Hour).UTC().Format(time.RFC3339),
			},
		})
	}
}

// ── TestLogin_HappyPath ────────────────────────────────────────────────────────────

func TestLogin_HappyPath(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	opener := overrideLoginBrowserOpener(t)

	const requestID = "cli-login-test-1"
	const userCode = "WJKD-7RTN"
	const sessionToken = "test-session-token-value-abcdef0123456789012"
	const sessionID = "sess-login-1"

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, requestID, userCode, capt, []func(w http.ResponseWriter){
		collectLoginPending, collectLoginPending, collectLoginSuccess(sessionID, sessionToken),
	})

	loginURL = srv.URL
	loginName = "test-login"

	out := captureStdout(t, func() {
		require.NoError(t, runLogin(loginCmd, nil))
	})

	assert.Contains(t, out, userCode)
	assert.Contains(t, out, "Logged in as")

	// The session token must never appear in command output, at any verbosity
	// (Issue #3721 [REQUIRED TEST] shape, mirrored from the credential-enrol command).
	assert.False(t, strings.Contains(out, sessionToken),
		"the session token must never appear in command output")

	// The verifier (sent only as the collect Authorization header) must never appear
	// in the printed confirmation URL.
	require.NotEmpty(t, opener.opened())
	confirmURL := opener.opened()[0]
	assert.Contains(t, confirmURL, requestID)
	assert.False(t, strings.Contains(out, confirmURL[strings.Index(confirmURL, "request_id="):]) &&
		strings.Contains(confirmURL, "verifier"), "confirmation URL must never carry the verifier")

	// Lodge must never send the raw verifier — only its hash.
	var lodgeReq map[string]string
	require.NoError(t, json.Unmarshal(capt.lodgeBody, &lodgeReq))
	verifierHash, ok := lodgeReq["verifier_hash"]
	require.True(t, ok)
	assert.Len(t, verifierHash, 64, "verifier_hash must be a SHA-256 hex digest")

	// Every collect poll must authenticate with the same bearer verifier.
	collectAuths := capt.getCollectAuths()
	require.Len(t, collectAuths, 3)
	for _, h := range collectAuths {
		assert.True(t, strings.HasPrefix(h, "Bearer "))
	}
	assert.Equal(t, collectAuths[0], collectAuths[1], "the same verifier must be presented on every poll")
	assert.Equal(t, collectAuths[1], collectAuths[2])

	rec, err := loadSessionToken()
	require.NoError(t, err)
	require.NotNil(t, rec, "a working session must be left behind so the next ordinary cfg command succeeds")
	assert.Equal(t, sessionToken, rec.Token)
	assert.Equal(t, sessionID, rec.SessionID)
	assert.Equal(t, srv.URL, rec.ControllerURL)
	assert.Equal(t, "test-login", rec.ConnectionName)

	reg, err := newConnectionRegistry()
	require.NoError(t, err)
	entry, err := reg.Get("test-login")
	require.NoError(t, err)
	require.NotNil(t, entry, "a successful login must register the connection")
	assert.Equal(t, srv.URL, entry.ControllerURL)
	assert.Equal(t, "browser", entry.UnlockMethod)
}

// ── no loopback listener (planning-review amendment, Issue #3721 [REQUIRED TEST]) ──

// ownListeningTCPPorts returns a set identifying every TCP socket, in this process, that
// is currently in the LISTEN state — cross-referencing /proc/self/net/tcp{,6} (every
// listening socket visible in this process's network namespace) against
// /proc/self/fd (the sockets this process actually holds open), so sockets owned by
// unrelated processes sharing the namespace are not misattributed to it. Linux-only:
// TestLogin_OpensNoListeningSocket skips elsewhere.
func ownListeningTCPPorts(t *testing.T) map[string]bool {
	t.Helper()

	inodes := map[string]bool{}
	fds, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	for _, fd := range fds {
		link, err := os.Readlink("/proc/self/fd/" + fd.Name())
		if err != nil {
			continue // the fd can vanish between ReadDir and Readlink; not a listener either way
		}
		if inode, ok := strings.CutPrefix(link, "socket:["); ok {
			inodes[strings.TrimSuffix(inode, "]")] = true
		}
	}

	ports := map[string]bool{}
	for _, procFile := range []string{"/proc/self/net/tcp", "/proc/self/net/tcp6"} {
		f, err := os.Open(procFile)
		if err != nil {
			continue // tcp6 is absent when IPv6 is disabled
		}
		scanner := bufio.NewScanner(f)
		scanner.Scan() // header line
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 {
				continue
			}
			const tcpStateListen = "0A"
			localAddr, state, inode := fields[1], fields[3], fields[9]
			if state == tcpStateListen && inodes[inode] {
				ports[procFile+" "+localAddr] = true
			}
		}
		_ = f.Close()
	}
	return ports
}

// TestLogin_OpensNoListeningSocket is the runtime counterpart to the planning-review
// amendment carried into this story: "do not add a loopback listener to the CLI"
// (rejected because no nonce or origin check closes the case where a crafted link names
// a port an attacker controls). login.go's absence of a net.Listen call is a static
// property that a later edit could silently reintroduce — this test catches that at
// runtime by comparing this process's own listening TCP sockets immediately before and
// immediately after a full login flow (lodge, poll, collect, store).
func TestLogin_OpensNoListeningSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("listening-socket introspection reads /proc and only runs on Linux; CI's unit-tests job runs on ubuntu-latest, where this test executes for real")
	}

	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	const requestID = "cli-login-listener-probe"
	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, requestID, "LSTN-0001", capt, []func(w http.ResponseWriter){
		collectLoginPending, collectLoginSuccess("sess-listener-probe", "listener-probe-token-0123456789abcdef"),
	})
	loginURL = srv.URL

	// Captured after srv (and its own listening socket) already exist, so this baseline
	// isolates whatever runLogin itself opens.
	before := ownListeningTCPPorts(t)

	require.NoError(t, runLogin(loginCmd, nil))

	after := ownListeningTCPPorts(t)
	assert.Equal(t, before, after, "runLogin must not open any new listening TCP socket")
}

// ── distinct terminal outcomes ────────────────────────────────────────────────────

func TestLogin_Denied(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "cli-login-test-2", "AAAA-BBBB", capt, []func(w http.ResponseWriter){collectLoginDenied})
	loginURL = srv.URL

	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, errCliLoginDenied)

	rec, err := loadSessionToken()
	require.NoError(t, err)
	assert.Nil(t, rec, "a denied request must not leave a session behind")

	reg, err := newConnectionRegistry()
	require.NoError(t, err)
	entry, err := reg.Get(deriveConnectionName(srv.URL))
	require.NoError(t, err)
	assert.Nil(t, entry, "a denied request must not register a connection")
}

func TestLogin_ExpiredSurfacesAsTimeout(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "cli-login-test-3", "AAAA-BBBB", capt, []func(w http.ResponseWriter){collectLoginExpired})
	loginURL = srv.URL

	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, errCliLoginTimedOut)
	assert.Contains(t, err.Error(), "cfg credential enrol", "the timeout message must name the headless enrolment command")

	rec, err := loadSessionToken()
	require.NoError(t, err)
	assert.Nil(t, rec)
}

func TestLogin_AlreadyGone(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "cli-login-test-4", "AAAA-BBBB", capt, []func(w http.ResponseWriter){collectLoginGone})
	loginURL = srv.URL

	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, errCliLoginGone)
}

func TestLogin_OperatorInterrupt(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "cli-login-test-5", "AAAA-BBBB", capt, []func(w http.ResponseWriter){collectLoginPending})
	loginURL = srv.URL
	loginWaitTimeout = time.Minute // long enough that only the interrupt can end the wait

	ctx, cancel := context.WithCancel(context.Background())
	origSignalFn := loginSignalContextFn
	loginSignalContextFn = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	t.Cleanup(func() { loginSignalContextFn = origSignalFn })

	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, errCliLoginInterrupted)

	rec, err := loadSessionToken()
	require.NoError(t, err)
	assert.Nil(t, rec, "an operator interrupt must not leave a session behind")
}

// TestPollForCliLoginCollection_WaitTimeout covers the client-side wait-timeout
// directly, independent of signal wiring: a context.WithTimeout deadline, not a server
// "expired" status, produces the exact same distinct errCliLoginTimedOut outcome
// (Issue #3721 AC).
func TestPollForCliLoginCollection_WaitTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collectLoginPending(w)
	}))
	defer srv.Close()

	client, err := NewAPIClient(&APIClientConfig{BaseURL: srv.URL, BearerToken: "verifier", TLSInsecure: true})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	_, err = pollForCliLoginCollection(ctx, client, "cli-login-x", 5*time.Millisecond, io.Discard)
	require.Error(t, err)
	assert.ErrorIs(t, err, errCliLoginTimedOut)
}

// ── validation ─────────────────────────────────────────────────────────────────────

func TestLogin_RequiresURL(t *testing.T) {
	setLoginFlags(t)
	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--url is required")
}

func TestLogin_RefusesNonHTTPS(t *testing.T) {
	setLoginFlags(t)
	loginURL = "http://controller.example.com:9443"

	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires HTTPS")
}

// ── --tls-insecure confirmation gate ──────────────────────────────────────────────

// TestLogin_TLSInsecureRequiresTypedConfirmation covers the session-token confirmation
// gate on this command (Story #396 shape, as enforced at connect.go and
// client_helpers.go). cfg login is the worst case of the three paths: with the server
// certificate unverified it presents the collect verifier as a bearer credential AND
// receives a freshly minted session token in the collect response body, so an
// interposing party harvests a live session outright. Nothing may reach the network
// before the confirmation is given.
func TestLogin_TLSInsecureRequiresTypedConfirmation(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	opener := overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "cli-login-test-6", "AAAA-BBBB", capt,
		[]func(w http.ResponseWriter){collectLoginSuccess("sess-insecure", "token-insecure")})
	loginURL = srv.URL
	loginTLSInsecure = true

	// Withhold the confirmation for this run.
	isTTYFn = func() bool { return false }
	t.Setenv("CFGMS_TLS_INSECURE_CONFIRM", "")

	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CFGMS_TLS_INSECURE_CONFIRM=yes")

	capt.mu.Lock()
	lodgeBody := capt.lodgeBody
	capt.mu.Unlock()
	assert.Nil(t, lodgeBody, "no login request may be lodged before the confirmation is given")
	assert.Empty(t, capt.getCollectAuths(),
		"the verifier must never be sent over an unverified connection without confirmation")
	assert.Empty(t, opener.opened(), "no browser may be opened for a login that was refused")

	rec, err := loadSessionToken()
	require.NoError(t, err)
	assert.Nil(t, rec, "a refused confirmation must not leave a session behind")
}

// TestLogin_TLSInsecureViaEnvRequiresTypedConfirmation asserts CFGMS_TLS_INSECURE=true
// in the environment takes the same gate as the flag — the env var must never silently
// downgrade verification for a session-minting command.
func TestLogin_TLSInsecureViaEnvRequiresTypedConfirmation(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "cli-login-test-7", "AAAA-BBBB", capt,
		[]func(w http.ResponseWriter){collectLoginSuccess("sess-env", "token-env")})
	loginURL = srv.URL

	loginTLSInsecure = false                   // the flag is off ...
	t.Setenv("CFGMS_TLS_INSECURE", "true")     // ... and only the environment enables it
	isTTYFn = func() bool { return false }     //
	t.Setenv("CFGMS_TLS_INSECURE_CONFIRM", "") // confirmation withheld

	err := runLogin(loginCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CFGMS_TLS_INSECURE_CONFIRM=yes")

	capt.mu.Lock()
	lodgeBody := capt.lodgeBody
	capt.mu.Unlock()
	assert.Nil(t, lodgeBody, "the environment variable must not bypass the gate")
}

// TestLogin_TLSInsecureConfirmedProceedsWithWarning is the other half of the gate: once
// confirmed the login completes, and the operator has seen the warning rather than
// being downgraded silently.
func TestLogin_TLSInsecureConfirmedProceedsWithWarning(t *testing.T) {
	setLoginFlags(t)
	warnings := allowTLSInsecureSession(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	const token = "confirmed-session-token-value-0123456789abc"
	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "cli-login-test-8", "AAAA-BBBB", capt,
		[]func(w http.ResponseWriter){collectLoginSuccess("sess-confirmed", token)})
	loginURL = srv.URL
	loginTLSInsecure = true

	require.NoError(t, runLogin(loginCmd, nil))
	assert.Contains(t, warnings.String(), tlsInsecureSessionWarning,
		"the operator must see the warning even on a confirmed run")

	rec, err := loadSessionToken()
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, token, rec.Token)
}

// ── verifier / URL construction ───────────────────────────────────────────────────

func TestGenerateCliLoginVerifier_UniqueAndHashable(t *testing.T) {
	a, err := generateCliLoginVerifier()
	require.NoError(t, err)
	b, err := generateCliLoginVerifier()
	require.NoError(t, err)
	assert.NotEqual(t, a, b, "each verifier must be freshly random")

	hashA := hashCliLoginVerifier(a)
	assert.Len(t, hashA, 64)
	assert.Equal(t, hashA, hashCliLoginVerifier(a), "hashing must be deterministic")
	assert.NotEqual(t, hashA, hashCliLoginVerifier(b))
}

func TestBuildCliLoginConfirmURL_CarriesRequestIDOnly(t *testing.T) {
	u := buildCliLoginConfirmURL("https://controller.example.com:9443", "cli-login-abc123")
	assert.Contains(t, u, "cli-login-abc123")
	assert.Contains(t, u, "https://controller.example.com:9443")
	assert.False(t, strings.Contains(u, "verifier"), "the confirmation URL must never reference a verifier field")
}

// ── revoked-vs-expired existing-session distinction ───────────────────────────────

func newSessionErrorServer(t *testing.T, code string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error": map[string]interface{}{"code": code, "message": "unauthorized"},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDescribeExistingCliSession_Revoked(t *testing.T) {
	srv := newSessionErrorServer(t, "SESSION_REVOKED")
	overrideSessionStore(t, newTestSessionStore())
	bindTestSession(t, &sessionRecord{
		Token:          "prior-token",
		SessionID:      "sess-old",
		ControllerURL:  srv.URL,
		ConnectionName: "old",
		AbsoluteExpiry: time.Now().Add(time.Hour),
	})

	note := describeExistingCliSession(context.Background(), true, "")
	assert.Contains(t, note, "revoked")
	assert.Contains(t, note, "administrator")
}

func TestDescribeExistingCliSession_Expired(t *testing.T) {
	srv := newSessionErrorServer(t, "SESSION_EXPIRED")
	overrideSessionStore(t, newTestSessionStore())
	bindTestSession(t, &sessionRecord{
		Token:          "prior-token",
		SessionID:      "sess-old",
		ControllerURL:  srv.URL,
		ConnectionName: "old",
		AbsoluteExpiry: time.Now().Add(time.Hour),
	})

	note := describeExistingCliSession(context.Background(), true, "")
	assert.Contains(t, note, "expired")
	assert.False(t, strings.Contains(note, "revoked"))
}

func TestDescribeExistingCliSession_NoStoredSession(t *testing.T) {
	overrideSessionStore(t, newTestSessionStore())
	note := describeExistingCliSession(context.Background(), true, "")
	assert.Empty(t, note)
}

func TestDescribeExistingCliSession_MessagesAreDistinct(t *testing.T) {
	revokedSrv := newSessionErrorServer(t, "SESSION_REVOKED")
	overrideSessionStore(t, newTestSessionStore())
	bindTestSession(t, &sessionRecord{
		Token: "t", SessionID: "s", ControllerURL: revokedSrv.URL, AbsoluteExpiry: time.Now().Add(time.Hour),
	})
	revokedNote := describeExistingCliSession(context.Background(), true, "")

	expiredSrv := newSessionErrorServer(t, "SESSION_EXPIRED")
	bindTestSession(t, &sessionRecord{
		Token: "t", SessionID: "s", ControllerURL: expiredSrv.URL, AbsoluteExpiry: time.Now().Add(time.Hour),
	})
	expiredNote := describeExistingCliSession(context.Background(), true, "")

	require.NotEmpty(t, revokedNote)
	require.NotEmpty(t, expiredNote)
	assert.NotEqual(t, revokedNote, expiredNote, "a revoked session and an expired one must render distinct messages")
}

// TestLogin_RegistryFailureRevokesTheCollectedSession: the session exists as soon as
// collect returns it and its key lives only in this process, so a failure before the
// store ends it.
func TestLogin_RegistryFailureRevokesTheCollectedSession(t *testing.T) {
	setLoginFlags(t)
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	overrideLoginBrowserOpener(t)
	// A regular file where the config directory should be: the registry cannot be created.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	orig := userConfigDirFn
	userConfigDirFn = func() (string, error) { return blocker, nil }
	t.Cleanup(func() { userConfigDirFn = orig })

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "req-reg", "IIII-JJJJ", capt, []func(w http.ResponseWriter){
		collectLoginSuccess("sess-login-reg", strings.Repeat("Q", 43)),
	})
	loginURL, loginName = srv.URL, "login-reg"

	var err error
	_ = captureStdoutQuiet(func() { err = runLogin(loginCmd, nil) })

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to open connection registry")
	capt.mu.Lock()
	defer capt.mu.Unlock()
	require.Equal(t, []string{"DELETE /api/v1/sessions/sess-login-reg"}, capt.revokes)
	require.Len(t, capt.lodgeProofs, 1)
	assert.Equal(t, capt.lodgeProofs[0], capt.revokeProofs[0], "the revoke carries a proof of the login's key")
	assert.NotContains(t, store.secrets, sessionTokenKey)
	for k := range store.secrets {
		assert.False(t, strings.HasPrefix(k, deviceKeyItemPrefix), "no key item is left")
	}
}
