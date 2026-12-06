// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerConfig "github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/features/controller/server"
	"github.com/cfgis/cfgms/pkg/cert"
	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// sessionCapturingLogger records every log message (all levels) so the test can assert
// that raw session token values never appear in controller log output (ADR-014 security
// invariant: the controller stores and logs only SHA-256(token), never the raw token).
type sessionCapturingLogger struct {
	mu  sync.Mutex
	buf strings.Builder
}

func newSessionCapturingLogger() *sessionCapturingLogger { return &sessionCapturingLogger{} }

func (l *sessionCapturingLogger) record(msg string, kv ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.WriteString(msg)
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&l.buf, " %v=%v", kv[i], kv[i+1])
	}
	l.buf.WriteByte('\n')
}
func (l *sessionCapturingLogger) captured() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *sessionCapturingLogger) Debug(msg string, kv ...interface{}) { l.record(msg, kv...) }
func (l *sessionCapturingLogger) Info(msg string, kv ...interface{})  { l.record(msg, kv...) }
func (l *sessionCapturingLogger) Warn(msg string, kv ...interface{})  { l.record(msg, kv...) }
func (l *sessionCapturingLogger) Error(msg string, kv ...interface{}) { l.record(msg, kv...) }
func (l *sessionCapturingLogger) Fatal(msg string, kv ...interface{}) { l.record(msg, kv...) }
func (l *sessionCapturingLogger) DebugCtx(_ context.Context, msg string, kv ...interface{}) {
	l.record(msg, kv...)
}
func (l *sessionCapturingLogger) InfoCtx(_ context.Context, msg string, kv ...interface{}) {
	l.record(msg, kv...)
}
func (l *sessionCapturingLogger) WarnCtx(_ context.Context, msg string, kv ...interface{}) {
	l.record(msg, kv...)
}
func (l *sessionCapturingLogger) ErrorCtx(_ context.Context, msg string, kv ...interface{}) {
	l.record(msg, kv...)
}
func (l *sessionCapturingLogger) FatalCtx(_ context.Context, msg string, kv ...interface{}) {
	l.record(msg, kv...)
}

// sessionFreePort returns an available TCP port on localhost.
func sessionFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

// sessionCreateResponse mirrors the JSON returned by POST /api/v1/sessions.
type sessionCreateResponse struct {
	SessionID string    `json:"session_id"`
	Token     string    `json:"token"`
	IssuedAt  time.Time `json:"issued_at"`
}

// sessionListResponse mirrors the JSON returned by GET /api/v1/sessions.
type sessionListResponse struct {
	Sessions []struct {
		SessionID string `json:"session_id"`
	} `json:"sessions"`
}

// newTestControllerConfig builds a minimal controller config for integration tests.
// httpPort must be a specific port (not 0) so GetHTTPListenAddr() returns a usable address.
func newTestControllerConfig(t *testing.T, httpPort int, certPath, storageRoot, sqlitePath string) *controllerConfig.Config {
	return &controllerConfig.Config{
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", httpPort),
		// The proof host: a session proof is accepted only for a host the controller answers to.
		ExternalURL:       fmt.Sprintf("https://127.0.0.1:%d", httpPort),
		MetricsListenAddr: fmt.Sprintf("127.0.0.1:%d", sessionFreePort(t)),
		AdminBundlePath:   filepath.Join(storageRoot, "admin.bundle.yaml"),
		CertPath:          certPath,
		// The durable audit signing key store needs a data directory; it is shared by
		// the controllers of a restart test through storageRoot.
		DataDir: filepath.Join(storageRoot, "data"),
		Storage: &controllerConfig.StorageConfig{
			Provider:     "flatfile",
			FlatfileRoot: storageRoot,
			SQLitePath:   sqlitePath,
		},
		Certificate: &controllerConfig.CertificateConfig{
			EnableCertManagement:   true,
			CAPath:                 filepath.Join(certPath, "ca"),
			RenewalThresholdDays:   1,
			ServerCertValidityDays: 1,
			ClientCertValidityDays: 1,
			Server: &controllerConfig.ServerCertificateConfig{
				CommonName:   "localhost",
				DNSNames:     []string{"localhost", "127.0.0.1"},
				IPAddresses:  []string{"127.0.0.1", "::1"},
				Organization: "Test Organization",
			},
		},
	}
}

// adminHTTPClient builds an *http.Client that presents the given admin mTLS cert and
// trusts the CA from certMgr.
func adminHTTPClient(t *testing.T, certMgr *cert.Manager, adminTLSCert tls.Certificate) *http.Client {
	t.Helper()
	caPEM, err := certMgr.GetCACertificate()
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caPEM), "CA pool append")

	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{adminTLSCert},
				RootCAs:      caPool,
				MinVersion:   tls.VersionTLS12,
			},
		},
	}
}

// noAuthHTTPClient builds an *http.Client that trusts the CA but presents no client cert.
func noAuthHTTPClient(t *testing.T, certMgr *cert.Manager) *http.Client {
	t.Helper()
	caPEM, err := certMgr.GetCACertificate()
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caPEM), "CA pool append")

	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

// waitForHTTPReady polls GET /api/v1/health until the controller answers or times out.
func waitForHTTPReady(t *testing.T, httpClient *http.Client, base string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(base + "/api/v1/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 500 {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("controller HTTP not ready at %s within %v", base, timeout)
}

// startController boots a controller, waits for it to be ready, and registers cleanup.
// The admin credential is an admin bundle bound to an administrator account, issued the
// way bootstrap-admin issues one (an admin certificate with no bound account authorizes
// nothing); a bundle that already exists at bundlePath (a restart) is reused. Returns
// the running controller, the HTTPS base URL and a client presenting the admin
// certificate.
func startController(t *testing.T, cfg *controllerConfig.Config, logger logging.Logger, bundlePath string) (*server.Server, string, *http.Client) {
	t.Helper()
	ctrl, err := server.New(cfg, logger)
	require.NoError(t, err, "server.New")

	errCh := make(chan error, 1)
	go func() { errCh <- ctrl.Start() }()
	t.Cleanup(func() {
		if err := ctrl.Stop(); err != nil && !strings.Contains(err.Error(), "not running") {
			t.Logf("controller Stop: %v", err)
		}
	})

	certMgr := ctrl.GetCertificateManager()
	require.NotNil(t, certMgr, "controller certificate manager")
	if _, statErr := os.Stat(bundlePath); os.IsNotExist(statErr) {
		require.NoError(t, initialization.IssueAdminBundle(cfg, logging.NewNoopLogger(), "integ-session-admin", bundlePath, false), "IssueAdminBundle")
	}
	adminBundle, err := certbundle.Read(bundlePath)
	require.NoError(t, err, "read admin bundle")
	adminTLSCert, err := tls.X509KeyPair([]byte(adminBundle.CertPEM), []byte(adminBundle.KeyPEM))
	require.NoError(t, err)
	client := adminHTTPClient(t, certMgr, adminTLSCert)

	base := fmt.Sprintf("https://%s", cfg.ListenAddr)
	waitForHTTPReady(t, client, base, 30*time.Second)
	return ctrl, base, client
}

// initController runs first-run initialization (creates the CA and the init marker
// server.New requires), as `controller --init` does.
func initController(t *testing.T, cfg *controllerConfig.Config) {
	t.Helper()
	_, err := initialization.Run(cfg, logging.NewNoopLogger())
	require.NoError(t, err, "initialization.Run")
}

// sessionDeviceKey is the key a CLI session is bound to: every request of the session
// carries a DPoP proof made with it.
type sessionDeviceKey struct{ key *ecdsa.PrivateKey }

func newSessionDeviceKey(t *testing.T) *sessionDeviceKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return &sessionDeviceKey{key: k}
}

// prove sets the DPoP header on req; token is the credential the request carries ("" for
// a request that opens a session). A nil key sends no proof.
func (k *sessionDeviceKey) prove(t *testing.T, req *http.Request, token string) {
	t.Helper()
	if k == nil {
		return
	}
	proof, err := dpop.Sign(k.key, dpop.Request{Method: req.Method, URL: req.URL.String(), Token: token, Time: time.Now()})
	require.NoError(t, err)
	req.Header.Set(dpop.HeaderName, proof)
}

// issueSession calls POST /api/v1/sessions with the given HTTP client (must carry admin
// mTLS cert) and a DPoP proof from a new device key, and returns the session token and
// the key the session is bound to.
func issueSession(t *testing.T, client *http.Client, base string) (string, *sessionDeviceKey) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"connection_name": "integ-test"})
	require.NoError(t, err)

	key := newSessionDeviceKey(t)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/api/v1/sessions", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	key.prove(t, req, "")
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode,
		"POST /api/v1/sessions must return 201; body: %s", string(bodyBytes))

	var respData sessionCreateResponse
	require.NoError(t, json.Unmarshal(bodyBytes, &respData))
	require.NotEmpty(t, respData.Token, "response must contain a token")
	return respData.Token, key
}

// validateSession calls GET /api/v1/sessions with the session token as a DPoP credential
// and a proof from key (nil key: no proof). Returns (statusCode, response body).
func validateSession(t *testing.T, client *http.Client, base, token string, key *sessionDeviceKey) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/api/v1/sessions", nil)
	require.NoError(t, err)
	// The session token is a DPoP credential: middleware validates it with the proof.
	req.Header.Set("Authorization", "DPoP "+token)
	key.prove(t, req, token)

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(bodyBytes)
}

// TestSessionStore_SQLite_PersistenceAcrossRestart verifies the full session store
// bootstrap path (Issue #2774, epic #2735):
//
//  1. A real controller boots via server.New() + server.Start() with SQLite configured.
//  2. A real POST /api/v1/sessions issues a token via mTLS admin cert.
//  3. The controller is stopped (simulating a restart).
//  4. A second controller opens the same SQLite path.
//  5. The original token validates against the new controller — proving session durability.
//  6. The raw token value never appears in controller log output or the SQLite file bytes.
func TestSessionStore_SQLite_PersistenceAcrossRestart(t *testing.T) {
	tempDir := t.TempDir()
	certPath := filepath.Join(tempDir, "certs")
	sqlitePath := filepath.Join(tempDir, "cfgms.db")
	storageRoot := filepath.Join(tempDir, "storage")

	bundlePath := filepath.Join(tempDir, "integ-session-admin.bundle.yaml")
	require.NoError(t, os.MkdirAll(certPath, 0755))

	// ── Phase 1: first controller ──────────────────────────────────────────────
	httpPort1 := sessionFreePort(t)
	cfg1 := newTestControllerConfig(t, httpPort1, certPath, storageRoot, sqlitePath)

	logger1 := newSessionCapturingLogger()
	initController(t, cfg1)
	ctrl1, base1, adminClient := startController(t, cfg1, logger1, bundlePath)

	// A session token is presented without a client certificate (a certificate plus a
	// token is a credential conflict).
	plain1 := noAuthHTTPClient(t, ctrl1.GetCertificateManager())
	token, key := issueSession(t, adminClient, base1)
	t.Logf("issued session token (length=%d)", len(token))

	// Immediately validate: proves the token works on the issuing controller.
	code, _ := validateSession(t, plain1, base1, token, key)
	assert.Equal(t, http.StatusOK, code, "token must validate on issuing controller")

	// Assert raw token never appears in log output from the issuing controller.
	log1 := logger1.captured()
	assert.NotContains(t, log1, token,
		"raw session token must not appear in controller log output (ADR-014 security invariant)")

	// Stop the first controller (simulates a process restart).
	err := ctrl1.Stop()
	if err != nil && !strings.Contains(err.Error(), "not running") {
		t.Logf("ctrl1.Stop: %v", err)
	}
	// Remove the cleanup registered by startController so we don't double-stop.
	// (t.Cleanup callbacks run in reverse order — the registered one fires last; it
	// checks "not running" so a second Stop is safe.)

	// ── Phase 2: second controller against the same SQLite ─────────────────────
	httpPort2 := sessionFreePort(t)
	cfg2 := newTestControllerConfig(t, httpPort2, certPath, storageRoot, sqlitePath)

	logger2 := newSessionCapturingLogger()
	ctrl2, base2, _ := startController(t, cfg2, logger2, bundlePath)
	plain2 := noAuthHTTPClient(t, ctrl2.GetCertificateManager())

	// The token issued by controller-1 must still validate on controller-2.
	// The manager's loadFromStore path queries SQLite to rebuild the in-memory state.
	code2, body2 := validateSession(t, plain2, base2, token, key)
	assert.Equal(t, http.StatusOK, code2,
		"session token must survive controller restart when SQLite is configured; body: %s", body2)

	// A bound session still needs its key after the restart: the token alone is refused.
	codeNoProof, bodyNoProof := validateSession(t, plain2, base2, token, nil)
	assert.Equal(t, http.StatusUnauthorized, codeNoProof,
		"a bound session token without its proof must be refused after restart; body: %s", bodyNoProof)
	codeOther, bodyOther := validateSession(t, plain2, base2, token, newSessionDeviceKey(t))
	assert.Equal(t, http.StatusUnauthorized, codeOther,
		"a bound session token with another key's proof must be refused after restart; body: %s", bodyOther)
	codeKey, bodyKey := validateSession(t, plain2, base2, token, key)
	assert.Equal(t, http.StatusOK, codeKey, "the key holder is still accepted after the refusals; body: %s", bodyKey)

	// Assert raw token never appears in log output from the second controller either.
	log2 := logger2.captured()
	assert.NotContains(t, log2, token,
		"raw session token must not appear in second controller log output")

	// Assert raw token is not present in the SQLite file bytes.
	// Only session.HashToken(token) output may appear as the stored key.
	dbBytes, err := os.ReadFile(sqlitePath)
	require.NoError(t, err, "SQLite file must be readable for byte-level assertion")
	assert.NotContains(t, string(dbBytes), token,
		"raw session token must not appear in SQLite file bytes; only its SHA-256 hash may be stored")

	// Verify the hash IS present in the file (proving the record was written).
	tokenHash := session.HashToken(token)
	assert.Contains(t, string(dbBytes), tokenHash,
		"SHA-256 hash of session token must appear in SQLite file (proves the record was written)")
}

// TestSessionStore_InMemoryFallback_SessionsWorkAndAreNonDurable verifies:
//
//   - When no SQLitePath is configured, POST /api/v1/sessions returns 201 (not 503),
//     proving sessionManager is never nil even on the in-memory fallback path (Issue #2774).
//   - A session token issued by controller-1 is rejected by a fresh controller-2
//     started against the same config (no shared durable store), proving the fallback
//     store is genuinely non-durable.
func TestSessionStore_InMemoryFallback_SessionsWorkAndAreNonDurable(t *testing.T) {
	tempDir := t.TempDir()
	certPath := filepath.Join(tempDir, "certs")
	storageRoot := filepath.Join(tempDir, "storage")

	bundlePath := filepath.Join(tempDir, "integ-session-admin.bundle.yaml")
	require.NoError(t, os.MkdirAll(certPath, 0755))

	// ── Phase 1: controller with NO SQLitePath ─────────────────────────────────
	httpPort1 := sessionFreePort(t)
	// No SQLitePath — triggers in-memory fallback path in initializeSessionStore.
	cfg1 := newTestControllerConfig(t, httpPort1, certPath, storageRoot, "")

	initController(t, cfg1)
	ctrl1, base1, adminClient := startController(t, cfg1, logging.NewNoopLogger(), bundlePath)

	// POST /api/v1/sessions must return 201 (not 503 SESSION_UNAVAILABLE).
	// This is the direct AC for the nil-manager gap at handlers_sessions.go:42.
	// A session token is presented without a client certificate (a certificate plus a
	// token is a credential conflict).
	plain1 := noAuthHTTPClient(t, ctrl1.GetCertificateManager())
	token, key := issueSession(t, adminClient, base1)
	t.Logf("in-memory session token issued (length=%d)", len(token))

	// Validate it works on the same controller (proves the manager is wired correctly).
	code, _ := validateSession(t, plain1, base1, token, key)
	assert.Equal(t, http.StatusOK, code, "session must validate on issuing in-memory controller")

	// Stop controller-1 (in-memory store is lost).
	if err := ctrl1.Stop(); err != nil && !strings.Contains(err.Error(), "not running") {
		t.Logf("ctrl1.Stop: %v", err)
	}

	// ── Phase 2: second controller with NO SQLitePath ──────────────────────────
	httpPort2 := sessionFreePort(t)
	cfg2 := newTestControllerConfig(t, httpPort2, certPath, storageRoot, "")

	ctrl2, base2, _ := startController(t, cfg2, logging.NewNoopLogger(), bundlePath)
	plain2 := noAuthHTTPClient(t, ctrl2.GetCertificateManager())

	// The token issued by controller-1 must NOT validate on controller-2 (no shared store).
	// A 401 proves that in-memory sessions are non-durable — the session is genuinely gone
	// after the restart, ruling out any accidental durable path.
	code2, body2 := validateSession(t, plain2, base2, token, key)
	assert.Equal(t, http.StatusUnauthorized, code2,
		"in-memory session token must not survive restart (non-durable); body: %s", body2)
}
