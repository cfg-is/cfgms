// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	stwreg "github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// testValidDeviceID is a 64-character lowercase hex string used across registration handler tests.
var testValidDeviceID string

// testValidIdentityKeyPub is a base64-encoded 32-byte Ed25519 public key generated once per
// test binary run. Using a fixed-per-run key keeps tests deterministic within a run while
// avoiding a hardcoded test credential.
var testValidIdentityKeyPub string

// testValidCSRPEM is a PEM-encoded CERTIFICATE REQUEST over a throwaway ECDSA
// P-256 keypair, generated once per test binary run (Issue #3780). Registration
// handler tests need a real, signature-verifying CSR to exercise the
// steward-submits-a-CSR flow, but do not care about the specific keypair —
// reused across tests the same way testValidIdentityKeyPub is.
var testValidCSRPEM string

func init() {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("test setup: failed to generate Ed25519 key: " + err.Error())
	}
	testValidIdentityKeyPub = base64.StdEncoding.EncodeToString([]byte(pub))
	testValidDeviceID = deviceIDForKey([]byte(pub))

	csrPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic("test setup: failed to generate CSR keypair: " + err.Error())
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "test-steward"},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, csrPriv)
	if err != nil {
		panic("test setup: failed to create test CSR: " + err.Error())
	}
	testValidCSRPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
}

// newTestRegistrationStore creates a real SQLite-backed registration.Store for handler tests.
//
// The database is in-memory rather than a file under t.TempDir(). A file-backed
// path takes the provider's full schema-DDL path (~15 CREATE TABLEs plus indexes
// and the back-fill probes) against a WAL journal on real disk, measured at
// 0.4s-2.6s per call under -race; that cost is paid by every test in this file and
// is what pushed this package past the 10-minute per-binary hang detector. The
// in-memory path takes the provider's deserialize fast-path instead (~10ms) and is
// what pkg/testing.SetupTestStorage already uses for every other store in these
// tests. Isolation is unchanged: pkg/storage/providers/sqlite.openDB collapses any
// in-memory request to a *private*, single-connection database owned by this pool,
// so each call still gets its own store with no cross-test sharing. The store is a
// real SQLite store either way — no fake, no mock.
func newTestRegistrationStore(t *testing.T) registration.Store {
	t.Helper()
	store, err := interfaces.CreateRegistrationTokenStoreFromConfig(
		"sqlite",
		map[string]interface{}{"path": ":memory:"},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, store.Initialize(context.Background()))
	return registration.NewStorageAdapter(store)
}

// newHandleRegisterServer creates a minimal server for handleRegister unit tests.
// Pass a non-nil certMgr only when you need the handler to reach cert generation (200 path).
// Pass a non-nil logger to capture log output in tests; defaults to NoopLogger.
// Returns the server and the audit manager so tests can Flush and query audit entries.
func newHandleRegisterServer(t *testing.T, tokenStore registration.Store, certMgr *cert.Manager, loggers ...logging.Logger) (*Server, *audit.Manager) {
	t.Helper()

	// Isolate secrets storage per test to prevent shared-path contention on Windows CI.
	setTestSecretsEnv(t)

	cfg := config.DefaultConfig()
	cfg.Certificate.EnableCertManagement = false
	// Default config binds 0.0.0.0:4433; set ExternalAddress so getTransportAddress() succeeds.
	if cfg.Transport != nil {
		cfg.Transport.ExternalAddress = "localhost"
	}

	var logger logging.Logger
	if len(loggers) > 0 && loggers[0] != nil {
		logger = loggers[0]
	} else {
		logger = logging.NewNoopLogger()
	}

	storageManager := pkgtesting.SetupTestStorage(t)

	rbacManager := rbac.NewManagerWithStorage(
		storageManager.GetAuditStore(),
		storageManager.GetRBACStore(),
	)
	require.NoError(t, rbacManager.Initialize(context.Background()))
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rbacManager.Close(closeCtx)
	})

	tenantStore := tenant.NewStorageAdapter(storageManager.GetTenantStore())
	tenantManager := tenant.NewManager(tenantStore, rbacManager)

	controllerService := service.NewControllerService(logger)
	configService := service.NewConfigurationServiceV2(logger, storageManager, controllerService)
	rbacService := service.NewRBACService(rbacManager)

	auditMgr, err := audit.NewManager(storageManager.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	server, err := New(
		cfg, logger, controllerService, configService, nil, rbacService,
		certMgr, tenantManager, rbacManager,
		nil, nil,
		tokenStore,
		"",
		nil,
		auditMgr,
		nil, // No command publisher for basic tests
		nil, // No push store for basic tests
		nil, // No blob store for basic tests
		nil, // Issue #4208: health alert manager
		nil, // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	server.SetPendingStore(storageManager.GetPendingRegistrationStore())
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(closeCtx); err != nil {
			t.Errorf("server.Close: %v", err)
		}
	})
	return server, auditMgr
}

// newTestCertManager creates a real cert manager backed by a temp dir, loaded from
// the process-wide shared test CA (Issue #3797) rather than generating a fresh one.
func newTestCertManager(t *testing.T) *cert.Manager {
	t.Helper()
	return newSharedTestCertManager(t)
}

// newTestIntermediateCertManager creates a real cert manager whose active CA
// identity is a subordinate (regional intermediate) signed from a freshly
// generated test root — the Issue #3778 shape a controller cell backed by an
// imported regional intermediate has once S3's ImportSubordinateCA lands.
func newTestIntermediateCertManager(t *testing.T) *cert.Manager {
	t.Helper()
	rootMgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig: &cert.CAConfig{
			Organization:  "Test CFGMS Root",
			Country:       "US",
			ValidityDays:  3650,
			PathLength:    1,
			PathLengthSet: true,
		},
	})
	require.NoError(t, err)

	rootCertPEM, err := rootMgr.GetCACertificate()
	require.NoError(t, err)

	subKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	subCert, err := rootMgr.SignSubordinateCA(&subKey.PublicKey, &cert.SubordinateCAConfig{
		CommonName:   "Test CFGMS Regional Intermediate",
		Organization: "Test CFGMS",
		ValidityDays: 3650,
		PathLength:   0,
	})
	require.NoError(t, err)

	subKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(subKey),
	})

	intermediateMgr, err := cert.NewManagerFromCAMaterial(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
	}, subCert.CertificatePEM, subKeyPEM, rootCertPEM)
	require.NoError(t, err)
	return intermediateMgr
}

// postRegister sends a POST /api/v1/register request with valid device identity fields
// and returns the recorder. Use postRegisterWithBody for custom field combinations.
func postRegister(server *Server, token string) *httptest.ResponseRecorder {
	return postRegisterWithBody(server, RegistrationRequest{
		Token:          token,
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         testValidCSRPEM,
	})
}

// postRegisterWithBody sends a POST /api/v1/register with an arbitrary request body,
// allowing tests to set specific DeviceID, IdentityKeyPub, or KeyProtectionLevel values.
func postRegisterWithBody(server *Server, regReq RegistrationRequest) *httptest.ResponseRecorder {
	body, _ := json.Marshal(regReq)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleRegister(rec, req)
	return rec
}

// seedSiblingPendingEntry stores a second approved-eligible pending entry that
// asserts the same device_id as an existing one but carries a different identity
// key. handleRegister now refuses such a request on the wire (device_id must be
// SHA-256 of the key), so the duplicate-device_id claim guards are exercised by
// seeding the pending store directly.
func seedSiblingPendingEntry(t *testing.T, pendingStore business.PendingRegistrationStore, pendingID string, otherKey ed25519.PublicKey) string {
	t.Helper()
	orig, err := pendingStore.GetPendingByID(context.Background(), pendingID)
	require.NoError(t, err)
	require.NotNil(t, orig)
	sibling := *orig
	sibling.PendingID = orig.PendingID + "-sibling"
	sibling.StewardID = orig.StewardID + "-sibling"
	sibling.IdentityKeyPub = []byte(otherKey)
	require.NoError(t, pendingStore.AddPending(context.Background(), &sibling))
	return sibling.PendingID
}

// TestHandleRegister_Ed25519DeviceIDNotBoundToKey_400 verifies that an ed25519
// registration whose device_id is well-formed but is not SHA-256 of the raw
// identity key is refused and leaves no pending entry (ADR-010 §1).
func TestHandleRegister_Ed25519DeviceIDNotBoundToKey_400(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	const tenantID = "tenant-unbound-device-id"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         "cfgms_reg_unbound_device_id",
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
	}))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_unbound_device_id",
		DeviceID:       strings.Repeat("ab", 32),
		IdentityKeyPub: testValidIdentityKeyPub,
		KeyAlgorithm:   "ed25519",
		CSRPEM:         testValidCSRPEM,
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	entries, err := pendingStore.ListAll(context.Background(), tenantID)
	require.NoError(t, err)
	assert.Empty(t, entries, "a rejected registration must not create a pending entry")
}

func TestHandleRegister_RevokedToken_Returns401(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, auditMgr := newHandleRegisterServer(t, tokenStore, nil)

	revokedAt := time.Now().Add(-time.Hour)
	tok := &registration.Token{
		Token:         "cfgms_reg_revoked_token",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
		Revoked:       true,
		RevokedAt:     &revokedAt,
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_revoked_token")

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "revoked")

	require.NoError(t, auditMgr.Flush(context.Background()))
	entries, err := auditMgr.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "test-tenant"})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "registration_rejected", entries[0].Action)
	assert.Equal(t, string(business.AuditResultFailure), string(entries[0].Result))
	assert.Equal(t, string(business.AuditEventSecurityEvent), string(entries[0].EventType))
	// audit.RedactedKeys includes "token", so token_prefix is stored as [REDACTED] — never raw.
	assert.Equal(t, "[REDACTED]", entries[0].Details["token_prefix"],
		"token_prefix in audit detail must be redacted by the audit manager")
}

func TestHandleRegister_ExpiredToken_Returns401(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, auditMgr := newHandleRegisterServer(t, tokenStore, nil)

	pastExpiry := time.Now().Add(-time.Hour)
	tok := &registration.Token{
		Token:         "cfgms_reg_expired_token",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
		ExpiresAt:     &pastExpiry,
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_expired_token")

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "expired")

	require.NoError(t, auditMgr.Flush(context.Background()))
	entries, err := auditMgr.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "test-tenant"})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "registration_rejected", entries[0].Action)
	assert.Equal(t, string(business.AuditResultFailure), string(entries[0].Result))
	assert.Equal(t, string(business.AuditEventSecurityEvent), string(entries[0].EventType))
	// audit.RedactedKeys includes "token", so token_prefix is stored as [REDACTED] — never raw.
	assert.Equal(t, "[REDACTED]", entries[0].Details["token_prefix"],
		"token_prefix in audit detail must be redacted by the audit manager")
}

func TestHandleRegister_RetryDoesNotIssueSecondCertificate(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_retry_once",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec1 := postRegister(server, tok.Token)
	require.Equal(t, http.StatusOK, rec1.Code)
	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec1.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.ClientCert)

	// A transport retry of the same request is safe: it cannot generate a second
	// private key/certificate after the durable REST claim has committed.
	rec2 := postRegister(server, tok.Token)
	assert.Equal(t, http.StatusConflict, rec2.Code)
	assert.NotContains(t, rec2.Body.String(), "BEGIN CERTIFICATE")
}

func TestHandleRegister_ConcurrentClaimsIssueAtMostOneCertificate(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	const tokenStr = "cfgms_reg_parallel_certificate"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token: tokenStr, TenantID: "test-tenant", ControllerURL: "grpc://controller:7443",
	}))

	// One device racing itself. Only one of these may receive a private key —
	// that is the double-issuance the REST claim exists to prevent.
	const contenders = 16
	deviceID := testValidDeviceID
	start := make(chan struct{})
	recorders := make([]*httptest.ResponseRecorder, contenders)
	var wg sync.WaitGroup
	wg.Add(contenders)
	for i := 0; i < contenders; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			recorders[i] = postRegisterWithBody(server, RegistrationRequest{
				Token:          tokenStr,
				DeviceID:       deviceID,
				IdentityKeyPub: testValidIdentityKeyPub,
				CSRPEM:         testValidCSRPEM,
			})
		}(i)
	}
	close(start)
	wg.Wait()

	successes := 0
	conflicts := 0
	for _, rec := range recorders {
		switch rec.Code {
		case http.StatusOK:
			successes++
			var resp RegistrationResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.NotEmpty(t, resp.ClientCert)
		case http.StatusConflict:
			conflicts++
			assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE")
		default:
			t.Errorf("unexpected registration status %d: %s", rec.Code, rec.Body.String())
		}
	}
	assert.Equal(t, 1, successes)
	assert.Equal(t, contenders-1, conflicts)
}

// The claim is scoped to the device, not the token: a perennial fleet token
// (Issue #1690) must keep enrolling endpoints after the first one registers.
func TestHandleRegister_PerennialTokenEnrollsManyDevices(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	const tokenStr = "cfgms_reg_fleet_enrolment"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token: tokenStr, TenantID: "test-tenant", ControllerURL: "grpc://controller:7443",
	}))

	stewardIDs := make(map[string]bool)
	for i := 0; i < 5; i++ {
		devicePub, _, keyErr := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, keyErr)
		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          tokenStr,
			DeviceID:       deviceIDForKey([]byte(devicePub)),
			IdentityKeyPub: base64.StdEncoding.EncodeToString([]byte(devicePub)),
			CSRPEM:         testValidCSRPEM,
		})
		require.Equal(t, http.StatusOK, rec.Code,
			"device %d must enrol on the perennial token: %s", i, rec.Body.String())

		var resp RegistrationResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.NotEmpty(t, resp.ClientCert, "device %d must receive its own certificate", i)
		assert.False(t, stewardIDs[resp.StewardID], "steward IDs must be unique")
		stewardIDs[resp.StewardID] = true
	}

	tok, err := tokenStore.GetToken(context.Background(), tokenStr)
	require.NoError(t, err)
	assert.True(t, tok.IsValid(), "enrolment must not spend the fleet token")
}

// kvCapturingLogger captures both Warn message and key-value pairs for security assertions.
// It is not a mock — it satisfies logging.Logger via embedding NoopLogger while recording
// the key-value arguments so tests can verify sensitive fields are absent or truncated.
type kvCapturingLogger struct {
	logging.NoopLogger
	mu      sync.Mutex
	entries []kvLogEntry
}

type kvLogEntry struct {
	level string
	msg   string
	kvs   []interface{}
}

func (l *kvCapturingLogger) Info(msg string, kvs ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kvcopy := make([]interface{}, len(kvs))
	copy(kvcopy, kvs)
	l.entries = append(l.entries, kvLogEntry{level: "info", msg: msg, kvs: kvcopy})
}

func (l *kvCapturingLogger) Warn(msg string, kvs ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kvcopy := make([]interface{}, len(kvs))
	copy(kvcopy, kvs)
	l.entries = append(l.entries, kvLogEntry{level: "warn", msg: msg, kvs: kvcopy})
}

func (l *kvCapturingLogger) allEntries() []kvLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]kvLogEntry, len(l.entries))
	copy(out, l.entries)
	return out
}

func (l *kvCapturingLogger) warnEntries() []kvLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []kvLogEntry
	for _, e := range l.entries {
		if e.level == "warn" {
			out = append(out, e)
		}
	}
	return out
}

// allKVContains checks whether any captured log entry (any level) has a kv value that equals v.
func (l *kvCapturingLogger) allKVContains(v string) bool {
	for _, entry := range l.allEntries() {
		for i := 1; i < len(entry.kvs); i += 2 {
			if s, ok := entry.kvs[i].(string); ok && s == v {
				return true
			}
		}
	}
	return false
}

// allKVKeyHasValue checks whether any captured log entry has the given key with the given value.
func (l *kvCapturingLogger) allKVKeyHasValue(key, value string) bool {
	for _, entry := range l.allEntries() {
		for i := 0; i < len(entry.kvs)-1; i += 2 {
			if k, ok := entry.kvs[i].(string); ok && k == key {
				if v, ok2 := entry.kvs[i+1].(string); ok2 && v == value {
					return true
				}
			}
		}
	}
	return false
}

// warnKVContains checks whether any warn-level entry has a kv value that equals v.
func (l *kvCapturingLogger) warnKVContains(v string) bool {
	for _, entry := range l.warnEntries() {
		for i := 1; i < len(entry.kvs); i += 2 {
			if s, ok := entry.kvs[i].(string); ok && s == v {
				return true
			}
		}
	}
	return false
}

// TestHandleRegister_RevokedToken_LogsTokenPrefixNotFullToken verifies that the revoked-token
// warn path logs only a truncated token_prefix (max 8 chars) and never the full token value.
func TestHandleRegister_RevokedToken_LogsTokenPrefixNotFullToken(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	capLogger := &kvCapturingLogger{}
	server, _ := newHandleRegisterServer(t, tokenStore, nil, capLogger)

	fullToken := "cfgms_reg_revoked_loggingtest_12345"
	revokedAt := time.Now().Add(-time.Hour)
	tok := &registration.Token{
		Token:         fullToken,
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
		Revoked:       true,
		RevokedAt:     &revokedAt,
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, fullToken)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// The full token must not appear in any warn kv value.
	assert.False(t, capLogger.warnKVContains(fullToken),
		"full token must not be logged in the revoked-token path")

	// RedactedID produces an 8-char prefix followed by U+2026 ellipsis.
	expectedPrefix := fullToken[:8] + "…"
	assert.True(t, capLogger.warnKVContains(expectedPrefix),
		"token_prefix (first 8 chars + ellipsis) must be logged in the revoked-token path")
}

// TestHandleRegister_ExpiredToken_LogsTokenPrefixNotFullToken verifies that the expired-token
// warn path logs only a truncated token_prefix (max 8 chars) and never the full token value.
func TestHandleRegister_ExpiredToken_LogsTokenPrefixNotFullToken(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	capLogger := &kvCapturingLogger{}
	server, _ := newHandleRegisterServer(t, tokenStore, nil, capLogger)

	fullToken := "cfgms_reg_expired_loggingtest_12345"
	pastExpiry := time.Now().Add(-time.Hour)
	tok := &registration.Token{
		Token:         fullToken,
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
		ExpiresAt:     &pastExpiry,
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, fullToken)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	assert.False(t, capLogger.warnKVContains(fullToken),
		"full token must not be logged in the expired-token path")

	// RedactedID produces an 8-char prefix followed by U+2026 ellipsis.
	expectedPrefix := fullToken[:8] + "…"
	assert.True(t, capLogger.warnKVContains(expectedPrefix),
		"token_prefix (first 8 chars + ellipsis) must be logged in the expired-token path")
}

// TestHandleRegister_ValidToken_LogsRedactedPrefixNotFullToken verifies that the success path
// logs only the RedactedID form of the token and never the raw token value.
func TestHandleRegister_ValidToken_LogsRedactedPrefixNotFullToken(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	capLogger := &kvCapturingLogger{}
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr, capLogger)
	// Explicitly use always-approve hook: this test exercises the success (approve) log path.
	server.SetApprovalHook(&AlwaysApproveHook{})

	fullToken := "cfgms_reg_valid_loggingtest_12345"
	tok := &registration.Token{
		Token:         fullToken,
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, fullToken)
	assert.Equal(t, http.StatusOK, rec.Code)

	// Raw token must not appear in any logged kv value.
	assert.False(t, capLogger.allKVContains(fullToken),
		"raw token must not appear in any log field value on the success path")

	// The token_prefix key specifically must hold the RedactedID form (8 chars + U+2026 ellipsis).
	expectedPrefix := fullToken[:8] + "…"
	assert.True(t, capLogger.allKVKeyHasValue("token_prefix", expectedPrefix),
		"token_prefix key must hold the 8-char+ellipsis redacted form on the success path")
}

// newRegistrationApprovalServer creates a minimal server with a test API key that has
// all three registration approval permissions, wired to a real httptest.Server and a durable
// pending registration store (Issue #1696).
// Returns the server, the httptest.Server (caller must close it), and the pending store.
func newRegistrationApprovalServer(t *testing.T) (*Server, *httptest.Server, business.PendingRegistrationStore) {
	t.Helper()
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	// Wire a real SQLite-backed pending store (Issue #1696).
	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore, "test storage must provide a PendingRegistrationStore")
	server.SetPendingStore(pendingStore)

	// Add a test API key with all registration approval permissions.
	server.keyCache["reg-approval-key"] = &APIKey{
		ID:          "reg-approval-key-id",
		Key:         "reg-approval-key",
		Permissions: []string{"registration:list-pending", "registration:approve", "registration:deny"},
		TenantID:    "default",
	}

	ts := httptest.NewServer(server.router)
	return server, ts, pendingStore
}

func TestHandleListPendingRegistrations(t *testing.T) {
	_, ts, pendingStore := newRegistrationApprovalServer(t)
	defer ts.Close()

	makeRequest := func(t *testing.T) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), "GET", ts.URL+"/api/v1/registration/pending", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer reg-approval-key")
		resp, err := ts.Client().Do(req)
		require.NoError(t, err)
		return resp
	}

	t.Run("empty store returns empty array", func(t *testing.T) {
		resp := makeRequest(t)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)

		var pending []PendingRegistration
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&pending))
		assert.Empty(t, pending)
	})

	t.Run("returns pending entries from durable store", func(t *testing.T) {
		now := time.Now().UTC()
		// Use the same TenantID as the API key created in newRegistrationApprovalServer
		// ("default") so the scoped list returns this entry (Issue #2932 tenant scoping).
		entry := &business.PendingRegistrationEntry{
			PendingID:    "pending-list-test-1",
			StewardID:    "steward-list-test-1",
			TenantID:     "default",
			TokenStr:     "tok-list-1",
			SourceIP:     "192.168.1.1",
			RegisteredAt: now,
			ExpiresAt:    now.Add(5 * 24 * time.Hour),
			Status:       business.PendingRegistrationStatusPending,
		}
		require.NoError(t, pendingStore.AddPending(context.Background(), entry))

		resp := makeRequest(t)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)

		var pending []PendingRegistration
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&pending))
		require.Len(t, pending, 1)
		assert.Equal(t, "pending-list-test-1", pending[0].PendingID)
		assert.Equal(t, "steward-list-test-1", pending[0].StewardID)
		assert.Equal(t, "default", pending[0].TenantID)
		assert.Equal(t, "192.168.1.1", pending[0].SourceIP)
	})
}

func TestHandleApproveRegistration(t *testing.T) {
	server, ts, pendingStore := newRegistrationApprovalServer(t)
	defer ts.Close()

	makeApprove := func(t *testing.T, pendingID string) *httptest.ResponseRecorder {
		t.Helper()
		req := makeAdminRequest(t, "POST", "/api/v1/registration/"+pendingID+"/approve", nil)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		return rec
	}

	t.Run("happy path - marks pending entry as approved", func(t *testing.T) {
		now := time.Now().UTC()
		entry := &business.PendingRegistrationEntry{
			PendingID:    "pending-approve-1",
			StewardID:    "steward-approve-1",
			TenantID:     "tenant-a",
			TokenStr:     "tok-approve-1",
			SourceIP:     "10.0.0.1",
			RegisteredAt: now,
			ExpiresAt:    now.Add(5 * 24 * time.Hour),
			Status:       business.PendingRegistrationStatusPending,
		}
		require.NoError(t, pendingStore.AddPending(context.Background(), entry))

		rec := makeApprove(t, "pending-approve-1")

		assert.Equal(t, http.StatusOK, rec.Code)

		// Entry status must be updated to "approved" in the durable store.
		got, err := pendingStore.GetPendingByID(context.Background(), "pending-approve-1")
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusApproved, got.Status)
	})

	t.Run("not found returns 404", func(t *testing.T) {
		rec := makeApprove(t, "nonexistent-pending-id")

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Header().Get("Content-Type"), "text/plain")
	})
}

// TestHandleApproveRegistration_CrossTenantRefused is the REQUIRED regression test
// for Issue #4336: a caller scoped to tenant-a cannot approve a pending registration
// belonging to tenant-b. Calls the handler directly with only ctxkeys.TenantScope set
// (no ctxkeys.TenantID, no principal) — exactly what the pre-#4336 callerTenantID
// helper read as "" (unrestricted), so this fails (200 OK, entry approved) before
// this story's fix.
func TestHandleApproveRegistration_CrossTenantRefused(t *testing.T) {
	server, ts, pendingStore := newRegistrationApprovalServer(t)
	defer ts.Close()

	now := time.Now().UTC()
	entry := &business.PendingRegistrationEntry{
		PendingID:    "pending-tenant-b-1",
		StewardID:    "steward-tenant-b-1",
		TenantID:     "tenant-b",
		TokenStr:     "tok-tenant-b-1",
		SourceIP:     "10.0.0.2",
		RegisteredAt: now,
		ExpiresAt:    now.Add(5 * 24 * time.Hour),
		Status:       business.PendingRegistrationStatusPending,
	}
	require.NoError(t, pendingStore.AddPending(context.Background(), entry))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/registration/pending-tenant-b-1/approve", nil)
	req = mux.SetURLVars(req, map[string]string{"id": "pending-tenant-b-1"})
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope("tenant-a")))
	req = req.WithContext(withActor(req.Context(), &Principal{ID: "operator-a"}))
	rec := httptest.NewRecorder()
	server.handleApproveRegistration(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	got, err := pendingStore.GetPendingByID(context.Background(), "pending-tenant-b-1")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRegistrationStatusPending, got.Status,
		"a refused cross-tenant approve must not change status")
}

// quarantineHookForTest is a test-only RegistrationApprovalHook that always quarantines.
type quarantineHookForTest struct{}

func (*quarantineHookForTest) Evaluate(_ context.Context, _ RegistrationInput) (ApprovalDecision, string, error) {
	return DecisionQuarantine, "test quarantine", nil
}

// rejectHookForTest is a test-only RegistrationApprovalHook that always rejects.
type rejectHookForTest struct{}

func (*rejectHookForTest) Evaluate(_ context.Context, _ RegistrationInput) (ApprovalDecision, string, error) {
	return DecisionReject, "test rejection", nil
}

func TestHandleRegister_QuarantineReturns202NoCert(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	// No cert manager: quarantine path must not reach cert generation.
	server, auditMgr := newHandleRegisterServer(t, tokenStore, nil)
	server.SetApprovalHook(&quarantineHookForTest{})

	tok := &registration.Token{
		Token:         "cfgms_reg_quarantine_test",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_quarantine_test")

	assert.Equal(t, http.StatusAccepted, rec.Code, "quarantine decision must return HTTP 202")

	var pending RegistrationPendingResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &pending))
	assert.NotEmpty(t, pending.PendingID, "pending_id must be non-empty")
	assert.Equal(t, "test-tenant", pending.TenantID)
	assert.Equal(t, "pending", pending.Status)

	// Same-device retry is idempotent: return the same durable pending record
	// rather than creating a second pending registration.
	retry := postRegister(server, "cfgms_reg_quarantine_test")
	require.Equal(t, http.StatusAccepted, retry.Code)
	var retryPending RegistrationPendingResponse
	require.NoError(t, json.Unmarshal(retry.Body.Bytes(), &retryPending))
	assert.Equal(t, pending.PendingID, retryPending.PendingID)
	entries, err := server.pendingStore.ListPending(context.Background(), "test-tenant")
	require.NoError(t, err)
	assert.Len(t, entries, 1)

	// Verify no cert fields in the raw JSON — the struct definition must not carry them.
	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	assert.NotContains(t, raw, "client_cert", "quarantine response must not contain client_cert")
	assert.NotContains(t, raw, "client_key", "quarantine response must not contain client_key")
	assert.NotContains(t, raw, "ca_cert", "quarantine response must not contain ca_cert")

	// Verify the quarantine audit event was emitted.
	require.NoError(t, auditMgr.Flush(context.Background()))
	auditEntries, err := auditMgr.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "test-tenant"})
	require.NoError(t, err)
	require.Len(t, auditEntries, 1)
	assert.Equal(t, "registration_quarantined", auditEntries[0].Action)
	assert.Equal(t, string(business.AuditResultSuccess), string(auditEntries[0].Result))
	assert.Equal(t, string(business.AuditEventAuthentication), string(auditEntries[0].EventType))
}

func TestHandleRegister_ConcurrentClaimsCreateAtMostOnePendingRegistration(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	server.SetApprovalHook(&quarantineHookForTest{})

	const tokenStr = "cfgms_reg_parallel_pending"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token: tokenStr, TenantID: "test-tenant", ControllerURL: "grpc://controller:7443",
	}))

	// One device racing itself must produce exactly one quarantine entry, and the
	// retries that lose the race must be handed back that same entry rather than
	// a second one.
	const contenders = 16
	deviceID := testValidDeviceID
	start := make(chan struct{})
	recorders := make([]*httptest.ResponseRecorder, contenders)
	var wg sync.WaitGroup
	wg.Add(contenders)
	for i := 0; i < contenders; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			recorders[i] = postRegisterWithBody(server, RegistrationRequest{
				Token:          tokenStr,
				DeviceID:       deviceID,
				IdentityKeyPub: testValidIdentityKeyPub,
				CSRPEM:         testValidCSRPEM,
			})
		}(i)
	}
	close(start)
	wg.Wait()

	pendingIDs := make(map[string]bool)
	for _, rec := range recorders {
		switch rec.Code {
		case http.StatusAccepted:
			assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE")
			var resp RegistrationPendingResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			pendingIDs[resp.PendingID] = true
		case http.StatusConflict:
			// A retry that raced the entry's creation.
		default:
			t.Errorf("unexpected registration status %d: %s", rec.Code, rec.Body.String())
		}
	}
	assert.Len(t, pendingIDs, 1, "the device must only ever be told about one pending entry")

	entries, err := server.pendingStore.ListPending(context.Background(), "test-tenant")
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

// Quarantined devices sharing a perennial token must each get their own pending
// entry — never a handle to another device's registration.
func TestHandleRegister_QuarantineKeepsPerennialTokenUsableAndDeviceScoped(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	server.SetApprovalHook(&quarantineHookForTest{})

	const tokenStr = "cfgms_reg_quarantine_fleet"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token: tokenStr, TenantID: "test-tenant", ControllerURL: "grpc://controller:7443",
	}))

	pendingIDs := make(map[string]string)
	deviceKeys := make(map[string]string)
	for i := 0; i < 3; i++ {
		devicePub, _, keyErr := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, keyErr)
		deviceID := deviceIDForKey([]byte(devicePub))
		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          tokenStr,
			DeviceID:       deviceID,
			IdentityKeyPub: base64.StdEncoding.EncodeToString([]byte(devicePub)),
			CSRPEM:         testValidCSRPEM,
		})
		require.Equal(t, http.StatusAccepted, rec.Code,
			"device %d must be quarantined, not refused: %s", i, rec.Body.String())
		var resp RegistrationPendingResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.NotEmpty(t, resp.PendingID)
		pendingIDs[deviceID] = resp.PendingID
		deviceKeys[deviceID] = base64.StdEncoding.EncodeToString([]byte(devicePub))
	}
	assert.Len(t, pendingIDs, 3, "each device must receive a distinct pending_id")

	// A device retrying gets its own entry back, not one of its peers'.
	for deviceID, want := range pendingIDs {
		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          tokenStr,
			DeviceID:       deviceID,
			IdentityKeyPub: deviceKeys[deviceID],
			CSRPEM:         testValidCSRPEM,
		})
		require.Equal(t, http.StatusAccepted, rec.Code, "retry body: %s", rec.Body.String())
		var resp RegistrationPendingResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, want, resp.PendingID, "device %s must recover its own pending entry", deviceID)
	}

	entries, err := server.pendingStore.ListPending(context.Background(), "test-tenant")
	require.NoError(t, err)
	assert.Len(t, entries, 3)
}

func TestHandleRegister_ApproveReturns200WithCert(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	// Explicitly use always-approve hook: this test exercises the 200+cert approve path.
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_approve_test",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_approve_test")

	assert.Equal(t, http.StatusOK, rec.Code, "approve decision must return HTTP 200")

	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.ClientCert, "client_cert must be present and non-empty on approve")
	assert.NotEmpty(t, resp.CACert, "ca_cert must be present and non-empty on approve")
	assert.NotEmpty(t, resp.StewardID, "steward_id must be present on approve")
	assert.Equal(t, "test-tenant", resp.TenantID)
	assert.Empty(t, resp.IssuerChain, "issuer_chain must be empty for a root-only CA (self-hosted default)")
	assert.NotContains(t, rec.Body.String(), "client_key", "no private key is ever generated by the controller (Issue #3780)")
}

// TestRegistration_EndToEnd_ClaimToMTLSHandshake drives the full CSR-based
// registration flow with no mocks: a real pkg/cert-backed controller (via the real
// HTTP router) is registered against by a real features/steward/registration.HTTPClient,
// through the quarantine -> approve -> claim path, and the resulting controller-signed
// certificate is paired with the steward's own locally generated key to complete a
// genuine mTLS handshake against a throwaway listener — proving the steward-held key
// is actually usable, not merely present (Issue #3780 AC).
func TestRegistration_EndToEnd_ClaimToMTLSHandshake(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	server.SetApprovalHook(&quarantineHookForTest{})

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	const regToken = "cfgms_reg_e2e_mtls"
	tok := &registration.Token{
		Token:         regToken,
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	stewardClient, err := stwreg.NewHTTPClient(&stwreg.HTTPConfig{
		ControllerURL: ts.URL,
		Logger:        logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	// Step 1: Register -> quarantine (202). The real steward client generates its
	// own keypair and submits a CSR.
	_, pendingResp, err := stewardClient.Register(context.Background(), stwreg.RegistrationRequest{
		Token:          regToken,
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
	})
	require.NoError(t, err)
	require.NotNil(t, pendingResp)
	require.NotEmpty(t, pendingResp.PendingID)

	// Step 2: Operator approves.
	require.NoError(t, pendingStore.UpdateStatus(context.Background(),
		pendingResp.PendingID, business.PendingRegistrationStatusApproved))

	// Step 3: Steward polls -> claim (buildClaimResponse signs the CSR from step 1).
	claimResp, err := stewardClient.PollStatus(context.Background(), pendingResp.PendingID, regToken, 0, 0)
	require.NoError(t, err)
	require.Equal(t, "claimed", claimResp.Status)
	require.NotEmpty(t, claimResp.ClientCert)
	require.NotEmpty(t, claimResp.ClientKeyPEM, "the steward's locally generated key must be attached to the claim response")

	// Step 4: Combine the steward-held key with the controller-issued certificate
	// exactly as the steward's own transport layer does, and complete a real mTLS
	// handshake against a throwaway listener that requires and verifies the client
	// certificate against the same CA.
	stewardTLSCert, err := tls.X509KeyPair([]byte(claimResp.ClientCert), []byte(claimResp.ClientKeyPEM))
	require.NoError(t, err, "controller-issued certificate and steward-held key must form a usable TLS pair")

	caCertPool := x509.NewCertPool()
	require.True(t, caCertPool.AppendCertsFromPEM([]byte(claimResp.CACert)))

	listenerCert, err := certMgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName:   "mtls-listener.test",
		DNSNames:     []string{"mtls-listener.test"},
		Organization: "CFGMS Test",
		ValidityDays: 1,
	})
	require.NoError(t, err)
	listenerTLSCert, err := tls.X509KeyPair(listenerCert.CertificatePEM, listenerCert.PrivateKeyPEM)
	require.NoError(t, err)

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{listenerTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caCertPool,
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	accepted := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			accepted <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			accepted <- fmt.Errorf("accepted connection is not a *tls.Conn")
			return
		}
		accepted <- tlsConn.HandshakeContext(context.Background())
	}()

	clientConn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{stewardTLSCert},
		RootCAs:      caCertPool,
		ServerName:   "mtls-listener.test",
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err, "the steward-held key and controller-issued certificate must complete a real mTLS handshake")
	defer func() { _ = clientConn.Close() }()

	require.NoError(t, <-accepted, "the listener must accept and verify the steward's client certificate against the delivered CA")
}

// TestHandleRegister_ApproveReturns200WithCert_IntermediateCA_IncludesIssuerChain
// verifies issuer_chain is present and non-empty on the direct-approval registration
// response when the controller's cert manager is backed by an intermediate CA
// (Issue #3778). [REQUIRED TEST]
func TestHandleRegister_ApproveReturns200WithCert_IntermediateCA_IncludesIssuerChain(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestIntermediateCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_approve_intermediate_test",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_approve_intermediate_test")

	assert.Equal(t, http.StatusOK, rec.Code, "approve decision must return HTTP 200")

	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.ClientCert, "client_cert must be present and non-empty on approve")
	assert.NotEmpty(t, resp.CACert, "ca_cert must be present and non-empty on approve")
	assert.NotEmpty(t, resp.IssuerChain, "issuer_chain must be present and non-empty when the cert manager is backed by an intermediate CA")
}

func TestHandleRegister_RejectReturns403(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, auditMgr := newHandleRegisterServer(t, tokenStore, nil)
	server.SetApprovalHook(&rejectHookForTest{})

	tok := &registration.Token{
		Token:         "cfgms_reg_reject_test",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_reject_test")

	assert.Equal(t, http.StatusForbidden, rec.Code, "reject decision must return HTTP 403")

	require.NoError(t, auditMgr.Flush(context.Background()))
	entries, err := auditMgr.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "test-tenant"})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "registration_rejected", entries[0].Action)
	assert.Equal(t, string(business.AuditResultDenied), string(entries[0].Result))
	assert.Equal(t, string(business.AuditEventSecurityEvent), string(entries[0].EventType))
}

func TestHandleDenyRegistration(t *testing.T) {
	_, ts, pendingStore := newRegistrationApprovalServer(t)
	defer ts.Close()

	makeDeny := func(t *testing.T, pendingID, body string) *http.Response {
		t.Helper()
		var reqBody *bytes.Reader
		if body != "" {
			reqBody = bytes.NewReader([]byte(body))
		} else {
			reqBody = bytes.NewReader(nil)
		}
		req, err := http.NewRequestWithContext(context.Background(), "POST",
			ts.URL+"/api/v1/registration/"+pendingID+"/deny", reqBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer reg-approval-key")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := ts.Client().Do(req)
		require.NoError(t, err)
		return resp
	}

	addEntry := func(t *testing.T, pendingID, stewardID, tenantID, sourceIP string) {
		t.Helper()
		now := time.Now().UTC()
		require.NoError(t, pendingStore.AddPending(context.Background(), &business.PendingRegistrationEntry{
			PendingID:    pendingID,
			StewardID:    stewardID,
			TenantID:     tenantID,
			TokenStr:     "tok-" + pendingID,
			SourceIP:     sourceIP,
			RegisteredAt: now,
			ExpiresAt:    now.Add(5 * 24 * time.Hour),
			Status:       business.PendingRegistrationStatusPending,
		}))
	}

	t.Run("happy path - marks entry as denied in durable store", func(t *testing.T) {
		// "default" matches the API key's TenantID (Issue #2932: deny enforces caller subtree).
		addEntry(t, "pending-deny-1", "steward-deny-1", "default", "10.0.0.2")

		resp := makeDeny(t, "pending-deny-1", "")
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)

		got, err := pendingStore.GetPendingByID(context.Background(), "pending-deny-1")
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusDenied, got.Status)
	})

	t.Run("deny with reason - marks entry as denied", func(t *testing.T) {
		addEntry(t, "pending-deny-2", "steward-deny-2", "default", "10.0.0.3")

		resp := makeDeny(t, "pending-deny-2", `{"reason":"Unauthorized deployment"}`)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)

		got, err := pendingStore.GetPendingByID(context.Background(), "pending-deny-2")
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusDenied, got.Status)
	})

	t.Run("not found returns 404", func(t *testing.T) {
		resp := makeDeny(t, "nonexistent-pending-id", "")
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("malformed body returns 400 and leaves the entry pending", func(t *testing.T) {
		addEntry(t, "pending-deny-3", "steward-deny-3", "default", "10.0.0.4")

		resp := makeDeny(t, "pending-deny-3", `{"reason":`)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusBadRequest, resp.StatusCode,
			"a malformed deny body must be reported, not silently dropped")

		// The audited deny reason is part of the request: a body the server could
		// not read must not produce a deny record with the reason missing.
		got, err := pendingStore.GetPendingByID(context.Background(), "pending-deny-3")
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusPending, got.Status,
			"a rejected deny request must not change the entry status")
	})
}

// TestHandleDenyRegistration_CrossTenantRefused is the REQUIRED regression test for
// Issue #4336: a caller scoped to tenant-a cannot deny a pending registration
// belonging to tenant-b. registration:deny requires no elevated assurance, so this
// drives the full router with a real tenant-scoped API key rather than a direct
// handler call.
func TestHandleDenyRegistration_CrossTenantRefused(t *testing.T) {
	server, ts, pendingStore := newRegistrationApprovalServer(t)
	defer ts.Close()

	server.keyCache["tenant-a-deny-key"] = &APIKey{
		ID:          "tenant-a-deny-key-id",
		Key:         "tenant-a-deny-key",
		Permissions: []string{"registration:deny"},
		TenantID:    "tenant-a",
	}

	now := time.Now().UTC()
	require.NoError(t, pendingStore.AddPending(context.Background(), &business.PendingRegistrationEntry{
		PendingID:    "pending-deny-tenant-b",
		StewardID:    "steward-deny-tenant-b",
		TenantID:     "tenant-b",
		TokenStr:     "tok-deny-tenant-b",
		SourceIP:     "10.0.0.9",
		RegisteredAt: now,
		ExpiresAt:    now.Add(5 * 24 * time.Hour),
		Status:       business.PendingRegistrationStatusPending,
	}))

	req, err := http.NewRequestWithContext(context.Background(), "POST",
		ts.URL+"/api/v1/registration/pending-deny-tenant-b/deny", bytes.NewReader(nil))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer tenant-a-deny-key")
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	got, err := pendingStore.GetPendingByID(context.Background(), "pending-deny-tenant-b")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRegistrationStatusPending, got.Status,
		"a refused cross-tenant deny must not change status")
}

// staleListPendingStore wraps a real business.PendingRegistrationStore and makes
// ListPending return a fixed, stale snapshot instead of querying the store. It
// models a bulk handler (approve-all / approve-by-cidr) whose ListPending read
// raced a concurrent claim: the snapshot still shows the entry as "pending" even
// though the underlying store has since moved it to "claimed". All other methods
// delegate to the real store, so the resulting UpdateStatus call exercises the
// real guarded SQL, not a fake.
type staleListPendingStore struct {
	business.PendingRegistrationStore
	staleSnapshot []*business.PendingRegistrationEntry
}

func (s *staleListPendingStore) ListPending(_ context.Context, _ string) ([]*business.PendingRegistrationEntry, error) {
	return s.staleSnapshot, nil
}

// TestApproveRegistration_CannotReopenClaimedEntry is the [REQUIRED TEST] for
// Issue #3895: handleApproveRegistration, handleDenyRegistration,
// handleApproveAllRegistrations, and handleApproveByCIDR must not transition an
// already-claimed (or otherwise non-pending) entry back to approved/denied,
// which would reopen the claim window handleRegistrationStatus's own
// "AND status = 'approved'" guard exists to close and enable a second
// certificate issuance for one registration. Table-driven across all four
// handlers.
func TestApproveRegistration_CannotReopenClaimedEntry(t *testing.T) {
	t.Run("handleApproveRegistration", func(t *testing.T) {
		server, ts, pendingStore := newRegistrationApprovalServer(t)
		defer ts.Close()

		const pendingID = "pending-claimed-approve"
		addPendingEntry(t, pendingStore, pendingID, "steward-claimed-approve", "default", "10.0.0.1")
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusApproved))
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusClaimed))

		req := makeAdminRequest(t, "POST", "/api/v1/registration/"+pendingID+"/approve", nil)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusConflict, rec.Code, "re-approving a claimed entry must be rejected, not silently succeed: %s", rec.Body.String())

		got, err := pendingStore.GetPendingByID(context.Background(), pendingID)
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusClaimed, got.Status, "status must remain claimed")
	})

	t.Run("handleDenyRegistration", func(t *testing.T) {
		server, ts, pendingStore := newRegistrationApprovalServer(t)
		defer ts.Close()

		const pendingID = "pending-claimed-deny"
		addPendingEntry(t, pendingStore, pendingID, "steward-claimed-deny", "default", "10.0.0.2")
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusApproved))
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusClaimed))

		req := makeAdminRequest(t, "POST", "/api/v1/registration/"+pendingID+"/deny", nil)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusConflict, rec.Code, "denying a claimed entry must be rejected, not silently succeed: %s", rec.Body.String())

		got, err := pendingStore.GetPendingByID(context.Background(), pendingID)
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusClaimed, got.Status, "status must remain claimed")
	})

	t.Run("handleDenyRegistration revokes an approved-but-unclaimed entry", func(t *testing.T) {
		// The Issue #3895 guard must not cost the operator the ability to revoke
		// an approval before the steward claims it. An approved entry stays
		// claimable until ExpiresAt, so deny is the only control that stops
		// certificate issuance for an approval made in error or later judged
		// hostile.
		server, ts, pendingStore := newRegistrationApprovalServer(t)
		defer ts.Close()

		const pendingID = "pending-approved-deny"
		addPendingEntry(t, pendingStore, pendingID, "steward-approved-deny", "default", "10.0.0.6")
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusApproved))

		req := makeAdminRequest(t, "POST", "/api/v1/registration/"+pendingID+"/deny", nil)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, "denying an approved-but-unclaimed entry must succeed: %s", rec.Body.String())

		got, err := pendingStore.GetPendingByID(context.Background(), pendingID)
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusDenied, got.Status, "the approval must be revoked")
		assert.Nil(t, got.ClaimedAt, "a revoked registration must never record a claim")

		// The revocation must actually close the claim window: the steward's
		// status poll can no longer transition the entry to claimed.
		assert.ErrorIs(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusClaimed),
			business.ErrPendingRegistrationNotFound, "a denied registration must not be claimable")
	})

	t.Run("handleApproveAllRegistrations", func(t *testing.T) {
		server, ts, pendingStore := newBulkApprovalServer(t)
		defer ts.Close()

		const pendingID = "pending-claimed-approve-all"
		addPendingEntry(t, pendingStore, pendingID, "steward-claimed-approve-all", "tenant-a", "10.0.0.3")
		staleSnapshot, err := pendingStore.ListPending(context.Background(), "")
		require.NoError(t, err)
		require.Len(t, staleSnapshot, 1, "sanity: the stale snapshot must capture the entry while still pending")

		// Simulate a concurrent claim landing after the (now-stale) list read above.
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusApproved))
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusClaimed))

		server.SetPendingStore(&staleListPendingStore{PendingRegistrationStore: pendingStore, staleSnapshot: staleSnapshot})

		req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-all", nil)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, "the bulk endpoint itself must still succeed: %s", rec.Body.String())
		var result struct {
			Approved int `json:"approved"`
		}
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&result))
		assert.Equal(t, 0, result.Approved, "the guard-rejected entry must not be counted as approved")

		got, err := pendingStore.GetPendingByID(context.Background(), pendingID)
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusClaimed, got.Status, "status must remain claimed, never reopened by the stale bulk list")
	})

	t.Run("handleApproveByCIDR", func(t *testing.T) {
		server, ts, pendingStore := newBulkApprovalServer(t)
		defer ts.Close()

		const pendingID = "pending-claimed-cidr"
		addPendingEntry(t, pendingStore, pendingID, "steward-claimed-cidr", "tenant-a", "192.168.1.50")
		staleSnapshot, err := pendingStore.ListPending(context.Background(), "")
		require.NoError(t, err)
		require.Len(t, staleSnapshot, 1, "sanity: the stale snapshot must capture the entry while still pending")

		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusApproved))
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusClaimed))

		server.SetPendingStore(&staleListPendingStore{PendingRegistrationStore: pendingStore, staleSnapshot: staleSnapshot})

		req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-by-cidr",
			strings.NewReader(`{"cidr":"192.168.1.0/24"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "test-admin", req, "registration:approve-by-cidr"))
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, "the bulk endpoint itself must still succeed: %s", rec.Body.String())
		var result struct {
			Approved int `json:"approved"`
		}
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&result))
		assert.Equal(t, 0, result.Approved, "the guard-rejected entry must not be counted as approved")

		got, err := pendingStore.GetPendingByID(context.Background(), pendingID)
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusClaimed, got.Status, "status must remain claimed, never reopened by the stale bulk list")
	})
}

// TestExtractSourceIP_XFFIgnoredWhenPeerNotProxy verifies that a spoofed
// X-Forwarded-For header is ignored when the TCP peer is not in the
// TrustedProxies list. The TCP peer address must be used instead (Issue #1695).
func TestExtractSourceIP_XFFIgnoredWhenPeerNotProxy(t *testing.T) {
	const peerAddr = "203.0.113.5"  // "legitimate" attacker IP
	const spoofedXFF = "10.0.0.100" // attacker claims to be this trusted-looking IP
	const trustedProxy = "192.168.1.0/24"

	_, trustedNet, err := net.ParseCIDR(trustedProxy)
	require.NoError(t, err)
	proxies := []net.IPNet{*trustedNet}

	// Request with spoofed XFF from an untrusted peer.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/register", nil)
	req.RemoteAddr = peerAddr + ":54321"
	req.Header.Set("X-Forwarded-For", spoofedXFF)

	// With empty trusted proxies: XFF must be ignored.
	got := extractSourceIP(req, nil)
	assert.Equal(t, peerAddr, got,
		"empty trustedProxies: must use TCP peer, not XFF")

	// With trustedProxies configured but peerAddr NOT in the list:
	// XFF must still be ignored.
	got = extractSourceIP(req, proxies)
	assert.Equal(t, peerAddr, got,
		"peer not in trustedProxies: must use TCP peer, not the spoofed XFF")

	// When the peer IS in trustedProxies, XFF should be honored.
	reqFromProxy := httptest.NewRequest(http.MethodPost, "/api/v1/register", nil)
	reqFromProxy.RemoteAddr = "192.168.1.10:54321" // inside 192.168.1.0/24
	reqFromProxy.Header.Set("X-Forwarded-For", spoofedXFF)

	got = extractSourceIP(reqFromProxy, proxies)
	assert.Equal(t, spoofedXFF, got,
		"peer in trustedProxies: XFF must be honored")

	// Standard proxies append the observed upstream address. Walk from the
	// trusted edge toward the client so an attacker-controlled leftmost value
	// cannot replace the address actually observed by the proxy.
	reqFromProxy.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.5")
	got = extractSourceIP(reqFromProxy, proxies)
	assert.Equal(t, peerAddr, got,
		"trusted proxy chain: first untrusted hop from the right is the client")

	reqFromProxy.Header.Del("X-Forwarded-For")
	reqFromProxy.Header.Add("X-Forwarded-For", "198.51.100.99")
	reqFromProxy.Header.Add("X-Forwarded-For", "203.0.113.5")
	got = extractSourceIP(reqFromProxy, proxies)
	assert.Equal(t, peerAddr, got,
		"multiple X-Forwarded-For fields must form one right-to-left chain")

	reqFromProxy.Header.Set("X-Forwarded-For", "198.51.100.99, not-an-ip")
	got = extractSourceIP(reqFromProxy, proxies)
	assert.Equal(t, "192.168.1.10", got,
		"malformed trusted-proxy chain must fall back to the TCP peer")

	// When the peer IS in trustedProxies but XFF is absent, use peer address.
	reqFromProxyNoXFF := httptest.NewRequest(http.MethodPost, "/api/v1/register", nil)
	reqFromProxyNoXFF.RemoteAddr = "192.168.1.10:54321"

	got = extractSourceIP(reqFromProxyNoXFF, proxies)
	assert.Equal(t, "192.168.1.10", got,
		"peer in trustedProxies but no XFF: must use TCP peer address")

	// IPv6 peer address: net.SplitHostPort must correctly strip brackets and port.
	reqIPv6 := httptest.NewRequest(http.MethodPost, "/api/v1/register", nil)
	reqIPv6.RemoteAddr = "[::1]:54321"
	reqIPv6.Header.Set("X-Forwarded-For", spoofedXFF)

	got = extractSourceIP(reqIPv6, nil)
	assert.Equal(t, "::1", got,
		"IPv6 peer: must return bare IPv6 address without brackets or port")
}

// TestHandleRegistrationStatus_Lifecycle verifies the full poll lifecycle for Issue #1696:
// pending → approve → poll returns cert bundle and marks claimed → second poll returns 410.
func TestHandleRegistrationStatus_Lifecycle(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)

	// Wire a real pending store.
	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	// Seed a valid registration token.
	const regToken = "cfgms_reg_lifecycle_tok"
	const tenantID = "test-tenant"
	tok := &registration.Token{
		Token:         regToken,
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
		Group:         "prod",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	// Create a pending entry in the store.
	now := time.Now().UTC()
	entry := &business.PendingRegistrationEntry{
		PendingID:    "pending-lifecycle-1",
		StewardID:    "steward-lifecycle-1",
		TenantID:     tenantID,
		TokenStr:     regToken,
		SourceIP:     "10.0.0.1",
		RegisteredAt: now,
		ExpiresAt:    now.Add(5 * 24 * time.Hour),
		Status:       business.PendingRegistrationStatusPending,
		CSRPEM:       testValidCSRPEM,
	}
	require.NoError(t, pendingStore.AddPending(context.Background(), entry))

	pollStatus := func(t *testing.T, pendingID, bearerToken string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), "GET",
			ts.URL+"/api/v1/registration/status/"+pendingID, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+bearerToken)
		resp, err := ts.Client().Do(req)
		require.NoError(t, err)
		return resp
	}

	t.Run("pending status returns 200 with status=pending", func(t *testing.T) {
		resp := pollStatus(t, "pending-lifecycle-1", regToken)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		var body RegistrationStatusResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, "pending", body.Status)
		assert.Empty(t, body.ClientCert, "no cert in pending response")
	})

	t.Run("after approve, poll returns cert bundle and status=claimed", func(t *testing.T) {
		// Operator approves.
		require.NoError(t, pendingStore.UpdateStatus(context.Background(),
			"pending-lifecycle-1", business.PendingRegistrationStatusApproved))

		resp := pollStatus(t, "pending-lifecycle-1", regToken)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		var body RegistrationStatusResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, "claimed", body.Status)
		assert.NotEmpty(t, body.ClientCert, "client_cert must be present after approval")
		assert.NotEmpty(t, body.CACert, "ca_cert must be present after approval")
		assert.Empty(t, body.IssuerChain, "issuer_chain must be empty for a root-only CA (self-hosted default)")

		// Entry must be persisted as claimed.
		got, err := pendingStore.GetPendingByID(context.Background(), "pending-lifecycle-1")
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusClaimed, got.Status)
	})

	t.Run("second poll after claim returns 410 Gone", func(t *testing.T) {
		resp := pollStatus(t, "pending-lifecycle-1", regToken)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusGone, resp.StatusCode,
			"second poll after claim must return 410 Gone — cert must not be re-issued")
	})
}

// TestHandleRegistrationStatus_ClaimIntermediateCA_IncludesIssuerChain verifies
// issuer_chain is present and non-empty on the claim-poll response (buildClaimResponse)
// when the controller's cert manager is backed by an intermediate CA (Issue #3778).
// [REQUIRED TEST]
func TestHandleRegistrationStatus_ClaimIntermediateCA_IncludesIssuerChain(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestIntermediateCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	const regToken = "cfgms_reg_intermediate_claim_tok"
	const tenantID = "test-tenant"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
		Group:         "prod",
	}))

	now := time.Now().UTC()
	require.NoError(t, pendingStore.AddPending(context.Background(), &business.PendingRegistrationEntry{
		PendingID:    "pending-intermediate-claim-1",
		StewardID:    "steward-intermediate-claim-1",
		TenantID:     tenantID,
		TokenStr:     regToken,
		SourceIP:     "10.0.0.1",
		RegisteredAt: now,
		ExpiresAt:    now.Add(5 * 24 * time.Hour),
		Status:       business.PendingRegistrationStatusPending,
		CSRPEM:       testValidCSRPEM,
	}))
	require.NoError(t, pendingStore.UpdateStatus(context.Background(),
		"pending-intermediate-claim-1", business.PendingRegistrationStatusApproved))

	req, err := http.NewRequestWithContext(context.Background(), "GET",
		ts.URL+"/api/v1/registration/status/pending-intermediate-claim-1", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+regToken)
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body RegistrationStatusResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, "claimed", body.Status)
	assert.NotEmpty(t, body.ClientCert)
	assert.NotEmpty(t, body.IssuerChain, "issuer_chain must be present and non-empty when the cert manager is backed by an intermediate CA")
}

// TestHandleRegistrationStatus_TenantIsolation verifies that a token from a different tenant
// cannot observe or interact with another tenant's pending entry.
func TestHandleRegistrationStatus_TenantIsolation(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	// Token for tenant-a.
	tokA := &registration.Token{Token: "tok-tenant-a", TenantID: "tenant-a", ControllerURL: "grpc://c:7443"}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tokA))

	// Token for tenant-b.
	tokB := &registration.Token{Token: "tok-tenant-b", TenantID: "tenant-b", ControllerURL: "grpc://c:7443"}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tokB))

	now := time.Now().UTC()
	require.NoError(t, pendingStore.AddPending(context.Background(), &business.PendingRegistrationEntry{
		PendingID:    "pending-tenant-a-1",
		StewardID:    "steward-a-1",
		TenantID:     "tenant-a",
		TokenStr:     "tok-tenant-a",
		SourceIP:     "10.0.0.1",
		RegisteredAt: now,
		ExpiresAt:    now.Add(5 * 24 * time.Hour),
		Status:       business.PendingRegistrationStatusPending,
	}))

	// tenant-b token must not be able to observe tenant-a's pending entry.
	req, err := http.NewRequestWithContext(context.Background(), "GET",
		ts.URL+"/api/v1/registration/status/pending-tenant-a-1", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer tok-tenant-b")
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusForbidden, resp.StatusCode,
		"cross-tenant token must receive 403 Forbidden")
}

// TestHandleRegistrationStatus_NoAuth verifies that the status endpoint requires Bearer auth.
func TestHandleRegistrationStatus_NoAuth(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	req, err := http.NewRequestWithContext(context.Background(), "GET",
		ts.URL+"/api/v1/registration/status/pending-noauth-1", nil)
	require.NoError(t, err)
	// No Authorization header.
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// newBulkApprovalServer creates a test server with approve + approve-all + approve-by-cidr permissions.
func newBulkApprovalServer(t *testing.T) (*Server, *httptest.Server, business.PendingRegistrationStore) {
	t.Helper()
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore, "test storage must provide a PendingRegistrationStore")
	server.SetPendingStore(pendingStore)

	server.keyCache["bulk-key"] = &APIKey{
		ID:          "bulk-key-id",
		Key:         "bulk-key",
		Permissions: []string{"registration:list-pending", "registration:approve", "registration:deny"},
		TenantID:    "default",
	}

	ts := httptest.NewServer(server.router)
	return server, ts, pendingStore
}

// addPendingEntry is a helper that inserts a pending entry into the store.
func addPendingEntry(t *testing.T, store business.PendingRegistrationStore, pendingID, stewardID, tenantID, sourceIP string) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, store.AddPending(context.Background(), &business.PendingRegistrationEntry{
		PendingID:    pendingID,
		StewardID:    stewardID,
		TenantID:     tenantID,
		TokenStr:     "tok-" + pendingID,
		SourceIP:     sourceIP,
		RegisteredAt: now,
		ExpiresAt:    now.Add(5 * 24 * time.Hour),
		Status:       business.PendingRegistrationStatusPending,
	}))
}

// TestApproveByCIDR_FiltersCorrectly verifies that only entries whose source IP is in the
// CIDR are approved; entries outside it remain pending (required test from AC).
func TestApproveByCIDR_FiltersCorrectly(t *testing.T) {
	server, ts, pendingStore := newBulkApprovalServer(t)
	defer ts.Close()

	// Two entries inside the CIDR 192.168.1.0/24, one outside.
	addPendingEntry(t, pendingStore, "pending-cidr-in-1", "steward-in-1", "tenant-a", "192.168.1.10")
	addPendingEntry(t, pendingStore, "pending-cidr-in-2", "steward-in-2", "tenant-a", "192.168.1.200")
	addPendingEntry(t, pendingStore, "pending-cidr-out-1", "steward-out-1", "tenant-a", "10.0.0.5")

	req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-by-cidr",
		strings.NewReader(`{"cidr":"192.168.1.0/24"}`))
	req.Header.Set("Content-Type", "application/json")
	// registration:approve-by-cidr requires RequireUserPresence (Issue #2969).
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "test-admin", req, "registration:approve-by-cidr"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	var result struct {
		Approved int `json:"approved"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&result))
	assert.Equal(t, 2, result.Approved, "only two entries inside the CIDR should be approved")

	// Verify store state: inside entries approved, outside entry still pending.
	in1, err := pendingStore.GetPendingByID(context.Background(), "pending-cidr-in-1")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRegistrationStatusApproved, in1.Status)

	in2, err := pendingStore.GetPendingByID(context.Background(), "pending-cidr-in-2")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRegistrationStatusApproved, in2.Status)

	out1, err := pendingStore.GetPendingByID(context.Background(), "pending-cidr-out-1")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRegistrationStatusPending, out1.Status,
		"entry outside CIDR must remain pending")
}

// TestApproveAll_Idempotent verifies that calling approve-all twice does not error and
// the second call returns 0 approved (required test from AC).
func TestApproveAll_Idempotent(t *testing.T) {
	server, ts, pendingStore := newBulkApprovalServer(t)
	defer ts.Close()

	addPendingEntry(t, pendingStore, "pending-idem-1", "steward-idem-1", "tenant-a", "10.0.0.1")
	addPendingEntry(t, pendingStore, "pending-idem-2", "steward-idem-2", "tenant-a", "10.0.0.2")

	doApproveAll := func(t *testing.T) int {
		t.Helper()
		req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-all", nil)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var result struct {
			Approved int `json:"approved"`
		}
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&result))
		return result.Approved
	}

	// First call: both pending entries should be approved.
	count1 := doApproveAll(t)
	assert.Equal(t, 2, count1, "first approve-all should approve all pending entries")

	// Second call: no pending entries remain, count must be 0.
	count2 := doApproveAll(t)
	assert.Equal(t, 0, count2, "second approve-all must return 0 (idempotent)")
}

// TestHandleApproveByCIDR_InvalidCIDR verifies that a malformed CIDR returns 400.
func TestHandleApproveByCIDR_InvalidCIDR(t *testing.T) {
	server, ts, _ := newBulkApprovalServer(t)
	defer ts.Close()

	req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-by-cidr",
		strings.NewReader(`{"cidr":"not-a-cidr"}`))
	req.Header.Set("Content-Type", "application/json")
	// Presence token required even for error paths — gate is enforced before handler logic.
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "test-admin", req, "registration:approve-by-cidr"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleApproveByCIDR_NoPendingStore verifies 503 when pendingStore is nil.
func TestHandleApproveByCIDR_NoPendingStore(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	server.SetPendingStore(nil)

	req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-by-cidr",
		strings.NewReader(`{"cidr":"10.0.0.0/8"}`))
	req.Header.Set("Content-Type", "application/json")
	// Presence token required — gate fires before handler's pendingStore nil check.
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "test-admin", req, "registration:approve-by-cidr"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleApproveByCIDR_RequiresPresence verifies that calling approve-by-cidr without
// a presence token returns 401 with presence="required" in WWW-Authenticate.
func TestHandleApproveByCIDR_RequiresPresence(t *testing.T) {
	server, ts, _ := newBulkApprovalServer(t)
	defer ts.Close()

	// No presence token attached — should be rejected before reaching the handler.
	req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-by-cidr",
		strings.NewReader(`{"cidr":"10.0.0.0/8"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`,
		"approve-by-cidr must require a user-presence proof (Issue #2969)")
}

// TestHandleApproveByCIDRPreview_HappyPath verifies that the preview endpoint returns
// the count, IDs, and source IPs of matching pending entries without mutating state.
func TestHandleApproveByCIDRPreview_HappyPath(t *testing.T) {
	server, ts, pendingStore := newBulkApprovalServer(t)
	defer ts.Close()

	addPendingEntry(t, pendingStore, "prev-in-1", "stwd-in-1", "tenant-a", "192.168.1.10")
	addPendingEntry(t, pendingStore, "prev-in-2", "stwd-in-2", "tenant-a", "192.168.1.20")
	addPendingEntry(t, pendingStore, "prev-out-1", "stwd-out-1", "tenant-a", "10.0.0.5")

	req := makeAdminRequest(t, "GET", "/api/v1/registration/approve-by-cidr/preview?cidr=192.168.1.0/24", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	var result approveByCIDRPreviewResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&result))
	assert.Equal(t, 2, result.Count)
	assert.ElementsMatch(t, []string{"prev-in-1", "prev-in-2"}, result.PendingIDs)
	assert.ElementsMatch(t, []string{"192.168.1.10", "192.168.1.20"}, result.SourceIPs)

	// Verify the store is unmodified — preview must not mutate state.
	for _, id := range []string{"prev-in-1", "prev-in-2", "prev-out-1"} {
		e, err := pendingStore.GetPendingByID(context.Background(), id)
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusPending, e.Status,
			"preview must not mutate entry %q", id)
	}
}

// TestHandleApproveByCIDRPreview_EmptyResult verifies that the preview returns an empty
// JSON array (not null) when no entries match.
func TestHandleApproveByCIDRPreview_EmptyResult(t *testing.T) {
	server, ts, _ := newBulkApprovalServer(t)
	defer ts.Close()

	req := makeAdminRequest(t, "GET", "/api/v1/registration/approve-by-cidr/preview?cidr=10.0.0.0/8", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	var result approveByCIDRPreviewResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&result))
	assert.Equal(t, 0, result.Count)
	assert.NotNil(t, result.PendingIDs, "pending_ids must be an empty array, not null")
	assert.NotNil(t, result.SourceIPs, "source_ips must be an empty array, not null")
}

// TestHandleApproveByCIDRPreview_InvalidCIDR verifies that a malformed CIDR returns 400.
func TestHandleApproveByCIDRPreview_InvalidCIDR(t *testing.T) {
	server, ts, _ := newBulkApprovalServer(t)
	defer ts.Close()

	req := makeAdminRequest(t, "GET", "/api/v1/registration/approve-by-cidr/preview?cidr=not-a-cidr", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleApproveByCIDRPreview_MissingCIDR verifies that a missing cidr parameter returns 400.
func TestHandleApproveByCIDRPreview_MissingCIDR(t *testing.T) {
	server, ts, _ := newBulkApprovalServer(t)
	defer ts.Close()

	req := makeAdminRequest(t, "GET", "/api/v1/registration/approve-by-cidr/preview", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleApproveByCIDRPreview_NoPendingStore verifies 503 when pendingStore is nil.
func TestHandleApproveByCIDRPreview_NoPendingStore(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	server.SetPendingStore(nil)

	req := makeAdminRequest(t, "GET", "/api/v1/registration/approve-by-cidr/preview?cidr=10.0.0.0/8", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleApproveByCIDR_UnsetScope_Refused is the REQUIRED regression test for
// Issue #4336 on the bulk CIDR pair. Both handlers resolve their ListPending tenant
// filter through tenantListFilterForScope, whose default case refuses a scope that is
// neither root nor a non-empty tenant path. The router-driven tests above all
// authenticate via API key or admin certificate, and authenticationMiddleware always
// resolves those to a set scope, so this defensive branch is only reachable by calling
// the handler directly with no ctxkeys.TenantScope on the request context — the exact
// signature of an auth-plumbing bug that dropped the scope. Before this story, an
// unset scope fell through to the root-scoped "" filter and approved (or previewed)
// every tenant's pending entries.
func TestHandleApproveByCIDR_UnsetScope_Refused(t *testing.T) {
	t.Run("approve refuses and approves nothing", func(t *testing.T) {
		server, ts, pendingStore := newBulkApprovalServer(t)
		defer ts.Close()
		addPendingEntry(t, pendingStore, "pending-unset-scope-1", "steward-unset-1", "tenant-a", "192.168.1.10")

		req := httptest.NewRequest(http.MethodPost, "/api/v1/registration/approve-by-cidr",
			strings.NewReader(`{"cidr":"192.168.1.0/24"}`))
		req.Header.Set("Content-Type", "application/json")
		// Deliberately no ctxkeys.TenantScopeKey on the context; the actor is present so
		// the refusal comes from the scope check, not from the missing-actor 401.
		req = req.WithContext(withActor(req.Context(), &Principal{ID: "operator-1"}))
		rec := httptest.NewRecorder()
		server.handleApproveByCIDR(rec, req)

		require.Equal(t, http.StatusForbidden, rec.Code,
			"unset scope must be refused, not fall through to the root-scoped \"\" filter: %s", rec.Body.String())
		assert.Contains(t, rec.Body.String(), "tenant scope required")

		got, err := pendingStore.GetPendingByID(context.Background(), "pending-unset-scope-1")
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusPending, got.Status,
			"no entry may be approved on a 403")
	})

	t.Run("preview refuses and discloses nothing", func(t *testing.T) {
		server, ts, pendingStore := newBulkApprovalServer(t)
		defer ts.Close()
		addPendingEntry(t, pendingStore, "pending-unset-scope-2", "steward-unset-2", "tenant-a", "192.168.1.11")

		req := httptest.NewRequest(http.MethodGet,
			"/api/v1/registration/approve-by-cidr/preview?cidr=192.168.1.0/24", nil)
		// Deliberately no ctxkeys.TenantScopeKey on the context.
		rec := httptest.NewRecorder()
		server.handleApproveByCIDRPreview(rec, req)

		require.Equal(t, http.StatusForbidden, rec.Code,
			"unset scope must be refused, not fall through to the root-scoped \"\" filter: %s", rec.Body.String())
		assert.Contains(t, rec.Body.String(), "tenant scope required")
		assert.NotContains(t, rec.Body.String(), "pending-unset-scope-2",
			"a refused preview must not disclose any pending entry")
	})
}

// TestHandleApproveAll_NoPendingStore verifies 503 when pendingStore is nil.
func TestHandleApproveAll_NoPendingStore(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	server.SetPendingStore(nil)
	// Do NOT set pendingStore.

	req := makeAdminRequest(t, "POST", "/api/v1/registration/approve-all", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestGetTransportAddress_ExternalAddressConfig verifies that transport.external_address
// is returned as the steward-facing address when ListenAddr binds 0.0.0.0.
func TestGetTransportAddress_ExternalAddressConfig(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	srv, _ := newHandleRegisterServer(t, tokenStore, nil)
	srv.cfg.Transport = &config.TransportConfig{
		ListenAddr:      "0.0.0.0:4433",
		ExternalAddress: "controller.example.com",
	}

	addr, err := srv.getTransportAddress()
	require.NoError(t, err)
	assert.Equal(t, "controller.example.com:4433", addr)
}

// TestGetTransportAddress_EnvVarFallback verifies that CFGMS_EXTERNAL_HOSTNAME is used
// when no transport.external_address is configured.
func TestGetTransportAddress_EnvVarFallback(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env-controller.example.com")
	tokenStore := newTestRegistrationStore(t)
	srv, _ := newHandleRegisterServer(t, tokenStore, nil)
	srv.cfg.Transport = &config.TransportConfig{ListenAddr: "0.0.0.0:9433"}

	addr, err := srv.getTransportAddress()
	require.NoError(t, err)
	assert.Equal(t, "env-controller.example.com:9433", addr)
}

// TestGetTransportAddress_ConfigPrecedenceOverEnvVar verifies that transport.external_address
// takes precedence over CFGMS_EXTERNAL_HOSTNAME when both are set.
func TestGetTransportAddress_ConfigPrecedenceOverEnvVar(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env-controller.example.com")
	tokenStore := newTestRegistrationStore(t)
	srv, _ := newHandleRegisterServer(t, tokenStore, nil)
	srv.cfg.Transport = &config.TransportConfig{
		ListenAddr:      "0.0.0.0:4433",
		ExternalAddress: "config-controller.example.com",
	}

	addr, err := srv.getTransportAddress()
	require.NoError(t, err)
	assert.Equal(t, "config-controller.example.com:4433", addr)
}

// TestGetTransportAddress_NonBindAll verifies that a specific bind address is
// returned unchanged without requiring an external address.
func TestGetTransportAddress_NonBindAll(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	srv, _ := newHandleRegisterServer(t, tokenStore, nil)
	srv.cfg.Transport = &config.TransportConfig{ListenAddr: "192.168.1.10:4433"}

	addr, err := srv.getTransportAddress()
	require.NoError(t, err)
	assert.Equal(t, "192.168.1.10:4433", addr)
}

// TestGetTransportAddress_BindAll_NoExternalAddress_ReturnsError verifies that
// getTransportAddress() returns an informative error when ListenAddr is 0.0.0.0
// and no external address is available.
func TestGetTransportAddress_BindAll_NoExternalAddress_ReturnsError(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
	tokenStore := newTestRegistrationStore(t)
	srv, _ := newHandleRegisterServer(t, tokenStore, nil)
	srv.cfg.Transport = &config.TransportConfig{ListenAddr: "0.0.0.0:4433"}

	_, err := srv.getTransportAddress()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "transport.external_address")
	assert.Contains(t, err.Error(), "CFGMS_EXTERNAL_HOSTNAME")
}

// TestHandleRegister_QuarantinePath_TransportAddressError verifies that the quarantine
// branch returns HTTP 500 when getTransportAddress() fails (misconfigured 0.0.0.0 bind
// with no external address). This can only occur if startup validation is bypassed.
func TestHandleRegister_QuarantinePath_TransportAddressError(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
	tokenStore := newTestRegistrationStore(t)
	// newHandleRegisterServer sets ExternalAddress="localhost" so the server builds.
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	// Now simulate a misconfigured transport address (clears the ExternalAddress).
	server.cfg.Transport = &config.TransportConfig{ListenAddr: "0.0.0.0:4433"}
	server.SetApprovalHook(&quarantineHookForTest{})

	tok := &registration.Token{
		Token:         "cfgms_reg_quarantine_transport_err",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_quarantine_transport_err")

	assert.Equal(t, http.StatusInternalServerError, rec.Code,
		"quarantine path must return HTTP 500 when transport address is misconfigured")
	assert.Contains(t, rec.Body.String(), "transport address not configured")
}

// TestHandleRegister_ApprovePath_TransportAddressError verifies that the approve
// branch returns HTTP 500 when getTransportAddress() fails (misconfigured 0.0.0.0 bind
// with no external address). This can only occur if startup validation is bypassed.
func TestHandleRegister_ApprovePath_TransportAddressError(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	// newHandleRegisterServer sets ExternalAddress="localhost" so the server builds.
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	// Now simulate a misconfigured transport address (clears the ExternalAddress).
	server.cfg.Transport = &config.TransportConfig{ListenAddr: "0.0.0.0:4433"}
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_approve_transport_err",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_approve_transport_err")

	assert.Equal(t, http.StatusInternalServerError, rec.Code,
		"approve path must return HTTP 500 when transport address is misconfigured")
	assert.Contains(t, rec.Body.String(), "transport address not configured")

	// The failure occurred before the atomic issuance boundary, so correcting
	// the prerequisite and retrying the same request must still succeed.
	server.cfg.Transport.ExternalAddress = "localhost"
	retry := postRegister(server, "cfgms_reg_approve_transport_err")
	assert.Equal(t, http.StatusOK, retry.Code)
	assert.Contains(t, retry.Body.String(), "BEGIN CERTIFICATE")
}

// newHandleRegisterServerWithStewardStore creates a server wired with a real
// SQLite-backed StewardStore (from the OSS composite storage manager) for device
// identity persistence tests. No fakes — CFGMS mandates real component testing.
func newHandleRegisterServerWithStewardStore(t *testing.T, tokenStore registration.Store, certMgr *cert.Manager) (*Server, business.StewardStore) {
	t.Helper()
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NotNil(t, ss, "test storage must provide a StewardStore")
	server.SetStewardStore(ss)
	return server, ss
}

// TestHandleRegister_PersistsDeviceIdentity verifies that after a successful registration
// the controller has stored the DeviceID and IdentityKeyPub on the StewardRecord.
func TestHandleRegister_PersistsDeviceIdentity(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_persist_identity",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := deviceIDForKey([]byte(pub))
	identityKeyPub := base64.StdEncoding.EncodeToString([]byte(pub))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:              "cfgms_reg_persist_identity",
		DeviceID:           deviceID,
		IdentityKeyPub:     identityKeyPub,
		CSRPEM:             testValidCSRPEM,
		KeyProtectionLevel: "tpm",
	})
	require.Equal(t, http.StatusOK, rec.Code)

	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.StewardID)

	stored, lookupErr := stewardSt.GetSteward(context.Background(), resp.StewardID)
	require.NoError(t, lookupErr, "StewardRecord must be present in the store after registration")
	assert.Equal(t, deviceID, stored.DeviceID, "stored DeviceID must match the sent value")
	assert.Equal(t, []byte(pub), stored.IdentityKeyPub, "stored IdentityKeyPub must match the sent public key bytes")
	assert.Equal(t, "tpm", stored.KeyProtectionLevel)
	assert.Equal(t, "test-tenant", stored.TenantID)
}

// registerDirectlyAdmitted registers a fresh device through the direct-admission
// path (AlwaysApproveHook) with the given hostname and os hints and returns the
// durable record read back through the steward store.
func registerDirectlyAdmitted(t *testing.T, server *Server, tokenStore registration.Store, stewardSt business.StewardStore, tokenValue, hostname, osHint string) *business.StewardRecord {
	t.Helper()
	tok := &registration.Token{
		Token:         tokenValue,
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:          tokenValue,
		DeviceID:       deviceIDForKey([]byte(pub)),
		IdentityKeyPub: base64.StdEncoding.EncodeToString([]byte(pub)),
		CSRPEM:         testValidCSRPEM,
		Hostname:       hostname,
		OS:             osHint,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.StewardID)

	stored, lookupErr := stewardSt.GetSteward(context.Background(), resp.StewardID)
	require.NoError(t, lookupErr, "StewardRecord must be present in the store after registration")
	return stored
}

// TestHandleRegister_DirectAdmission_PersistsHostnameAndPlatform verifies the
// durable record of a directly-admitted steward carries the hostname and os hints.
func TestHandleRegister_DirectAdmission_PersistsHostnameAndPlatform(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})

	stored := registerDirectlyAdmitted(t, server, tokenStore, stewardSt, "cfgms_reg_direct_hints", "ws-direct-01", "windows")
	assert.Equal(t, "ws-direct-01", stored.Hostname)
	assert.Equal(t, "windows", stored.Platform)
}

// TestHandleRegister_DirectAdmission_NoHintsStoresEmpty verifies the hints stay
// optional on the direct-admission path.
func TestHandleRegister_DirectAdmission_NoHintsStoresEmpty(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})

	stored := registerDirectlyAdmitted(t, server, tokenStore, stewardSt, "cfgms_reg_direct_nohints", "", "")
	assert.Empty(t, stored.Hostname)
	assert.Empty(t, stored.Platform)
}

// TestHandleRegister_DirectAdmission_SanitisesHostname verifies markup and
// control characters never reach the durable record on the direct-admission path.
func TestHandleRegister_DirectAdmission_SanitisesHostname(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})

	dirty := "<b>ws</b>\x00-\x07evil\n"
	stored := registerDirectlyAdmitted(t, server, tokenStore, stewardSt, "cfgms_reg_direct_dirty", dirty, "linux")
	assert.Equal(t, sanitizeHostnameHint(dirty), stored.Hostname)
	assert.NotContains(t, stored.Hostname, "<")
	assert.NotContains(t, stored.Hostname, ">")
	assert.NotContains(t, stored.Hostname, "\x00")
	assert.NotContains(t, stored.Hostname, "\n")
	assert.Equal(t, "linux", stored.Platform)
}

// TestHandleRegister_DirectAdmission_BillingCountsPlatform verifies a billing
// rollup buckets a directly-admitted os=windows steward under Windows, not Other.
func TestHandleRegister_DirectAdmission_BillingCountsPlatform(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})

	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "test-tenant", Name: "test-tenant"})
	require.NoError(t, err)

	registerDirectlyAdmitted(t, server, tokenStore, stewardSt, "cfgms_reg_direct_billing", "ws-bill-01", "windows")

	agg, err := server.aggregateBilling(context.Background(), "test-tenant")
	require.NoError(t, err)
	assert.Equal(t, 1, agg.EndpointCount)
	assert.Equal(t, platformCounts{Windows: 1}, agg.Metrics.EndpointsByPlatform,
		"directly-admitted windows steward must be counted as Windows, not Other")
}

// TestHandleRegister_MissingDeviceID_400 verifies that a registration request without
// a DeviceID returns HTTP 400.
func TestHandleRegister_MissingDeviceID_400(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	tok := &registration.Token{
		Token:         "cfgms_reg_no_device_id",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_no_device_id",
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         testValidCSRPEM,
		// DeviceID intentionally omitted
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "device_id")
}

// TestHandleRegister_MalformedDeviceID_400 verifies that a registration request with
// a DeviceID that is not 64 lowercase hex characters returns HTTP 400.
func TestHandleRegister_MalformedDeviceID_400(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	tok := &registration.Token{
		Token:         "cfgms_reg_bad_device_id",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	for _, badID := range []string{
		"tooshort",
		strings.Repeat("a", 63), // 63 chars
		strings.Repeat("A", 64), // uppercase hex — invalid
		strings.Repeat("g", 64), // non-hex character
		strings.Repeat("a", 65), // 65 chars
	} {
		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          "cfgms_reg_bad_device_id",
			DeviceID:       badID,
			IdentityKeyPub: testValidIdentityKeyPub,
			CSRPEM:         testValidCSRPEM,
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "DeviceID %q must be rejected with 400", badID)
	}
}

// TestHandleRegister_MissingIdentityKeyPub_400 verifies that a registration request
// without an IdentityKeyPub returns HTTP 400.
func TestHandleRegister_MissingIdentityKeyPub_400(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	tok := &registration.Token{
		Token:         "cfgms_reg_no_key_pub",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:    "cfgms_reg_no_key_pub",
		DeviceID: testValidDeviceID,
		// IdentityKeyPub intentionally omitted
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "identity_key_pub")
}

// TestHandleRegister_InvalidIdentityKeyPub_400 verifies that a registration request
// with an IdentityKeyPub that does not decode to 32 bytes returns HTTP 400.
func TestHandleRegister_InvalidIdentityKeyPub_400(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)

	tok := &registration.Token{
		Token:         "cfgms_reg_bad_key_pub",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	for _, badPub := range []string{
		"notbase64!!!",
		base64.StdEncoding.EncodeToString([]byte("tooshort")), // <32 bytes
		base64.StdEncoding.EncodeToString(make([]byte, 33)),   // 33 bytes
		base64.StdEncoding.EncodeToString(make([]byte, 64)),   // 64 bytes (wrong size)
	} {
		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          "cfgms_reg_bad_key_pub",
			DeviceID:       testValidDeviceID,
			IdentityKeyPub: badPub,
			CSRPEM:         testValidCSRPEM,
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "IdentityKeyPub %q must be rejected with 400", badPub)
	}
}

// TestHandleRegister_MissingCSRPEM_400 verifies that a registration request with
// csr_pem unset is rejected before any certificate is signed (Issue #3780 AC).
func TestHandleRegister_MissingCSRPEM_400(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_no_csr",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_no_csr",
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		// CSRPEM intentionally omitted
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "csr_pem")
	assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE", "no certificate may be signed when csr_pem is missing")
}

// TestHandleRegister_CSRContainsPrivateKeyMaterial_400 verifies that a csr_pem body
// smuggling private key material alongside the CERTIFICATE REQUEST block is rejected
// (via containsPrivateKeyMaterial) before any certificate is signed (Issue #3780 AC).
func TestHandleRegister_CSRContainsPrivateKeyMaterial_400(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_csr_with_key",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	smuggledCSR := testValidCSRPEM + string(keyPEM)

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_csr_with_key",
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         smuggledCSR,
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "private key material")
	assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE", "no certificate may be signed when the CSR carries embedded private key material")
}

// TestHandleRegister_DuplicateDeviceIDWithinTenant_409 verifies that registering the
// same DeviceID twice in the same tenant is rejected with HTTP 409.
func TestHandleRegister_DuplicateDeviceIDWithinTenant_409(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_dup_device_id",
		TenantID:      "tenant-dup",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	// First registration with this DeviceID — must succeed.
	rec1 := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_dup_device_id",
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         testValidCSRPEM,
	})
	assert.Equal(t, http.StatusOK, rec1.Code, "first registration must succeed")

	// Second registration with the same DeviceID in the same tenant — must be rejected.
	rec2 := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_dup_device_id",
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         testValidCSRPEM,
	})
	assert.Equal(t, http.StatusConflict, rec2.Code,
		"duplicate DeviceID within the same tenant must return HTTP 409")
}

// TestHandleRegister_DuplicateDeviceIDCrossTenant_200 verifies that the same DeviceID
// may be used in different tenants without conflict (tenant namespaces are independent).
func TestHandleRegister_DuplicateDeviceIDCrossTenant_200(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	tokA := &registration.Token{
		Token:         "cfgms_reg_cross_tenant_a",
		TenantID:      "tenant-a",
		ControllerURL: "grpc://controller:7443",
	}
	tokB := &registration.Token{
		Token:         "cfgms_reg_cross_tenant_b",
		TenantID:      "tenant-b",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tokA))
	require.NoError(t, tokenStore.SaveToken(context.Background(), tokB))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := deviceIDForKey([]byte(pub))
	keyPub := base64.StdEncoding.EncodeToString([]byte(pub))

	// Register under tenant-a — must succeed.
	rec1 := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_cross_tenant_a",
		DeviceID:       deviceID,
		IdentityKeyPub: keyPub,
		CSRPEM:         testValidCSRPEM,
	})
	assert.Equal(t, http.StatusOK, rec1.Code, "registration under tenant-a must succeed")

	// Register the same DeviceID under tenant-b — must also succeed (different namespace).
	rec2 := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_cross_tenant_b",
		DeviceID:       deviceID,
		IdentityKeyPub: keyPub,
		CSRPEM:         testValidCSRPEM,
	})
	assert.Equal(t, http.StatusOK, rec2.Code,
		"same DeviceID under a different tenant must be accepted (namespaces are independent)")
}

// TestProvisionedVMRegistration_IPTrustGate covers ADR-010 §3 (Issue #2082):
// a steward provisioned by the HyperV module registers via the standard
// POST /api/v1/register endpoint; the IP-trust evaluator (#1694) is the
// admission gate — the same gate used for all steward registrations. No separate
// provisioning-registration path exists that bypasses the evaluator.
//
// Both admission paths are exercised with real components (real IPTrustStore,
// real IPTrustApprovalHook, real PendingRegistrationStore, real cert.Manager)
// to verify end-to-end that the gate is not bypassed for provisioned VMs.
func TestProvisionedVMRegistration_IPTrustGate(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)

	// Wire real components from the OSS composite storage manager.
	storageManager := pkgtesting.SetupTestStorage(t)
	ipTrustStore := storageManager.GetIPTrustStore()
	require.NotNil(t, ipTrustStore, "test storage must provide an IPTrustStore")
	pendingStore := storageManager.GetPendingRegistrationStore()
	require.NotNil(t, pendingStore, "test storage must provide a PendingRegistrationStore")

	// Wire the real IPTrustApprovalHook and durable pending store.
	server.SetApprovalHook(NewIPTrustApprovalHook(ipTrustStore, logging.NewNoopLogger()))
	server.SetPendingStore(pendingStore)

	const tenantID = "hv-tenant"
	const hvTrustedIP = "10.10.0.50"     // HV host's tenant-network IP, added to trust store below
	const hvUntrustedIP = "198.51.100.1" // not in any trusted range

	// Seed a registration token for the HV tenant (mirrors the join token the
	// steward bakes into its answer file per ADR-010 §2).
	tok := &registration.Token{
		Token:         "cfgms_reg_hv_iptest",
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
		Group:         "hv-vms",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))
	trustedTok := &registration.Token{
		Token:         "cfgms_reg_hv_iptest_trusted",
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
		Group:         "hv-vms",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), trustedTok))

	// sendFrom posts a registration request with the given source IP and returns
	// the raw response body bytes alongside the recorder so both decoded fields
	// and raw content (e.g. cert PEM checks) can be verified.
	sendFrom := func(t *testing.T, sourceIP, tokenStr string) (*httptest.ResponseRecorder, []byte) {
		t.Helper()
		body, err := json.Marshal(RegistrationRequest{
			Token:          tokenStr,
			DeviceID:       testValidDeviceID,
			IdentityKeyPub: testValidIdentityKeyPub,
			CSRPEM:         testValidCSRPEM,
		})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/register", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = sourceIP + ":54321"
		rec := httptest.NewRecorder()
		server.handleRegister(rec, req)
		return rec, rec.Body.Bytes()
	}

	t.Run("untrusted_network_requires_manual_approval", func(t *testing.T) {
		// HV host IP is NOT in the trust store → evaluator returns DecisionQuarantine
		// → handler returns HTTP 202 Accepted with a pending_id for operator review.
		rec, rawBody := sendFrom(t, hvUntrustedIP, tok.Token)
		require.Equal(t, http.StatusAccepted, rec.Code,
			"provisioned VM registering from an untrusted network must be quarantined (202 Accepted)")

		var resp RegistrationPendingResponse
		require.NoError(t, json.NewDecoder(bytes.NewReader(rawBody)).Decode(&resp))
		assert.Equal(t, "pending", resp.Status,
			"quarantined registration must have status 'pending'")
		assert.NotEmpty(t, resp.PendingID,
			"quarantined response must include a pending_id for operator approval")
		assert.Equal(t, tenantID, resp.TenantID,
			"quarantined response must reflect the registering tenant")

		// No cert-bundle PEM must appear — issuance is gated on operator approval (Issue #1693).
		assert.NotContains(t, string(rawBody), "-----BEGIN",
			"cert PEM must not appear in quarantine response: issuance gated on manual approval")

		// Pending entry must be persisted in durable store for operator action.
		entry, err := pendingStore.GetPendingByID(context.Background(), resp.PendingID)
		require.NoError(t, err, "pending entry must be durably persisted for operator review")
		assert.Equal(t, tenantID, entry.TenantID)
		assert.Equal(t, business.PendingRegistrationStatusPending, entry.Status,
			"pending entry must be in 'pending' state awaiting operator approval")
		assert.Equal(t, hvUntrustedIP, entry.SourceIP,
			"source IP must be recorded in the pending entry for operator review")
	})

	// Operator action: seed the HV host's network as trusted
	// (mirrors 'cfg registration ip-trust add' or the 30-min liveness promotion).
	require.NoError(t,
		ipTrustStore.AddTrustedRange(context.Background(), tenantID, hvTrustedIP+"/32", false),
		"seeding trusted IP range for HV tenant must succeed")

	t.Run("trusted_network_auto_admits", func(t *testing.T) {
		// HV host IP IS in the trust store → evaluator returns DecisionApprove
		// → handler returns HTTP 200 with a full mTLS cert bundle.
		rec, rawBody := sendFrom(t, hvTrustedIP, trustedTok.Token)
		require.Equal(t, http.StatusOK, rec.Code,
			"provisioned VM registering from the HV host's trusted network must be auto-admitted (200 OK)")

		var resp RegistrationResponse
		require.NoError(t, json.NewDecoder(bytes.NewReader(rawBody)).Decode(&resp))
		assert.NotEmpty(t, resp.ClientCert, "auto-admitted registration must include a client cert")
		assert.NotEmpty(t, resp.CACert, "auto-admitted registration must include the CA cert")
		assert.Equal(t, tenantID, resp.TenantID,
			"auto-admission response must reflect the registering tenant")
		assert.Equal(t, "hv-vms", resp.Group,
			"auto-admission response must include the token's fleet group")
	})
}

// TestHandleRegister_HostnameSeededBeforeDNASync verifies that a hostname sent at
// registration is visible in GetStewardInfo immediately after the registration
// completes — before any SyncDNA call (Issue #2640, AC #1).
func TestHandleRegister_HostnameSeededBeforeDNASync(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_hostname_seed",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := deviceIDForKey([]byte(pub))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:          "cfgms_reg_hostname_seed",
		DeviceID:       deviceID,
		IdentityKeyPub: base64.StdEncoding.EncodeToString([]byte(pub)),
		CSRPEM:         testValidCSRPEM,
		Hostname:       "worker-node-42",
		OS:             "linux",
	})
	require.Equal(t, http.StatusOK, rec.Code, "registration with hostname must succeed")

	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.StewardID)

	// No SyncDNA has been called — hostname must be visible solely from registration.
	info, ok := server.controllerService.GetStewardInfo(resp.StewardID)
	require.True(t, ok, "registered steward must be present in controller service")
	require.NotNil(t, info.DNA)
	flat := service.FlattenDNAFragments(info.DNA.GetFragments())
	assert.Equal(t, "worker-node-42", flat["hostname"],
		"hostname must be visible in DNA immediately after registration, before any SyncDNA")
	assert.Equal(t, "linux", flat["os"],
		"os must be visible in DNA immediately after registration, before any SyncDNA")
}

// TestHandleRegister_EmptyHostnameStillRegisters verifies that a registration with no
// hostname field still succeeds (hostname is optional — Issue #2640, AC #2).
func TestHandleRegister_EmptyHostnameStillRegisters(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServer(t, tokenStore, certMgr)
	server.SetApprovalHook(&AlwaysApproveHook{})

	tok := &registration.Token{
		Token:         "cfgms_reg_no_hostname",
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, tokenStore.SaveToken(context.Background(), tok))

	rec := postRegister(server, "cfgms_reg_no_hostname")
	assert.Equal(t, http.StatusOK, rec.Code, "registration without hostname must still succeed")

	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.StewardID)

	info, ok := server.controllerService.GetStewardInfo(resp.StewardID)
	require.True(t, ok)
	require.NotNil(t, info.DNA)
	assert.Empty(t, service.FlattenDNAFragments(info.DNA.GetFragments())["hostname"],
		"no hostname fact should be set when none was sent at registration")
}

// TestHandleListPendingRegistrations_ClusterMode_Returns200Not503 is the REQUIRED TEST for
// Issue #3401: against a cluster-mode controller — one whose pending-registration store is
// the PostgreSQL store the database provider returns — GET /api/v1/registration/pending must
// return 200 rather than the 503 "registration store unavailable" the nil store produced
// before DatabaseProvider.CreatePendingRegistrationStore was wired.
//
// The first subtest is the negative control: it reproduces the pre-fix 503 by leaving the
// store nil, so a regression that unwires the provider fails here rather than passing
// silently. The remaining subtests run only when the test database is reachable
// (make test-integration-db); they are skipped, not failed, when it is not.
func TestHandleListPendingRegistrations_ClusterMode_Returns200Not503(t *testing.T) {
	server, ts, _ := newRegistrationApprovalServer(t)
	defer ts.Close()

	listPending := func(t *testing.T) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), "GET", ts.URL+"/api/v1/registration/pending", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer reg-approval-key")
		resp, err := ts.Client().Do(req)
		require.NoError(t, err)
		return resp
	}

	t.Run("nil pending store reproduces the pre-fix 503", func(t *testing.T) {
		server.SetPendingStore(nil)
		resp := listPending(t)
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode,
			"a controller with no pending-registration store must return 503 — this is the failure Issue #3401 removes")
	})

	pendingStore := tryNewDatabasePendingRegistrationStore(t)
	if pendingStore == nil {
		t.Skip("PostgreSQL test database not reachable — run `make test-integration-setup && make test-integration-db` to exercise the cluster-mode path")
	}
	server.SetPendingStore(pendingStore)

	t.Run("postgres-backed store returns 200", func(t *testing.T) {
		resp := listPending(t)
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusOK, resp.StatusCode,
			"a cluster-mode controller backed by the database provider must return 200, not 503")

		var pending []PendingRegistration
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&pending))
	})

	t.Run("postgres-backed store returns entries end to end", func(t *testing.T) {
		now := time.Now().UTC()
		// "default" matches the API key's TenantID in newRegistrationApprovalServer, so the
		// tenant-scoped list returns this entry. The PendingID is unique per run because the
		// Postgres table is shared across tests and retains rows between them.
		pendingID := fmt.Sprintf("pending-cluster-%d", now.UnixNano())
		entry := &business.PendingRegistrationEntry{
			PendingID:    pendingID,
			StewardID:    "steward-" + pendingID,
			TenantID:     "default",
			TokenStr:     "cfgms_reg_tok_" + pendingID,
			SourceIP:     "10.20.30.40",
			RegisteredAt: now,
			ExpiresAt:    now.Add(5 * 24 * time.Hour),
			Status:       business.PendingRegistrationStatusPending,
		}
		require.NoError(t, pendingStore.AddPending(context.Background(), entry))
		t.Cleanup(func() {
			_ = pendingStore.UpdateStatus(context.Background(), pendingID, business.PendingRegistrationStatusDenied)
		})

		resp := listPending(t)
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusOK, resp.StatusCode)

		var pending []PendingRegistration
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&pending))

		var found *PendingRegistration
		for i := range pending {
			if pending[i].PendingID == pendingID {
				found = &pending[i]
				break
			}
		}
		require.NotNil(t, found, "the entry written through the Postgres store must be returned by the handler")
		assert.Equal(t, "steward-"+pendingID, found.StewardID)
		assert.Equal(t, "default", found.TenantID)
		assert.Equal(t, "10.20.30.40", found.SourceIP)
	})
}

// ---- Any-node service tests (Issue #3761, ADR-031 Decision 1) ----

// TestRegistrationHandlers_SucceedOnNonAuthoritativeNode is the [REQUIRED TEST] for
// the approval half of handlers_registration.go. handleApproveRegistration,
// handleApproveAllRegistrations and handleApproveByCIDR used to return 503 and make
// no pendingStore writes when the serving node held no lease-backed leadership (the
// former partition gate, Issue #3471). Any-node service means every cluster node
// accepts these writes — the shared pending store is the serialization point, not
// leadership — so each handler, driven against a real and deliberately
// non-authoritative *ha.Manager (ClusterMode, no lease ever acquired), must reach
// the existing logic and durably approve the entry.
func TestRegistrationHandlers_SucceedOnNonAuthoritativeNode(t *testing.T) {
	// newNonAuthoritativeRegistrationServer wires a real pending store and a real,
	// deliberately non-authoritative HA manager, then seeds one pending entry.
	newNonAuthoritativeRegistrationServer := func(t *testing.T, pendingID string) (*Server, business.PendingRegistrationStore) {
		t.Helper()
		tokenStore := newTestRegistrationStore(t)
		server, _ := newHandleRegisterServer(t, tokenStore, nil)
		pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
		require.NotNil(t, pendingStore)
		server.SetPendingStore(pendingStore)
		server.haManager = newNonAuthoritativeHAManager(t)

		now := time.Now().UTC()
		require.NoError(t, pendingStore.AddPending(context.Background(), &business.PendingRegistrationEntry{
			PendingID:    pendingID,
			StewardID:    "steward-" + pendingID,
			TenantID:     "test-tenant",
			TokenStr:     "tok-any-node",
			SourceIP:     "10.0.0.7",
			RegisteredAt: now,
			ExpiresAt:    now.Add(24 * time.Hour),
			Status:       business.PendingRegistrationStatusPending,
		}))
		return server, pendingStore
	}

	tests := []struct {
		name   string
		invoke func(s *Server, pendingID string) *httptest.ResponseRecorder
	}{
		{
			name: "handleApproveRegistration approves the entry",
			invoke: func(s *Server, pendingID string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, "/api/v1/registration/"+pendingID+"/approve", nil)
				r = mux.SetURLVars(r, map[string]string{"id": pendingID})
				// Issue #4336: handleApproveRegistration now reads ctxkeys.TenantScope
				// directly; this test exercises any-node routing, not tenant scoping, so
				// it carries a root scope (matching a verified mTLS admin) rather than an
				// unset one.
				r = r.WithContext(context.WithValue(r.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope()))
				r = r.WithContext(withActor(r.Context(), &Principal{ID: "operator-1"}))
				rec := httptest.NewRecorder()
				s.handleApproveRegistration(rec, r)
				return rec
			},
		},
		{
			name: "handleApproveAllRegistrations approves the entry",
			invoke: func(s *Server, _ string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, "/api/v1/registration/approve-all", nil)
				r = r.WithContext(context.WithValue(r.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope()))
				r = r.WithContext(withActor(r.Context(), &Principal{ID: "operator-1"}))
				rec := httptest.NewRecorder()
				s.handleApproveAllRegistrations(rec, r)
				return rec
			},
		},
		{
			name: "handleApproveByCIDR approves the entry",
			invoke: func(s *Server, _ string) *httptest.ResponseRecorder {
				body := strings.NewReader(`{"cidr":"10.0.0.0/8"}`)
				r := httptest.NewRequest(http.MethodPost, "/api/v1/registration/approve-by-cidr", body)
				r.Header.Set("Content-Type", "application/json")
				// Issue #4336: handleApproveByCIDR now resolves its tenant list filter
				// from ctxkeys.TenantScope; see the comment on the approve subtest above.
				r = r.WithContext(context.WithValue(r.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope()))
				r = r.WithContext(withActor(r.Context(), &Principal{ID: "operator-1"}))
				rec := httptest.NewRecorder()
				s.handleApproveByCIDR(rec, r)
				return rec
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pendingID := "pending-any-node-1"
			server, pendingStore := newNonAuthoritativeRegistrationServer(t, pendingID)

			rec := tc.invoke(server, pendingID)

			require.Equal(t, http.StatusOK, rec.Code,
				"approval must succeed regardless of leadership: %s", rec.Body.String())

			got, err := pendingStore.GetPendingByID(context.Background(), pendingID)
			require.NoError(t, err)
			assert.Equal(t, business.PendingRegistrationStatusApproved, got.Status,
				"the approval must be durably recorded from a non-authoritative node")
		})
	}
}

// TestHandleRegister_SucceedsOnNonAuthoritativeNode is the [REQUIRED TEST] for the
// enrollment path. handleRegister used to reject enrollment with 503 when the serving
// node held no lease-backed leadership. Under any-node service, a steward enrolling
// against any cluster node must receive its client certificate and the registration
// token must be consumed exactly as it would on a leader.
func TestHandleRegister_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	const regToken = "cfgms_reg_any_node_tok"

	tokenStore := newTestRegistrationStore(t)
	// A real cert manager is wired so the test proves inline certificate issuance is
	// actually reached from a non-authoritative node.
	server, _ := newHandleRegisterServer(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
		Group:         "prod",
	}))
	server.haManager = newNonAuthoritativeHAManager(t)

	rec := postRegister(server, regToken)

	require.Equal(t, http.StatusOK, rec.Code,
		"enrollment must succeed regardless of leadership: %s", rec.Body.String())
	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.ClientCert,
		"a non-authoritative node must still issue the client certificate")

	// The token must have been claimed: the enrollment left the durable side effect a
	// leader would have left. A second claim for the same identity therefore reports
	// that the claim already exists rather than creating one.
	keyBytes, err := base64.StdEncoding.DecodeString(testValidIdentityKeyPub)
	require.NoError(t, err)
	created, err := tokenStore.ClaimToken(context.Background(), regToken,
		registrationClaimID(testValidDeviceID, keyBytes))
	require.NoError(t, err)
	assert.False(t, created,
		"the successful enrollment must already have claimed the registration token")
}

// TestHandleRegister_SucceedsOnAuthoritativeNode is the mirror case: a real,
// deliberately authoritative *ha.Manager (SingleServerMode) must also reach the
// existing enrollment logic unchanged — removing the gate must not have broken the
// leader path either.
func TestHandleRegister_SucceedsOnAuthoritativeNode(t *testing.T) {
	const regToken = "cfgms_reg_authoritative_tok"

	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, newTestCertManager(t))
	server.SetApprovalHook(&AlwaysApproveHook{})
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      "test-tenant",
		ControllerURL: "grpc://controller:7443",
		Group:         "prod",
	}))
	server.haManager = newAuthoritativeHAManager(t)

	rec := postRegister(server, regToken)

	require.Equal(t, http.StatusOK, rec.Code,
		"enrollment must succeed on an authoritative node: %s", rec.Body.String())
	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.ClientCert, "an authoritative node must still issue the cert")
}

// TestHandleRegistrationStatus_ClaimSucceedsOnNonAuthoritativeNode covers the second
// half of the enrollment path. The approved branch of handleRegistrationStatus
// transitions the entry to "claimed" and mints a client certificate; that branch was
// the one gated on leadership. Under any-node service the claim is served by whichever
// node the steward polls, and read-only status polling stays available as before.
func TestHandleRegistrationStatus_ClaimSucceedsOnNonAuthoritativeNode(t *testing.T) {
	const regToken = "cfgms_reg_claim_any_node_tok"
	const tenantID = "test-tenant"
	const pendingID = "pending-claim-any-node-1"

	// newStatusServer wires a real token store, pending store and cert manager, seeds
	// an approved pending entry, and puts the node in the non-authoritative state.
	newStatusServer := func(t *testing.T) *Server {
		t.Helper()
		tokenStore := newTestRegistrationStore(t)
		server, _ := newHandleRegisterServer(t, tokenStore, newTestCertManager(t))
		pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
		require.NotNil(t, pendingStore)
		server.SetPendingStore(pendingStore)
		server.haManager = newNonAuthoritativeHAManager(t)

		require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
			Token:         regToken,
			TenantID:      tenantID,
			ControllerURL: "grpc://controller:7443",
			Group:         "prod",
		}))

		now := time.Now().UTC()
		require.NoError(t, pendingStore.AddPending(context.Background(), &business.PendingRegistrationEntry{
			PendingID:    pendingID,
			StewardID:    "steward-claim-any-node-1",
			TenantID:     tenantID,
			TokenStr:     regToken,
			SourceIP:     "10.0.0.1",
			RegisteredAt: now,
			ExpiresAt:    now.Add(5 * 24 * time.Hour),
			Status:       business.PendingRegistrationStatusPending,
			CSRPEM:       testValidCSRPEM,
		}))
		require.NoError(t, pendingStore.UpdateStatus(context.Background(), pendingID,
			business.PendingRegistrationStatusApproved))
		return server
	}

	pollStatus := func(server *Server, id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/registration/status/"+id, nil)
		r.Header.Set("Authorization", "Bearer "+regToken)
		r = mux.SetURLVars(r, map[string]string{"pending_id": id})
		rec := httptest.NewRecorder()
		server.handleRegistrationStatus(rec, r)
		return rec
	}

	t.Run("non-authoritative node serves the claim", func(t *testing.T) {
		server := newStatusServer(t)

		rec := pollStatus(server, pendingID)

		require.Equal(t, http.StatusOK, rec.Code,
			"the claim must be served regardless of leadership: %s", rec.Body.String())
		var body RegistrationStatusResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, business.PendingRegistrationStatusClaimed, body.Status)
		assert.NotEmpty(t, body.ClientCert,
			"a non-authoritative node must still mint the client certificate")

		// The approval must have been consumed: the entry is now claimed durably.
		got, err := server.pendingStore.GetPendingByID(context.Background(), pendingID)
		require.NoError(t, err)
		assert.Equal(t, business.PendingRegistrationStatusClaimed, got.Status)
	})

	t.Run("non-authoritative node still answers a pending status poll", func(t *testing.T) {
		server := newStatusServer(t)
		require.NoError(t, server.pendingStore.UpdateStatus(context.Background(), pendingID,
			business.PendingRegistrationStatusPending))

		rec := pollStatus(server, pendingID)

		require.Equal(t, http.StatusOK, rec.Code,
			"read-only status polling must stay available on every node")
		var body RegistrationStatusResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, "pending", body.Status)
	})
}

// TestHandleRegister_ClaimPath_WritesDurableRecordAndSurvivesRestart: AC1 + AC2 —
// the quarantine→approve→claim flow must write a StewardRecord to the durable
// StewardStore at claim time (buildClaimResponse), and that record must be visible
// in the registry after a simulated controller restart (new ControllerService +
// LoadFromStorage from the same StewardStore), even though the steward never sent
// a gRPC check-in. Issue #3403.
func TestHandleRegister_ClaimPath_WritesDurableRecordAndSurvivesRestart(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)
	server.SetApprovalHook(&quarantineHookForTest{})

	// Use a separate pending store (the default one from newHandleRegisterServer is
	// replaced here so the claim poll hits the same store as the approve step).
	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	const regToken = "cfgms_reg_claim_durable_ac1"
	const tenantID = "tenant-claim-ac1"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
	}))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := deviceIDForKey([]byte(pub))
	identityKeyPub := base64.StdEncoding.EncodeToString([]byte(pub))

	// Step 1: Register → quarantine (HTTP 202).
	rec1 := postRegisterWithBody(server, RegistrationRequest{
		Token:          regToken,
		DeviceID:       deviceID,
		IdentityKeyPub: identityKeyPub,
		CSRPEM:         testValidCSRPEM,
	})
	require.Equal(t, http.StatusAccepted, rec1.Code, "quarantine must return 202")
	var qResp RegistrationPendingResponse
	require.NoError(t, json.Unmarshal(rec1.Body.Bytes(), &qResp))
	require.NotEmpty(t, qResp.PendingID, "quarantine response must include a pending_id")

	// Step 2: Operator approves.
	require.NoError(t, pendingStore.UpdateStatus(context.Background(),
		qResp.PendingID, business.PendingRegistrationStatusApproved))

	// Step 3: Steward polls → claim (cert issued, StewardStore written by buildClaimResponse).
	pollReq, err := http.NewRequestWithContext(context.Background(), "GET",
		ts.URL+"/api/v1/registration/status/"+qResp.PendingID, nil)
	require.NoError(t, err)
	pollReq.Header.Set("Authorization", "Bearer "+regToken)
	pollResp, err := ts.Client().Do(pollReq)
	require.NoError(t, err)
	defer func() { _ = pollResp.Body.Close() }()
	require.Equal(t, http.StatusOK, pollResp.StatusCode, "claim poll must return 200")

	var claimBody RegistrationStatusResponse
	require.NoError(t, json.NewDecoder(pollResp.Body).Decode(&claimBody))
	require.Equal(t, business.PendingRegistrationStatusClaimed, claimBody.Status,
		"status must be 'claimed' after successful cert issuance")
	require.NotEmpty(t, claimBody.StewardID, "claim response must include steward_id")

	// StewardStore must have a durable "registered" record immediately after claim
	// (before any gRPC check-in).
	stored, storeErr := stewardSt.GetSteward(context.Background(), claimBody.StewardID)
	require.NoError(t, storeErr,
		"StewardStore must contain a record for the steward immediately after cert claim")
	assert.Equal(t, business.StewardStatusRegistered, stored.Status,
		"durable status must be 'registered' at enrollment: cert issued, no check-in yet")
	assert.Equal(t, tenantID, stored.TenantID,
		"durable record must be scoped to the correct tenant (AC4)")
	assert.Equal(t, deviceID, stored.DeviceID,
		"durable record must include the DeviceID from the pending entry (AC2 identity fields)")
	assert.Equal(t, []byte(pub), stored.IdentityKeyPub,
		"durable record must include the IdentityKeyPub from the pending entry")

	// Simulate controller restart: fresh ControllerService with no DNA storage,
	// backed by the same StewardStore. The steward has never sent a gRPC check-in.
	restarted := service.NewControllerService(logging.NewNoopLogger())
	restarted.SetStewardStore(stewardSt)
	require.NoError(t, restarted.LoadFromStorage(context.Background()))

	assert.Equal(t, 1, restarted.GetStewardCount(),
		"enrolled steward must appear in the new controller's registry after restart (AC1)")
	info, ok := restarted.GetStewardInfo(claimBody.StewardID)
	require.True(t, ok, "enrolled steward must be retrievable by ID after restart")
	assert.Equal(t, tenantID, info.TenantID)
	assert.Equal(t, string(business.StewardStatusRegistered), info.Status,
		"status must remain 'registered' in the restarted controller (never connected)")
}

// TestHandleRegistrationStatus_ClaimRejectsDuplicateDeviceIDInTenant verifies that the
// quarantine→approve→claim route enforces the same tenant-scoped duplicate-device_id
// guard handleRegister applies to its direct-approval write. Two enrollments asserting
// one device_id with different identity keys get distinct pending IDs (pendingRegistrationID
// hashes the token with the device identity), so both pass the register-time 409 gate —
// no StewardRecord exists yet at that point. The second claim must be refused with 409 and
// must not mint a certificate or write a sibling StewardRecord, because two records sharing
// a device_id break GetStewardByDeviceID, the single lookup feeding the refresh revocation
// gate (ADR-010 §1, §3).
func TestHandleRegistrationStatus_ClaimRejectsDuplicateDeviceIDInTenant(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)
	server.SetApprovalHook(&quarantineHookForTest{})

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	const regToken = "cfgms_reg_claim_dup_device"
	const tenantID = "tenant-claim-dup"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
	}))

	// One device_id, two different identity keys — the second pending entry is
	// seeded directly because handleRegister binds device_id to the key.
	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := deviceIDForKey([]byte(pubA))

	quarantine := func(identityKeyPub string) string {
		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          regToken,
			DeviceID:       deviceID,
			IdentityKeyPub: identityKeyPub,
			CSRPEM:         testValidCSRPEM,
		})
		require.Equal(t, http.StatusAccepted, rec.Code, "quarantine must return 202")
		var qResp RegistrationPendingResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &qResp))
		require.NotEmpty(t, qResp.PendingID)
		return qResp.PendingID
	}

	// Both registrations happen before either claim, so no StewardRecord exists to
	// trip the register-time duplicate gate.
	pendingA := quarantine(base64.StdEncoding.EncodeToString([]byte(pubA)))
	pendingB := seedSiblingPendingEntry(t, pendingStore, pendingA, pubB)
	require.NotEqual(t, pendingA, pendingB,
		"distinct identity keys must yield distinct pending entries for the same device_id")

	for _, id := range []string{pendingA, pendingB} {
		require.NoError(t, pendingStore.UpdateStatus(context.Background(),
			id, business.PendingRegistrationStatusApproved))
	}

	claim := func(pendingID string) *http.Response {
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet,
			ts.URL+"/api/v1/registration/status/"+pendingID, nil)
		require.NoError(t, reqErr)
		req.Header.Set("Authorization", "Bearer "+regToken)
		resp, doErr := ts.Client().Do(req)
		require.NoError(t, doErr)
		return resp
	}

	// First claim succeeds and writes the durable record.
	respA := claim(pendingA)
	require.Equal(t, http.StatusOK, respA.StatusCode, "first claim must succeed")
	var claimA RegistrationStatusResponse
	require.NoError(t, json.NewDecoder(respA.Body).Decode(&claimA))
	require.NoError(t, respA.Body.Close())
	require.NotEmpty(t, claimA.StewardID)

	// Second claim asserts the same device_id in the same tenant: refused.
	respB := claim(pendingB)
	body, readErr := io.ReadAll(respB.Body)
	require.NoError(t, readErr)
	require.NoError(t, respB.Body.Close())
	assert.Equal(t, http.StatusConflict, respB.StatusCode,
		"a claim asserting a device_id already held in the tenant must be refused")
	assert.NotContains(t, string(body), "BEGIN CERTIFICATE",
		"a refused claim must not mint a client certificate")

	// Exactly one steward record carries the device_id, so GetStewardByDeviceID
	// remains unambiguous for the revocation gate.
	all, listErr := stewardSt.ListStewards(context.Background())
	require.NoError(t, listErr)
	matching := make([]string, 0, len(all))
	for _, rec := range all {
		if rec.DeviceID == deviceID && rec.TenantID == tenantID {
			matching = append(matching, rec.ID)
		}
	}
	assert.Equal(t, []string{claimA.StewardID}, matching,
		"only the first claim may hold a StewardRecord for this device_id")
}

// TestBuildClaimResponse_DuplicateDeviceIDAcrossTenantsAllowed verifies the guard is
// tenant-scoped: the same device_id enrolled under a different tenant is a distinct
// namespace and must still be able to claim, matching handleRegister's register-time
// behaviour (cross-tenant collision allowed).
func TestBuildClaimResponse_DuplicateDeviceIDAcrossTenantsAllowed(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)

	const regToken = "cfgms_reg_claim_xtenant"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      "tenant-claim-x2",
		ControllerURL: "grpc://controller:7443",
	}))

	deviceID := "e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7"
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	// An existing record in a *different* tenant holds the same device_id.
	require.NoError(t, stewardSt.RegisterSteward(context.Background(), &business.StewardRecord{
		ID:       "steward-other-tenant",
		TenantID: "tenant-claim-x1",
		Status:   business.StewardStatusRegistered,
		DeviceID: deviceID,
	}))

	resp, err := server.buildClaimResponse(context.Background(), &business.PendingRegistrationEntry{
		PendingID:      "pend-xtenant",
		StewardID:      "steward-claim-x2",
		TenantID:       "tenant-claim-x2",
		DeviceID:       deviceID,
		IdentityKeyPub: []byte(pub),
		RegisteredAt:   time.Now().UTC(),
		CSRPEM:         testValidCSRPEM,
	}, regToken)
	require.NoError(t, err, "a device_id held in another tenant must not block this claim")
	require.NotNil(t, resp)
	assert.Contains(t, resp.ClientCert, "BEGIN CERTIFICATE")

	stored, lookupErr := stewardSt.GetSteward(context.Background(), "steward-claim-x2")
	require.NoError(t, lookupErr, "the cross-tenant claim must still persist its own record")
	assert.Equal(t, deviceID, stored.DeviceID)
}

// TestBuildClaimResponse_SameStewardIDReclaimIsNotAConflict verifies the guard keys on
// the steward ID: a concurrent or retried claim poll for the *same* steward re-runs the
// write path and must not be mistaken for a duplicate-device enrollment.
func TestBuildClaimResponse_SameStewardIDReclaimIsNotAConflict(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)

	const regToken = "cfgms_reg_claim_reclaim"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      "tenant-reclaim",
		ControllerURL: "grpc://controller:7443",
	}))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := deviceIDForKey([]byte(pub))
	entry := &business.PendingRegistrationEntry{
		PendingID:      "pend-reclaim",
		StewardID:      "steward-reclaim",
		TenantID:       "tenant-reclaim",
		DeviceID:       deviceID,
		IdentityKeyPub: []byte(pub),
		RegisteredAt:   time.Now().UTC(),
		CSRPEM:         testValidCSRPEM,
	}

	_, err = server.buildClaimResponse(context.Background(), entry, regToken)
	require.NoError(t, err)

	// Second pass over the same entry: the existing record belongs to this steward.
	_, err = server.buildClaimResponse(context.Background(), entry, regToken)
	require.NoError(t, err, "re-running the claim for the same steward must not conflict")

	all, listErr := stewardSt.ListStewards(context.Background())
	require.NoError(t, listErr)
	count := 0
	for _, rec := range all {
		if rec.DeviceID == deviceID {
			count++
		}
	}
	assert.Equal(t, 1, count, "the retried claim must not create a second record")
}

// TestHandleRegistrationStatus_ConcurrentClaimsOneDeviceIDYieldOneRecord is the
// concurrency case the sequential duplicate-device_id test cannot reach (Issue #3403).
//
// The handler's guard is check-then-act: it reads GetStewardByDeviceID, then writes
// RegisterSteward. Two approved pending entries asserting one device_id, claimed at
// the same moment, can both complete the read before either commits — the writes key
// on distinct steward IDs, so nothing makes them conflict at the row level.
//
// Exactly one claim must win. Two StewardRecords sharing a device_id would make
// GetStewardByDeviceID ambiguous, and that lookup is the revocation gate in
// handlers_registration_refresh.go (ADR-010 §1, §3).
//
// Scope note, measured rather than assumed: this test still passes with the
// (tenant_id, device_id) unique index removed, because the two requests do not
// reliably interleave between the guard's read and its write. It asserts the
// end-to-end outcome, NOT the provider-level backstop. The backstop is exercised
// by TestStewardStoreContract_DeviceIDUniquePerTenant in
// pkg/storage/interfaces/business/providers_test.go, which covers flatfile, sqlite
// and database and fails when any provider's enforcement is removed (Issue #3508).
func TestHandleRegistrationStatus_ConcurrentClaimsOneDeviceIDYieldOneRecord(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)
	server.SetApprovalHook(&quarantineHookForTest{})

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	const regToken = "cfgms_reg_claim_race_device"
	const tenantID = "tenant-claim-race"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
	}))

	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := deviceIDForKey([]byte(pubA))

	quarantine := func(identityKeyPub string) string {
		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          regToken,
			DeviceID:       deviceID,
			IdentityKeyPub: identityKeyPub,
			CSRPEM:         testValidCSRPEM,
		})
		require.Equal(t, http.StatusAccepted, rec.Code, "quarantine must return 202")
		var qResp RegistrationPendingResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &qResp))
		require.NotEmpty(t, qResp.PendingID)
		return qResp.PendingID
	}

	pendingA := quarantine(base64.StdEncoding.EncodeToString([]byte(pubA)))
	pendingB := seedSiblingPendingEntry(t, pendingStore, pendingA, pubB)
	require.NotEqual(t, pendingA, pendingB)

	for _, id := range []string{pendingA, pendingB} {
		require.NoError(t, pendingStore.UpdateStatus(context.Background(),
			id, business.PendingRegistrationStatusApproved))
	}

	// Release both claims from a single barrier so their reads interleave ahead of
	// either write — sequencing them would exercise the check-then-act path only.
	type claimResult struct {
		status int
		body   string
	}
	start := make(chan struct{})
	results := make(chan claimResult, 2)
	var wg sync.WaitGroup
	for _, pendingID := range []string{pendingA, pendingB} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			<-start
			req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet,
				ts.URL+"/api/v1/registration/status/"+id, nil)
			if reqErr != nil {
				results <- claimResult{status: -1, body: reqErr.Error()}
				return
			}
			req.Header.Set("Authorization", "Bearer "+regToken)
			resp, doErr := ts.Client().Do(req)
			if doErr != nil {
				results <- claimResult{status: -1, body: doErr.Error()}
				return
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			results <- claimResult{status: resp.StatusCode, body: string(body)}
		}(pendingID)
	}
	close(start)
	wg.Wait()
	close(results)

	okCount, conflictCount := 0, 0
	for res := range results {
		switch res.status {
		case http.StatusOK:
			okCount++
			assert.Contains(t, res.body, "BEGIN CERTIFICATE",
				"the winning claim must receive a client certificate")
		case http.StatusConflict:
			conflictCount++
			assert.NotContains(t, res.body, "BEGIN CERTIFICATE",
				"a refused claim must not mint a client certificate")
		default:
			t.Errorf("unexpected claim status %d: %s", res.status, res.body)
		}
	}
	assert.Equal(t, 1, okCount, "exactly one concurrent claim may succeed")
	assert.Equal(t, 1, conflictCount, "the losing concurrent claim must be refused with 409")

	// The durable state is the real assertion: one device_id, one record.
	all, listErr := stewardSt.ListStewards(context.Background())
	require.NoError(t, listErr)
	matching := make([]string, 0, len(all))
	for _, rec := range all {
		if rec.DeviceID == deviceID && rec.TenantID == tenantID {
			matching = append(matching, rec.ID)
		}
	}
	assert.Len(t, matching, 1,
		"exactly one StewardRecord may hold this device_id, or GetStewardByDeviceID becomes ambiguous")
}

// TestGenerateStewardID_DistinctUnderFixedClock is the platform-independent regression
// guard for the steward ID generator (Issue #3526 AC2b).
//
// It calls generateStewardID 1000 times with the clock held constant, confirming that
// the non-clock random component provides enough uniqueness to prevent collisions even
// when the wall clock resolves at coarse granularity (as on Windows). The test fails
// immediately when the generator is reverted to fmt.Sprintf("steward-%d",
// time.Now().UnixNano()) because a fixed timestamp produces the same string every call.
func TestGenerateStewardID_DistinctUnderFixedClock(t *testing.T) {
	const N = 1000
	fixed := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	seen := make(map[string]struct{}, N)
	for i := 0; i < N; i++ {
		id, err := generateStewardID(fixed)
		require.NoError(t, err, "generateStewardID must not fail")
		require.NotEmpty(t, id)
		_, dup := seen[id]
		assert.False(t, dup, "duplicate steward ID at call %d: %s", i, id)
		seen[id] = struct{}{}
	}
	assert.Len(t, seen, N, "all %d IDs must be distinct", N)
}

// TestHandleRegistrationStatus_DistinctStewardIDsAcrossConcurrentRegistrations drives
// N concurrent registrations (each with a distinct device_id and identity key) through
// the quarantine → approve → claim path and asserts every issued steward ID is unique
// (Issue #3526 AC2).
func TestHandleRegistrationStatus_DistinctStewardIDsAcrossConcurrentRegistrations(t *testing.T) {
	const N = 50
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, _ := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)
	server.SetApprovalHook(&quarantineHookForTest{})

	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ts := httptest.NewServer(server.router)
	defer ts.Close()

	const regToken = "cfgms_reg_distinct_steward_ids"
	const tenantID = "tenant-distinct-ids"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      tenantID,
		ControllerURL: "grpc://controller:7443",
	}))

	// Register N devices sequentially, each with a distinct device_id and key.
	pendingIDs := make([]string, N)
	for i := 0; i < N; i++ {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		deviceID := deviceIDForKey([]byte(pub))

		rec := postRegisterWithBody(server, RegistrationRequest{
			Token:          regToken,
			DeviceID:       deviceID,
			IdentityKeyPub: base64.StdEncoding.EncodeToString([]byte(pub)),
			CSRPEM:         testValidCSRPEM,
		})
		require.Equal(t, http.StatusAccepted, rec.Code, "device %d must quarantine: %s", i, rec.Body.String())

		var qResp RegistrationPendingResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &qResp))
		pendingIDs[i] = qResp.PendingID
	}

	// Approve all pending entries before releasing claims concurrently.
	for _, id := range pendingIDs {
		require.NoError(t, pendingStore.UpdateStatus(context.Background(),
			id, business.PendingRegistrationStatusApproved))
	}

	// Claim all N concurrently from a single barrier.
	type claimResult struct {
		stewardID string
		status    int
	}
	start := make(chan struct{})
	results := make(chan claimResult, N)
	var wg sync.WaitGroup
	for _, pendingID := range pendingIDs {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			<-start
			req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet,
				ts.URL+"/api/v1/registration/status/"+id, nil)
			if reqErr != nil {
				results <- claimResult{status: -1}
				return
			}
			req.Header.Set("Authorization", "Bearer "+regToken)
			resp, doErr := ts.Client().Do(req)
			if doErr != nil {
				results <- claimResult{status: -1}
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				t.Logf("claim for %s: status %d body %s", id, resp.StatusCode, body)
				results <- claimResult{status: resp.StatusCode}
				return
			}
			var statusResp RegistrationStatusResponse
			if decErr := json.NewDecoder(resp.Body).Decode(&statusResp); decErr != nil {
				results <- claimResult{status: -1}
				return
			}
			results <- claimResult{status: http.StatusOK, stewardID: statusResp.StewardID}
		}(pendingID)
	}
	close(start)
	wg.Wait()
	close(results)

	seen := make(map[string]bool, N)
	for res := range results {
		assert.Equal(t, http.StatusOK, res.status, "every distinct-device claim must succeed")
		if res.status == http.StatusOK {
			assert.NotEmpty(t, res.stewardID, "claim response must include steward_id")
			assert.False(t, seen[res.stewardID],
				"steward ID %q was issued to more than one device", res.stewardID)
			seen[res.stewardID] = true
		}
	}
	assert.Len(t, seen, N, "each of the %d devices must receive a unique steward ID", N)
}

// TestBuildClaimResponse_RefusesDuplicateStewardIDForDifferentDevice verifies that
// buildClaimResponse refuses to mint a certificate when the pending entry's StewardID
// is already held by a different device (steward ID collision — Issue #3526 AC3).
//
// With the old clock-only generator two concurrent registrations on Windows could share
// one ID; this guard ensures the second claim is refused even if that somehow happens.
// The refusal keys on the pending entry's DeviceID, not on the steward-record identity,
// so the benign re-claim path (same steward, same DeviceID) keeps working.
func TestBuildClaimResponse_RefusesDuplicateStewardIDForDifferentDevice(t *testing.T) {
	tokenStore := newTestRegistrationStore(t)
	certMgr := newTestCertManager(t)
	server, stewardSt := newHandleRegisterServerWithStewardStore(t, tokenStore, certMgr)

	const regToken = "cfgms_reg_claim_id_collision"
	require.NoError(t, tokenStore.SaveToken(context.Background(), &registration.Token{
		Token:         regToken,
		TenantID:      "tenant-id-collision",
		ControllerURL: "grpc://controller:7443",
	}))

	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	deviceIDA := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aa"
	deviceIDB := "bbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabb"

	// Two distinct pending entries that were (hypothetically) assigned the same StewardID
	// — this is the collision scenario the new ID generator prevents in practice.
	const sharedStewardID = "steward-collision-test"
	entryA := &business.PendingRegistrationEntry{
		PendingID:      "pend-collision-a",
		StewardID:      sharedStewardID,
		TenantID:       "tenant-id-collision",
		DeviceID:       deviceIDA,
		IdentityKeyPub: []byte(pubA),
		RegisteredAt:   time.Now().UTC(),
		CSRPEM:         testValidCSRPEM,
	}
	entryB := &business.PendingRegistrationEntry{
		PendingID:      "pend-collision-b",
		StewardID:      sharedStewardID,
		TenantID:       "tenant-id-collision",
		DeviceID:       deviceIDB,
		IdentityKeyPub: []byte(pubB),
		RegisteredAt:   time.Now().UTC(),
		CSRPEM:         testValidCSRPEM,
	}

	// First claim succeeds: device A wins and its record is written.
	respA, err := server.buildClaimResponse(context.Background(), entryA, regToken)
	require.NoError(t, err, "first claim must succeed")
	require.NotNil(t, respA)
	assert.Contains(t, respA.ClientCert, "BEGIN CERTIFICATE")

	// Verify the winning record belongs to device A.
	stored, lookupErr := stewardSt.GetSteward(context.Background(), sharedStewardID)
	require.NoError(t, lookupErr, "steward record must exist after first claim")
	assert.Equal(t, deviceIDA, stored.DeviceID)

	// Second claim with a different DeviceID must be refused: the StewardID
	// already belongs to device A, not device B.
	_, err = server.buildClaimResponse(context.Background(), entryB, regToken)
	assert.ErrorIs(t, err, errClaimStewardIDConflict,
		"a claim whose StewardID belongs to a different device must return errClaimStewardIDConflict")

	// The steward store must still hold exactly one record — device A's.
	all, listErr := stewardSt.ListStewards(context.Background())
	require.NoError(t, listErr)
	var count int
	for _, rec := range all {
		if rec.ID == sharedStewardID {
			count++
			assert.Equal(t, deviceIDA, rec.DeviceID, "the winning record must belong to device A")
		}
	}
	assert.Equal(t, 1, count, "exactly one steward record must exist for the shared ID")
}

// registerAndListPending quarantines one device carrying the given hostname and
// returns the list item the operator would see (Issue #4598).
func registerAndListPending(t *testing.T, hostname string) PendingRegistration {
	t.Helper()
	server, ts, _ := newRegistrationApprovalServer(t)
	defer ts.Close()
	server.SetApprovalHook(&quarantineHookForTest{})

	tok := &registration.Token{
		Token:         "cfgms_reg_pending_identity",
		TenantID:      "default",
		ControllerURL: "grpc://controller:7443",
	}
	require.NoError(t, server.registrationTokenStore.SaveToken(context.Background(), tok))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token:          tok.Token,
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         testValidCSRPEM,
		Hostname:       hostname,
	})
	require.Equal(t, http.StatusAccepted, rec.Code)

	req, err := http.NewRequestWithContext(context.Background(), "GET", ts.URL+"/api/v1/registration/pending", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer reg-approval-key")
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var pending []PendingRegistration
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&pending))
	require.Len(t, pending, 1)
	return pending[0]
}

func TestHandleRegister_StoresHostnameAndCSRKeyFingerprint(t *testing.T) {
	block, _ := pem.Decode([]byte(testValidCSRPEM))
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	want := hex.EncodeToString(sum[:])

	item := registerAndListPending(t, "ws-042.corp.example")

	assert.Equal(t, "ws-042.corp.example", item.Hostname)
	assert.Equal(t, want, item.KeyFingerprint, "fingerprint must be SHA-256 of the CSR SubjectPublicKeyInfo")
	assert.Equal(t, "default", item.TenantID)
}

func TestHandleRegister_HostnameIsSanitisedOnWrite(t *testing.T) {
	item := registerAndListPending(t, "<img src=x onerror=alert(1)>ws\x00-\n01\x1b[31m")

	assert.NotContains(t, item.Hostname, "<")
	assert.NotContains(t, item.Hostname, ">")
	for _, r := range item.Hostname {
		assert.GreaterOrEqual(t, r, rune(0x20), "control characters must be stripped")
	}
	assert.NotEmpty(t, item.Hostname)
}

func TestSanitizeHostnameHint(t *testing.T) {
	assert.Equal(t, "", sanitizeHostnameHint(""))
	assert.Equal(t, "host-1.example", sanitizeHostnameHint("  host-1.example "))
	long := strings.Repeat("a", 500)
	assert.Len(t, sanitizeHostnameHint(long), maxHostnameHintLen)
	assert.Equal(t, "", sanitizeHostnameHint("<>\x00\n"))
}

// registerCloneForTest quarantines one device whose registration carries
// cloneOf, with an existing steward owned by ownerTenant. It returns the
// listed pending item and the audit entries recorded for the clone event.
func registerCloneForTest(t *testing.T, cloneOf, ownerTenant string) (PendingRegistration, []*business.AuditEntry) {
	t.Helper()
	tokenStore := newTestRegistrationStore(t)
	server, _ := newHandleRegisterServer(t, tokenStore, nil)
	sm := pkgtesting.SetupTestStorage(t)
	auditMgr, err := audit.NewManager(sm.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr
	server.SetPendingStore(sm.GetPendingRegistrationStore())
	stewardSt := sm.GetStewardStore()
	server.SetStewardStore(stewardSt)
	server.keyCache["reg-approval-key"] = &APIKey{
		ID: "reg-approval-key-id", Key: "reg-approval-key",
		Permissions: []string{"registration:list-pending"}, TenantID: "default",
	}
	server.SetApprovalHook(&quarantineHookForTest{})
	ts := httptest.NewServer(server.router)
	defer ts.Close()

	require.NoError(t, stewardSt.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: "steward-original", TenantID: ownerTenant, Hostname: "h", Platform: "linux", Arch: "amd64",
		Version: "1", Status: business.StewardStatusActive,
	}))
	tok := &registration.Token{Token: "cfgms_reg_clone_of", TenantID: "default", ControllerURL: "grpc://controller:7443"}
	require.NoError(t, server.registrationTokenStore.SaveToken(context.Background(), tok))

	rec := postRegisterWithBody(server, RegistrationRequest{
		Token: tok.Token, DeviceID: testValidDeviceID, IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM: testValidCSRPEM, CloneOf: cloneOf,
	})
	require.Equal(t, http.StatusAccepted, rec.Code)

	req, err := http.NewRequestWithContext(context.Background(), "GET", ts.URL+"/api/v1/registration/pending", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer reg-approval-key")
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var pending []PendingRegistration
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&pending))
	require.Len(t, pending, 1)

	require.NoError(t, auditMgr.Flush(context.Background()))
	entries, err := sm.GetAuditStore().ListAuditEntries(context.Background(), &business.AuditFilter{Actions: []string{"steward_clone_registration_queued"}})
	require.NoError(t, err)
	return pending[0], entries
}

func TestRegister_CloneOf_RecordedWhenSameTenant(t *testing.T) {
	item, _ := registerCloneForTest(t, "steward-original", "default")
	assert.Equal(t, "steward-original", item.CloneOf)
}

func TestRegister_CloneOf_DroppedWhenDifferentTenant(t *testing.T) {
	item, entries := registerCloneForTest(t, "steward-original", "other-tenant")
	assert.Empty(t, item.CloneOf, "another tenant's steward ID must be dropped without any signal")
	assert.Empty(t, entries, "no clone audit event for a dropped clone_of")
}

func TestRegister_CloneOf_DroppedWhenUnknownOrOversized(t *testing.T) {
	item, _ := registerCloneForTest(t, "steward-nonexistent", "default")
	assert.Empty(t, item.CloneOf)
	item, _ = registerCloneForTest(t, strings.Repeat("a", maxCloneOfLen+1), "default")
	assert.Empty(t, item.CloneOf)
}

func TestRegister_CloneOf_QueuedWritesAuditEvent(t *testing.T) {
	_, entries := registerCloneForTest(t, "steward-original", "default")
	require.Len(t, entries, 1)
	assert.Equal(t, business.AuditEventSecurityEvent, entries[0].EventType)
	assert.Equal(t, business.AuditSeverityMedium, entries[0].Severity)
	assert.Equal(t, "steward-original", entries[0].Details["clone_of"])
}

// TestHandleRegistrationStatus_ClaimRecordsAuditEvent verifies that a successful
// claim of an approved registration records a registration_claimed audit entry for
// the steward, carrying the issued certificate serial.
func TestHandleRegistrationStatus_ClaimRecordsAuditEvent(t *testing.T) {
	const regToken = "cfgms_reg_claim_audit_tok"
	const tenantID = "test-tenant"
	const pendingID = "pending-claim-audit-1"
	const stewardID = "steward-claim-audit-1"

	tokenStore := newTestRegistrationStore(t)
	server, auditMgr := newHandleRegisterServer(t, tokenStore, newTestCertManager(t))
	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)

	ctx := context.Background()
	require.NoError(t, tokenStore.SaveToken(ctx, &registration.Token{
		Token: regToken, TenantID: tenantID, ControllerURL: "grpc://controller:7443", Group: "prod",
	}))
	now := time.Now().UTC()
	require.NoError(t, pendingStore.AddPending(ctx, &business.PendingRegistrationEntry{
		PendingID: pendingID, StewardID: stewardID, TenantID: tenantID, TokenStr: regToken,
		SourceIP: "10.0.0.1", RegisteredAt: now, ExpiresAt: now.Add(24 * time.Hour),
		Status: business.PendingRegistrationStatusPending, CSRPEM: testValidCSRPEM,
	}))
	require.NoError(t, pendingStore.UpdateStatus(ctx, pendingID, business.PendingRegistrationStatusApproved))

	r := httptest.NewRequest(http.MethodGet, "/api/v1/registration/status/"+pendingID, nil)
	r.Header.Set("Authorization", "Bearer "+regToken)
	r = mux.SetURLVars(r, map[string]string{"pending_id": pendingID})
	rec := httptest.NewRecorder()
	server.handleRegistrationStatus(rec, r)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	require.NoError(t, auditMgr.Flush(ctx))
	entries, err := auditMgr.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"registration_claimed"}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, stewardID, entries[0].UserID)
	assert.Equal(t, tenantID, entries[0].TenantID)
	assert.Equal(t, business.AuditResultSuccess, entries[0].Result)
	assert.NotEmpty(t, entries[0].Details["cert_serial"])
}

func TestEmitRegistrationAudit_CancelledContext_PersistsAllEvents(t *testing.T) {
	server := setupTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < cancelledAuditEventCount; i++ {
		server.emitRegistrationAudit(ctx, "tok-abcdef", "tenant-cancel-reg", fmt.Sprintf("steward-%d", i),
			business.AuditEventSystemAccess, "registration.test",
			business.AuditResultSuccess, business.AuditSeverityLow, nil)
	}
	requireAuditPersisted(t, server, "tenant-cancel-reg", cancelledAuditEventCount)
}

func TestEmitRegistrationManagementAudit_CancelledContext_PersistsAllEvents(t *testing.T) {
	server := setupTestServer(t)
	// The request carries a tenant value; detaching from cancellation must keep it,
	// so the events are still stamped with that tenant.
	ctx, cancel := context.WithCancel(context.WithValue(
		context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-cancel-mgmt"),
		principalContextKey, &Principal{ID: "op-cancel"}))
	cancel()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/x", nil).WithContext(ctx)
	for i := 0; i < cancelledAuditEventCount; i++ {
		server.emitRegistrationManagementAudit(r, "op-cancel", fmt.Sprintf("registration.manage.test.%d", i), nil)
	}
	requireAuditPersisted(t, server, "tenant-cancel-mgmt", cancelledAuditEventCount)
}

// TestHandleRegistrationStatus_ClaimAuditedWhenStepAfterSigningFails verifies the
// registration_claimed event, carrying the issued serial, is recorded even when a
// step that follows signing (here the transport address lookup) fails.
func TestHandleRegistrationStatus_ClaimAuditedWhenStepAfterSigningFails(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
	const regToken = "cfgms_reg_claim_postsign_tok"
	const tenantID = "test-tenant"
	const pendingID = "pending-claim-postsign-1"
	const stewardID = "steward-claim-postsign-1"

	tokenStore := newTestRegistrationStore(t)
	server, auditMgr := newHandleRegisterServer(t, tokenStore, newTestCertManager(t))
	pendingStore := pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore()
	require.NotNil(t, pendingStore)
	server.SetPendingStore(pendingStore)
	// Misconfigured bind address: getTransportAddress fails after signing.
	server.cfg.Transport = &config.TransportConfig{ListenAddr: "0.0.0.0:4433"}

	ctx := context.Background()
	require.NoError(t, tokenStore.SaveToken(ctx, &registration.Token{
		Token: regToken, TenantID: tenantID, ControllerURL: "grpc://controller:7443", Group: "prod",
	}))
	now := time.Now().UTC()
	require.NoError(t, pendingStore.AddPending(ctx, &business.PendingRegistrationEntry{
		PendingID: pendingID, StewardID: stewardID, TenantID: tenantID, TokenStr: regToken,
		SourceIP: "10.0.0.1", RegisteredAt: now, ExpiresAt: now.Add(24 * time.Hour),
		Status: business.PendingRegistrationStatusPending, CSRPEM: testValidCSRPEM,
	}))
	require.NoError(t, pendingStore.UpdateStatus(ctx, pendingID, business.PendingRegistrationStatusApproved))

	r := httptest.NewRequest(http.MethodGet, "/api/v1/registration/status/"+pendingID, nil)
	r.Header.Set("Authorization", "Bearer "+regToken)
	r = mux.SetURLVars(r, map[string]string{"pending_id": pendingID})
	rec := httptest.NewRecorder()
	server.handleRegistrationStatus(rec, r)
	require.NotEqual(t, http.StatusOK, rec.Code, "claim must fail after signing")

	require.NoError(t, auditMgr.Flush(ctx))
	entries, err := auditMgr.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"registration_claimed"}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.NotEmpty(t, entries[0].Details["cert_serial"])
}

// --- Broken-trust (locked) admission, Issue #5671 ---

// lockedRequest builds a registration request with a fresh device key for the
// clone env's token.
func (e *cloneEnv) lockedRequest(t *testing.T, cloneOf, reason string) RegistrationRequest {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return RegistrationRequest{
		Token:          e.regToken,
		DeviceID:       deviceIDForKey([]byte(pub)),
		IdentityKeyPub: base64.StdEncoding.EncodeToString([]byte(pub)),
		CSRPEM:         testValidCSRPEM,
		Hostname:       "locked-host",
		CloneOf:        cloneOf,
		CloneReason:    reason,
	}
}

func (e *cloneEnv) pendingFor(t *testing.T, stewardID string) *business.PendingRegistrationEntry {
	t.Helper()
	all, err := e.server.pendingStore.ListAll(context.Background(), cloneTenant)
	require.NoError(t, err)
	for _, p := range all {
		if p.StewardID == stewardID {
			return p
		}
	}
	return nil
}

func TestLockedAdmission_CreatesTamperedRecordAndPendingEntry(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})
	env.addSteward(t, "steward-old-la", cloneTenant, cloneDeviceA, business.StewardStatusActive)

	rec := postRegisterWithBody(env.server, env.lockedRequest(t, "steward-old-la", cloneReasonBrokenTrust))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.ClientCert, "the locked steward is given credentials so it can talk to the controller")

	stored, err := env.steward.GetSteward(context.Background(), resp.StewardID)
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusTampered, stored.Status)

	pending := env.pendingFor(t, resp.StewardID)
	require.NotNil(t, pending)
	assert.Equal(t, business.PendingRegistrationStatusPending, pending.Status)
	assert.Equal(t, "steward-old-la", pending.CloneOf)
	assert.NotEmpty(t, pending.DeviceID)

	events := env.auditActions(t, auditActionLockedAdmission)
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditSeverityHigh, events[0].Severity)

	// Shown as tampered in GET /api/v1/stewards (node-local list entry).
	assert.Equal(t, "tampered", listDirect(t, env.server, "")[resp.StewardID].Status)

	// It can heartbeat, and the heartbeat does not lift the lock.
	require.NoError(t, env.steward.UpdateHeartbeat(context.Background(), resp.StewardID, "1.0.0"))
	after, err := env.steward.GetSteward(context.Background(), resp.StewardID)
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusTampered, after.Status)
	assert.False(t, after.LastHeartbeatAt.IsZero())

	// The same predicate every pull and command gate reads refuses it: SyncConfig,
	// FetchModuleBundle and BulkTransfer all call CheckStewardPull with it, and the
	// command gate CheckControllerRequest.
	ld := fleet.NewLockdown(env.steward, logging.NewNoopLogger())
	for _, pull := range []string{"SyncConfig", "FetchModuleBundle", "BulkTransfer"} {
		err := controlplaneInterfaces.CheckStewardPull(context.Background(), ld, resp.StewardID)
		assert.True(t, controlplaneInterfaces.IsLockedDown(err), "%s must be refused with the typed lockdown error, got %v", pull, err)
	}
	assert.Error(t, controlplaneInterfaces.CheckControllerRequest(context.Background(), ld, resp.StewardID), "commands are refused")
	// The old record is not affected.
	old, err := env.steward.GetSteward(context.Background(), "steward-old-la")
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusActive, old.Status)
}

func TestLockedAdmission_ApprovalPolicyStillDecides(t *testing.T) {
	cases := []struct {
		name     string
		hook     RegistrationApprovalHook
		wantCode int
	}{
		{"reject", &rejectHookForTest{}, http.StatusForbidden},
		{"quarantine", &quarantineHookForTest{}, http.StatusAccepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newCloneEnv(t)
			env.server.SetApprovalHook(tc.hook)
			env.addSteward(t, "steward-old-pol", cloneTenant, cloneDeviceA, business.StewardStatusActive)
			rec := postRegisterWithBody(env.server, env.lockedRequest(t, "steward-old-pol", cloneReasonBrokenTrust))
			require.Equal(t, tc.wantCode, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "client_cert", "no certificate")
			assert.Empty(t, env.auditActions(t, auditActionLockedAdmission), "policy decided before the reason applied")
			tampered, err := env.steward.ListStewardsByStatus(context.Background(), business.StewardStatusTampered)
			require.NoError(t, err)
			assert.Empty(t, tampered, "nothing is created locked")
			if tc.name == "quarantine" {
				var resp RegistrationPendingResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				entry := env.pendingFor(t, resp.StewardID)
				require.NotNil(t, entry)
				assert.Equal(t, business.PendingRegistrationStatusPending, entry.Status)
				ev := env.auditActions(t, "registration_quarantined")
				require.Len(t, ev, 1)
				assert.Equal(t, cloneReasonBrokenTrust, ev[0].Details["clone_reason"], "the reason is recorded")
			}
		})
	}
}

func TestLockedAdmission_RequiresValidToken(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})
	env.addSteward(t, "steward-old-tok", cloneTenant, cloneDeviceA, business.StewardStatusActive)
	oldCert := env.issueClientCerts(t, "steward-old-tok", 1)
	require.Len(t, oldCert, 1)

	for name, mutate := range map[string]func(*RegistrationRequest){
		"no token":      func(r *RegistrationRequest) { r.Token = "" },
		"unknown token": func(r *RegistrationRequest) { r.Token = "cfgms_reg_not_a_token" },
	} {
		req := env.lockedRequest(t, "steward-old-tok", cloneReasonBrokenTrust)
		mutate(&req)
		body, _ := json.Marshal(req)
		httpReq := httptest.NewRequest(http.MethodPost, "/api/v1/register", bytes.NewReader(body))
		// An old certificate of the steward being replaced is presented as the
		// peer certificate: it is never accepted as the authentication.
		block, _ := pem.Decode(mustClientCertPEM(t, env.certMgr, "steward-old-tok"))
		leaf, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		httpReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		rec := httptest.NewRecorder()
		env.server.handleRegister(rec, httpReq)
		assert.Contains(t, []int{http.StatusBadRequest, http.StatusUnauthorized}, rec.Code, name+": "+rec.Body.String())
		assert.Empty(t, env.auditActions(t, auditActionLockedAdmission), name)
	}

	expired := time.Now().Add(-time.Hour)
	require.NoError(t, env.tokenSt.SaveToken(context.Background(), &registration.Token{
		Token: "cfgms_reg_expired_la", TenantID: cloneTenant, ControllerURL: "grpc://c:1", ExpiresAt: &expired,
	}))
	req := env.lockedRequest(t, "steward-old-tok", cloneReasonBrokenTrust)
	req.Token = "cfgms_reg_expired_la"
	assert.Equal(t, http.StatusUnauthorized, postRegisterWithBody(env.server, req).Code)
}

func mustClientCertPEM(t *testing.T, mgr *cert.Manager, cn string) []byte {
	t.Helper()
	c, err := mgr.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: cn, ValidityDays: 1})
	require.NoError(t, err)
	return c.CertificatePEM
}

// TestLockedAdmission_CloneOfExistenceIsNotRevealed: a clone_of naming an
// existing, a missing and an other-tenant steward answer identically in status
// code and body shape. A banned one is refused and audited, and creates nothing.
func TestLockedAdmission_CloneOfExistenceIsNotRevealed(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})
	env.server.SetLockedAdmissionTokenCap(50)
	env.addSteward(t, "steward-exists", cloneTenant, cloneDeviceA, business.StewardStatusActive)
	env.addSteward(t, "steward-elsewhere", cloneOtherTenant, cloneDeviceB, business.StewardStatusActive)
	env.addSteward(t, "steward-banned", cloneTenant, cloneDeviceB[:63]+"c", business.StewardStatusRevoked)

	shape := func(rec *httptest.ResponseRecorder) (int, []string) {
		var m map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &m), rec.Body.String())
		keys := make([]string, 0, len(m))
		for k, v := range m {
			keys = append(keys, k+":"+string(rune(jsonKind(v))))
		}
		sort.Strings(keys)
		return rec.Code, keys
	}
	var wantCode int
	var wantShape []string
	for i, cloneOf := range []string{"steward-exists", "steward-missing", "steward-elsewhere"} {
		rec := postRegisterWithBody(env.server, env.lockedRequest(t, cloneOf, cloneReasonBrokenTrust))
		require.Equal(t, http.StatusOK, rec.Code, cloneOf+": "+rec.Body.String())
		code, keys := shape(rec)
		if i == 0 {
			wantCode, wantShape = code, keys
			continue
		}
		assert.Equal(t, wantCode, code, cloneOf)
		assert.Equal(t, wantShape, keys, cloneOf)
	}

	before := len(env.auditActions(t, auditActionLockedAdmission))
	rec := postRegisterWithBody(env.server, env.lockedRequest(t, "steward-banned", cloneReasonBrokenTrust))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Len(t, env.auditActions(t, auditActionLockedAdmission), before, "nothing is created for a banned clone_of")
	rejected := env.auditActions(t, "registration_rejected")
	require.NotEmpty(t, rejected)
	assert.Equal(t, "clone_of_banned", rejected[len(rejected)-1].Details["reason"])

	// Cross-tenant callers learn nothing: a banned ID of another tenant behaves
	// like a missing one.
	env.addSteward(t, "steward-banned-elsewhere", cloneOtherTenant, cloneDeviceB[:63]+"d", business.StewardStatusRevoked)
	rec = postRegisterWithBody(env.server, env.lockedRequest(t, "steward-banned-elsewhere", cloneReasonBrokenTrust))
	assert.Equal(t, http.StatusOK, rec.Code)
}

// jsonKind returns the first byte of a raw JSON value, a coarse type marker.
func jsonKind(v json.RawMessage) byte {
	if len(v) == 0 {
		return 0
	}
	return v[0]
}

func TestLockedAdmission_OnePendingIdentityPerOldID(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})
	env.addSteward(t, "steward-old-once", cloneTenant, cloneDeviceA, business.StewardStatusActive)

	first := postRegisterWithBody(env.server, env.lockedRequest(t, "steward-old-once", cloneReasonBrokenTrust))
	require.Equal(t, http.StatusOK, first.Code)
	var firstResp RegistrationResponse
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &firstResp))

	second := postRegisterWithBody(env.server, env.lockedRequest(t, "steward-old-once", cloneReasonBrokenTrust))
	assert.Equal(t, http.StatusOK, second.Code, "the repeat claim is answered like any other")

	all, err := env.server.pendingStore.ListAll(context.Background(), cloneTenant)
	require.NoError(t, err)
	named := 0
	for _, p := range all {
		if p.CloneOf == "steward-old-once" {
			named++
			assert.Equal(t, firstResp.StewardID, p.StewardID, "the first pending identity is not replaced")
		}
	}
	assert.Equal(t, 1, named, "one pending identity per old ID")
}

func TestLockedAdmission_PerTokenCapAndAggregatedNotifications(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})

	for i := 0; i < defaultLockedAdmissionTokenCap; i++ {
		rec := postRegisterWithBody(env.server, env.lockedRequest(t, "", cloneReasonBrokenTrust))
		require.Equal(t, http.StatusOK, rec.Code, "admission %d: %s", i+1, rec.Body.String())
	}
	rec := postRegisterWithBody(env.server, env.lockedRequest(t, "", cloneReasonBrokenTrust))
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "the sixth pending locked admission is refused")
	assert.Len(t, env.auditActions(t, auditActionLockedAdmission), defaultLockedAdmissionTokenCap)

	// One notification per token per window.
	queued, aggregated := 0, 0
	for _, ev := range env.auditActions(t, auditActionLockedAdmission) {
		switch ev.Details["notification"] {
		case "queued":
			queued++
		case "aggregated":
			aggregated++
		}
	}
	assert.Equal(t, 1, queued)
	assert.Equal(t, defaultLockedAdmissionTokenCap-1, aggregated)
	env.server.crossingNotifyWG.Wait()

	// Another token has its own budget.
	require.NoError(t, env.tokenSt.SaveToken(context.Background(), &registration.Token{
		Token: "cfgms_reg_clone_env_2", TenantID: cloneTenant, ControllerURL: "grpc://controller:7443",
	}))
	req := env.lockedRequest(t, "", cloneReasonBrokenTrust)
	req.Token = "cfgms_reg_clone_env_2"
	assert.Equal(t, http.StatusOK, postRegisterWithBody(env.server, req).Code)

	// The window resets after it elapses.
	var st lockedAdmissionState
	now := time.Now()
	assert.True(t, st.claimNotify("k", now))
	assert.False(t, st.claimNotify("k", now.Add(lockedAdmissionNotifyWindow-time.Second)))
	assert.True(t, st.claimNotify("k", now.Add(lockedAdmissionNotifyWindow)))
}

func TestLockedAdmission_CapIsConfigurable(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})
	env.server.SetLockedAdmissionTokenCap(1)
	assert.Equal(t, http.StatusOK, postRegisterWithBody(env.server, env.lockedRequest(t, "", cloneReasonBrokenTrust)).Code)
	assert.Equal(t, http.StatusTooManyRequests, postRegisterWithBody(env.server, env.lockedRequest(t, "", cloneReasonBrokenTrust)).Code)
}

func TestLockedAdmission_UnknownReasonFollowsOrdinaryPath(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})
	env.addSteward(t, "steward-old-unk", cloneTenant, cloneDeviceA, business.StewardStatusActive)
	rec := postRegisterWithBody(env.server, env.lockedRequest(t, "steward-old-unk", "lost_my_keys"))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	stored, err := env.steward.GetSteward(context.Background(), resp.StewardID)
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusRegistered, stored.Status, "an unknown reason is ignored")
	assert.Nil(t, env.pendingFor(t, resp.StewardID))
	assert.Empty(t, env.auditActions(t, auditActionLockedAdmission))
}

func TestLockedAdmission_OrdinaryApprovalCannotClaimLockedEntry(t *testing.T) {
	env := newCloneEnv(t)
	env.server.SetApprovalHook(&AlwaysApproveHook{})
	rec := postRegisterWithBody(env.server, env.lockedRequest(t, "", cloneReasonBrokenTrust))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	pending := env.pendingFor(t, resp.StewardID)
	require.NotNil(t, pending)

	rec = callClone(env.server.handleApproveRegistration, http.MethodPost, "/", map[string]string{"id": pending.PendingID}, cloneTenant, nil)
	assert.Equal(t, http.StatusConflict, rec.Code, "an ordinary approval would claim a second credential")
	rec = callClone(env.server.handleApproveAllRegistrations, http.MethodPost, "/", nil, cloneTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var bulk approveAllResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &bulk))
	assert.Equal(t, 0, bulk.Approved, "approve-all must not count the locked entry")
	after, err := env.server.pendingStore.GetPendingByID(context.Background(), pending.PendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRegistrationStatusPending, after.Status, "approve-all skips locked entries")
}

// The locked-admission notice uses the owning MSP's sender when it is complete and
// the controller-wide sender otherwise, and the notified audit event records which.
// cloneTenant is a seam tenant, so it is its own owning MSP.
func TestLockedAdmission_NoticeSenderFollowsOwningMSP(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mspPassword string
		wantSender  string
		wantMSP     int
		wantPlat    int
	}{
		{"complete MSP sender carries the notice", testSMTPPassword, "msp", 1, 0},
		{"MSP sender without a password falls back to platform", "", "platform", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCloneEnv(t)
			env.server.SetApprovalHook(&AlwaysApproveHook{})
			ctx := context.Background()
			require.NoError(t, ensureTestRootTenant(ctx, env.server.tenantManager))
			_, err := env.server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: cloneTenant, ParentID: testRootTenantID})
			require.NoError(t, err)
			setTenantContacts(t, env.server, cloneTenant, "admin@acme-corp.example")
			platformSMTP := newEmailTestSMTPServer(t)
			attachEmail(t, env.server, platformSMTP)
			mspSMTP := newEmailTestSMTPServer(t)
			attachMSPSender(t, env.server, cloneTenant, mspSMTP, tc.mspPassword)
			env.addSteward(t, "steward-old-ns", cloneTenant, cloneDeviceA, business.StewardStatusActive)

			rec := postRegisterWithBody(env.server, env.lockedRequest(t, "steward-old-ns", cloneReasonBrokenTrust))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			env.server.crossingNotifyWG.Wait()

			assert.Len(t, mspSMTP.Messages(), tc.wantMSP)
			assert.Len(t, platformSMTP.Messages(), tc.wantPlat)
			events := env.auditActions(t, auditActionLockedAdmissionNotified)
			require.Len(t, events, 1)
			assert.Equal(t, "sent", events[0].Details["notification"])
			assert.Equal(t, tc.wantSender, events[0].Details["sender"])
		})
	}
}

// --- Steward status and registration entries ---

// serveAdmin sends a request as a root administrator through the server's router.
func serveAdmin(t *testing.T, server *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, makeAdminRequest(t, method, path, strings.NewReader(body)))
	return rec
}

// statusChanges are routes that change the status of a locked steward.
var statusChanges = []struct {
	status business.StewardStatus
	apply  func(t *testing.T, server *Server, stewardID string)
}{
	{business.StewardStatusDeregistered, deleteSteward},
	{business.StewardStatusRevoked, banLocked},
}

// banLocked calls the ban handler as a root administrator.
func banLocked(t *testing.T, server *Server, stewardID string) {
	t.Helper()
	rec := callClone(server.handleBanTamperedSteward, http.MethodPost, "/", map[string]string{"id": stewardID}, "", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// pollRegistration asks for the result of a pending registration, as the steward does.
func (e *cloneEnv) pollRegistration(pendingID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/registration/status/"+pendingID, nil)
	req.Header.Set("Authorization", "Bearer "+e.regToken)
	rec := httptest.NewRecorder()
	e.server.router.ServeHTTP(rec, req)
	return rec
}

func (e *cloneEnv) entryStatus(t *testing.T, pendingID string) string {
	t.Helper()
	entry, err := e.server.pendingStore.GetPendingByID(context.Background(), pendingID)
	require.NoError(t, err)
	return entry.Status
}

// approvedLockedEntry admits a locked steward and marks its entry approved in the store.
func (e *cloneEnv) approvedLockedEntry(t *testing.T) (string, *business.PendingRegistrationEntry) {
	t.Helper()
	e.addSteward(t, "steward-original", cloneTenant, cloneDeviceA, business.StewardStatusActive)
	stewardID, entry := e.admitLocked(t, "steward-original")
	require.NoError(t, e.server.pendingStore.UpdateStatus(context.Background(), entry.PendingID, business.PendingRegistrationStatusApproved))
	return stewardID, entry
}

func (e *cloneEnv) requireRefusedClaim(t *testing.T, rec *httptest.ResponseRecorder, pendingID string, status business.StewardStatus) {
	t.Helper()
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "the steward of this registration is "+string(status))
	requireNoCertificate(t, rec)
	events := e.auditActions(t, "registration_rejected")
	require.Len(t, events, 1)
	assert.Equal(t, string(status), events[0].Details["rejection_reason"])
	assert.Empty(t, e.auditActions(t, "registration_claimed"))
	assert.Equal(t, business.PendingRegistrationStatusClaimed, e.entryStatus(t, pendingID))
}

// TestRegistrationApprove_StatusCheck runs the status check of the single and bulk
// approvals and of the CIDR preview.
func TestRegistrationApprove_StatusCheck(t *testing.T) {
	for _, tc := range statusChanges {
		t.Run(string(tc.status), func(t *testing.T) {
			env := newTamperEnv(t)
			env.addSteward(t, "steward-original", cloneTenant, cloneDeviceA, business.StewardStatusActive)
			stewardID, entry := env.admitLocked(t, "steward-original")
			tc.apply(t, env.server, stewardID)
			require.Equal(t, tc.status, env.status(t, stewardID))

			rec := serveAdmin(t, env.server, http.MethodPost, "/api/v1/registration/"+entry.PendingID+"/approve", "")
			assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "revoked or deregistered")

			// The locked entry's source address is 192.0.2.1; the ordinary entries share its range.
			const cidr = "192.0.2.0/24"
			approved := func(rec *httptest.ResponseRecorder) int {
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				var result struct {
					Approved int `json:"approved"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
				return result.Approved
			}
			addPendingEntry(t, env.server.pendingStore, "pending-ordinary-1", "steward-ordinary-1", cloneTenant, "192.0.2.50")

			rec = serveAdmin(t, env.server, http.MethodGet, "/api/v1/registration/approve-by-cidr/preview?cidr="+cidr, "")
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var preview approveByCIDRPreviewResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &preview))
			assert.Equal(t, 1, preview.Count)
			assert.Equal(t, []string{"pending-ordinary-1"}, preview.PendingIDs)

			rec = httptest.NewRecorder()
			env.server.router.ServeHTTP(rec, makeAdminRequestWithPresence(t, env.server, http.MethodPost,
				"/api/v1/registration/approve-by-cidr", strings.NewReader(`{"cidr":"`+cidr+`"}`), "registration:approve-by-cidr"))
			assert.Equal(t, 1, approved(rec), "only the ordinary entry")
			assert.Equal(t, business.PendingRegistrationStatusApproved, env.entryStatus(t, "pending-ordinary-1"))

			addPendingEntry(t, env.server.pendingStore, "pending-ordinary-2", "steward-ordinary-2", cloneTenant, "192.0.2.51")
			rec = serveAdmin(t, env.server, http.MethodPost, "/api/v1/registration/approve-all", "")
			assert.Equal(t, 1, approved(rec), "only the ordinary entry")
			assert.Equal(t, business.PendingRegistrationStatusApproved, env.entryStatus(t, "pending-ordinary-2"))

			assert.Equal(t, business.PendingRegistrationStatusPending, env.entryStatus(t, entry.PendingID))
		})
	}
}

// TestRegistrationClaim_StatusCheck runs the status check of the claim of an approved
// entry.
func TestRegistrationClaim_StatusCheck(t *testing.T) {
	for _, tc := range statusChanges {
		t.Run(string(tc.status), func(t *testing.T) {
			env := newTamperEnv(t)
			stewardID, entry := env.approvedLockedEntry(t)
			tc.apply(t, env.server, stewardID)
			before, err := env.steward.GetSteward(context.Background(), stewardID)
			require.NoError(t, err)
			listed, ok := env.server.controllerService.GetStewardInfo(stewardID)
			require.True(t, ok)
			listedStatus := listed.Status

			rec := env.pollRegistration(entry.PendingID)

			env.requireRefusedClaim(t, rec, entry.PendingID, tc.status)
			after, err := env.steward.GetSteward(context.Background(), stewardID)
			require.NoError(t, err)
			assert.Equal(t, before, after, "the durable record is unchanged")
			listed, ok = env.server.controllerService.GetStewardInfo(stewardID)
			require.True(t, ok)
			assert.Equal(t, listedStatus, listed.Status)
		})
	}
}

// TestRegistrationClaim_StatusChangesDuringCall changes the stored status inside the
// claim, before and after the certificate is signed. The second read of the record is
// the one after the signature.
func TestRegistrationClaim_StatusChangesDuringCall(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signed bool
		hook   func(*hookedStewardStore, func())
	}{
		{"before the signature", false, func(h *hookedStewardStore, change func()) { h.onRegister = change }},
		{"after the signature", true, func(h *hookedStewardStore, change func()) { h.onRead = change }},
	} {
		for _, status := range refusedStatuses {
			t.Run(tc.name+"/"+string(status), func(t *testing.T) {
				env := newCloneEnv(t)
				entry := env.addPending(t, "pending-during", cloneTenant, "", cloneDeviceB)
				require.NoError(t, env.server.pendingStore.UpdateStatus(context.Background(), entry.PendingID, business.PendingRegistrationStatusApproved))
				hooked := &hookedStewardStore{StewardStore: env.steward}
				tc.hook(hooked, func() {
					require.NoError(t, env.steward.UpdateStewardStatus(context.Background(), entry.StewardID, status))
				})
				env.server.SetStewardStore(hooked)

				rec := env.pollRegistration(entry.PendingID)

				require.True(t, hooked.ran, "the status changed inside the claim")
				assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
				requireNoCertificate(t, rec)
				rejected := env.auditActions(t, "registration_rejected")
				require.Len(t, rejected, 1)
				assert.Equal(t, string(status), rejected[0].Details["rejection_reason"])
				claimed := env.auditActions(t, "registration_claimed")
				if !tc.signed {
					assert.Empty(t, claimed)
					assert.NotContains(t, rejected[0].Details, "withheld_cert_serial")
					return
				}
				require.Len(t, claimed, 1)
				assert.NotEmpty(t, claimed[0].Details["cert_serial"])
				assert.Equal(t, claimed[0].Details["cert_serial"], rejected[0].Details["withheld_cert_serial"])
			})
		}
	}
}

// unreadableStewardStore is the real steward store whose record reads fail, and whose
// registrations fail too with failWrites.
type unreadableStewardStore struct {
	business.StewardStore
	failWrites bool
}

func (unreadableStewardStore) GetSteward(context.Context, string) (*business.StewardRecord, error) {
	return nil, errors.New("steward read failed")
}

func (s unreadableStewardStore) RegisterSteward(ctx context.Context, record *business.StewardRecord) error {
	if s.failWrites {
		return errors.New("steward write failed")
	}
	return s.StewardStore.RegisterSteward(ctx, record)
}

func TestRegistrationClaim_UnreadableRecord(t *testing.T) {
	for name, failWrites := range map[string]bool{"the record exists": false, "it is not known if the record exists": true} {
		t.Run(name, func(t *testing.T) {
			env := newCloneEnv(t)
			_, entry := env.approvedLockedEntry(t)
			env.server.SetStewardStore(unreadableStewardStore{env.steward, failWrites})

			rec := env.pollRegistration(entry.PendingID)

			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			requireNoCertificate(t, rec)
			assert.Empty(t, env.auditActions(t, "registration_claimed"))
		})
	}
}

func TestRegistrationDeny_AfterStatusChange(t *testing.T) {
	env := newCloneEnv(t)
	env.addSteward(t, "steward-original", cloneTenant, cloneDeviceA, business.StewardStatusActive)
	stewardID, entry := env.admitLocked(t, "steward-original")
	deleteSteward(t, env.server, stewardID)

	rec := serveAdmin(t, env.server, http.MethodPost, "/api/v1/registration/"+entry.PendingID+"/deny", "")

	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, business.PendingRegistrationStatusDenied, env.entryStatus(t, entry.PendingID))
}
