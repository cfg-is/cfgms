// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// generateSigningCredentialTestKey generates a fresh ECDSA P-256 keypair and returns
// both the private key (kept only in the test — never sent to the server) and the
// PEM-encoded PKIX SubjectPublicKeyInfo of the public half (the only thing the wire
// protocol carries).
func generateSigningCredentialTestKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return priv, string(pubPEM)
}

// issueUnboundSigningCredentialAdminCert issues an admin-marked mTLS certificate whose
// serial is bound to no account, so a request presenting it is refused at authentication
// (ADMIN_CERT_UNBOUND).
func issueUnboundSigningCredentialAdminCert(t *testing.T, certMgr *cert.Manager, commonName string) *x509.Certificate {
	t.Helper()
	issued := issueTestClientCert(t, certMgr, &cert.ClientCertConfig{
		CommonName:       commonName,
		Organization:     "CFGMS",
		ValidityDays:     1,
		TemplateModifier: cert.SetAdminMarker,
	})
	x509Cert, err := cert.ParseCertificateFromPEM(issued.CertificatePEM)
	require.NoError(t, err)
	return x509Cert
}

// issueSigningCredentialAdminCert issues an mTLS admin certificate and binds it to a test
// administrator account, usable to drive the full router path in tests, mirroring
// TestHandleRotateSigningCert_AdminSuccess in handlers_certificates_test.go.
func issueSigningCredentialAdminCert(t *testing.T, server *Server, certMgr *cert.Manager, commonName string) *x509.Certificate {
	t.Helper()
	x509Cert := issueUnboundSigningCredentialAdminCert(t, certMgr, commonName)
	bindTestAdminCertOn(t, server, x509Cert)
	return x509Cert
}

// bindSigningCredentialAdminCert binds adminCert's serial to a new root-scope account and
// returns the account ID, so a request presenting the certificate resolves to an
// account-bound principal (extractAdminPrincipal's bound branch, principal ID = account ID) —
// the only kind of principal that may be issued a payload-signing credential.
func bindSigningCredentialAdminCert(t *testing.T, server *Server, adminCert *x509.Certificate) string {
	t.Helper()
	id := "acct-" + adminCert.Subject.CommonName
	acct := &account{
		ID: id, Username: "user-" + id, RootScope: true, CreatedAt: time.Now(),
		CertBindings: []CertBinding{{Serial: adminCert.SerialNumber.String(), BoundAt: time.Now().UTC()}},
	}
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	server.cacheAccount(acct)
	return id
}

func TestHandleRequestSigningCredential_Success(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)

	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin")
	accountID := bindSigningCredentialAdminCert(t, server, adminCert)
	priv, pubPEM := generateSigningCredentialTestKey(t)

	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	// The bootstrap-fallback principal ID is the cert's CommonName (extractAdminPrincipal).
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, accountID, req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var resp struct {
		Data SigningCredentialResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.NotEmpty(t, resp.Data.CertificatePEM)
	require.NotEmpty(t, resp.Data.CACertificatePEM)
	require.NotEmpty(t, resp.Data.SerialNumber)

	issuedCert, err := cert.ParseCertificateFromPEM([]byte(resp.Data.CertificatePEM))
	require.NoError(t, err)

	// [REQUIRED TEST] the issued cert carries PayloadSigningMarkerOID and does NOT
	// carry AdminMarkerOID.
	assert.True(t, cert.HasPayloadSigningMarker(issuedCert), "issued cert must carry PayloadSigningMarkerOID")
	assert.False(t, cert.HasAdminMarker(issuedCert), "issued cert must NOT carry AdminMarkerOID — it must remain distinguishable from an admin transport bundle")

	// The issued cert's public key must be exactly the caller-supplied key — no
	// substitution or regeneration by the server.
	issuedPub, ok := issuedCert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok, "issued cert public key must be ECDSA")
	assert.True(t, issuedPub.Equal(&priv.PublicKey), "issued cert public key must equal the caller-supplied public key")

	// [REQUIRED TEST] the cert passes the same x509.Verify chain check used by
	// verifyOperatorCert — drop-in compatible, matching pkg/cert's TestCA_SignClientCertificateRequest.
	caCert, err := cert.ParseCertificateFromPEM([]byte(resp.Data.CACertificatePEM))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	_, err = issuedCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	assert.NoError(t, err, "issued cert must chain-verify against the returned CA certificate")

	// [REQUIRED TEST] the credential is usable to sign an envelope end-to-end: the
	// private key that never left this test process produces a signature the issued
	// certificate's public key verifies. This is the cryptographic primitive
	// operatorpayload.Envelope signing (story S5b) builds on.
	digest := []byte("operatorpayload envelope digest placeholder")
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(issuedPub, digest, sig), "issued cert's public key must verify a signature made with the locally-held private key")
}

// TestHandleRequestSigningCredential_ResponseNeverCarriesPrivateKeyMaterial is a
// [REQUIRED TEST]: no private key ever crosses the wire in either direction. The
// request struct (SigningCredentialRequest) has no field capable of carrying one; this
// asserts the actual response bytes contain no PEM private-key block.
func TestHandleRequestSigningCredential_ResponseNeverCarriesPrivateKeyMaterial(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)

	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin-2")
	accountID := bindSigningCredentialAdminCert(t, server, adminCert)
	_, pubPEM := generateSigningCredentialTestKey(t)

	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, accountID, req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	respBody := rec.Body.String()
	assert.False(t, strings.Contains(respBody, "PRIVATE KEY"), "response must never contain a PEM private-key block")

	// Structural guarantee: the wire request type has exactly one field, and it is
	// the public key — there is no field a caller or server could (mis)use to carry
	// a private key.
	reqJSON, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)
	var asMap map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(reqJSON, &asMap))
	assert.Len(t, asMap, 1, "request wire format must carry exactly one field")
	_, hasPublicKey := asMap["public_key_pem"]
	assert.True(t, hasPublicKey, "request wire format must carry public_key_pem")
}

func TestHandleRequestSigningCredential_MachineAssurance403(t *testing.T) {
	server, _ := setupCertTestServer(t)
	apiKey := NewTestKey(t, server, []string{"signing-credential:request"})

	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errResp.Error.Code)
}

// TestHandleRequestSigningCredential_TenantScope_MismatchRejected is the [REQUIRED
// TEST] for Issue #4334: the credential this endpoint mints is bound exclusively to
// the caller's own identity, so a caller authenticated to tenant A is refused when
// its carried TenantScope disagrees with its own principal.TenantID (tenant B) — the
// exact plumbing-bug signature isAuthorizedForTenant exists to catch (Issue #4316).
// This must succeed (issue a credential) before the fix and be refused after.
func TestHandleRequestSigningCredential_TenantScope_MismatchRejected(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)

	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "mismatched-admin")
	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	principal := &Principal{
		ID:         "mismatched-admin",
		Name:       "mtls-admin:mismatched-admin",
		Assurance:  session.AssuranceStrong,
		TenantID:   "tenant-b",
		CertSerial: adminCert.SerialNumber.String(),
	}
	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	ctx := context.WithValue(req.Context(), principalContextKey, principal)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope("tenant-a"))
	req = req.WithContext(ctx)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "mismatched-admin", req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.handleRequestSigningCredential(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
}

// TestHandleRequestSigningCredential_UnsetScope_Returns403 verifies the fail-closed
// contract (Issue #4316): a request reaching the handler with no TenantScope ever
// established is refused, never treated as unrestricted root access.
func TestHandleRequestSigningCredential_UnsetScope_Returns403(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)

	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "unset-scope-admin")
	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	principal := &Principal{
		ID:         "unset-scope-admin",
		Name:       "mtls-admin:unset-scope-admin",
		Assurance:  session.AssuranceStrong,
		CertSerial: adminCert.SerialNumber.String(),
	}
	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, principal))
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "unset-scope-admin", req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.handleRequestSigningCredential(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
}

func TestHandleRequestSigningCredential_BasicAssuranceGetsStepUp(t *testing.T) {
	server, _ := setupCertTestServer(t)

	basicPrincipal := &Principal{
		ID:            "web-admin",
		Name:          "web-session:web-admin",
		Assurance:     session.AssuranceBasic,
		ImplicitAdmin: true,
	}

	probe := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := server.requirePermission("signing-credential", "request")(probe)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/signing-credential/request", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, basicPrincipal))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// The AssuranceStrong floor is checked before the RequireUserPresence check, so a
	// Basic-assurance caller (which already fails the floor) gets the plain step-up
	// challenge, not a presence-specific one — mirrors assertStepUpFromRequirePermission.
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "CFGMS-StepUp")
}

func TestHandleRequestSigningCredential_NoPresenceTokenRejected(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)

	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin-3")
	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	// No X-Presence-Token header set.
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`)
}

func TestHandleRequestSigningCredential_MissingPublicKey_Returns400(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)
	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin-4")

	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: ""})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "operator-admin-4", req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "MISSING_PUBLIC_KEY", errResp.Error.Code)
}

func TestHandleRequestSigningCredential_InvalidJSON_Returns400(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)
	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin-5")

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", strings.NewReader("{not json"))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "operator-admin-5", req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "INVALID_JSON", errResp.Error.Code)
}

func TestHandleRequestSigningCredential_RSAKeyRejected(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)
	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin-6")

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: string(pubPEM)})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "operator-admin-6", req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "INVALID_PUBLIC_KEY", errResp.Error.Code)
}

func TestHandleRequestSigningCredential_WrongCurveRejected(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)
	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin-7")

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&p384Key.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: string(pubPEM)})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, "operator-admin-7", req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "INVALID_PUBLIC_KEY", errResp.Error.Code)
}

func TestHandleRequestSigningCredential_NilCertManager_Returns503(t *testing.T) {
	server := setupTestServer(t) // no cert manager wired

	strongPrincipal := &Principal{
		ID:            "cert-admin",
		Name:          "mtls-cert:cert-admin",
		Assurance:     session.AssuranceStrong,
		CertSerial:    "abc123",
		ImplicitAdmin: true,
	}

	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	ctx := context.WithValue(req.Context(), principalContextKey, strongPrincipal)
	// Issue #4334: root scope, matching the ImplicitAdmin principal above — this test
	// targets the nil-certManager path, not tenant containment.
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	server.handleRequestSigningCredential(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestHandleRequestSigningCredential_Unauthenticated_Returns401(t *testing.T) {
	server, _ := setupCertTestServer(t)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", nil)
	rec := httptest.NewRecorder()
	server.handleRequestSigningCredential(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleRequestSigningCredential_SubStrongPrincipalRejected verifies the handler's
// own defense-in-depth Assurance check (mirroring handleRotateSigningCert) fires even
// when called directly with a principal that bypassed requirePermission somehow.
func TestHandleRequestSigningCredential_SubStrongPrincipalRejected(t *testing.T) {
	server, _ := setupCertTestServer(t)

	basicPrincipal := &Principal{
		ID:            "web-admin",
		Assurance:     session.AssuranceBasic,
		ImplicitAdmin: true,
	}

	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, basicPrincipal))

	rec := httptest.NewRecorder()
	server.handleRequestSigningCredential(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// TestRequestSigningCredential_SucceedsOnNonAuthoritativeNode is the [REQUIRED TEST]
// for handlers_signing_credential.go (Issue #3761, ADR-031 Decision 1).
// handleRequestSigningCredential used to return 503 and issue nothing when the
// serving node held no lease-backed leadership. Any-node service means every cluster
// node mints this credential — the CA and its serial allocation are the serialization
// point, not leadership — so a request driven against a real and deliberately
// non-authoritative *ha.Manager (ClusterMode, no lease ever acquired) must return
// 201 with a usable certificate, exactly as TestHandleRequestSigningCredential_Success
// does on an ungated node.
func TestRequestSigningCredential_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	server, certMgr := setupCertTestServer(t)
	server.haManager = newNonAuthoritativeHAManager(t)

	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin-any-node")
	accountID := bindSigningCredentialAdminCert(t, server, adminCert)
	priv, pubPEM := generateSigningCredentialTestKey(t)

	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, accountID, req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code,
		"credential issuance must succeed regardless of leadership: %s", rec.Body.String())

	var resp struct {
		Data SigningCredentialResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.NotEmpty(t, resp.Data.CertificatePEM,
		"a non-authoritative node must still issue the payload-signing certificate")

	// The issued credential is real, not a placeholder: it carries the caller-supplied
	// public key and the payload-signing marker.
	issuedCert, err := cert.ParseCertificateFromPEM([]byte(resp.Data.CertificatePEM))
	require.NoError(t, err)
	assert.True(t, cert.HasPayloadSigningMarker(issuedCert),
		"issued cert must carry PayloadSigningMarkerOID")
	issuedPub, ok := issuedCert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok, "issued cert public key must be ECDSA")
	assert.True(t, issuedPub.Equal(&priv.PublicKey),
		"issued cert public key must equal the caller-supplied public key")
}

// auditEntriesByAction flushes the server's real audit manager and returns the
// entries recorded with the given action, across all tenants.
func auditEntriesByAction(t *testing.T, server *Server, action string) []*business.AuditEntry {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, server.auditManager.Flush(ctx))
	entries, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// TestHandleRequestSigningCredential_RecordsAuditEvent is a [REQUIRED TEST]: a
// successful issuance writes one high-severity security audit entry naming the
// principal and the issued serial, with no PEM material.
func TestHandleRequestSigningCredential_RecordsAuditEvent(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)
	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin")
	accountID := bindSigningCredentialAdminCert(t, server, adminCert)
	_, pubPEM := generateSigningCredentialTestKey(t)

	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)
	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, accountID, req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var resp struct {
		Data SigningCredentialResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

	entries := auditEntriesByAction(t, server, "signing_credential_issued")
	require.Len(t, entries, 1)
	e := entries[0]
	assert.Equal(t, business.AuditEventSecurityEvent, e.EventType)
	assert.Equal(t, business.AuditSeverityHigh, e.Severity)
	assert.Equal(t, accountID, e.UserID)
	assert.Equal(t, resp.Data.SerialNumber, e.ResourceID)
	assert.Equal(t, resp.Data.SerialNumber, e.Details["serial_number"])
	raw, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "-----BEGIN")
}

// TestHandleRequestSigningCredential_Failure_RecordsNoAuditEvent: a refused request
// produces no audit entry.
func TestHandleRequestSigningCredential_Failure_RecordsNoAuditEvent(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)
	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin")
	accountID := bindSigningCredentialAdminCert(t, server, adminCert)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", strings.NewReader(`{"public_key_pem":"not-a-key"}`))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, accountID, req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	assert.Empty(t, auditEntriesByAction(t, server, "signing_credential_issued"))
}

// TestHandleRequestSigningCredential_NoActor_Returns401: with no principal, or one with an
// empty ID, a signing-credential request is refused with 401 before the body is read or a
// certificate is issued: the certificate store is unchanged and nothing is audited. The
// same request from an authenticated admin issues a credential and audits it.
func TestHandleRequestSigningCredential_NoActor_Returns401(t *testing.T) {
	t.Parallel()
	server, certMgr := setupCertTestServer(t)
	adminCert := issueSigningCredentialAdminCert(t, server, certMgr, "operator-admin")
	accountID := bindSigningCredentialAdminCert(t, server, adminCert)
	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	before, err := certMgr.ListCertificates()
	require.NoError(t, err)

	for _, tc := range noActorCases("") {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
			ctx := context.WithValue(req.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
			req = req.WithContext(withActor(ctx, tc.principal))
			rec := httptest.NewRecorder()
			server.handleRequestSigningCredential(rec, req)

			assertAuthenticationRequired(t, rec)
			after, err := certMgr.ListCertificates()
			require.NoError(t, err)
			assert.Len(t, after, len(before), "no credential may be issued")
			assert.Empty(t, auditEntriesByAction(t, server, "signing_credential_issued"))
		})
	}

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, accountID, req, "signing-credential:request"))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, "the same request from an authenticated principal succeeds: %s", rec.Body.String())
	entries := auditEntriesByAction(t, server, "signing_credential_issued")
	require.Len(t, entries, 1)
	assert.Equal(t, accountID, entries[0].UserID)
}

// TestHandleRequestSigningCredential_UnboundAdminCert_Returns403AdminCertUnbound: an
// admin-marked certificate bound to no account is refused at the authentication edge with
// 403 ADMIN_CERT_UNBOUND, before the handler runs, and no credential is issued.
func TestHandleRequestSigningCredential_UnboundAdminCert_Returns403AdminCertUnbound(t *testing.T) {
	server, certMgr := setupCertTestServer(t)
	adminCert := issueUnboundSigningCredentialAdminCert(t, certMgr, "unbound-operator-admin")
	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	before, err := certMgr.ListCertificates()
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{adminCert}}
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "ADMIN_CERT_UNBOUND", errResp.Error.Code)

	after, err := certMgr.ListCertificates()
	require.NoError(t, err)
	assert.Len(t, after, len(before), "no credential may be issued")
}

// TestHandleRequestSigningCredential_NotAccountBound_Returns403AccountBindingRequired: a
// Strong-assurance principal with an ID but no bound account that reaches the handler is
// refused by the handler's own check with 403 ACCOUNT_BINDING_REQUIRED; no credential is
// issued and nothing is audited.
func TestHandleRequestSigningCredential_NotAccountBound_Returns403AccountBindingRequired(t *testing.T) {
	server, certMgr := setupCertTestServer(t)
	_, pubPEM := generateSigningCredentialTestKey(t)
	body, err := json.Marshal(SigningCredentialRequest{PublicKeyPEM: pubPEM})
	require.NoError(t, err)

	before, err := certMgr.ListCertificates()
	require.NoError(t, err)

	principal := &Principal{
		ID:           "not-account-bound",
		Name:         "not-account-bound",
		Assurance:    session.AssuranceStrong,
		AccountBound: false,
	}
	req := httptest.NewRequest("POST", "/api/v1/signing-credential/request", bytes.NewReader(body))
	ctx := context.WithValue(req.Context(), principalContextKey, principal)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	server.handleRequestSigningCredential(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "ACCOUNT_BINDING_REQUIRED", errResp.Error.Code)

	after, err := certMgr.ListCertificates()
	require.NoError(t, err)
	assert.Len(t, after, len(before), "no credential may be issued")
	assert.Empty(t, auditEntriesByAction(t, server, "signing_credential_issued"))
}
