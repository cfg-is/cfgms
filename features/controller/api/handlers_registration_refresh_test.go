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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	stwreg "github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// ---- Fixture ----------------------------------------------------------------

// refreshFixture wires a Server to the real OSS storage stack used in production:
// the flat-file StewardStore and the SQLite PendingRefreshStore / RefreshPolicyStore
// created by pkgtesting.SetupTestStorage. No store is substituted — every read and
// write in these tests goes through a real storage provider.
type refreshFixture struct {
	server   *Server
	audit    *audit.Manager
	stewards business.StewardStore
	pending  business.PendingRefreshStore
	policies business.RefreshPolicyStore
	nonces   business.NonceStore
}

// newRefreshFixture builds a Server for the registration-refresh handler tests.
// Pass a non-nil certMgr for tests that reach certificate issuance (the auto-accept
// and admin-approve paths); pass nil when the test never gets that far.
func newRefreshFixture(t *testing.T, certMgr *cert.Manager) *refreshFixture {
	t.Helper()
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false

	storageManager := pkgtesting.SetupTestStorage(t)
	auditMgr, err := audit.NewManager(storageManager.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	logger := logging.NewNoopLogger()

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
	seedTestRootTenant(t, tenantManager)
	testTenantStores.Store(tenantManager, tenantStore)
	controllerService := service.NewControllerService(logger)
	configService := service.NewConfigurationServiceV2(logger, storageManager, controllerService)
	rbacService := service.NewRBACService(rbacManager)

	server, err := New(
		cfg, logger,
		controllerService, configService, nil, rbacService,
		certMgr, tenantManager, rbacManager,
		nil, nil,
		newTestRegistrationStore(t),
		"", nil,
		auditMgr,
		nil, nil, nil,
		nil, // Issue #4208: health alert manager
		nil, // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Close(ctx)
	})

	stewards := storageManager.GetStewardStore()
	pending := storageManager.GetPendingRefreshStore()
	policies := storageManager.GetRefreshPolicyStore()
	nonces := storageManager.GetNonceStore()
	require.NotNil(t, stewards, "test storage must provide a real StewardStore")
	require.NotNil(t, pending, "test storage must provide a real PendingRefreshStore")
	require.NotNil(t, policies, "test storage must provide a real RefreshPolicyStore")
	require.NotNil(t, nonces, "test storage must provide a real NonceStore")

	server.SetStewardStore(stewards)
	server.SetPendingRefreshStore(pending)
	server.SetRefreshPolicyStore(policies)
	server.SetNonceStore(nonces)
	server.SetAuditStore(storageManager.GetAuditStore())

	return &refreshFixture{
		server:   server,
		audit:    auditMgr,
		stewards: stewards,
		pending:  pending,
		policies: policies,
		nonces:   nonces,
	}
}

// addSteward persists a steward record in the real fleet registry.
func (f *refreshFixture) addSteward(t *testing.T, rec *business.StewardRecord) {
	t.Helper()
	require.NoError(t, f.stewards.RegisterSteward(context.Background(), rec))
}

// addPending persists a pending-refresh entry in the real durable queue.
func (f *refreshFixture) addPending(t *testing.T, entry *business.PendingRefreshEntry) {
	t.Helper()
	require.NoError(t, f.pending.AddPendingRefresh(context.Background(), entry))
}

// setPolicy persists a per-tenant refresh policy in the real policy store.
func (f *refreshFixture) setPolicy(t *testing.T, policy *business.RefreshPolicy) {
	t.Helper()
	require.NoError(t, f.policies.SetPolicy(context.Background(), policy))
}

// plantNonce writes a nonce directly into the real NonceStore, bypassing the
// challenge handler, so complete-endpoint tests can reach gates beyond the
// nonce lookup without first calling handleRefreshChallenge.
// It returns the challenge that belongs to the nonce.
func (f *refreshFixture) plantNonce(t *testing.T, deviceID string) *RefreshChallengeResponse {
	t.Helper()
	nonce, now := make([]byte, 32), time.Now()
	entry, err := json.Marshal(&refreshNonceEntry{
		NonceBytes: nonce,
		ServerTS:   uint64(now.UnixNano()),
		IssuedAt:   now,
	})
	require.NoError(t, err)
	require.NoError(t, f.nonces.PutNonce(context.Background(), refreshNonceKeyPrefix+deviceID, entry, nonceTTL))
	return &RefreshChallengeResponse{Nonce: base64.RawURLEncoding.EncodeToString(nonce), ServerTS: uint64(now.UnixNano())}
}

// pendingCount returns the number of queued refresh entries across all tenants.
func (f *refreshFixture) pendingCount(t *testing.T) int {
	t.Helper()
	entries, err := f.pending.ListPendingRefresh(context.Background(), "")
	require.NoError(t, err)
	return len(entries)
}

// findAuditAction flushes the audit manager and returns the first recorded entry
// with the given action, or nil when no such entry exists.
func (f *refreshFixture) findAuditAction(t *testing.T, action string) *business.AuditEntry {
	t.Helper()
	require.NoError(t, f.audit.Flush(context.Background()))
	entries, err := f.audit.QueryEntries(context.Background(), &business.AuditFilter{})
	require.NoError(t, err)
	for _, e := range entries {
		if e.Action == action {
			return e
		}
	}
	return nil
}

// ---- Helpers ----------------------------------------------------------------

const (
	testDeviceID = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	testTenantID = "test-tenant"
)

// newTestEd25519KeyPair generates a fresh Ed25519 key pair for tests.
func newTestEd25519KeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return pub, priv
}

// issueChallenge calls handleRefreshChallenge and returns the parsed response.
func issueChallenge(t *testing.T, server *Server, deviceID, tenantID string) *RefreshChallengeResponse {
	t.Helper()
	body, _ := json.Marshal(RefreshChallengeRequest{TenantID: tenantID})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/"+deviceID+"/refresh/challenge", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": deviceID})
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleRefreshChallenge(rec, r)
	require.Equal(t, http.StatusOK, rec.Code, "challenge must succeed: %s", rec.Body.String())
	var resp RefreshChallengeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return &resp
}

// buildValidCompleteRequest constructs a valid RefreshCompleteRequest with a correct PoP signature.
func buildValidCompleteRequest(
	t *testing.T,
	deviceID, tenantID string,
	challenge *RefreshChallengeResponse,
	priv ed25519.PrivateKey,
	provenance map[string]string,
) RefreshCompleteRequest {
	t.Helper()
	nonceBytes, err := base64.RawURLEncoding.DecodeString(challenge.Nonce)
	require.NoError(t, err)

	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], challenge.ServerTS)
	h := sha256.New()
	h.Write(nonceBytes)
	h.Write([]byte(deviceID))
	h.Write(tsBytes[:])
	msg := h.Sum(nil)

	sig := ed25519.Sign(priv, msg)
	return RefreshCompleteRequest{
		TenantID:   tenantID,
		Nonce:      challenge.Nonce,
		IssuedAt:   int64(challenge.ServerTS),
		Signature:  base64.RawURLEncoding.EncodeToString(sig),
		Provenance: provenance,
		CSRPEM:     testValidCSRPEM,
	}
}

// postComplete sends a POST to handleRefreshComplete and returns the recorder.
func postComplete(server *Server, deviceID string, req RefreshCompleteRequest) *httptest.ResponseRecorder {
	body, _ := json.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/"+deviceID+"/refresh/complete", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": deviceID})
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleRefreshComplete(rec, r)
	return rec
}

// ---- Challenge endpoint tests -----------------------------------------------

func TestHandleRefreshChallenge_UnknownDevice(t *testing.T) {
	f := newRefreshFixture(t, nil)

	body, _ := json.Marshal(RefreshChallengeRequest{TenantID: testTenantID})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/unknowndevice/refresh/challenge", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": "unknowndevice"})
	rec := httptest.NewRecorder()
	f.server.handleRefreshChallenge(rec, r)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestHandleRefreshChallenge_KnownActiveDevice(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-1",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	resp := issueChallenge(t, f.server, testDeviceID, testTenantID)
	assert.NotEmpty(t, resp.Nonce)
	assert.NotZero(t, resp.ServerTS)
	// Nonce must decode to 32 bytes.
	raw, err := base64.RawURLEncoding.DecodeString(resp.Nonce)
	require.NoError(t, err)
	assert.Len(t, raw, 32)
}

func TestHandleRefreshChallenge_RevokedDeviceReturns403(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-rev",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusRevoked,
		IdentityKeyPub: []byte(pub),
	})

	body, _ := json.Marshal(RefreshChallengeRequest{TenantID: testTenantID})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/"+testDeviceID+"/refresh/challenge", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": testDeviceID})
	rec := httptest.NewRecorder()
	f.server.handleRefreshChallenge(rec, r)

	assert.Equal(t, http.StatusForbidden, rec.Code)
	// Verify no nonce was stored.
	_, found, err := f.nonces.GetAndConsumeNonce(context.Background(), refreshNonceKeyPrefix+testDeviceID)
	require.NoError(t, err)
	assert.False(t, found, "no nonce must be stored for revoked device")
}

// ---- Complete endpoint tests ------------------------------------------------

// TestHandleRefreshComplete_RevokedBeforePoP asserts the ADR-010 §3
// revocation-before-PoP invariant using only observable behaviour: the request
// carries a signature that cannot verify against the device's identity key, so a
// handler that ran PoP verification first would answer 401 "invalid_pop". The
// observed 403 with audit reason "revoked" therefore proves the revocation gate
// short-circuits before the verifier is consulted.
func TestHandleRefreshComplete_RevokedBeforePoP(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-rev",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusRevoked,
		IdentityKeyPub: []byte(pub),
	})

	// Manually plant a nonce to rule out the "no nonce" 401 path.
	f.plantNonce(t, testDeviceID)

	rec := postComplete(f.server, testDeviceID, RefreshCompleteRequest{
		TenantID:  testTenantID,
		Nonce:     base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		IssuedAt:  time.Now().UnixNano(),
		Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), // cannot verify
	})

	assert.Equal(t, http.StatusForbidden, rec.Code)

	entry := f.findAuditAction(t, "refresh_rejected")
	require.NotNil(t, entry, "refresh_rejected audit event expected")
	assert.Equal(t, "revoked", entry.Details["reason"],
		"revocation must be the rejection reason — PoP must never be evaluated for a revoked device")
	assert.Equal(t, "denied", entry.Details["decision"])
}

func TestHandleRefreshComplete_NonceReplay(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-active",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)

	// First attempt: nonce consumed, status 202 (require_approval default).
	rec1 := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusAccepted, rec1.Code, "first complete must succeed: %s", rec1.Body.String())

	// Second attempt with same nonce: nonce was consumed, must get 401.
	rec2 := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusUnauthorized, rec2.Code, "nonce replay must be rejected")
}

// TestHandleRefreshComplete_CrossNodeNonceHandoff is the [REQUIRED TEST] for
// Issue #3755 (ADR-031 amendment to ADR-011): a nonce issued via one NonceStore
// instance must be consumable via a second, independent instance backed by the
// same durable store — simulating the challenge and completion landing on two
// different controller nodes under any-node service (ADR-031 Decision 1).
// Double-consumption must then fail from either node.
func TestHandleRefreshComplete_CrossNodeNonceHandoff(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-active",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	nodeA, nodeB := newTestNonceStorePair(t)

	// Challenge lands on node A.
	f.server.SetNonceStore(nodeA)
	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)

	// Completion lands on node B — a different controller node sharing the
	// same durable store. It must be able to read and consume the nonce that
	// node A wrote.
	f.server.SetNonceStore(nodeB)
	rec1 := postComplete(f.server, testDeviceID, req)
	require.Equal(t, http.StatusAccepted, rec1.Code,
		"nonce issued via node A must be consumable via node B: %s", rec1.Body.String())

	// Double-consumption must fail on node B (already consumed).
	rec2 := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusUnauthorized, rec2.Code, "nonce already consumed must not be usable again on node B")

	// Double-consumption must also fail on node A (same durable store, no
	// leftover entry to find regardless of which node looks).
	f.server.SetNonceStore(nodeA)
	rec3 := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusUnauthorized, rec3.Code, "nonce already consumed must not be usable again on node A")
}

func TestHandleRefreshComplete_ExpiredNonce(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-active",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)
	// Override IssuedAt to simulate a 61-second-old nonce.
	req.IssuedAt = time.Now().Add(-61 * time.Second).UnixNano()

	rec := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "expired")
}

func TestHandleRefreshComplete_InvalidPoP(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	_, wrongPriv := newTestEd25519KeyPair(t) // different key pair
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-active",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	// Sign with a DIFFERENT private key — PoP must fail.
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, wrongPriv, nil)

	rec := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleRefreshComplete_Lifecycle_Archived asserts that an archived steward is
// always queued for approval and that the tenant policy is not consulted for it.
// The tenant policy is deliberately set to auto_accept and a real cert manager is
// wired, so a handler that consulted policy for archived stewards would issue a
// certificate and answer 200. The observed 202 proves the archived branch
// short-circuits ahead of the policy gate.
func TestHandleRefreshComplete_Lifecycle_Archived(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-archived",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusArchived,
		IdentityKeyPub: []byte(pub),
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "auto_accept"})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)

	rec := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusAccepted, rec.Code, "archived steward must be queued: %s", rec.Body.String())

	// Verify pending entry was created.
	assert.Equal(t, 1, f.pendingCount(t), "one pending refresh entry must be created")

	// Verify response body.
	var resp RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "queued", resp.Status)
	assert.NotEmpty(t, resp.PendingID)
	assert.Empty(t, resp.ClientCert, "no certificate may be issued for an archived steward")

	// The queue reason records the archived branch, not a policy outcome.
	entry := f.findAuditAction(t, "refresh_queued")
	require.NotNil(t, entry, "refresh_queued audit event expected")
	assert.Equal(t, "archived", entry.Details["reason"],
		"policy must not be consulted for archived stewards")
}

// TestHandleRefreshComplete_ReqTenantIDIsNotASecurityControl replaces the old
// TestHandleRefreshComplete_CrossTenantReturns403: req.TenantID is an
// unauthenticated, caller-asserted field on a pre-authentication endpoint
// (Issue #4350), so it must never gate the outcome — omitting it, or setting it
// to any value at all, must not change what the handshake does. The only thing
// that determines the outcome is proof-of-possession against the resolved
// record's IdentityKeyPub.
func TestHandleRefreshComplete_ReqTenantIDIsNotASecurityControl(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)

	for _, reqTenantID := range []string{"", "test-tenant", "some-other-tenant", "tenant-b"} {
		t.Run("tenant_id="+reqTenantID, func(t *testing.T) {
			f := newRefreshFixture(t, nil)
			f.addSteward(t, &business.StewardRecord{
				ID:             "steward-a",
				DeviceID:       testDeviceID,
				TenantID:       "tenant-a",
				Status:         business.StewardStatusArchived,
				IdentityKeyPub: []byte(pub),
			})

			challenge := issueChallenge(t, f.server, testDeviceID, reqTenantID)
			req := buildValidCompleteRequest(t, testDeviceID, reqTenantID, challenge, priv, nil)
			rec := postComplete(f.server, testDeviceID, req)

			require.Equal(t, http.StatusAccepted, rec.Code,
				"a valid PoP signature must succeed regardless of req.TenantID: %s", rec.Body.String())
		})
	}
}

// TestHandleRefreshComplete_DeviceIDCollisionAcrossTenants covers the
// [REQUIRED TEST] from Issue #4350: two stewards in different tenants share
// one device_id (allowed by design — only same-tenant device_id is unique).
// The pre-authentication refresh handshake uses the unscoped, deterministic
// GetStewardByDeviceID lookup, which always resolves the collision to
// "steward-a" (the lexicographically smallest ID). Every outcome below must be
// attributed to tenant-a — never tenant-b — regardless of what req.TenantID
// asserts, proving the collision cannot be used to act on the other tenant's
// record and that req.TenantID has no effect on which record is acted upon.
func TestHandleRefreshComplete_DeviceIDCollisionAcrossTenants(t *testing.T) {
	pubA, privA := newTestEd25519KeyPair(t)
	pubB, _ := newTestEd25519KeyPair(t)

	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-a",
		DeviceID:       testDeviceID,
		TenantID:       "tenant-a",
		Status:         business.StewardStatusArchived,
		IdentityKeyPub: []byte(pubA),
	})
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-b",
		DeviceID:       testDeviceID,
		TenantID:       "tenant-b",
		Status:         business.StewardStatusArchived,
		IdentityKeyPub: []byte(pubB),
	})

	for _, reqTenantID := range []string{"", "tenant-a", "tenant-b"} {
		t.Run("req_tenant_id="+reqTenantID, func(t *testing.T) {
			challenge := issueChallenge(t, f.server, testDeviceID, reqTenantID)
			req := buildValidCompleteRequest(t, testDeviceID, reqTenantID, challenge, privA, nil)
			rec := postComplete(f.server, testDeviceID, req)
			require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
		})
	}

	entries, err := f.pending.ListPendingRefresh(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, entries, 3)
	for _, e := range entries {
		assert.Equal(t, "tenant-a", e.TenantID,
			"every queued entry must belong to the deterministically-resolved, PoP-confirmed tenant-a record")
		assert.Equal(t, testDeviceID, e.DeviceID)
	}
}

// TestHandleRefreshComplete_DeviceIDCollision_WrongOwnerPoPFails is the other
// half of the same [REQUIRED TEST]: the device that actually belongs to
// tenant-b signs with its own private key. The collision still resolves the
// lookup to tenant-a's record, so tenant-b's real signature cannot verify
// against tenant-a's public key — the handshake fails outright rather than
// silently acting on tenant-a's record on tenant-b's behalf.
func TestHandleRefreshComplete_DeviceIDCollision_WrongOwnerPoPFails(t *testing.T) {
	pubA, _ := newTestEd25519KeyPair(t)
	_, privB := newTestEd25519KeyPair(t)

	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-a",
		DeviceID:       testDeviceID,
		TenantID:       "tenant-a",
		Status:         business.StewardStatusArchived,
		IdentityKeyPub: []byte(pubA),
	})
	f.addSteward(t, &business.StewardRecord{
		ID:       "steward-b",
		DeviceID: testDeviceID,
		TenantID: "tenant-b",
		Status:   business.StewardStatusArchived,
	})

	challenge := issueChallenge(t, f.server, testDeviceID, "")
	req := buildValidCompleteRequest(t, testDeviceID, "", challenge, privB, nil)
	rec := postComplete(f.server, testDeviceID, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"tenant-b's real device must not be able to complete a refresh via the collision")

	entries, err := f.pending.ListPendingRefresh(context.Background(), "")
	require.NoError(t, err)
	assert.Empty(t, entries, "a failed PoP verification must not queue or act on any record")
}

// TestHandleRefreshChallenge_RevokedSiblingDeviceIDCollision covers the
// [REQUIRED TEST]: a revoked record is still rejected at the refresh gate when
// a non-revoked sibling exists with the same device_id in a different tenant.
// Deterministic resolution picks "steward-a" (revoked) over "steward-b"
// (active), so the challenge must be denied before any nonce is issued —
// revocation-before-PoP still holds even under a device_id collision.
func TestHandleRefreshChallenge_RevokedSiblingDeviceIDCollision(t *testing.T) {
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:       "steward-a",
		DeviceID: testDeviceID,
		TenantID: "tenant-a",
		Status:   business.StewardStatusRevoked,
	})
	f.addSteward(t, &business.StewardRecord{
		ID:       "steward-b",
		DeviceID: testDeviceID,
		TenantID: "tenant-b",
		Status:   business.StewardStatusActive,
	})

	body, err := json.Marshal(RefreshChallengeRequest{})
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/"+testDeviceID+"/refresh/challenge", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": testDeviceID})
	rec := httptest.NewRecorder()
	f.server.handleRefreshChallenge(rec, r)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"deterministic ordering must resolve the collision to the revoked record and deny before any nonce is issued")

	entry := f.findAuditAction(t, "refresh_challenge_rejected")
	require.NotNil(t, entry)
	assert.Equal(t, "revoked", entry.Details["reason"])
}

func TestHandleRefreshComplete_AuditEmittedOnAllOutcomes(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)

	outcomes := []struct {
		name     string
		setup    func(t *testing.T, f *refreshFixture) RefreshCompleteRequest
		wantCode int
		wantAct  string
	}{
		{
			name: "revoked device",
			setup: func(t *testing.T, f *refreshFixture) RefreshCompleteRequest {
				f.addSteward(t, &business.StewardRecord{
					ID:             "s-rev",
					DeviceID:       testDeviceID,
					TenantID:       testTenantID,
					Status:         business.StewardStatusRevoked,
					IdentityKeyPub: []byte(pub),
				})
				return RefreshCompleteRequest{
					TenantID:  testTenantID,
					Nonce:     base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
					IssuedAt:  time.Now().UnixNano(),
					Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
				}
			},
			wantCode: http.StatusForbidden,
			wantAct:  "refresh_rejected",
		},
		{
			name: "valid PoP — queued",
			setup: func(t *testing.T, f *refreshFixture) RefreshCompleteRequest {
				f.addSteward(t, &business.StewardRecord{
					ID:             "s-active",
					DeviceID:       testDeviceID,
					TenantID:       testTenantID,
					Status:         business.StewardStatusActive,
					IdentityKeyPub: []byte(pub),
				})
				ch := issueChallenge(t, f.server, testDeviceID, testTenantID)
				return buildValidCompleteRequest(t, testDeviceID, testTenantID, ch, priv, nil)
			},
			wantCode: http.StatusAccepted,
			wantAct:  "refresh_queued",
		},
	}

	for _, tc := range outcomes {
		t.Run(tc.name, func(t *testing.T) {
			f := newRefreshFixture(t, nil)

			req := tc.setup(t, f)
			rec := postComplete(f.server, testDeviceID, req)
			assert.Equal(t, tc.wantCode, rec.Code)

			entry := f.findAuditAction(t, tc.wantAct)
			require.NotNil(t, entry, "expected audit action %q", tc.wantAct)
			assert.NotEmpty(t, entry.Details["device_id"], "device_id in audit")
			assert.NotEmpty(t, entry.Details["tenant_id"], "tenant_id in audit")
		})
	}
}

// TestProvenance_CannotUngateRevoked asserts that perfect provenance cannot
// override revocation. The signature supplied cannot verify, so a handler that
// evaluated provenance or PoP before revocation would answer 401; the observed
// 403 with audit reason "revoked" proves revocation wins outright.
func TestProvenance_CannotUngateRevoked(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "s-rev",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusRevoked,
		IdentityKeyPub: []byte(pub),
		// Perfect provenance — revocation must still win.
		LastProvenanceJSON: `{"hostname":"host1","mac_address":"aa:bb"}`,
	})

	// Plant a nonce so we reach the revocation gate.
	f.plantNonce(t, testDeviceID)

	rec := postComplete(f.server, testDeviceID, RefreshCompleteRequest{
		TenantID:   testTenantID,
		Nonce:      base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		IssuedAt:   time.Now().UnixNano(),
		Signature:  base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
		Provenance: map[string]string{"hostname": "host1", "mac_address": "aa:bb"},
	})

	assert.Equal(t, http.StatusForbidden, rec.Code)

	entry := f.findAuditAction(t, "refresh_rejected")
	require.NotNil(t, entry, "refresh_rejected audit event expected")
	assert.Equal(t, "revoked", entry.Details["reason"],
		"provenance must not be able to ungate a revoked device")
}

// ---- Admin handler tests ----------------------------------------------------

func TestHandleRefreshApprove_Unauthenticated(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/refresh/some-pending-id/approve", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestHandleRefreshApprove_ApprovesEntry(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-approve",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	pendingID := "refresh-approve-test"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID,
		CSRPEM:    testValidCSRPEM,
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	// POST /api/v1/stewards/refresh/{id}/approve is Tier-3 (mTLS-only).
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/approve", nil)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "approve must succeed: %s", rec.Body.String())

	var resp AdminRefreshApproveResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "approved", resp.Status)
	assert.Equal(t, pendingID, resp.PendingID)
	assert.NotEmpty(t, resp.ClientCert, "client cert must be in response")
	assert.NotEmpty(t, resp.CACert, "CA cert must be in response")

	var rawApproveResp map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rawApproveResp))
	assert.NotContains(t, rawApproveResp, "client_key",
		"AdminRefreshApproveResponse must never carry client_key (Issue #3781)")

	// Verify the store was updated.
	updated, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusApproved, updated.Status)
	assert.NotEmpty(t, updated.ClaimBundle, "claim bundle must be stored")

	// Verify audit event was emitted.
	entry := f.findAuditAction(t, "refresh_admin_approved")
	require.NotNil(t, entry, "refresh_admin_approved audit event expected")
	assert.NotEmpty(t, entry.Details["device_id"], "device_id in audit")
	assert.NotEmpty(t, entry.Details["tenant_id"], "tenant_id in audit")
	assert.Equal(t, "approved", entry.Details["decision"])
	// The audit entry names the approving operator, not the device.
	assert.Equal(t, req.TLS.PeerCertificates[0].Subject.CommonName, entry.UserID,
		"refresh_admin_approved must record the authenticated principal")
	assert.NotEqual(t, testDeviceID, entry.UserID)
	assert.Equal(t, testDeviceID, entry.Details["device_id"])
}

// TestHandleRefreshApprove_RevokedDeviceRejected verifies the security gate added
// for Issue #2098: a steward can be revoked AFTER its refresh is queued as pending.
// The challenge/complete paths reject revoked devices, but the admin approve path
// previously did not. Approving a now-revoked device must NOT issue a cert, must NOT
// promote the device back to "registered" (silently un-revoking it via the status
// persistence added in this story), and must leave the pending entry untouched.
func TestHandleRefreshApprove_RevokedDeviceRejected(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-revoked-pending",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusRevoked, // revoked while a refresh sat pending
		IdentityKeyPub: []byte(pub),
	})

	pendingID := "refresh-revoked-test"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID,
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	// POST /api/v1/stewards/refresh/{id}/approve is Tier-3 (mTLS-only).
	// Use admin cert so the handler's own revocation check is exercised.
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/approve", nil)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	// Must be rejected — no certificate may be issued to a revoked device.
	require.Equal(t, http.StatusForbidden, rec.Code, "approving a revoked device must be forbidden: %s", rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "BEGIN", "no certificate material may be returned for a revoked device")

	// The steward must remain revoked — the status promotion must NOT un-revoke it.
	recRev, err := f.stewards.GetStewardByDeviceID(context.Background(), testDeviceID)
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusRevoked, recRev.Status,
		"revoked steward must NOT be promoted to registered on approve")

	// The pending entry must remain pending with no claim bundle.
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusPending, entry.Status,
		"pending entry must not be approved for a revoked device")
	assert.Empty(t, entry.ClaimBundle, "no claim bundle may be stored for a revoked device")

	// A security audit event must record the denial with decision+reason.
	auditEntry := f.findAuditAction(t, "refresh_admin_approve_rejected")
	require.NotNil(t, auditEntry, "refresh_admin_approve_rejected security audit event expected")
	assert.Equal(t, "denied", auditEntry.Details["decision"])
	assert.Equal(t, "revoked", auditEntry.Details["reason"])
}

func TestHandleRefreshReject_RejectsEntry(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-reject",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	pendingID := "refresh-reject-test"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID,
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	apiKey := newStrongBearerHeader(t, f.server, []string{"refresh:reject"}, "test-tenant")

	body, _ := json.Marshal(AdminRefreshRejectRequest{Reason: "unauthorized device"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/reject", bytes.NewReader(body))
	req.Header.Set("Authorization", apiKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code, "reject must succeed: %s", rec.Body.String())

	updated, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusRejected, updated.Status)

	entry := f.findAuditAction(t, "refresh_admin_rejected")
	require.NotNil(t, entry, "refresh_admin_rejected audit event expected")
	assert.Equal(t, "rejected", entry.Details["decision"])
	// The audit entry names the rejecting operator, not the device.
	assert.NotEmpty(t, entry.UserID)
	assert.NotEqual(t, testDeviceID, entry.UserID,
		"refresh_admin_rejected must record the authenticated principal")
	assert.Equal(t, testDeviceID, entry.Details["device_id"])
}

func TestHandleListPendingRefreshes_ReturnsList(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: "refresh-list-1",
		DeviceID:  testDeviceID,
		TenantID:  testTenantID,
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	apiKey := NewTestKey(t, f.server, []string{"refresh:list-pending"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/refresh/pending", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var entries []APIPendingRefreshEntry
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &entries))
	assert.Len(t, entries, 1)
	assert.Equal(t, "refresh-list-1", entries[0].PendingID)
}

func TestHandleGetRefreshPolicy_ReturnsDefault(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	apiKey := NewTestKey(t, f.server, []string{"refresh:get-policy"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/"+testTenantID+"/refresh-policy", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "get-policy must succeed: %s", rec.Body.String())
	var policy AdminRefreshPolicyResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &policy))
	assert.Equal(t, testTenantID, policy.TenantID)
	assert.Equal(t, "require_approval", policy.Mode)
}

func TestHandleSetRefreshPolicy_SetsMode(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))

	// PUT /api/v1/tenants/{tenant}/refresh-policy is Tier-3 (mTLS-only).
	body, _ := json.Marshal(AdminRefreshPolicyRequest{Mode: "auto_accept"})
	req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/"+testTenantID+"/refresh-policy", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.server, "test-admin", req, "refresh:set-policy"))
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "set-policy must succeed: %s", rec.Body.String())

	policy, err := f.policies.GetPolicy(context.Background(), testTenantID)
	require.NoError(t, err)
	assert.Equal(t, "auto_accept", policy.Mode)
}

func TestHandleSetRefreshPolicy_InvalidMode_Returns400(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))

	// PUT /api/v1/tenants/{tenant}/refresh-policy is Tier-3 (mTLS-only).
	body, _ := json.Marshal(AdminRefreshPolicyRequest{Mode: "invalid_mode"})
	req := makeAdminRequest(t, http.MethodPut, "/api/v1/tenants/"+testTenantID+"/refresh-policy", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.server, "test-admin", req, "refresh:set-policy"))
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	assertJSONError(t, rec, http.StatusBadRequest)
}

func TestHandleRefreshApprove_NotFound(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))

	// POST /api/v1/stewards/refresh/{id}/approve is Tier-3 (mTLS-only).
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/nonexistent-id/approve", nil)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestHandleApproveRefresh_DeviceIDCollisionAcrossTenants covers the
// [REQUIRED TEST]: handleApproveRefresh with a colliding device_id resolves
// only the steward belonging to entry.TenantID, not a same-device-id steward
// in a different tenant. "steward-0-other-tenant" is named to sort BEFORE
// "steward-a" so that the deterministic-by-ID unscoped lookup (used elsewhere
// in the pre-authentication handshake) would pick the wrong tenant's record if
// this handler had not been fixed to call the tenant-scoped
// GetStewardByDeviceIDForTenant — this test fails under the pre-fix code path.
func TestHandleApproveRefresh_DeviceIDCollisionAcrossTenants(t *testing.T) {
	pubA, _ := newTestEd25519KeyPair(t)
	pubOther, _ := newTestEd25519KeyPair(t)

	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-a",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pubA),
	})
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-0-other-tenant",
		DeviceID:       testDeviceID,
		TenantID:       "other-tenant",
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pubOther),
	})

	pendingID := "refresh-approve-collision"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID, // resolved and authorized against this tenant
		CSRPEM:    testValidCSRPEM,
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	req := makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/approve", nil)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "approve must succeed: %s", rec.Body.String())

	entry := f.findAuditAction(t, "refresh_admin_approved")
	require.NotNil(t, entry, "refresh_admin_approved audit event expected")
	assert.Equal(t, testTenantID, entry.TenantID,
		"the approved record must belong to entry.TenantID, never the colliding other-tenant record")

	updated, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusApproved, updated.Status)
}

func TestHandleRefreshReject_Unauthenticated(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/refresh/some-id/reject", nil)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// ---- Cross-tenant isolation tests for admin handlers -------------------------

func TestHandleApproveRefresh_CrossTenantReturns404(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	pendingID := "refresh-cross-approve"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID, // belongs to "test-tenant"
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	// API key from a different tenant — Tier-3 enforcement blocks at the gate (403 MTLS_REQUIRED)
	// before the handler's own cross-tenant check can fire.
	apiKey := NewEphemeralTestKey(t, f.server, []string{"refresh:approve"}, "other-tenant", 5*time.Minute)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/approve", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	// Tier-3: API keys are rejected with 403 MTLS_REQUIRED regardless of tenant.
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Entry must remain pending — nothing was mutated.
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusPending, entry.Status)
}

func TestHandleRejectRefresh_CrossTenantReturns404(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	pendingID := "refresh-cross-reject"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID, // belongs to "test-tenant"
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	// API key scoped to a different tenant.
	apiKey := newStrongBearerHeader(t, f.server, []string{"refresh:reject"}, "other-tenant")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/reject", nil)
	req.Header.Set("Authorization", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)

	// Entry must remain pending — nothing was mutated.
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusPending, entry.Status)
}

func TestHandleListPendingRefreshes_ScopedCallerSeesOnlyOwnTenant(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: "refresh-own-tenant",
		DeviceID:  testDeviceID,
		TenantID:  testTenantID, // caller's own tenant
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: "refresh-other-tenant",
		DeviceID:  "bbbbbbbbbbbbbbbb",
		TenantID:  "other-tenant", // another tenant's entry
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	// Key scoped to testTenantID — must only see its own entries regardless of query param.
	apiKey := NewTestKey(t, f.server, []string{"refresh:list-pending"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/refresh/pending", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var entries []APIPendingRefreshEntry
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &entries))
	require.Len(t, entries, 1, "scoped caller must only see own-tenant entries")
	assert.Equal(t, testTenantID, entries[0].TenantID)
	assert.Equal(t, "refresh-own-tenant", entries[0].PendingID)
}

// TestHandleListPendingRefreshes_ScopedCallerSeesDescendantNotSibling is the
// [REQUIRED TEST] for Issue #4656: with real tenants msp-a, client-1 (child of
// msp-a), msp-b and msp-ab, a caller scoped to msp-a sees client-1's entries and
// none of msp-b's or the shared-prefix sibling msp-ab's.
func TestHandleListPendingRefreshes_ScopedCallerSeesDescendantNotSibling(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	seedScopeTenants(t, f.server)
	for id, tenantID := range map[string]string{
		"refresh-msp-a":    "msp-a",
		"refresh-client-1": "client-1",
		"refresh-msp-b":    "msp-b",
		"refresh-msp-ab":   "msp-ab",
	} {
		f.addPending(t, &business.PendingRefreshEntry{
			PendingID: id,
			DeviceID:  id,
			TenantID:  tenantID,
			Status:    business.PendingRefreshStatusPending,
			CreatedAt: time.Now().UTC(),
			ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
		})
	}

	apiKey := NewEphemeralTestKey(t, f.server, []string{"refresh:list-pending"}, "msp-a", 5*time.Minute)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/refresh/pending", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var entries []APIPendingRefreshEntry
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &entries))
	got := map[string]bool{}
	for _, e := range entries {
		got[e.PendingID] = true
	}
	assert.Equal(t, map[string]bool{"refresh-msp-a": true, "refresh-client-1": true}, got)
}

// TestHandleGetRefreshPolicy_ScopedCallerReadsDescendant verifies a caller scoped
// to msp-a reads a descendant's policy and is denied a sibling's.
func TestHandleGetRefreshPolicy_ScopedCallerReadsDescendant(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	seedScopeTenants(t, f.server)
	apiKey := NewEphemeralTestKey(t, f.server, []string{"refresh:get-policy"}, "msp-a", 5*time.Minute)

	get := func(tenantID string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/"+tenantID+"/refresh-policy", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		f.server.router.ServeHTTP(rec, req)
		return rec.Code
	}
	assert.Equal(t, http.StatusOK, get("client-1"))
	assert.Equal(t, http.StatusNotFound, get("msp-b"))
	assert.Equal(t, http.StatusNotFound, get("msp-ab"))
}

func TestHandleGetRefreshPolicy_CrossTenantReturns404(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	// Key scoped to "other-tenant" — must not read policy for testTenantID.
	apiKey := NewEphemeralTestKey(t, f.server, []string{"refresh:get-policy"}, "other-tenant", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/"+testTenantID+"/refresh-policy", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestHandleSetRefreshPolicy_CrossTenantReturns404(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	// API key scoped to "other-tenant" — Tier-3 enforcement blocks at the gate (403 MTLS_REQUIRED)
	// before the handler's own cross-tenant check can fire.
	apiKey := NewEphemeralTestKey(t, f.server, []string{"refresh:set-policy"}, "other-tenant", 5*time.Minute)

	body, _ := json.Marshal(AdminRefreshPolicyRequest{Mode: "reject"})
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/"+testTenantID+"/refresh-policy", bytes.NewReader(body))
	req.Header.Set("X-API-Key", apiKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	// Tier-3: API keys are rejected with 403 MTLS_REQUIRED regardless of tenant.
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Policy for testTenantID must remain at default — nothing mutated.
	policy, err := f.policies.GetPolicy(context.Background(), testTenantID)
	require.NoError(t, err)
	assert.Equal(t, "require_approval", policy.Mode)
}

// TestHandleRefreshComplete_MissingCSRPEM_400 verifies that a refresh-complete
// request with csr_pem unset is rejected before any certificate is signed
// (Issue #3781 AC, mirrors #3780's registration-side test).
func TestHandleRefreshComplete_MissingCSRPEM_400(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:             "s-active",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)
	req.CSRPEM = "" // intentionally omitted

	rec := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "csr_pem")
	assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE", "no certificate may be signed when csr_pem is missing")
}

// TestHandleRefreshComplete_CSRContainsPrivateKeyMaterial_400 verifies that a csr_pem
// body smuggling private key material alongside the CERTIFICATE REQUEST block is
// rejected (via containsPrivateKeyMaterial) before any certificate is signed
// (Issue #3781 AC).
func TestHandleRefreshComplete_CSRContainsPrivateKeyMaterial_400(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:             "s-active",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})

	smugglePriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(smugglePriv)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)
	req.CSRPEM = testValidCSRPEM + string(keyPEM)

	rec := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "private key material")
	assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE", "no certificate may be signed when the CSR carries embedded private key material")
}

func TestRefresh_NoPolicyDefault(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "s-active",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})
	// No policy row is written for this tenant — the store returns the
	// require_approval default defined by ADR-010 §4.

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)

	rec := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusAccepted, rec.Code, "default policy must queue: %s", rec.Body.String())
	assert.Equal(t, 1, f.pendingCount(t), "one pending entry must be created")
}

// TestRefresh_AutoAccept_NoProvenanceBaseline verifies that auto_accept policy issues a
// cert immediately when the steward has no stored provenance (LastProvenanceJSON == "").
// Initial registration never stores provenance, so the first refresh must not be demoted
// to require_approval by a score-of-zero comparison against an absent baseline.
func TestRefresh_AutoAccept_NoProvenanceBaseline(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:                 "s-active",
		DeviceID:           testDeviceID,
		TenantID:           testTenantID,
		Status:             business.StewardStatusActive,
		IdentityKeyPub:     []byte(pub),
		LastProvenanceJSON: "", // no baseline — first refresh after registration
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "auto_accept"})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)

	rec := postComplete(f.server, testDeviceID, req)
	assert.Equal(t, http.StatusOK, rec.Code, "auto_accept with no provenance baseline must issue cert immediately: %s", rec.Body.String())
	assert.Equal(t, 0, f.pendingCount(t), "no pending entry must be created for auto_accept with no baseline")

	var resp RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "approved", resp.Status)
	assert.NotEmpty(t, resp.ClientCert)
	assert.NotEmpty(t, resp.CACert)
	assert.Empty(t, resp.IssuerChain, "issuer_chain must be empty for a root-only CA (self-hosted default)")

	var rawResp map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rawResp))
	assert.NotContains(t, rawResp, "client_key", "refresh complete response must never carry client_key (Issue #3781)")
}

// TestRefresh_AutoAccept_IntermediateCA_IncludesIssuerChain verifies issuer_chain
// is present and non-empty on the refresh-complete response (buildRefreshClaimResponse)
// when the controller's cert manager is backed by an intermediate CA (Issue #3778).
// [REQUIRED TEST]
func TestRefresh_AutoAccept_IntermediateCA_IncludesIssuerChain(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestIntermediateCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID:                 "s-active",
		DeviceID:           testDeviceID,
		TenantID:           testTenantID,
		Status:             business.StewardStatusActive,
		IdentityKeyPub:     []byte(pub),
		LastProvenanceJSON: "", // no baseline — first refresh after registration
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "auto_accept"})

	challenge := issueChallenge(t, f.server, testDeviceID, testTenantID)
	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, nil)

	rec := postComplete(f.server, testDeviceID, req)
	require.Equal(t, http.StatusOK, rec.Code, "auto_accept with no provenance baseline must issue cert immediately: %s", rec.Body.String())

	var resp RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "approved", resp.Status)
	assert.NotEmpty(t, resp.ClientCert)
	assert.NotEmpty(t, resp.IssuerChain, "issuer_chain must be present and non-empty when the cert manager is backed by an intermediate CA")
}

// TestRefresh_EndToEnd_CompleteToMTLSHandshake drives the full CSR-based
// registration-refresh flow with no mocks: a real pkg/cert-backed controller (via
// the real HTTP router) is refreshed against by a real
// features/steward/registration.HTTPClient, through challenge -> proof-of-possession
// -> CSR submission -> immediate cert issuance, and the resulting controller-signed
// certificate is paired with the steward's own freshly generated local key to
// complete a genuine mTLS handshake against a throwaway listener. It also proves the
// renewed key is provably different from the pre-refresh key — the old key must not
// silently persist as a usable credential for the new certificate (Issue #3781 AC).
func TestRefresh_EndToEnd_CompleteToMTLSHandshake(t *testing.T) {
	certMgr := newTestCertManager(t)
	f := newRefreshFixture(t, certMgr)
	pub, priv := newTestEd25519KeyPair(t)
	f.addSteward(t, &business.StewardRecord{
		ID:             "s-e2e-refresh",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusActive,
		IdentityKeyPub: []byte(pub),
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "auto_accept"})

	ts := httptest.NewServer(f.server.router)
	defer ts.Close()

	stewardClient, err := stwreg.NewHTTPClient(&stwreg.HTTPConfig{
		ControllerURL: ts.URL,
		Logger:        logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	// Step 1: Challenge. The real steward client requests a nonce.
	challenge, err := stewardClient.RefreshChallenge(context.Background(), testDeviceID)
	require.NoError(t, err)

	// Step 2: Compute the proof-of-possession signature exactly as ADR-011 §4
	// specifies, over the steward's device-identity Ed25519 key (unrelated to the
	// mTLS keypair generated below).
	nonceBytes, err := base64.RawURLEncoding.DecodeString(challenge.Nonce)
	require.NoError(t, err)
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], challenge.ServerTS)
	h := sha256.New()
	h.Write(nonceBytes)
	h.Write([]byte(testDeviceID))
	h.Write(tsBytes[:])
	pop := ed25519.Sign(priv, h.Sum(nil))

	// Step 3: Generate a fresh mTLS keypair for the renewed credential and submit
	// only its public half as a CSR (Issue #3781) — the controller never generates
	// or sees this private key.
	renewedKey, err := stwreg.GenerateStewardKeypair()
	require.NoError(t, err)
	csrPEM, err := stwreg.BuildRegistrationCSR(renewedKey, testDeviceID)
	require.NoError(t, err)

	// A "pre-refresh" key, standing in for whatever mTLS key the steward held
	// before this refresh — generated independently, never submitted anywhere.
	oldKey, err := stwreg.GenerateStewardKeypair()
	require.NoError(t, err)
	oldKeyPEM, err := stwreg.EncodeECDSAPrivateKeyPEM(oldKey)
	require.NoError(t, err)

	completeResp, err := stewardClient.RefreshComplete(context.Background(), testDeviceID, testTenantID,
		challenge.Nonce, int64(challenge.ServerTS), pop, csrPEM, nil)
	require.NoError(t, err)
	require.NotNil(t, completeResp)
	require.NotEmpty(t, completeResp.ClientCert)

	renewedKeyPEM, err := stwreg.EncodeECDSAPrivateKeyPEM(renewedKey)
	require.NoError(t, err)
	require.NotEqual(t, oldKeyPEM, renewedKeyPEM, "the renewed key must differ from the pre-refresh key")

	// The pre-refresh key must NOT pair with the renewed certificate — it must not
	// silently persist as a usable credential for the new cert.
	_, err = tls.X509KeyPair([]byte(completeResp.ClientCert), []byte(oldKeyPEM))
	assert.Error(t, err, "the pre-refresh key must not form a usable pair with the renewed certificate")

	// Step 4: Combine the steward-held renewed key with the controller-issued
	// certificate exactly as the steward's own transport layer does, and complete a
	// real mTLS handshake against a throwaway listener that requires and verifies
	// the client certificate against the same CA.
	stewardTLSCert, err := tls.X509KeyPair([]byte(completeResp.ClientCert), []byte(renewedKeyPEM))
	require.NoError(t, err, "controller-issued certificate and the renewed steward-held key must form a usable TLS pair")

	caCertPool := x509.NewCertPool()
	require.True(t, caCertPool.AppendCertsFromPEM([]byte(completeResp.CACert)))

	listenerCert, err := certMgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName:   "mtls-listener-refresh.test",
		DNSNames:     []string{"mtls-listener-refresh.test"},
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
		ServerName:   "mtls-listener-refresh.test",
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err, "the renewed steward-held key and controller-issued certificate must complete a real mTLS handshake")
	defer func() { _ = clientConn.Close() }()

	require.NoError(t, <-accepted, "the listener must accept and verify the steward's renewed client certificate against the delivered CA")
}

// ---- Root-scoped ADR-025 Decision 1 guard tests for handleApproveRefresh (Issue #3303) ---

// approveRefreshRequest builds a handler-level POST request for the approve endpoint
// with mux vars set and the given principal injected into context.
func approveRefreshRequest(pendingID string, principal *Principal) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/approve", nil)
	req = mux.SetURLVars(req, map[string]string{"pending_id": pendingID})
	ctx := context.WithValue(withCallerTenant(req.Context(), principal.TenantID), principalContextKey, principal)
	return req.WithContext(ctx)
}

// TestHandleApproveRefresh_RootScoped_NoCrossing_Returns404 is the REQUIRED TEST
// (Issue #3303, AC "asserts the guard denies a foreign-tenant/foreign-subtree request"):
// a root-scoped principal without an active crossing for the pending refresh's tenant
// receives 404 "pending refresh not found" — the same existence-oracle response as the
// tenant-scoped denial path — so the endpoint does not disclose pending-refresh
// existence across tenant boundaries.
func TestHandleApproveRefresh_RootScoped_NoCrossing_Returns404(t *testing.T) {
	f := newRefreshFixture(t, nil)
	pendingID := "refresh-root-no-crossing"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID, // "test-tenant" — not under "root" in this hierarchy-less store
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	// root-scoped principal: TenantID == "", RootScoped == true.
	principal := rootScopedPrincipal("root-op-no-crossing")
	req := approveRefreshRequest(pendingID, principal)
	rec := httptest.NewRecorder()
	f.server.handleApproveRefresh(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code,
		"root-scoped caller without a crossing must receive 404, not disclose the pending refresh")
	assert.Contains(t, rec.Body.String(), "pending refresh not found")

	// Entry must remain pending — nothing was mutated.
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusPending, entry.Status)
}

// TestHandleApproveRefresh_RootScoped_RootTenantItself_ProceedsGuard is the REQUIRED
// TEST counterpart (Issue #3303, AC "allows an in-scope one"): a root-scoped principal
// targeting a pending refresh in the root tenant itself (always allowed, no crossing
// required) passes the guard. The request proceeds past the guard and reaches the steward
// lookup, which returns 404 "steward not found" because the steward is not registered —
// confirming the guard did not block it.
func TestHandleApproveRefresh_RootScoped_RootTenantItself_ProceedsGuard(t *testing.T) {
	f := newRefreshFixture(t, nil)
	pendingID := "refresh-root-tenant-itself"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  "root", // root tenant itself — always allowed for root-scoped principals
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	principal := rootScopedPrincipal("root-op-root-tenant")
	req := approveRefreshRequest(pendingID, principal)
	rec := httptest.NewRecorder()
	f.server.handleApproveRefresh(rec, req)

	// The guard passed — the handler reached the steward lookup, which returns 404
	// "steward not found" (not 404 "pending refresh not found"), proving the guard allowed it.
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.NotContains(t, rec.Body.String(), "pending refresh not found",
		"response must not be the guard's 404 — handler must have proceeded past the guard")
	assert.Contains(t, rec.Body.String(), "steward not found",
		"handler must have reached the steward lookup after the guard passed")
}

// postClaim proves possession with a fresh challenge and POSTs to handleRefreshClaim.
func postClaim(t *testing.T, server *Server, deviceID, tenantID, pendingID string, priv ed25519.PrivateKey) *httptest.ResponseRecorder {
	t.Helper()
	return postClaimWithProvenance(t, server, deviceID, tenantID, pendingID, priv, nil)
}

// postClaimWithProvenance is postClaim carrying the steward's host attributes.
func postClaimWithProvenance(t *testing.T, server *Server, deviceID, tenantID, pendingID string, priv ed25519.PrivateKey, provenance map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	challenge := issueChallenge(t, server, deviceID, tenantID)
	proof := buildValidCompleteRequest(t, deviceID, tenantID, challenge, priv, nil)
	body, _ := json.Marshal(RefreshClaimRequest{
		PendingID:  pendingID,
		Nonce:      proof.Nonce,
		IssuedAt:   proof.IssuedAt,
		Signature:  proof.Signature,
		Provenance: provenance,
	})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/"+deviceID+"/refresh/claim", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": deviceID})
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleRefreshClaim(rec, r)
	return rec
}

// TestHandleRefreshClaim_DeliversApprovedRefresh guards Issue #4532: an approved
// refresh is collected by the steward that proved possession — previously it was
// signed and stored but never delivered, so a steward under require_approval
// re-queued forever.
func TestHandleRefreshClaim_DeliversApprovedRefresh(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-claim", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "require_approval"})

	queued := postComplete(f.server, testDeviceID, buildValidCompleteRequest(t, testDeviceID, testTenantID, issueChallenge(t, f.server, testDeviceID, testTenantID), priv, nil))
	require.Equal(t, http.StatusAccepted, queued.Code, queued.Body.String())
	var q RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(queued.Body.Bytes(), &q))

	pending := postClaim(t, f.server, testDeviceID, testTenantID, q.PendingID, priv)
	require.Equal(t, http.StatusAccepted, pending.Code, "before approval the claim reports pending: %s", pending.Body.String())

	approve := httptest.NewRecorder()
	f.server.router.ServeHTTP(approve, makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+q.PendingID+"/approve", nil))
	require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())

	claimed := postClaim(t, f.server, testDeviceID, testTenantID, q.PendingID, priv)
	require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
	var bundle RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(claimed.Body.Bytes(), &bundle))
	assert.NotEmpty(t, bundle.ClientCert)
	assert.NotEmpty(t, bundle.CACert)
	assert.Equal(t, "steward-claim", bundle.StewardID, "the bundle carries the identity a steward needs to rebuild its record")
	assert.Equal(t, testTenantID, bundle.TenantID)

	again := postClaim(t, f.server, testDeviceID, testTenantID, q.PendingID, priv)
	assert.Equal(t, http.StatusNotFound, again.Code, "a claimed refresh is delivered once")
}

// TestHandleRefreshClaim_OperatorApprovedRefreshRebaselinesProvenance guards
// ADR-034 §2: the baseline moves only when an operator-approved refresh is
// collected — a still-pending claim leaves it alone, and DNA fields never enter it.
func TestHandleRefreshClaim_OperatorApprovedRefreshRebaselinesProvenance(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	const oldBaseline = `{"machine_id":"old","nic_macs":"aa:bb"}`
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-rebase", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
		LastProvenanceJSON: oldBaseline,
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "require_approval"})

	queued := postComplete(f.server, testDeviceID, buildValidCompleteRequest(t, testDeviceID, testTenantID, issueChallenge(t, f.server, testDeviceID, testTenantID), priv, nil))
	require.Equal(t, http.StatusAccepted, queued.Code, queued.Body.String())
	var q RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(queued.Body.Bytes(), &q))

	fresh := map[string]string{"machine_id": "new", "nic_macs": "cc:dd", "os_version": "volatile"}
	pending := postClaimWithProvenance(t, f.server, testDeviceID, testTenantID, q.PendingID, priv, fresh)
	require.Equal(t, http.StatusAccepted, pending.Code)
	rec, err := f.stewards.GetSteward(context.Background(), "steward-rebase")
	require.NoError(t, err)
	assert.JSONEq(t, oldBaseline, rec.LastProvenanceJSON, "an unapproved claim must not move the baseline")

	approve := httptest.NewRecorder()
	f.server.router.ServeHTTP(approve, makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+q.PendingID+"/approve", nil))
	require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())

	claimed := postClaimWithProvenance(t, f.server, testDeviceID, testTenantID, q.PendingID, priv, fresh)
	require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
	rec, err = f.stewards.GetSteward(context.Background(), "steward-rebase")
	require.NoError(t, err)
	assert.JSONEq(t, `{"machine_id":"new","nic_macs":"cc:dd"}`, rec.LastProvenanceJSON)
}

// TestHandleRefreshClaim_Refusals covers the claim endpoint's refusals: a wrong
// key, another device's pending entry, and a rejected refresh.
func TestHandleRefreshClaim_Refusals(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	_, wrongPriv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-claim-r", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: "refresh-other-device", DeviceID: "other-device", TenantID: testTenantID,
		CSRPEM: testValidCSRPEM, Status: business.PendingRefreshStatusApproved, ClaimBundle: []byte(`{"status":"approved"}`),
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: "refresh-rejected", DeviceID: testDeviceID, TenantID: testTenantID,
		CSRPEM: testValidCSRPEM, Status: business.PendingRefreshStatusRejected,
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	})

	assert.Equal(t, http.StatusUnauthorized, postClaim(t, f.server, testDeviceID, testTenantID, "refresh-rejected", wrongPriv).Code,
		"a claim without the device key's proof is refused")
	assert.Equal(t, http.StatusNotFound, postClaim(t, f.server, testDeviceID, testTenantID, "refresh-other-device", priv).Code,
		"another device's pending refresh is indistinguishable from an unknown one")
	assert.Equal(t, http.StatusForbidden, postClaim(t, f.server, testDeviceID, testTenantID, "refresh-rejected", priv).Code)
	assert.Equal(t, http.StatusNotFound, postClaim(t, f.server, testDeviceID, testTenantID, "refresh-missing", priv).Code)
}

// TestHandleApproveRefresh_AccountBoundRootScope_NoCrossing_Returns404 guards the
// inline crossing check on a {pending_id} route (the middleware boundary is skipped):
// an account-bound root-scope caller without the marker is subject to the boundary
// exactly like a marked one, so without a crossing it gets the same 404 and nothing
// is mutated.
func TestHandleApproveRefresh_AccountBoundRootScope_NoCrossing_Returns404(t *testing.T) {
	f := newRefreshFixture(t, nil)
	pendingID := "refresh-bound-root-no-crossing"
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  testTenantID,
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})

	req := approveRefreshRequest(pendingID, boundRootScopeNoMarker("root-account-refresh"))
	rec := httptest.NewRecorder()
	f.server.handleApproveRefresh(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "pending refresh not found",
		"the crossing guard, not a later lookup, must refuse the request")

	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusPending, entry.Status)
}

// TestHandleRefreshClaim_ExpiredPendingIsNotAvailable verifies an expired pending
// entry answers 404 so the steward files a new request.
func TestHandleRefreshClaim_ExpiredPendingIsNotAvailable(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-exp", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: "refresh-expired", DeviceID: testDeviceID, TenantID: testTenantID,
		CSRPEM: testValidCSRPEM, Status: business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC().Add(-8 * 24 * time.Hour), ExpiresAt: time.Now().UTC().Add(-time.Hour),
	})
	assert.Equal(t, http.StatusNotFound, postClaim(t, f.server, testDeviceID, testTenantID, "refresh-expired", priv).Code)
}

// TestHandleRefreshComplete_RequeueSupersedesOpenRequest guards the #4533 review:
// a device that files a new request supersedes its own open one, so repeated
// re-admission attempts keep one open entry per device in the approval queue.
func TestHandleRefreshComplete_RequeueSupersedesOpenRequest(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-requeue", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "require_approval"})

	for i := 0; i < 3; i++ {
		rec := postComplete(f.server, testDeviceID, buildValidCompleteRequest(t, testDeviceID, testTenantID, issueChallenge(t, f.server, testDeviceID, testTenantID), priv, nil))
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	}

	entries, err := f.pending.ListPendingRefresh(context.Background(), testTenantID)
	require.NoError(t, err)
	open := 0
	for _, e := range entries {
		if e.Status == business.PendingRefreshStatusPending {
			open++
		}
	}
	assert.Equal(t, 1, open, "only the newest request stays open")
}

// TestRefreshRoutes_RateLimitedPerSource guards the #4533 review: the public
// refresh handshake has a per-source budget like the other public routes.
func TestRefreshRoutes_RateLimitedPerSource(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))

	limited := false
	for i := 0; i < 300 && !limited; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/unknown-device/refresh/challenge", bytes.NewReader([]byte(`{}`)))
		r.RemoteAddr = "198.51.100.7:4000"
		rec := httptest.NewRecorder()
		f.server.router.ServeHTTP(rec, r)
		limited = rec.Code == http.StatusTooManyRequests
	}
	assert.True(t, limited, "one source exceeding the per-minute budget is refused with 429")
}

func TestHandleListPendingRefreshes_ResolvesHostnameTenantScoped(t *testing.T) {
	pubA, _ := newTestEd25519KeyPair(t)
	pubOther, _ := newTestEd25519KeyPair(t)

	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-a", DeviceID: testDeviceID, TenantID: testTenantID, Hostname: "host-a",
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pubA),
	})
	// Same device_id in another tenant must never leak its hostname.
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-b", DeviceID: "cccccccccccccccc", TenantID: "other-tenant", Hostname: "host-b-secret",
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pubOther),
	})
	now := time.Now().UTC()
	for _, e := range []*business.PendingRefreshEntry{
		{PendingID: "r-known", DeviceID: testDeviceID, TenantID: testTenantID},
		{PendingID: "r-unknown", DeviceID: "dddddddddddddddd", TenantID: testTenantID},
		{PendingID: "r-crosstenant", DeviceID: "cccccccccccccccc", TenantID: testTenantID},
	} {
		e.Status = business.PendingRefreshStatusPending
		e.CreatedAt = now
		e.ExpiresAt = now.Add(7 * 24 * time.Hour)
		f.addPending(t, e)
	}

	apiKey := NewTestKey(t, f.server, []string{"refresh:list-pending"})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/refresh/pending", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var entries []APIPendingRefreshEntry
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &entries))
	got := map[string]string{}
	for _, e := range entries {
		got[e.PendingID] = e.Hostname
	}
	assert.Equal(t, map[string]string{"r-known": "host-a", "r-unknown": "", "r-crosstenant": ""}, got)
	assert.NotContains(t, rec.Body.String(), "host-b-secret")
}

// TestRefresh_AutoAccept_UnchangedHostWithPaddedBaseline_Issues guards the
// handleRefreshByPolicy comparison: a baseline written before normalisation
// (padded values, an empty value, a DNA key) and padded incoming attributes
// from an unchanged host must compare equal, so auto_accept is not demoted.
func TestRefresh_AutoAccept_UnchangedHostWithPaddedBaseline_Issues(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "s-padded", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
		LastProvenanceJSON: `{"machine_id":" m-1\n","nic_macs":"aa:bb ","disk_serials":"","os_version":"6.1"}`,
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "auto_accept"})

	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, issueChallenge(t, f.server, testDeviceID, testTenantID), priv,
		map[string]string{" machine_id": "m-1 ", "nic_macs": "aa:bb", "os_version": "9.9"})
	rec := postComplete(f.server, testDeviceID, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, 0, f.pendingCount(t), "an unchanged host must not be demoted to approval")
}

// TestRefresh_AutoAccept_DivergentHost_Demoted is the counterpart: values that
// really differ still score below threshold after normalisation and demote.
func TestRefresh_AutoAccept_DivergentHost_Demoted(t *testing.T) {
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "s-diverged", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
		LastProvenanceJSON: `{"machine_id":" m-1 ","nic_macs":"aa:bb","install_date":"2026-01-01"}`,
	})
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "auto_accept"})

	req := buildValidCompleteRequest(t, testDeviceID, testTenantID, issueChallenge(t, f.server, testDeviceID, testTenantID), priv,
		map[string]string{"machine_id": "m-1", "nic_macs": "cc:dd", "install_date": "2030-01-01"})
	rec := postComplete(f.server, testDeviceID, req)

	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	assert.Equal(t, 1, f.pendingCount(t))
}

// TestHandleRefreshClaim_RebaselineNormalisesAndSkipsUnusable guards
// rebaselineProvenance: an approved claim stores the canonical form (trimmed,
// no empty or DNA fields), and a claim with nothing usable leaves the old
// baseline in place rather than overwriting it.
func TestHandleRefreshClaim_RebaselineNormalisesAndSkipsUnusable(t *testing.T) {
	cases := []struct {
		name       string
		provenance map[string]string
		want       string
	}{
		{"normalised", map[string]string{" machine_id ": " new\n", "nic_macs": "cc:dd", "empty": " ", "uptime_seconds": "9"}, `{"machine_id":"new","nic_macs":"cc:dd"}`},
		{"nothing usable", map[string]string{"os_version": "6.1", "blank": "  "}, `{"machine_id":"old","nic_macs":"aa:bb"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv := newTestEd25519KeyPair(t)
			f := newRefreshFixture(t, newTestCertManager(t))
			f.addSteward(t, &business.StewardRecord{
				ID: "steward-rebase-n", DeviceID: testDeviceID, TenantID: testTenantID,
				Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
				LastProvenanceJSON: `{"machine_id":"old","nic_macs":"aa:bb"}`,
			})
			f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "require_approval"})

			queued := postComplete(f.server, testDeviceID, buildValidCompleteRequest(t, testDeviceID, testTenantID, issueChallenge(t, f.server, testDeviceID, testTenantID), priv, nil))
			require.Equal(t, http.StatusAccepted, queued.Code, queued.Body.String())
			var q RefreshCompleteResponse
			require.NoError(t, json.Unmarshal(queued.Body.Bytes(), &q))

			approve := httptest.NewRecorder()
			f.server.router.ServeHTTP(approve, makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+q.PendingID+"/approve", nil))
			require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())

			claimed := postClaimWithProvenance(t, f.server, testDeviceID, testTenantID, q.PendingID, priv, tc.provenance)
			require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
			rec, err := f.stewards.GetSteward(context.Background(), "steward-rebase-n")
			require.NoError(t, err)
			assert.JSONEq(t, tc.want, rec.LastProvenanceJSON)
		})
	}
}

// TestHandleSetRefreshPolicy_AuditsPolicyChange verifies that changing a tenant's
// refresh policy records one audit entry naming the calling principal, the tenant,
// and both the old and new mode.
func TestHandleSetRefreshPolicy_AuditsPolicyChange(t *testing.T) {
	f := newRefreshFixture(t, nil)
	ctx := context.Background()
	const tenantID = "audit-policy-tenant"
	oldDays := 30
	require.NoError(t, f.policies.SetPolicy(ctx, &business.RefreshPolicy{
		TenantID: tenantID, Mode: "require_approval", MaxDormancyDays: &oldDays,
	}))

	body := bytes.NewBufferString(`{"mode":"auto_accept","max_dormancy_days":60}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/"+tenantID+"/refresh-policy", body)
	req = mux.SetURLVars(req, map[string]string{"tenant_path": tenantID})
	p := &Principal{ID: "admin-alice", Name: "alice", Assurance: session.AssuranceBasic, GlobalScope: true}
	rctx := context.WithValue(req.Context(), principalContextKey, p)
	rctx = context.WithValue(rctx, ctxkeys.TenantID, "")
	rctx = context.WithValue(rctx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
	req = req.WithContext(rctx)
	rec := httptest.NewRecorder()

	f.server.handleSetRefreshPolicy(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	require.NoError(t, f.audit.Flush(ctx))
	entries, err := f.audit.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"refresh_policy.changed"}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "admin-alice", entries[0].UserID)
	assert.Equal(t, tenantID, entries[0].TenantID)
	assert.Equal(t, business.AuditResultSuccess, entries[0].Result)
	assert.Equal(t, "require_approval", entries[0].Details["old_mode"])
	assert.Equal(t, "auto_accept", entries[0].Details["new_mode"])
}

// ---- Router-level validation (Issue #5267) ----------------------------------

// postRefreshViaRouter sends a JSON POST through the real router so the
// validation middleware wrapping the refresh routes is exercised.
func postRefreshViaRouter(server *Server, path string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, r)
	return rec
}

func TestRefreshRoutes_RejectInvalidDeviceID(t *testing.T) {
	deviceIDs := map[string]string{
		"overlong":         strings.Repeat("a", 129),
		"control_char_soh": "dev%01ice",
		"control_char_nul": "dev%00ice",
	}
	for _, route := range []string{"challenge", "complete", "claim"} {
		for name, id := range deviceIDs {
			t.Run(route+"/"+name, func(t *testing.T) {
				f := newRefreshFixture(t, nil)
				body := []byte(`{"tenant_id":"` + testTenantID + `"}`)
				rec := postRefreshViaRouter(f.server, "/api/v1/stewards/"+id+"/refresh/"+route, body)
				assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				require.NoError(t, f.audit.Flush(context.Background()))
				entries, err := f.audit.QueryEntries(context.Background(), &business.AuditFilter{})
				require.NoError(t, err)
				assert.Empty(t, entries)
			})
		}
	}
}

func TestRefreshChallenge_RejectsControlCharTenantID(t *testing.T) {
	f := newRefreshFixture(t, nil)
	body, err := json.Marshal(RefreshChallengeRequest{TenantID: "tenant\x01forged"})
	require.NoError(t, err)
	rec := postRefreshViaRouter(f.server, "/api/v1/stewards/"+testDeviceID+"/refresh/challenge", body)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	require.NoError(t, f.audit.Flush(context.Background()))
	entries, err := f.audit.QueryEntries(context.Background(), &business.AuditFilter{})
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestRefreshChallenge_ValidViaRouter(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-1", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	body, err := json.Marshal(RefreshChallengeRequest{TenantID: testTenantID})
	require.NoError(t, err)
	rec := postRefreshViaRouter(f.server, "/api/v1/stewards/"+testDeviceID+"/refresh/challenge", body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp RefreshChallengeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.Nonce)
}

func TestRefreshCompleteAndClaim_WellFormedNotRefusedByValidation(t *testing.T) {
	f := newRefreshFixture(t, nil)
	_, priv := newTestEd25519KeyPair(t)
	challenge := &RefreshChallengeResponse{Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), ServerTS: uint64(time.Now().UnixNano())}
	complete := buildValidCompleteRequest(t, testDeviceID, testTenantID, challenge, priv, map[string]string{"hostname": "host-1"})
	require.Contains(t, complete.CSRPEM, "\n", "csr_pem must be multi-line")
	cBody, err := json.Marshal(complete)
	require.NoError(t, err)
	claim := RefreshClaimRequest{
		PendingID: "pending-1", Nonce: complete.Nonce, IssuedAt: complete.IssuedAt,
		Signature: complete.Signature, Provenance: map[string]string{"hostname": "host-1"},
	}
	clBody, err := json.Marshal(claim)
	require.NoError(t, err)

	for route, body := range map[string][]byte{"complete": cBody, "claim": clBody} {
		rec := postRefreshViaRouter(f.server, "/api/v1/stewards/"+testDeviceID+"/refresh/"+route, body)
		assert.NotEqual(t, http.StatusBadRequest, rec.Code, "%s: %s", route, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "VALIDATION", route)
	}
}

// ---- Pre-resolution audit attribution (Issue #5305) -------------------------

// auditEntriesFor flushes the audit manager and returns every entry recorded
// under the given tenant.
func (f *refreshFixture) auditEntriesFor(t *testing.T, tenantID string) []*business.AuditEntry {
	t.Helper()
	require.NoError(t, f.audit.Flush(context.Background()))
	entries, err := f.audit.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	return entries
}

func TestHandleRefreshChallenge_UnknownDevice_ForgedTenantNotAudited(t *testing.T) {
	f := newRefreshFixture(t, nil)
	const victim = "victim-tenant"

	body, _ := json.Marshal(RefreshChallengeRequest{TenantID: victim})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/ghost-device/refresh/challenge", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": "ghost-device"})
	rec := httptest.NewRecorder()
	f.server.handleRefreshChallenge(rec, r)
	require.Equal(t, http.StatusNotFound, rec.Code)

	assert.Empty(t, f.auditEntriesFor(t, victim), "victim tenant must receive no audit entry")

	sys := f.auditEntriesFor(t, audit.SystemTenantID)
	require.Len(t, sys, 1)
	assert.Equal(t, "refresh_challenge_rejected", sys[0].Action)
	assert.Equal(t, unauthenticatedRefreshActor, sys[0].UserID)
	assert.Equal(t, "ghost-device", sys[0].Details["asserted_device_id"])
	assert.Equal(t, victim, sys[0].Details["asserted_tenant_id"])
}

func TestHandleRefreshComplete_UnknownDevice_ForgedTenantNotAudited(t *testing.T) {
	f := newRefreshFixture(t, nil)
	const victim = "victim-tenant"

	rec := postComplete(f.server, "ghost-device", RefreshCompleteRequest{TenantID: victim})
	require.Equal(t, http.StatusNotFound, rec.Code)

	assert.Empty(t, f.auditEntriesFor(t, victim), "victim tenant must receive no audit entry")

	sys := f.auditEntriesFor(t, audit.SystemTenantID)
	require.Len(t, sys, 1)
	assert.Equal(t, "refresh_rejected", sys[0].Action)
	assert.Equal(t, unauthenticatedRefreshActor, sys[0].UserID)
	assert.Equal(t, "ghost-device", sys[0].Details["asserted_device_id"])
	assert.Equal(t, victim, sys[0].Details["asserted_tenant_id"])
}

func TestHandleRefreshChallenge_KnownDevice_AuditsUnderStoredTenant(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, nil)
	f.addSteward(t, &business.StewardRecord{
		ID:             "steward-rev-audit",
		DeviceID:       testDeviceID,
		TenantID:       testTenantID,
		Status:         business.StewardStatusRevoked,
		IdentityKeyPub: []byte(pub),
	})

	// The caller asserts a different tenant; the stored one must win.
	body, _ := json.Marshal(RefreshChallengeRequest{TenantID: "victim-tenant"})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/"+testDeviceID+"/refresh/challenge", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"device_id": testDeviceID})
	rec := httptest.NewRecorder()
	f.server.handleRefreshChallenge(rec, r)
	require.Equal(t, http.StatusForbidden, rec.Code)

	entries := f.auditEntriesFor(t, testTenantID)
	require.Len(t, entries, 1)
	assert.Equal(t, "refresh_challenge_rejected", entries[0].Action)
	assert.Equal(t, testDeviceID, entries[0].UserID)
	assert.Empty(t, f.auditEntriesFor(t, "victim-tenant"))
	assert.Empty(t, f.auditEntriesFor(t, audit.SystemTenantID))
}

// ---- Authorization-before-status ordering and reject boundary tests (Issue #5315) ----

// rejectRefreshRequest builds a handler-level POST request for the reject endpoint
// with mux vars set and the given principal injected into context.
func rejectRefreshRequest(pendingID string, principal *Principal) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/reject", nil)
	req = mux.SetURLVars(req, map[string]string{"pending_id": pendingID})
	ctx := context.WithValue(withCallerTenant(req.Context(), principal.TenantID), principalContextKey, principal)
	return req.WithContext(ctx)
}

// crossingRefreshFixture returns a refresh fixture whose server has a real
// crossing store and a real "msp-a" tenant under the root tenant.
func crossingRefreshFixture(t *testing.T) *refreshFixture {
	t.Helper()
	f := newRefreshFixture(t, nil)
	tcs := pkgtesting.SetupTestStorage(t).GetTenantCrossingStore()
	require.NotNil(t, tcs)
	f.server.SetTenantCrossingStore(tcs)
	_, err := f.server.tenantManager.CreateTenant(context.Background(),
		&tenant.TenantRequest{ID: "msp-a", ParentID: testRootTenantID})
	require.NoError(t, err)
	return f
}

func (f *refreshFixture) addRefreshIn(t *testing.T, pendingID, tenantID string, status string) {
	t.Helper()
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID,
		DeviceID:  testDeviceID,
		TenantID:  tenantID,
		Status:    status,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})
}

// [REQUIRED TEST] Unauthorized callers get 404, not 409, for a non-pending entry.
func TestRefreshApproveReject_UnauthorizedCallerGets404ForNonPendingEntry(t *testing.T) {
	f := crossingRefreshFixture(t)
	f.addRefreshIn(t, "refresh-already-rejected", "msp-a", business.PendingRefreshStatusRejected)

	outsider := &Principal{ID: "outsider", TenantID: "other-tenant", Assurance: session.AssuranceStrong}
	callers := map[string]*Principal{
		"tenant-scoped outside subtree": outsider,
		"root-scoped without crossing":  rootScopedPrincipal("root-op-nonpending"),
	}
	for name, principal := range callers {
		for op, handler := range map[string]func(http.ResponseWriter, *http.Request){
			"approve": f.server.handleApproveRefresh,
			"reject":  f.server.handleRejectRefresh,
		} {
			t.Run(name+"/"+op, func(t *testing.T) {
				rec := httptest.NewRecorder()
				build := approveRefreshRequest
				if op == "reject" {
					build = rejectRefreshRequest
				}
				handler(rec, build("refresh-already-rejected", principal))
				assert.Equal(t, http.StatusNotFound, rec.Code)
				assert.Contains(t, rec.Body.String(), "pending refresh not found")
			})
		}
	}

	// An authorized caller still sees 409 for the non-pending entry.
	insider := &Principal{ID: "insider", TenantID: "msp-a", Assurance: session.AssuranceStrong}
	rec := httptest.NewRecorder()
	f.server.handleRejectRefresh(rec, rejectRefreshRequest("refresh-already-rejected", insider))
	assert.Equal(t, http.StatusConflict, rec.Code)
	rec = httptest.NewRecorder()
	f.server.handleApproveRefresh(rec, approveRefreshRequest("refresh-already-rejected", insider))
	assert.Equal(t, http.StatusConflict, rec.Code)
}

// [REQUIRED TEST] A root-scoped caller without a crossing cannot reject; the entry
// stays pending.
func TestHandleRejectRefresh_RootScoped_NoCrossing_Returns404(t *testing.T) {
	f := crossingRefreshFixture(t)
	f.addRefreshIn(t, "refresh-reject-no-crossing", "msp-a", business.PendingRefreshStatusPending)

	rec := httptest.NewRecorder()
	f.server.handleRejectRefresh(rec, rejectRefreshRequest("refresh-reject-no-crossing", rootScopedPrincipal("root-op-reject")))

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Body.String(), "pending refresh not found")
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), "refresh-reject-no-crossing")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusPending, entry.Status)
}

// [REQUIRED TEST] The same principal with an active crossing can reject.
func TestHandleRejectRefresh_RootScoped_WithCrossing_Rejects(t *testing.T) {
	f := crossingRefreshFixture(t)
	f.addRefreshIn(t, "refresh-reject-crossing", "msp-a", business.PendingRefreshStatusPending)
	seedCrossing(t, f.server, "crossing-refresh-1", "msp-a", "root-op-reject-ok", "msp-a-admin", business.TenantCrossingKindBreakGlass)

	rec := httptest.NewRecorder()
	f.server.handleRejectRefresh(rec, rejectRefreshRequest("refresh-reject-crossing", rootScopedPrincipal("root-op-reject-ok")))

	assert.Equal(t, http.StatusOK, rec.Code)
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), "refresh-reject-crossing")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusRejected, entry.Status)
}

func TestEmitRefreshAudit_CancelledContext_PersistsAllEvents(t *testing.T) {
	server := setupTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < cancelledAuditEventCount; i++ {
		server.emitRefreshAudit(ctx, fmt.Sprintf("dev-%d", i), "tenant-cancel-refresh",
			business.AuditEventSystemAccess, "registration.refresh.test",
			business.AuditResultSuccess, business.AuditSeverityLow, nil)
	}
	requireAuditPersisted(t, server, "tenant-cancel-refresh", cancelledAuditEventCount)
}

// failingClaimBundleStore wraps a real PendingRefreshStore and fails the claim
// bundle write, to exercise the failure path after a certificate is signed.
type failingClaimBundleStore struct {
	business.PendingRefreshStore
}

func (failingClaimBundleStore) StoreClaimBundle(context.Context, string, []byte) error {
	return errors.New("claim bundle store unavailable")
}

func approveRefreshFixture(t *testing.T, f *refreshFixture, pendingID string) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()
	pub, _ := newTestEd25519KeyPair(t)
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-issued", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID, DeviceID: testDeviceID, TenantID: testTenantID,
		CSRPEM: testValidCSRPEM, Status: business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})
	req := makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/approve", nil)
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)
	return rec, req
}

func countAuditAction(t *testing.T, f *refreshFixture, action string) int {
	t.Helper()
	require.NoError(t, f.audit.Flush(context.Background()))
	entries, err := f.audit.QueryEntries(context.Background(), &business.AuditFilter{Actions: []string{action}})
	require.NoError(t, err)
	return len(entries)
}

func TestHandleRefreshApprove_StoreFailureStillAuditsIssuance(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	f.server.SetPendingRefreshStore(failingClaimBundleStore{f.pending})

	rec, _ := approveRefreshFixture(t, f, "refresh-issued-storefail")
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())

	entry := f.findAuditAction(t, "refresh_admin_cert_issued")
	require.NotNil(t, entry, "refresh_admin_cert_issued must be recorded before the store write")
	assert.NotEmpty(t, entry.Details["cert_serial"])
	assert.Equal(t, "refresh-issued-storefail", entry.Details["pending_id"])
	assert.Equal(t, testDeviceID, entry.Details["device_id"])
	assert.Equal(t, testTenantID, entry.Details["tenant_id"])
	assert.NotContains(t, fmt.Sprint(entry.Details), "PRIVATE KEY")
	assert.NotContains(t, fmt.Sprint(entry.Details), "BEGIN CERTIFICATE")
	assert.Zero(t, countAuditAction(t, f, "refresh_admin_approved"))
}

func TestHandleRefreshApprove_SuccessAuditsIssuanceOnce(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))

	rec, _ := approveRefreshFixture(t, f, "refresh-issued-ok")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	assert.Equal(t, 1, countAuditAction(t, f, "refresh_admin_cert_issued"))
	assert.Equal(t, 1, countAuditAction(t, f, "refresh_admin_approved"))
	entry := f.findAuditAction(t, "refresh_admin_cert_issued")
	require.NotNil(t, entry)
	assert.NotEmpty(t, entry.Details["cert_serial"])
}

// refreshNoActorRequest builds a handler-level request for a refresh admin route inside
// testTenantID's own scope, carrying principal p or none when p is nil.
func refreshNoActorRequest(method, path string, vars map[string]string, body string, p *Principal) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = mux.SetURLVars(req, vars)
	return req.WithContext(withActor(withCallerTenant(req.Context(), testTenantID), p))
}

// refreshOperator is a principal with an ID, scoped to testTenantID.
func refreshOperator() *Principal {
	return &Principal{ID: "refresh-operator", TenantID: testTenantID, Assurance: session.AssuranceStrong}
}

// newPendingRefreshFixture returns a refresh fixture holding one active steward and one
// pending refresh entry for it.
func newPendingRefreshFixture(t *testing.T, pendingID string) *refreshFixture {
	t.Helper()
	pub, _ := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: "steward-no-actor", DeviceID: testDeviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	f.addPending(t, &business.PendingRefreshEntry{
		PendingID: pendingID, DeviceID: testDeviceID, TenantID: testTenantID, CSRPEM: testValidCSRPEM,
		Status:    business.PendingRefreshStatusPending,
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	})
	return f
}

// TestHandleApproveRefresh_NoActor_Returns401: with no principal, or one with an empty ID,
// an approval is refused with 401 before any certificate is issued: the entry stays
// pending, holds no claim bundle and nothing is audited. The same request from a
// principal with an ID approves it and audits the approval under that principal.
func TestHandleApproveRefresh_NoActor_Returns401(t *testing.T) {
	const pendingID = "refresh-approve-no-actor"
	f := newPendingRefreshFixture(t, pendingID)
	approve := func(p *Principal) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		f.server.handleApproveRefresh(rec, refreshNoActorRequest(http.MethodPost,
			"/api/v1/stewards/refresh/"+pendingID+"/approve", map[string]string{"pending_id": pendingID}, "", p))
		return rec
	}

	for _, tc := range noActorCases(testTenantID) {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, approve(tc.principal))
			entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
			require.NoError(t, err)
			assert.Equal(t, business.PendingRefreshStatusPending, entry.Status, "the entry must stay pending")
			assert.Empty(t, entry.ClaimBundle, "no certificate may be issued")
			assert.Nil(t, f.findAuditAction(t, "refresh_admin_approved"))
			assert.Nil(t, f.findAuditAction(t, "refresh_admin_cert_issued"))
		})
	}

	op := refreshOperator()
	rec := approve(op)
	require.Equal(t, http.StatusOK, rec.Code, "the same request from an authenticated principal succeeds: %s", rec.Body.String())
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusApproved, entry.Status)
	audited := f.findAuditAction(t, "refresh_admin_approved")
	require.NotNil(t, audited)
	assert.Equal(t, op.ID, audited.UserID)
}

// TestHandleRejectRefresh_NoActor_Returns401: with no principal, or one with an empty ID,
// a rejection is refused with 401: the entry stays pending and nothing is audited. The
// same request from a principal with an ID rejects it and audits the rejection.
func TestHandleRejectRefresh_NoActor_Returns401(t *testing.T) {
	const pendingID = "refresh-reject-no-actor"
	f := newPendingRefreshFixture(t, pendingID)
	reject := func(p *Principal) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		f.server.handleRejectRefresh(rec, refreshNoActorRequest(http.MethodPost,
			"/api/v1/stewards/refresh/"+pendingID+"/reject", map[string]string{"pending_id": pendingID},
			`{"reason":"unauthorized device"}`, p))
		return rec
	}

	for _, tc := range noActorCases(testTenantID) {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, reject(tc.principal))
			entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
			require.NoError(t, err)
			assert.Equal(t, business.PendingRefreshStatusPending, entry.Status, "the entry must stay pending")
			assert.Nil(t, f.findAuditAction(t, "refresh_admin_rejected"))
		})
	}

	op := refreshOperator()
	require.Equal(t, http.StatusOK, reject(op).Code, "the same request from an authenticated principal succeeds")
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusRejected, entry.Status)
	audited := f.findAuditAction(t, "refresh_admin_rejected")
	require.NotNil(t, audited)
	assert.Equal(t, op.ID, audited.UserID)
}

// TestHandleSetRefreshPolicy_NoActor_Returns401: with no principal, or one with an empty
// ID, setting the refresh policy is refused with 401: the stored policy is unchanged and
// nothing is audited. The same request from a principal with an ID changes the policy and
// audits the change under that principal.
func TestHandleSetRefreshPolicy_NoActor_Returns401(t *testing.T) {
	f := newRefreshFixture(t, newTestCertManager(t))
	f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: "require_approval"})
	set := func(p *Principal) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		f.server.handleSetRefreshPolicy(rec, refreshNoActorRequest(http.MethodPut,
			"/api/v1/tenants/"+testTenantID+"/refresh-policy", map[string]string{"tenant_path": testTenantID},
			`{"mode":"auto_accept"}`, p))
		return rec
	}

	for _, tc := range noActorCases(testTenantID) {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, set(tc.principal))
			policy, err := f.policies.GetPolicy(context.Background(), testTenantID)
			require.NoError(t, err)
			assert.Equal(t, "require_approval", policy.Mode, "the policy must be unchanged")
			assert.Nil(t, f.findAuditAction(t, "refresh_policy.changed"))
		})
	}

	op := refreshOperator()
	rec := set(op)
	require.Equal(t, http.StatusOK, rec.Code, "the same request from an authenticated principal succeeds: %s", rec.Body.String())
	policy, err := f.policies.GetPolicy(context.Background(), testTenantID)
	require.NoError(t, err)
	assert.Equal(t, "auto_accept", policy.Mode)
	audited := f.findAuditAction(t, "refresh_policy.changed")
	require.NotNil(t, audited)
	assert.Equal(t, op.ID, audited.UserID)
}

// ---- Steward status during a refresh -----------------------------------------

const statusStewardID = "steward-status"

var refusedStatuses = []business.StewardStatus{business.StewardStatusDeregistered, business.StewardStatusRevoked}

// refreshableFixture holds one steward in the given status, with a certificate
// manager, the given refresh policy ("" removes the policy store) and this node's
// registry entry for the steward.
func refreshableFixture(t *testing.T, status business.StewardStatus, policy string) (*refreshFixture, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := newTestEd25519KeyPair(t)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: statusStewardID, DeviceID: testDeviceID, TenantID: testTenantID,
		Status: status, IdentityKeyPub: []byte(pub),
	})
	require.NoError(t, f.server.controllerService.RegisterSteward(statusStewardID, testTenantID, "addr", string(status)))
	if policy == "" {
		f.server.refreshPolicyStore = nil
	} else {
		f.setPolicy(t, &business.RefreshPolicy{TenantID: testTenantID, Mode: policy})
	}
	return f, priv
}

func deleteSteward(t *testing.T, server *Server, stewardID string) {
	t.Helper()
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, makeAdminRequest(t, http.MethodDelete, "/api/v1/stewards/"+stewardID, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func postRefresh(t *testing.T, server *Server, step string, req any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	require.NoError(t, err)
	return postRefreshViaRouter(server, "/api/v1/stewards/"+testDeviceID+"/refresh/"+step, body)
}

// signedRefresh takes a challenge and returns the complete request that answers it.
func signedRefresh(t *testing.T, server *Server, priv ed25519.PrivateKey) RefreshCompleteRequest {
	t.Helper()
	return buildValidCompleteRequest(t, testDeviceID, testTenantID, issueChallenge(t, server, testDeviceID, testTenantID), priv, nil)
}

func claimFor(proof RefreshCompleteRequest, pendingID string) RefreshClaimRequest {
	return RefreshClaimRequest{PendingID: pendingID, Nonce: proof.Nonce, IssuedAt: proof.IssuedAt, Signature: proof.Signature}
}

func queueRefresh(t *testing.T, f *refreshFixture, priv ed25519.PrivateKey) string {
	t.Helper()
	rec := postRefresh(t, f.server, "complete", signedRefresh(t, f.server, priv))
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var q RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &q))
	return q.PendingID
}

func approveRefresh(t *testing.T, f *refreshFixture, pendingID string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, makeAdminRequest(t, http.MethodPost, "/api/v1/stewards/refresh/"+pendingID+"/approve", nil))
	return rec
}

func (f *refreshFixture) pendingEntry(t *testing.T, pendingID string) *business.PendingRefreshEntry {
	t.Helper()
	entry, err := f.pending.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	return entry
}

func (f *refreshFixture) setRefreshStatus(t *testing.T, pendingID, status string) {
	t.Helper()
	require.NoError(t, f.pending.UpdateRefreshStatus(context.Background(), pendingID, status))
	require.Equal(t, status, f.pendingEntry(t, pendingID).Status)
}

// requireStatuses asserts the status of the durable record and of this node's entry.
func (f *refreshFixture) requireStatuses(t *testing.T, stewardID string, want business.StewardStatus) {
	t.Helper()
	record, err := f.stewards.GetSteward(context.Background(), stewardID)
	require.NoError(t, err)
	assert.Equal(t, want, record.Status, "durable record")
	info, found := f.server.controllerService.GetStewardInfo(stewardID)
	require.True(t, found)
	assert.Equal(t, string(want), info.Status, "registry entry of this node")
}

func (f *refreshFixture) requireAuditReason(t *testing.T, action, reason string) {
	t.Helper()
	entry := f.findAuditAction(t, action)
	require.NotNil(t, entry, "audit action %q", action)
	assert.Equal(t, "denied", entry.Details["decision"])
	assert.Equal(t, reason, entry.Details["reason"])
}

func requireNoCertificate(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE")
}

// TestRefresh_StatusCheckPerPolicy runs the status check of challenge and complete with
// each refresh policy and with none.
func TestRefresh_StatusCheckPerPolicy(t *testing.T) {
	for _, policy := range []string{"require_approval", "auto_accept", ""} {
		for _, status := range refusedStatuses {
			t.Run(fmt.Sprintf("policy=%q/%s", policy, status), func(t *testing.T) {
				f, priv := refreshableFixture(t, status, policy)
				verifier := &countingVerifier{}
				f.server.SetPoPVerifier(verifier)

				challenge := postRefresh(t, f.server, "challenge", RefreshChallengeRequest{TenantID: testTenantID})
				assert.Equal(t, http.StatusForbidden, challenge.Code, challenge.Body.String())

				// The proof is a valid one, so that the answer comes from the status check.
				complete := postRefresh(t, f.server, "complete",
					buildValidCompleteRequest(t, testDeviceID, testTenantID, f.plantNonce(t, testDeviceID), priv, nil))
				assert.Equal(t, http.StatusForbidden, complete.Code, complete.Body.String())
				requireNoCertificate(t, complete)

				assert.Zero(t, verifier.calls.Load(), "no signature is verified")
				assert.Zero(t, f.pendingCount(t))
				f.requireStatuses(t, statusStewardID, status)
				f.requireAuditReason(t, "refresh_challenge_rejected", string(status))
				f.requireAuditReason(t, "refresh_rejected", string(status))
			})
		}
	}
}

// TestRefreshApprove_StatusCheck runs the status check of the approval for an expired
// and for a pending request.
func TestRefreshApprove_StatusCheck(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pendingBack bool
	}{
		{"expired request", false},
		{"the record alone decides", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
			pendingID := queueRefresh(t, f, priv)
			deleteSteward(t, f.server, statusStewardID)
			if tc.pendingBack {
				f.setRefreshStatus(t, pendingID, business.PendingRefreshStatusPending)
			}

			rec := approveRefresh(t, f, pendingID)

			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			requireNoCertificate(t, rec)
			assert.Empty(t, f.pendingEntry(t, pendingID).ClaimBundle)
			assert.Zero(t, countAuditAction(t, f, "refresh_admin_cert_issued"))
			f.requireAuditReason(t, "refresh_admin_approve_rejected", "deregistered")
			f.requireStatuses(t, statusStewardID, business.StewardStatusDeregistered)
		})
	}
}

// TestDecommission_LeavesNoOpenRefreshRequest: after a decommission the list that an
// operator approves from holds no pending and no approved request of the device, and a
// new request of the agent that is still installed adds none.
func TestDecommission_LeavesNoOpenRefreshRequest(t *testing.T) {
	for _, approved := range []bool{false, true} {
		t.Run(fmt.Sprintf("approved=%t", approved), func(t *testing.T) {
			f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
			pendingID := queueRefresh(t, f, priv)
			if approved {
				require.Equal(t, http.StatusOK, approveRefresh(t, f, pendingID).Code)
			}
			require.Len(t, openRefreshes(t, f), 1, "the request is open before the decommission")

			deleteSteward(t, f.server, statusStewardID)
			assert.Empty(t, openRefreshes(t, f), "after the decommission")

			again := postRefresh(t, f.server, "complete",
				buildValidCompleteRequest(t, testDeviceID, testTenantID, f.plantNonce(t, testDeviceID), priv, nil))
			assert.Equal(t, http.StatusForbidden, again.Code, again.Body.String())
			assert.Empty(t, openRefreshes(t, f), "after a new request of the agent")
		})
	}
}

// TestMoveSteward_EndsRefreshRequestsInTheOldTenant: a move ends the pending and the
// approved request that the steward filed in the tenant it leaves.
func TestMoveSteward_EndsRefreshRequestsInTheOldTenant(t *testing.T) {
	const destination = "tenant-after-the-move"
	for _, approved := range []bool{false, true} {
		t.Run(fmt.Sprintf("approved=%t", approved), func(t *testing.T) {
			f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
			_, err := f.server.tenantManager.CreateTenant(context.Background(),
				&tenant.TenantRequest{ID: destination, Name: destination, ParentID: testRootTenantID})
			require.NoError(t, err)
			pendingID := queueRefresh(t, f, priv)
			if approved {
				require.Equal(t, http.StatusOK, approveRefresh(t, f, pendingID).Code)
			}

			rec := postMoveSteward(f.server, statusStewardID, destination)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			assert.Equal(t, business.PendingRefreshStatusExpired, f.pendingEntry(t, pendingID).Status)
			assert.Empty(t, openRefreshes(t, f))
		})
	}
}

// TestExpireDeviceRefreshes_AfterTheCallerHungUp: the steward is already retired or moved
// when its requests are expired, so the end of the HTTP request does not stop that.
func TestExpireDeviceRefreshes_AfterTheCallerHungUp(t *testing.T) {
	f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
	pendingID := queueRefresh(t, f, priv)
	require.NoError(t, f.server.stewardStore.DeregisterSteward(context.Background(), statusStewardID))
	record, err := f.server.stewardStore.GetSteward(context.Background(), statusStewardID)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.server.expireDeviceRefreshes(ctx, record)

	assert.Equal(t, business.PendingRefreshStatusExpired, f.pendingEntry(t, pendingID).Status)
}

// TestMoveSteward_EndsRefreshRequestsWhenTheMappingFails: the record names the new tenant
// already when the device mapping cannot be stored, and the same move again changes nothing,
// so the requests end although this move answers 500.
func TestMoveSteward_EndsRefreshRequestsWhenTheMappingFails(t *testing.T) {
	const destination = "tenant-after-the-move"
	f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
	_, err := f.server.tenantManager.CreateTenant(context.Background(),
		&tenant.TenantRequest{ID: destination, Name: destination, ParentID: testRootTenantID})
	require.NoError(t, err)
	pendingID := queueRefresh(t, f, priv)
	require.NoError(t, wireFleetStorageBackedService(t, f.server).Close())

	rec := postMoveSteward(f.server, statusStewardID, destination)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())

	assert.Equal(t, business.PendingRefreshStatusExpired, f.pendingEntry(t, pendingID).Status)
}

// openRefreshes returns the requests of the operator's list that are pending or approved.
func openRefreshes(t *testing.T, f *refreshFixture) []APIPendingRefreshEntry {
	t.Helper()
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, makeAdminRequest(t, http.MethodGet, "/api/v1/stewards/refresh/pending", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var entries []APIPendingRefreshEntry
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &entries))
	return slices.DeleteFunc(entries, func(e APIPendingRefreshEntry) bool {
		return e.Status != business.PendingRefreshStatusPending && e.Status != business.PendingRefreshStatusApproved
	})
}

// TestRefreshClaim_StatusCheck runs the status check of the claim of an approved request.
func TestRefreshClaim_StatusCheck(t *testing.T) {
	f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
	pendingID := queueRefresh(t, f, priv)
	require.Equal(t, http.StatusOK, approveRefresh(t, f, pendingID).Code)
	proof := signedRefresh(t, f.server, priv) // before the status changes
	deleteSteward(t, f.server, statusStewardID)

	rec := postRefresh(t, f.server, "claim", claimFor(proof, pendingID))

	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	requireNoCertificate(t, rec)
	f.requireAuditReason(t, "refresh_claim_rejected", "deregistered")
}

// TestRefreshClaim_BundleNamesSteward: the claim compares the steward that the bundle
// names with the steward of the device.
// An expired request answers before that comparison.
func TestRefreshClaim_BundleNamesSteward(t *testing.T) {
	for _, tc := range []struct {
		name           string
		approvedStatus business.StewardStatus
		approvedBack   bool
	}{
		{"expired request, answered before the comparison", business.StewardStatusActive, false},
		{"approved request", business.StewardStatusActive, true},
		{"certificate-only bundle of a locked steward", business.StewardStatusTampered, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, priv := refreshableFixture(t, tc.approvedStatus, "require_approval")
			pendingID := queueRefresh(t, f, priv)
			require.Equal(t, http.StatusOK, approveRefresh(t, f, pendingID).Code)
			deleteSteward(t, f.server, statusStewardID)
			if tc.approvedBack {
				f.setRefreshStatus(t, pendingID, business.PendingRefreshStatusApproved)
			}
			f.addSteward(t, &business.StewardRecord{
				ID: "steward-anew", DeviceID: testDeviceID, TenantID: testTenantID,
				Status: business.StewardStatusRegistered, IdentityKeyPub: []byte(priv.Public().(ed25519.PublicKey)),
			})

			rec := postRefresh(t, f.server, "claim", claimFor(signedRefresh(t, f.server, priv), pendingID))

			assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			requireNoCertificate(t, rec)
			assert.NotEqual(t, business.PendingRefreshStatusClaimed, f.pendingEntry(t, pendingID).Status)
			if tc.approvedBack {
				f.requireAuditReason(t, "refresh_claim_rejected", "steward_mismatch")
			}
		})
	}
}

// hookedStewardStore wraps a real StewardStore. Each method that has a hook runs it
// once: a read and a write after the store answered, a transition before it.
type hookedStewardStore struct {
	business.StewardStore
	onDeviceLookup, onTenantLookup, onTransition, onRebind func()
	onRegister, onRead                                     func()
	ran                                                    bool
}

func (h *hookedStewardStore) run(hook func()) {
	if hook != nil && !h.ran {
		h.ran = true
		hook()
	}
}

func (h *hookedStewardStore) RegisterSteward(ctx context.Context, record *business.StewardRecord) error {
	err := h.StewardStore.RegisterSteward(ctx, record)
	h.run(h.onRegister)
	return err
}

func (h *hookedStewardStore) GetSteward(ctx context.Context, stewardID string) (*business.StewardRecord, error) {
	record, err := h.StewardStore.GetSteward(ctx, stewardID)
	h.run(h.onRead)
	return record, err
}

func (h *hookedStewardStore) GetStewardByDeviceID(ctx context.Context, deviceID string) (*business.StewardRecord, error) {
	record, err := h.StewardStore.GetStewardByDeviceID(ctx, deviceID)
	h.run(h.onDeviceLookup)
	return record, err
}

func (h *hookedStewardStore) GetStewardByDeviceIDForTenant(ctx context.Context, deviceID, tenantID string) (*business.StewardRecord, error) {
	record, err := h.StewardStore.GetStewardByDeviceIDForTenant(ctx, deviceID, tenantID)
	h.run(h.onTenantLookup)
	return record, err
}

func (h *hookedStewardStore) TransitionStewardStatus(ctx context.Context, stewardID string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	if status == business.StewardStatusRegistered {
		h.run(h.onTransition)
	}
	return h.StewardStore.TransitionStewardStatus(ctx, stewardID, status, from...)
}

func (h *hookedStewardStore) RebindStewardIdentityIf(ctx context.Context, stewardID string, expectedOldKey []byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	err := h.StewardStore.RebindStewardIdentityIf(ctx, stewardID, expectedOldKey, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm)
	h.run(h.onRebind)
	return err
}

// hookedRefreshStore wraps a real PendingRefreshStore and runs the hook once, before
// a request is marked approved.
type hookedRefreshStore struct {
	business.PendingRefreshStore
	onApproved func()
}

func (h *hookedRefreshStore) UpdateRefreshStatus(ctx context.Context, pendingID, status string) error {
	if hook := h.onApproved; hook != nil && status == business.PendingRefreshStatusApproved {
		h.onApproved = nil
		hook()
	}
	return h.PendingRefreshStore.UpdateRefreshStatus(ctx, pendingID, status)
}

// markDeregistered writes the status to the record only.
func markDeregistered(t *testing.T, store business.StewardStore, stewardID string) {
	t.Helper()
	require.NoError(t, store.DeregisterSteward(context.Background(), stewardID))
}

// TestRefresh_StatusChangesDuringCall changes the stored status after the handler read
// the record.
func TestRefresh_StatusChangesDuringCall(t *testing.T) {
	for _, tc := range []struct {
		name, policy, auditAction string
		approve, signed           bool
	}{
		{"complete before the signature", "auto_accept", "refresh_rejected", false, false},
		{"complete after the signature", "auto_accept", "refresh_rejected", false, true},
		{"approve before the signature", "require_approval", "refresh_admin_approve_rejected", true, false},
		{"approve after the signature", "require_approval", "refresh_admin_approve_rejected", true, true},
		{"complete before the request is queued", "require_approval", "refresh_rejected", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, priv := refreshableFixture(t, business.StewardStatusActive, tc.policy)
			hooked := &hookedStewardStore{StewardStore: f.stewards}
			hook := func() { deleteSteward(t, f.server, statusStewardID) }
			if tc.signed {
				hooked.onTransition = hook
			}
			var call func() *httptest.ResponseRecorder
			if tc.approve {
				pendingID := queueRefresh(t, f, priv)
				if !tc.signed {
					hooked.onTenantLookup = hook
				}
				call = func() *httptest.ResponseRecorder { return approveRefresh(t, f, pendingID) }
			} else {
				req := signedRefresh(t, f.server, priv)
				if !tc.signed {
					hooked.onDeviceLookup = hook
				}
				call = func() *httptest.ResponseRecorder { return postRefresh(t, f.server, "complete", req) }
			}
			f.server.SetStewardStore(hooked)

			rec := call()

			require.True(t, hooked.ran, "the status changed inside the handler")
			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			requireNoCertificate(t, rec)
			f.requireAuditReason(t, tc.auditAction, "deregistered")
			serial, _ := f.findAuditAction(t, tc.auditAction).Details["withheld_cert_serial"].(string)
			assert.Equal(t, tc.signed, serial != "", "the audit event names a signed certificate")
			if !tc.signed {
				assert.Zero(t, countAuditAction(t, f, "refresh_admin_cert_issued"), "nothing is signed")
			}
			assert.Zero(t, countAuditAction(t, f, "refresh_cert_issued"))
			entries, err := f.pending.ListPendingRefresh(context.Background(), "")
			require.NoError(t, err)
			for _, e := range entries {
				assert.NotEqual(t, business.PendingRefreshStatusPending, e.Status, "no request is left waiting")
				assert.Empty(t, e.ClaimBundle)
			}
			f.requireStatuses(t, statusStewardID, business.StewardStatusDeregistered)
		})
	}
}

// TestRefreshApprove_StatusChangesBeforeStore changes the stored status between the
// signature and the write of the approval.
func TestRefreshApprove_StatusChangesBeforeStore(t *testing.T) {
	f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
	pendingID := queueRefresh(t, f, priv)
	f.server.SetPendingRefreshStore(&hookedRefreshStore{
		PendingRefreshStore: f.pending,
		onApproved:          func() { deleteSteward(t, f.server, statusStewardID) },
	})

	rec := approveRefresh(t, f, pendingID)

	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	requireNoCertificate(t, rec)
	f.requireAuditReason(t, "refresh_admin_approve_rejected", "deregistered")
	issued := f.findAuditAction(t, "refresh_admin_cert_issued")
	require.NotNil(t, issued)
	assert.NotEmpty(t, issued.Details["cert_serial"])
	assert.Equal(t, issued.Details["cert_serial"],
		f.findAuditAction(t, "refresh_admin_approve_rejected").Details["withheld_cert_serial"])
	assert.Equal(t, business.PendingRefreshStatusExpired, f.pendingEntry(t, pendingID).Status)
}

// TestRefreshClaim_StatusChangesDuringCall: the record is read again before the bundle is
// taken.
func TestRefreshClaim_StatusChangesDuringCall(t *testing.T) {
	f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
	pendingID := queueRefresh(t, f, priv)
	require.Equal(t, http.StatusOK, approveRefresh(t, f, pendingID).Code)
	proof := signedRefresh(t, f.server, priv)
	f.server.SetStewardStore(&hookedStewardStore{
		StewardStore:   f.stewards,
		onDeviceLookup: func() { markDeregistered(t, f.stewards, statusStewardID) },
	})

	rec := postRefresh(t, f.server, "claim", claimFor(proof, pendingID))

	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	requireNoCertificate(t, rec)
	f.requireAuditReason(t, "refresh_claim_rejected", "deregistered")
	assert.Equal(t, business.PendingRefreshStatusApproved, f.pendingEntry(t, pendingID).Status, "the bundle was not taken")
}

// TestRefreshApprove_RequestOlderThanTheRegistration covers a request that is older than
// the registration of the device's steward, for a device with an earlier record and for
// one without (a storage migration writes the records anew).
func TestRefreshApprove_RequestOlderThanTheRegistration(t *testing.T) {
	const pendingID = "refresh-older"
	setup := func(t *testing.T) (*refreshFixture, ed25519.PrivateKey) {
		f, priv := refreshableFixture(t, business.StewardStatusActive, "require_approval")
		require.NoError(t, f.pending.AddPendingRefresh(context.Background(), &business.PendingRefreshEntry{
			PendingID: pendingID, DeviceID: testDeviceID, TenantID: testTenantID, CSRPEM: testValidCSRPEM,
			Status: business.PendingRefreshStatusPending, CreatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour),
		}))
		return f, priv
	}
	t.Run("of an earlier steward", func(t *testing.T) {
		f, priv := setup(t)
		markDeregistered(t, f.stewards, statusStewardID)
		f.addSteward(t, &business.StewardRecord{
			ID: "steward-anew", DeviceID: testDeviceID, TenantID: testTenantID, RegisteredAt: time.Now(),
			Status: business.StewardStatusRegistered, IdentityKeyPub: []byte(priv.Public().(ed25519.PublicKey)),
		})

		rec := approveRefresh(t, f, pendingID)

		assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		requireNoCertificate(t, rec)
		f.requireAuditReason(t, "refresh_admin_approve_rejected", "earlier_registration")
		assert.Zero(t, countAuditAction(t, f, "refresh_admin_cert_issued"))
		assert.Equal(t, business.PendingRefreshStatusExpired, f.pendingEntry(t, pendingID).Status)
	})
	t.Run("of the only steward", func(t *testing.T) {
		f, _ := setup(t)
		rec := approveRefresh(t, f, pendingID)
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
}

// TestRefresh_ArchivedAndDormantStewardsComeBack: both end registered in the durable
// store and in this node's entry.
func TestRefresh_ArchivedAndDormantStewardsComeBack(t *testing.T) {
	t.Run("archived, after an approval", func(t *testing.T) {
		f, priv := refreshableFixture(t, business.StewardStatusArchived, "auto_accept")
		pendingID := queueRefresh(t, f, priv)
		approved := approveRefresh(t, f, pendingID)
		require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())
		claimed := postRefresh(t, f.server, "claim", claimFor(signedRefresh(t, f.server, priv), pendingID))
		require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
		assert.Contains(t, claimed.Body.String(), "BEGIN CERTIFICATE")
		f.requireStatuses(t, statusStewardID, business.StewardStatusRegistered)
	})
	t.Run("dormant, under auto_accept", func(t *testing.T) {
		f, priv := refreshableFixture(t, business.StewardStatusDormant, "auto_accept")
		rec := postRefresh(t, f.server, "complete", signedRefresh(t, f.server, priv))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "BEGIN CERTIFICATE")
		f.requireStatuses(t, statusStewardID, business.StewardStatusRegistered)
	})
}

// TestRegister_DeviceWithEarlierRecord: a device whose earlier record is deregistered
// registers with a token as a new steward (Issue #4534).
func TestRegister_DeviceWithEarlierRecord(t *testing.T) {
	pub, _ := newTestEd25519KeyPair(t)
	deviceID := deviceIDForKey(pub)
	f := newRefreshFixture(t, newTestCertManager(t))
	f.addSteward(t, &business.StewardRecord{
		ID: statusStewardID, DeviceID: deviceID, TenantID: testTenantID,
		Status: business.StewardStatusActive, IdentityKeyPub: []byte(pub),
	})
	f.server.SetApprovalHook(&AlwaysApproveHook{})
	f.server.cfg.Transport.ExternalAddress = "localhost"
	require.NoError(t, f.server.registrationTokenStore.SaveToken(context.Background(), &registration.Token{
		Token: "cfgms_reg_anew", TenantID: testTenantID, ControllerURL: "grpc://controller:7443",
	}))
	deleteSteward(t, f.server, statusStewardID)

	body, err := json.Marshal(RegistrationRequest{
		Token: "cfgms_reg_anew", DeviceID: deviceID,
		IdentityKeyPub: base64.StdEncoding.EncodeToString(pub), CSRPEM: testValidCSRPEM,
	})
	require.NoError(t, err)
	rec := postRefreshViaRouter(f.server, "/api/v1/register", body)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp RegistrationResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEqual(t, statusStewardID, resp.StewardID)
	assert.NotEmpty(t, resp.ClientCert)
	old, err := f.stewards.GetSteward(context.Background(), statusStewardID)
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusDeregistered, old.Status)
}

// TestRestoreRegisteredStatus_EntryFollowsDurableRecord: when the durable store does
// not make the transition, this node's entry does not change either.
func TestRestoreRegisteredStatus_EntryFollowsDurableRecord(t *testing.T) {
	f, _ := refreshableFixture(t, business.StewardStatusDeregistered, "auto_accept")
	record, err := f.stewards.GetSteward(context.Background(), statusStewardID)
	require.NoError(t, err)

	var statusErr *stewardStatusError
	require.ErrorAs(t, f.server.restoreRegisteredStatusAfterRefresh(context.Background(), record), &statusErr)

	f.requireStatuses(t, statusStewardID, business.StewardStatusDeregistered)
}

// TestRepair_StatusCheck runs the status check of the repair form of complete, on a first
// completion and on a repeat of one.
func TestRepair_StatusCheck(t *testing.T) {
	for _, tc := range []struct {
		name           string
		completedFirst bool
	}{
		{"first completion", false},
		{"retry with the same repair_id", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newRepairEnv(t)
			rs := newRepairSteward(t, env, repairTestID, "file")
			path := "/api/v1/stewards/" + rs.oldKS.DeviceID() + "/refresh/complete"
			body, err := json.Marshal(rs.request(t, rs.newKS, nil))
			require.NoError(t, err)
			if tc.completedFirst {
				first := postRefreshViaRouter(env.server, path, body)
				require.Equal(t, http.StatusOK, first.Code, first.Body.String())
			}
			deleteSteward(t, env.server, repairTestID)
			verifier := &countingVerifier{}
			env.server.SetPoPVerifier(verifier)

			rec := postRefreshViaRouter(env.server, path, body)

			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			requireNoCertificate(t, rec)
			assert.Zero(t, verifier.calls.Load(), "no signature is verified")
			assert.Equal(t, business.StewardStatusDeregistered, rs.record(t).Status)
		})
	}
}

// TestRepair_StatusChangesDuringCall changes the stored status after the new key is
// bound.
func TestRepair_StatusChangesDuringCall(t *testing.T) {
	env := newRepairEnv(t)
	rs := newRepairSteward(t, env, repairTestID, "file")
	before := rs.record(t)
	hooked := &hookedStewardStore{
		StewardStore: env.steward,
		onRebind:     func() { markDeregistered(t, env.steward, repairTestID) },
	}
	env.server.SetStewardStore(hooked)
	body, err := json.Marshal(rs.request(t, rs.newKS, nil))
	require.NoError(t, err)

	rec := postRefreshViaRouter(env.server, "/api/v1/stewards/"+rs.oldKS.DeviceID()+"/refresh/complete", body)

	require.True(t, hooked.ran, "the status changed inside the handler")
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	requireNoCertificate(t, rec)
	after := rs.record(t)
	assert.Equal(t, business.StewardStatusDeregistered, after.Status)
	assert.Equal(t, before.IdentityKeyPub, after.IdentityKeyPub)
	failed := env.auditActions(t, auditActionTamperRepairFailed)
	require.Len(t, failed, 1, "the repair is recorded as failed")
	assert.Equal(t, "deregistered", failed[0].Details["reason"])
}
