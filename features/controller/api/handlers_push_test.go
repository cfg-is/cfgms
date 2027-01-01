// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	ctrlproto "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/push"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sqliteprovider "github.com/cfgis/cfgms/pkg/entitygraph/providers/sqlite"
	egtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
	configstorewriter "github.com/cfgis/cfgms/pkg/entitygraph/writers/configstore"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// validPushPayload returns a minimal valid configPushRequest body.
// The default selector is "all"; the TenantID is "tenant-abc".
func validPushPayload() configPushRequest {
	return configPushRequest{
		Selector: "all",
		StewardConfiguration: push.StewardConfiguration{
			ConfigID: "cfg-001",
			Version:  "1.0.0",
			TenantID: "tenant-abc",
		},
	}
}

func marshalPayload(t *testing.T, v interface{}) *bytes.Buffer {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return bytes.NewBuffer(b)
}

// newPushRequest builds a POST /api/v1/config/push request with the given
// principal and body. Use withAdminPrincipal or withScopedPrincipal to inject
// the principal after calling this.
func newPushRequest(t *testing.T, payload interface{}) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/config/push", marshalPayload(t, payload))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// setupPushServer creates a test server and returns the audit manager so tests
// can call Flush and then query the audit store for emitted events.
func setupPushServer(t *testing.T) (*Server, *audit.Manager) {
	t.Helper()
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false
	logger := logging.NewNoopLogger()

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
		nil, tenantManager, rbacManager,
		nil, nil, nil, "", nil,
		auditMgr,
		nil, // No command publisher: fanout is out of scope for push handler unit tests
		nil, // No push store for audit-only push tests
		nil, // No blob store needed
		nil, // Issue #4208: health alert manager
		nil, // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Close(closeCtx)
	})

	return server, auditMgr
}

// TestHandleConfigPush_ValidRequest_Accepted verifies that a valid request
// returns 202 Accepted with a non-empty push_id and status "accepted".
func TestHandleConfigPush_ValidRequest_Accepted(t *testing.T) {
	server := setupTestServer(t)

	req := withAdminPrincipal(newPushRequest(t, validPushPayload()))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.PushID, "push_id must be non-empty")
	assert.Equal(t, "accepted", resp.Status)
}

// TestHandleConfigPush_SucceedsOnNonAuthoritativeNode is the [REQUIRED TEST] for this
// file (Issue #3761, ADR-031 Decision 1): handleConfigPush used to reject with 503
// ("not the leader"), before even reading the body, whenever the serving node held no
// lease-backed leadership. Any-node service means every cluster node accepts the push —
// the shared push store is the serialization point, not leadership — so a valid push
// driven against a real, deliberately non-authoritative *ha.Manager (ClusterMode, no
// lease ever acquired) must be accepted with 202 and a real push_id, exactly as it
// would be on a leader.
func TestHandleConfigPush_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	server := setupTestServer(t)
	server.haManager = newNonAuthoritativeHAManager(t)

	req := withAdminPrincipal(newPushRequest(t, validPushPayload()))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code,
		"push must be accepted regardless of leadership: %s", rec.Body.String())

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.PushID, "push_id must be non-empty on a non-authoritative node")
	assert.Equal(t, "accepted", resp.Status)
}

// TestHandleConfigPush_SucceedsOnAuthoritativeNode is the mirror case: a real,
// deliberately authoritative *ha.Manager (SingleServerMode, the shape every OSS
// single-controller install runs) must also reach the existing push logic unchanged.
func TestHandleConfigPush_SucceedsOnAuthoritativeNode(t *testing.T) {
	server := setupTestServer(t)
	server.haManager = newAuthoritativeHAManager(t)

	req := withAdminPrincipal(newPushRequest(t, validPushPayload()))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code,
		"push must be accepted on an authoritative node: %s", rec.Body.String())
}

// TestHandleConfigPush_MissingFields verifies that omitting any required field
// returns 400 Bad Request with an informative error message.
func TestHandleConfigPush_MissingFields(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		payload push.StewardConfiguration
	}{
		{
			name: "missing config_id",
			payload: push.StewardConfiguration{
				Version:  "1.0.0",
				TenantID: "tenant-abc",
			},
		},
		{
			name: "missing version",
			payload: push.StewardConfiguration{
				ConfigID: "cfg-001",
				TenantID: "tenant-abc",
			},
		},
		{
			name: "missing tenant_id",
			payload: push.StewardConfiguration{
				ConfigID: "cfg-001",
				Version:  "1.0.0",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := setupTestServer(t)

			req := withAdminPrincipal(newPushRequest(t, tt.payload))
			rec := httptest.NewRecorder()

			server.handleConfigPush(rec, req)

			require.Equal(t, http.StatusBadRequest, rec.Code, "expected 400 for %s", tt.name)

			var resp map[string]string
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.Contains(t, resp["error"], "required", "error message must mention required fields")
		})
	}
}

// TestHandleConfigPush_InvalidJSON verifies that a malformed body returns 400
// with an appropriate error message.
func TestHandleConfigPush_InvalidJSON(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/config/push",
		bytes.NewBufferString("{not valid json"))
	req.Header.Set("Content-Type", "application/json")
	req = withAdminPrincipal(req)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "invalid request body", resp["error"])
}

// TestHandleConfigPush_RouteRegistered verifies the route is wired into the
// router and that authentication is enforced (no key → 401, not 404).
func TestHandleConfigPush_RouteRegistered(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/config/push", marshalPayload(t, validPushPayload()))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	// No API key supplied → 401, not 404. Route exists.
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleConfigPush_AuditEventEmitted verifies that a successful push on
// the leader records a "config.push.initiated" audit event in the audit store.
func TestHandleConfigPush_AuditEventEmitted(t *testing.T) {
	server, auditMgr := setupPushServer(t)

	payload := validPushPayload()
	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code)

	// Flush the async audit write queue before querying the store.
	require.NoError(t, auditMgr.Flush(context.Background()))

	entries, err := auditMgr.QueryEntries(context.Background(), &business.AuditFilter{
		Actions: []string{"config.push.initiated"},
	})
	require.NoError(t, err)
	require.Len(t, entries, 1, "expected exactly one config.push.initiated audit entry")
	assert.Equal(t, payload.TenantID, entries[0].TenantID)
	assert.Equal(t, "config.push.initiated", entries[0].Action)
	assert.Equal(t, "api-key:"+payload.TenantID, entries[0].UserID, "audit event must name the authenticated principal")
	assert.NotEqual(t, audit.SystemUserID, entries[0].UserID)
	assert.Equal(t, business.AuditUserTypeAPI, entries[0].UserType)
}

// syncedControlPlane is a real ControlPlaneProvider for handler-level fanout tests.
// It records steward IDs from SendCommand calls and signals a WaitGroup so tests
// can synchronize with the fire-and-forget goroutine.
type syncedControlPlane struct {
	mu       sync.Mutex
	received []string
	cmdIDs   map[string]string // steward ID -> Command.ID last received
	allIDs   map[string][]string
	wg       sync.WaitGroup
}

// CommandIDsFor returns every Command.ID the given steward received.
func (c *syncedControlPlane) CommandIDsFor(stewardID string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.allIDs[stewardID]...)
}

// CommandIDFor returns the Command.ID the given steward last received.
func (c *syncedControlPlane) CommandIDFor(stewardID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cmdIDs[stewardID]
}

func (c *syncedControlPlane) ReceivedIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.received))
	copy(out, c.received)
	return out
}

func (c *syncedControlPlane) Name() string      { return "synced-recording" }
func (c *syncedControlPlane) IsConnected() bool { return true }

func (c *syncedControlPlane) Initialize(_ context.Context, _ map[string]interface{}) error {
	return nil
}
func (c *syncedControlPlane) Start(_ context.Context) error { return nil }
func (c *syncedControlPlane) Stop(_ context.Context) error  { return nil }

func (c *syncedControlPlane) SendCommand(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
	defer c.wg.Done()
	c.mu.Lock()
	c.received = append(c.received, cmd.Command.StewardID)
	if c.cmdIDs == nil {
		c.cmdIDs = make(map[string]string)
	}
	c.cmdIDs[cmd.Command.StewardID] = cmd.Command.ID
	if c.allIDs == nil {
		c.allIDs = make(map[string][]string)
	}
	c.allIDs[cmd.Command.StewardID] = append(c.allIDs[cmd.Command.StewardID], cmd.Command.ID)
	c.mu.Unlock()
	return nil
}

func (c *syncedControlPlane) FanOutCommand(_ context.Context, _ *controlplaneTypes.SignedCommand, _ []string) (*controlplaneTypes.FanOutResult, error) {
	return nil, fmt.Errorf("FanOutCommand must not be called; route via SendCommand through TriggerConfigSync")
}

func (c *syncedControlPlane) SubscribeCommands(_ context.Context, _ string, _ controlplaneInterfaces.CommandHandler) error {
	return nil
}

func (c *syncedControlPlane) PublishEvent(_ context.Context, _ *controlplaneTypes.Event) error {
	return nil
}

func (c *syncedControlPlane) SubscribeEvents(_ context.Context, _ *controlplaneTypes.EventFilter, _ controlplaneInterfaces.EventHandler) error {
	return nil
}

func (c *syncedControlPlane) SendHeartbeat(_ context.Context, _ *controlplaneTypes.Heartbeat) error {
	return nil
}

func (c *syncedControlPlane) SubscribeHeartbeats(_ context.Context, _ controlplaneInterfaces.HeartbeatHandler) error {
	return nil
}

func (c *syncedControlPlane) GetStats(_ context.Context) (*controlplaneTypes.ControlPlaneStats, error) {
	return &controlplaneTypes.ControlPlaneStats{}, nil
}

func (c *syncedControlPlane) Reconnect(_ context.Context) error { return nil }

// registerActiveSteward registers a steward with the given tenantID and
// immediately transitions it to "active" status via a heartbeat, matching
// the real steward lifecycle. Returns the controller-assigned steward ID.
func registerActiveSteward(t *testing.T, svc *service.ControllerService, dnaID string, tenantID string) string {
	t.Helper()
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
	resp, err := svc.AcceptRegistration(ctx, &ctrlproto.RegisterRequest{
		Version:    "1.0.0",
		InitialDna: &common.DNA{Id: dnaID},
	})
	require.NoError(t, err)
	require.NotEmpty(t, resp.StewardId, "AcceptRegistration must return a generated steward ID")
	_, err = svc.ProcessHeartbeat(ctx, &ctrlproto.HeartbeatRequest{
		StewardId: resp.StewardId,
		Status:    "active",
	})
	require.NoError(t, err)
	return resp.StewardId
}

// makeSyncedPublisher creates a real commands.Publisher backed by the synced control plane.
func makeSyncedPublisher(t *testing.T, cp *syncedControlPlane) *commands.Publisher {
	t.Helper()
	pub, err := commands.New(&commands.Config{
		ControlPlane: cp,
		Signer:       nil,
		Logger:       logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	return pub
}

// TestHandleConfigPush_FanoutNoActiveStewards verifies that when commandPublisher is
// wired but no active stewards exist, the handler still returns 202 and no SendCommand
// calls are dispatched.
func TestHandleConfigPush_FanoutNoActiveStewards(t *testing.T) {
	server := setupTestServer(t)

	cp := &syncedControlPlane{}
	server.commandPublisher = makeSyncedPublisher(t, cp)

	payload := validPushPayload()
	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code)
	// No active stewards → Fanout skips all → no SendCommand calls.
	// cp.received is never written by the goroutine, so this read is race-free.
	assert.Empty(t, cp.ReceivedIDs())
}

// TestHandleConfigPush_FanoutToActiveStewards verifies that when commandPublisher is
// wired and an active steward exists in the push's tenant, the fire-and-forget
// goroutine dispatches TriggerConfigSync (via SendCommand) to that steward.
func TestHandleConfigPush_FanoutToActiveStewards(t *testing.T) {
	server := setupTestServer(t)

	cp := &syncedControlPlane{}
	server.commandPublisher = makeSyncedPublisher(t, cp)

	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "fanout-dna-1", payload.TenantID)

	// Expect exactly one TriggerConfigSync call (one active steward).
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code)

	// Wait for the fire-and-forget goroutine to deliver to the active steward.
	cp.wg.Wait()

	assert.ElementsMatch(t, []string{stewardID}, cp.ReceivedIDs())
}

// newConfigStoreWriterProvider builds a real SQLite-backed entity-graph provider
// and a real configstore.Writer over it, wires the writer into the server via
// SetConfigStoreWriter, and returns the provider so the test can query it. No
// mocks: the writer records desired-state observations into a live SQLite store.
func newConfigStoreWriterProvider(t *testing.T, server *Server) *sqliteprovider.SQLiteEntityGraphProvider {
	t.Helper()
	p, err := sqliteprovider.NewSQLiteEntityGraphProvider(filepath.Join(t.TempDir(), "eg.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	w, err := configstorewriter.New(p)
	require.NoError(t, err)
	server.SetConfigStoreWriter(w)
	return p
}

// TestHandleConfigPush_ConfigStoreWriterIngestsDesiredState verifies the happy
// path of the egConfigstoreWriter block: with a real SQLite-backed writer wired
// via SetConfigStoreWriter, a successful push records a desired-state observation
// for each targeted steward's EID, retrievable via GetDesiredState with the
// config revision carried by the push.
func TestHandleConfigPush_ConfigStoreWriterIngestsDesiredState(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	p := newConfigStoreWriterProvider(t, server)

	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "eg-ingest-dna-1", payload.TenantID)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code)

	// Ingest is synchronous (runs before the 202 response), so the desired-state
	// observation is already durable in the entity graph for the targeted steward.
	eid, err := egtypes.NewEID("cfgms", "controller", stewardID)
	require.NoError(t, err)

	ds, err := p.GetDesiredState(context.Background(), eid)
	require.NoError(t, err)
	require.NotNil(t, ds, "desired-state observation must be recorded for the targeted steward")
	assert.Equal(t, payload.Version, ds.ConfigRevision,
		"desired-state ConfigRevision must match the pushed config version")
}

// TestHandleConfigPush_ConfigStoreWriterFailureDoesNotBlock verifies the
// best-effort error path: when the wired writer's Ingest fails, the failure is
// swallowed (logged as a warning) and the push still returns 202 Accepted. The
// failure is produced by a real closed-store provider, not a mock.
func TestHandleConfigPush_ConfigStoreWriterFailureDoesNotBlock(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)

	p, err := sqliteprovider.NewSQLiteEntityGraphProvider(filepath.Join(t.TempDir(), "eg.db"))
	require.NoError(t, err)
	w, err := configstorewriter.New(p)
	require.NoError(t, err)
	// Close the underlying store so every Ingest attempt fails against a real,
	// non-mock provider whose database connection is gone.
	require.NoError(t, p.Close())
	server.SetConfigStoreWriter(w)

	payload := validPushPayload()
	registerActiveSteward(t, server.controllerService, "eg-fail-dna-1", payload.TenantID)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	// The Ingest failure must not block the push.
	require.Equal(t, http.StatusAccepted, rec.Code)
}

// TestHandleConfigPush_PersistenceRecord verifies that a successful push request
// creates a PushRecord with status in_progress in the push store before fan-out
// begins. No commandPublisher is wired so the goroutine never runs and the record
// stays in_progress — confirming durable capture regardless of delivery state.
func TestHandleConfigPush_PersistenceRecord(t *testing.T) {
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false
	logger := logging.NewNoopLogger()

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

	pushStore := storageManager.GetPushStore()
	require.NotNil(t, pushStore, "push store must be available from test storage")

	server, err := New(
		cfg, logger, controllerService, configService, nil, rbacService,
		nil, tenantManager, rbacManager,
		nil, nil, nil, "", nil,
		auditMgr,
		nil,       // No command publisher: goroutine never runs, record stays in_progress
		pushStore, // Wire real push store
		nil,       // No blob store needed
		nil,       // Issue #4208: health alert manager
		nil,       // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Close(closeCtx)
	})

	payload := validPushPayload()
	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code)

	// The push record must be durably written before the handler returns 202.
	// No commandPublisher means the goroutine never runs, so the record
	// remains in_progress — exactly what GetPendingPushes returns.
	ctx := context.Background()
	pending, err := pushStore.GetPendingPushes(ctx)
	require.NoError(t, err)
	require.Len(t, pending, 1, "expected exactly one in_progress push record")

	record := pending[0]
	assert.Equal(t, business.PushStatusInProgress, record.Status)
	assert.Equal(t, payload.ConfigID, record.ConfigID)
	assert.Equal(t, payload.TenantID, record.TenantID)
	assert.Equal(t, payload.Version, record.Version)
	assert.NotEmpty(t, record.ID)
	assert.NotEmpty(t, record.Data, "push record must have marshalled payload for replay")
	assert.Equal(t, "api-key:"+payload.TenantID, record.InitiatedBy, "push record must name the initiating principal")

	require.NoError(t, auditMgr.Flush(ctx))
	entries, err := auditMgr.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"config.push.initiated"}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, record.InitiatedBy, entries[0].UserID)
}

// failingControlPlane is a ControlPlaneProvider whose SendCommand always returns an error,
// enabling tests that verify the PushStatusFailed branch in the fan-out goroutine.
type failingControlPlane struct {
	syncedControlPlane
	sendErr error
}

func (c *failingControlPlane) SendCommand(_ context.Context, _ *controlplaneTypes.SignedCommand) error {
	defer c.wg.Done()
	return c.sendErr
}

// syncedPushStore wraps a real PushStore and signals statusUpdated after each
// UpdatePushStatus call has committed to the underlying store. The fan-out
// goroutine calls UpdatePushStatus as its final action (after SendCommand →
// wg.Done fires), so tests that assert on the terminal record status must block
// on this signal — not on the control plane's WaitGroup, which unblocks too early.
// This replaces the prohibited time.Sleep polling loop with a deterministic
// completion primitive tied to the exact write the test is asserting on.
type syncedPushStore struct {
	business.PushStore
	statusUpdated chan struct{}
}

func newSyncedPushStore(inner business.PushStore) *syncedPushStore {
	return &syncedPushStore{
		PushStore:     inner,
		statusUpdated: make(chan struct{}, 1),
	}
}

// UpdatePushStatus delegates to the wrapped store, then signals statusUpdated
// after the write returns so a waiting test observes the committed final state.
// The buffered channel plus non-blocking send means callers that never drain it
// (tests that don't assert on status) are unaffected.
func (s *syncedPushStore) UpdatePushStatus(ctx context.Context, id string, status business.PushStatus) error {
	err := s.PushStore.UpdatePushStatus(ctx, id, status)
	select {
	case s.statusUpdated <- struct{}{}:
	default:
	}
	return err
}

// waitForStatusUpdate blocks until the fan-out goroutine's UpdatePushStatus call
// completes, failing the test on timeout. Deterministic: the signal fires only
// after the underlying store write returns.
func (s *syncedPushStore) waitForStatusUpdate(t *testing.T) {
	t.Helper()
	select {
	case <-s.statusUpdated:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fan-out goroutine to update push status")
	}
}

// makePushServerWithStore creates a test server wired with both a command publisher
// and a real push store so that the fan-out goroutine's UpdatePushStatus paths can be exercised.
// The returned store is a syncedPushStore wrapping the real store; tests that assert on
// the terminal push status use waitForStatusUpdate to synchronize with the goroutine.
func makePushServerWithStore(t *testing.T, cp controlplaneInterfaces.ControlPlaneProvider) (*Server, *syncedPushStore) {
	t.Helper()
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false
	logger := logging.NewNoopLogger()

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

	rawPushStore := storageManager.GetPushStore()
	require.NotNil(t, rawPushStore)
	pushStore := newSyncedPushStore(rawPushStore)

	pub, err := commands.New(&commands.Config{ControlPlane: cp, Signer: nil, Logger: logger})
	require.NoError(t, err)

	server, err := New(
		cfg, logger, controllerService, configService, nil, rbacService,
		nil, tenantManager, rbacManager,
		nil, nil, nil, "", nil,
		auditMgr,
		pub,       // real command publisher
		pushStore, // synced push store (wraps the real store, signals on status update)
		nil,       // No blob store needed
		nil,       // Issue #4208: health alert manager
		nil,       // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Close(closeCtx)
	})
	return server, pushStore
}

// TestHandleConfigPush_PersistenceStatusCompleted verifies that when the fan-out goroutine
// succeeds for all active stewards, the push record status is updated to completed.
func TestHandleConfigPush_PersistenceStatusCompleted(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "persist-complete-dna-1", payload.TenantID)
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	// Wait for the fire-and-forget goroutine to finish delivery (SendCommand → wg.Done).
	cp.wg.Wait()
	assert.ElementsMatch(t, []string{stewardID}, cp.ReceivedIDs())

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.PushID)

	// UpdatePushStatus runs after wg.Done() inside the goroutine. Block on the
	// push store's completion signal so the terminal status write has committed
	// before we assert — no sleep-based polling.
	pushStore.waitForStatusUpdate(t)

	ctx := context.Background()
	updated, err := pushStore.GetPush(ctx, resp.PushID)
	require.NoError(t, err)
	assert.Equal(t, business.PushStatusCompleted, updated.Status,
		"push record must be marked completed after successful fan-out delivery")

	// Now that UpdatePushStatus has completed, no in_progress records should remain.
	pending, err := pushStore.GetPendingPushes(ctx)
	require.NoError(t, err)
	assert.Empty(t, pending, "no in_progress records should remain after successful delivery")
}

// TestHandleConfigPush_RecordCarriesTargetedStewardIDs verifies that the push
// record persisted by handleConfigPush names exactly the stewards it targeted,
// so a resumed push can be scoped to them. A steward in another tenant is
// registered and must not appear.
func TestHandleConfigPush_RecordCarriesTargetedStewardIDs(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	payload := validPushPayload()
	targetID := registerActiveSteward(t, server.controllerService, "targets-dna-1", payload.TenantID)
	otherID := registerActiveSteward(t, server.controllerService, "targets-dna-2", payload.TenantID+"-other")
	require.NotEqual(t, targetID, otherID)
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)
	cp.wg.Wait()
	pushStore.waitForStatusUpdate(t)

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	record, err := pushStore.GetPush(context.Background(), resp.PushID)
	require.NoError(t, err)
	assert.Equal(t, []string{targetID}, record.TargetStewardIDs,
		"push record must carry exactly the targeted steward IDs")
}

// TestHandleConfigPush_PersistenceStatusFailed verifies that when the fan-out goroutine
// fails for all targeted stewards, the push record status is updated to failed.
func TestHandleConfigPush_PersistenceStatusFailed(t *testing.T) {
	cp := &failingControlPlane{
		syncedControlPlane: syncedControlPlane{},
		sendErr:            fmt.Errorf("simulated delivery failure"),
	}
	server, pushStore := makePushServerWithStore(t, cp)

	payload := validPushPayload()
	// Register an active steward so the fanout targets it and fails.
	registerActiveSteward(t, server.controllerService, "persist-fail-dna-1", payload.TenantID)
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	// Wait for the goroutine to attempt delivery and update the status.
	cp.wg.Wait()

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.PushID)

	// Block on the push store's completion signal so the terminal status write
	// has committed before we assert — no sleep-based polling.
	pushStore.waitForStatusUpdate(t)

	ctx := context.Background()
	updated, err := pushStore.GetPush(ctx, resp.PushID)
	require.NoError(t, err)
	assert.Equal(t, business.PushStatusFailed, updated.Status,
		"push record must be marked failed when all targeted stewards fail delivery")
}

// ---------------------------------------------------------------------------
// Delivery-outbox tests (Issue #3757, ADR-031 Decision 2)
// ---------------------------------------------------------------------------

// makePushServerWithCommandStore creates a test server wired with a real command
// publisher and a real (SQLite-backed, non-mocked) CommandStore, so the durable
// per-steward delivery rows created by handleConfigPush can be read back and
// asserted on directly.
func makePushServerWithCommandStore(t *testing.T, cp controlplaneInterfaces.ControlPlaneProvider) (*Server, business.CommandStore) {
	t.Helper()
	return makeLoggedPushServerWithCommandStore(t, cp, logging.NewNoopLogger())
}

// makeLoggedPushServerWithCommandStore is makePushServerWithCommandStore with a logger of
// the test. New starts goroutines that read the server's logger, so setting it on the
// finished server is a data race.
func makeLoggedPushServerWithCommandStore(t *testing.T, cp controlplaneInterfaces.ControlPlaneProvider, logger logging.Logger) (*Server, business.CommandStore) {
	t.Helper()
	cfg := testConfig(t)
	cfg.Certificate.EnableCertManagement = false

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

	commandStore := storageManager.GetCommandStore()
	require.NotNil(t, commandStore)

	pub, err := commands.New(&commands.Config{ControlPlane: cp, Signer: nil, Logger: logger})
	require.NoError(t, err)

	server, err := New(
		cfg, logger, controllerService, configService, nil, rbacService,
		nil, tenantManager, rbacManager,
		nil, nil, nil, "", nil,
		auditMgr,
		pub,                           // real command publisher
		storageManager.GetPushStore(), // real push store
		nil,                           // No blob store needed
		nil,                           // Issue #4208: health alert manager
		nil,                           // Issue #4208: health trace manager
	)
	require.NoError(t, err)
	server.SetCommandStore(commandStore)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Close(closeCtx)
	})
	return server, commandStore
}

// TestHandleConfigPush_DeliveryRecordsCreated verifies that handleConfigPush
// creates a durable, trackable delivery record for each targeted steward and
// that the response references it (Issue #3757 AC: "API responses for
// steward-directed writes reference the trackable delivery record instead of a
// bare status: stored").
func TestHandleConfigPush_DeliveryRecordsCreated(t *testing.T) {
	cp := &syncedControlPlane{}
	server, commandStore := makePushServerWithCommandStore(t, cp)

	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "delivery-dna-1", payload.TenantID)
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 1, "response must reference one delivery record for the one targeted steward")
	assert.Equal(t, stewardID, resp.Deliveries[0].StewardID)
	assert.NotEmpty(t, resp.Deliveries[0].CommandID)

	// The referenced delivery record must be durably readable, independent of
	// the HTTP response — this is the "trackable" part of the acceptance criterion.
	got, err := commandStore.GetCommandRecord(context.Background(), resp.Deliveries[0].CommandID)
	require.NoError(t, err)
	assert.Equal(t, stewardID, got.StewardID)
	assert.Equal(t, payload.TenantID, got.TenantID)
}

// TestHandleConfigPush_DeliveryRecordMarkedSentSynchronously proves the
// detached fire-and-forget goroutine is gone (Issue #3757 required test): by
// the time handleConfigPush returns — with no cp.wg.Wait() or any other
// synchronization — the delivery record for a steward whose SendCommand
// succeeded already says that it was sent and waits for the steward, and so
// does the response. Under the old detached
// goroutine, this same assertion made immediately after the handler returns
// would be racy at best (the goroutine has not necessarily run yet); the new
// synchronous fan-out makes it deterministic.
func TestHandleConfigPush_DeliveryRecordMarkedSentSynchronously(t *testing.T) {
	cp := &syncedControlPlane{}
	server, commandStore := makePushServerWithCommandStore(t, cp)

	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "delivery-sync-dna-1", payload.TenantID)
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 1)

	// No wait, no synchronization — the handler must have already driven this
	// to completion synchronously before writing the response.
	got, err := commandStore.GetCommandRecord(context.Background(), resp.Deliveries[0].CommandID)
	require.NoError(t, err)
	assert.Equal(t, business.DeliveryStatusPending, got.DeliveryStatus)
	assert.Equal(t, business.DeliveryDetailSentAwaitingSteward, got.DeliveryDetail)
	assert.Equal(t, "pending", resp.Deliveries[0].Status)
	assert.Equal(t, business.DeliveryDetailSentAwaitingSteward, resp.Deliveries[0].Detail)
	assert.ElementsMatch(t, []string{stewardID}, cp.ReceivedIDs())
}

// TestHandleConfigPush_DeliveryRecordFailedAttemptStaysPending verifies that a
// failed transport attempt records a code for the failure but leaves the row
// pending (not terminally failed) so it drains on the steward's next
// reconnect — ADR-031 Decision 2/3: "the outbox row is the guarantee under the
// fast path."
func TestHandleConfigPush_DeliveryRecordFailedAttemptStaysPending(t *testing.T) {
	cp := &failingControlPlane{
		syncedControlPlane: syncedControlPlane{},
		sendErr:            fmt.Errorf("simulated delivery failure"),
	}
	server, commandStore := makePushServerWithCommandStore(t, cp)

	payload := validPushPayload()
	registerActiveSteward(t, server.controllerService, "delivery-fail-dna-1", payload.TenantID)
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 1)

	got, err := commandStore.GetCommandRecord(context.Background(), resp.Deliveries[0].CommandID)
	require.NoError(t, err)
	assert.Equal(t, business.DeliveryStatusPending, got.DeliveryStatus,
		"a failed transport attempt must leave the row pending for a later drain, not mark it terminally failed")
	assert.Equal(t, "send_failed", got.DeliveryDetail, "a code, never the transport's own text")
	assert.Equal(t, got.DeliveryDetail, resp.Deliveries[0].Detail)
}

// TestHandleConfigPush_DeliveryRecordsAtomicAcrossFanout verifies that when
// multiple stewards are targeted, every one of them gets a durable delivery
// row from the single CreateCommandRecords call — proving the batch commits
// as one fact rather than a partial set (Issue #3757 required test:
// transactional atomicity at the handler's call site; the storage-layer
// all-or-nothing guarantee itself is proven directly in
// pkg/storage/providers/database and sqlite command_store_test.go).
func TestHandleConfigPush_DeliveryRecordsAtomicAcrossFanout(t *testing.T) {
	cp := &syncedControlPlane{}
	server, commandStore := makePushServerWithCommandStore(t, cp)

	payload := validPushPayload()
	stewardA := registerActiveSteward(t, server.controllerService, "delivery-multi-a", payload.TenantID)
	stewardB := registerActiveSteward(t, server.controllerService, "delivery-multi-b", payload.TenantID)
	cp.wg.Add(2)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 2, "both targeted stewards must have a delivery record")

	gotStewardIDs := make([]string, 0, 2)
	for _, d := range resp.Deliveries {
		_, err := commandStore.GetCommandRecord(context.Background(), d.CommandID)
		require.NoError(t, err, "every referenced delivery record must actually exist")
		gotStewardIDs = append(gotStewardIDs, d.StewardID)
	}
	assert.ElementsMatch(t, []string{stewardA, stewardB}, gotStewardIDs)
}

// --- Selector targeting + tenant isolation tests (Issue #2366 ACs) ---

// TestHandleConfigPush_EmptySelector verifies that a request with an empty
// selector is rejected with 400 — there is no implicit "all" default.
func TestHandleConfigPush_EmptySelector(t *testing.T) {
	server := setupTestServer(t)

	body := configPushRequest{
		Selector: "", // explicitly empty
		StewardConfiguration: push.StewardConfiguration{
			ConfigID: "cfg-001",
			Version:  "1.0.0",
			TenantID: "tenant-abc",
		},
	}
	req := withAdminPrincipal(newPushRequest(t, body))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Contains(t, resp["error"], "selector is required")
}

// TestHandleConfigPush_MissingPrincipal verifies that a request without an
// authenticated principal is rejected with 401.
func TestHandleConfigPush_MissingPrincipal(t *testing.T) {
	server := setupTestServer(t)

	// No principal injected into context.
	req := newPushRequest(t, validPushPayload())
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleConfigPush_TenantCallerCrosstenantRejected verifies that a
// tenant-scoped caller submitting a cfg.TenantID different from their own is
// rejected with 403, and no push record or fan-out is produced.
func TestHandleConfigPush_TenantCallerCrosstenantRejected(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	payload := validPushPayload() // TenantID = "tenant-abc"
	// Caller belongs to "tenant-other" — different from cfg.TenantID "tenant-abc".
	req := withScopedPrincipal(newPushRequest(t, payload), "tenant-other")
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Contains(t, resp["error"], "tenant")

	// No push record must have been created.
	ctx := context.Background()
	pending, err := pushStore.GetPendingPushes(ctx)
	require.NoError(t, err)
	assert.Empty(t, pending, "403 must not produce a push record")

	// No fan-out must have been triggered.
	assert.Empty(t, cp.ReceivedIDs(), "403 must not trigger fan-out")
}

// TestHandleConfigPush_AdminCallerTenantScoped verifies that an admin caller
// (TenantID == "") pushing a config labelled with "tenant-a" reaches ONLY
// tenant-a stewards — never stewards from another tenant.
func TestHandleConfigPush_AdminCallerTenantScoped(t *testing.T) {
	cp := &syncedControlPlane{}
	server, _ := makePushServerWithStore(t, cp)

	// Register one steward in each tenant.
	stewardA := registerActiveSteward(t, server.controllerService, "admin-scope-dna-a", "tenant-a")
	registerActiveSteward(t, server.controllerService, "admin-scope-dna-b", "tenant-b")

	// Admin push targets only "tenant-a" stewards.
	payload := configPushRequest{
		Selector: "all",
		StewardConfiguration: push.StewardConfiguration{
			ConfigID: "cfg-admin-scope",
			Version:  "1.0.0",
			TenantID: "tenant-a",
		},
	}

	// Exactly one steward (stewardA) should receive a SendCommand.
	cp.wg.Add(1)

	req := withAdminPrincipal(newPushRequest(t, payload))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	cp.wg.Wait()

	received := cp.ReceivedIDs()
	assert.ElementsMatch(t, []string{stewardA}, received,
		"admin push must reach only the tenant-a steward, not tenant-b")
}

// TestHandleConfigPush_FanoutTenantIsolation verifies that a steward belonging
// to a different tenant, or excluded by the selector, never receives
// SendCommand / TriggerConfigSync.
func TestHandleConfigPush_FanoutTenantIsolation(t *testing.T) {
	cp := &syncedControlPlane{}
	server, _ := makePushServerWithStore(t, cp)

	payload := validPushPayload() // TenantID = "tenant-abc"

	// Register target steward (matching tenant).
	stewardTarget := registerActiveSteward(t, server.controllerService, "isolation-dna-target", payload.TenantID)
	// Register non-target steward (different tenant — must NOT receive command).
	stewardOther := registerActiveSteward(t, server.controllerService, "isolation-dna-other", "tenant-other")

	// Expect exactly one SendCommand call (only the matching-tenant steward).
	cp.wg.Add(1)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	cp.wg.Wait()

	received := cp.ReceivedIDs()
	assert.ElementsMatch(t, []string{stewardTarget}, received,
		"fan-out must reach only the tenant-matched steward")
	assert.NotContains(t, received, stewardOther,
		"steward from a different tenant must never receive SendCommand")
}

// TestHandleConfigPush_ExplicitTenantPrefix_OutsideSubtreeRejected verifies that
// a selector carrying an explicit tenant-path prefix outside the config's tenant
// subtree is rejected with 403. An admin caller passes
// the earlier caller-vs-cfg.TenantID auth check, so execution reaches the selector
// prefix check — which the existing TestHandleConfigPush_TenantCallerCrosstenantRejected
// never does (it is rejected at the earlier auth gate).
func TestHandleConfigPush_ExplicitTenantPrefix_OutsideSubtreeRejected(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)
	seedTenantTree(t, server)

	body := configPushRequest{
		Selector: "msp-b/all",
		StewardConfiguration: push.StewardConfiguration{
			ConfigID: "cfg-001",
			Version:  "1.0.0",
			TenantID: "msp-a",
		},
	}
	// Admin caller passes the caller-vs-cfg auth check, reaching the prefix branch.
	req := withAdminPrincipal(newPushRequest(t, body))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Contains(t, resp["error"], "outside config tenant subtree")

	// The 403 prefix rejection must short-circuit before persistence and fan-out.
	pending, err := pushStore.GetPendingPushes(context.Background())
	require.NoError(t, err)
	assert.Empty(t, pending, "403 prefix rejection must not create a push record")
	assert.Empty(t, cp.ReceivedIDs(), "403 prefix rejection must not trigger fan-out")
}

// TestHandleConfigPush_ExplicitTenantPrefix_ScopesToSubtree verifies that a valid
// in-subtree tenant-path prefix narrows fan-out to the named tenant's subtree,
// reaching its steward and excluding a sibling sub-tenant under the same config
// tenant.
func TestHandleConfigPush_ExplicitTenantPrefix_ScopesToSubtree(t *testing.T) {
	t.Parallel()
	cp := &syncedControlPlane{}
	server, _ := makePushServerWithStore(t, cp)
	seedTenantTree(t, server)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "client-2", ParentID: "msp-a"})
	require.NoError(t, err)

	// Two active stewards under sibling sub-tenants of msp-a.
	inScope := registerActiveSteward(t, server.controllerService, "push-prefix-c1", "client-1")
	registerActiveSteward(t, server.controllerService, "push-prefix-c2", "client-2")

	body := configPushRequest{
		Selector: "msp-a/client-1/all",
		StewardConfiguration: push.StewardConfiguration{
			ConfigID: "cfg-001",
			Version:  "1.0.0",
			TenantID: "msp-a",
		},
	}

	// Exactly one in-subtree steward should receive a SendCommand.
	cp.wg.Add(1)

	req := withAdminPrincipal(newPushRequest(t, body))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code, "body: %s", rec.Body.String())

	cp.wg.Wait()
	assert.ElementsMatch(t, []string{inScope}, cp.ReceivedIDs(),
		"explicit prefix must scope fan-out to msp-a/client-1, excluding sibling client-2")
}

// newPushBoundaryServer returns a server over the seedTenantTree hierarchy with every
// store a config push writes to, and a crossing store.
func newPushBoundaryServer(t *testing.T, cp *syncedControlPlane) (*Server, business.CommandStore, *sqliteprovider.SQLiteEntityGraphProvider) {
	t.Helper()
	server, commandStore := makePushServerWithCommandStore(t, cp)
	wireCrossingStore(t, server)
	seedTenantTree(t, server)
	return server, commandStore, newConfigStoreWriterProvider(t, server)
}

// pushPayloadFor is validPushPayload labelled with tenantID.
func pushPayloadFor(tenantID, selector string) configPushRequest {
	payload := validPushPayload()
	payload.TenantID = tenantID
	payload.Selector = selector
	return payload
}

// requirePushAccepted posts req and asserts a 202 whose deliveries, commands sent and
// desired-state observations cover exactly the wanted stewards.
func requirePushAccepted(t *testing.T, server *Server, cp *syncedControlPlane, graph *sqliteprovider.SQLiteEntityGraphProvider, req *http.Request, want ...string) {
	t.Helper()
	// One spare: a send to an unwanted steward must fail an assertion, not panic Done.
	cp.wg.Add(len(want) + 1)
	rec := httptest.NewRecorder()
	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	delivered := make([]string, 0, len(resp.Deliveries))
	for _, d := range resp.Deliveries {
		delivered = append(delivered, d.StewardID)
	}
	assert.ElementsMatch(t, want, delivered)
	assert.ElementsMatch(t, want, cp.ReceivedIDs())
	for _, id := range want {
		assert.True(t, hasDesiredState(t, graph, id), "steward %s has no desired-state observation", id)
	}
}

func hasDesiredState(t *testing.T, graph *sqliteprovider.SQLiteEntityGraphProvider, stewardID string) bool {
	t.Helper()
	eid, err := egtypes.NewEID("cfgms", "controller", stewardID)
	require.NoError(t, err)
	state, err := graph.GetDesiredState(context.Background(), eid)
	require.NoError(t, err)
	return state != nil
}

// TestHandleConfigPush_RootWithoutCrossingRefusedForMatchedClientSteward proves that the
// tenant of each matched steward is decided, not only the config's label: the push is
// refused as a whole, before anything is written or sent.
func TestHandleConfigPush_RootWithoutCrossingRefusedForMatchedClientSteward(t *testing.T) {
	t.Parallel()
	for _, selector := range []string{"all", "root/all", "id:client"} {
		t.Run(selector, func(t *testing.T) {
			cp := &syncedControlPlane{}
			server, commandStore, graph := newPushBoundaryServer(t, cp)
			rootSteward := registerActiveSteward(t, server.controllerService, "boundary-root", testRootTenantID)
			clientSteward := registerActiveSteward(t, server.controllerService, "boundary-client", "client-1")
			// A send must fail the assertions below, not panic the wait group.
			cp.wg.Add(2)
			if selector == "id:client" {
				selector = "id:" + clientSteward
			}

			payload := pushPayloadFor(testRootTenantID, selector)
			req := asRootOperator(newPushRequest(t, payload), boundRootOperator("push-op"), nil)
			rec := httptest.NewRecorder()
			server.handleConfigPush(rec, req)
			assertCrossingChallenge(t, rec, "msp-a")

			assertNothingPushed(t, server, cp, commandStore, graph, payload, rootSteward, clientSteward)
		})
	}
}

// assertNothingPushed asserts that a refused push of payload left no push record,
// delivery row, desired state or audit event, and that nothing was sent.
func assertNothingPushed(t *testing.T, server *Server, cp *syncedControlPlane, commandStore business.CommandStore, graph *sqliteprovider.SQLiteEntityGraphProvider, payload configPushRequest, stewardIDs ...string) {
	t.Helper()
	ctx := context.Background()
	pushes, err := server.pushStore.ListPushesByConfigID(ctx, payload.ConfigID, payload.TenantID)
	require.NoError(t, err)
	assert.Empty(t, pushes, "a refused push must leave no push record")
	for _, id := range stewardIDs {
		rows, err := commandStore.ListCommandsByDevice(ctx, id)
		require.NoError(t, err)
		assert.Empty(t, rows, "a refused push must leave no delivery row")
		assert.False(t, hasDesiredState(t, graph, id), "a refused push must write no desired state")
	}
	assert.Empty(t, cp.ReceivedIDs(), "a refused push must send nothing")

	require.NoError(t, server.auditManager.Flush(ctx))
	events, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{
		TenantID: payload.TenantID,
		Actions:  []string{"config.push.initiated"},
	})
	require.NoError(t, err)
	assert.Empty(t, events, "a refused push must not be audited as initiated")
}

// registerStewardMovedByPeer registers a steward of the root tenant on this node and
// writes the steward record that a move to client-1 through a peer node leaves. This
// node's registry entry keeps the root tenant.
func registerStewardMovedByPeer(t *testing.T, server *Server, store business.StewardStore, dnaID string) string {
	t.Helper()
	server.SetStewardStore(store)
	server.controllerService.SetStewardStore(store)
	id := registerActiveSteward(t, server.controllerService, dnaID, testRootTenantID)
	// With no record yet, the tenant that is read is the one of the entry.
	info, ok := server.controllerService.GetStewardInfo(id)
	require.True(t, ok)
	require.Equal(t, testRootTenantID, info.TenantID, "precondition: this node's entry holds the former tenant")
	seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: "client-1", Status: business.StewardStatusActive})
	return id
}

// TestHandleConfigPush_StewardMovedThroughPeerNode: another controller node moved the
// steward to a client tenant, so only its record names that tenant. The push is judged
// on the record, and refused when the record cannot be read.
func TestHandleConfigPush_StewardMovedThroughPeerNode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(*testing.T, *Server, business.StewardStore)
		want  func(*testing.T, *httptest.ResponseRecorder)
	}{
		{"no crossing", nil, func(t *testing.T, rec *httptest.ResponseRecorder) {
			assertCrossingChallenge(t, rec, "msp-a")
		}},
		{"steward records unreadable", func(t *testing.T, _ *Server, store business.StewardStore) {
			require.NoError(t, store.Close())
		}, func(t *testing.T, rec *httptest.ResponseRecorder) {
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.JSONEq(t, `{"error":"fleet query failed"}`, rec.Body.String())
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cp := &syncedControlPlane{}
			server, commandStore, graph := newPushBoundaryServer(t, cp)
			store := newTestSQLiteStewardStoreAt(t, filepath.Join(t.TempDir(), "stewards.db"))
			moved := registerStewardMovedByPeer(t, server, store, "peer-moved")
			if tt.setup != nil {
				tt.setup(t, server, store)
			}
			cp.wg.Add(1) // a send must fail an assertion, not panic Done

			payload := pushPayloadFor(testRootTenantID, "all")
			req := asRootOperator(newPushRequest(t, payload), boundRootOperator("push-op"), nil)
			rec := httptest.NewRecorder()
			server.handleConfigPush(rec, req)

			tt.want(t, rec)
			assertNothingPushed(t, server, cp, commandStore, graph, payload, moved)
		})
	}

	t.Run("active crossing", func(t *testing.T) {
		cp := &syncedControlPlane{}
		server, _, graph := newPushBoundaryServer(t, cp)
		store := newTestSQLiteStewardStoreAt(t, filepath.Join(t.TempDir(), "stewards.db"))
		moved := registerStewardMovedByPeer(t, server, store, "peer-moved")
		operator := boundRootOperator("push-op")
		grantCrossing(t, server, operator.ID, "client-1")

		req := asRootOperator(newPushRequest(t, pushPayloadFor(testRootTenantID, "all")), operator, nil)
		requirePushAccepted(t, server, cp, graph, req, moved)
	})
}

// TestFleetQuery_StewardMovedThroughPeerNode: the search behind every fleet selector
// gives the recorded tenant, so each route that passes its matches to
// authorizeFleetTargets judges a steward that moved through a peer node on it.
func TestFleetQuery_StewardMovedThroughPeerNode(t *testing.T) {
	t.Parallel()
	server := wireCrossingStore(t, setupTestServer(t))
	seedTenantTree(t, server)
	store := newTestSQLiteStewardStoreAt(t, filepath.Join(t.TempDir(), "stewards.db"))
	moved := registerStewardMovedByPeer(t, server, store, "peer-moved-query")

	results, err := server.fleetQuery.Search(context.Background(), fleet.Filter{DeviceID: moved})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "client-1", results[0].TenantID)

	rec := httptest.NewRecorder()
	req := asRootOperator(httptest.NewRequest(http.MethodPost, "/api/v1/jobs", nil), boundRootOperator("push-op"), nil)
	assert.False(t, server.authorizeFleetTargets(rec, req, results, "POST /api/v1/jobs"))
	assertCrossingChallenge(t, rec, "msp-a")
}

// TestHandleConfigPush_StewardMovedSinceSearchIsJudgedOnItsCurrentTenant proves that the
// tenant that is judged is that of the steward the push would be sent to, not the one the
// selector search saw.
func TestHandleConfigPush_StewardMovedSinceSearchIsJudgedOnItsCurrentTenant(t *testing.T) {
	t.Parallel()
	cp := &syncedControlPlane{}
	server, commandStore, _ := newPushBoundaryServer(t, cp)
	moved := registerActiveSteward(t, server.controllerService, "moved-client", "client-1")
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
		{ID: moved, TenantID: testRootTenantID, Status: "online"},
	}})
	cp.wg.Add(1)

	req := asRootOperator(newPushRequest(t, pushPayloadFor(testRootTenantID, "all")), boundRootOperator("push-op"), nil)
	rec := httptest.NewRecorder()
	server.handleConfigPush(rec, req)
	assertCrossingChallenge(t, rec, "msp-a")

	rows, err := commandStore.ListCommandsByDevice(context.Background(), moved)
	require.NoError(t, err)
	assert.Empty(t, rows)
	assert.Empty(t, cp.ReceivedIDs())
}

// TestHandleConfigPush_RootWithCrossingReachesMatchedClientSteward proves that an active
// crossing into the matched steward's tenant admits a config labelled with the root tenant.
func TestHandleConfigPush_RootWithCrossingReachesMatchedClientSteward(t *testing.T) {
	t.Parallel()
	cp := &syncedControlPlane{}
	server, _, graph := newPushBoundaryServer(t, cp)
	rootSteward := registerActiveSteward(t, server.controllerService, "crossing-root", testRootTenantID)
	clientSteward := registerActiveSteward(t, server.controllerService, "crossing-client", "client-1")
	operator := boundRootOperator("push-op")
	grantCrossing(t, server, operator.ID, "client-1")

	req := asRootOperator(newPushRequest(t, pushPayloadFor(testRootTenantID, "all")), operator, nil)
	requirePushAccepted(t, server, cp, graph, req, rootSteward, clientSteward)
}

// TestHandleConfigPush_RootReachesOwnStewardsWithoutCrossing proves that a push that
// matches only the root tenant's stewards needs no crossing, while a client steward that
// the selector does not match is present.
func TestHandleConfigPush_RootReachesOwnStewardsWithoutCrossing(t *testing.T) {
	t.Parallel()
	cp := &syncedControlPlane{}
	server, _, graph := newPushBoundaryServer(t, cp)
	rootSteward := registerActiveSteward(t, server.controllerService, "own-root", testRootTenantID)
	registerActiveSteward(t, server.controllerService, "own-client", "client-1")

	payload := pushPayloadFor(testRootTenantID, "id:"+rootSteward)
	req := asRootOperator(newPushRequest(t, payload), boundRootOperator("push-op"), nil)
	requirePushAccepted(t, server, cp, graph, req, rootSteward)
}

// TestHandleConfigPush_TenantCallerReachesChildTenants proves that a tenant-scoped caller
// still reaches its own subtree, child tenants included, and nothing beside it.
func TestHandleConfigPush_TenantCallerReachesChildTenants(t *testing.T) {
	t.Parallel()
	cp := &syncedControlPlane{}
	server, _, graph := newPushBoundaryServer(t, cp)
	mspSteward := registerActiveSteward(t, server.controllerService, "subtree-msp", "msp-a")
	clientSteward := registerActiveSteward(t, server.controllerService, "subtree-client", "client-1")
	registerActiveSteward(t, server.controllerService, "subtree-other", "msp-b")

	req := withScopedPrincipal(newPushRequest(t, pushPayloadFor("msp-a", "all")), "msp-a")
	requirePushAccepted(t, server, cp, graph, req, mspSteward, clientSteward)
}

// --- GET /api/v1/config/push/{id} tests ---

// newGetPushRequest builds a GET /api/v1/config/push/{id} request with the
// push ID already injected as a mux URL variable (for direct handler calls).
func newGetPushRequest(t *testing.T, pushID string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/config/push/"+pushID, nil)
	return mux.SetURLVars(req, map[string]string{"id": pushID})
}

// createPushRecord inserts a push record directly into the store, returning the ID.
// Data is set to a minimal JSON blob to satisfy the NOT NULL column constraint.
func createPushRecord(t *testing.T, store business.PushStore, id, tenantID, configID string) *business.PushRecord {
	t.Helper()
	now := time.Now().UTC()
	rec := &business.PushRecord{
		ID:        id,
		ConfigID:  configID,
		TenantID:  tenantID,
		Version:   "1.0.0",
		Status:    business.PushStatusCompleted,
		Data:      []byte(`{"config_id":"` + configID + `","tenant_id":"` + tenantID + `","version":"1.0.0"}`),
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, store.CreatePush(context.Background(), rec))
	return rec
}

// TestHandleGetConfigPush_NilStoreSends503 verifies that GET /api/v1/config/push/{id}
// returns 503 (not a panic) when the push store is not configured.
func TestHandleGetConfigPush_NilStoreSends503(t *testing.T) {
	server := setupTestServer(t)
	// pushStore is nil in setupTestServer (no store passed to New).

	req := newGetPushRequest(t, "push-does-not-matter")
	// No principal needed — nil-store check fires first.
	rec := httptest.NewRecorder()

	server.handleGetConfigPush(rec, req)

	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Contains(t, resp["error"], "push store not available")
}

// failingGetPushStore wraps a real PushStore and overrides only GetPush to return
// a generic (non-ErrPushNotFound) error, exercising the 500 branch of
// handleGetConfigPush. It is not a mock: every method other than GetPush delegates
// to the wrapped real store, so any unanticipated call still hits a real
// implementation rather than a nil embedded interface.
type failingGetPushStore struct {
	business.PushStore
}

// newFailingGetPushStore wraps a real PushStore so all methods except GetPush
// delegate to a real implementation.
func newFailingGetPushStore(inner business.PushStore) *failingGetPushStore {
	return &failingGetPushStore{PushStore: inner}
}

func (f *failingGetPushStore) GetPush(_ context.Context, _ string) (*business.PushRecord, error) {
	return nil, errors.New("forced push store retrieval failure")
}

// TestHandleGetConfigPush_StorageError_Returns500 verifies that when GetPush
// returns a generic (non-ErrPushNotFound) error, handleGetConfigPush returns 500
// with "failed to retrieve push record" rather than 404 or a panic.
func TestHandleGetConfigPush_StorageError_Returns500(t *testing.T) {
	cp := &syncedControlPlane{}
	server, rawPushStore := makePushServerWithStore(t, cp)
	// Swap in a store whose GetPush always fails with a generic error, wrapping the
	// real store so every other method delegates to a real implementation. The
	// nil-store guard passed (store is non-nil); this exercises the 500 branch.
	server.pushStore = newFailingGetPushStore(rawPushStore)

	req := withAdminPrincipal(newGetPushRequest(t, "push-storage-error"))
	rec := httptest.NewRecorder()

	server.handleGetConfigPush(rec, req)

	require.Equal(t, http.StatusInternalServerError, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "failed to retrieve push record", resp["error"])
}

// TestHandleGetConfigPush_UnknownID404 verifies that an unknown push ID returns 404.
func TestHandleGetConfigPush_UnknownID404(t *testing.T) {
	cp := &syncedControlPlane{}
	server, _ := makePushServerWithStore(t, cp)

	req := withAdminPrincipal(newGetPushRequest(t, "nonexistent-push-id"))
	rec := httptest.NewRecorder()

	server.handleGetConfigPush(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "push not found", resp["error"])
}

// TestHandleGetConfigPush_OwnTenantCanRead verifies that a caller retrieves the
// push record when their tenant matches the record's tenant.
func TestHandleGetConfigPush_OwnTenantCanRead(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	const ownerTenant = "tenant-abc"
	rec := createPushRecord(t, pushStore, "push-readable-001", ownerTenant, "cfg-001")

	req := withScopedPrincipal(newGetPushRequest(t, rec.ID), ownerTenant)
	httpRec := httptest.NewRecorder()

	server.handleGetConfigPush(httpRec, req)

	require.Equal(t, http.StatusOK, httpRec.Code)

	var resp PushStatusResponse
	require.NoError(t, json.Unmarshal(httpRec.Body.Bytes(), &resp))
	assert.Equal(t, rec.ID, resp.PushID)
	assert.Equal(t, ownerTenant, resp.TenantID)
	assert.Equal(t, "cfg-001", resp.ConfigID)
	assert.Equal(t, string(business.PushStatusCompleted), resp.Status)
}

// TestHandleGetConfigPush_CrossTenantReturn404 verifies that a caller from a
// different tenant receives 404 (not 403, not the record) to avoid leaking
// cross-tenant push existence.
func TestHandleGetConfigPush_CrossTenantReturn404(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	const ownerTenant = "tenant-abc"
	rec := createPushRecord(t, pushStore, "push-owned-by-abc", ownerTenant, "cfg-001")

	// Caller belongs to a different tenant.
	req := withScopedPrincipal(newGetPushRequest(t, rec.ID), "tenant-other")
	httpRec := httptest.NewRecorder()

	server.handleGetConfigPush(httpRec, req)

	// Must return 404, not 403, to avoid confirming the push ID exists.
	require.Equal(t, http.StatusNotFound, httpRec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(httpRec.Body.Bytes(), &resp))
	assert.Equal(t, "push not found", resp["error"])
}

// ── [REQUIRED TEST] Session-principal cross-tenant isolation (Issue #3143) ───────

// withSessionPrincipal injects a web-session principal exactly as
// authenticationMiddleware builds it (middleware.go webPrincipal block): GlobalScope
// is hardcoded true regardless of the account's real scope, while TenantID carries the
// session's tenant. Any handler that gates cross-tenant access on GlobalScope instead
// of the tenant subtree is bypassed by this principal.
func withSessionPrincipal(req *http.Request, tenantID string) *http.Request {
	p := &Principal{
		ID:          "web-acct:" + tenantID,
		Name:        "web-session:" + tenantID,
		Assurance:   session.AssuranceBasic,
		GlobalScope: true,
		TenantID:    tenantID,
	}
	ctx := context.WithValue(withCallerTenant(req.Context(), tenantID), principalContextKey, p)
	return req.WithContext(ctx)
}

// TestHandleGetConfigPush_SessionPrincipal_CrossTenantBlocked is the required AC test
// for Issue #3143: a web-session caller scoped to tenant-a (GlobalScope=true, as set by
// the middleware) must not read tenant-b's push record. Under the previous
// "!principal.GlobalScope && record.TenantID != callerTenant" guard the GlobalScope
// flag short-circuited the check and the record was returned; the tenant-subtree guard
// makes the flag irrelevant.
func TestHandleGetConfigPush_SessionPrincipal_CrossTenantBlocked(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	rec := createPushRecord(t, pushStore, "push-owned-by-tenant-b", "tenant-b", "cfg-001")

	req := withSessionPrincipal(newGetPushRequest(t, rec.ID), "tenant-a")
	httpRec := httptest.NewRecorder()

	server.handleGetConfigPush(httpRec, req)

	// 404 (not 403) so the caller cannot confirm the push ID exists.
	require.Equal(t, http.StatusNotFound, httpRec.Code,
		"session principal scoped to tenant-a must not read tenant-b's push record (body: %s)", httpRec.Body.String())
	var resp map[string]string
	require.NoError(t, json.Unmarshal(httpRec.Body.Bytes(), &resp))
	assert.Equal(t, "push not found", resp["error"])
	assert.NotContains(t, httpRec.Body.String(), "cfg-001", "no record detail may leak cross-tenant")
}

// TestHandleGetConfigPush_SessionPrincipal_OwnSubtreeAllowed verifies the fix does not
// over-restrict: a session principal scoped to msp-a reads its own record and records
// in its descendant tenants.
func TestHandleGetConfigPush_SessionPrincipal_OwnSubtreeAllowed(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)
	seedTenantTree(t, server)

	own := createPushRecord(t, pushStore, "push-owned-by-msp-a", "msp-a", "cfg-own")
	child := createPushRecord(t, pushStore, "push-owned-by-child", "client-1", "cfg-child")

	for _, tc := range []struct {
		name   string
		pushID string
		tenant string
	}{
		{"own_tenant", own.ID, "msp-a"},
		{"descendant_tenant", child.ID, "client-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := withSessionPrincipal(newGetPushRequest(t, tc.pushID), "msp-a")
			httpRec := httptest.NewRecorder()

			server.handleGetConfigPush(httpRec, req)

			require.Equal(t, http.StatusOK, httpRec.Code,
				"session principal scoped to msp-a must read %s (body: %s)", tc.tenant, httpRec.Body.String())
			var resp PushStatusResponse
			require.NoError(t, json.Unmarshal(httpRec.Body.Bytes(), &resp))
			assert.Equal(t, tc.tenant, resp.TenantID)
		})
	}
}

// TestHandleGetConfigPush_AdminCanReadAnyTenant verifies that an admin caller
// can read a push record regardless of its tenant.
func TestHandleGetConfigPush_AdminCanReadAnyTenant(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	rec := createPushRecord(t, pushStore, "push-any-tenant-001", "tenant-xyz", "cfg-001")

	req := withAdminPrincipal(newGetPushRequest(t, rec.ID))
	httpRec := httptest.NewRecorder()

	server.handleGetConfigPush(httpRec, req)

	require.Equal(t, http.StatusOK, httpRec.Code)
	var resp PushStatusResponse
	require.NoError(t, json.Unmarshal(httpRec.Body.Bytes(), &resp))
	assert.Equal(t, rec.ID, resp.PushID)
	assert.Equal(t, "tenant-xyz", resp.TenantID)
}

// TestHandleGetConfigPush_RouteRegistered verifies that GET /api/v1/config/push/{id}
// is wired into the router and enforces authentication (no key → 401, not 404).
func TestHandleGetConfigPush_RouteRegistered(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/config/push/some-push-id", nil)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	// No API key supplied → 401, not 404. Route exists and auth is enforced.
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestHandleGetConfigPush_MissingPrincipal verifies that a request without an
// authenticated principal returns 401 (after the push store nil-check passes).
func TestHandleGetConfigPush_MissingPrincipal(t *testing.T) {
	t.Parallel()
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)

	rec := createPushRecord(t, pushStore, "push-no-principal", "tenant-abc", "cfg-001")

	// No principal injected.
	req := newGetPushRequest(t, rec.ID)
	httpRec := httptest.NewRecorder()

	server.handleGetConfigPush(httpRec, req)

	require.Equal(t, http.StatusUnauthorized, httpRec.Code)
}

// TestHandleConfigPush_SelectorParseError verifies that an invalid selector
// expression returns 400 with the parse error message.
func TestHandleConfigPush_SelectorParseError(t *testing.T) {
	server := setupTestServer(t)

	body := configPushRequest{
		Selector: "badkey:value", // "badkey" is not a valid selector key
		StewardConfiguration: push.StewardConfiguration{
			ConfigID: "cfg-001",
			Version:  "1.0.0",
			TenantID: "tenant-abc",
		},
	}
	req := withAdminPrincipal(newPushRequest(t, body))
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Contains(t, resp["error"], "badkey")
}

// TestHandleConfigPush_RepeatedTermRefused: a selector that repeats name: is refused with
// 400 before anything is recorded or sent, although a steward matches its last value.
func TestHandleConfigPush_RepeatedTermRefused(t *testing.T) {
	cp := &syncedControlPlane{}
	cp.wg.Add(2) // each push may send once; a send of the refused one fails below, not in wg
	server, commandStore := makePushServerWithCommandStore(t, cp)
	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "repeated-term-dna", payload.TenantID)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
		{ID: stewardID, TenantID: payload.TenantID, Status: "online", DNAAttributes: map[string]string{"hostname": "web-02"}},
	}})

	push := func(sel string) *httptest.ResponseRecorder {
		payload.Selector = sel
		rec := httptest.NewRecorder()
		server.handleConfigPush(rec, withScopedPrincipal(newPushRequest(t, payload), payload.TenantID))
		return rec
	}

	rec := push("name:web-01 name:web-02")
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Contains(t, resp["error"], `"name" takes one value`)
	pushes, err := server.pushStore.GetPendingPushes(context.Background())
	require.NoError(t, err)
	assert.Empty(t, pushes, "no push is recorded")
	records, err := commandStore.ListCommandRecords(context.Background(), nil)
	require.NoError(t, err)
	assert.Empty(t, records, "no delivery is recorded")
	assert.Empty(t, cp.ReceivedIDs(), "nothing is sent")

	// The last value alone reaches the steward: the refusal is what kept it out.
	rec = push("name:web-02")
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	assert.Equal(t, []string{stewardID}, cp.ReceivedIDs())
}

// TestHandleConfigPush_FleetQueryError_Returns500 verifies that when the fleet
// query fails during selector resolution, the handler returns 500 with
// "fleet query failed" and produces no push record or fan-out. Uses the shared
// failingFleetQuery double (handlers_stewards_test.go) — a real FleetQuery
// implementation with deterministic error behavior, not a mock.
func TestHandleConfigPush_FleetQueryError_Returns500(t *testing.T) {
	cp := &syncedControlPlane{}
	server, pushStore := makePushServerWithStore(t, cp)
	server.fleetQuery = &failingFleetQuery{}

	payload := validPushPayload()
	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()

	server.handleConfigPush(rec, req)

	require.Equal(t, http.StatusInternalServerError, rec.Code)
	var resp map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "fleet query failed", resp["error"])

	// A failed fleet query must short-circuit before persistence and fan-out.
	pending, err := pushStore.GetPendingPushes(context.Background())
	require.NoError(t, err)
	assert.Empty(t, pending, "500 fleet-query failure must not create a push record")
	assert.Empty(t, cp.ReceivedIDs(), "500 fleet-query failure must not trigger fan-out")
}

// ── Tenant isolation regression test — Issue #2781 ───────────────────────────

// TestGetConfigPush_AssuranceBoundary is a table-driven regression test
// confirming that the Assurance-based tenant-isolation gate in handlers_push.go
// is byte-for-byte equivalent to the deleted IsAdmin-based check:
//   - AssuranceBasic (admin) principal gets global read access regardless of the record's tenant.
//   - AssuranceMachine (API key) principal sees only same-tenant records (404 otherwise).
func TestGetConfigPush_AssuranceBoundary(t *testing.T) {
	t.Parallel()
	const recordTenant = "tenant-abc"

	cases := []struct {
		name       string
		principal  *Principal
		callerTID  string // tenantID context value
		wantStatus int
	}{
		{
			name:       "AssuranceBasic_admin_any_tenant",
			principal:  &Principal{ID: "mtls-admin", Assurance: session.AssuranceBasic, GlobalScope: true, TenantID: ""},
			callerTID:  "",
			wantStatus: http.StatusOK,
		},
		{
			name:       "AssuranceMachine_same_tenant",
			principal:  &Principal{ID: "api-key-abc", Assurance: session.AssuranceMachine, TenantID: recordTenant},
			callerTID:  recordTenant,
			wantStatus: http.StatusOK,
		},
		{
			name:       "AssuranceMachine_cross_tenant_404",
			principal:  &Principal{ID: "api-key-other", Assurance: session.AssuranceMachine, TenantID: "tenant-other"},
			callerTID:  "tenant-other",
			wantStatus: http.StatusNotFound,
		},
		{
			// Defense-in-depth: relay-grant principal (AssuranceMachine, tenant-other scoped)
			// must not see tenant-abc's push record — the handler's Assurance check is the barrier.
			name:       "relay_grant_AssuranceMachine_cross_tenant_404",
			principal:  &Principal{ID: "relay:device-1:exec-001", Name: "relay-script:device-1", Assurance: session.AssuranceMachine, TenantID: "tenant-other"},
			callerTID:  "tenant-other",
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cp := &syncedControlPlane{}
			server, pushStore := makePushServerWithStore(t, cp)

			rec := createPushRecord(t, pushStore, "push-iso-"+tc.name, recordTenant, "cfg-001")

			req := newGetPushRequest(t, rec.ID)
			ctx := context.WithValue(req.Context(), principalContextKey, tc.principal)
			ctx = context.WithValue(ctx, ctxkeys.TenantID, tc.callerTID)
			if tc.principal.GlobalScope {
				// A root admin carries an explicit root scope (Issue #4665).
				ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
			} else {
				ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(tc.callerTID))
			}
			req = req.WithContext(ctx)
			httpRec := httptest.NewRecorder()

			server.handleGetConfigPush(httpRec, req)

			assert.Equal(t, tc.wantStatus, httpRec.Code,
				"principal %+v accessing record in %q", tc.principal, recordTenant)
		})
	}
}

// TestHandleConfigPush_CommandIDMatchesDeliveryRecord proves each steward
// receives its command under the ID of the delivery record the response
// returns (Issue #4865).
func TestHandleConfigPush_CommandIDMatchesDeliveryRecord(t *testing.T) {
	cp := &syncedControlPlane{}
	server, _ := makePushServerWithCommandStore(t, cp)

	payload := validPushPayload()
	registerActiveSteward(t, server.controllerService, "cmdid-dna-1", payload.TenantID)
	registerActiveSteward(t, server.controllerService, "cmdid-dna-2", payload.TenantID)
	cp.wg.Add(2)

	req := withScopedPrincipal(newPushRequest(t, payload), payload.TenantID)
	rec := httptest.NewRecorder()
	server.handleConfigPush(rec, req)
	require.Equal(t, http.StatusAccepted, rec.Code)

	var resp ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 2)
	for _, d := range resp.Deliveries {
		require.NotEmpty(t, d.CommandID)
		assert.Equal(t, d.CommandID, cp.CommandIDFor(d.StewardID),
			"steward %s must receive the command under its delivery record ID", d.StewardID)
	}
}

const cancelledAuditEventCount = 32

// cancelledRequest returns a request whose context is already cancelled, as after
// a client abort.
func cancelledRequest(t *testing.T) *http.Request {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return httptest.NewRequest(http.MethodPost, "/api/v1/x", nil).WithContext(ctx)
}

// requireAuditPersisted flushes the audit manager and asserts n events with the
// given tenant were stored. audit.Manager.enqueue picks randomly between a free
// queue slot and ctx.Done(), so many events are needed to catch a regression.
func requireAuditPersisted(t *testing.T, server *Server, tenantID string, n int) {
	t.Helper()
	require.NoError(t, server.auditManager.Flush(context.Background()))
	entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	assert.Len(t, entries, n)
}

func TestEmitOperatorAudit_CancelledRequestContext_PersistsAllEvents(t *testing.T) {
	server := setupTestServer(t)
	r := cancelledRequest(t)
	principal := &Principal{ID: "op-cancel"}
	for i := 0; i < cancelledAuditEventCount; i++ {
		server.emitOperatorAudit(r, principal, "tenant-cancel-op", business.AuditEventConfiguration,
			"op.test", "thing", fmt.Sprintf("id-%d", i), business.AuditResultSuccess, business.AuditSeverityLow, nil)
	}
	requireAuditPersisted(t, server, "tenant-cancel-op", cancelledAuditEventCount)
}

func TestEmitConfigPushAudit_CancelledRequestContext_PersistsAllEvents(t *testing.T) {
	server := setupTestServer(t)
	r := cancelledRequest(t)
	principal := &Principal{ID: "op-cancel"}
	for i := 0; i < cancelledAuditEventCount; i++ {
		server.emitConfigPushAudit(r, principal, "tenant-cancel-push", "cfg-1", fmt.Sprintf("push-%d", i))
	}
	requireAuditPersisted(t, server, "tenant-cancel-push", cancelledAuditEventCount)
}

func TestDetachedAuditContext_KeepsValuesDropsCancellation(t *testing.T) {
	type key struct{}
	parent, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "v"))
	cancel()
	ctx, release := detachedAuditContext(parent)
	defer release()
	require.NoError(t, ctx.Err())
	assert.Equal(t, "v", ctx.Value(key{}))
	dl, ok := ctx.Deadline()
	require.True(t, ok)
	assert.WithinDuration(t, time.Now().Add(auditWriteTimeout), dl, time.Second)
}

// TestHandleConfigPush_LeavesOutRetiredStewards: a push records no delivery for a
// deregistered or revoked steward, while the lost one keeps its delivery record.
func TestHandleConfigPush_LeavesOutRetiredStewards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cp := &syncedControlPlane{}
	server, commandStore := makePushServerWithCommandStore(t, cp)
	active, lost, deregistered, revoked := seedOneStewardPerReach(t, server, "msp-a")
	cp.wg.Add(4) // at most one send per seeded steward; never waited on

	pushTo := func(t *testing.T, sel string) ConfigPushResponse {
		t.Helper()
		payload := validPushPayload()
		payload.Selector, payload.TenantID = sel, "msp-a"
		rec := httptest.NewRecorder()
		server.handleConfigPush(rec, withScopedPrincipal(newPushRequest(t, payload), "msp-a"))
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
		var resp ConfigPushResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp
	}
	assertNoCommands := func(t *testing.T) {
		t.Helper()
		for _, id := range []string{deregistered, revoked} {
			records, err := commandStore.ListCommandsByDevice(ctx, id)
			require.NoError(t, err)
			assert.Empty(t, records)
		}
	}

	resp := pushTo(t, "all")
	delivered := make([]string, 0, len(resp.Deliveries))
	for _, d := range resp.Deliveries {
		delivered = append(delivered, d.StewardID)
	}
	assert.ElementsMatch(t, []string{active, lost}, delivered)
	record, err := server.pushStore.GetPush(ctx, resp.PushID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{active, lost}, record.TargetStewardIDs)
	assertNoCommands(t)

	for _, id := range []string{deregistered, revoked} {
		assert.Empty(t, pushTo(t, "id:"+id).Deliveries)
	}
	assertNoCommands(t)
}
