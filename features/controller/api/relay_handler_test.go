// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	configsignature "github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/health"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/cert"
	cpInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	"github.com/cfgis/cfgms/pkg/controlplane/signerchain"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
	_ "modernc.org/sqlite"
)

// recordingControlPlane is a test control plane that records sent commands and
// allows tests to trigger events by calling TriggerEvent. It is NOT a mock:
// it implements the full ControlPlaneProvider interface with real (if minimal) behaviour.
type recordingControlPlane struct {
	mu           sync.Mutex
	sentCommands []*cpTypes.SignedCommand
	// sentMarked records, per sent command, whether its context carried the
	// operator-origin marker.
	sentMarked   []bool
	eventHandler cpInterfaces.EventHandler
}

func (c *recordingControlPlane) Name() string      { return "recording" }
func (c *recordingControlPlane) IsConnected() bool { return true }
func (c *recordingControlPlane) Initialize(_ context.Context, _ map[string]interface{}) error {
	return nil
}
func (c *recordingControlPlane) Start(_ context.Context) error     { return nil }
func (c *recordingControlPlane) Stop(_ context.Context) error      { return nil }
func (c *recordingControlPlane) Reconnect(_ context.Context) error { return nil }
func (c *recordingControlPlane) SendCommand(ctx context.Context, cmd *cpTypes.SignedCommand) error {
	_, marked := cpInterfaces.OperatorOriginFrom(ctx)
	c.mu.Lock()
	c.sentMarked = append(c.sentMarked, marked)
	c.sentCommands = append(c.sentCommands, cmd)
	c.mu.Unlock()
	return nil
}
func (c *recordingControlPlane) FanOutCommand(_ context.Context, _ *cpTypes.SignedCommand, _ []string) (*cpTypes.FanOutResult, error) {
	return &cpTypes.FanOutResult{}, nil
}
func (c *recordingControlPlane) SubscribeCommands(_ context.Context, _ string, _ cpInterfaces.CommandHandler) error {
	return nil
}
func (c *recordingControlPlane) PublishEvent(_ context.Context, _ *cpTypes.Event) error { return nil }
func (c *recordingControlPlane) SubscribeEvents(_ context.Context, _ *cpTypes.EventFilter, handler cpInterfaces.EventHandler) error {
	c.mu.Lock()
	c.eventHandler = handler
	c.mu.Unlock()
	return nil
}
func (c *recordingControlPlane) SendHeartbeat(_ context.Context, _ *cpTypes.Heartbeat) error {
	return nil
}
func (c *recordingControlPlane) SubscribeHeartbeats(_ context.Context, _ cpInterfaces.HeartbeatHandler) error {
	return nil
}
func (c *recordingControlPlane) GetStats(_ context.Context) (*cpTypes.ControlPlaneStats, error) {
	return &cpTypes.ControlPlaneStats{}, nil
}

// TriggerEvent calls the registered event handler with the given event.
func (c *recordingControlPlane) TriggerEvent(ctx context.Context, event *cpTypes.Event) error {
	c.mu.Lock()
	h := c.eventHandler
	c.mu.Unlock()
	if h == nil {
		return nil
	}
	return h(ctx, event)
}

// SentCommands returns a copy of all sent commands.
func (c *recordingControlPlane) SentCommands() []*cpTypes.SignedCommand {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*cpTypes.SignedCommand, len(c.sentCommands))
	copy(out, c.sentCommands)
	return out
}

// newRelayRunManager creates an in-memory RunStore backed manager for relay handler tests.
func newRelayRunManager(t *testing.T) *controllerrun.Manager {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	store := controllerrun.NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))
	return controllerrun.NewManager(store, nil)
}

// relayRuleServer is a bare Server whose run permission rule reads the built-in
// assurance registry only (no tenant policy store), for relay tests that do not
// exercise tenant policy.
func relayRuleServer() *Server {
	return &Server{logger: logging.NewNoopLogger()}
}

// relayLiveOrigin creates, on a real server, tenant tenantID and a person who may run
// workflows there, and returns the server (the run origin check, RunOriginLive) and
// the origin of a run that person started (Epic #6900).
func relayLiveOrigin(t *testing.T, tenantID string) (*Server, business.RunOrigin) {
	t.Helper()
	srv := setupTestServer(t)
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, srv.tenantManager))
	if _, err := srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: tenantID, ParentID: testRootTenantID}); err != nil &&
		!errors.Is(err, tenant.ErrTenantExists) {
		require.NoError(t, err)
	}
	rec := postAccount(t, srv, testAdminPrincipal(), AccountRequest{
		Username: "relay-runner", TenantID: tenantID, Permissions: []string{"workflow:execute"},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	return srv, business.RunOrigin{Kind: business.RunOriginPerson, ID: testAccountID(t, srv, "relay-runner")}
}

// newRelayTestHandler returns an http.Handler that records the received
// Principal and returns a 200 response with the principal's permissions as JSON.
func newRelayTestHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := r.Context().Value(principalContextKey).(*Principal)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		var perms []string
		if principal != nil {
			perms = principal.Permissions
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"permissions":          perms,
			"assurance_sufficient": principal != nil && principal.Assurance >= session.AssuranceBasic,
		})
	})
}

// newRelayForbiddenHandler returns a handler that always rejects via requirePermission-like logic.
func newRelayForbiddenHandler(requiredPerm string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := r.Context().Value(principalContextKey).(*Principal)
		if principal == nil || principal.Assurance >= session.AssuranceBasic {
			// Human-authenticated or nil — not expected in relay path.
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for _, p := range principal.Permissions {
			if p == requiredPerm {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		w.WriteHeader(http.StatusForbidden)
	})
}

// TestRelayHandler_NoGrant_Returns403 verifies AC2: relay request with no grant returns 403.
func TestRelayHandler_NoGrant_Returns403(t *testing.T) {
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	handler := NewRelayHandler(cp, manager, newRelayTestHandler(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())

	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	err := cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-no-grant",
			"sequence":     float64(1),
			"method":       "GET",
			"path":         "/api/v1/runs",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	})
	require.NoError(t, err)

	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	assert.Equal(t, cpTypes.CommandRelayResponse, cmds[0].Command.Type)
	assert.Equal(t, float64(http.StatusForbidden), cmds[0].Command.Params["status"])
}

// TestRelayHandler_ConsumedGrant_Returns403 verifies AC2: after EndGrant, relay returns 403.
func TestRelayHandler_ConsumedGrant_Returns403(t *testing.T) {
	t.Parallel()
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")

	// Create and immediately consume a grant.
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-consumed", []string{"runs:read"}, time.Hour, origin))
	require.NoError(t, manager.EndGrant("device-1", "exec-consumed"))

	handler := NewRelayHandler(cp, manager, newRelayTestHandler(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)

	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	err := cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-consumed",
			"sequence":     float64(1),
			"method":       "GET",
			"path":         "/api/v1/runs",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	})
	require.NoError(t, err)

	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	assert.Equal(t, float64(http.StatusForbidden), cmds[0].Command.Params["status"])
}

// TestRelayHandler_WrongDevice_Returns403 verifies AC3: relay request from device A
// for an executionID whose grant was issued to device B returns 403.
func TestRelayHandler_WrongDevice_Returns403(t *testing.T) {
	t.Parallel()
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")

	// Grant issued to device-B.
	require.NoError(t, manager.CreateGrant("device-B", "tenant-1", "exec-B", []string{"runs:read"}, time.Hour, origin))

	handler := NewRelayHandler(cp, manager, newRelayTestHandler(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-A", "device-B").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	// Relay request arrives claiming device-A but using device-B's execution ID.
	err := cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-A", // different device — grant lookup (device-A, exec-B) fails
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-B",
			"sequence":     float64(1),
			"method":       "GET",
			"path":         "/api/v1/runs",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	})
	require.NoError(t, err)

	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	assert.Equal(t, float64(http.StatusForbidden), cmds[0].Command.Params["status"])
}

// TestRelayHandler_ScopeEnforcement_Returns403 verifies AC4: relay request to an
// endpoint requiring a permission NOT in the grant scope returns 403.
func TestRelayHandler_ScopeEnforcement_Returns403(t *testing.T) {
	t.Parallel()
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")

	// Grant includes only "runs:read"; handler requires "runs:write".
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-scope", []string{"runs:read"}, time.Hour, origin))

	// Use a handler that enforces "runs:write" permission.
	apiHandler := newRelayForbiddenHandler("runs:write")
	handler := NewRelayHandler(cp, manager, apiHandler, nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	err := cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-scope",
			"sequence":     float64(1),
			"method":       "POST",
			"path":         "/api/v1/runs/command",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	})
	require.NoError(t, err)

	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	assert.Equal(t, float64(http.StatusForbidden), cmds[0].Command.Params["status"])
}

// TestRelayHandler_ValidGrant_RoutesRequest verifies that a valid grant results
// in the request being routed with the correct scoped Principal.
func TestRelayHandler_ValidGrant_RoutesRequest(t *testing.T) {
	t.Parallel()
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")

	scope := []string{"runs:read", "scripts:execute"}
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-valid", scope, time.Hour, origin))

	// Use the test handler that returns the principal's permissions.
	handler := NewRelayHandler(cp, manager, newRelayTestHandler(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	err := cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-valid",
			"sequence":     float64(1),
			"method":       "GET",
			"path":         "/api/v1/runs",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	})
	require.NoError(t, err)

	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	cmd := cmds[0]
	assert.Equal(t, cpTypes.CommandRelayResponse, cmd.Command.Type)
	assert.Equal(t, float64(http.StatusOK), cmd.Command.Params["status"])
	cp.mu.Lock()
	defer cp.mu.Unlock()
	assert.Equal(t, []bool{false}, cp.sentMarked,
		"a relay_response never carries the operator-origin marker: a locked-down steward gets no API answer")
}

// TestRelayHandler_AdminPrincipal_NeverConstructed verifies that the relay handler
// always constructs non-admin principals regardless of grant scope.
func TestRelayHandler_AdminPrincipal_NeverConstructed(t *testing.T) {
	t.Parallel()
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")

	// Even if the grant scope includes something like "admin", IsAdmin stays false.
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-admin-test", []string{"*"}, time.Hour, origin))

	var capturedPrincipal *Principal
	captureHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPrincipal, _ = r.Context().Value(principalContextKey).(*Principal)
		w.WriteHeader(http.StatusOK)
	})

	handler := NewRelayHandler(cp, manager, captureHandler, nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	require.NoError(t, cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-admin-test",
			"sequence":     float64(1),
			"method":       "GET",
			"path":         "/api/v1/runs",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	}))

	require.NotNil(t, capturedPrincipal)
	assert.Equal(t, session.AssuranceMachine, capturedPrincipal.Assurance, "relay principal must always be Machine assurance")
	assert.Equal(t, "tenant-1", capturedPrincipal.TenantID)
}

// TestRelayHandler_ExpiredGrant_Returns403 verifies that an expired grant returns 403.
func TestRelayHandler_ExpiredGrant_Returns403(t *testing.T) {
	t.Parallel()
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")

	// Grant with a 1 nanosecond TTL — effectively already expired.
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-expired", []string{"runs:read"}, time.Nanosecond, origin))
	time.Sleep(10 * time.Millisecond) // ensure TTL has elapsed

	handler := NewRelayHandler(cp, manager, newRelayTestHandler(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	require.NoError(t, cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-expired",
			"sequence":     float64(1),
			"method":       "GET",
			"path":         "/api/v1/runs",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	}))

	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	assert.Equal(t, float64(http.StatusForbidden), cmds[0].Command.Params["status"])
}

// TestRelayHandler_AuthMiddlewareBypass verifies that the relay principal injected
// by the relay handler bypasses authenticationMiddleware, and that requirePermission
// still enforces scope (regression guard for the middleware bypass path).
func TestRelayHandler_AuthMiddlewareBypass(t *testing.T) {
	t.Parallel()
	// Build a minimal server with auth middleware wrapping the test handler.
	inner := newRelayTestHandler()
	// Wrap inner with a middleware that checks for the relay principal bypass.
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Mirror authenticationMiddleware: check relay bypass first.
		if injected, ok := r.Context().Value(relayPrincipalKey).(*Principal); ok && injected != nil {
			inner.ServeHTTP(w, r)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})

	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-bypass", []string{"runs:read"}, time.Hour, origin))

	handler := NewRelayHandler(cp, manager, wrapped, nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	require.NoError(t, cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventRelayRequest,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-bypass",
			"sequence":     float64(1),
			"method":       "GET",
			"path":         "/api/v1/runs",
			"headers":      map[string]interface{}{},
			"body":         "",
		},
	}))

	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	// Should succeed (not 401 unauthorized) because relay principal bypassed auth.
	assert.Equal(t, float64(http.StatusOK), cmds[0].Command.Params["status"])
}

// TestRelayHandler_IgnoresNonRelayEvents ensures the handler ignores events of
// other types without sending a response.
func TestRelayHandler_IgnoresNonRelayEvents(t *testing.T) {
	t.Parallel()
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	handler := NewRelayHandler(cp, manager, newRelayTestHandler(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	require.NoError(t, cp.TriggerEvent(ctx, &cpTypes.Event{
		Type:      cpTypes.EventScriptCompleted,
		StewardID: "device-1",
		Timestamp: time.Now(),
	}))

	assert.Empty(t, cp.SentCommands(), "non-relay events must not trigger a relay response")
}

// TestRunStore_GrantLifecycle is a RunStore-level test for the grant management
// methods added in Issue #1675.
func TestRunStore_GrantLifecycle(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	store := controllerrun.NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))

	// Create grant.
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, time.Hour, business.RunOrigin{}))

	// LookupGrant — should succeed.
	g, err := store.LookupGrant("dev-1", "exec-1")
	require.NoError(t, err)
	require.NotNil(t, g)
	assert.Equal(t, []string{"runs:read"}, g.Scope)
	assert.Equal(t, "tenant-1", g.TenantID)
	assert.False(t, g.Consumed)

	// Wrong device — should fail.
	_, err = store.LookupGrant("dev-other", "exec-1")
	assert.ErrorIs(t, err, controllerrun.ErrGrantNotFound)

	// Consume.
	require.NoError(t, store.EndGrant("dev-1", "exec-1"))

	// LookupGrant after consume — should return ErrGrantConsumed.
	_, err = store.LookupGrant("dev-1", "exec-1")
	assert.ErrorIs(t, err, controllerrun.ErrGrantConsumed)
}

// TestRunStore_GrantExpiry verifies that expired grants return ErrGrantNotFound.
func TestRunStore_GrantExpiry(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	store := controllerrun.NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))

	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-exp", []string{"runs:read"}, time.Nanosecond, business.RunOrigin{}))
	time.Sleep(10 * time.Millisecond)

	_, err = store.LookupGrant("dev-1", "exec-exp")
	assert.ErrorIs(t, err, controllerrun.ErrGrantNotFound)
}

// TestRequirePermission_RelayPrincipal_RefusedWhenRBACNil: with no authorization
// service a relay principal is refused like every other principal, never served on
// "holds the permission" alone (which would skip the assurance floor, presence and
// tenant isolation).
func TestRequirePermission_RelayPrincipal_RefusedWhenRBACNil(t *testing.T) {
	s := &Server{rbacService: nil, logger: logging.NewNoopLogger()}

	var reached bool
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})
	handler := s.requirePermission("steward", "read-scripts")(inner)

	relay := &Principal{Channel: AuthChannelRelay, Assurance: session.AssuranceMachine, Permissions: []string{"steward:read-scripts"}, TenantID: "t1"}
	ctx := context.WithValue(
		context.WithValue(context.Background(), relayPrincipalKey, relay),
		principalContextKey, relay)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/s1/scripts", nil).WithContext(ctx)

	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)

	assert.Equal(t, http.StatusServiceUnavailable, rw.Code)
	assert.False(t, reached, "inner handler must not be reached without the authorization service")
}

// noopResponseRecorder satisfies httptest.ResponseRecorder contract for tests
// that need to pass an http.Handler without a real server.
var _ *httptest.ResponseRecorder = (*httptest.ResponseRecorder)(nil)

// TestRelayHandler_ResponseSignedOverV2 proves the relay response is signed through
// the shared signing path over the term-covering payload, for any steward (#5285).
func TestRelayHandler_ResponseSignedOverV2(t *testing.T) {
	t.Parallel()
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "Relay Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	sc, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "controller.test", DNSNames: []string{"controller.test"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	signer, err := configsignature.NewSigner(&configsignature.SignerConfig{PrivateKeyPEM: sc.PrivateKeyPEM, CertificatePEM: sc.CertificatePEM})
	require.NoError(t, err)
	verifier, err := configsignature.NewVerifier(&configsignature.VerifierConfig{CertificatePEM: sc.CertificatePEM})
	require.NoError(t, err)

	cp := &recordingControlPlane{}
	handler := NewRelayHandler(cp, newRelayRunManager(t), newRelayTestHandler(), signer, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-a", "device-b").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	for _, device := range []string{"device-a", "device-b"} {
		require.NoError(t, cp.TriggerEvent(ctx, &cpTypes.Event{
			Type:      cpTypes.EventRelayRequest,
			StewardID: device,
			Timestamp: time.Now(),
			Details: map[string]interface{}{
				"execution_id": "exec-" + device,
				"sequence":     float64(1),
				"method":       "GET",
				"path":         "/api/v1/runs",
				"headers":      map[string]interface{}{},
				"body":         "",
			},
		}))
	}

	cmds := cp.SentCommands()
	require.Len(t, cmds, 2)
	want := cpTypes.SigningPayloadV2
	for _, got := range cmds {
		b, err := cpTypes.CommandSigningBytesVersion(&got.Command, cpTypes.InterfaceParamsToStringMap(got.Command.Params), want)
		require.NoError(t, err)
		assert.NoError(t, verifier.Verify(b, got.Signature), "relay response must verify over payload v%d", want)
		assert.Equal(t, cpTypes.CommandPayloadVersion(&got.Command), want)
	}
}

// TestRelayHandler_ResponseCarriesTheSignerChain proves a relay_response carries
// the signer certificate chain the dispatcher attaches to its commands (#5724),
// built by the same builder for the same signer, and that the signature verifies
// under the chain's leaf.
func TestRelayHandler_ResponseCarriesTheSignerChain(t *testing.T) {
	certMgr := newSharedTestCertManagerAt(t, filepath.Join(t.TempDir(), "certs"))
	ensureSharedSigningCertificate(t, certMgr)
	signer := configsignature.NewDynamicSigner(service.NewSigningResolver(certMgr))
	chains := signerchain.NewSignerChainBuilder(certMgr)

	cp := &recordingControlPlane{}
	handler := NewRelayHandler(cp, newRelayRunManager(t), newRelayTestHandler(), signer, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-a").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetSignerChains(chains)
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	require.NoError(t, cp.TriggerEvent(ctx, &cpTypes.Event{
		Type: cpTypes.EventRelayRequest, StewardID: "device-a", Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-chain", "sequence": float64(1), "method": "GET", "path": "/api/v1/runs",
			"headers": map[string]interface{}{}, "body": "",
		},
	}))
	cmds := cp.SentCommands()
	require.Len(t, cmds, 1)
	got := cmds[0]

	want, err := chains.Build(signer)
	require.NoError(t, err)
	require.NotEmpty(t, want)
	assert.Equal(t, want, got.SignerChainPEM, "the relay_response carries the chain the dispatcher attaches")

	leaf, err := cert.ParseCertificateChainFromPEM(got.SignerChainPEM)
	require.NoError(t, err)
	require.NotEmpty(t, leaf)
	verifier, err := configsignature.NewVerifier(&configsignature.VerifierConfig{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf[0].Raw}),
	})
	require.NoError(t, err)
	b, err := cpTypes.CommandSigningBytesVersion(&got.Command, cpTypes.InterfaceParamsToStringMap(got.Command.Params), cpTypes.CommandPayloadVersion(&got.Command))
	require.NoError(t, err)
	assert.NoError(t, verifier.Verify(b, got.Signature), "the signature verifies under the chain's leaf")
}

type relayNopSender struct{}

func (relayNopSender) SendMsg(interface{}) error { return nil }

// TestRelayHandler_ResponseVersionFollowsTheStewardConnection proves a relay response
// to a floor-profile steward is signed over v1 and verifies the v0.10.5 way, while a
// steward that declared v2 stays on v2.
func TestRelayHandler_ResponseVersionFollowsTheStewardConnection(t *testing.T) {
	t.Parallel()
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "Relay Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	sc, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "controller.test", DNSNames: []string{"controller.test"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	signer, err := configsignature.NewSigner(&configsignature.SignerConfig{PrivateKeyPEM: sc.PrivateKeyPEM, CertificatePEM: sc.CertificatePEM})
	require.NoError(t, err)
	verifier, err := configsignature.NewVerifier(&configsignature.VerifierConfig{CertificatePEM: sc.CertificatePEM})
	require.NoError(t, err)

	reg := registry.NewRegistry()
	floor := &registry.StewardConnection{StewardID: "device-floor", Sender: relayNopSender{}, ConnectionID: "c1", ConnectedAt: time.Now()}
	floor.SettleCapabilities(registry.CapabilityFloor, []int32{1}, []uint32{1})
	current := &registry.StewardConnection{StewardID: "device-current", Sender: relayNopSender{}, ConnectionID: "c2", ConnectedAt: time.Now()}
	current.SettleCapabilities(registry.CapabilityDeclared, []int32{1}, []uint32{1, 2})
	require.NoError(t, reg.Register(floor))
	require.NoError(t, reg.Register(current))

	cp := &recordingControlPlane{}
	handler := NewRelayHandler(cp, newRelayRunManager(t), newRelayTestHandler(), signer, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-floor", "device-current").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetSigningVersionSource(commands.NewCapabilityResolver(reg, nil, logging.NewNoopLogger()))
	ctx := context.Background()
	require.NoError(t, handler.Start(ctx))

	for _, device := range []string{"device-floor", "device-current"} {
		require.NoError(t, cp.TriggerEvent(ctx, &cpTypes.Event{
			Type: cpTypes.EventRelayRequest, StewardID: device, Timestamp: time.Now(),
			Details: map[string]interface{}{
				"execution_id": "exec-" + device, "sequence": float64(1), "method": "GET",
				"path": "/api/v1/runs", "headers": map[string]interface{}{}, "body": "",
			},
		}))
	}

	cmds := cp.SentCommands()
	require.Len(t, cmds, 2)
	for _, got := range cmds {
		want := cpTypes.SigningPayloadV2
		if got.Command.StewardID == "device-floor" {
			want = cpTypes.SigningPayloadV1
			assert.Zero(t, got.Command.SigningPayloadVersion)
		}
		b, err := cpTypes.CommandSigningBytesVersion(&got.Command, cpTypes.InterfaceParamsToStringMap(got.Command.Params), want)
		require.NoError(t, err)
		assert.NoError(t, verifier.Verify(b, got.Signature), "%s: verifies over payload v%d", got.Command.StewardID, want)
	}
}

// relaySignalsEnv is a relay handler on a tracked memory control plane with one
// connected steward client whose received commands arrive on received.
type relaySignalsEnv struct {
	client   *memory.Provider
	handler  *RelayHandler
	tracker  *commands.Tracker
	reg      *health.SignalRegistry
	received chan *cpTypes.SignedCommand
}

func newRelaySignalsEnv(t *testing.T, stewardID string) *relaySignalsEnv {
	t.Helper()
	ctx := context.Background()
	bus := memory.NewBus()

	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": stewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	received := make(chan *cpTypes.SignedCommand, 4)
	require.NoError(t, client.SubscribeCommands(ctx, stewardID, func(_ context.Context, cmd *cpTypes.SignedCommand) error {
		received <- cmd
		return nil
	}))

	reg := health.NewSignalRegistry()
	sig, err := commands.NewSignals(reg)
	require.NoError(t, err)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(sig)

	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")
	require.NoError(t, manager.CreateGrant(stewardID, "tenant-1", "exec-relay-signals", []string{"runs:read"}, time.Hour, origin))
	handler := NewRelayHandler(tracker.Track(server), manager, newRelayTestHandler(), nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, stewardID).lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	require.NoError(t, handler.Start(ctx))

	return &relaySignalsEnv{client: client, handler: handler, tracker: tracker, reg: reg, received: received}
}

func (e *relaySignalsEnv) scrape(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	require.NoError(t, e.reg.WriteText(&sb))
	return sb.String()
}

func relaySignalsRequest(stewardID string) *cpTypes.Event {
	return &cpTypes.Event{
		ID: "relay-signals-" + stewardID, Type: cpTypes.EventRelayRequest, StewardID: stewardID, Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-relay-signals", "sequence": float64(1), "method": "GET",
			"path": "/api/v1/runs", "headers": map[string]interface{}{}, "body": "",
		},
	}
}

const relaySentLine = `cfgms_command_send_total{command_type="relay_response",outcome="sent"} 1`

func TestRelayHandlerSignals_DeliveredResponseCountsSent(t *testing.T) {
	const device = "device-relay-signals"
	env := newRelaySignalsEnv(t, device)

	require.NoError(t, env.client.PublishEvent(context.Background(), relaySignalsRequest(device)))

	select {
	case cmd := <-env.received:
		require.Equal(t, cpTypes.CommandRelayResponse, cmd.Command.Type)
		require.Equal(t, float64(http.StatusOK), cmd.Command.Params["status"])
	case <-time.After(5 * time.Second):
		t.Fatal("steward received no relay_response")
	}
	require.Eventually(t, func() bool {
		return strings.Contains(env.scrape(t), relaySentLine+"\n")
	}, 5*time.Second, 5*time.Millisecond, "scrape never contained %q", relaySentLine)
	assert.Equal(t, 1, env.tracker.InFlight())
}

// The request is handed to the handler directly, as the control plane would
// for a steward whose stream closed before its response could be sent.
func TestRelayHandlerSignals_UndeliverableResponseCountsSendFailed(t *testing.T) {
	env := newRelaySignalsEnv(t, "device-relay-connected")

	err := env.handler.handleRelayEvent(context.Background(), relaySignalsRequest("device-relay-gone"))
	require.ErrorIs(t, err, cpInterfaces.ErrStewardNotConnected)

	out := env.scrape(t)
	assert.Contains(t, out, `cfgms_command_send_total{command_type="relay_response",outcome="send_failed"} 1`+"\n")
	assert.NotContains(t, out, `outcome="sent"`)
	assert.Equal(t, 0, env.tracker.InFlight())
}

// TestRelayHandler_RequestHasDeadline: each relayed request runs under a deadline
// (30 s by default, matching how long the steward waits), and a handler that
// outlives it sees its context end.
func TestRelayHandler_RequestHasDeadline(t *testing.T) {
	assert.Equal(t, 30*time.Second, NewRelayHandler(&recordingControlPlane{}, newRelayRunManager(t), nil, nil, logging.NewNoopLogger()).requestTimeout)

	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-deadline", []string{"steward:list"}, time.Hour, origin))

	var deadline time.Time
	var hasDeadline bool
	var ctxErr error
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deadline, hasDeadline = r.Context().Deadline()
		<-r.Context().Done()
		ctxErr = r.Context().Err()
		w.WriteHeader(http.StatusGatewayTimeout)
	})
	handler := NewRelayHandler(cp, manager, slow, nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)
	handler.requestTimeout = 50 * time.Millisecond

	start := time.Now()
	require.NoError(t, handler.handleRelayEvent(context.Background(), &cpTypes.Event{
		Type: cpTypes.EventRelayRequest, StewardID: "device-1", Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-deadline", "sequence": float64(1), "method": "GET",
			"path": "/api/v1/stewards", "headers": map[string]interface{}{}, "body": "",
		},
	}))
	require.True(t, hasDeadline, "the relayed request must carry a deadline")
	assert.WithinDuration(t, start.Add(50*time.Millisecond), deadline, 40*time.Millisecond)
	assert.ErrorIs(t, ctxErr, context.DeadlineExceeded)
	cmds := cp.SentCommands()
	require.Len(t, cmds, 1, "the response is still sent after the request's deadline")
	assert.Equal(t, float64(http.StatusGatewayTimeout), cmds[0].Command.Params["status"])
}

// TestRelayHandler_SecondConcurrentRequestForSameExecutionRefused: a steward relays
// one request at a time per execution, so a second one in flight for the same
// device and execution is refused with 429 without being routed; another execution
// is not affected, and the slot frees when the first returns.
func TestRelayHandler_SecondConcurrentRequestForSameExecutionRefused(t *testing.T) {
	cp := &recordingControlPlane{}
	manager := newRelayRunManager(t)
	live, origin := relayLiveOrigin(t, "tenant-1")
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-busy", []string{"steward:list"}, time.Hour, origin))
	require.NoError(t, manager.CreateGrant("device-1", "tenant-1", "exec-other", []string{"steward:list"}, time.Hour, origin))

	entered := make(chan string, 4)
	release := make(chan struct{})
	var routed atomic.Int64
	blocking := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routed.Add(1)
		entered <- r.URL.Path
		if r.URL.Path == "/api/v1/block" {
			<-release
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := NewRelayHandler(cp, manager, blocking, nil, logging.NewNoopLogger())
	handler.SetLockdownChecker(newRelayStewardState(t, "device-1").lockdown)
	handler.SetRunPermissionFilter(relayRuleServer())
	handler.SetRunOriginChecker(live)

	event := func(exec, path string) *cpTypes.Event {
		return &cpTypes.Event{Type: cpTypes.EventRelayRequest, StewardID: "device-1", Timestamp: time.Now(),
			Details: map[string]interface{}{"execution_id": exec, "sequence": float64(1), "method": "GET",
				"path": path, "headers": map[string]interface{}{}, "body": ""}}
	}
	statusOf := func(exec string) []float64 {
		var out []float64
		for _, c := range cp.SentCommands() {
			if c.Command.Params["execution_id"] == exec {
				out = append(out, c.Command.Params["status"].(float64))
			}
		}
		return out
	}

	done := make(chan error, 1)
	go func() { done <- handler.handleRelayEvent(context.Background(), event("exec-busy", "/api/v1/block")) }()
	require.Equal(t, "/api/v1/block", <-entered)

	require.NoError(t, handler.handleRelayEvent(context.Background(), event("exec-busy", "/api/v1/second")))
	assert.Equal(t, []float64{http.StatusTooManyRequests}, statusOf("exec-busy"))
	assert.Equal(t, int64(1), routed.Load(), "the second request must not be routed")

	require.NoError(t, handler.handleRelayEvent(context.Background(), event("exec-other", "/api/v1/other")))
	assert.Equal(t, []float64{http.StatusOK}, statusOf("exec-other"), "another execution is not affected")
	<-entered

	close(release)
	require.NoError(t, <-done)
	require.NoError(t, handler.handleRelayEvent(context.Background(), event("exec-busy", "/api/v1/third")))
	assert.Equal(t, []float64{http.StatusTooManyRequests, http.StatusOK, http.StatusOK}, statusOf("exec-busy"),
		"the slot frees when the first request returns")
}
