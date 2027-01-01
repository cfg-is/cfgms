// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/rbac/authdefense"
	reportapi "github.com/cfgis/cfgms/features/reports/api"
	reportscache "github.com/cfgis/cfgms/features/reports/cache"
	reportsengine "github.com/cfgis/cfgms/features/reports/engine"
	reportsexporters "github.com/cfgis/cfgms/features/reports/exporters"
	reportsprovider "github.com/cfgis/cfgms/features/reports/provider"
	reportstemplates "github.com/cfgis/cfgms/features/reports/templates"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	egsqlite "github.com/cfgis/cfgms/pkg/entitygraph/providers/sqlite"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// relayScopeEnv is the real REST server (tenants root > {msp-a > client-1, msp-b,
// msp-ab}, one steward in msp-a, client-1 and msp-b) behind the real relay handler.
// routed counts the requests the relay handler handed to the router.
type relayScopeEnv struct {
	srv      *Server
	cp       *recordingControlPlane
	runs     *controllerrun.Manager
	handler  *RelayHandler
	routed   atomic.Int64
	stewards map[string]string // tenant ID -> steward ID
	// state is the steward store behind the handler's real lockdown predicate.
	// Every steward of the env, and every device a grant is recorded for, has an
	// active record in it.
	state *relayStewardState
	// origins is, per run tenant, the origin of the runs whose grants the env
	// records: a person who may run workflows there (Epic #6900).
	origins map[string]business.RunOrigin
}

func newRelayScopeEnv(t *testing.T) *relayScopeEnv {
	t.Helper()
	srv := setupTestServer(t)
	seedTenantTree(t, srv)
	srv.SetWorkflowHandler(NewWorkflowHandler(nil, nil, nil, logging.NewNoopLogger()))

	env := &relayScopeEnv{srv: srv, cp: &recordingControlPlane{}, runs: newRelayRunManager(t), stewards: map[string]string{},
		origins: map[string]business.RunOrigin{}}
	for _, tenantID := range []string{testRootTenantID, "msp-a", "client-1", "msp-b", "msp-ab"} {
		env.stewards[tenantID] = registerStewardInTenant(t, srv.controllerService, tenantID,
			map[string]string{"hostname": "relay-scope-" + tenantID, "os": "linux"})
	}
	env.wireLikeProduction(t)
	router := srv.GetRouter()
	counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.routed.Add(1)
		router.ServeHTTP(w, r)
	})
	env.handler = NewRelayHandler(env.cp, env.runs, counting, nil, logging.NewNoopLogger())
	env.state = newRelayStewardState(t)
	for _, id := range env.stewards {
		env.state.register(t, id)
	}
	env.handler.SetLockdownChecker(env.state.lockdown)
	env.handler.SetRunPermissionFilter(srv)
	env.handler.SetRunOriginChecker(srv)
	return env
}

// originIn is the origin of a run in tenantID: a person of tenantID who may run
// workflows there, created on first use.
func (e *relayScopeEnv) originIn(t *testing.T, tenantID string) business.RunOrigin {
	t.Helper()
	if o, ok := e.origins[tenantID]; ok {
		return o
	}
	username := "relay-runner-" + strings.ReplaceAll(tenantID, "/", "-")
	rec := postAccount(t, e.srv, testAdminPrincipal(), AccountRequest{
		Username: username, TenantID: tenantID, Permissions: []string{"workflow:execute"},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	o := business.RunOrigin{Kind: business.RunOriginPerson, ID: testAccountID(t, e.srv, username)}
	e.origins[tenantID] = o
	return o
}

// wireLikeProduction hands the tenant manager's own ancestry method to the
// components that receive it at construction in a production controller (the
// controller service's fleet scoping, the reports handler's device boundary), and
// wires a connection registry holding every steward and a reports engine over a
// real entity graph, so the relay sweep reaches the same code paths.
func (e *relayScopeEnv) wireLikeProduction(t *testing.T) {
	t.Helper()
	srv := e.srv
	logger := logging.NewNoopLogger()
	srv.controllerService.SetTenantAncestry(srv.tenantManager.IsTenantAncestor)

	reg := registry.NewRegistry()
	for _, id := range e.stewards {
		require.NoError(t, reg.Register(&registry.StewardConnection{
			StewardID: id, Sender: relayNopSender{}, ConnectionID: "conn-" + id, ConnectedAt: time.Now(),
		}))
	}
	srv.SetRegistry(reg)

	eg, err := egsqlite.NewSQLiteEntityGraphProvider(filepath.Join(t.TempDir(), "eg.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = eg.Close() })
	exporter := reportsexporters.New(logger)
	engine := reportsengine.New(reportsprovider.New(eg, logger), reportstemplates.New(logger),
		exporter, reportscache.NewMemoryCache(), logger)
	reports := reportapi.New(engine, exporter, srv.controllerService, nil, logger)
	reports.SetTenantAncestry(srv.tenantManager.IsTenantAncestor)
	srv.SetReportsHandler(reports)
}

// grant records a grant for device, which is registered as an active steward first:
// a grant is only ever made for a registered steward.
func (e *relayScopeEnv) grant(t *testing.T, device, tenantID, exec string, scope []string) {
	t.Helper()
	e.state.register(t, device)
	require.NoError(t, e.runs.CreateGrant(device, tenantID, exec, scope, time.Hour, e.originIn(t, tenantID)))
}

// relayResult is the relay_response the handler sent for one relay_request.
type relayResult struct {
	status int
	body   []byte
}

func (r relayResult) code(t *testing.T) string {
	t.Helper()
	var er ErrorResponse
	if json.Unmarshal(r.body, &er) != nil || er.Error == nil {
		return ""
	}
	return er.Error.Code
}

// call sends one relay_request through handleRelayEvent and returns the response it sent.
func (e *relayScopeEnv) call(t *testing.T, device, exec, method, path, bodyB64 string) relayResult {
	t.Helper()
	ctx := testContext(t)
	before := len(e.cp.SentCommands())
	require.NoError(t, e.handler.handleRelayEvent(ctx, &cpTypes.Event{
		Type: cpTypes.EventRelayRequest, StewardID: device, Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": exec, "sequence": float64(1), "method": method, "path": path,
			"headers": map[string]interface{}{"Content-Type": "application/json"}, "body": bodyB64,
		},
	}))
	cmds := e.cp.SentCommands()
	require.Len(t, cmds, before+1, "the relay handler must answer every relay_request exactly once")
	params := cmds[len(cmds)-1].Command.Params
	status, _ := params["status"].(float64)
	raw, _ := params["body"].(string)
	body, ok := cpTypes.DecodeRelayBody(raw)
	require.True(t, ok, "relay_response body must be in the relay body form")
	return relayResult{status: int(status), body: body}
}

func b64(s string) string { return cpTypes.EncodeRelayBody([]byte(s)) }

// relayRunGrantableKnownPermissions is every known permission the run rule allows
// in tenantID: the widest scope a run can be given.
func relayRunGrantableKnownPermissions(t *testing.T, srv *Server, tenantID string) []string {
	t.Helper()
	all := make([]string, 0, len(knownPermissions))
	for p := range knownPermissions {
		all = append(all, p)
	}
	sort.Strings(all)
	perms, err := srv.RunGrantablePermissions(context.Background(), tenantID, all)
	require.NoError(t, err)
	require.NotEmpty(t, perms)
	return perms
}

// The relay serves exactly the grant's scope (Epic #6900): a listed permission is
// served whatever its assurance floor or presence requirement, and a permission
// outside the list is 403.
func TestRelayPrincipal_ServesExactlyTheGrantScope(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	require.True(t, permissionAssurance["api-key:create"].RequireUserPresence, "precondition: a presence-gated permission")
	env.grant(t, "dev-a", "msp-a", "exec-listed", []string{"api-key:create", "steward:list"})

	read := env.call(t, "dev-a", "exec-listed", http.MethodGet, "/api/v1/stewards", "")
	require.Equal(t, http.StatusOK, read.status, string(read.body))
	assert.Contains(t, string(read.body), env.stewards["msp-a"])

	created := env.call(t, "dev-a", "exec-listed", http.MethodPost, "/api/v1/api-keys", b64(`{"name":"k","permissions":["steward:list"]}`))
	assert.Equal(t, http.StatusCreated, created.status, "a listed presence-gated permission is served: %s", created.body)

	for _, tc := range []struct{ name, method, path, body string }{
		{"config:push", http.MethodPost, "/api/v1/config/push", `{}`},
		{"workflow:execute", http.MethodPost, "/api/v1/workflows/wf-1/execute", `{}`},
		{"steward:read-scripts", http.MethodGet, "/api/v1/runs", ""},
	} {
		res := env.call(t, "dev-a", "exec-listed", tc.method, tc.path, b64(tc.body))
		assert.Equal(t, http.StatusForbidden, res.status, "%s: %s", tc.name, res.body)
		assert.Equal(t, "INSUFFICIENT_PERMISSIONS", res.code(t), "%s: %s", tc.name, res.body)
	}
}

func TestRelayPrincipal_OnlyRefusedPermissionsGivesEmptyNonNilList(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.grant(t, "dev-a", "msp-a", "exec-refused", []string{"*", "nonexistent:perm", ""})

	var seen *Principal
	env.handler.apiHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = r.Context().Value(principalContextKey).(*Principal)
		env.srv.GetRouter().ServeHTTP(w, r)
	})

	res := env.call(t, "dev-a", "exec-refused", http.MethodGet, "/api/v1/stewards", "")
	assert.Equal(t, http.StatusForbidden, res.status, string(res.body))
	require.NotNil(t, seen)
	require.NotNil(t, seen.Permissions, "a nil permission list must never be produced for a relay principal")
	assert.Empty(t, seen.Permissions)
	assert.False(t, seen.ImplicitAdmin)
	assert.False(t, seen.GlobalScope)
	assert.Equal(t, AuthChannelRelay, seen.Channel)
}

func TestRelayHandler_NoPermissionRuleRefusesEveryCall(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.handler.SetRunPermissionFilter(nil)
	env.grant(t, "dev-a", "msp-a", "exec-norule", []string{"steward:list"})

	res := env.call(t, "dev-a", "exec-norule", http.MethodGet, "/api/v1/stewards", "")
	assert.Equal(t, http.StatusServiceUnavailable, res.status)
	assert.Zero(t, env.routed.Load(), "no request may be routed without the run permission rule")
}

// A tenant policy that cannot be read still fails the relay request closed: the
// route's permission gate cannot resolve its requirement.
func TestRelayHandler_PolicyReadErrorAnswers503(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.srv.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{"msp-a": {testRootTenantID, "msp-a"}}))
	env.srv.SetAssurancePolicyStore(errorAssurancePolicyStore{})
	env.grant(t, "dev-a", "msp-a", "exec-policy-err", []string{"steward:list"})

	res := env.call(t, "dev-a", "exec-policy-err", http.MethodGet, "/api/v1/stewards", "")
	assert.Equal(t, http.StatusServiceUnavailable, res.status, string(res.body))
}

// A tenant policy that adds a presence tap to a permission does not take a listed
// permission from a run: the person who set the list was checked when they set it
// (Epic #6900).
func TestRelayHandler_TenantPresenceOverrideDoesNotRefuseAListedPermission(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	policies := newTestAssurancePolicyStore()
	env.srv.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{"msp-a": {testRootTenantID, "msp-a"}}))
	env.srv.SetAssurancePolicyStore(policies)
	env.grant(t, "dev-a", "msp-a", "exec-live", []string{"steward:list"})

	require.Equal(t, http.StatusOK, env.call(t, "dev-a", "exec-live", http.MethodGet, "/api/v1/stewards", "").status)

	require.NoError(t, policies.SetPolicy(context.Background(), &business.AssurancePolicy{
		TenantID:  "msp-a",
		Overrides: []business.AssurancePolicyOverride{{PermissionID: "steward:list", RequireUserPresence: true}},
	}))
	res := env.call(t, "dev-a", "exec-live", http.MethodGet, "/api/v1/stewards", "")
	assert.Equal(t, http.StatusOK, res.status, string(res.body))
}

func TestRelayRouteGuard_UngatedRoutesRefused(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.grant(t, "dev-a", "msp-a", "exec-guard", relayRunGrantableKnownPermissions(t, env.srv, "msp-a"))

	for _, tc := range []struct{ method, path, body string }{
		// Authenticated api routes that only their handler authorizes.
		{http.MethodGet, "/api/v1/web/session", ""},
		{http.MethodPost, "/api/v1/credential-renewal", `{}`},
		{http.MethodGet, "/api/v1/cli-presence/some-id", ""},
		{http.MethodPost, "/api/v1/cli-presence/lodge", `{}`},
		// Public routes of the base router.
		{http.MethodGet, "/api/v1/health", ""},
		{http.MethodPost, "/api/v1/webhooks/git-push", `{}`},
		{http.MethodPost, "/api/v1/web/logout", ""},
		// A gate inside a wrapper is not the route's handler: refused.
		{http.MethodGet, "/api/v1/directory/credentials", ""},
	} {
		res := env.call(t, "dev-a", "exec-guard", tc.method, tc.path, b64(tc.body))
		assert.Equal(t, http.StatusForbidden, res.status, "%s %s: %s", tc.method, tc.path, res.body)
		assert.Equal(t, "RELAY_ROUTE_DENIED", res.code(t), "%s %s: %s", tc.method, tc.path, res.body)
	}

	res := env.call(t, "dev-a", "exec-guard", http.MethodGet, "/api/v1/stewards", "")
	assert.Equal(t, http.StatusOK, res.status, "a permission-gated route is served: %s", res.body)
}

func TestRelayHandler_RefusesBeforeRouting(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.grant(t, "dev-a", "msp-a", "exec-pre", []string{"steward:list"})

	for _, tc := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"outside /api/v1", http.MethodGet, "/web/index.html", "", http.StatusBadRequest},
		{"api root without slash", http.MethodGet, "/api/v1", "", http.StatusBadRequest},
		{"dot segments leave /api/v1", http.MethodGet, "/api/v1/../web/x", "", http.StatusBadRequest},
		{"absolute URL", http.MethodGet, "https://controller.example/api/v1/stewards", "", http.StatusBadRequest},
		{"network-path reference", http.MethodGet, "//controller.example/api/v1/stewards", "", http.StatusBadRequest},
		{"relative path", http.MethodGet, "api/v1/stewards", "", http.StatusBadRequest},
		{"CONNECT", http.MethodConnect, "/api/v1/stewards", "", http.StatusMethodNotAllowed},
		{"HEAD", http.MethodHead, "/api/v1/stewards", "", http.StatusMethodNotAllowed},
		{"bad base64 body", http.MethodPost, "/api/v1/stewards", "!!not base64!!", http.StatusBadRequest},
	} {
		res := env.call(t, "dev-a", "exec-pre", tc.method, tc.path, tc.body)
		assert.Equal(t, tc.want, res.status, tc.name)
	}
	assert.Zero(t, env.routed.Load(), "no refused request may reach the router")
}

// Every relay call of one device must not share an auth-defense bucket with the
// relay calls of every other device.
func TestRelayHandler_AuthDefenseBucketPerDevice(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.grant(t, "dev-a", "msp-a", "exec-ad-a", []string{"steward:list"})
	env.grant(t, "dev-b", "msp-a", "exec-ad-b", []string{"steward:list"})

	assert.NotEqual(t, relayRemoteAddr("dev-a"), relayRemoteAddr("dev-b"))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
	req.RemoteAddr = relayRemoteAddr("dev-a")
	assert.Equal(t, relayRemoteAddr("dev-a"), env.srv.clientIPKey(req), "the synthetic address is its own bucket key")

	limit := authdefense.DefaultConfig().IPRateLimit
	throttled := false
	for i := 0; i <= limit+1; i++ {
		res := env.call(t, "dev-a", "exec-ad-a", http.MethodGet, "/api/v1/web/session", "")
		if res.status == http.StatusTooManyRequests {
			throttled = true
			break
		}
		require.Equal(t, http.StatusForbidden, res.status)
	}
	require.True(t, throttled, "device A's failures must exhaust device A's bucket")

	res := env.call(t, "dev-b", "exec-ad-b", http.MethodGet, "/api/v1/stewards", "")
	assert.Equal(t, http.StatusOK, res.status, "device B must not be throttled by device A: %s", res.body)
}

// Every permission-gated route of the main router sits behind
// authenticationMiddleware, so a relay principal reaching a gate has passed the
// relay authentication path (its tenant lock included).
func TestRelayRouteGuard_EveryGatedRouteIsAuthenticated(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	underAPI := map[*mux.Route]bool{}
	var outside []string
	require.NoError(t, env.srv.router.Walk(func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		if router == env.srv.apiRouter {
			underAPI[route] = true
		}
		if _, gated := route.GetHandler().(permissionGate); !gated {
			return nil
		}
		in := underAPI[route]
		for _, a := range ancestors {
			in = in || underAPI[a]
		}
		if !in {
			tpl, _ := route.GetPathTemplate()
			outside = append(outside, tpl)
		}
		return nil
	}))
	assert.Empty(t, outside, "permission-gated routes outside the authenticated api subrouter")
}

func TestAuthenticateRelayPrincipal_RequiresTheTenantLock(t *testing.T) {
	srv := setupTestServer(t)
	relay := &Principal{Channel: AuthChannelRelay, ID: "relay:x", TenantID: "tenant-a", Permissions: []string{}}
	reached := false
	h := srv.authenticationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	}))
	for _, lock := range []*string{nil, strPtr("tenant-b"), strPtr("")} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
		ctx := context.WithValue(req.Context(), relayPrincipalKey, relay)
		if lock != nil {
			ctx = ctxkeys.WithExactTenantLock(ctx, *lock)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(ctx))
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.False(t, reached)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
	ctx := ctxkeys.WithExactTenantLock(context.WithValue(req.Context(), relayPrincipalKey, relay), "tenant-a")
	h.ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))
	assert.True(t, reached)
}

func strPtr(s string) *string { return &s }

// The package's subtree decisions, called directly with the tenant manager honouring
// the lock: with the lock only the locked tenant is in reach, without it the subtree is.
func TestExactTenantLock_SubtreeDecisions(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	s := env.srv
	open := context.Background()
	locked := ctxkeys.WithExactTenantLock(open, "msp-a")
	principal := &Principal{Channel: AuthChannelRelay, ID: "relay:x", TenantID: "msp-a", Permissions: []string{}}

	assert.True(t, s.tenantSubtreeContains(open, "msp-a", "client-1"))
	assert.False(t, s.tenantSubtreeContains(locked, "msp-a", "client-1"))
	assert.True(t, s.tenantSubtreeContains(locked, "msp-a", "msp-a"))

	assert.True(t, s.tenantSubtreeIDs(open, "msp-a").Contains("client-1"))
	assert.Equal(t, tenantSubtreeSet{"msp-a": {}}, s.tenantSubtreeIDs(locked, "msp-a"))
	assert.Empty(t, s.tenantDescendantIDs(locked, "msp-a"))

	assert.Equal(t, tenantAuthAllowed, s.authorizeTenantAccess(open, principal, "client-1"))
	assert.Equal(t, tenantAuthDenied, s.authorizeTenantAccess(locked, principal, "client-1"))
	assert.Equal(t, tenantAuthAllowed, s.authorizeTenantAccess(locked, principal, "msp-a"))

	scope := ctxkeys.NewTenantScope("msp-a")
	assert.Equal(t, tenantAuthAllowed, s.tenantAccessForScope(open, scope, "client-1", "test"))
	assert.Equal(t, tenantAuthDenied, s.tenantAccessForScope(locked, scope, "client-1", "test"))

	assert.Equal(t, execScopeAllowed, s.enforceExecTenantScope(open, env.stewards["client-1"], "msp-a"))
	assert.Equal(t, execScopeForbidden, s.enforceExecTenantScope(locked, env.stewards["client-1"], "msp-a"))
	assert.Equal(t, execScopeAllowed, s.enforceExecTenantScope(locked, env.stewards["msp-a"], "msp-a"))

	active, _, err := s.directChildren(open, "msp-a")
	require.NoError(t, err)
	assert.Equal(t, []string{"client-1"}, active)
	active, inactive, err := s.directChildren(locked, "msp-a")
	require.NoError(t, err)
	assert.Empty(t, active)
	assert.Empty(t, inactive)

	inside, err := s.tenantManager.IsTenantAncestor(locked, testRootTenantID, "client-1")
	require.NoError(t, err)
	assert.False(t, inside)
}

// The guard reads every tenant-naming path variable, not only {tenant_id}: the
// policy routes name the tenant in {tenant_path}. Another tenant's policy answers
// exactly like a missing tenant's.
func TestRelayRouteGuard_TenantPathVariablesAnswerAsMissing(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.grant(t, "dev-a", "msp-a", "exec-tp", relayRunGrantableKnownPermissions(t, env.srv, "msp-a"))

	for _, suffix := range []string{"refresh-policy", "assurance-policy"} {
		got := env.call(t, "dev-a", "exec-tp", http.MethodGet, "/api/v1/tenants/client-1/"+suffix, "")
		missing := env.call(t, "dev-a", "exec-tp", http.MethodGet, "/api/v1/tenants/no-such-tenant/"+suffix, "")
		assert.NotEqual(t, http.StatusOK, got.status, suffix)
		assert.Equal(t, missing.status, got.status, suffix)
		assert.Equal(t, missing.code(t), got.code(t), suffix)
		assert.Equal(t, string(missing.body[:bytesIndexTimestamp(missing.body)]), string(got.body[:bytesIndexTimestamp(got.body)]), suffix)

		own := env.call(t, "dev-a", "exec-tp", http.MethodGet, "/api/v1/tenants/msp-a/"+suffix, "")
		assert.NotEqual(t, "RELAY_TENANT_DENIED", own.code(t), "the run's own tenant is not refused by the guard: %s", own.body)
	}
}

// bytesIndexTimestamp is the offset of the error body's timestamp field, so two
// error bodies compare without it.
func bytesIndexTimestamp(b []byte) int {
	if i := strings.Index(string(b), `"timestamp"`); i >= 0 {
		return i
	}
	return len(b)
}

// A body the guard cannot inspect within its peek limit is answered 413 with its
// own code, not as a tenant refusal.
func TestRelayRouteGuard_OversizedBodyAnswers413(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	env.grant(t, "dev-a", "msp-a", "exec-big", []string{"steward:validate-config"})

	big := `{"pad":"` + strings.Repeat("x", automationRequestBodyPeekLimit+16) + `"}`
	res := env.call(t, "dev-a", "exec-big", http.MethodPost,
		"/api/v1/stewards/"+env.stewards["msp-a"]+"/config/validate", b64(big))
	assert.Equal(t, http.StatusRequestEntityTooLarge, res.status, string(res.body))
	assert.Equal(t, "RELAY_BODY_TOO_LARGE", res.code(t))
}

// The handlers that list a tenant's children (fan-out, M365 client configs) read
// them through the tenant manager, which honours the relay's exact-tenant lock: a
// relay principal whose list names their permissions sees no child of its tenant.
func TestRelayChildListingSeesNoChildren(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	ctx := context.Background()
	active, inactive, err := env.srv.directChildren(ctx, "msp-a")
	require.NoError(t, err)
	require.Contains(t, active, "client-1", "precondition: msp-a has a child")
	assert.Empty(t, inactive)

	locked := ctxkeys.WithExactTenantLock(ctx, "msp-a")
	active, inactive, err = env.srv.directChildren(locked, "msp-a")
	require.NoError(t, err)
	assert.Empty(t, active, "under the relay's lock no child is listed")
	assert.Empty(t, inactive)
	children, err := env.srv.tenantManager.ListTenants(locked, &business.TenantFilter{ParentID: "msp-a"})
	require.NoError(t, err)
	assert.Empty(t, children, "the M365 client listing reads the same filtered list")
}
