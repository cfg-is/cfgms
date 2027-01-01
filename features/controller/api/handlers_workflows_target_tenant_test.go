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
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// Manual runs that target one tenant in the caller's subtree (ADR-036 Amendment 3
// point 7, Epic #6490). Tenant tree used by every test here:
//
//	root
//	 |- msp-a
//	 |   |- client-1
//	 |   |   `- site-a
//	 |   `- client-2
//	 `- msp-b
//	     `- client-b1
const (
	mrMSP         = "msp-a"
	mrClient1     = "client-1"
	mrClient2     = "client-2"
	mrSite        = "site-a"
	mrOtherMSP    = "msp-b"
	mrOtherClient = "client-b1"
)

type manualRunFixture struct {
	srv       *Server
	handler   *WorkflowHandler
	router    *mux.Router
	cs        cfgconfig.ConfigStore
	engine    *workflow.Engine
	execStore business.WorkflowExecutionStore
	approvals business.ApprovalStore
	// secrets is the engine's secret store; approval gates need one. Nil unless the
	// fixture was built with newManualRunFixtureWithSecrets.
	secrets secretsif.SecretStore
	// beforeEngineVerify, when set, runs once before the engine's next Publication
	// verification at admission: what changes after the controller's start check.
	beforeEngineVerify atomic.Pointer[func()]
}

// newManualRunFixture builds a real server with a real tenant tree and audit manager, a
// real engine over a real config store and a real durable execution store, and wires
// the workflow handler through SetWorkflowHandler as production does. Only the route
// permission gate is replaced by an always-allow gate: these tests are about tenants.
func newManualRunFixture(t *testing.T) *manualRunFixture {
	t.Helper()
	return newManualRunFixtureWithSecrets(t, nil)
}

// newManualRunFixtureWithSecrets is newManualRunFixture whose engine uses secrets, so
// runs can stop at an approval gate.
func newManualRunFixtureWithSecrets(t *testing.T, secrets secretsif.SecretStore) *manualRunFixture {
	t.Helper()
	srv := setupTestServer(t)
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, srv.tenantManager))
	for _, tr := range []tenant.TenantRequest{
		{ID: mrMSP, ParentID: testRootTenantID},
		{ID: mrOtherMSP, ParentID: testRootTenantID},
		{ID: mrClient1, ParentID: mrMSP},
		{ID: mrClient2, ParentID: mrMSP},
		{ID: mrSite, ParentID: mrClient1},
		{ID: mrOtherClient, ParentID: mrOtherMSP},
	} {
		tr := tr
		_, err := srv.tenantManager.CreateTenant(ctx, &tr)
		require.NoError(t, err)
	}
	wireCrossingStore(t, srv)

	sm := pkgtesting.SetupTestStorage(t)
	f := &manualRunFixture{srv: srv, cs: sm.GetConfigStore(), execStore: sm.GetWorkflowExecutionStore(), approvals: sm.GetApprovalStore(), secrets: secrets}
	// Workflow version permission lists live in the same config store, as in production.
	srv.SetPrivilegeStore(f.cs)
	require.NotNil(t, f.execStore, "the test storage provides a durable execution store")
	f.engine = f.newEngine(t)
	f.handler = NewWorkflowHandler(f.engine, f.cs, nil, logging.NewNoopLogger())
	srv.SetWorkflowHandler(f.handler)
	f.handler.SetRequirePermFn(allowAllPermFn)
	f.router = newWorkflowRouter(f.handler)
	return f
}

// newEngine builds an engine over the fixture's durable execution store and config
// store, as the controller does: nested references resolve through the store (at the
// bound version for a run whose Publication binds its calls), and each called version
// passes the controller's check (workflow.NewComposedWorkflowCheck over
// Server.VerifyWorkflowPublication).
func (f *manualRunFixture) newEngine(t *testing.T) *workflow.Engine {
	t.Helper()
	e := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), f.secrets, nil, nil, nil, nil,
		workflow.WithExecutionStore(f.execStore), workflow.WithApprovalStore(f.approvals),
		workflow.WithRunFinishedHook(RunFinishedAuditHook(f.srv.auditManager, logging.NewNoopLogger())),
		workflow.WithContentPermissionLookup(f.srv.WorkflowStepPermissions),
		workflow.WithPublicationVerifier(func(ctx context.Context, vw *workflow.VersionedWorkflow) error {
			if hook := f.beforeEngineVerify.Swap(nil); hook != nil {
				(*hook)()
			}
			return engineVerifierOf(f.srv)(ctx, vw)
		}))
	e.SetWorkflowResolver(workflow.NewStoreWorkflowResolver(f.cs))
	e.SetWorkflowVersionResolver(workflow.NewStoreWorkflowVersionResolver(f.cs))
	e.SetComposedWorkflowCheck(workflow.NewComposedWorkflowCheck(f.srv.VerifyWorkflowPublication))
	t.Cleanup(e.Shutdown)
	return e
}

func mrOperator(id, tenantID string) *Principal {
	return &Principal{ID: id, Name: id, Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong, TenantID: tenantID,
		Permissions: []string{"workflow:list", "workflow:read", "workflow:write", "workflow:execute", "workflow:cancel"}}
}

func mrAPIKey(id, tenantID string) *Principal {
	return &Principal{ID: id, Name: id, Channel: AuthChannelAPIKey, Assurance: session.AssuranceMachine, TenantID: tenantID,
		Permissions: []string{"workflow:list", "workflow:read", "workflow:execute", "workflow:cancel"}}
}

func (f *manualRunFixture) do(t *testing.T, method, path string, p *Principal, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, requestAsPrincipal(t, method, path, "", p, body))
	return rec
}

// store writes a workflow version into tenantID's library. The marker names the only
// step, so a test can tell which tenant's copy ran.
func (f *manualRunFixture) store(t *testing.T, tenantID, name, version string, steps ...workflow.Step) {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	if len(steps) == 0 {
		steps = []workflow.Step{delayStep(tenantID+"-step", time.Millisecond)}
	}
	require.NoError(t, workflow.NewWorkflowStore(f.cs, tenantID).StoreWorkflow(context.Background(), &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: name, Version: version, Steps: steps},
		SemanticVersion: *sv,
	}))
}

func (f *manualRunFixture) held(t *testing.T, tenantID, name string) bool {
	t.Helper()
	_, err := workflow.NewWorkflowStore(f.cs, tenantID).GetLatestWorkflow(context.Background(), name)
	return err == nil
}

// TestManualRun_WriteRoutesIgnoreTenantParameterApprovalRoutesDecideIt pins the behaviour
// of the write routes for a tenant-scoped caller: ?tenant= is ignored and they act in the
// caller's own tenant, exactly as before tenant targeting existed for the read and run
// routes. The approval routes are not write routes in this sense: they decide ?tenant=
// like the read and run routes, so another MSP's tenant is refused.
func TestManualRun_WriteRoutesIgnoreTenantParameterApprovalRoutesDecideIt(t *testing.T) {
	f := newManualRunFixture(t)
	op := mrOperator("msp-operator", mrMSP)

	rec := f.do(t, http.MethodPost, "/workflows?tenant="+mrClient1, op, minimalWorkflowBody("pinned"))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.True(t, f.held(t, mrMSP, "pinned"), "create stores in the caller's own tenant")
	assert.False(t, f.held(t, mrClient1, "pinned"), "create never stores in the named tenant")

	rec = f.do(t, http.MethodPut, "/workflows/pinned?tenant="+mrOtherMSP, op, mustMarshal(CreateWorkflowRequest{
		Version: "1.1.0", Steps: []workflow.Step{{Name: "step1", Type: workflow.StepTypeTask}},
	}))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	vw, err := workflow.NewWorkflowStore(f.cs, mrMSP).GetLatestWorkflow(context.Background(), "pinned")
	require.NoError(t, err)
	assert.Equal(t, "1.1.0", vw.SemanticVersion.String(), "update writes the caller's own tenant")
	assert.False(t, f.held(t, mrOtherMSP, "pinned"))

	rec = f.do(t, http.MethodPost, "/workflows/validate?tenant=no-such-tenant", op, minimalWorkflowBody("v"))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	// The approval routes take ?tenant= like the read and run routes (a run in a client
	// tenant files its approval there): another MSP's tenant is refused.
	rec = f.do(t, http.MethodGet, "/workflows/approvals?tenant="+mrOtherMSP, op, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	f.store(t, mrClient1, "client-owned", "1.0.0")
	rec = f.do(t, http.MethodDelete, "/workflows/client-owned?tenant="+mrClient1, op, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, "delete looks only in the caller's own tenant: %s", rec.Body.String())
	assert.True(t, f.held(t, mrClient1, "client-owned"))

	rec = f.do(t, http.MethodDelete, "/workflows/pinned?tenant="+mrClient1, op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.False(t, f.held(t, mrMSP, "pinned"), "delete removes the caller's own workflow")
}

var timestampField = regexp.MustCompile(`"timestamp":"[^"]*"`)

// normalizedBody is the response body with its timestamp replaced, so two refusals can
// be compared byte for byte.
func normalizedBody(rec *httptest.ResponseRecorder) string {
	return timestampField.ReplaceAllString(rec.Body.String(), `"timestamp":"T"`)
}

// unknownTenantBody is the 404 a root caller gets today for a tenant that does not
// exist (selectAuthorizedTenant), normalized.
func (f *manualRunFixture) unknownTenantBody(t *testing.T) string {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/workflows?tenant=no-such-tenant", rootScopedPrincipal("root-operator-mr"), nil)
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "TENANT_NOT_FOUND")
	return normalizedBody(rec)
}

// TestManualRun_TargetRefusalMatrix proves a tenant-scoped caller may name its own
// tenant or a descendant, and that every other value — a sibling, the parent, another
// MSP's tenant, an unknown id, an empty or path-unsafe value — gets the same 404 body
// an unknown tenant gets today, so the answer is no existence oracle.
func TestManualRun_TargetRefusalMatrix(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	want := f.unknownTenantBody(t)

	cases := []struct {
		caller  *Principal
		allowed []string
		refused []string
	}{
		{
			caller:  mrOperator("msp-operator", mrMSP),
			allowed: []string{mrMSP, mrClient1, mrSite},
			refused: []string{testRootTenantID, mrOtherMSP, mrOtherClient, "no-such-tenant", "", "..%2F" + mrOtherMSP, mrClient1 + "%2F..", "a%5Cb"},
		},
		{
			caller:  mrOperator("client-operator", mrClient1),
			allowed: []string{mrClient1, mrSite},
			refused: []string{mrClient2, mrMSP, testRootTenantID, mrOtherClient, "no-such-tenant", ""},
		},
		{
			caller:  mrAPIKey("msp-key", mrMSP),
			allowed: []string{mrMSP, mrClient2},
			refused: []string{mrOtherMSP, mrOtherClient, "no-such-tenant"},
		},
	}
	for _, tc := range cases {
		for _, target := range tc.allowed {
			rec := f.do(t, http.MethodGet, "/workflows?tenant="+target, tc.caller, nil)
			assert.Equal(t, http.StatusOK, rec.Code, "%s -> %s: %s", tc.caller.ID, target, rec.Body.String())
		}
		for _, target := range tc.refused {
			rec := f.do(t, http.MethodGet, "/workflows?tenant="+target, tc.caller, nil)
			assert.Equal(t, http.StatusNotFound, rec.Code, "%s -> %q", tc.caller.ID, target)
			assert.Equal(t, want, normalizedBody(rec), "%s -> %q must answer exactly like an unknown tenant", tc.caller.ID, target)
		}
	}

	// A repeated parameter is refused the same way rather than picking one value.
	rec := f.do(t, http.MethodGet, "/workflows?tenant="+mrClient1+"&tenant="+mrOtherMSP, mrOperator("msp-operator", mrMSP), nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, want, normalizedBody(rec))

	f.assertRootTenantCallersNeedCrossing(t, want)
}

// rootTenantCallers are principals bound to the root tenant without GlobalScope: an API
// key minted with no tenant and an account created in the root tenant. Their scope is
// a tenant scope over the root tenant.
func rootTenantCallers() []*Principal {
	return []*Principal{
		{ID: "root-tenant-key", Name: "root-tenant-key", Channel: AuthChannelAPIKey, Assurance: session.AssuranceMachine, TenantID: testRootTenantID,
			Permissions: []string{"workflow:execute"}},
		{ID: "root-tenant-account", Name: "root-tenant-account", Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong,
			TenantID: testRootTenantID, AccountBound: true, Permissions: []string{"workflow:execute"}},
	}
}

// rootTenantRunners are rootTenantCallers whose account is stored: the one start check
// reads a person's account fresh, so an account principal starts a run only when its
// account exists, holds workflow:execute and, below the root tenant, has a crossing.
func (f *manualRunFixture) rootTenantRunners(t *testing.T) []*Principal {
	t.Helper()
	callers := rootTenantCallers()
	for i, p := range callers {
		if !p.AccountBound {
			callers[i] = f.mintedKey(t, p)
			continue
		}
		rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{
			Username: p.Name, TenantID: testRootTenantID, Permissions: []string{"workflow:execute"},
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		p.ID = testAccountID(t, f.srv, p.Name)
	}
	return callers
}

// mintedKey is p, an API key principal, backed by a stored key with p's tenant and
// permissions: a running run re-reads the key that started it (Epic #6900), so a run
// started by a key with no record stops at its first step.
func (f *manualRunFixture) mintedKey(t *testing.T, p *Principal) *Principal {
	t.Helper()
	key, err := f.srv.generateEphemeralKey(p.Name, p.Permissions, time.Hour, p.TenantID)
	require.NoError(t, err)
	c := *p
	c.ID = key.ID
	return &c
}

// sixRoutes are the read and run routes for workflow "slow" and execution execID.
func sixRoutes(execID string) []struct{ method, path string } {
	return []struct{ method, path string }{
		{http.MethodGet, "/workflows"},
		{http.MethodGet, "/workflows/slow"},
		{http.MethodPost, "/workflows/slow/execute"},
		{http.MethodGet, "/workflows/slow/executions"},
		{http.MethodGet, "/workflows/slow/executions/" + execID},
		{http.MethodPost, "/workflows/slow/executions/" + execID + "/cancel"},
	}
}

// assertRootTenantCallersNeedCrossing: a caller whose scope tenant is the root tenant
// gets, for an MSP tenant and for a client tenant, exactly the crossing challenge a
// root-scoped caller gets on each of the six routes while no crossing is active, the
// unknown-tenant 404 for an unknown tenant, and access once a crossing admits it. Its
// target resolves names in that tenant only, as a root-scoped caller's does.
func (f *manualRunFixture) assertRootTenantCallersNeedCrossing(t *testing.T, unknownBody string) {
	t.Helper()
	root := rootScopedPrincipal("root-operator-mr")
	for _, target := range []string{mrMSP, mrClient1} {
		f.store(t, target, "slow", "1.0.0", delayStep("wait", 30*time.Second))
	}
	f.store(t, mrMSP, "msp-only", "1.0.0")
	for _, caller := range rootTenantCallers() {
		for _, target := range []string{mrMSP, mrClient1} {
			for _, route := range sixRoutes("exec_1_0") {
				path := route.path + "?tenant=" + target
				rec := f.do(t, route.method, path, caller, []byte("{}"))
				require.Equal(t, http.StatusUnauthorized, rec.Code, "%s %s %s: %s", caller.ID, route.method, path, rec.Body.String())
				assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
				rootRec := f.do(t, route.method, path, root, []byte("{}"))
				assert.Equal(t, rootRec.Code, rec.Code)
				assert.Equal(t, rootRec.Body.String(), rec.Body.String(), "%s gets the root-scoped caller's challenge on %s %s", caller.ID, route.method, path)
			}
		}
		rec := f.do(t, http.MethodGet, "/workflows?tenant=no-such-tenant", caller, nil)
		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, unknownBody, normalizedBody(rec))
	}
	all, err := f.engine.ListExecutions(context.Background(), mrClient1)
	require.NoError(t, err)
	require.Empty(t, all, "nothing ran without a crossing")

	now := time.Now()
	require.NoError(t, f.srv.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-mr-msp-a", TenantID: mrMSP, Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	for _, caller := range f.rootTenantRunners(t) {
		for _, target := range []string{mrMSP, mrClient1} {
			id := f.executeOK(t, "/workflows/slow/execute?tenant="+target, caller)
			t.Cleanup(func() { _ = f.engine.CancelExecution(id) })
			for _, route := range sixRoutes(id) {
				if route.method == http.MethodPost && strings.HasSuffix(route.path, "/execute") {
					continue
				}
				rec := f.do(t, route.method, route.path+"?tenant="+target, caller, nil)
				assert.Equal(t, http.StatusOK, rec.Code, "%s %s %s?tenant=%s: %s", caller.ID, route.method, route.path, target, rec.Body.String())
			}
		}
		rec := f.do(t, http.MethodGet, "/workflows/msp-only?tenant="+mrClient1, caller, nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, "the target's chain stops at the target, as for a root-scoped caller")
	}
}

// Every read and run route refuses an out-of-subtree target with the same body, and the
// refusal reaches neither the store nor the engine.
func TestManualRun_EveryReadAndRunRouteRefusesTheSameWay(t *testing.T) {
	f := newManualRunFixture(t)
	want := f.unknownTenantBody(t)
	f.store(t, mrOtherMSP, "theirs", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/workflows"},
		{http.MethodGet, "/workflows/theirs"},
		{http.MethodPost, "/workflows/theirs/execute"},
		{http.MethodGet, "/workflows/theirs/executions"},
		{http.MethodGet, "/workflows/theirs/executions/exec_1_0"},
		{http.MethodPost, "/workflows/theirs/executions/exec_1_0/cancel"},
	} {
		for _, target := range []string{mrOtherMSP, "no-such-tenant"} {
			rec := f.do(t, route.method, route.path+"?tenant="+target, op, []byte("{}"))
			assert.Equal(t, http.StatusNotFound, rec.Code, "%s %s?tenant=%s", route.method, route.path, target)
			assert.Equal(t, want, normalizedBody(rec), "%s %s?tenant=%s", route.method, route.path, target)
		}
	}
	all, err := f.engine.ListExecutions(context.Background(), mrOtherMSP)
	require.NoError(t, err)
	assert.Empty(t, all, "a refused run starts nothing")
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return out
}

// executeOK starts the named workflow and returns the execution id.
func (f *manualRunFixture) executeOK(t *testing.T, path string, p *Principal) string {
	t.Helper()
	rec := f.do(t, http.MethodPost, path, p, []byte("{}"))
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	id, _ := decodeMap(t, rec)["execution_id"].(string)
	require.NotEmpty(t, id)
	return id
}

// waitRunning waits until a run has started: the engine creates a run as pending and marks
// it running from the goroutine it starts.
func (f *manualRunFixture) waitRunning(t *testing.T, tenantID, id string) {
	t.Helper()
	require.Eventually(t, func() bool {
		ex, err := f.engine.GetExecution(context.Background(), tenantID, id)
		return err == nil && ex.GetStatus() == workflow.StatusRunning
	}, 10*time.Second, 10*time.Millisecond, "run %s reaches running", id)
}

func (f *manualRunFixture) waitTerminal(t *testing.T, engine *workflow.Engine, tenantID, id string) *workflow.WorkflowExecution {
	t.Helper()
	var got *workflow.WorkflowExecution
	require.Eventually(t, func() bool {
		ex, err := engine.GetExecution(context.Background(), tenantID, id)
		if err != nil {
			return false
		}
		got = ex
		return finished(ex.Status)
	}, 10*time.Second, 10*time.Millisecond)
	return got
}

// An MSP operator runs the MSP's workflow in a client tenant: the execution runs and is
// stored under the client tenant, records who ran it, on what authority, which version
// and the owner tenant, and is readable with ?tenant= on the execution routes.
func TestManualRun_MSPOperatorRunsMSPWorkflowInClientTenant(t *testing.T) {
	t.Parallel()
	for name, caller := range map[string]*Principal{
		"person":  mrOperator("msp-operator", mrMSP),
		"API key": mrAPIKey("msp-key", mrMSP),
	} {
		t.Run(name, func(t *testing.T) {
			f := newManualRunFixture(t)
			var origin *business.RunOrigin
			if caller.Channel == AuthChannelAPIKey {
				caller = f.mintedKey(t, caller)
				origin = &business.RunOrigin{Kind: business.RunOriginAPIKey, ID: caller.ID}
			}
			f.store(t, mrMSP, "patch", "1.0.0")
			f.store(t, mrMSP, "patch", "1.2.0")

			id := f.executeOK(t, "/workflows/patch/execute?tenant="+mrClient1, caller)
			ex := f.waitTerminal(t, f.engine, mrClient1, id)
			assert.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
			assert.Equal(t, mrClient1, ex.TenantID, "the run executes in the target tenant")
			assert.Equal(t, []string{mrMSP + "-step"}, ranSteps(ex))
			wantKind := workflow.RunInitiatorUser
			if caller.Channel == AuthChannelAPIKey {
				wantKind = workflow.RunInitiatorAPIKey
			}
			require.NotNil(t, ex.Record)
			if origin != nil && ex.Record.Origin != nil {
				assert.False(t, ex.Record.Origin.StartedAt.IsZero(), "the origin records when the run started")
				origin.StartedAt = ex.Record.Origin.StartedAt
			}
			assert.Equal(t, workflow.RunRecord{
				StartedBy: workflow.RunInitiator{Kind: wantKind, ID: caller.ID},
				Authority: workflow.RunAuthorityCaller, Version: "1.2.0", OwnerTenant: mrMSP, Origin: origin,
			}, *ex.Record)

			_, err := f.engine.GetExecution(context.Background(), mrMSP, id)
			assert.ErrorIs(t, err, workflow.ErrExecutionNotFound, "the run is not stored under the owner tenant")

			rec := f.do(t, http.MethodGet, "/workflows/patch/executions/"+id+"?tenant="+mrClient1, caller, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			got := decodeMap(t, rec)
			assert.Equal(t, mrClient1, got["tenant_id"])
			assert.Equal(t, map[string]interface{}{
				"started_by": map[string]interface{}{"kind": string(wantKind), "id": caller.ID},
				"authority":  "caller", "version": "1.2.0", "owner_tenant": mrMSP,
			}, got["run_record"])

			rec = f.do(t, http.MethodGet, "/workflows/patch/executions?tenant="+mrClient1, caller, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.EqualValues(t, 1, decodeMap(t, rec)["count"])
			assert.Contains(t, rec.Body.String(), `"owner_tenant":"`+mrMSP+`"`)

			rec = f.do(t, http.MethodGet, "/workflows/patch/executions/"+id, caller, nil)
			assert.Equal(t, http.StatusNotFound, rec.Code, "without ?tenant= the caller's own tenant is read")
		})
	}
}

func (f *manualRunFixture) ambiguous(t *testing.T, rec *httptest.ResponseRecorder, holders ...string) {
	t.Helper()
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	got := decodeMap(t, rec)
	assert.Equal(t, "WORKFLOW_NAME_AMBIGUOUS", got["code"])
	want := make([]interface{}, 0, len(holders))
	for _, h := range holders {
		want = append(want, h)
	}
	assert.Equal(t, want, got["holders"])
}

// In a targeted request a name held by more than one tenant of the chain is never
// resolved silently: without ?origin= the run and the get answer 409 naming the
// holders, and nothing starts; ?origin= picks the holder; an origin off the chain is
// the 404 an unknown workflow gets. The list returns every holder's entry.
func TestManualRun_AmbiguousNameNeedsOrigin(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "patch", "2.0.0")
	f.store(t, mrClient1, "patch", "1.0.0")
	f.store(t, mrMSP, "msp-only", "1.0.0")
	f.store(t, mrOtherMSP, "other-only", "1.0.0")
	f.store(t, testRootTenantID, "root-only", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	f.ambiguous(t, f.do(t, http.MethodPost, "/workflows/patch/execute?tenant="+mrClient1, op, []byte("{}")), mrClient1, mrMSP)
	f.ambiguous(t, f.do(t, http.MethodGet, "/workflows/patch?tenant="+mrClient1, op, nil), mrClient1, mrMSP)
	all, err := f.engine.ListExecutions(context.Background(), mrClient1)
	require.NoError(t, err)
	assert.Empty(t, all, "an ambiguous run starts nothing")

	id := f.executeOK(t, "/workflows/patch/execute?tenant="+mrClient1+"&origin="+mrMSP, op)
	ex := f.waitTerminal(t, f.engine, mrClient1, id)
	assert.Equal(t, []string{mrMSP + "-step"}, ranSteps(ex), "the named holder's copy ran")
	require.NotNil(t, ex.Record)
	assert.Equal(t, "2.0.0", ex.Record.Version)
	assert.Equal(t, mrMSP, ex.Record.OwnerTenant)

	own := f.executeOK(t, "/workflows/patch/execute?tenant="+mrClient1+"&origin="+mrClient1, op)
	ex = f.waitTerminal(t, f.engine, mrClient1, own)
	assert.Equal(t, []string{mrClient1 + "-step"}, ranSteps(ex))
	assert.Empty(t, ex.Record.OwnerTenant)

	for _, origin := range []string{mrOtherMSP, testRootTenantID, mrSite, "no-such-tenant"} {
		rec := f.do(t, http.MethodPost, "/workflows/patch/execute?tenant="+mrClient1+"&origin="+origin, op, []byte("{}"))
		assert.Equal(t, http.StatusNotFound, rec.Code, origin)
		assert.Equal(t, `{"error":"workflow \"patch\" not found"}`+"\n", rec.Body.String(), origin)
	}

	// Executions: without origin both runs are listed, with origin only that holder's.
	rec := f.do(t, http.MethodGet, "/workflows/patch/executions?tenant="+mrClient1, op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 2, decodeMap(t, rec)["count"])
	rec = f.do(t, http.MethodGet, "/workflows/patch/executions?tenant="+mrClient1+"&origin="+mrMSP, op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 1, decodeMap(t, rec)["count"])
	rec = f.do(t, http.MethodGet, "/workflows/patch/executions/"+own+"?tenant="+mrClient1+"&origin="+mrMSP, op, nil)
	assert.Equal(t, http.StatusForbidden, rec.Code, "the client's run is not a run of the MSP's workflow")
	rec = f.do(t, http.MethodGet, "/workflows/patch/executions/"+own+"?tenant="+mrClient1+"&origin="+mrClient1, op, nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// The list for the targeted tenant shows every holder's entry, marked.
	rec = f.do(t, http.MethodGet, "/workflows?tenant="+mrClient1, op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list struct {
		Workflows []map[string]interface{} `json:"workflows"`
		Count     int                      `json:"count"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	entries := map[string]map[string]interface{}{}
	for _, w := range list.Workflows {
		entries[w["origin_tenant"].(string)+"/"+w["name"].(string)] = w
	}
	require.Len(t, entries, 3, "nothing above the caller's scope tenant: %s", rec.Body.String())
	assert.Equal(t, "1.0.0", entries[mrClient1+"/patch"]["version"])
	assert.NotContains(t, entries[mrClient1+"/patch"], "inherited", "the target's own entry is not inherited")
	assert.Equal(t, "2.0.0", entries[mrMSP+"/patch"]["version"])
	assert.Equal(t, true, entries[mrMSP+"/patch"]["inherited"])
	assert.Equal(t, true, entries[mrMSP+"/msp-only"]["inherited"])
	assert.Equal(t, 3, list.Count)

	// A single holder resolves without origin, and get marks its origin.
	rec = f.do(t, http.MethodGet, "/workflows/msp-only?tenant="+mrClient1, op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got := decodeMap(t, rec)
	assert.Equal(t, mrMSP, got["origin_tenant"])
	assert.Equal(t, true, got["inherited"])
	rec = f.do(t, http.MethodGet, "/workflows/root-only?tenant="+mrClient1, op, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, "nothing above the caller's scope tenant is consulted")

	// The caller's own scope tenant: one-element chain, unchanged responses.
	rec = f.do(t, http.MethodGet, "/workflows", op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "origin_tenant")
	assert.NotContains(t, rec.Body.String(), "inherited")
	rec = f.do(t, http.MethodGet, "/workflows/patch", op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "origin_tenant")
}

// A tenant holding only deprecated versions of a name is a holder: the name is
// ambiguous, and naming that tenant resolves as its own store does.
func TestManualRun_DeprecatedOnlyHolderIsAHolder(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	require.NoError(t, workflow.NewWorkflowStore(f.cs, mrClient1).StoreWorkflow(context.Background(), &workflow.VersionedWorkflow{
		Workflow:        workflow.Workflow{Name: "patch", Version: "3.0.0", Steps: []workflow.Step{delayStep("deprecated-step", time.Millisecond)}},
		SemanticVersion: workflow.SemanticVersion{Major: 3}, Deprecated: true,
	}))
	op := mrOperator("msp-operator", mrMSP)

	f.ambiguous(t, f.do(t, http.MethodPost, "/workflows/patch/execute?tenant="+mrClient1, op, []byte("{}")), mrClient1, mrMSP)
	id := f.executeOK(t, "/workflows/patch/execute?tenant="+mrClient1+"&origin="+mrClient1, op)
	ex := f.waitTerminal(t, f.engine, mrClient1, id)
	assert.Equal(t, []string{"deprecated-step"}, ranSteps(ex))
	assert.Equal(t, "3.0.0", ex.Record.Version)
}

// A client-scoped caller never reaches a workflow its parent has not shared.
func TestManualRun_ClientCallerNeverReachesParentWorkflow(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "msp-only", "1.0.0")
	op := mrOperator("client-operator", mrClient1)

	for _, path := range []string{"/workflows/msp-only", "/workflows/msp-only?tenant=" + mrClient1, "/workflows/msp-only?tenant=" + mrSite} {
		rec := f.do(t, http.MethodGet, path, op, nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, path)
		rec = f.do(t, http.MethodPost, strings.Replace(path, "msp-only", "msp-only/execute", 1), op, []byte("{}"))
		assert.Equal(t, http.StatusNotFound, rec.Code, path)
	}
	rec := f.do(t, http.MethodGet, "/workflows?tenant="+mrSite, op, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "msp-only")
	all, err := f.engine.ListExecutions(context.Background(), mrClient1)
	require.NoError(t, err)
	assert.Empty(t, all)
}

// A root caller still needs an ADR-025 crossing for a client tenant.
func TestManualRun_RootCallerStillNeedsCrossing(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrClient1, "patch", "1.0.0")
	rec := f.do(t, http.MethodPost, "/workflows/patch/execute?tenant="+mrClient1, rootScopedPrincipal("root-operator-mr"), []byte("{}"))
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
}

// A run with no acting principal is refused before anything is resolved or started.
func TestManualRun_NoPrincipalIsRefused(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	req := withTenantContext(httptest.NewRequest(http.MethodPost, "/workflows/patch/execute", bytes.NewReader([]byte("{}"))), mrMSP)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Equal(t, "AUTHENTICATION_REQUIRED", codeOf(t, rec))
	all, err := f.engine.ListExecutions(context.Background(), mrMSP)
	require.NoError(t, err)
	assert.Empty(t, all)
}

// Executions of a run in a client tenant are listed, read and cancelled with ?tenant=.
func TestManualRun_ExecutionReadAndCancelWithTenant(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "slow", "1.0.0", delayStep("wait", 30*time.Second))
	op := mrOperator("msp-operator", mrMSP)

	id := f.executeOK(t, "/workflows/slow/execute?tenant="+mrClient1, op)
	t.Cleanup(func() { _ = f.engine.CancelExecution(id) })

	rec := f.do(t, http.MethodPost, "/workflows/slow/executions/"+id+"/cancel", op, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, "the owner tenant holds no such run: %s", rec.Body.String())
	rec = f.do(t, http.MethodPost, "/workflows/slow/executions/"+id+"/cancel?tenant="+mrClient2, op, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, "another client holds no such run")

	rec = f.do(t, http.MethodPost, "/workflows/slow/executions/"+id+"/cancel?tenant="+mrClient1, op, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	ex := f.waitTerminal(t, f.engine, mrClient1, id)
	assert.Equal(t, workflow.StatusCancelled, ex.Status)
	require.NotNil(t, ex.Record)
	assert.Equal(t, mrMSP, ex.Record.OwnerTenant)
}

// The run record survives an engine restart over the same durable store.
func TestManualRun_RunRecordSurvivesEngineRestart(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)
	id := f.executeOK(t, "/workflows/patch/execute?tenant="+mrClient1, op)
	f.waitTerminal(t, f.engine, mrClient1, id)
	f.engine.Shutdown()

	restarted := f.newEngine(t)
	ex, err := restarted.GetExecution(context.Background(), mrClient1, id)
	require.NoError(t, err)
	require.NotNil(t, ex.Record)
	assert.Equal(t, workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: op.ID},
		Authority: workflow.RunAuthorityCaller, Version: "1.0.0", OwnerTenant: mrMSP,
	}, *ex.Record)
}

func (f *manualRunFixture) runAudit(t *testing.T, tenantID string) []*business.AuditEntry {
	t.Helper()
	require.NoError(t, f.srv.auditManager.Flush(context.Background()))
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range entries {
		if e.Action == workflowRunAuditAction {
			out = append(out, e)
		}
	}
	return out
}

// A manual run is audited under the run tenant; a refused target is audited as denied
// under the caller's tenant with the requested value sanitized, and the entry is the
// same whether or not the named tenant exists.
func TestManualRun_Audit(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	id := f.executeOK(t, "/workflows/patch/execute?tenant="+mrClient1, op)
	entries := f.runAudit(t, mrClient1)
	require.Len(t, entries, 1)
	e := entries[0]
	assert.Equal(t, business.AuditResultSuccess, e.Result)
	assert.Equal(t, op.ID, e.UserID)
	assert.Equal(t, business.AuditUserTypeHuman, e.UserType)
	assert.Equal(t, "patch", e.Details["workflow_name"])
	assert.Equal(t, "1.0.0", e.Details["workflow_version"])
	assert.Equal(t, mrMSP, e.Details["owner_tenant"])
	assert.Equal(t, id, e.Details["execution_id"])
	assert.Equal(t, "caller", e.Details["permissions_of"])
	assert.Empty(t, f.runAudit(t, mrMSP), "the allowed run is filed under the run tenant only")

	for _, target := range []string{mrOtherMSP, "no-such-tenant", "evil%0Aforged"} {
		rec := f.do(t, http.MethodPost, "/workflows/patch/execute?tenant="+target, op, []byte("{}"))
		require.Equal(t, http.StatusNotFound, rec.Code)
	}
	denied := f.runAudit(t, mrMSP)
	require.Len(t, denied, 3)
	for _, d := range denied {
		assert.Equal(t, business.AuditResultDenied, d.Result)
		assert.Equal(t, op.ID, d.UserID)
		assert.Equal(t, "target_tenant_refused", d.Details["reason"])
		assert.NotContains(t, d.Details["requested_tenant"], "\n", "the requested value is sanitized")
	}
	byRequested := map[interface{}]*business.AuditEntry{}
	for _, d := range denied {
		byRequested[d.Details["requested_tenant"]] = d
	}
	require.Contains(t, byRequested, mrOtherMSP)
	require.Contains(t, byRequested, "no-such-tenant")
	require.Contains(t, byRequested, "evil_forged", "control characters in the requested value are replaced")
	stripped := func(e *business.AuditEntry) map[string]interface{} {
		m := map[string]interface{}{}
		for k, v := range e.Details {
			if k != "requested_tenant" {
				m[k] = v
			}
		}
		return m
	}
	assert.Equal(t, stripped(byRequested[mrOtherMSP]), stripped(byRequested["no-such-tenant"]), "an existing and an unknown tenant are refused alike")
	assert.Empty(t, f.runAudit(t, mrOtherMSP), "nothing is filed under the refused tenant")
}

// publishClientTenant is a client tenant below the publish fixture's tenant.
const publishClientTenant = "tenant-a-c1"

// runPublishedInClient starts the publish fixture's workflow in the client tenant as an
// operator of the publish tenant and waits for an accepted run to finish.
func runPublishedInClient(t *testing.T, f *publishedRunFixture) (*httptest.ResponseRecorder, *workflow.WorkflowExecution) {
	t.Helper()
	req := requestAsPrincipal(t, http.MethodPost, "/workflows/publish-wf/execute?tenant="+publishClientTenant, "publish-wf", strongHumanPrincipal(), []byte("{}"))
	rec := httptest.NewRecorder()
	f.handler.handleExecuteWorkflow(rec, req)
	if rec.Code != http.StatusAccepted {
		return rec, nil
	}
	id, _ := decodeMap(t, rec)["execution_id"].(string)
	var exec *workflow.WorkflowExecution
	require.Eventually(t, func() bool {
		got, err := f.handler.engine.GetExecution(context.Background(), publishClientTenant, id)
		if err != nil {
			return false
		}
		exec = got
		return finished(got.Status)
	}, 15*time.Second, 10*time.Millisecond)
	return rec, exec
}

// A published version with script steps owned by the MSP tenant, run by an MSP operator
// in a client tenant, verifies against the owner tenant and queues its script steps;
// the same version is refused, as in the own-tenant case, once the signer has lost
// workflow:publish.
func TestManualRun_PublishedVersionVerifiesAgainstOwnerTenant(t *testing.T) {
	t.Parallel()
	f := newPublishedRunFixtureIn(t, publishClientTenant)
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, f.server.tenantManager))
	for _, tr := range []tenant.TenantRequest{
		{ID: publishTenant, ParentID: testRootTenantID},
		{ID: publishClientTenant, ParentID: publishTenant},
	} {
		tr := tr
		_, err := f.server.tenantManager.CreateTenant(ctx, &tr)
		require.NoError(t, err)
	}
	f.handler.SetTargetTenantResolution(f.server.selectWorkflowTargetTenant, f.server.workflowLibraryChain)
	f.store(t, "1.0.0", scriptSteps())
	require.Equal(t, http.StatusOK, f.publish(t, "1.0.0").Code)

	rec, exec := runPublishedInClient(t, f)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	require.Equal(t, workflow.StatusCompleted, exec.Status, exec.Error)
	assert.Equal(t, publishClientTenant, exec.TenantID)
	require.NotNil(t, exec.Record)
	assert.Equal(t, publishTenant, exec.Record.OwnerTenant)
	assert.Equal(t, 2, f.queue.GetQueueDepth(publishedRunDevice), "both library runs are queued in the client tenant")
	for _, entry := range f.queue.PeekForDevice(publishedRunDevice) {
		assert.Equal(t, publishTenant, entry.Metadata[scriptmodule.MetaPinOwnerTenant], "the script is pinned in the owner tenant's library")
	}

	revokeSetUpOf(t, f.server, f.username)
	rec, exec = runPublishedInClient(t, f)
	assert.NotEqual(t, http.StatusAccepted, rec.Code, "the signer's set-up was revoked: the start is refused")
	assert.Nil(t, exec)
	assert.Equal(t, 2, f.queue.GetQueueDepth(publishedRunDevice), "nothing more is queued")
}

// A grant run records the grant, the pinned version and the owner tenant of the
// inherited version, and the grant's execution read returns the record.
func TestAutomationWorkflowRun_RunRecordNamesTheGrant(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("only-step", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)

	ex := f.waitStatus(t, resp.ExecutionID, finished)
	require.NotNil(t, ex.Record)
	assert.Equal(t, workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorAutomationGrant, ID: f.grant.ID},
		Authority: workflow.RunAuthorityGrant, Version: "1.0.0", OwnerTenant: runMSP,
		Origin: &business.RunOrigin{Kind: business.RunOriginGrant, ID: f.grant.ID, Tenant: runMSP},
	}, *ex.Record)

	got := f.get(f.runPath(runID, "/executions/"+resp.ExecutionID), f.cred)
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	read := dataOf[map[string]any](t, got)
	assert.Equal(t, map[string]any{
		"started_by": map[string]any{"kind": "automation_grant", "id": f.grant.ID},
		"authority":  "grant", "version": "1.0.0", "owner_tenant": runMSP,
	}, read["run_record"])
}

// A refused target is audited on every read route as workflow.target_refused, and on
// execute as workflow.run, under the caller's own tenant.
func TestManualRun_RefusedTargetIsAuditedOnEveryRoute(t *testing.T) {
	f := newManualRunFixture(t)
	op := mrOperator("msp-operator", mrMSP)
	for _, route := range sixRoutes("exec_1_0") {
		rec := f.do(t, route.method, route.path+"?tenant="+mrOtherMSP, op, []byte("{}"))
		require.Equal(t, http.StatusNotFound, rec.Code, route.path)
	}
	require.NoError(t, f.srv.auditManager.Flush(context.Background()))
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: mrMSP})
	require.NoError(t, err)
	byAction := map[string]int{}
	for _, e := range entries {
		if e.Action != workflowRunAuditAction && e.Action != workflowTargetRefusedAuditAction {
			continue
		}
		byAction[e.Action]++
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Equal(t, op.ID, e.UserID)
		assert.Equal(t, mrOtherMSP, e.Details["requested_tenant"])
		assert.Equal(t, "target_tenant_refused", e.Details["reason"])
	}
	assert.Equal(t, map[string]int{workflowRunAuditAction: 1, workflowTargetRefusedAuditAction: 5}, byAction)
}

// Without a config store the execution routes still resolve and refuse ?tenant=
// before answering; they never fall back to the caller's own tenant.
func TestManualRun_TenantParameterIsNeverIgnoredWithoutConfigStore(t *testing.T) {
	f := newManualRunFixture(t)
	h := NewWorkflowHandler(f.engine, nil, nil, logging.NewNoopLogger())
	h.SetTargetTenantResolution(f.srv.selectWorkflowTargetTenant, f.srv.workflowLibraryChain)
	h.SetTenantResolution(f.srv.rootTenantID, f.srv.selectAuthorizedTenant)
	router := newWorkflowRouter(h)
	op := mrOperator("msp-operator", mrMSP)
	want := f.unknownTenantBody(t)

	for _, path := range []string{
		"/workflows/slow/executions?tenant=" + mrOtherMSP,
		"/workflows/slow/executions/exec_1_0?tenant=" + mrOtherMSP,
	} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, requestAsPrincipal(t, http.MethodGet, path, "", op, nil))
		assert.Equal(t, http.StatusNotFound, rec.Code, path)
		assert.Equal(t, want, normalizedBody(rec), path)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, requestAsPrincipal(t, http.MethodPost, "/workflows/slow/executions/exec_1_0/cancel?tenant="+mrOtherMSP, "", op, nil))
	assert.Equal(t, want, normalizedBody(rec))

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, requestAsPrincipal(t, http.MethodGet, "/workflows/slow/executions", "", op, nil))
	assert.Equal(t, http.StatusOK, rec.Code, "without ?tenant= the caller's own tenant, as before")
}

// failingTenantStore is the real tenant store with one lookup made to fail, for the
// fail-closed tests. Every other call goes to the real store.
type failingTenantStore struct {
	tenant.Store
	failList bool
	failGet  string
	failPath bool
}

func (s *failingTenantStore) GetTenantPath(ctx context.Context, tenantID string) ([]string, error) {
	if s.failPath {
		return nil, errors.New("tenant path unavailable")
	}
	return s.Store.GetTenantPath(ctx, tenantID)
}

func (s *failingTenantStore) ListTenants(ctx context.Context, filter *business.TenantFilter) ([]*business.TenantData, error) {
	if s.failList {
		return nil, errors.New("tenant listing unavailable")
	}
	return s.Store.ListTenants(ctx, filter)
}

func (s *failingTenantStore) GetTenant(ctx context.Context, id string) (*business.TenantData, error) {
	if id == s.failGet {
		return nil, errors.New("tenant lookup unavailable")
	}
	return s.Store.GetTenant(ctx, id)
}

// withFailingTenantStore swaps the fixture server's tenant manager for a new one over
// the real store wrapped by failingTenantStore (a new manager, so no root lookup is
// cached).
func (f *manualRunFixture) withFailingTenantStore(t *testing.T, wrap *failingTenantStore) {
	t.Helper()
	v, ok := testTenantStores.Load(f.srv.tenantManager)
	require.True(t, ok)
	wrap.Store = v.(tenant.Store)
	f.srv.tenantManager = tenant.NewManager(wrap, nil)
}

// A caller in the root tenant is refused with 503 for any other tenant when the
// root tenant cannot be confirmed — the tenant listing fails, or the caller's own
// tenant record cannot be read — and nothing is read or started. An MSP-scoped caller
// naming its own tenant needs no lookup and still works.
func TestManualRun_RootTenantCallerFailsClosedWhenRootLookupFails(t *testing.T) {
	t.Parallel()
	for name, wrap := range map[string]*failingTenantStore{
		"tenant listing fails":       {failList: true},
		"caller tenant lookup fails": {failGet: testRootTenantID},
	} {
		t.Run(name, func(t *testing.T) {
			f := newManualRunFixture(t)
			f.store(t, mrClient1, "patch", "1.0.0")
			f.store(t, mrMSP, "msp-wf", "1.0.0")
			now := time.Now()
			require.NoError(t, f.srv.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
				ID: "grant-fc-msp-a", TenantID: mrMSP, Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
				CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			}))
			f.withFailingTenantStore(t, wrap)
			for _, caller := range rootTenantCallers() {
				rec := f.do(t, http.MethodGet, "/workflows?tenant="+mrClient1, caller, nil)
				assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s list: %s", caller.ID, rec.Body.String())
				assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec))
				rec = f.do(t, http.MethodPost, "/workflows/patch/execute?tenant="+mrClient1, caller, []byte("{}"))
				assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s execute: %s", caller.ID, rec.Body.String())
			}
			all, err := f.engine.ListExecutions(context.Background(), mrClient1)
			require.NoError(t, err)
			assert.Empty(t, all, "nothing started")

			op := mrOperator("msp-operator", mrMSP)
			rec := f.do(t, http.MethodGet, "/workflows?tenant="+mrMSP, op, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "msp-wf")
			f.executeOK(t, "/workflows/msp-wf/execute?tenant="+mrMSP, op)
		})
	}
}

// A tenant cannot read or cancel a run it does not own by creating a workflow of the
// same name: a run is visible only when its definition owner is a holder of the name
// for the request. The MSP operator keeps reading and cancelling its run in the client
// tenant; the client keeps reading and cancelling runs of its own workflow.
func TestManualRun_SameNameDoesNotRevealAnotherTenantsRun(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0", delayStep("msp-wait", 30*time.Second))
	msp := mrOperator("msp-operator", mrMSP)
	client := mrOperator("client-operator", mrClient1)

	mspRun := f.executeOK(t, "/workflows/patch/execute?tenant="+mrClient1, msp)
	t.Cleanup(func() { _ = f.engine.CancelExecution(mspRun) })
	f.waitRunning(t, mrClient1, mspRun)

	clientCannotReach := func(when string) {
		rec := f.do(t, http.MethodGet, "/workflows/patch/executions/"+mspRun, client, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: get", when)
		rec = f.do(t, http.MethodPost, "/workflows/patch/executions/"+mspRun+"/cancel", client, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: cancel", when)
		rec = f.do(t, http.MethodGet, "/workflows/patch/executions", client, nil)
		assert.NotContains(t, rec.Body.String(), mspRun, "%s: list", when)
	}
	clientCannotReach("before the client holds the name")
	rec := f.do(t, http.MethodGet, "/workflows/patch/executions", client, nil)
	assert.Equal(t, http.StatusForbidden, rec.Code, "own-tenant list of a name the client cannot resolve, runs exist")

	f.store(t, mrClient1, "patch", "0.0.1", delayStep("client-wait", 30*time.Second))
	clientCannotReach("after the client planted the name")
	rec = f.do(t, http.MethodGet, "/workflows/patch/executions", client, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 0, decodeMap(t, rec)["count"])
	ex, err := f.engine.GetExecution(context.Background(), mrClient1, mspRun)
	require.NoError(t, err)
	assert.Equal(t, workflow.StatusRunning, ex.GetStatus(), "the client's refused cancel left the run running")

	for _, q := range []string{"?tenant=" + mrClient1, "?tenant=" + mrClient1 + "&origin=" + mrMSP} {
		rec = f.do(t, http.MethodGet, "/workflows/patch/executions/"+mspRun+q, msp, nil)
		assert.Equal(t, http.StatusOK, rec.Code, "msp get %s: %s", q, rec.Body.String())
		rec = f.do(t, http.MethodGet, "/workflows/patch/executions"+q, msp, nil)
		assert.Contains(t, rec.Body.String(), mspRun, "msp list %s", q)
	}
	rec = f.do(t, http.MethodPost, "/workflows/patch/executions/"+mspRun+"/cancel?tenant="+mrClient1, msp, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, workflow.StatusCancelled, f.waitTerminal(t, f.engine, mrClient1, mspRun).Status)

	clientRun := f.executeOK(t, "/workflows/patch/execute", client)
	t.Cleanup(func() { _ = f.engine.CancelExecution(clientRun) })
	rec = f.do(t, http.MethodGet, "/workflows/patch/executions/"+clientRun, client, nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = f.do(t, http.MethodGet, "/workflows/patch/executions", client, nil)
	assert.EqualValues(t, 1, decodeMap(t, rec)["count"], "only the client's own run")
	rec = f.do(t, http.MethodPost, "/workflows/patch/executions/"+clientRun+"/cancel", client, nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// An execution recorded before the run record existed has no record; its owner is
// its own tenant, so it stays readable by that tenant.
func TestManualRun_PreSliceExecutionStaysReadable(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrClient1, "legacy", "1.0.0")
	now := time.Now().UTC()
	require.NoError(t, f.execStore.Save(context.Background(), &business.WorkflowExecutionRecord{
		TenantID: mrClient1, ExecutionID: "exec_legacy_1", WorkflowName: "legacy",
		Status: string(workflow.StatusCompleted), StartTime: now, EndTime: now, Payload: []byte(`{"current_step":"step1"}`),
	}))
	client := mrOperator("client-operator", mrClient1)
	rec := f.do(t, http.MethodGet, "/workflows/legacy/executions/exec_legacy_1", client, nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = f.do(t, http.MethodGet, "/workflows/legacy/executions", client, nil)
	assert.EqualValues(t, 1, decodeMap(t, rec)["count"])
	rec = f.do(t, http.MethodGet, "/workflows/legacy/executions/exec_legacy_1?tenant="+mrClient1+"&origin="+mrClient1, mrOperator("msp-operator", mrMSP), nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// A targeted request without origin uses a single holder only when it is the caller's
// own scope tenant: a workflow held only by the target, or only by a tenant between
// the target and the caller, answers 409 naming it until origin names it.
func TestManualRun_HolderBelowCallerNeedsOrigin(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrClient1, "client-only", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)

	f.ambiguous(t, f.do(t, http.MethodPost, "/workflows/client-only/execute?tenant="+mrClient1, op, []byte("{}")), mrClient1)
	f.ambiguous(t, f.do(t, http.MethodGet, "/workflows/client-only?tenant="+mrClient1, op, nil), mrClient1)
	f.ambiguous(t, f.do(t, http.MethodGet, "/workflows/client-only?tenant="+mrSite, op, nil), mrClient1)
	id := f.executeOK(t, "/workflows/client-only/execute?tenant="+mrClient1+"&origin="+mrClient1, op)
	f.waitTerminal(t, f.engine, mrClient1, id)
	rec := f.do(t, http.MethodGet, "/workflows/client-only?tenant="+mrSite+"&origin="+mrClient1, op, nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// The client in its own tenant is unchanged.
	rec = f.do(t, http.MethodGet, "/workflows/client-only", mrOperator("client-operator", mrClient1), nil)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// In a targeted request the execution list answers the 404 an unknown workflow gets
// both when runs of an unresolvable name exist and when none do. In the caller's own
// tenant the pre-existing answers stay (403 with runs, empty 200 without).
func TestManualRun_TargetedExecutionListOfUnknownNameIsNotFound(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrClient1, "gone", "1.0.0")
	client := mrOperator("client-operator", mrClient1)
	id := f.executeOK(t, "/workflows/gone/execute", client)
	f.waitTerminal(t, f.engine, mrClient1, id)
	require.Equal(t, http.StatusOK, f.do(t, http.MethodDelete, "/workflows/gone", client, nil).Code)

	op := mrOperator("msp-operator", mrMSP)
	withRuns := f.do(t, http.MethodGet, "/workflows/gone/executions?tenant="+mrClient1, op, nil)
	without := f.do(t, http.MethodGet, "/workflows/never/executions?tenant="+mrClient1, op, nil)
	assert.Equal(t, http.StatusNotFound, withRuns.Code, withRuns.Body.String())
	assert.Equal(t, http.StatusNotFound, without.Code, without.Body.String())
	assert.Equal(t, strings.Replace(withRuns.Body.String(), "gone", "X", 1), strings.Replace(without.Body.String(), "never", "X", 1))

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, "/workflows/gone/executions", client, nil).Code)
	rec := f.do(t, http.MethodGet, "/workflows/never/executions", client, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.EqualValues(t, 0, decodeMap(t, rec)["count"])
}

// An executing-version owner mismatch the engine refuses is answered as a refused
// start (403 START_REFUSED) naming no tenant, not as a server error.
func TestManualRun_OwnerMismatchIsARefusedStart(t *testing.T) {
	f := newManualRunFixture(t)
	rec := httptest.NewRecorder()
	f.handler.refuseManualRunStart(rec, "patch", fmt.Errorf("start: %w", workflow.ErrExecutingVersionOwnerMismatch))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, `{"code":"START_REFUSED","error":"workflow start refused"}`+"\n", rec.Body.String())
}

// The 409 for a targeted name is true whether one tenant or several hold it.
func TestManualRun_AmbiguousMessageFitsOneOrSeveralHolders(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrClient1, "patch", "1.0.0")
	op := mrOperator("msp-operator", mrMSP)
	one := f.do(t, http.MethodGet, "/workflows/patch?tenant="+mrClient1, op, nil)
	f.store(t, mrMSP, "patch", "1.0.0")
	several := f.do(t, http.MethodGet, "/workflows/patch?tenant="+mrClient1, op, nil)
	for _, rec := range []*httptest.ResponseRecorder{one, several} {
		require.Equal(t, http.StatusConflict, rec.Code)
		msg, _ := decodeMap(t, rec)["error"].(string)
		assert.NotContains(t, msg, "more than one")
		assert.Contains(t, msg, "origin")
	}
}
