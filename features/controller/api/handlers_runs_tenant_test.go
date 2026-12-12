// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	namedRunClient = "msp-run"   // created by setupCrossingRunServer, below the root
	namedRunOther  = "other-run" // a second tenant below the root
	namedRunScript = "check"
)

var (
	namedDeviceRoot   = fleet.StewardData{ID: "dev-root", TenantID: testRootTenantID, DNAAttributes: map[string]string{"os": "linux"}}
	namedDeviceClient = fleet.StewardData{ID: "dev-client", TenantID: namedRunClient, DNAAttributes: map[string]string{"os": "linux"}}
	namedDeviceOther  = fleet.StewardData{ID: "dev-other", TenantID: namedRunOther, DNAAttributes: map[string]string{"os": "linux"}}
)

// setupNamedTenantRunServer is a crossing run server with a second client tenant and
// the same script id published in the root tenant's and the client tenant's library
// with different content.
func setupNamedTenantRunServer(t *testing.T) (*Server, *controllerrun.Manager, *scriptmodule.ExecutionQueue, *scriptmodule.VersionedScript, *scriptmodule.VersionedScript) {
	t.Helper()
	server, manager, _ := setupCrossingRunServer(t, []fleet.StewardData{namedDeviceRoot, namedDeviceClient, namedDeviceOther})
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: namedRunOther, ParentID: testRootTenantID})
	require.NoError(t, err)
	rootScript := storeRunScript(t, server, testRootTenantID, namedRunScript, "1.0.0", "echo ROOT-CONTENT\n")
	clientScript := storeRunScript(t, server, namedRunClient, namedRunScript, "1.0.0", "echo CLIENT-CONTENT\n")
	// The queue prepares from the library the server holds.
	queue := newTestRunQueueWithLibrary(t, runLibrary(t, server))
	server.SetRunManager(manager, queue)
	return server, manager, queue, rootScript, clientScript
}

func runScriptBodyFor(target string) map[string]interface{} {
	return map[string]interface{}{"target": target, "script_id": namedRunScript, "script_version": "1.0.0"}
}

func crossingGrantFor(id, tenantID string) *business.TenantCrossing {
	now := time.Now()
	return &business.TenantCrossing{
		ID: id, TenantID: tenantID, Kind: business.TenantCrossingKindGrant,
		GrantedBy: "msp-admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
}

func namedRunPath(tenantParam string) string {
	if tenantParam == "" {
		return "/api/v1/runs/script"
	}
	return "/api/v1/runs/script?tenant=" + tenantParam
}

func assertNoQueuedRuns(t *testing.T, queue *scriptmodule.ExecutionQueue, devices ...fleet.StewardData) {
	t.Helper()
	for _, d := range devices {
		assertQueueEmpty(t, queue, d.ID)
	}
}

func TestRunScript_RootScopedNamedTenantWithoutCrossing_Challenged(t *testing.T) {
	server, manager, queue, _, _ := setupNamedTenantRunServer(t)
	// The selected tenant is challenged whatever the targets: the target is a root
	// tenant device that needs no crossing of its own.
	for _, target := range []string{"id:" + namedDeviceRoot.ID, "id:" + namedDeviceClient.ID, "os:linux"} {
		rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(namedRunClient),
			rootScopedPrincipal("root-operator-run"), runScriptBodyFor(target))

		require.Equal(t, http.StatusUnauthorized, rec.Code, target+" "+rec.Body.String())
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
		assert.Contains(t, rec.Body.String(), "tenant_crossing_required")
		assertNoRunCreated(t, manager)
	}
	assertNoQueuedRuns(t, queue, namedDeviceRoot, namedDeviceClient, namedDeviceOther)
}

func TestRunScript_RootScopedNamedTenantWithCrossing_RunsClientLibraryScript(t *testing.T) {
	server, manager, queue, rootScript, clientScript := setupNamedTenantRunServer(t)
	caller := rootScopedPrincipal("root-operator-run")
	grantRunCrossing(t, server, caller.ID, namedRunClient)
	require.NotEqual(t, rootScript.Hash, clientScript.Hash)

	rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(namedRunClient), caller, runScriptBodyFor("os:linux"))
	runID := runIDOf(t, rec)

	run, err := manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, namedRunClient, run.TenantID)
	assert.Equal(t, "1.0.0", run.ScriptVersion)
	assert.Equal(t, clientScript.Hash, run.ScriptHash)
	assert.NotEqual(t, rootScript.Hash, run.ScriptHash)

	// The selector matched only the named tenant's device, and it prepares to the
	// client tenant's content.
	assertNoQueuedRuns(t, queue, namedDeviceRoot, namedDeviceOther)
	prepared := deliverRunScript(t, queue, namedDeviceClient.ID)
	assert.Equal(t, "echo CLIENT-CONTENT\n", prepared.ScriptContent)
	assert.Equal(t, "1.0.0", prepared.ScriptVersion)
	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, namedDeviceClient.ID, jobs[0].DeviceID)
}

// A root caller with crossings into two tenants must not deliver one tenant's library
// script to a device outside that tenant's subtree: an explicit id: target in another
// tenant is refused as a caller scoped to the named tenant would be refused.
func TestRunScript_RootScopedNamedTenantIDTargetOutsideSubtree_Refused(t *testing.T) {
	server, manager, queue, _, _ := setupNamedTenantRunServer(t)
	caller := rootScopedPrincipal("root-operator-run")
	grantRunCrossing(t, server, caller.ID, namedRunClient)
	require.NoError(t, server.tenantCrossingStore.CreateTenantCrossing(context.Background(), crossingGrantFor("grant-other", namedRunOther)))

	for _, target := range []string{"id:" + namedDeviceOther.ID, "id:" + namedDeviceRoot.ID, "id:" + namedDeviceClient.ID + "," + namedDeviceOther.ID} {
		scoped := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(""),
			runPrincipal("client-operator", []string{"steward:execute-scripts"}, namedRunClient), runScriptBodyFor(target))
		rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(namedRunClient), caller, runScriptBodyFor(target))

		require.Equal(t, http.StatusForbidden, scoped.Code, target+" "+scoped.Body.String())
		assert.Equal(t, scoped.Code, rec.Code, target)
		assert.Equal(t, codeOf(t, scoped), codeOf(t, rec), target)
		assertNoRunCreated(t, manager)
		assertNoQueuedRuns(t, queue, namedDeviceRoot, namedDeviceClient, namedDeviceOther)
	}
}

func TestRunScript_RootScopedNamedRootTenant_NeedsNoCrossing(t *testing.T) {
	server, manager, queue, rootScript, _ := setupNamedTenantRunServer(t)
	rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(testRootTenantID),
		rootScopedPrincipal("root-operator-run"), runScriptBodyFor("id:"+namedDeviceRoot.ID))
	runID := runIDOf(t, rec)

	run, err := manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, testRootTenantID, run.TenantID)
	assert.Equal(t, rootScript.Hash, run.ScriptHash)
	prepared := deliverRunScript(t, queue, namedDeviceRoot.ID)
	assert.Equal(t, "echo ROOT-CONTENT\n", prepared.ScriptContent)
}

func TestRunScript_RootScopedNamedUnknownTenant_NotFound(t *testing.T) {
	server, manager, queue, _, _ := setupNamedTenantRunServer(t)
	rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath("no-such-tenant"),
		rootScopedPrincipal("root-operator-run"), runScriptBodyFor("id:"+namedDeviceRoot.ID))

	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "TENANT_NOT_FOUND", codeOf(t, rec))
	assertNoRunCreated(t, manager)
	assertNoQueuedRuns(t, queue, namedDeviceRoot, namedDeviceClient, namedDeviceOther)
}

// A caller that names no tenant is unchanged (held for the founder): TENANT_REQUIRED,
// also when ?tenant= is present but empty.
func TestRunScript_RootScopedNoNamedTenant_StillTenantRequired(t *testing.T) {
	server, manager, queue, _, _ := setupNamedTenantRunServer(t)
	for _, path := range []string{namedRunPath(""), namedRunPath("%20")} {
		rec := postRunWithPrincipal(t, server.handlePostRunScript, path,
			rootScopedPrincipal("root-operator-run"), runScriptBodyFor("id:"+namedDeviceRoot.ID))
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, "TENANT_REQUIRED", codeOf(t, rec))
		assertNoRunCreated(t, manager)
		assertNoQueuedRuns(t, queue, namedDeviceRoot)
	}
}

// A tenant-scoped caller acts in its own tenant: ?tenant= cannot move it elsewhere.
func TestRunScript_TenantScopedIgnoresNamedTenant(t *testing.T) {
	caller := runPrincipal("client-operator", []string{"steward:execute-scripts"}, namedRunClient)

	for _, named := range []string{namedRunOther, testRootTenantID, "no-such-tenant"} {
		server, manager, queue, _, clientScript := setupNamedTenantRunServer(t)
		rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(named), caller, runScriptBodyFor("id:"+namedDeviceClient.ID))
		runID := runIDOf(t, rec)
		run, err := manager.GetRun(context.Background(), runID)
		require.NoError(t, err)
		assert.Equal(t, namedRunClient, run.TenantID, named)
		assert.Equal(t, clientScript.Hash, run.ScriptHash, named)
		prepared := deliverRunScript(t, queue, namedDeviceClient.ID)
		assert.Equal(t, "echo CLIENT-CONTENT\n", prepared.ScriptContent, named)
	}
}

// unmarkedRootPrincipal is a principal whose scope is global but which carries none
// of the markers that subject it to the ADR-025 boundary and no certificate serial:
// authorizeTenantAccess fails it closed (A4.2) for every tenant, the root included.
func unmarkedRootPrincipal(id string) *Principal {
	return &Principal{ID: id, Assurance: session.AssuranceStrong, GlobalScope: true, TenantID: ""}
}

// certRootPrincipal is the hand-built certificate administrator the package's
// fixtures use: GlobalScope with a certificate serial, unrestricted by
// authorizeTenantAccess.
func certRootPrincipal(id string) *Principal {
	return &Principal{ID: id, Assurance: session.AssuranceStrong, GlobalScope: true, TenantID: "", CertSerial: "serial-1"}
}

func TestRunScript_UnmarkedGlobalPrincipalNamedTenant_Denied(t *testing.T) {
	server, manager, queue, _, _ := setupNamedTenantRunServer(t)
	caller := unmarkedRootPrincipal("unmarked-root")
	grantRunCrossing(t, server, caller.ID, namedRunClient)

	// authorizeTenantAccess answers tenantAuthDenied for this principal on the client
	// tenant, the root tenant and an unknown tenant alike: all three are 404.
	assert.Equal(t, tenantAuthDenied, server.authorizeTenantAccess(context.Background(), caller, testRootTenantID))
	for _, named := range []string{namedRunClient, testRootTenantID, "no-such-tenant"} {
		rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(named), caller, runScriptBodyFor("id:"+namedDeviceRoot.ID))
		assert.Equal(t, http.StatusNotFound, rec.Code, named+" "+rec.Body.String())
		assert.Equal(t, "TENANT_NOT_FOUND", codeOf(t, rec), named)
		assertNoRunCreated(t, manager)
		assertNoQueuedRuns(t, queue, namedDeviceRoot, namedDeviceClient, namedDeviceOther)
	}
}

func TestRunScript_NilPrincipalNamedTenant_Denied(t *testing.T) {
	server, _, _, _, _ := setupNamedTenantRunServer(t)
	_, ok := server.resolveRunScriptTenant(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, namedRunPath(namedRunClient), nil), nil, "")
	assert.False(t, ok)
}

func TestRunScript_CertificateRootPrincipalNamedTenant_RunsInTenant(t *testing.T) {
	server, manager, queue, _, clientScript := setupNamedTenantRunServer(t)
	rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(namedRunClient),
		certRootPrincipal("cert-root"), runScriptBodyFor("id:"+namedDeviceClient.ID))
	runID := runIDOf(t, rec)
	run, err := manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, namedRunClient, run.TenantID)
	assert.Equal(t, clientScript.Hash, run.ScriptHash)
	assert.Equal(t, "echo CLIENT-CONTENT\n", deliverRunScript(t, queue, namedDeviceClient.ID).ScriptContent)

	// An unknown tenant is still a 404, not a 500.
	rec = postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath("no-such-tenant"),
		certRootPrincipal("cert-root"), runScriptBodyFor("id:"+namedDeviceClient.ID))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "TENANT_NOT_FOUND", codeOf(t, rec))
}

// runCountingCrossingStore counts crossing lookups against the real store.
type runCountingCrossingStore struct {
	business.TenantCrossingStore
	lookups atomic.Int32
}

func (c *runCountingCrossingStore) HasActiveTenantCrossing(ctx context.Context, principalID, tenantID string) (bool, error) {
	c.lookups.Add(1)
	return c.TenantCrossingStore.HasActiveTenantCrossing(ctx, principalID, tenantID)
}

// The selected tenant is judged once per request: with no device matched, no
// per-device check follows, so exactly one crossing lookup happens, and the run is
// then refused because nothing matched.
func TestRunScript_NamedTenantSelectionLooksUpCrossingOnce(t *testing.T) {
	server, _, _, _, _ := setupNamedTenantRunServer(t)
	counting := &runCountingCrossingStore{TenantCrossingStore: server.tenantCrossingStore}
	server.tenantCrossingStore = counting
	caller := rootScopedPrincipal("root-operator-run")
	grantRunCrossing(t, server, caller.ID, namedRunClient)

	rec := postRunWithPrincipal(t, server.handlePostRunScript, namedRunPath(namedRunClient), caller, runScriptBodyFor("id:nobody"))
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "NO_TARGETS_MATCHED", codeOf(t, rec))
	assert.Equal(t, int32(1), counting.lookups.Load())
}
