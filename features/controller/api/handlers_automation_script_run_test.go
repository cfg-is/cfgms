// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	scriptRunMetachars = "$(touch /tmp/pwned); rm -rf / && echo \"x\" | cat `id` ; \\n"
	msgParamName       = "msg"
)

// scriptRunFixture is a real server with a real script library, approval store, run
// queue, run store and fleet. The library keeps its scripts in the MSP tenant (msp-a,
// the grant tenant); the run tenant is client-1.
type scriptRunFixture struct {
	*readsFixture
	cs        cfgconfig.ConfigStore
	repo      *script.TenantScriptRepository
	approvals *ContentApprovalStore
	queue     *script.ExecutionQueue
}

func newScriptRunFixture(t *testing.T) *scriptRunFixture {
	t.Helper()
	f := &scriptRunFixture{readsFixture: newReadsFixture(t)}
	f.cs = pkgtesting.SetupTestStorage(t).GetConfigStore()

	var err error
	f.repo, err = script.NewTenantScriptRepository(f.cs)
	require.NoError(t, err)
	f.approvals, err = NewContentApprovalStore(f.cs)
	require.NoError(t, err)
	f.queue = script.NewExecutionQueue(nil, 0, nil, f.repo, 0)
	t.Cleanup(f.queue.Stop)

	f.srv.SetScriptRepository(f.repo)
	f.srv.SetContentApprovalStore(f.approvals)
	f.srv.SetPrivilegeStore(f.cs)
	f.srv.SetRunManager(controllerrun.NewManager(f.runStore, f.queue), f.queue)

	// Two stewards share the tag "prod" across client-1 and client-2, so a tag
	// selector spans tenants.
	now := time.Now()
	var data []fleet.StewardData
	for id, tn := range map[string]string{
		f.mspSteward: runMSP, f.c1Steward: runClient1, f.siteSteward: runSiteA, f.c2Steward: runClient2,
	} {
		attrs := map[string]string{"hostname": tn + "-host", "os": "linux"}
		if tn == runClient1 || tn == runClient2 {
			attrs["tags"] = "prod"
		}
		data = append(data, fleet.StewardData{ID: id, TenantID: tn, Status: "online", LastHeartbeat: now, DNAAttributes: attrs})
	}
	f.srv.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: data})
	return f
}

func (f *scriptRunFixture) scriptBody(id string) script.VersionedScript {
	return script.VersionedScript{Metadata: &script.ScriptMetadata{
		ID: id, Name: id, Description: "d", Version: &script.Version{Major: 1}, Author: "a",
		Platform: []string{"linux"}, Shell: script.ShellBash, Timeout: time.Minute,
		Parameters: []script.ScriptParameter{
			{Name: "mode", Type: "string", AllowedValues: []string{"a", "b"}},
			{Name: msgParamName, Type: "string"},
			{Name: "count", Type: "int"},
		},
	}}
}

// publish stores version 1.0.0 of a script in the tenant's library.
func (f *scriptRunFixture) publish(t *testing.T, tenantID, id, content string, sig *script.ScriptSignature) *script.VersionedScript {
	t.Helper()
	repo, err := f.repo.ForTenant(tenantID)
	require.NoError(t, err)
	vs := f.scriptBody(id)
	vs.Content, vs.Signature = content, sig
	require.NoError(t, repo.Create(&vs))
	got, err := f.repo.GetForTenant(tenantID, id, "1.0.0")
	require.NoError(t, err)
	return got
}

func (f *scriptRunFixture) setMode(t *testing.T, tenantID string, mode ApprovalMode) {
	t.Helper()
	require.NoError(t, f.approvals.SetMode(context.Background(), tenantID, LibraryKindScript, mode, "admin"))
}

func (f *scriptRunFixture) approve(t *testing.T, owner string, vs *script.VersionedScript) {
	t.Helper()
	require.NoError(t, f.approvals.PutApproval(context.Background(), ContentApproval{
		TenantID: owner, Kind: LibraryKindScript, ContentID: vs.Metadata.ID, Version: vs.Metadata.Version.String(),
		ContentHash: script.ScriptApprovalHash(owner, vs), ApprovedBy: "admin", Method: ApprovalMethodApproveTap,
	}))
}

// trustKeys makes the tenant trust the given keys for script signing, by writing the
// tenant-level configuration document the configuration service's inheritance
// cascade reads (the same one that builds the configuration a steward enforces).
func (f *scriptRunFixture) trustKeys(t *testing.T, tenantID string, keys ...evalSigner) {
	t.Helper()
	trustScriptKeys(t, f.srv, tenantID, keys...)
}

// trustScriptKeys makes tenantID trust keys for script signing on srv, by writing the
// tenant-level configuration document the configuration service's cascade reads.
func trustScriptKeys(t *testing.T, srv *Server, tenantID string, keys ...evalSigner) {
	t.Helper()
	ctx := ctxkeys.WithSystem(context.Background())
	var refs []stewardtypes.TrustedKeyRef
	for _, k := range keys {
		refs = append(refs, stewardtypes.TrustedKeyRef{Name: "k", Thumbprint: k.thumbprint})
	}
	data, err := yaml.Marshal(&stewardtypes.StewardConfig{Steward: stewardtypes.StewardSettings{
		ID:            tenantID,
		ScriptSigning: stewardtypes.ScriptSigningConfig{TrustMode: stewardtypes.TrustModeTrustedKeys, TrustedKeys: refs},
	}})
	require.NoError(t, err)
	path, err := srv.tenantManager.GetTenantPath(ctx, tenantID)
	require.NoError(t, err)
	key, ok := pkgconfig.TenantLevelConfigKey(pkgconfig.TenantLevelForDepth(len(path)-1), tenantID)
	require.True(t, ok)
	require.NoError(t, srv.configService.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key: key, Data: data, Format: cfgconfig.ConfigFormatYAML, CreatedBy: "test", UpdatedBy: "test",
	}))
}

func (f *scriptRunFixture) queued(deviceID string) []*script.QueuedExecution {
	return f.queue.PeekForDevice(deviceID)
}

func (f *scriptRunFixture) resultRuns(t *testing.T) []*controllerrun.RunRecord {
	t.Helper()
	runs, err := f.runStore.ListRuns(runClient1, 50, 0)
	require.NoError(t, err)
	return runs
}

func (f *scriptRunFixture) assertNothingStarted(t *testing.T) {
	t.Helper()
	assert.Empty(t, f.resultRuns(t), "no run record may exist")
	for _, id := range []string{f.mspSteward, f.c1Steward, f.siteSteward, f.c2Steward} {
		assert.Empty(t, f.queued(id), "nothing may be queued for %s", id)
	}
}

// scriptAudit returns the audit entries of one action filed under the run tenant.
func (f *scriptRunFixture) scriptAudit(t *testing.T, action string) []*business.AuditEntry {
	return f.auditEntries(t, runClient1, action)
}

// One way in (Epic #6900): a grant does not start a library script through its run.
// POST on the run's script route is not served and nothing is created or queued; a
// script runs only as a step of a workflow run.
func TestAutomationScripts_PostIsNotServed(t *testing.T) {
	t.Parallel()
	f := newScriptRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeComment)
	f.publish(t, runMSP, "s1", requestedBody, nil)
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	rec := f.do(http.MethodPost, f.runPath(runID, "/scripts"), f.cred, map[string]any{"target": "id:" + f.c1Steward, "script_id": "s1"})
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, rec.Body.String())
	assert.Equal(t, "METHOD_NOT_ALLOWED", codeOf(t, rec))
	assert.False(t, automationRouteAllowed(http.MethodPost, automationScriptsTemplate))
	f.assertNothingStarted(t)
}

func TestAutomationScripts_HumanRoutesRefuseGrant(t *testing.T) {
	t.Parallel()
	f := newScriptRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeComment)
	f.publish(t, runMSP, "s1", requestedBody, nil)
	f.beginOK(t, f.cred, runClient1, "ticket-1")

	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/runs/command"},
		{http.MethodGet, "/api/v1/runs"},
		{http.MethodPost, "/api/v1/jobs"},
		{http.MethodPost, "/api/v1/workflows/wf1/versions/1.0.0/publish/begin"},
	} {
		rec := f.do(c.method, c.path, f.cred, map[string]any{"target": "id:" + f.c1Steward, "script_id": "s1"})
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s: %s", c.method, c.path, rec.Body.String())
		assert.Equal(t, "AUTOMATION_ROUTE_DENIED", codeOf(t, rec), "%s %s", c.method, c.path)
	}
	f.assertNothingStarted(t)

	// The script list route is admitted by method and template, and only that.
	var scriptRoutes []string
	for _, rt := range automationRouteTable() {
		if rt.template == automationScriptsTemplate {
			scriptRoutes = append(scriptRoutes, rt.method)
		}
	}
	assert.Equal(t, []string{http.MethodGet}, scriptRoutes)
	assert.False(t, automationRouteAllowed(http.MethodDelete, automationScriptsTemplate))
	assert.False(t, automationRouteAllowed(http.MethodPut, automationScriptsTemplate))
}

// A run that is not open and another grant's run never reach the script list.
func TestAutomationScripts_ListRequiresAnOpenRunOfTheGrant(t *testing.T) {
	t.Parallel()
	f := newScriptRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeComment)
	f.publish(t, runMSP, "s1", requestedBody, nil)
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
	_, otherCred := f.newGrant(t, runMSP)

	rec := f.get(f.runPath(runID, "/scripts"), otherCred)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "AUTOMATION_RUN_DENIED", codeOf(t, rec))

	rec = f.get(f.runPath(runID, "/scripts"), "")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	require.Equal(t, http.StatusOK, f.do(http.MethodPost, "/api/v1/automation/runs/"+runID+"/end", f.cred, nil).Code)
	rec = f.get(f.runPath(runID, "/scripts"), f.cred)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "AUTOMATION_RUN_DENIED", codeOf(t, rec))
}

// A grant tenant above the owner is a ceiling: a script held only above the grant
// tenant is not listed for the run.
func TestAutomationScripts_GrantTenantIsTheLibraryCeiling(t *testing.T) {
	t.Parallel()
	f := newScriptRunFixture(t)
	f.setMode(t, testRootTenantID, ApprovalModeComment)
	f.publish(t, testRootTenantID, "rootonly", requestedBody, nil)
	f.setMode(t, runMSP, ApprovalModeComment)
	f.publish(t, runMSP, "s1", requestedBody, nil)
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	list := f.get(f.runPath(runID, "/scripts"), f.cred)
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	ids := []string{}
	for _, e := range dataOf[[]AutomationScriptEntry](t, list) {
		ids = append(ids, e.ScriptID)
	}
	assert.Equal(t, []string{"s1"}, ids)
}

// An unwired script library answers 503.
func TestAutomationScripts_UnwiredLibraryAnswers503(t *testing.T) {
	t.Parallel()
	f := newScriptRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeComment)
	f.publish(t, runMSP, "s1", requestedBody, nil)
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	f.srv.SetScriptRepository(nil)
	assert.Equal(t, http.StatusServiceUnavailable, f.get(f.runPath(runID, "/scripts"), f.cred).Code)
}

// The list route returns the scripts of the library chain with each script's owner and
// evaluator state, nearest copy first, and audits the call.
func TestAutomationScripts_ListShowsOwnerAndState(t *testing.T) {
	t.Parallel()
	f := newScriptRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeApprove)
	f.setMode(t, runClient1, ApprovalModeApprove)
	approved := f.publish(t, runMSP, "approved", requestedBody, nil)
	f.approve(t, runMSP, approved)
	f.publish(t, runMSP, "waiting", requestedBody, nil)
	f.publish(t, runMSP, "shadowed", requestedBody, nil)
	f.publish(t, runClient1, "shadowed", silentBody, nil)
	f.publish(t, runClient2, "elsewhere", requestedBody, nil)
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	rec := f.get(f.runPath(runID, "/scripts"), f.cred)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got := map[string]AutomationScriptEntry{}
	for _, e := range dataOf[[]AutomationScriptEntry](t, rec) {
		got[e.ScriptID] = e
	}
	require.Len(t, got, 3, "client-2's own library is not visible")
	assert.Equal(t, ContentDecisionApproved, got["approved"].State)
	assert.Equal(t, runMSP, got["approved"].OwnerTenant)
	assert.Equal(t, "1.0.0", got["approved"].Version)
	assert.Equal(t, script.ScriptApprovalHash(runMSP, approved), got["approved"].ApprovalHash)
	assert.Equal(t, ContentDecisionPending, got["waiting"].State)
	assert.Equal(t, runClient1, got["shadowed"].OwnerTenant, "the nearest copy wins")
	assert.Equal(t, ContentDecisionPending, got["shadowed"].State, "its own header does not request pre-approval")
	assert.NotContains(t, rec.Body.String(), requestedBody, "no script text is listed")

	assert.Len(t, f.scriptAudit(t, automationActionScriptList), 1)
}

// TestAutomationScripts_ListShowsOnlyCallerReasons: the grant's script list names the
// missing pre-approval line, and maps any other reason that is not an approval (here a
// misspelled header directive, whose parse error quotes the header) to the generic one,
// so the grant client never reads the library's header text or state (Epic #6900).
func TestAutomationScripts_ListShowsOnlyCallerReasons(t *testing.T) {
	t.Parallel()
	f := newScriptRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeComment)
	const typoBody = "#!/bin/bash\n# cfgms-preaproved: automation\necho hello\n"
	f.publish(t, runMSP, "typo", typoBody, nil)
	f.publish(t, runMSP, "silent", silentBody, nil)
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	rec := f.get(f.runPath(runID, "/scripts"), f.cred)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got := map[string]AutomationScriptEntry{}
	for _, e := range dataOf[[]AutomationScriptEntry](t, rec) {
		got[e.ScriptID] = e
	}
	require.Contains(t, got, "typo")
	require.Contains(t, got, "silent")
	assert.NotEqual(t, ContentDecisionApproved, got["typo"].State)
	assert.Equal(t, workflow.ApprovalReasonNotApproved, got["typo"].Reason)
	assert.NotContains(t, rec.Body.String(), "preaproved", "the header text is never listed")
	assert.Equal(t, ContentDecisionPending, got["silent"].State)
	assert.Contains(t, got["silent"].Reason, script.PreapprovalHeaderLine(script.ShellBash),
		"the missing line is named")
}
