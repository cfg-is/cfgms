// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

const (
	wfPermsRoute   = "/api/v1/workflows/{id}/versions/{version}/permissions"
	permWriteCfg   = "steward:write-config"
	permWfExecute  = "workflow:execute"
	permStewardLst = "steward:list"
)

// setWorkflowPerms stores a person-set list on vw, held in owner's library, through
// the same compare-and-set the PUT route uses after its checks. Tests elsewhere use it
// to give a workflow version a list.
func setWorkflowPerms(t *testing.T, cs cfgconfig.ConfigStore, owner string, vw *workflow.VersionedWorkflow, items ...string) {
	t.Helper()
	tg, refusal := workflowPermsTarget(owner, vw)
	require.Nil(t, refusal)
	st, err := readContentPerms(context.Background(), cs, contentPermsKindWorkflow, owner, tg.id, tg.version, tg.approvalHash)
	require.NoError(t, err)
	_, err = casContentPerms(context.Background(), cs, owner, ContentPermissionList{
		Kind: contentPermsKindWorkflow, ContentID: tg.id, Version: tg.version, ApprovalHash: tg.approvalHash,
		Items: normalizePerms(items), SetBy: "test-admin", SetAt: time.Now().UTC(),
	}, st.revision, func([]string) error { return nil })
	require.NoError(t, err)
}

// storeEditedVersion stores wf as version 1.0.0 in tenantID's library, sets a
// person-set list holding items on it, and returns the stored version. A test runs it
// with workflow.WithExecutingVersion on an engine whose lookup reads cs
// (workflowStepPermissionsIn), so the run is held to that list.
func storeEditedVersion(t *testing.T, cs cfgconfig.ConfigStore, tenantID string, wf workflow.Workflow, items ...string) *workflow.VersionedWorkflow {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	wf.Version = "1.0.0"
	require.NoError(t, workflow.NewWorkflowStore(cs, tenantID).StoreWorkflow(context.Background(),
		&workflow.VersionedWorkflow{Workflow: wf, SemanticVersion: *sv}))
	vw := storedWorkflow(t, cs, tenantID, wf.Name, "1.0.0")
	setWorkflowPerms(t, cs, tenantID, vw, items...)
	return vw
}

// storedWorkflow reads back name@version from tenantID's library.
func storedWorkflow(t *testing.T, cs cfgconfig.ConfigStore, tenantID, name, version string) *workflow.VersionedWorkflow {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	vw, err := workflow.NewWorkflowStore(cs, tenantID).GetWorkflow(context.Background(), name, *sv)
	require.NoError(t, err)
	return vw
}

// wfEditor is a person (web session) in tenantID who may read and write workflows and
// holds perms.
func wfEditor(id, tenantID string, perms ...string) *Principal {
	p := mrOperator(id, tenantID)
	p.Permissions = append(p.Permissions, perms...)
	return p
}

func wfPermsPath(id, version string) string {
	return "/api/v1/workflows/" + id + "/versions/" + version + "/permissions"
}

func (f *manualRunFixture) permsGet(t *testing.T, p *Principal, id, version string) *httptest.ResponseRecorder {
	t.Helper()
	req := withPrincipal(httptest.NewRequest(http.MethodGet, wfPermsPath(id, version), nil), p)
	return serveOnRoute(f.srv, http.MethodGet, wfPermsRoute, "workflow", "read", http.HandlerFunc(f.srv.handleGetWorkflowVersionPermissions), req)
}

func (f *manualRunFixture) permsPut(t *testing.T, p *Principal, id, version, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, wfPermsPath(id, version), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, p)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, p.ID, req, "workflow:write"))
	return serveOnRoute(f.srv, http.MethodPut, wfPermsRoute, "workflow", "write", http.HandlerFunc(f.srv.handlePutWorkflowVersionPermissions), req)
}

func wfPermsView(t *testing.T, rec *httptest.ResponseRecorder) WorkflowVersionPermissions {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data WorkflowVersionPermissions `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	return env.Data
}

// permsAudits counts owner's permission list audit events of kind workflow by result.
func (f *manualRunFixture) permsAudits(t *testing.T, owner string) map[business.AuditResult]int {
	t.Helper()
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: owner})
	require.NoError(t, err)
	out := map[business.AuditResult]int{}
	for _, e := range entries {
		if e.Action == auditActionContentPermsSet && e.Details["kind"] == contentPermsKindWorkflow {
			out[e.Result]++
		}
	}
	return out
}

func (f *manualRunFixture) storedPerms(t *testing.T, owner, id, version string) *ContentPermissionList {
	t.Helper()
	entry, err := f.cs.GetConfig(context.Background(), contentPermsKey(contentPermsKindWorkflow, owner, id, version))
	if configMissing(err) {
		return nil
	}
	require.NoError(t, err)
	var rec ContentPermissionList
	require.NoError(t, json.Unmarshal(entry.Data, &rec))
	return &rec
}

func haRoleStep(name string) workflow.Step {
	return workflow.Step{Name: name, Type: workflow.StepTypeSetHARole}
}

// Every permission the step permission table names is a permission of the RBAC
// registry, so a person can hold it and put it on a list.
func TestStepPermissionTableNamesKnownPermissions(t *testing.T) {
	require.NotEmpty(t, workflow.StepPermissionIDs())
	for _, id := range workflow.StepPermissionIDs() {
		assert.True(t, isKnownPermission(id), "%s is not in the RBAC registry", id)
	}
}

func TestWorkflowVersionPermissions_GetReceivedThenPutEdited(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "promote", "1.0.0", haRoleStep("promote-vm"))
	vw := storedWorkflow(t, f.cs, mrMSP, "promote", "1.0.0")
	content, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	hash := WorkflowApprovalHash(mrMSP, "promote", "1.0.0", content)

	v := wfPermsView(t, f.permsGet(t, wfEditor("reader", mrMSP), "promote", "1.0.0"))
	assert.Equal(t, "promote", v.WorkflowID)
	assert.Equal(t, "1.0.0", v.Version)
	assert.Equal(t, permsStateReceived, v.State)
	assert.Equal(t, []string{}, v.Items)
	assert.Equal(t, []string{}, v.BasicSet, "a workflow has no basic set of its own")
	assert.Equal(t, []string{}, v.Effective)
	assert.Equal(t, hash, v.ApprovalHash)
	assert.Equal(t, content, v.ContentHash)

	editor := wfEditor("editor", mrMSP, permWriteCfg)
	v = wfPermsView(t, f.permsPut(t, editor, "promote", "1.0.0", permsBody(t, hash, 0, permWriteCfg)))
	assert.Equal(t, permsStateEdited, v.State)
	assert.Equal(t, []string{permWriteCfg}, v.Items)
	assert.Equal(t, "editor", v.SetBy)
	assert.Equal(t, int64(1), v.Revision)
	assert.Equal(t, v, wfPermsView(t, f.permsGet(t, wfEditor("reader", mrMSP), "promote", "1.0.0")))

	rec := f.storedPerms(t, mrMSP, "promote", "1.0.0")
	require.NotNil(t, rec)
	assert.Equal(t, contentPermsKindWorkflow, rec.Kind)
	assert.Equal(t, hash, rec.ApprovalHash)
	assert.Equal(t, map[business.AuditResult]int{business.AuditResultSuccess: 1}, f.permsAudits(t, mrMSP))

	// The engine's lookup reads the same record.
	edited, items, err := f.srv.WorkflowStepPermissions(context.Background(), mrMSP, "promote", "1.0.0", content)
	require.NoError(t, err)
	assert.True(t, edited)
	assert.Equal(t, []string{permWriteCfg}, items)
	edited, _, err = f.srv.WorkflowStepPermissions(context.Background(), mrMSP, "promote", "1.0.0", strings.Repeat("0", 64))
	require.NoError(t, err)
	assert.False(t, edited, "a list counts only for the content it is bound to")
}

func TestWorkflowVersionPermissions_PutRefusals(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "promote", "1.0.0", haRoleStep("promote-vm"))
	hash := wfPermsView(t, f.permsGet(t, wfEditor("reader", mrMSP), "promote", "1.0.0")).ApprovalHash
	editor := wfEditor("editor", mrMSP, permStewardLst)

	for name, c := range map[string]struct {
		body   string
		status int
		code   string
	}{
		"unknown permission id": {permsBody(t, hash, 0, "no-such:perm"), http.StatusUnprocessableEntity, "PERMISSIONS_NOT_SETTABLE"},
		"stale approval hash":   {permsBody(t, strings.Repeat("0", 64), 0, permStewardLst), http.StatusConflict, "VERSION_CHANGED"},
		"stale revision":        {permsBody(t, hash, 2, permStewardLst), http.StatusConflict, "PERMISSIONS_CHANGED"},
		"item not held":         {permsBody(t, hash, 0, permStewardLst, permWriteCfg), http.StatusForbidden, "INSUFFICIENT_PERMISSIONS"},
		"missing hash":          {`{"items":[],"revision":0}`, http.StatusBadRequest, "MISSING_FIELDS"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.permsPut(t, editor, "promote", "1.0.0", c.body)
			require.Equal(t, c.status, rec.Code, rec.Body.String())
			assert.Equal(t, c.code, codeOf(t, rec))
			assert.Nil(t, f.storedPerms(t, mrMSP, "promote", "1.0.0"), "nothing is stored")
		})
	}
	rec := f.permsPut(t, editor, "promote", "9.9.9", permsBody(t, hash, 0))
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, "NOT_FOUND", codeOf(t, rec))
	rec = f.permsPut(t, editor, "promote", "not-a-version", permsBody(t, hash, 0))
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, map[business.AuditResult]int{business.AuditResultDenied: 7}, f.permsAudits(t, mrMSP),
		"every refused edit is audited")

	key := wfEditor("key", mrMSP, permStewardLst)
	key.Channel = AuthChannelAPIKey
	rec = f.permsPut(t, key, "promote", "1.0.0", permsBody(t, hash, 0))
	assert.Equal(t, http.StatusForbidden, rec.Code, "only a person sets a list")
	assert.Nil(t, f.storedPerms(t, mrMSP, "promote", "1.0.0"))
}

// An edit made against one body is refused once the version holds another body, and
// a list set for the old body counts for nothing on the new one.
func TestWorkflowVersionPermissions_BoundToTheBodyItWasSetOn(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "promote", "1.0.0", haRoleStep("promote-vm"))
	editor := wfEditor("editor", mrMSP, permWriteCfg)
	first := wfPermsView(t, f.permsGet(t, editor, "promote", "1.0.0"))
	wfPermsView(t, f.permsPut(t, editor, "promote", "1.0.0", permsBody(t, first.ApprovalHash, 0, permWriteCfg)))

	// The same version is stored again with another body.
	f.store(t, mrMSP, "promote", "1.0.0", haRoleStep("promote-vm"), haRoleStep("and-another"))
	now := wfPermsView(t, f.permsGet(t, editor, "promote", "1.0.0"))
	assert.NotEqual(t, first.ContentHash, now.ContentHash)
	assert.Equal(t, permsStateReceived, now.State, "the old list does not carry to the new body")
	assert.Equal(t, int64(1), now.Revision)

	rec := f.permsPut(t, editor, "promote", "1.0.0", permsBody(t, first.ApprovalHash, 1, permWriteCfg))
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "VERSION_CHANGED", codeOf(t, rec))
}

// A descendant that sees a version an ancestor shares down reads the owner's list
// without who set it, and cannot set it.
func TestWorkflowVersionPermissions_SharedDownIsReadOnly(t *testing.T) {
	t.Parallel()
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0", versionStep("1.0.0"))
	setWorkflowPerms(t, f.cs, mrMSP, storedWorkflow(t, f.cs, mrMSP, "patch", "1.0.0"), permWfExecute)
	client := wfEditor("client-admin", mrClient1, permWfExecute)

	v := wfPermsView(t, f.permsGet(t, client, "patch", "1.0.0"))
	assert.Equal(t, permsStateEdited, v.State)
	assert.Equal(t, []string{permWfExecute}, v.Items, "the owner's list applies to the shared-down version")
	assert.Empty(t, v.SetBy, "set_by of an ancestor's list is not shown")
	assert.Contains(t, f.permsGet(t, wfEditor("msp-admin", mrMSP), "patch", "1.0.0").Body.String(), `"set_by":"test-admin"`)

	// Another version of the owner is not shared down.
	f.store(t, mrMSP, "patch", "1.1.0", versionStep("1.1.0"))
	rec := f.permsGet(t, client, "patch", "1.1.0")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	// The descendant cannot set the list: the version is not in its library.
	rec = f.permsPut(t, client, "patch", "1.0.0", permsBody(t, v.ApprovalHash, v.Revision))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, []string{permWfExecute}, f.storedPerms(t, mrMSP, "patch", "1.0.0").Items)
	assert.Nil(t, f.storedPerms(t, mrClient1, "patch", "1.0.0"))
}

// The PUT route takes a presence tap; the GET does not.
func TestWorkflowVersionPermissions_PresenceGate(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "promote", "1.0.0")
	p := wfEditor("editor", mrMSP)
	req := withPrincipal(httptest.NewRequest(http.MethodPut, wfPermsPath("promote", "1.0.0"), strings.NewReader(`{}`)), p)
	rec := serveOnRoute(f.srv, http.MethodPut, wfPermsRoute, "workflow", "write", http.HandlerFunc(f.srv.handlePutWorkflowVersionPermissions), req)
	assertPresenceChallenge(t, rec, "workflow:write")
	assert.Equal(t, http.StatusOK, f.permsGet(t, p, "promote", "1.0.0").Code)
}

func TestWorkflowVersionPermissions_AuditFailureFailsClosed(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "promote", "1.0.0")
	hash := wfPermsView(t, f.permsGet(t, wfEditor("reader", mrMSP), "promote", "1.0.0")).ApprovalHash
	useAppendFailingAuditManager(t, f.srv)
	rec := f.permsPut(t, wfEditor("editor", mrMSP), "promote", "1.0.0", permsBody(t, hash, 0))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
	assert.Nil(t, f.storedPerms(t, mrMSP, "promote", "1.0.0"))
}

// A manual run is refused before any step while the version's list lacks a step's
// permission, and starts once a person put it on the list.
func TestWorkflowVersionPermissions_ManualRunFollowsTheList(t *testing.T) {
	t.Parallel()
	f := newManualRunFixture(t)
	f.store(t, mrMSP, "child", "1.0.0")
	f.store(t, mrMSP, "parent", "1.0.0", workflow.Step{Name: "call-child", Type: workflow.StepTypeWorkflow,
		WorkflowCall: &workflow.WorkflowCallConfig{WorkflowName: "child"}})
	op := wfEditor("operator", mrMSP, permWfExecute)

	rec := f.do(t, http.MethodPost, "/workflows/parent/execute", op, []byte("{}"))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	body := decodeMap(t, rec)
	assert.Equal(t, "STEP_NOT_PERMITTED", body["code"])
	assert.Equal(t, "call-child", body["step"])
	assert.Equal(t, permWfExecute, body["permission"])

	hash := wfPermsView(t, f.permsGet(t, op, "parent", "1.0.0")).ApprovalHash
	wfPermsView(t, f.permsPut(t, op, "parent", "1.0.0", permsBody(t, hash, 0, permWfExecute)))
	rec = f.do(t, http.MethodPost, "/workflows/parent/execute", op, []byte("{}"))
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	id, _ := decodeMap(t, rec)["execution_id"].(string)
	ex := f.waitTerminal(t, f.engine, mrMSP, id)
	assert.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
}

// The PUT acts in the caller's own tenant only, as the script PUT: a ?tenant= naming a
// descendant is not read, so an editor never sets a list in another tenant.
func TestWorkflowVersionPermissions_PutIgnoresTenantParameter(t *testing.T) {
	f := newManualRunFixture(t)
	f.store(t, mrClient1, "promote", "1.0.0", haRoleStep("promote-vm"))
	client := storedWorkflow(t, f.cs, mrClient1, "promote", "1.0.0")
	tg, refusal := workflowPermsTarget(mrClient1, client)
	require.Nil(t, refusal)
	editor := wfEditor("msp-editor", mrMSP, permWriteCfg)

	req := httptest.NewRequest(http.MethodPut, wfPermsPath("promote", "1.0.0")+"?tenant="+mrClient1,
		strings.NewReader(permsBody(t, tg.approvalHash, 0, permWriteCfg)))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, editor)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, editor.ID, req, "workflow:write"))
	rec := serveOnRoute(f.srv, http.MethodPut, wfPermsRoute, "workflow", "write", http.HandlerFunc(f.srv.handlePutWorkflowVersionPermissions), req)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Nil(t, f.storedPerms(t, mrClient1, "promote", "1.0.0"), "nothing is set in the descendant")
}

// The GET says whether the caller may set the list; the edit audit names the content.
func TestWorkflowVersionPermissions_EditableAndAuditedContent(t *testing.T) {
	t.Parallel()
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0", versionStep("1.0.0"))
	owner := wfEditor("msp-admin", mrMSP)
	v := wfPermsView(t, f.permsGet(t, owner, "patch", "1.0.0"))
	assert.True(t, v.Editable, "the owner tenant's writer may set it")

	reader := wfEditor("msp-reader", mrMSP)
	reader.Permissions = []string{"workflow:read"}
	assert.False(t, wfPermsView(t, f.permsGet(t, reader, "patch", "1.0.0")).Editable, "no workflow:write")
	assert.False(t, wfPermsView(t, f.permsGet(t, wfEditor("client-admin", mrClient1), "patch", "1.0.0")).Editable,
		"a shared-down version is read-only")

	wfPermsView(t, f.permsPut(t, owner, "patch", "1.0.0", permsBody(t, v.ApprovalHash, v.Revision)))
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: mrMSP})
	require.NoError(t, err)
	found := false
	for _, e := range entries {
		if e.Action == auditActionContentPermsSet {
			found = true
			assert.Equal(t, v.ContentHash, e.Details["content_hash"])
		}
	}
	assert.True(t, found)
}

// The five step permissions of Epic #6900 are permissions of the RBAC registry: an
// editor who holds them puts them on a version's list, and one who does not is refused.
func TestWorkflowVersionPermissions_NewStepPermissions(t *testing.T) {
	t.Parallel()
	ids := []string{"workflow:run-module", "workflow:call-external", "workflow:notify",
		"workflow:create-approval", "cluster:write-policy"}
	for _, id := range ids {
		assert.True(t, isKnownPermission(id), "%s is not in the RBAC registry", id)
	}
	assert.Subset(t, workflow.StepPermissionIDs(), ids, "the step table names all five")

	f := newManualRunFixture(t)
	f.store(t, mrMSP, "promote", "1.0.0", haRoleStep("promote-vm"))
	hash := wfPermsView(t, f.permsGet(t, wfEditor("reader", mrMSP), "promote", "1.0.0")).ApprovalHash

	// An editor who lacks them is refused, whichever of the five is added.
	for _, id := range ids {
		rec := f.permsPut(t, wfEditor("plain", mrMSP, permWriteCfg), "promote", "1.0.0", permsBody(t, hash, 0, id))
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", id, rec.Body.String())
		assert.Equal(t, "INSUFFICIENT_PERMISSIONS", codeOf(t, rec))
	}
	assert.Nil(t, f.storedPerms(t, mrMSP, "promote", "1.0.0"), "nothing is stored")

	// One who holds them sets the list.
	editor := wfEditor("editor", mrMSP, append([]string{permWriteCfg}, ids...)...)
	v := wfPermsView(t, f.permsPut(t, editor, "promote", "1.0.0", permsBody(t, hash, 0, append([]string{permWriteCfg}, ids...)...)))
	assert.Equal(t, permsStateEdited, v.State)
	assert.ElementsMatch(t, append([]string{permWriteCfg}, ids...), v.Items)
}
