// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
)

// optInRequest is a create or update body; the flag is sent only when set, as a client
// that does not know the field would.
func optInRequest(name, version string, optIn *bool) map[string]any {
	body := map[string]any{
		"name":    name,
		"version": version,
		"steps": []workflow.Step{
			{Name: "only-step", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond}},
		},
	}
	if optIn != nil {
		body["preapproved_for_automation"] = *optIn
	}
	return body
}

func boolPtr(b bool) *bool { return &b }

func serveWorkflowJSON(t *testing.T, h *WorkflowHandler, method, path, tenant string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := withTenantContext(httptest.NewRequest(method, path, rdr), tenant)
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, &Principal{ID: "test-operator", TenantID: tenant, Permissions: []string{"workflow:execute"}}))
	rec := httptest.NewRecorder()
	newWorkflowRouter(h).ServeHTTP(rec, req)
	return rec
}

func decodeVersioned(t *testing.T, rec *httptest.ResponseRecorder) workflow.VersionedWorkflow {
	t.Helper()
	var vw workflow.VersionedWorkflow
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &vw), rec.Body.String())
	return vw
}

// The opt-in sent on create and update is stored on the version and read back; an update
// that sends false clears it, and an absent field means false.
func TestWorkflowHandler_AutomationOptIn_CreateUpdateAndRead(t *testing.T) {
	h, _ := newTestWorkflowHandler(t)
	const tenant = "test-tenant"

	rec := serveWorkflowJSON(t, h, http.MethodPost, "/workflows", tenant, optInRequest("optin-wf", "1.0.0", boolPtr(true)))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.True(t, decodeVersioned(t, rec).PreapprovedForAutomation, "the create response carries the flag")

	got := serveWorkflowJSON(t, h, http.MethodGet, "/workflows/optin-wf", tenant, nil)
	require.Equal(t, http.StatusOK, got.Code)
	assert.True(t, decodeVersioned(t, got).PreapprovedForAutomation, "a GET shows the flag")
	assert.Contains(t, got.Body.String(), `"preapproved_for_automation":true`)

	// An update that sends it keeps it.
	rec = serveWorkflowJSON(t, h, http.MethodPut, "/workflows/optin-wf", tenant, optInRequest("optin-wf", "1.0.1", boolPtr(true)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.True(t, decodeVersioned(t, rec).PreapprovedForAutomation)
	got = serveWorkflowJSON(t, h, http.MethodGet, "/workflows/optin-wf", tenant, nil)
	assert.True(t, decodeVersioned(t, got).PreapprovedForAutomation)

	// An update that sends false clears it.
	rec = serveWorkflowJSON(t, h, http.MethodPut, "/workflows/optin-wf", tenant, optInRequest("optin-wf", "1.0.2", boolPtr(false)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got = serveWorkflowJSON(t, h, http.MethodGet, "/workflows/optin-wf", tenant, nil)
	assert.False(t, decodeVersioned(t, got).PreapprovedForAutomation)
	assert.NotContains(t, got.Body.String(), "preapproved_for_automation")

	// A create without the field does not opt in.
	rec = serveWorkflowJSON(t, h, http.MethodPost, "/workflows", tenant, optInRequest("plain-wf", "1.0.0", nil))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.False(t, decodeVersioned(t, rec).PreapprovedForAutomation)
}

// The YAML parse and render routes keep the flag: a document with it parses to it, and
// rendering a definition with it writes it back.
func TestWorkflowHandler_AutomationOptIn_YAMLRoundTrip(t *testing.T) {
	h, _ := newTestWorkflowHandler(t)
	router := newWorkflowRouter(h)
	doc := "workflow:\n  name: yaml-wf\n  version: 1.0.0\n  preapproved_for_automation: true\n  steps:\n    - name: s\n      type: delay\n      delay:\n        duration: 1s\n"

	req := withTenantContext(httptest.NewRequest(http.MethodPost, "/workflows/parse-yaml", bytes.NewReader([]byte(doc))), "test-tenant")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var parsed ParseYAMLResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &parsed), rec.Body.String())
	assert.True(t, parsed.PreapprovedForAutomation, rec.Body.String())
	assert.Equal(t, "yaml-wf", parsed.Workflow.Name)

	body := map[string]any{
		"name": "yaml-wf", "version": "1.0.0", "preapproved_for_automation": true,
		"steps": []workflow.Step{{Name: "s", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Second}}},
	}
	rec = serveWorkflowJSON(t, h, http.MethodPost, "/workflows/render-yaml", "test-tenant", body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "preapproved_for_automation: true")

	// And the rendered text parses back to the same request.
	req = withTenantContext(httptest.NewRequest(http.MethodPost, "/workflows/parse-yaml", bytes.NewReader(rec.Body.Bytes())), "test-tenant")
	again := httptest.NewRecorder()
	router.ServeHTTP(again, req)
	require.Equal(t, http.StatusOK, again.Code)
	assert.Contains(t, again.Body.String(), `"preapproved_for_automation":true`)
}

// A workflow created through POST /api/v1/workflows with the opt-in, then approved the way
// a library approves a version, is started by a grant. The same workflow created without
// the flag is refused as pending. An update that flips the flag changes the canonical hash,
// so the approval made for the earlier content no longer applies.
func TestAutomationWorkflowRun_OptInThroughTheCreateRoute(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	h := NewWorkflowHandler(f.engine, f.trip, nil, logging.NewNoopLogger())
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	create := func(name string, optIn *bool) *workflow.VersionedWorkflow {
		rec := serveWorkflowJSON(t, h, http.MethodPost, "/workflows", runMSP, optInRequest(name, "1.0.0", optIn))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		stored, err := workflow.NewWorkflowStore(f.raw, runMSP).GetWorkflow(context.Background(), name, workflow.SemanticVersion{Major: 1})
		require.NoError(t, err)
		return stored
	}

	opted := create("opted-in", boolPtr(true))
	f.approveWorkflow(t, runMSP, opted)
	resp := f.startOK(t, runID, "opted-in", "1.0.0", nil)
	assert.NotEmpty(t, resp.ExecutionID)

	plain := create("not-opted-in", nil)
	f.approveWorkflow(t, runMSP, plain)
	rec := f.start(runID, "not-opted-in", map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_PENDING", codeOf(t, rec))

	// Changing the flag in place changes the content hash: the approval of the earlier
	// content, which the opted-in workflow just ran under, no longer applies.
	before, err := workflow.CanonicalWorkflowHash(opted)
	require.NoError(t, err)
	up := serveWorkflowJSON(t, h, http.MethodPut, "/workflows/opted-in", runMSP, optInRequest("opted-in", "1.0.0", boolPtr(false)))
	require.Equal(t, http.StatusOK, up.Code, up.Body.String())
	after, err := workflow.NewWorkflowStore(f.raw, runMSP).GetWorkflow(context.Background(), "opted-in", workflow.SemanticVersion{Major: 1})
	require.NoError(t, err)
	afterHash, err := workflow.CanonicalWorkflowHash(after)
	require.NoError(t, err)
	assert.NotEqual(t, before, afterHash, "the opt-in is part of the canonical form")
	rec = f.start(runID, "opted-in", map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_PENDING", codeOf(t, rec))
}
