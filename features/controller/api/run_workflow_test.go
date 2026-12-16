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

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
)

// Run now of a library script is a trigger of its published one-step workflow (Epic
// #6900). These tests drive the real routes (each behind its real permission gate)
// over a real library, workflow store, engine, script step, run manager and queue:
// build -> save -> publish (the real ceremony, real passkey signatures) -> set the
// list -> execute with targets and parameters -> the queue holds one entry per
// device with the pins and resolved parameters -> /runs/{id} and its jobs show the
// run -> DELETE cancels it.

const (
	rwScriptID   = "patch-probe"
	rwRunsRoute  = "/api/v1/runs/{run_id}"
	rwJobsRoute  = "/api/v1/runs/{run_id}/jobs"
	rwRouteState = "/api/v1/scripts/{id}/versions/{version}/run-workflow"
	rwExecRoute  = "/api/v1/workflows/{id}/execute"
	rwOtherDev   = "rw-dev-other"
)

var rwDevices = map[string]string{"rw-dev-a": "site-a", "rw-dev-b": "site-b"}

type runWorkflowFixture struct {
	*stepScopeChain
	srv  *Server
	name string
	// person may read, write, execute and publish workflows in publishTenant; it is
	// the fixture's publisher account.
	person *Principal
}

func newRunWorkflowFixture(t *testing.T) *runWorkflowFixture {
	t.Helper()
	c := newStepScopeChain(t)
	srv := c.f.server
	stewards := []fleet.StewardData{{ID: rwOtherDev, TenantID: "tenant-b", Status: "online", LastHeartbeat: time.Now()}}
	for id, site := range rwDevices {
		stewards = append(stewards, fleet.StewardData{ID: id, TenantID: publishTenant, Status: "online", LastHeartbeat: time.Now(),
			DNAAttributes: map[string]string{"network.site_code": site}})
	}
	c.steps.SetFleetQuery(fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: stewards}))
	c.steps.SetRunManager(c.runs)
	c.steps.SetParamBindingLookup(srv.ScriptParamBindings)
	h := NewWorkflowHandler(c.engine, c.cs, nil, logging.NewNoopLogger())
	h.SetRunStartCheck(srv.authorizeRunStart)
	h.SetScriptRunContentCheck(srv.checkScriptRunContent)
	srv.workflowHandler = h
	c.f.handler = h

	person := wfEditor(testAccountID(t, srv, c.f.username), publishTenant, workflow.PublishPermission, "steward:list", "script:admin")
	person.AccountBound = true
	// The start check reads the person's account fresh: it holds workflow:execute too.
	c.f.mutateAccount(t, func(a *account) { a.Permissions = append(a.Permissions, "workflow:execute") })
	f := &runWorkflowFixture{stepScopeChain: c, srv: srv, name: workflow.ScriptRunWorkflowName(rwScriptID), person: person}
	f.publishScript(t, "1.0.0", "#!/bin/bash\necho probe\n")
	return f
}

// publishScript stores version of the script, with a DNA-bound and a plain parameter.
func (f *runWorkflowFixture) publishScript(t *testing.T, version, content string) {
	t.Helper()
	_, err := f.f.library.Publish(context.Background(), publishTenant, script.PublishInput{
		Metadata: script.PublishMetadata{ID: rwScriptID, Name: "Patch probe", Version: version, Platform: []string{"linux"},
			Shell: script.ShellBash, Parameters: []script.ScriptParameter{
				{Name: "site", Type: "string", Required: true, DNAPath: "network.site_code"},
				{Name: "zone", Type: "string", Required: true},
			}},
		Content: content,
	}, script.PublishOptions{BeforeStore: func(*script.VersionedScript) error { return nil }})
	require.NoError(t, err)
}

// serve sends one request through gate to handler on template, as p, with a
// presence token for tap when tap is not "".
func (f *runWorkflowFixture) serve(t *testing.T, p *Principal, method, template, path, body, tap string,
	gate func(http.Handler) http.Handler, handler http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, p)
	if tap != "" {
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, p.ID, req, tap))
	}
	router := mux.NewRouter()
	router.Handle(template, gate(handler)).Methods(method)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func rwStatePath() string { return rwVersionPath("1.0.0") }

func rwVersionPath(version string) string {
	return "/api/v1/scripts/" + rwScriptID + "/versions/" + version + "/run-workflow"
}

func (f *runWorkflowFixture) state(t *testing.T) ScriptRunWorkflowResponse {
	t.Helper()
	return rwStateView(t, f.getState(t, f.person))
}

// getState serves GET run-workflow through its two gates, as routes_scripts.go does.
func (f *runWorkflowFixture) getState(t *testing.T, p *Principal) *httptest.ResponseRecorder {
	t.Helper()
	gate := func(h http.Handler) http.Handler {
		return f.srv.requirePermission("workflow", "read")(f.srv.requirePermission("script", "admin")(h))
	}
	return f.serve(t, p, http.MethodGet, rwRouteState, rwStatePath(), "", "", gate, f.srv.handleGetScriptRunWorkflow)
}

func (f *runWorkflowFixture) save(t *testing.T) ScriptRunWorkflowResponse {
	t.Helper()
	return f.saveVersion(t, "1.0.0")
}

func (f *runWorkflowFixture) saveVersion(t *testing.T, version string) ScriptRunWorkflowResponse {
	t.Helper()
	rec := f.serve(t, f.person, http.MethodPost, rwRouteState, rwVersionPath(version), "", "workflow:write",
		f.srv.requirePermission("workflow", "write"), f.srv.handlePostScriptRunWorkflow)
	return rwStateView(t, rec)
}

func rwStateView(t *testing.T, rec *httptest.ResponseRecorder) ScriptRunWorkflowResponse {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data ScriptRunWorkflowResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	return env.Data
}

// setList sets the version's permission list through the PUT route, as the person.
func (f *runWorkflowFixture) setList(t *testing.T, items ...string) {
	t.Helper()
	path := wfPermsPath(f.name, "1.0.0")
	cur := wfPermsView(t, f.serve(t, f.person, http.MethodGet, wfPermsRoute, path, "", "",
		f.srv.requirePermission("workflow", "read"), f.srv.handleGetWorkflowVersionPermissions))
	set := wfPermsView(t, f.serve(t, f.person, http.MethodPut, wfPermsRoute, path,
		permsBody(t, cur.ApprovalHash, cur.Revision, items...), "workflow:write",
		f.srv.requirePermission("workflow", "write"), f.srv.handlePutWorkflowVersionPermissions))
	require.Equal(t, items, set.Items)
}

// execute posts a run of the one-step workflow as p.
func (f *runWorkflowFixture) execute(t *testing.T, p *Principal, version string, inputs map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(ExecuteWorkflowRequest{Version: version, Inputs: inputs})
	require.NoError(t, err)
	return f.serve(t, p, http.MethodPost, rwExecRoute, "/api/v1/workflows/"+f.name+"/execute", string(body), "workflow:execute",
		f.srv.requirePermission("workflow", "execute"), f.srv.workflowHandler.handleExecuteWorkflow)
}

func rwInputs(targets string) map[string]interface{} {
	return map[string]interface{}{"targets": targets, "param_zone": "eu"}
}
func rwCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	if code, ok := body["code"].(string); ok {
		return code
	}
	return publishErrorCode(t, rec)
}

// finished waits for the started execution and returns it.
func (f *runWorkflowFixture) finished(t *testing.T, rec *httptest.ResponseRecorder) *workflow.WorkflowExecution {
	t.Helper()
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var started struct {
		ExecutionID string `json:"execution_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &started))
	var exec *workflow.WorkflowExecution
	require.Eventually(t, func() bool {
		var err error
		exec, err = f.engine.GetExecution(context.Background(), publishTenant, started.ExecutionID)
		// A terminal status: an execution can be read before its status is first set.
		return err == nil && exec.GetStatus().IsTerminal()
	}, 10*time.Second, 10*time.Millisecond)
	return exec
}

// published saves and publishes the one-step workflow and sets its list.
func (f *runWorkflowFixture) published(t *testing.T) {
	t.Helper()
	require.Equal(t, runWorkflowSaved, f.save(t).State)
	rec := f.f.publishNamed(t, f.name, "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	f.setList(t, "steward:list")
}

func (f *runWorkflowFixture) runRoute(t *testing.T, p *Principal, method, template, runID string, scriptAction, wfAction string,
	handler http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	path := strings.Replace(template, "{run_id}", runID, 1)
	return f.serve(t, p, method, template, path, "", "", f.srv.requireRunPermission(scriptAction, wfAction), handler)
}

func TestRunWorkflow_BuildSavePublishListExecuteReadCancel(t *testing.T) {
	f := newRunWorkflowFixture(t)

	st := f.state(t)
	assert.Equal(t, runWorkflowMissing, st.State)
	assert.Equal(t, f.name, st.WorkflowID)
	assert.Equal(t, "1.0.0", st.WorkflowVersion)
	assert.True(t, st.MayPublish, "the person may publish in the tenant")
	assert.Equal(t, http.StatusNotFound, f.execute(t, f.person, "1.0.0", rwInputs("all")).Code, "nothing is saved yet")

	saved := f.save(t)
	assert.Equal(t, runWorkflowSaved, saved.State)
	assert.Equal(t, st.ContentHash, saved.ContentHash, "the saved version is the built content")
	unpublished := f.execute(t, f.person, "1.0.0", rwInputs("all"))
	assert.Equal(t, http.StatusConflict, unpublished.Code)
	assert.Equal(t, "VERSION_NOT_PUBLISHED", rwCode(t, unpublished))

	rec := f.f.publishNamed(t, f.name, "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, runWorkflowPublished, f.state(t).State)
	assert.Equal(t, runWorkflowPublished, f.save(t).State, "saving the same content keeps the Publication")
	f.setList(t, "steward:list")

	exec := f.finished(t, f.execute(t, f.person, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	runID, _ := exec.GetVariables()["run_id"].(string)
	require.NotEmpty(t, runID, "the execution exposes the run id")

	vw := storedWorkflow(t, f.cs, publishTenant, f.name, "1.0.0")
	wfHash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	for device, site := range rwDevices {
		queued := f.queue.PeekForDevice(device)
		require.Len(t, queued, 1, device)
		md := queued[0].Metadata
		assert.Equal(t, map[string]string{"site": site, "zone": "eu"}, queued[0].Parameters,
			"the literal input and this device's DNA-bound value")
		assert.Equal(t, runID, md["workflow_run_id"])
		assert.NotEmpty(t, md["job_id"])
		assert.Equal(t, publishTenant, md[script.MetaPinOwnerTenant])
		assert.Equal(t, "1.0.0", md[script.MetaPinVersion])
		assert.Equal(t, "step", md[script.MetaPinAPIScope])
		assert.Equal(t, f.name, md[script.MetaPinWorkflowID])
		assert.Equal(t, wfHash, md[script.MetaPinWorkflowContentHash], "the step pins the version whose list bounds it")
		assert.NotContains(t, md, script.MetaOperatorPrincipal, "a workflow run is not operator-origin")
	}
	assert.Empty(t, f.queue.PeekForDevice(rwOtherDev))

	// The run reads and cancels with the workflow permissions in its tenant.
	reader := wfEditor("rw-reader", publishTenant)
	got := f.runRoute(t, reader, http.MethodGet, rwRunsRoute, runID, "read-scripts", "read", f.srv.handleGetRun)
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	assert.Contains(t, got.Body.String(), exec.ID)
	jobs := f.runRoute(t, reader, http.MethodGet, rwJobsRoute, runID, "read-scripts", "read", f.srv.handleGetRunJobs)
	require.Equal(t, http.StatusOK, jobs.Code, jobs.Body.String())
	var jobsEnv struct {
		Data []runJobView `json:"data"`
	}
	require.NoError(t, json.Unmarshal(jobs.Body.Bytes(), &jobsEnv))
	assert.Len(t, jobsEnv.Data, 2)

	nobody := &Principal{ID: "rw-nobody", Channel: AuthChannelWebCookie, Assurance: reader.Assurance, TenantID: publishTenant}
	assert.Equal(t, http.StatusForbidden,
		f.runRoute(t, nobody, http.MethodGet, rwRunsRoute, runID, "read-scripts", "read", f.srv.handleGetRun).Code)

	cancel := f.runRoute(t, reader, http.MethodDelete, rwRunsRoute, runID, "execute-scripts", "execute", f.srv.handleDeleteRun)
	require.Equal(t, http.StatusOK, cancel.Code, cancel.Body.String())
	rec2, err := f.runs.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, controllerrun.RunStatusCancelled, rec2.Status)
	for device := range rwDevices {
		assert.Empty(t, f.queue.PeekForDevice(device), "the cancel removed the queued command")
	}
}

// The workflow permissions reach only a run a workflow execution started.
func TestRunWorkflow_WorkflowPermissionsDoNotReachADirectRun(t *testing.T) {
	f := newRunWorkflowFixture(t)
	vs, err := f.f.library.GetForTenant(publishTenant, rwScriptID, "1.0.0")
	require.NoError(t, err)
	runID, err := controllerrun.StartScriptStep(context.Background(), f.runs, f.queue, controllerrun.ScriptStep{
		Devices: []fleet.StewardResult{{ID: "rw-dev-a", TenantID: publishTenant}}, TenantID: publishTenant, CreatedBy: "op",
		ScriptRef: rwScriptID, Shell: script.ShellBash, Params: map[string]string{"site": "x", "zone": "y"},
		Pin: controllerrun.ScriptRunPin{OwnerTenant: publishTenant, Version: "1.0.0",
			ApprovalHash: script.ScriptApprovalHash(publishTenant, vs), ContentHash: vs.Hash},
	})
	require.NoError(t, err)
	reader := wfEditor("rw-reader", publishTenant)
	assert.Equal(t, http.StatusNotFound,
		f.runRoute(t, reader, http.MethodGet, rwRunsRoute, runID, "read-scripts", "read", f.srv.handleGetRun).Code)
	assert.Equal(t, http.StatusNotFound,
		f.runRoute(t, reader, http.MethodDelete, rwRunsRoute, runID, "execute-scripts", "execute", f.srv.handleDeleteRun).Code)
}

func TestRunWorkflow_StartRefusals(t *testing.T) {
	f := newRunWorkflowFixture(t)
	f.published(t)
	for name, tc := range map[string]struct {
		inputs map[string]interface{}
		code   int
	}{
		"param not declared": {map[string]interface{}{"targets": "all", "param_other": "x"}, http.StatusBadRequest},
		"non-literal param":  {map[string]interface{}{"targets": "all", "param_zone": "${zone}"}, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, f.execute(t, f.person, "1.0.0", tc.inputs).Code)
		})
	}
	notPresent := f.execute(t, f.person, "1.0.1", rwInputs("all"))
	assert.Equal(t, http.StatusNotFound, notPresent.Code)
	assert.Equal(t, "VERSION_NOT_FOUND", rwCode(t, notPresent))

	noExecute := wfEditor("rw-no-exec", publishTenant)
	noExecute.Permissions = []string{"workflow:read"}
	assert.Equal(t, http.StatusForbidden, f.execute(t, noExecute, "1.0.0", rwInputs("all")).Code)

	exec := f.finished(t, f.execute(t, f.person, "1.0.0", rwInputs("tenant-b/all")))
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus(), "a target input naming another tenant")
	assert.Zero(t, f.queue.GetTotalQueueDepth())
	runs, err := f.runs.ListRuns(context.Background(), publishTenant, 10, 0)
	require.NoError(t, err)
	assert.Empty(t, runs, "nothing was started")
}

// A run names the exact version its client checked: an older one is refused.
func TestRunWorkflow_ExecuteRefusesAVersionThatIsNotTheLatest(t *testing.T) {
	f := newRunWorkflowFixture(t)
	f.published(t)
	f.publishScript(t, "1.1.0", "#!/bin/bash\necho newer\n")
	assert.Equal(t, runWorkflowSaved, f.saveVersion(t, "1.1.0").State)
	rec := f.execute(t, f.person, "1.0.0", rwInputs("all"))
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Equal(t, "VERSION_NOT_LATEST", rwCode(t, rec))
	assert.Zero(t, f.queue.GetTotalQueueDepth())
}

// A script version changed after the workflow was published is stale: it does not
// run until the workflow version is saved and published again.
func TestRunWorkflow_StaleAfterTheScriptVersionChanged(t *testing.T) {
	f := newRunWorkflowFixture(t)
	f.published(t)
	repo, err := f.f.library.ForTenant(publishTenant)
	require.NoError(t, err)
	require.NoError(t, repo.Delete(rwScriptID, "1.0.0"))
	f.publishScript(t, "1.0.0", "#!/bin/bash\necho changed\n")

	assert.Equal(t, runWorkflowStale, f.state(t).State)
	exec := f.finished(t, f.execute(t, f.person, "1.0.0", rwInputs("all")))
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Zero(t, f.queue.GetTotalQueueDepth())
}

// Reading the state reads the script library too: workflow:read alone is refused.
func TestRunWorkflow_StateNeedsTheScriptLibraryPermission(t *testing.T) {
	f := newRunWorkflowFixture(t)
	wfOnly := wfEditor("rw-wf-only", publishTenant)
	assert.Equal(t, http.StatusForbidden, f.getState(t, wfOnly).Code)
}

// run_id names the run a run step starts; a caller never supplies it.
func TestRunWorkflow_RunIDIsReservedOnExecute(t *testing.T) {
	f := newRunWorkflowFixture(t)
	f.published(t)
	for name, body := range map[string]ExecuteWorkflowRequest{
		"input":    {Version: "1.0.0", Inputs: map[string]interface{}{"targets": "all", "param_zone": "eu", "run_id": "forged"}},
		"variable": {Version: "1.0.0", Inputs: rwInputs("all"), Variables: map[string]interface{}{"run_id": "forged"}},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			rec := f.serve(t, f.person, http.MethodPost, rwExecRoute, "/api/v1/workflows/"+f.name+"/execute", string(b), "workflow:execute",
				f.srv.requirePermission("workflow", "execute"), f.srv.workflowHandler.handleExecuteWorkflow)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "run_id")
			assert.Zero(t, f.queue.GetTotalQueueDepth())
		})
	}
}

// create posts a generic workflow save as the person.
func (f *runWorkflowFixture) create(t *testing.T, req CreateWorkflowRequest) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(req)
	require.NoError(t, err)
	return f.serve(t, f.person, http.MethodPost, "/api/v1/workflows", "/api/v1/workflows", string(b), "workflow:write",
		f.srv.requirePermission("workflow", "write"), f.srv.workflowHandler.handleCreateWorkflow)
}

// The script-run. name prefix holds only the one-step workflow its script version
// builds; a generic save of other content under it is refused.
func TestRunWorkflow_ReservedNamePrefixOnGenericSave(t *testing.T) {
	f := newRunWorkflowFixture(t)
	vs, err := f.f.library.GetForTenant(publishTenant, rwScriptID, "1.0.0")
	require.NoError(t, err)
	built, err := workflow.BuildScriptRunWorkflow(vs)
	require.NoError(t, err)
	exact := CreateWorkflowRequest{Name: built.Name, Description: built.Description, Version: built.Version,
		Steps: built.Steps, Inputs: built.Inputs}

	twoSteps := exact
	twoSteps.Steps = append(workflow.CloneSteps(built.Steps), workflow.Step{Name: "extra", Type: workflow.StepTypeDelay})
	otherScript := exact
	otherScript.Steps = workflow.CloneSteps(built.Steps)
	otherScript.Steps[0].Config = map[string]interface{}{"script_id": "other", "script_version": "1.0.0",
		workflow.StepConfigTargetInput: workflow.ScriptRunTargetsInput}
	noScript := exact
	noScript.Name = workflow.ScriptRunWorkflowName("no-such-script")
	for name, req := range map[string]CreateWorkflowRequest{"two steps": twoSteps, "another script": otherScript, "unknown script": noScript} {
		t.Run(name, func(t *testing.T) {
			rec := f.create(t, req)
			assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, "SCRIPT_RUN_WORKFLOW_RESERVED", rwCode(t, rec))
		})
	}
	rec := f.create(t, exact)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, runWorkflowSaved, f.state(t).State, "the exact content is the one-step workflow")
}

// A script step may read only declared inputs; the save is refused otherwise.
func TestRunWorkflow_UndeclaredRunInputRefusedOnSave(t *testing.T) {
	f := newRunWorkflowFixture(t)
	rec := f.create(t, CreateWorkflowRequest{Name: "reads-a-variable", Version: "1.0.0", Steps: []workflow.Step{
		{Name: "fetch", Type: workflow.StepTypeHTTP},
		{Name: "run", Type: workflow.StepTypeScript, Config: map[string]interface{}{
			"script_id": rwScriptID, "script_version": "1.0.0", workflow.StepConfigTargetInput: "fetch_body"}},
	}})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "fetch_body")
}

// An ancestor that shares the name makes the state foreign; the ancestor is not
// named, and the save is refused.
func TestRunWorkflow_ForeignWhenAnAncestorSharesTheName(t *testing.T) {
	f := newShareFixture(t)
	library, err := script.NewTenantScriptRepository(f.cs)
	require.NoError(t, err)
	f.srv.SetScriptRepository(library)
	_, err = library.Publish(context.Background(), mrClient1, script.PublishInput{
		Metadata: script.PublishMetadata{ID: rwScriptID, Name: "Patch probe", Version: "1.0.0", Platform: []string{"linux"},
			Shell: script.ShellBash},
		Content: "#!/bin/bash\necho probe\n",
	}, script.PublishOptions{BeforeStore: func(*script.VersionedScript) error { return nil }})
	require.NoError(t, err)
	f.publishAndShare(t, mrMSP, workflow.ScriptRunWorkflowName(rwScriptID), "1.0.0")

	client := wfEditor("rw-client", mrClient1, "script:admin")
	gate := func(h http.Handler) http.Handler {
		return f.srv.requirePermission("workflow", "read")(f.srv.requirePermission("script", "admin")(h))
	}
	path := rwVersionPath("1.0.0")
	get := (&runWorkflowFixture{srv: f.srv}).serve(t, client, http.MethodGet, rwRouteState, path, "", "", gate, f.srv.handleGetScriptRunWorkflow)
	st := rwStateView(t, get)
	assert.Equal(t, runWorkflowForeign, st.State)
	assert.NotContains(t, get.Body.String(), mrMSP, "the ancestor holding the name is not named")

	post := (&runWorkflowFixture{srv: f.srv}).serve(t, client, http.MethodPost, rwRouteState, path, "", "workflow:write",
		f.srv.requirePermission("workflow", "write"), f.srv.handlePostScriptRunWorkflow)
	assert.Equal(t, http.StatusConflict, post.Code, post.Body.String())
	assert.Equal(t, "RUN_WORKFLOW_FOREIGN", rwCode(t, post))
}
