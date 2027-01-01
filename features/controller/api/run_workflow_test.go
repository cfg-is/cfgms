// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	configsignature "github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/session"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Run now of a published library script is one act and one tap (Epic #6900): a person
// publishes a script version with a tap (POST /scripts, the publication record), and a
// tech who holds only workflow:execute runs it now with one request, POST
// /workflows/script-run-<id>/execute naming the exact script version, the targets and
// the parameter values. The one-step workflow is derived from the script library; it
// is never saved or published, and nothing is stored at run time. These tests drive the
// real routes (each behind its real permission gate) over a real library, approval
// store, engine (with the controller's script-run verifier), script step, run manager,
// queue and dispatcher.

const (
	rwScriptID    = "patch-probe"
	rwRunsRoute   = "/api/v1/runs/{run_id}"
	rwJobsRoute   = "/api/v1/runs/{run_id}/jobs"
	rwRouteState  = "/api/v1/scripts/{id}/versions/{version}/run-workflow"
	rwExecRoute   = "/api/v1/workflows/{id}/execute"
	rwOtherDev    = "rw-dev-other"
	rwChildDev    = "rw-dev-child"
	rwChildTenant = "rw-client"
)

var rwDevices = map[string]string{"rw-dev-a": "site-a", "rw-dev-b": "site-b"}

type runWorkflowFixture struct {
	*stepScopeChain
	srv       *Server
	name      string
	approvals *ContentApprovalStore
	// person is the fixture's publisher account: it publishes scripts (script:publish)
	// and may read, write, execute and publish workflows in publishTenant.
	person *Principal
	// tech is an account of publishTenant that holds workflow:execute and nothing else.
	tech *Principal
	// signSelector, when set, is the selector the run signature executeReq adds to a
	// person's run now is built for, in place of the request's targets input. A test
	// whose targets input the envelope route refuses (so no client could sign it)
	// sets it explicitly to show what the execute does with a signature over other
	// devices; nothing falls back to it silently.
	signSelector string
	// operators holds, by account ID, the operator signing certificate each person
	// signs a run now with (operatorSigner).
	operators map[string]*runOperator
}

// runOperator is an operator signing certificate bound to one account, and its signer.
type runOperator struct {
	signer  *configsignature.ConfigSigner
	certPEM string
}

func newRunWorkflowFixture(t *testing.T) *runWorkflowFixture {
	t.Helper()
	c := newStepScopeChain(t)
	srv := c.f.server
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, srv.tenantManager))
	for id, parent := range map[string]string{publishTenant: testRootTenantID} {
		if _, err := srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: id, ParentID: parent}); err != nil {
			require.ErrorIs(t, err, tenant.ErrTenantExists)
		}
	}
	if _, err := srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: rwChildTenant, ParentID: publishTenant}); err != nil {
		require.ErrorIs(t, err, tenant.ErrTenantExists)
	}
	// The assurance resolution reads the path of every tenant a request acts in.
	srv.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{
		publishTenant: {testRootTenantID, publishTenant}, rwChildTenant: {testRootTenantID, publishTenant, rwChildTenant}}))
	approvals, err := NewContentApprovalStore(c.cs)
	require.NoError(t, err)
	srv.SetContentApprovalStore(approvals)

	stewards := []fleet.StewardData{
		{ID: rwOtherDev, TenantID: "tenant-b", Status: "online", LastHeartbeat: time.Now()},
		{ID: rwChildDev, TenantID: rwChildTenant, Status: "online", LastHeartbeat: time.Now(),
			DNAAttributes: map[string]string{"network.site_code": "site-child"}},
		{ID: c.device, TenantID: publishTenant, Status: "online", LastHeartbeat: time.Now(),
			DNAAttributes: map[string]string{"network.site_code": "site-relay"}},
	}
	for id, site := range rwDevices {
		stewards = append(stewards, fleet.StewardData{ID: id, TenantID: publishTenant, Status: "online", LastHeartbeat: time.Now(),
			DNAAttributes: map[string]string{"network.site_code": site}})
	}
	// Every steward of the fleet has an active record in the store the relay's
	// lockdown predicate reads.
	for _, s := range stewards {
		c.relay.state.register(t, s.ID)
	}
	// Every other steward of the fleet is connected and verifies a person's run, as
	// the chain's own steward does: a person's signed run now is sent to it.
	for _, s := range stewards {
		if s.ID != c.device {
			c.connectPersonRunVerified(t, s.ID)
		}
	}
	fq := fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: stewards})
	c.steps.SetFleetQuery(fq)
	// The library-run envelope route resolves a selector through the server's query.
	srv.fleetQuery = fq
	c.steps.SetRunManager(c.runs)
	c.steps.SetParamBindingLookup(srv.ScriptParamBindings)
	h := NewWorkflowHandler(c.engine, c.cs, nil, logging.NewNoopLogger())
	h.SetRunStartCheck(srv.authorizeRunStart)
	h.scriptRuns = srv
	h.runSignatures = srv // as SetWorkflowHandler wires it
	srv.workflowHandler = h
	h.SetTargetTenantResolution(srv.selectWorkflowTargetTenant, srv.workflowLibraryChain)
	c.f.handler = h

	person := wfEditor(testAccountID(t, srv, c.f.username), publishTenant, workflow.PublishPermission, "steward:list",
		"script:admin", "script:publish")
	person.AccountBound = true
	// The publish record and the start check read the account fresh.
	c.f.mutateAccount(t, func(a *account) {
		a.Permissions = append(a.Permissions, "workflow:execute", "script:publish", "script:admin")
	})
	tech := &Principal{ID: c.origin.ID, Name: "chain-runner", Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong,
		TenantID: publishTenant, Permissions: []string{"workflow:execute"}, AccountBound: true}
	f := &runWorkflowFixture{stepScopeChain: c, srv: srv, name: workflow.ScriptRunWorkflowName(rwScriptID),
		approvals: approvals, person: person, tech: tech, operators: map[string]*runOperator{}}
	f.publishScript(t, "1.0.0", "#!/bin/bash\necho probe\n")
	return f
}

// rwPublishInput is a version of the fixture's script with a DNA-bound and a plain
// parameter.
func rwPublishInput(version, content string) script.PublishInput {
	return rwPublishInputOf(rwScriptID, version, content)
}

// rwPublishInputOf is rwPublishInput for script id.
func rwPublishInputOf(id, version, content string) script.PublishInput {
	return script.PublishInput{
		Metadata: script.PublishMetadata{ID: id, Name: "Patch probe", Version: version, Platform: []string{"linux"},
			Shell: script.ShellBash, Parameters: []script.ScriptParameter{
				{Name: "site", Type: "string", Required: true, DNAPath: "network.site_code"},
				{Name: "zone", Type: "string", Required: true},
			}},
		Content: content,
	}
}

// publishScript publishes version of the script as the person, with a tap, through the
// real publish route: the publish writes the publication record.
func (f *runWorkflowFixture) publishScript(t *testing.T, version, content string) {
	t.Helper()
	rec := f.publishScriptAs(t, f.person, version, content)
	require.Contains(t, []int{http.StatusCreated, http.StatusOK}, rec.Code, rec.Body.String())
}

func (f *runWorkflowFixture) publishScriptAs(t *testing.T, p *Principal, version, content string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(rwPublishInput(version, content))
	require.NoError(t, err)
	return f.serve(t, p, http.MethodPost, "/api/v1/scripts", "/api/v1/scripts", string(body), "script:publish",
		f.srv.requirePermission("script", "publish"), f.srv.handlePublishScript)
}

// receive writes version of the script into tenantID's library as git sync does: the
// library entry exists, written by sync, and no person published it in cfg.
func (f *runWorkflowFixture) receive(t *testing.T, tenantID, version, content string) {
	t.Helper()
	f.receiveScript(t, tenantID, rwScriptID, version, content)
}

// receiveScript is receive for script id.
func (f *runWorkflowFixture) receiveScript(t *testing.T, tenantID, id, version, content string) {
	t.Helper()
	ctx := context.Background()
	_, err := f.f.library.Publish(ctx, tenantID, rwPublishInputOf(id, version, content),
		script.PublishOptions{BeforeStore: func(*script.VersionedScript) error { return nil }})
	require.NoError(t, err)
	for _, scope := range []string{version, "latest"} {
		e, err := f.cs.GetConfig(ctx, &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "scripts", Name: id, Scope: scope})
		require.NoError(t, err)
		e.Source = "git-sync:acme-corp/scripts"
		require.NoError(t, f.cs.StoreConfig(ctx, e))
	}
}

// libraryVersion reads version of the script from tenantID's own library.
func (f *runWorkflowFixture) libraryVersion(t *testing.T, tenantID, version string) *script.VersionedScript {
	t.Helper()
	vs, err := f.f.library.GetForTenant(tenantID, rwScriptID, version)
	require.NoError(t, err)
	return vs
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

func rwVersionPath(version string) string {
	return "/api/v1/scripts/" + rwScriptID + "/versions/" + version + "/run-workflow"
}

func (f *runWorkflowFixture) state(t *testing.T, version string) ScriptRunWorkflowResponse {
	t.Helper()
	return rwStateView(t, f.getState(t, f.person, version))
}

// getState serves GET run-workflow through its gate, as routes_scripts.go does.
func (f *runWorkflowFixture) getState(t *testing.T, p *Principal, version string) *httptest.ResponseRecorder {
	t.Helper()
	return f.getStateQuery(t, p, version, "")
}

// getStateQuery is getState with query ("" or "?...") on the path.
func (f *runWorkflowFixture) getStateQuery(t *testing.T, p *Principal, version, query string) *httptest.ResponseRecorder {
	t.Helper()
	return f.serve(t, p, http.MethodGet, rwRouteState, rwVersionPath(version)+query, "", "",
		f.srv.requirePermission("workflow", "execute"), f.srv.handleGetScriptRunWorkflow)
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

// execute posts a run of the one-step workflow as p: the one request of run now.
func (f *runWorkflowFixture) execute(t *testing.T, p *Principal, version string, inputs map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	return f.executeIn(t, p, "", version, inputs)
}

// executeIn is execute with ?tenant=target when target is not "".
func (f *runWorkflowFixture) executeIn(t *testing.T, p *Principal, target, version string, inputs map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	query := ""
	if target != "" {
		query = "?tenant=" + target
	}
	return f.executeReq(t, p, f.name, query, ExecuteWorkflowRequest{Version: version, Inputs: inputs})
}

// executeReq posts body to the execute route of workflow name, with query ("" or
// "?...") on the path, as p. A person's run now of a library script carries the
// person's run signature (signRunAs) over the request's targets input, or over
// f.signSelector when a test sets it, unless req carries one.
func (f *runWorkflowFixture) executeReq(t *testing.T, p *Principal, name, query string, req ExecuteWorkflowRequest) *httptest.ResponseRecorder {
	t.Helper()
	if req.RunSignature == nil && isPerson(p) && personMustSignRun(p, name) {
		selector, _ := req.suppliedValues()["targets"].(string)
		if f.signSelector != "" {
			selector = f.signSelector
		}
		req.RunSignature = f.signRunAs(t, p, name, query, req, selector)
	}
	body, err := json.Marshal(req)
	require.NoError(t, err)
	path := "/api/v1/workflows/" + name + "/execute" + query
	return f.serve(t, p, http.MethodPost, rwExecRoute, path, string(body), "workflow:execute",
		f.srv.requirePermission("workflow", "execute"), f.srv.workflowHandler.handleExecuteWorkflow)
}

// rwEnvelopeRoute is the route of the library-run envelope a client signs locally.
const rwEnvelopeRoute = "/api/v1/operator-payload/library-run/envelope"

// libraryRunEnvelope posts to the library-run envelope route, as p holding
// operator-payload:sign, the run now of name with req's version and parameter
// inputs, for selector, with query ("" or "?...") on the path.
func (f *runWorkflowFixture) libraryRunEnvelope(t *testing.T, p *Principal, name, query string, req ExecuteWorkflowRequest,
	selector string) *httptest.ResponseRecorder {
	t.Helper()
	params := map[string]string{}
	for k, v := range req.suppliedValues() {
		if param, ok := strings.CutPrefix(k, workflow.ScriptRunParamInputPrefix); ok {
			if s, ok := v.(string); ok {
				params[param] = s
			}
		}
	}
	signer := *p
	signer.Permissions = append(slices.Clone(p.Permissions), OperatorPayloadSignGrant)
	body, err := json.Marshal(OperatorPayloadSignBeginRequest{Selector: selector, LibraryRun: &OperatorPayloadSignLibraryRun{
		ScriptID: strings.TrimPrefix(name, workflow.ScriptRunWorkflowPrefix), Version: req.Version, Parameters: params}})
	require.NoError(t, err)
	return f.serve(t, &signer, http.MethodPost, rwEnvelopeRoute, rwEnvelopeRoute+query, string(body), "",
		f.srv.requirePermission("operator-payload", "sign"), f.srv.handleLibraryRunEnvelope)
}

// signRunAs is the run_signature p's run now of name with req carries, as a client
// signs it: the library-run envelope route builds the envelope for the run (the same
// ?tenant= and ?origin=, the run's parameter inputs and selector), and p signs it
// with an operator certificate bound to p's account. It is nil when the route builds
// none (it refuses the selector, the version or the caller); the run is then refused
// for the same reason, or for carrying no signature.
func (f *runWorkflowFixture) signRunAs(t *testing.T, p *Principal, name, query string, req ExecuteWorkflowRequest, selector string) *RunSignatureRequest {
	t.Helper()
	rec := f.libraryRunEnvelope(t, p, name, query, req, selector)
	if rec.Code != http.StatusOK {
		return nil
	}
	var out struct {
		Data OperatorPayloadLibraryRunEnvelopeResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	env := out.Data.Envelope
	op := f.operatorSigner(t, p.ID)
	canonical, err := operatorpayload.CanonicalBytes(operatorpayload.Envelope{Content: env.Content, Shell: env.Shell,
		Targets: env.Targets, Nonce: env.Nonce, ExpiresAt: env.ExpiresAt, ExecutionContext: env.ExecutionContext})
	require.NoError(t, err)
	sig, err := op.signer.Sign(canonical)
	require.NoError(t, err)
	return &RunSignatureRequest{Targets: env.Targets, Nonce: env.Nonce, ExpiresAt: env.ExpiresAt.UTC().Format(time.RFC3339),
		OperatorProof: OperatorProof{X509: &OperatorX509Proof{Algorithm: string(sig.Algorithm), Value: sig.Signature, PublicKey: op.certPEM}}}
}

// operatorSigner is the operator signing certificate of accountID, issued by the
// server's certificate manager with the payload-signing marker bound to the
// account, which is given operator-payload:sign (created holding it when it does
// not exist).
func (f *runWorkflowFixture) operatorSigner(t *testing.T, accountID string) *runOperator {
	t.Helper()
	if op, ok := f.operators[accountID]; ok {
		return op
	}
	if f.srv.certManager == nil {
		f.srv.certManager = newTLSTestCertManager(t)
	}
	ctx := context.Background()
	acct, err := f.srv.getAccountByID(ctx, accountID)
	if err != nil || acct == nil {
		seedOperatorAccount(t, f.srv, accountID, true)
	} else if !accountHoldsOperatorPayloadSigning(acct) {
		acct.Permissions = append(acct.Permissions, OperatorPayloadSignGrant)
		require.NoError(t, f.srv.persistAccount(ctx, acct, "test"))
		f.srv.cacheAccount(acct)
	}
	issued := issueTestOperatorCert(t, f.srv.certManager, &cert.ClientCertConfig{
		CommonName: "run-operator", ValidityDays: 1, ClientID: "run-operator",
		TemplateModifier: boundSigningMarker(accountID),
	})
	signer, err := configsignature.NewSigner(&configsignature.SignerConfig{
		PrivateKeyPEM: issued.PrivateKeyPEM, CertificatePEM: issued.CertificatePEM,
	})
	require.NoError(t, err)
	op := &runOperator{signer: signer, certPEM: string(issued.CertificatePEM)}
	f.operators[accountID] = op
	return op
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

// finished waits for the started execution in tenantID and returns it.
func (f *runWorkflowFixture) finishedIn(t *testing.T, tenantID string, rec *httptest.ResponseRecorder) *workflow.WorkflowExecution {
	t.Helper()
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var started struct {
		ExecutionID string `json:"execution_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &started))
	var exec *workflow.WorkflowExecution
	await(t, 10*time.Millisecond, func() bool {
		var err error
		exec, err = f.engine.GetExecution(context.Background(), tenantID, started.ExecutionID)
		// A terminal status: an execution can be read before its status is first set.
		return err == nil && exec.GetStatus().IsTerminal()
	}, "the started execution is terminal")
	return exec
}

func (f *runWorkflowFixture) finished(t *testing.T, rec *httptest.ResponseRecorder) *workflow.WorkflowExecution {
	t.Helper()
	return f.finishedIn(t, publishTenant, rec)
}

// derivedHash is the canonical hash of the one-step workflow vs builds in publishTenant's
// library.
func derivedHash(t *testing.T, vs *script.VersionedScript) string {
	t.Helper()
	return derivedHashIn(t, publishTenant, vs)
}

// derivedHashIn is the canonical hash of the one-step workflow vs builds in owner's library.
func derivedHashIn(t *testing.T, owner string, vs *script.VersionedScript) string {
	t.Helper()
	built, err := workflow.BuildScriptRunWorkflow(owner, vs)
	require.NoError(t, err)
	hash, err := workflow.CanonicalWorkflowHash(built)
	require.NoError(t, err)
	return hash
}

// assertNothingStarted checks that no command was queued and no run was recorded.
func (f *runWorkflowFixture) assertNothingStarted(t *testing.T) {
	t.Helper()
	assert.Zero(t, f.queue.GetTotalQueueDepth(), "nothing was queued")
	runs, err := f.runs.ListRuns(context.Background(), publishTenant, 10, 0)
	require.NoError(t, err)
	assert.Empty(t, runs, "no run was started")
}

// assertNoWorkflowStored checks that run now stored no workflow version and no
// workflow permission list.
func (f *runWorkflowFixture) assertNoWorkflowStored(t *testing.T, tenantID string) {
	t.Helper()
	versions, err := workflow.NewWorkflowStore(f.cs, tenantID).ListWorkflowVersions(context.Background(), f.name)
	require.NoError(t, err)
	assert.Empty(t, versions, "the one-step workflow is never stored")
	lists, err := f.cs.ListConfigs(context.Background(), &cfgconfig.ConfigFilter{TenantID: tenantID,
		Namespace: contentPermsKey(contentPermsKindWorkflow, tenantID, f.name, "").Namespace})
	require.NoError(t, err)
	assert.Empty(t, lists, "no workflow permission list is stored")
}

func (f *runWorkflowFixture) runRoute(t *testing.T, p *Principal, method, template, runID string, scriptAction, wfAction string,
	handler http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	path := strings.Replace(template, "{run_id}", runID, 1)
	return f.serve(t, p, method, template, path, "", "", f.srv.requireRunPermission(scriptAction, wfAction), handler)
}

// 1. A person publishes a script version with a tap; a tech who holds only
// workflow:execute runs it now with targets and parameter values in one request.
func TestRunWorkflow_PublishedScriptRunsNowInOneRequest(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	vs := f.libraryVersion(t, publishTenant, "1.0.0")
	hash := derivedHash(t, vs)

	st := f.state(t, "1.0.0")
	assert.Equal(t, ScriptRunWorkflowResponse{State: runWorkflowPublished, WorkflowID: f.name, WorkflowVersion: "1.0.0",
		ContentHash: hash, RunTenant: publishTenant}, st)

	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("id:rw-dev-a,rw-dev-b")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	runID, _ := exec.GetVariables()["run_id"].(string)
	require.NotEmpty(t, runID, "the execution exposes the run id")
	assert.Equal(t, f.name, exec.WorkflowName)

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
		assert.Equal(t, script.ScriptApprovalHash(publishTenant, vs), md[script.MetaPinApprovalHash])
		assert.Equal(t, "step", md[script.MetaPinAPIScope])
		assert.Equal(t, f.name, md[script.MetaPinWorkflowID])
		assert.Equal(t, hash, md[script.MetaPinWorkflowContentHash], "the step pins the derived content")
		assert.Equal(t, f.tech.ID, md[script.MetaOperatorPrincipal], "a person's run now is operator-origin: the person is the principal")
	}
	assert.Empty(t, f.queue.PeekForDevice(rwOtherDev))
	f.assertNoWorkflowStored(t, publishTenant)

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

	// The execution reads by workflow id too.
	execs := f.serve(t, reader, http.MethodGet, "/api/v1/workflows/{id}/executions", "/api/v1/workflows/"+f.name+"/executions", "", "",
		f.srv.requirePermission("workflow", "read"), f.srv.workflowHandler.handleGetWorkflowExecutions)
	require.Equal(t, http.StatusOK, execs.Code, execs.Body.String())
	assert.Contains(t, execs.Body.String(), exec.ID)

	nobody := &Principal{ID: "rw-nobody", Channel: AuthChannelWebCookie, Assurance: reader.Assurance, TenantID: publishTenant}
	assert.Equal(t, http.StatusForbidden,
		f.runRoute(t, nobody, http.MethodGet, rwRunsRoute, runID, "read-scripts", "read", f.srv.handleGetRun).Code)

	cancel := f.runRoute(t, reader, http.MethodDelete, rwRunsRoute, runID, "execute-scripts", "execute", f.srv.handleDeleteRun)
	require.Equal(t, http.StatusOK, cancel.Code, cancel.Body.String())
	rec, err := f.runs.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, controllerrun.RunStatusCancelled, rec.Status)
	for device := range rwDevices {
		assert.Empty(t, f.queue.PeekForDevice(device), "the cancel removed the queued command")
	}
}

// 2. A version received by git sync and never published in cfg does not run now.
func TestRunWorkflow_ReceivedVersionDoesNotRunNow(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	f.receive(t, publishTenant, "1.1.0", "#!/bin/bash\necho received\n")

	assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.1.0").State)
	rec := f.execute(t, f.tech, "1.1.0", rwInputs("all"))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "VERSION_NOT_PUBLISHED", rwCode(t, rec))
	f.assertNothingStarted(t)

	// The engine refuses it on its own too: the derived workflow started directly.
	_, err := f.srv.VerifyScriptRunWorkflow(context.Background(), publishTenant, mustBuild(t, f.libraryVersion(t, publishTenant, "1.1.0")))
	require.ErrorIs(t, err, errScriptRunUnpublished)
	vw := mustBuild(t, f.libraryVersion(t, publishTenant, "1.1.0"))
	ctx := workflow.WithExecutingVersion(context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant), vw)
	_, err = f.engine.ExecuteWorkflow(ctx, vw.Workflow, rwInputs("all"))
	require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
	f.assertNothingStarted(t)
}

// 3. A person's approval of the received version given with a tap makes it runnable;
// an approval of any other method does not.
func TestRunWorkflow_TappedApprovalMakesAReceivedVersionRunnable(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	f.receive(t, publishTenant, "1.1.0", "#!/bin/bash\necho received\n")
	vs := f.libraryVersion(t, publishTenant, "1.1.0")
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{
		Username: "rw-approver", TenantID: publishTenant, Permissions: []string{"content-approval:approve"},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	approver := testAccountID(t, f.srv, "rw-approver")
	hash := script.ScriptApprovalHash(publishTenant, vs)
	approve := func(method ApprovalMethod) {
		t.Helper()
		ctx := context.Background()
		_, err := f.approvals.DeleteApproval(ctx, publishTenant, LibraryKindScript, rwScriptID, "1.1.0", hash)
		require.NoError(t, err)
		require.NoError(t, f.approvals.PutApproval(ctx, ContentApproval{TenantID: publishTenant, Kind: LibraryKindScript,
			ContentID: rwScriptID, Version: "1.1.0", ContentHash: hash, ApprovedBy: approver, Method: method}))
	}

	for _, method := range []ApprovalMethod{ApprovalMethodSignature, ApprovalMethodWorkflowPublish} {
		approve(method)
		assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.1.0").State, method)
		rec := f.execute(t, f.tech, "1.1.0", rwInputs("all"))
		assert.Equal(t, http.StatusConflict, rec.Code, "%s: %s", method, rec.Body.String())
		f.assertNothingStarted(t)
	}

	approve(ApprovalMethodApproveTap)
	assert.Equal(t, runWorkflowPublished, f.state(t, "1.1.0").State)
	exec := f.finished(t, f.execute(t, f.tech, "1.1.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Len(t, f.queue.PeekForDevice("rw-dev-a"), 1)

	// The approver disabled and without the permission: the approval still stands
	// (Epic #6490); a revocation of what the approver set up refuses the next run.
	acct, err := f.srv.getAccount(context.Background(), "rw-approver")
	require.NoError(t, err)
	acct.Permissions, acct.Disabled = nil, true
	require.NoError(t, f.srv.persistAccount(context.Background(), acct, "test-mutator"))
	f.srv.cacheAccount(acct)
	exec = f.finished(t, f.execute(t, f.tech, "1.1.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	depth := f.queue.GetTotalQueueDepth()
	revokeSetUpOf(t, f.srv, "rw-approver")
	assert.Equal(t, http.StatusConflict, f.execute(t, f.tech, "1.1.0", rwInputs("all")).Code)
	assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.1.0").State)
	assert.Equal(t, depth, f.queue.GetTotalQueueDepth())
}

// 4. The publisher disabled, or no longer holding script:publish, leaves the version
// runnable (Epic #6490: the person's account state is not read); a revocation of what
// the publisher set up stops the next run.
func TestRunWorkflow_PublisherAccessChangeKeepsTheVersionRunnableUntilRevoked(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	vw := mustBuild(t, f.libraryVersion(t, publishTenant, "1.0.0"))
	_, err := f.srv.VerifyScriptRunWorkflow(context.Background(), publishTenant, vw)
	require.NoError(t, err)

	f.f.mutateAccount(t, func(a *account) {
		a.Disabled = true
		perms := a.Permissions[:0]
		for _, p := range a.Permissions {
			if p != "script:publish" {
				perms = append(perms, p)
			}
		}
		a.Permissions = perms
	})
	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("all")))
	assert.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, runWorkflowPublished, f.state(t, "1.0.0").State)
	_, err = f.srv.VerifyScriptRunWorkflow(context.Background(), publishTenant, vw)
	require.NoError(t, err)
	depth := f.queue.GetTotalQueueDepth()

	revokeSetUpOf(t, f.srv, f.f.username)
	rec := f.execute(t, f.tech, "1.0.0", rwInputs("all"))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "VERSION_NOT_PUBLISHED", rwCode(t, rec))
	assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.0.0").State)
	_, err = f.srv.VerifyScriptRunWorkflow(context.Background(), publishTenant, vw)
	require.ErrorIs(t, err, errScriptRunUnpublished, "the engine's verifier applies the revocation too")
	assert.Equal(t, depth, f.queue.GetTotalQueueDepth())
}

// 5. A script version changed under the same id and version (a forged store write with
// other content) has another approval hash: the publication record does not hold it.
func TestRunWorkflow_ChangedScriptVersionIsRefused(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	before := f.state(t, "1.0.0").ContentHash
	repo, err := f.f.library.ForTenant(publishTenant)
	require.NoError(t, err)
	require.NoError(t, repo.Delete(rwScriptID, "1.0.0"))
	f.receive(t, publishTenant, "1.0.0", "#!/bin/bash\necho changed\n")

	assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.0.0").State)
	rec := f.execute(t, f.tech, "1.0.0", rwInputs("all"))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	f.assertNothingStarted(t)
	assert.NotEqual(t, before, f.state(t, "1.0.0").ContentHash, "the content hash binds the script content")

	// The identical re-publish by a person records it again.
	f.publishScript(t, "1.0.0", "#!/bin/bash\necho changed\n")
	assert.Equal(t, runWorkflowPublished, f.state(t, "1.0.0").State)
}

// 6. A script of an ancestor's library, published there by the ancestor's person, runs
// now in a child tenant: the child's tech starts it in the child, on the child's devices,
// pinned to the ancestor's library.
func TestRunWorkflow_InheritedScriptRunsNowInAChildTenant(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{
		Username: "rw-child-tech", TenantID: rwChildTenant, Permissions: []string{"workflow:execute"},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	childTech := &Principal{ID: testAccountID(t, f.srv, "rw-child-tech"), Channel: AuthChannelWebCookie,
		Assurance: session.AssuranceStrong, TenantID: rwChildTenant, Permissions: []string{"workflow:execute"}, AccountBound: true}

	exec := f.finishedIn(t, rwChildTenant, f.execute(t, childTech, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, publishTenant, exec.DefinitionTenant(), "the run's content is the ancestor's library")
	queued := f.queue.PeekForDevice(rwChildDev)
	require.Len(t, queued, 1)
	assert.Equal(t, publishTenant, queued[0].Metadata[script.MetaPinOwnerTenant])
	assert.Equal(t, map[string]string{"site": "site-child", "zone": "eu"}, queued[0].Parameters)
	for device := range rwDevices {
		assert.Empty(t, f.queue.PeekForDevice(device), "only the child's devices")
	}
	f.assertNoWorkflowStored(t, rwChildTenant)
}

// 7. The relay scope of the run is the script version's own list ∪ the basic set: the
// one-step workflow adds nothing, and no workflow list is set anywhere.
func TestRunWorkflow_RelayScopeIsTheScriptList(t *testing.T) {
	f := newRunWorkflowFixture(t)
	vs := f.libraryVersion(t, publishTenant, "1.0.0")
	setScriptPerms(t, f.cs, publishTenant, vs, "steward:list", "steward:read-scripts")

	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("id:"+f.device)))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	queued := f.queue.PeekForDevice(f.device)
	require.Len(t, queued, 1)
	f.dispatch(t, queued[0].ExecutionID)

	g := f.waitGrant(t, queued[0].ExecutionID)
	assert.Equal(t, normalizePerms(append([]string{"steward:list", "steward:read-scripts"}, ScriptBasicSet...)), g.Scope,
		"script list ∪ basic set")
	assert.Equal(t, http.StatusOK, f.relayCall(t, queued[0].ExecutionID, "/api/v1/stewards"))
	f.assertNoWorkflowStored(t, publishTenant)
}

// Stored script-run-* versions are ignored: a version planted in the workflow store,
// Publication or not, neither runs nor changes what runs.
func TestRunWorkflow_StoredScriptRunVersionsAreIgnored(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	planted := mustBuild(t, f.libraryVersion(t, publishTenant, "1.0.0"))
	planted.Description = "planted"
	require.NoError(t, workflow.NewWorkflowStore(f.cs, publishTenant).StoreWorkflow(context.Background(), planted))

	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	queued := f.queue.PeekForDevice("rw-dev-a")
	require.Len(t, queued, 1)
	assert.Equal(t, derivedHash(t, f.libraryVersion(t, publishTenant, "1.0.0")), queued[0].Metadata[script.MetaPinWorkflowContentHash],
		"the derived content ran, never the stored one")

	// A run of a version the library does not hold is not found, stored or not.
	planted110 := *planted
	planted110.SemanticVersion = workflow.SemanticVersion{Major: 1, Minor: 1}
	planted110.Version = "1.1.0"
	require.NoError(t, workflow.NewWorkflowStore(f.cs, publishTenant).StoreWorkflow(context.Background(), &planted110))
	rec := f.execute(t, f.tech, "1.1.0", rwInputs("all"))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "VERSION_NOT_FOUND", rwCode(t, rec))

	// No other workflow route reads the planted versions either.
	h := f.srv.workflowHandler
	wfPath := "/api/v1/workflows/" + f.name
	read := f.serve(t, f.person, http.MethodGet, "/api/v1/workflows/{id}", wfPath, "", "",
		f.srv.requirePermission("workflow", "read"), h.handleGetWorkflow)
	assert.Equal(t, http.StatusNotFound, read.Code, "GET /workflows/{id}: %s", read.Body.String())
	fanout := f.serve(t, f.person, http.MethodPost, "/api/v1/workflows/{id}/fanout", wfPath+"/fanout",
		`{"all_clients":true,"inputs":{"targets":"all"}}`, "workflow:execute", f.srv.requirePermission("workflow", "execute"), h.handleFanoutWorkflow)
	assert.Equal(t, http.StatusConflict, fanout.Code, "fan-out: %s", fanout.Body.String())
	assert.Equal(t, "SCRIPT_RUN_WORKFLOW_RESERVED", rwCode(t, fanout))
	share := f.serve(t, f.person, http.MethodPut, "/api/v1/workflows/{id}/share", wfPath+"/share", `{"version":"1.0.0"}`, "",
		func(next http.Handler) http.Handler { return next }, h.handleShareWorkflow)
	assert.Equal(t, http.StatusConflict, share.Code, "share: %s", share.Body.String())
	assert.Equal(t, "SCRIPT_RUN_WORKFLOW_RESERVED", rwCode(t, share))
	permsPath := wfPath + "/versions/1.0.0/permissions"
	permsRoute := "/api/v1/workflows/{id}/versions/{version}/permissions"
	getPerms := f.serve(t, f.person, http.MethodGet, permsRoute, permsPath, "", "",
		f.srv.requirePermission("workflow", "read"), f.srv.handleGetWorkflowVersionPermissions)
	assert.Equal(t, http.StatusNotFound, getPerms.Code, "GET permissions: %s", getPerms.Body.String())
	putPerms := f.serve(t, f.person, http.MethodPut, permsRoute, permsPath, `{"items":[],"approval_hash":"x","revision":0}`,
		"workflow:write", f.srv.requirePermission("workflow", "write"), f.srv.handlePutWorkflowVersionPermissions)
	assert.Equal(t, http.StatusNotFound, putPerms.Code, "PUT permissions: %s", putPerms.Body.String())

	// The grant workflow-run resolver, the workflow approval route and the lists read
	// no stored script-run copy either.
	f.assertStoredCopyUnreadable(t, planted)

	// A workflow step naming the script-run workflow is refused: the planted version is
	// never composed into another run.
	parent := workflow.Workflow{Name: "calls-script-run", Steps: []workflow.Step{{Name: "call", Type: workflow.StepTypeWorkflow,
		WorkflowCall: &workflow.WorkflowCallConfig{WorkflowName: f.name}}}}
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant)
	if exec, err := f.engine.ExecuteWorkflow(ctx, parent, nil); err == nil {
		require.Eventually(t, func() bool {
			got, err := f.engine.GetExecution(context.Background(), publishTenant, exec.ID)
			return err == nil && got.GetStatus().IsTerminal()
		}, 10*time.Second, 10*time.Millisecond)
		got, err := f.engine.GetExecution(context.Background(), publishTenant, exec.ID)
		require.NoError(t, err)
		assert.Equal(t, workflow.StatusFailed, got.GetStatus())
	}
	assert.Len(t, f.queue.PeekForDevice("rw-dev-a"), 1, "only the derived run queued anything")
}

// The version a run names is the exact script version; it need not be the latest.
func TestRunWorkflow_AnyPublishedVersionRunsByItsExactVersion(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	f.publishScript(t, "1.1.0", "#!/bin/bash\necho newer\n")
	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, "1.0.0", f.queue.PeekForDevice("rw-dev-a")[0].Metadata[script.MetaPinVersion])
}

func TestRunWorkflow_StartRefusals(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	for name, tc := range map[string]struct {
		inputs map[string]interface{}
		code   int
	}{
		"param not declared": {map[string]interface{}{"targets": "all", "param_other": "x"}, http.StatusBadRequest},
		"non-literal param":  {map[string]interface{}{"targets": "all", "param_zone": "${zone}"}, http.StatusBadRequest},
		"no targets":         {map[string]interface{}{"param_zone": "eu"}, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.code, f.execute(t, f.tech, "1.0.0", tc.inputs).Code)
		})
	}
	for version, code := range map[string]string{"1.0.1": "VERSION_NOT_FOUND", "": "INVALID_VERSION", "latest": "INVALID_VERSION",
		"v1.0.0": "INVALID_VERSION"} {
		rec := f.execute(t, f.tech, version, rwInputs("all"))
		assert.Equal(t, code, rwCode(t, rec), "version %q: %s", version, rec.Body.String())
	}

	noExecute := wfEditor("rw-no-exec", publishTenant)
	noExecute.Permissions = []string{"workflow:read"}
	assert.Equal(t, http.StatusForbidden, f.execute(t, noExecute, "1.0.0", rwInputs("all")).Code)

	// A target input naming another tenant: no client can sign it (the envelope
	// route refuses the selector), and a run signed over the run tenant's devices
	// fails at its step with the selector error, nothing started.
	refused := f.libraryRunEnvelope(t, f.tech, f.name, "", ExecuteWorkflowRequest{Version: "1.0.0", Inputs: rwInputs("tenant-b/all")},
		"tenant-b/all")
	require.Equal(t, http.StatusBadRequest, refused.Code, refused.Body.String())
	assert.Equal(t, "INVALID_SELECTOR", errCode(t, refused.Body.Bytes()))
	f.signSelector = "all"
	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("tenant-b/all")))
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus(), "a target input naming another tenant")
	assert.Contains(t, exec.GetError(), "it never names a tenant")
	f.assertNothingStarted(t)
}

// Reading the state tells what the execute tells, so it takes the permission of the
// execute and nothing else: workflow:read alone is refused, workflow:execute alone reads it.
func TestRunWorkflow_StateNeedsOnlyTheExecutePermission(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	wfReadOnly := &Principal{ID: "rw-wf-read", Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong,
		TenantID: publishTenant, Permissions: []string{"workflow:read", "script:admin"}}
	assert.Equal(t, http.StatusForbidden, f.getState(t, wfReadOnly, "1.0.0").Code)
	assert.Equal(t, runWorkflowPublished, rwStateView(t, f.getState(t, f.tech, "1.0.0")).State)
	assert.Equal(t, http.StatusNotFound, f.getState(t, f.person, "9.9.9").Code)
	assert.Equal(t, http.StatusBadRequest, f.getState(t, f.person, "latest").Code)
}

// The state names the run tenant the same request runs in (Epic #6900): a
// tenant-scoped caller's own tenant without ?tenant=, the named child with it.
func TestRunWorkflow_StateNamesTheRunTenant(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	assert.Equal(t, publishTenant, rwStateView(t, f.getState(t, f.tech, "1.0.0")).RunTenant)
	assert.Equal(t, rwChildTenant,
		rwStateView(t, f.getStateQuery(t, f.tech, "1.0.0", "?tenant="+rwChildTenant)).RunTenant)
}

// run_id names the run a run step starts; a caller never supplies it.
func TestRunWorkflow_RunIDIsReservedOnExecute(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	for name, body := range map[string]ExecuteWorkflowRequest{
		"input":    {Version: "1.0.0", Inputs: map[string]interface{}{"targets": "all", "param_zone": "eu", "run_id": "forged"}},
		"variable": {Version: "1.0.0", Inputs: rwInputs("all"), Variables: map[string]interface{}{"run_id": "forged"}},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			rec := f.serve(t, f.tech, http.MethodPost, rwExecRoute, "/api/v1/workflows/"+f.name+"/execute", string(b), "workflow:execute",
				f.srv.requirePermission("workflow", "execute"), f.srv.workflowHandler.handleExecuteWorkflow)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "run_id")
			f.assertNothingStarted(t)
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

// 9. A workflow named with the script-run- prefix is never saved or published through
// the generic routes, whatever its content.
func TestRunWorkflow_ReservedNamePrefixOnGenericSaveAndPublish(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	built := mustBuild(t, f.libraryVersion(t, publishTenant, "1.0.0"))
	exact := CreateWorkflowRequest{Name: built.Name, Description: built.Description, Version: built.Version,
		Steps: built.Steps, Inputs: built.Inputs}
	twoSteps := exact
	twoSteps.Steps = append(workflow.CloneSteps(built.Steps), workflow.Step{Name: "extra", Type: workflow.StepTypeDelay})
	for name, req := range map[string]CreateWorkflowRequest{"exact content": exact, "two steps": twoSteps} {
		t.Run(name, func(t *testing.T) {
			rec := f.create(t, req)
			assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, "SCRIPT_RUN_WORKFLOW_RESERVED", rwCode(t, rec))
		})
	}
	f.assertNoWorkflowStored(t, publishTenant)

	// The publish ceremony refuses the name, even for a version planted in the store.
	require.NoError(t, workflow.NewWorkflowStore(f.cs, publishTenant).StoreWorkflow(context.Background(), built))
	rec := f.f.callNamed(t, f.name, "begin", "1.0.0", "rw-sess", publishTenant, nil)
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "SCRIPT_RUN_WORKFLOW_RESERVED", rwCode(t, rec))
	stored := storedWorkflow(t, f.cs, publishTenant, f.name, "1.0.0")
	assert.Nil(t, stored.Publication, "nothing was published")
}

// A script step may read only declared inputs; the save is refused otherwise.
func TestRunWorkflow_UndeclaredRunInputRefusedOnSave(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	rec := f.create(t, CreateWorkflowRequest{Name: "reads-a-variable", Version: "1.0.0", Steps: []workflow.Step{
		{Name: "fetch", Type: workflow.StepTypeHTTP, HTTP: &workflow.HTTPConfig{URL: "https://api.example.com/x", Method: "GET"}},
		{Name: "run", Type: workflow.StepTypeScript, Config: map[string]interface{}{
			"script_id": rwScriptID, "script_version": "1.0.0", workflow.StepConfigTargetInput: "fetch_body"}},
	}})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "fetch_body")
}

// A publish records its publisher only after the audit event and the version store: a
// publish refused before the store leaves no record.
func TestRunWorkflow_RefusedPublishLeavesNoRecord(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	invalid := rwPublishInput("2.0.0", "")
	body, err := json.Marshal(invalid)
	require.NoError(t, err)
	rec := f.serve(t, f.person, http.MethodPost, "/api/v1/scripts", "/api/v1/scripts", string(body), "script:publish",
		f.srv.requirePermission("script", "publish"), f.srv.handlePublishScript)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	entries, err := f.cs.ListConfigs(context.Background(), &cfgconfig.ConfigFilter{TenantID: publishTenant, Namespace: contentPublicationNamespace})
	require.NoError(t, err)
	assert.Len(t, entries, 1, "only the fixture's own publish of 1.0.0 is recorded")
}

// mustBuild builds the one-step workflow of vs, held in publishTenant's library.
func mustBuild(t *testing.T, vs *script.VersionedScript) *workflow.VersionedWorkflow {
	t.Helper()
	vw, err := workflow.BuildScriptRunWorkflow(publishTenant, vs)
	require.NoError(t, err)
	return vw
}

// rwChildTech is an account of the child tenant that holds workflow:execute only.
func (f *runWorkflowFixture) rwChildTech(t *testing.T) *Principal {
	t.Helper()
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{
		Username: "rw-child-tech", TenantID: rwChildTenant, Permissions: []string{"workflow:execute"},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	return &Principal{ID: testAccountID(t, f.srv, "rw-child-tech"), Channel: AuthChannelWebCookie,
		Assurance: session.AssuranceStrong, TenantID: rwChildTenant, Permissions: []string{"workflow:execute"}, AccountBound: true}
}

// rwHolders is the holders a WORKFLOW_NAME_AMBIGUOUS answer names.
func rwHolders(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	var body struct {
		Code    string   `json:"code"`
		Holders []string `json:"holders"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, "WORKFLOW_NAME_AMBIGUOUS", body.Code)
	return body.Holders
}

// A script id the run tenant's library and an ancestor's library both hold is never
// picked silently: run now and the state answer WORKFLOW_NAME_AMBIGUOUS with both
// holders until ?origin= names one, and then that library's version runs, or not.
func TestRunWorkflow_ScriptHeldByTwoLibrariesNeedsOrigin(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	childTech := f.rwChildTech(t)
	f.receive(t, rwChildTenant, "1.0.0", "#!/bin/bash\necho child copy\n")

	run := func(query string) *httptest.ResponseRecorder {
		return f.executeReq(t, childTech, f.name, query, ExecuteWorkflowRequest{Version: "1.0.0", Inputs: rwInputs("all")})
	}
	assert.ElementsMatch(t, []string{rwChildTenant, publishTenant}, rwHolders(t, run("")))
	assert.ElementsMatch(t, []string{rwChildTenant, publishTenant},
		rwHolders(t, f.getStateQuery(t, f.person, "1.0.0", "?tenant="+rwChildTenant)), "the state too")
	f.assertNothingStarted(t)

	notPublished := run("?origin=" + rwChildTenant)
	assert.Equal(t, http.StatusConflict, notPublished.Code, notPublished.Body.String())
	assert.Equal(t, "VERSION_NOT_PUBLISHED", rwCode(t, notPublished), "the child's own copy was received, never published")
	other := run("?origin=tenant-b")
	assert.Equal(t, http.StatusNotFound, other.Code, other.Body.String())
	f.assertNothingStarted(t)

	exec := f.finishedIn(t, rwChildTenant, run("?origin="+publishTenant))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	queued := f.queue.PeekForDevice(rwChildDev)
	require.Len(t, queued, 1)
	assert.Equal(t, publishTenant, queued[0].Metadata[script.MetaPinOwnerTenant])
	assert.Equal(t, derivedHash(t, f.libraryVersion(t, publishTenant, "1.0.0")), queued[0].Metadata[script.MetaPinWorkflowContentHash])

	st := rwStateView(t, f.getStateQuery(t, f.person, "1.0.0", "?tenant="+rwChildTenant+"&origin="+rwChildTenant))
	assert.Equal(t, runWorkflowUnpublished, st.State)
	childVW, err := workflow.BuildScriptRunWorkflow(rwChildTenant, f.libraryVersion(t, rwChildTenant, "1.0.0"))
	require.NoError(t, err)
	childHash, err := workflow.CanonicalWorkflowHash(childVW)
	require.NoError(t, err)
	assert.Equal(t, childHash, st.ContentHash, "the content hash names the library it was derived from")
}

// A targeted request (a caller naming a tenant below its own) never silently picks a
// library below the caller's own tenant: a script only the target holds is named with
// ?origin=. A script the caller's own tenant holds runs in the target as before.
func TestRunWorkflow_TargetedRunNeverSilentlyPicksALibraryBelowTheCaller(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	exec := f.finishedIn(t, rwChildTenant, f.executeIn(t, f.tech, rwChildTenant, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	require.Len(t, f.queue.PeekForDevice(rwChildDev), 1)

	f.receiveScript(t, rwChildTenant, "child-only", "1.0.0", "#!/bin/bash\necho child\n")
	name := workflow.ScriptRunWorkflowName("child-only")
	body := ExecuteWorkflowRequest{Version: "1.0.0", Inputs: rwInputs("all")}
	assert.Equal(t, []string{rwChildTenant}, rwHolders(t, f.executeReq(t, f.tech, name, "?tenant="+rwChildTenant, body)))
	named := f.executeReq(t, f.tech, name, "?tenant="+rwChildTenant+"&origin="+rwChildTenant, body)
	assert.Equal(t, http.StatusConflict, named.Code, named.Body.String())
	assert.Equal(t, "VERSION_NOT_PUBLISHED", rwCode(t, named), "named, it resolves in that library")
}

// Execute takes the content hash the client read: other content refuses the run.
func TestRunWorkflow_ExecuteRefusesAnotherContentHash(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	read := f.state(t, "1.0.0").ContentHash
	stale := f.executeReq(t, f.tech, f.name, "", ExecuteWorkflowRequest{Version: "1.0.0", Inputs: rwInputs("all"),
		ContentHash: "sha256:not-what-was-read"})
	assert.Equal(t, http.StatusConflict, stale.Code, stale.Body.String())
	assert.Equal(t, "CONTENT_HASH_MISMATCH", rwCode(t, stale))
	f.assertNothingStarted(t)

	exec := f.finished(t, f.executeReq(t, f.tech, f.name, "", ExecuteWorkflowRequest{Version: "1.0.0", Inputs: rwInputs("all"),
		ContentHash: read}))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
}

// A publisher's account state is not read (Epic #6490): a root-scoped publisher flagged
// as a root agent, demoted to a tenant-scoped account without script:publish, or
// disabled keeps its publish standing. Deleting the account ends it
// (TestManualRunAndTriggerFire_DeletedPublisherRefusesThePublication).
func TestRunWorkflow_PublisherAccountStateIsNotRead(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	ctx := context.Background()
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: "rw-root-publisher", RootScope: true})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	f.receiveScript(t, testRootTenantID, "root-probe", "1.0.0", "#!/bin/bash\necho root\n")
	vs, err := f.f.library.GetForTenant(testRootTenantID, "root-probe", "1.0.0")
	require.NoError(t, err)
	require.NoError(t, f.approvals.PutScriptPublication(ctx, ScriptPublication{TenantID: testRootTenantID, ScriptID: "root-probe",
		Version: "1.0.0", ApprovalHash: script.ScriptApprovalHash(testRootTenantID, vs), PublishedBy: testAccountID(t, f.srv, "rw-root-publisher")}))
	published := func() bool {
		t.Helper()
		ok, err := f.srv.scriptVersionPublished(ctx, testRootTenantID, vs)
		require.NoError(t, err)
		return ok
	}
	mutate := func(change func(*account)) {
		t.Helper()
		acct, err := f.srv.getAccount(ctx, "rw-root-publisher")
		require.NoError(t, err)
		change(acct)
		require.NoError(t, f.srv.persistAccount(ctx, acct, "test-mutator"))
		f.srv.cacheAccount(acct)
	}

	assert.True(t, published())
	mutate(func(a *account) { a.AllowSoftwareAuthenticator = true })
	assert.True(t, published(), "flagged as a root agent")
	mutate(func(a *account) {
		a.AllowSoftwareAuthenticator = false
		a.RootScope, a.TenantID, a.Permissions = false, testRootTenantID, []string{"script:admin"}
	})
	assert.True(t, published(), "demoted to a tenant-scoped account without script:publish")
	mutate(func(a *account) { a.Disabled = true })
	assert.True(t, published(), "disabled")
}

// assertStoredCopyUnreadable checks the readers that resolve a workflow by name in the
// store (grant route resolver, approval resolver, ListWorkflows, the chain lists and
// resolvers) treat the stored script-run copy planted as not held.
func (f *runWorkflowFixture) assertStoredCopyUnreadable(t *testing.T, planted *workflow.VersionedWorkflow) {
	t.Helper()
	ctx := context.Background()

	run := &RunBinding{ID: "rw-run", GrantID: "rw-grant", TenantID: publishTenant, GrantTenantID: publishTenant}
	env, err := f.srv.automationWorkflowEnv()
	require.NoError(t, err)
	grantRec := httptest.NewRecorder()
	grantReq := httptest.NewRequest(http.MethodPost, "/api/v1/automation/runs/rw-run/workflows/"+f.name, nil)
	res, ok := f.srv.resolveGrantWorkflow(grantRec, grantReq, run, env,
		&AutomationWorkflowRunRequest{Version: planted.SemanticVersion.String()}, &workflowRunEvidence{name: f.name})
	assert.False(t, ok, "grant route resolved a stored script-run copy: %+v", res)
	assert.Equal(t, http.StatusNotFound, grantRec.Code, grantRec.Body.String())

	_, _, err = f.srv.resolveApprovableWorkflow(ctx, f.cs, publishTenant, f.name, planted.SemanticVersion.String())
	assert.ErrorIs(t, err, workflow.ErrWorkflowNotFound)

	listed, err := workflow.NewWorkflowStore(f.cs, publishTenant).ListWorkflows(ctx)
	require.NoError(t, err)
	for _, vw := range listed {
		assert.NotEqual(t, f.name, vw.Name, "ListWorkflows listed the stored copy")
	}
	inChain, err := workflow.ListInherited(ctx, f.cs, []string{publishTenant})
	require.NoError(t, err)
	for _, e := range inChain {
		assert.NotEqual(t, f.name, e.Workflow.Name, "ListInherited listed the stored copy")
	}
	_, _, err = workflow.ResolveLatestInherited(ctx, f.cs, []string{publishTenant}, f.name, "")
	assert.ErrorIs(t, err, workflow.ErrWorkflowNotFound)

	rec := f.serve(t, f.person, http.MethodGet, "/api/v1/workflows", "/api/v1/workflows", "", "",
		f.srv.requirePermission("workflow", "read"), f.srv.workflowHandler.handleListWorkflows)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), f.name, "the list route showed the stored copy")
}
