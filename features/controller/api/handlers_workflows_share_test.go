// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// Shared workflows (ADR-036 Amendment 3 point 7, Epic #6490): an MSP shares a published
// workflow with its client tenants at a pinned version. These tests use slice 2's tenant
// tree (root -> msp-a -> client-1 -> site-a, client-2; msp-b -> client-b1), the real
// server, config store, engine and execution store, and versions published through the
// real publish ceremony with a synthetic authenticator.

type shareFixture struct {
	*manualRunFixture
	// gated serves the workflow routes at /api/v1/workflows behind the real permission
	// gate (requirePermission), so assurance, presence and the route exemption apply as
	// in production.
	gated      *mux.Router
	publishers map[string]*sharePublisher
}

// sharePublisher is an account in one tenant that holds workflow:publish and a synthetic
// passkey.
type sharePublisher struct {
	username  string
	accountID string
	priv      *ecdsa.PrivateKey
	credID    []byte
	counter   uint32
	sessions  int
}

func newShareFixture(t *testing.T) *shareFixture {
	t.Helper()
	f := newManualRunFixture(t)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	f.srv.SetWebAuthn(wa)

	sf := &shareFixture{manualRunFixture: f, publishers: map[string]*sharePublisher{}}
	f.handler.SetRequirePermFn(f.srv.requirePermission)
	sf.gated = mux.NewRouter()
	require.NoError(t, f.handler.RegisterWorkflowRoutes(sf.gated.PathPrefix("/api/v1/workflows").Subrouter()))
	f.handler.SetRequirePermFn(allowAllPermFn)
	return sf
}

// publisher returns the publishing account of tenantID, creating it on first use.
func (f *shareFixture) publisher(t *testing.T, tenantID string) *sharePublisher {
	t.Helper()
	if p, ok := f.publishers[tenantID]; ok {
		return p
	}
	p := newSharePublisher(t, f.srv, tenantID, "publisher-"+tenantID)
	f.publishers[tenantID] = p
	return p
}

// newSharePublisher creates username in tenantID on srv, holding workflow:publish and a
// synthetic passkey.
func newSharePublisher(t *testing.T, srv *Server, tenantID, username string) *sharePublisher {
	t.Helper()
	p := &sharePublisher{username: username, credID: []byte("share-cred-" + username)}
	rec := postAccount(t, srv, testAdminPrincipal(), AccountRequest{
		Username: p.username, TenantID: tenantID, Permissions: []string{workflow.PublishPermission},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var pub []byte
	p.priv, pub = generateSyntheticCredential(t)
	injectSignCredential(t, srv, p.username, p.credID, pub, 0)
	p.accountID = testAccountID(t, srv, p.username)
	return p
}

// publish runs the publish ceremony for version of name in tenantID.
func (f *shareFixture) publish(t *testing.T, tenantID, name, version string) {
	t.Helper()
	ceremonyPublish(t, f.srv, f.publisher(t, tenantID), tenantID, name, version)
}

// ceremonyPublish runs the publish ceremony on srv as p for version of name in tenantID.
func ceremonyPublish(t *testing.T, srv *Server, p *sharePublisher, tenantID, name, version string) {
	t.Helper()
	_, finish := ceremonyBegin(t, srv, p, tenantID, name, version)
	finish()
}

// ceremonyBegin runs publish/begin on srv as p for version of name in tenantID, and
// returns its answer and the step that signs it and finishes the publish.
func ceremonyBegin(t *testing.T, srv *Server, p *sharePublisher, tenantID, name, version string) (WorkflowPublishBeginResponse, func()) {
	t.Helper()
	p.sessions++
	sess := fmt.Sprintf("share-sess-%s-%d", p.username, p.sessions)
	call := func(step string, body io.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+name+"/versions/"+version+"/publish/"+step, body)
		req = withPrincipal(req, &Principal{ID: p.accountID, TenantID: tenantID})
		req = mux.SetURLVars(req, map[string]string{"id": name, "version": version})
		req = req.WithContext(context.WithValue(req.Context(), webSessionIDContextKey, sess))
		rec := httptest.NewRecorder()
		if step == "begin" {
			srv.handleWorkflowPublishBegin(rec, req)
		} else {
			srv.handleWorkflowPublishFinish(rec, req)
		}
		return rec
	}
	rec := call("begin", strings.NewReader(""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var begin struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &begin))
	return begin.Data, func() {
		t.Helper()
		p.counter++
		assertion := webauthntest.Assert(t, p.priv, p.credID, tvRPID, tvOrigin, begin.Data.Assertion.Response.Challenge.String(),
			webauthntest.WithSignCount(p.counter), webauthntest.WithFlags(0x05))
		rec := call("finish", assertion.Reader())
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}
}

// shareAdmin is a person in tenantID who may write, run and share workflows.
func shareAdmin(id, tenantID string) *Principal {
	return &Principal{ID: id, Name: id, Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong, TenantID: tenantID,
		Permissions: []string{"workflow:list", "workflow:read", "workflow:write", "workflow:execute", "workflow:cancel", "workflow:share"}}
}

// shareClient is a person in tenantID who may only read and run workflows: no
// workflow:write, no workflow:share.
func shareClient(id, tenantID string) *Principal {
	return &Principal{ID: id, Name: id, Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong, TenantID: tenantID,
		Permissions: []string{"workflow:list", "workflow:read", "workflow:execute", "workflow:cancel"}}
}

func shareBody(version string) []byte { return []byte(`{"version":"` + version + `"}`) }

// share shares version of name as an admin of owner, through the handler's routes.
func (f *shareFixture) share(t *testing.T, owner, name, version string) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(t, http.MethodPut, "/workflows/"+name+"/share", shareAdmin("sharer-"+owner, owner), shareBody(version))
}

// publishAndShare stores version of name in owner with steps, publishes and shares it.
func (f *shareFixture) publishAndShare(t *testing.T, owner, name, version string, steps ...workflow.Step) {
	t.Helper()
	f.store(t, owner, name, version, steps...)
	f.publish(t, owner, name, version)
	rec := f.share(t, owner, name, version)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// gatedDo serves one request through the real permission gate. tap names the permission
// a presence token is minted for, or "" for none.
func (f *shareFixture) gatedDo(t *testing.T, method, path string, p *Principal, body []byte, tap string) *httptest.ResponseRecorder {
	t.Helper()
	req := requestAsPrincipal(t, method, path, "", p, body)
	if tap != "" {
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, p.ID, req, tap))
	}
	rec := httptest.NewRecorder()
	f.gated.ServeHTTP(rec, req)
	return rec
}

// listed decodes a workflow list into its entries keyed "<origin_tenant>/<name>" (the
// origin is empty for the tenant's own entry in its own request).
func listed(t *testing.T, rec *httptest.ResponseRecorder) map[string]map[string]interface{} {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list struct {
		Workflows []map[string]interface{} `json:"workflows"`
		Count     int                      `json:"count"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	out := map[string]map[string]interface{}{}
	for _, w := range list.Workflows {
		origin, _ := w["origin_tenant"].(string)
		out[origin+"/"+w["name"].(string)] = w
	}
	require.Len(t, out, list.Count)
	return out
}

func listedNames(m map[string]map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// tenantBytes is every stored workflow version and the share record of name in tenantID,
// byte for byte.
func (f *shareFixture) tenantBytes(t *testing.T, tenantID, name string) map[string]string {
	t.Helper()
	entries, err := f.cs.ListConfigs(context.Background(), &cfgconfig.ConfigFilter{TenantID: tenantID, Namespace: workflow.WorkflowNamespace})
	require.NoError(t, err)
	out := map[string]string{}
	for _, e := range entries {
		out[e.Key.Name+"@"+e.Key.Scope] = string(e.Data)
	}
	share, err := f.cs.GetConfig(context.Background(), &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: workflow.WorkflowShareNamespace, Name: name})
	if err == nil {
		out["share"] = string(share.Data)
	}
	return out
}

func versionStep(version string) workflow.Step { return delayStep("v"+version, time.Millisecond) }

// [REQUIRED TEST] A client-scoped user holding only workflow:read, workflow:list and
// workflow:execute (no workflow:write, no workflow:share) sees the MSP's shared workflow
// with its origin, runs it in its own tenant at the pinned version, can neither edit it
// nor its share, and cannot run it outside its scope.
func TestWorkflowShare_ClientRunsSharedVersionButCannotEditOrLeaveScope(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0", versionStep("1.0.0"))
	f.store(t, mrMSP, "patch", "1.1.0", versionStep("1.1.0"))
	client := shareClient("client-user", mrClient1)

	// Sees it, marked.
	entries := listed(t, f.gatedDo(t, http.MethodGet, "/api/v1/workflows", client, nil, ""))
	require.Equal(t, []string{mrMSP + "/patch"}, listedNames(entries))
	e := entries[mrMSP+"/patch"]
	assert.Equal(t, "1.0.0", e["version"], "the pinned version, not the latest")
	assert.Equal(t, true, e["inherited"])
	assert.Equal(t, "1.0.0", e["shared_version"])
	assert.Equal(t, true, e["read_only"])
	assert.NotContains(t, e, "shared", "the owner's share details are not shown to a descendant")
	rec := f.gatedDo(t, http.MethodGet, "/api/v1/workflows/patch", client, nil, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got := decodeMap(t, rec)
	assert.Equal(t, "1.0.0", got["version"])
	assert.Equal(t, mrMSP, got["origin_tenant"])
	assert.Equal(t, true, got["read_only"])

	// Runs it in its own tenant, at the pinned version.
	rec = f.gatedDo(t, http.MethodPost, "/api/v1/workflows/patch/execute", client, []byte("{}"), "workflow:execute")
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	id, _ := decodeMap(t, rec)["execution_id"].(string)
	ex := f.waitTerminal(t, f.engine, mrClient1, id)
	assert.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
	assert.Equal(t, mrClient1, ex.TenantID)
	assert.Equal(t, []string{"v1.0.0"}, ranSteps(ex))
	require.NotNil(t, ex.Record)
	assert.Equal(t, workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: client.ID},
		Authority: workflow.RunAuthorityCaller, Version: "1.0.0", OwnerTenant: mrMSP, Shared: true,
	}, *ex.Record)
	_, err := f.engine.GetExecution(context.Background(), mrMSP, id)
	assert.ErrorIs(t, err, workflow.ErrExecutionNotFound, "nothing runs in the owner tenant")
	rec = f.gatedDo(t, http.MethodGet, "/api/v1/workflows/patch/executions/"+id, client, nil, "")
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Cannot edit: the gate refuses every write and share route, and nothing changes.
	before := f.tenantBytes(t, mrMSP, "patch")
	require.Contains(t, before, "share")
	for _, w := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodPut, "/api/v1/workflows/patch", minimalWorkflowBody("patch")},
		{http.MethodDelete, "/api/v1/workflows/patch", nil},
		{http.MethodPost, "/api/v1/workflows", minimalWorkflowBody("patch")},
		{http.MethodPut, "/api/v1/workflows/patch/share", shareBody("1.1.0")},
		{http.MethodDelete, "/api/v1/workflows/patch/share", nil},
	} {
		rec := f.gatedDo(t, w.method, w.path, client, w.body, "")
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s: %s", w.method, w.path, rec.Body.String())
	}
	assert.Equal(t, before, f.tenantBytes(t, mrMSP, "patch"))

	// A client user who may write and share still acts only in its own tenant: the MSP's
	// stored versions and share record keep their bytes.
	writer := shareAdmin("client-writer", mrClient1)
	write := func(method, path string, body []byte, tap string) *httptest.ResponseRecorder {
		return f.gatedDo(t, method, "/api/v1"+path, writer, body, tap)
	}
	rec = write(http.MethodPut, "/workflows/patch/share", shareBody("1.0.0"), "workflow:share")
	assert.Equal(t, http.StatusNotFound, rec.Code, "the client has no version 1.0.0 of its own: %s", rec.Body.String())
	assert.Equal(t, http.StatusNotFound, write(http.MethodDelete, "/workflows/patch/share", nil, "").Code)
	assert.Equal(t, http.StatusNotFound, write(http.MethodDelete, "/workflows/patch", nil, "workflow:write").Code)
	// Naming the MSP with ?tenant= changes nothing: the write routes act in the caller's tenant.
	rec = write(http.MethodDelete, "/workflows/patch?tenant="+mrMSP, nil, "workflow:write")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	rec = write(http.MethodPut, "/workflows/patch?tenant="+mrMSP, mustMarshal(CreateWorkflowRequest{
		Version: "1.0.0", Steps: []workflow.Step{{Name: "hijack", Type: workflow.StepTypeTask}},
	}), "workflow:write")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, before, f.tenantBytes(t, mrMSP, "patch"), "a ?tenant= naming the MSP never reaches the MSP's workflow or share")
	assert.True(t, f.held(t, mrClient1, "patch"), "the PUT created the client's own workflow")
	assert.Equal(t, http.StatusOK, write(http.MethodDelete, "/workflows/patch", nil, "workflow:write").Code)
	rec = write(http.MethodPost, "/workflows", minimalWorkflowBody("patch"), "workflow:write")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.True(t, f.held(t, mrClient1, "patch"), "the client created its own workflow")
	rec = write(http.MethodPut, "/workflows/patch", mustMarshal(CreateWorkflowRequest{
		Version: "2.0.0", Steps: []workflow.Step{{Name: "step1", Type: workflow.StepTypeTask}},
	}), "workflow:write")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, before, f.tenantBytes(t, mrMSP, "patch"), "the client's own save never touches the MSP's workflow")
	entries = listed(t, f.gatedDo(t, http.MethodGet, "/api/v1/workflows", client, nil, ""))
	require.Len(t, entries, 2, "both appear in the client's list")
	assert.Contains(t, entries, mrMSP+"/patch")

	// Cannot run it outside its scope: every out-of-scope ?tenant= is the unknown-tenant 404,
	// through the real permission gate.
	want := f.unknownTenantBody(t)
	for _, target := range []string{mrMSP, mrClient2, mrOtherClient, "no-such-tenant"} {
		rec := f.gatedDo(t, http.MethodPost, "/api/v1/workflows/patch/execute?tenant="+target+"&origin="+mrMSP, client, []byte("{}"), "workflow:execute")
		assert.Equal(t, http.StatusNotFound, rec.Code, target)
		assert.Equal(t, want, normalizedBody(rec), target)
	}
	for _, tenantID := range []string{mrMSP, mrClient2, mrOtherClient} {
		all, err := f.engine.ListExecutions(context.Background(), tenantID)
		require.NoError(t, err)
		assert.Empty(t, all, "nothing ran in %s", tenantID)
	}
}

// The pin holds: a newer version, published or not, does not change what a descendant
// runs; only a published version can be shared; sharing again moves the pin. The owner
// sees its share on its own entry.
func TestWorkflowShare_PinnedVersionAndRepin(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0", versionStep("1.0.0"))
	f.store(t, mrMSP, "patch", "2.0.0", versionStep("2.0.0"))
	f.store(t, mrMSP, "patch", "3.0.0", versionStep("3.0.0"))
	f.publish(t, mrMSP, "patch", "3.0.0")
	client := shareClient("client-user", mrClient1)

	runVersion := func() []string {
		id := f.executeOK(t, "/workflows/patch/execute", client)
		return ranSteps(f.waitTerminal(t, f.engine, mrClient1, id))
	}
	assert.Equal(t, []string{"v1.0.0"}, runVersion(), "newer versions do not move the pin")

	rec := f.share(t, mrMSP, "patch", "2.0.0")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "WORKFLOW_VERSION_NOT_PUBLISHED", decodeMap(t, rec)["code"])
	rec = f.share(t, mrMSP, "patch", "9.9.9")
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "WORKFLOW_VERSION_NOT_FOUND", decodeMap(t, rec)["code"])
	for _, body := range []string{`{}`, `{"version":"1.0.0","extra":1}`, `{"version":"x"}`, `not json`, `{"version":"1.0.0"}{}`} {
		rec := f.do(t, http.MethodPut, "/workflows/patch/share", shareAdmin("sharer-msp-a", mrMSP), []byte(body))
		assert.Equal(t, http.StatusBadRequest, rec.Code, body)
	}
	assert.Equal(t, []string{"v1.0.0"}, runVersion(), "refused shares leave the pin")

	rec = f.share(t, mrMSP, "patch", "3.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got := decodeMap(t, rec)
	assert.Equal(t, mrMSP, got["owner_tenant"])
	assert.Equal(t, "patch", got["name"])
	assert.Equal(t, "3.0.0", got["version"])
	assert.Equal(t, "sharer-msp-a", got["shared_by"])
	assert.NotEmpty(t, got["shared_at"])
	assert.NotEmpty(t, got["content_hash"])
	assert.Equal(t, []string{"v3.0.0"}, runVersion(), "sharing again moves the pin")

	// The owner sees its share on its own entry, in list and get.
	owner := shareAdmin("msp-operator", mrMSP)
	entries := listed(t, f.do(t, http.MethodGet, "/workflows", owner, nil))
	shared, _ := entries["/patch"]["shared"].(map[string]interface{})
	require.NotNil(t, shared, "the owner's own entry shows the share")
	assert.Equal(t, "3.0.0", shared["version"])
	assert.Equal(t, "sharer-msp-a", shared["shared_by"])
	assert.NotEmpty(t, shared["shared_at"])
	assert.NotContains(t, entries["/patch"], "read_only")
	rec = f.do(t, http.MethodGet, "/workflows/patch", owner, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "3.0.0", decodeMap(t, rec)["shared"].(map[string]interface{})["version"])
	rec = f.do(t, http.MethodGet, "/workflows/patch?tenant="+mrClient1, owner, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, decodeMap(t, rec), "shared", "only the owner tenant's own request shows the share")
}

// A shared version is checked against its owner tenant at every start, also without a
// script step: a signer whose set-up was revoked, or content changed under the pinned
// version, is refused with SHARED_VERSION_NOT_VERIFIED and a denied workflow.run, and
// nothing starts.
func TestWorkflowShare_RunRefusedWhenSharedVersionNoLongerVerifies(t *testing.T) {
	cases := map[string]func(t *testing.T, f *shareFixture){
		"signer's set-up revoked": func(t *testing.T, f *shareFixture) {
			revokeSetUpOf(t, f.srv, f.publisher(t, mrMSP).username)
		},
		"content changed under the pinned version": func(t *testing.T, f *shareFixture) {
			ws := workflow.NewWorkflowStore(f.cs, mrMSP)
			vw, err := ws.GetWorkflow(context.Background(), "patch", workflow.SemanticVersion{Major: 1})
			require.NoError(t, err)
			vw.Steps = []workflow.Step{delayStep("swapped", time.Millisecond)}
			require.NoError(t, ws.StoreWorkflow(context.Background(), vw))
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			f := newShareFixture(t)
			f.publishAndShare(t, mrMSP, "patch", "1.0.0", versionStep("1.0.0"))
			client := shareClient("client-user", mrClient1)
			breakIt(t, f)

			rec := f.do(t, http.MethodPost, "/workflows/patch/execute", client, []byte("{}"))
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeSharedVersionNotVerified, decodeMap(t, rec)["code"])
			all, err := f.engine.ListExecutions(context.Background(), mrClient1)
			require.NoError(t, err)
			assert.Empty(t, all, "nothing started")

			denied := f.runAudit(t, mrClient1)
			require.Len(t, denied, 1)
			assert.Equal(t, business.AuditResultDenied, denied[0].Result)
			assert.Equal(t, client.ID, denied[0].UserID)
			assert.Equal(t, errCodeSharedVersionNotVerified, denied[0].Details["reason"])
			assert.Equal(t, sharedRunNotVerifiedDetail, denied[0].Details["detail"],
				"the client's record does not say why the owner's version failed")
			assert.Equal(t, mrMSP, denied[0].Details["owner_tenant"])
			assert.Equal(t, "1.0.0", denied[0].Details["workflow_version"])

			rec = f.share(t, mrMSP, "patch", "1.0.0")
			assert.Equal(t, http.StatusConflict, rec.Code, "the version cannot be shared again either: %s", rec.Body.String())
		})
	}
}

// What a client may reach: an unshared MSP workflow answers exactly like an unknown name
// on every read and run route; a share of one MSP never reaches another MSP's tenants; a
// client's share reaches its own descendants only; an origin naming an ancestor that does
// not share the name, a sibling or an unknown tenant answers like an unknown workflow; the
// root tenant cannot share, so MSPs and clients see nothing of the root tenant.
func TestWorkflowShare_IsolationMatrix(t *testing.T) {
	f := newShareFixture(t)
	f.store(t, mrMSP, "unshared", "1.0.0")
	f.publish(t, mrMSP, "unshared", "1.0.0")
	f.publishAndShare(t, mrMSP, "msp-a-wf", "1.0.0")
	f.publishAndShare(t, mrClient1, "client-1-wf", "1.0.0")
	f.store(t, testRootTenantID, "root-wf", "1.0.0")
	f.publish(t, testRootTenantID, "root-wf", "1.0.0")
	rec := f.share(t, testRootTenantID, "root-wf", "1.0.0")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "WORKFLOW_SHARE_UNAVAILABLE", decodeMap(t, rec)["code"])
	// Even a record written into the root tenant directly reaches no one.
	vw, err := workflow.NewWorkflowStore(f.cs, testRootTenantID).GetWorkflow(context.Background(), "root-wf", workflow.SemanticVersion{Major: 1})
	require.NoError(t, err)
	require.NoError(t, workflow.NewWorkflowShareStore(f.cs, nil).Put(context.Background(), &workflow.WorkflowShare{
		OwnerTenant: testRootTenantID, Name: "root-wf", Version: "1.0.0", ContentHash: vw.Publication.ContentHash,
		SharedBy: "root-admin", SharedAt: time.Now().UTC(),
	}))
	client := shareClient("client-user", mrClient1)

	// An unshared workflow of the MSP is indistinguishable from an unknown one.
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/workflows/%s"},
		{http.MethodPost, "/workflows/%s/execute"},
		{http.MethodGet, "/workflows/%s/executions"},
		{http.MethodGet, "/workflows/%s/executions/exec_1_0"},
		{http.MethodPost, "/workflows/%s/executions/exec_1_0/cancel"},
	} {
		unshared := f.do(t, route.method, fmt.Sprintf(route.path, "unshared"), client, []byte("{}"))
		unknown := f.do(t, route.method, fmt.Sprintf(route.path, "never-stored"), client, []byte("{}"))
		assert.Equal(t, unknown.Code, unshared.Code, route.path)
		assert.Equal(t, strings.ReplaceAll(unknown.Body.String(), "never-stored", "X"), strings.ReplaceAll(unshared.Body.String(), "unshared", "X"), route.path)
	}
	assert.Equal(t, []string{"/client-1-wf", mrMSP + "/msp-a-wf"},
		listedNames(listed(t, f.do(t, http.MethodGet, "/workflows", client, nil))),
		"the client's own workflow is its own entry; the ancestors' shares are listed; nothing unshared")

	visible := map[string][]string{
		mrMSP:         {"/msp-a-wf", "/unshared"},
		mrSite:        {mrClient1 + "/client-1-wf", mrMSP + "/msp-a-wf"},
		mrClient2:     {mrMSP + "/msp-a-wf"},
		mrOtherMSP:    {},
		mrOtherClient: {},
	}
	for tenantID, want := range visible {
		got := listed(t, f.do(t, http.MethodGet, "/workflows", shareClient("user-"+tenantID, tenantID), nil))
		assert.Equal(t, want, listedNames(got), tenantID)
	}
	for _, tenantID := range []string{mrOtherMSP, mrOtherClient} {
		rec := f.do(t, http.MethodGet, "/workflows/msp-a-wf", shareClient("user-"+tenantID, tenantID), nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, "msp-a's share never reaches %s", tenantID)
		rec = f.do(t, http.MethodPost, "/workflows/msp-a-wf/execute", shareClient("user-"+tenantID, tenantID), []byte("{}"))
		assert.Equal(t, http.StatusNotFound, rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/workflows/client-1-wf", shareClient("user-c2", mrClient2), nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, "a client's share never reaches its sibling")
	rec = f.do(t, http.MethodGet, "/workflows/client-1-wf", shareClient("user-site", mrSite), nil)
	assert.Equal(t, http.StatusOK, rec.Code, "a client's share reaches its own descendant: %s", rec.Body.String())

	notFound := `{"error":"workflow \"msp-a-wf\" not found"}` + "\n"
	for _, origin := range []string{testRootTenantID, mrClient2, mrOtherMSP, "no-such-tenant", mrSite} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := "/workflows/msp-a-wf?origin=" + origin
			if method == http.MethodPost {
				path = "/workflows/msp-a-wf/execute?origin=" + origin
			}
			rec := f.do(t, method, path, client, []byte("{}"))
			assert.Equal(t, http.StatusNotFound, rec.Code, "%s %s", method, path)
			assert.Equal(t, notFound, rec.Body.String(), "%s %s", method, path)
		}
	}
	// Nothing of the root tenant reaches an MSP or a client.
	for _, p := range []*Principal{shareClient("user-msp-b", mrOtherMSP), shareClient("user-msp-a", mrMSP), client} {
		assert.Equal(t, http.StatusNotFound, f.do(t, http.MethodGet, "/workflows/root-wf", p, nil).Code, p.TenantID)
		assert.Equal(t, http.StatusNotFound, f.do(t, http.MethodPost, "/workflows/root-wf/execute", p, []byte("{}")).Code, p.TenantID)
		assert.Equal(t, http.StatusNotFound, f.do(t, http.MethodGet, "/workflows/root-wf?origin="+testRootTenantID, p, nil).Code, p.TenantID)
	}
	all, err := f.engine.ListExecutions(context.Background(), mrMSP)
	require.NoError(t, err)
	assert.Empty(t, all, "nothing ran in msp-a")
}

// Several holders of one name: in its own tenant without origin the client's own workflow
// and a shared one of the same name are ambiguous (own tenant first), origin names either;
// two sharing ancestors are ambiguous without origin (the body names both), and each is
// runnable by origin.
func TestWorkflowShare_OwnAndSharedSameNameAndTwoSharingAncestors(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0", delayStep("msp-copy", time.Millisecond))
	f.store(t, mrClient1, "patch", "5.0.0", delayStep("client-copy", time.Millisecond))
	client := shareClient("client-user", mrClient1)

	run := func(path string) *workflow.WorkflowExecution {
		return f.waitTerminal(t, f.engine, mrClient1, f.executeOK(t, path, client))
	}
	f.ambiguous(t, f.do(t, http.MethodPost, "/workflows/patch/execute", client, []byte("{}")), mrClient1, mrMSP)
	f.ambiguous(t, f.do(t, http.MethodGet, "/workflows/patch", client, nil), mrClient1, mrMSP)
	all, err := f.engine.ListExecutions(context.Background(), mrClient1)
	require.NoError(t, err)
	assert.Empty(t, all, "an ambiguous name starts nothing")
	ex := run("/workflows/patch/execute?origin=" + mrMSP)
	assert.Equal(t, []string{"msp-copy"}, ranSteps(ex))
	assert.True(t, ex.Record.Shared)
	assert.Equal(t, []string{"client-copy"}, ranSteps(run("/workflows/patch/execute?origin="+mrClient1)))
	entries := listed(t, f.do(t, http.MethodGet, "/workflows", client, nil))
	assert.Equal(t, []string{mrClient1 + "/patch", mrMSP + "/patch"}, listedNames(entries),
		"the tenant's own entry names its holder next to the shared one")
	assert.NotContains(t, entries[mrClient1+"/patch"], "inherited")

	// Once the ancestor unshares, the client's own workflow resolves name-only again.
	require.Equal(t, http.StatusOK, f.do(t, http.MethodDelete, "/workflows/patch/share", shareAdmin("sharer-msp-a", mrMSP), nil).Code)
	assert.Equal(t, []string{"client-copy"}, ranSteps(run("/workflows/patch/execute")))
	rec := f.do(t, http.MethodGet, "/workflows/patch", client, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "5.0.0", decodeMap(t, rec)["version"])
	assert.NotContains(t, decodeMap(t, rec), "origin_tenant")
	assert.Equal(t, []string{"/patch"}, listedNames(listed(t, f.do(t, http.MethodGet, "/workflows", client, nil))))

	f.publishAndShare(t, mrClient1, "dup", "1.0.0", delayStep("client-copy", time.Millisecond))
	f.publishAndShare(t, mrMSP, "dup", "1.0.0", delayStep("msp-copy", time.Millisecond))
	site := shareClient("site-user", mrSite)
	runSite := func(path string) []string {
		return ranSteps(f.waitTerminal(t, f.engine, mrSite, f.executeOK(t, path, site)))
	}
	f.ambiguous(t, f.do(t, http.MethodPost, "/workflows/dup/execute", site, []byte("{}")), mrClient1, mrMSP)
	f.ambiguous(t, f.do(t, http.MethodGet, "/workflows/dup", site, nil), mrClient1, mrMSP)
	assert.Equal(t, []string{"client-copy"}, runSite("/workflows/dup/execute?origin="+mrClient1))
	assert.Equal(t, []string{"msp-copy"}, runSite("/workflows/dup/execute?origin="+mrMSP))
}

// Targeted requests: a share above the caller never changes what the caller's subtree
// resolves to. A lone sharing ancestor is used only when nobody from the target up to the
// caller holds the name; origin names it otherwise.
func TestWorkflowShare_TargetedRequestSeesSharesAboveTheCaller(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "root-wf", "1.0.0", delayStep("root-copy", time.Millisecond))
	op := shareAdmin("client-operator", mrClient1)

	id := f.executeOK(t, "/workflows/root-wf/execute?tenant="+mrSite, op)
	ex := f.waitTerminal(t, f.engine, mrSite, id)
	assert.Equal(t, []string{"root-copy"}, ranSteps(ex))
	assert.Equal(t, mrMSP, ex.Record.OwnerTenant)
	assert.True(t, ex.Record.Shared)
	entries := listed(t, f.do(t, http.MethodGet, "/workflows?tenant="+mrSite, op, nil))
	assert.Equal(t, true, entries[mrMSP+"/root-wf"]["read_only"])

	f.store(t, mrClient1, "root-wf", "1.0.0", delayStep("client-copy", time.Millisecond))
	id = f.executeOK(t, "/workflows/root-wf/execute?tenant="+mrSite, op)
	assert.Equal(t, []string{"client-copy"}, ranSteps(f.waitTerminal(t, f.engine, mrSite, id)),
		"the caller's own workflow decides as before the share existed")
	id = f.executeOK(t, "/workflows/root-wf/execute?tenant="+mrSite+"&origin="+mrMSP, op)
	assert.Equal(t, []string{"root-copy"}, ranSteps(f.waitTerminal(t, f.engine, mrSite, id)))

	// A holder below the caller stays ambiguous as before; the share adds no holder there.
	f.store(t, mrSite, "site-wf", "1.0.0", delayStep("site-copy", time.Millisecond))
	f.publishAndShare(t, mrMSP, "site-wf", "1.0.0")
	f.ambiguous(t, f.do(t, http.MethodPost, "/workflows/site-wf/execute?tenant="+mrSite, op, []byte("{}")), mrSite)

	// A root caller acting in a client under a crossing resolves names in that tenant only.
	now := time.Now()
	require.NoError(t, f.srv.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-share-msp-a", TenantID: mrMSP, Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	rec := f.do(t, http.MethodGet, "/workflows/root-wf?tenant="+mrSite, rootScopedPrincipal("root-operator"), nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
}

// A shared version's published script steps read and pin their scripts from the owner's
// library while the devices stay in the run tenant.
func TestWorkflowShare_SharedVersionReadsFromTheOwner(t *testing.T) {
	t.Run("script steps", func(t *testing.T) {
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
		f.handler.SetWorkflowSharing(f.server.workflowAncestors, f.server.VerifyWorkflowPublication)
		f.handler.SetTenantResolution(f.server.rootTenantID, f.server.selectAuthorizedTenant)
		f.handler.SetAuditManager(f.server.auditManager)
		f.store(t, "1.0.0", scriptSteps())
		require.Equal(t, http.StatusOK, f.publish(t, "1.0.0").Code)

		router := newWorkflowRouter(f.handler)
		do := func(method, path string, p *Principal, body []byte) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, requestAsPrincipal(t, method, path, "", p, body))
			return rec
		}
		rec := do(http.MethodPut, "/workflows/publish-wf/share", shareAdmin("sharer", publishTenant), shareBody("1.0.0"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		rec = do(http.MethodPost, "/workflows/publish-wf/execute", shareClient("client-user", publishClientTenant), []byte("{}"))
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
		id, _ := decodeMap(t, rec)["execution_id"].(string)
		var exec *workflow.WorkflowExecution
		require.Eventually(t, func() bool {
			got, err := f.handler.engine.GetExecution(ctx, publishClientTenant, id)
			exec = got
			return err == nil && finished(got.Status)
		}, 15*time.Second, 10*time.Millisecond)
		require.Equal(t, workflow.StatusCompleted, exec.Status, exec.Error)
		assert.True(t, exec.Record.Shared)
		assert.Equal(t, publishTenant, exec.Record.OwnerTenant)
		assert.Equal(t, 2, f.queue.GetQueueDepth(publishedRunDevice), "both library runs are queued for the client's device")
		for _, entry := range f.queue.PeekForDevice(publishedRunDevice) {
			assert.Equal(t, publishTenant, entry.Metadata[scriptmodule.MetaPinOwnerTenant], "the script is pinned in the owner's library")
		}
	})
}

// Execution visibility with sharing: a client reads, lists and cancels its own runs of a
// shared workflow; it never sees a run the MSP's operator started in its tenant, the
// owner tenant's runs or another client's runs. After the owner unshares, a new run is
// refused like an unknown workflow, a started run continues, and that run stays readable
// to the client's own requests while no other holder takes the name (or with ?origin=
// naming the former owner).
func TestWorkflowShare_ExecutionVisibilityAndUnshare(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "slow", "1.0.0", delayStep("wait", 30*time.Second))
	client := shareClient("client-user", mrClient1)
	other := shareClient("client-2-user", mrClient2)
	msp := shareAdmin("msp-operator", mrMSP)

	clientRun := f.executeOK(t, "/workflows/slow/execute", client)
	t.Cleanup(func() { _ = f.engine.CancelExecution(clientRun) })
	keptRun := f.executeOK(t, "/workflows/slow/execute", client)
	t.Cleanup(func() { _ = f.engine.CancelExecution(keptRun) })
	mspRunInClient := f.executeOK(t, "/workflows/slow/execute?tenant="+mrClient1, msp)
	t.Cleanup(func() { _ = f.engine.CancelExecution(mspRunInClient) })
	mspOwnRun := f.executeOK(t, "/workflows/slow/execute", msp)
	t.Cleanup(func() { _ = f.engine.CancelExecution(mspOwnRun) })
	otherRun := f.executeOK(t, "/workflows/slow/execute", other)
	t.Cleanup(func() { _ = f.engine.CancelExecution(otherRun) })

	listIDs := func(p *Principal, query string) []string {
		rec := f.do(t, http.MethodGet, "/workflows/slow/executions"+query, p, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp struct {
			Executions []struct {
				ID string `json:"id"`
			} `json:"executions"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		ids := []string{}
		for _, e := range resp.Executions {
			ids = append(ids, e.ID)
		}
		sort.Strings(ids)
		return ids
	}
	sorted := func(ids ...string) []string { sort.Strings(ids); return ids }

	assert.Equal(t, sorted(clientRun, keptRun), listIDs(client, ""), "the client's own runs of the shared workflow only")
	last, _ := listed(t, f.do(t, http.MethodGet, "/workflows", client, nil))[mrMSP+"/slow"]["last_execution"].(map[string]interface{})
	require.NotNil(t, last)
	assert.Contains(t, []interface{}{clientRun, keptRun}, last["id"], "the list summary shows a run the client started through the share")
	assert.NotEqual(t, mspRunInClient, last["id"], "never the MSP operator's run")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, "/workflows/slow/executions/"+clientRun, client, nil).Code)
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, "/workflows/slow/executions/"+mspRunInClient, client, nil).Code,
		"a run the MSP's operator started in the client tenant stays out of the client's sight")
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodPost, "/workflows/slow/executions/"+mspRunInClient+"/cancel", client, nil).Code)
	for _, id := range []string{mspOwnRun, otherRun} {
		assert.Equal(t, http.StatusNotFound, f.do(t, http.MethodGet, "/workflows/slow/executions/"+id, client, nil).Code, "another tenant's run")
	}
	assert.Equal(t, []string{otherRun}, listIDs(other, ""))
	assert.Equal(t, sorted(clientRun, keptRun, mspRunInClient), listIDs(msp, "?tenant="+mrClient1), "the MSP sees every run of its workflow in its client")
	rec := f.do(t, http.MethodPost, "/workflows/slow/executions/"+clientRun+"/cancel", client, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, workflow.StatusCancelled, f.waitTerminal(t, f.engine, mrClient1, clientRun).Status)

	// The engine creates a run as pending and marks it running from the goroutine it
	// starts; wait until keptRun has started so the check after the unshare tests that
	// a started run continues, not how fast the engine starts it.
	require.Eventually(t, func() bool {
		ex, err := f.engine.GetExecution(context.Background(), mrClient1, keptRun)
		return err == nil && ex.GetStatus() == workflow.StatusRunning
	}, 10*time.Second, 10*time.Millisecond, "keptRun reaches running before the unshare")

	// Unshare.
	rec = f.do(t, http.MethodDelete, "/workflows/slow/share", shareAdmin("sharer-msp-a", mrMSP), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, map[string]interface{}{"unshared": "slow", "version": "1.0.0"}, decodeMap(t, rec))
	assert.Equal(t, http.StatusNotFound, f.do(t, http.MethodDelete, "/workflows/slow/share", shareAdmin("sharer-msp-a", mrMSP), nil).Code)

	rec = f.do(t, http.MethodPost, "/workflows/slow/execute", client, []byte("{}"))
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, `{"error":"workflow \"slow\" not found"}`+"\n", rec.Body.String(), "refused like an unknown workflow")
	ex, err := f.engine.GetExecution(context.Background(), mrClient1, keptRun)
	require.NoError(t, err)
	assert.Equal(t, workflow.StatusRunning, ex.GetStatus(), "a started run continues")
	assert.Equal(t, sorted(clientRun, keptRun), listIDs(client, ""), "the client's shared runs stay readable while no holder has the name")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, "/workflows/slow/executions/"+keptRun, client, nil).Code)
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, "/workflows/slow/executions/"+mspRunInClient, client, nil).Code)

	// The client now holds the name itself: without origin its own runs; with the former
	// owner as origin the runs it started through the share.
	f.store(t, mrClient1, "slow", "1.0.0", delayStep("client-wait", time.Millisecond))
	assert.Equal(t, []string{}, listIDs(client, ""))
	assert.Equal(t, sorted(clientRun, keptRun), listIDs(client, "?origin="+mrMSP))
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, "/workflows/slow/executions/"+keptRun+"?origin="+mrMSP, client, nil).Code)
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, "/workflows/slow/executions/"+keptRun, client, nil).Code)
	rec = f.do(t, http.MethodPost, "/workflows/slow/executions/"+keptRun+"/cancel?origin="+mrMSP, client, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func (f *shareFixture) shareAudit(t *testing.T, tenantID string) []*business.AuditEntry {
	t.Helper()
	require.NoError(t, f.srv.auditManager.Flush(context.Background()))
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, e := range entries {
		if e.Action == workflowShareAuditAction || e.Action == workflowUnshareAuditAction {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// workflow.share and workflow.unshare are recorded under the owner tenant with the actor,
// workflow and version. A share or unshare that cannot be recorded changes nothing.
func TestWorkflowShare_Audit(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0")
	require.Equal(t, http.StatusOK, f.do(t, http.MethodDelete, "/workflows/patch/share", shareAdmin("unsharer", mrMSP), nil).Code)

	entries := f.shareAudit(t, mrMSP)
	require.Len(t, entries, 2)
	share, unshare := entries[0], entries[1]
	assert.Equal(t, workflowShareAuditAction, share.Action)
	assert.Equal(t, "sharer-msp-a", share.UserID)
	assert.Equal(t, "patch", share.Details["workflow_name"])
	assert.Equal(t, "1.0.0", share.Details["version"])
	assert.Equal(t, workflowUnshareAuditAction, unshare.Action)
	assert.Equal(t, "unsharer", unshare.UserID)
	assert.Equal(t, "1.0.0", unshare.Details["version"])
	assert.Empty(t, f.shareAudit(t, mrClient1))

	// A refused share records a denied workflow.share.
	rec := f.share(t, mrMSP, "patch", "9.9.9")
	require.Equal(t, http.StatusNotFound, rec.Code)
	var denied []*business.AuditEntry
	for _, e := range f.shareAudit(t, mrMSP) {
		if e.Result == business.AuditResultDenied {
			denied = append(denied, e)
		}
	}
	require.Len(t, denied, 1)
	assert.Equal(t, "9.9.9", denied[0].Details["version"])
	assert.Equal(t, "share_refused", denied[0].Details["reason"])

	f.handler.SetAuditManager(nil)
	t.Cleanup(func() { f.handler.SetAuditManager(f.srv.auditManager) })
	rec = f.share(t, mrMSP, "patch", "1.0.0")
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_ERROR", decodeMap(t, rec)["code"])
	assert.NotContains(t, f.tenantBytes(t, mrMSP, "patch"), "share", "an unaudited share is not stored")

	f.handler.SetAuditManager(f.srv.auditManager)
	require.Equal(t, http.StatusOK, f.share(t, mrMSP, "patch", "1.0.0").Code)
	f.handler.SetAuditManager(nil)
	rec = f.do(t, http.MethodDelete, "/workflows/patch/share", shareAdmin("unsharer", mrMSP), nil)
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, f.tenantBytes(t, mrMSP, "patch"), "share", "an unaudited unshare removes nothing")
}

// Sharing needs workflow:share with a tap; an API key holding it is refused; workflow:write
// alone cannot share; unsharing needs no tap; an automation-grant credential reaches
// neither route.
func TestWorkflowShare_Permissions(t *testing.T) {
	f := newShareFixture(t)
	f.store(t, mrMSP, "patch", "1.0.0")
	f.publish(t, mrMSP, "patch", "1.0.0")
	person := func(perms ...string) *Principal {
		return &Principal{ID: "msp-person", Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong, TenantID: mrMSP, Permissions: perms}
	}
	apiKey := &Principal{ID: "msp-key", Channel: AuthChannelAPIKey, Assurance: session.AssuranceMachine, TenantID: mrMSP, Permissions: []string{"workflow:share", "workflow:write"}}

	put := "/api/v1/workflows/patch/share"
	assertPresenceChallenge(t, f.gatedDo(t, http.MethodPut, put, person("workflow:share"), shareBody("1.0.0"), ""), "workflow:share")
	assert.Equal(t, http.StatusForbidden, f.gatedDo(t, http.MethodPut, put, person("workflow:write"), shareBody("1.0.0"), "workflow:write").Code,
		"workflow:write alone cannot share")
	assert.Equal(t, http.StatusForbidden, f.gatedDo(t, http.MethodPut, put, apiKey, shareBody("1.0.0"), "").Code, "an API key cannot share")
	assert.NotContains(t, f.tenantBytes(t, mrMSP, "patch"), "share")
	rec := f.gatedDo(t, http.MethodPut, put, person("workflow:share"), shareBody("1.0.0"), "workflow:share")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	assert.Equal(t, http.StatusForbidden, f.gatedDo(t, http.MethodDelete, put, apiKey, nil, "").Code, "an API key cannot unshare")
	assert.Equal(t, http.StatusForbidden, f.gatedDo(t, http.MethodDelete, put, person("workflow:write"), nil, "").Code)
	rec = f.gatedDo(t, http.MethodDelete, put, person("workflow:share"), nil, "")
	require.Equal(t, http.StatusOK, rec.Code, "unsharing takes no tap: %s", rec.Body.String())

	// An automation-grant credential is refused on both routes by the route guard.
	rf := newRunFixture(t)
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	rf.srv.SetWorkflowHandler(NewWorkflowHandler(engine, f.cs, nil, logging.NewNoopLogger()))
	for i, method := range []string{http.MethodPut, http.MethodDelete} {
		rec := rf.doFrom(i, method, put, rf.cred)
		assert.Equal(t, http.StatusForbidden, rec.Code, method)
		assert.Equal(t, "AUTOMATION_ROUTE_DENIED", codeOf(t, rec), method)
	}
	assert.NotContains(t, f.tenantBytes(t, mrMSP, "patch"), "share")
}

// The ancestors that hold names for a caller through shares are its tenant path above it,
// nearest first, up to the root tenant; an unknown tenant has none.
func TestWorkflowShare_AncestorsNearestFirst(t *testing.T) {
	f := newManualRunFixture(t)
	got, err := f.srv.workflowAncestors(context.Background(), mrSite)
	require.NoError(t, err)
	assert.Equal(t, []string{mrClient1, mrMSP}, got, "the root tenant is not a sharing ancestor")
	got, err = f.srv.workflowAncestors(context.Background(), testRootTenantID)
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = f.srv.workflowAncestors(context.Background(), "no-such-tenant")
	require.NoError(t, err)
	assert.Empty(t, got)
}

// A version that calls another workflow (a workflow step, an error_workflow step, a
// composite component, a workflow-level error workflow) whose Publication does not bind
// it (published before publications bound the workflows they call) cannot be shared, and
// a share record of one cannot be run: a run calls each workflow at the version its
// publication binds, and this one binds none.
func TestWorkflowShare_VersionCallingOtherWorkflowsIsRefused(t *testing.T) {
	cases := map[string]workflow.Workflow{
		"workflow step": {Steps: []workflow.Step{{Name: "call", Type: workflow.StepTypeWorkflow,
			WorkflowCall: &workflow.WorkflowCallConfig{WorkflowName: "child"}}}},
		"error_workflow step": {Steps: []workflow.Step{{Name: "on-error", Type: workflow.StepTypeErrorWorkflow,
			ErrorWorkflow: &workflow.ErrorWorkflowConfig{WorkflowName: "child"}}}},
		"composite component": {Steps: []workflow.Step{{Name: "compose", Type: workflow.StepTypeComposite,
			Composite: &workflow.CompositeConfig{Components: []workflow.WorkflowComponent{{Name: "c1", WorkflowName: "child"}}}}}},
		"workflow-level error workflow": {Steps: []workflow.Step{delayStep("only", time.Millisecond)},
			ErrorWorkflows: []workflow.ErrorWorkflowConfig{{WorkflowName: "child"}}},
		"nested in a parallel step": {Steps: []workflow.Step{{Name: "par", Type: workflow.StepTypeParallel, Steps: []workflow.Step{
			{Name: "call", Type: workflow.StepTypeWorkflow, WorkflowCall: &workflow.WorkflowCallConfig{WorkflowName: "child"}}}}}},
	}
	for name, def := range cases {
		t.Run(name, func(t *testing.T) {
			f := newShareFixture(t)
			f.store(t, mrMSP, "child", "1.0.0")
			f.publish(t, mrMSP, "child", "1.0.0")
			sv := workflow.SemanticVersion{Major: 1}
			require.NoError(t, workflow.NewWorkflowStore(f.cs, mrMSP).StoreWorkflow(context.Background(), &workflow.VersionedWorkflow{
				Workflow: workflow.Workflow{Name: "outer", Version: "1.0.0", Steps: def.Steps, ErrorWorkflows: def.ErrorWorkflows}, SemanticVersion: sv,
			}))
			f.legacyPublish(t, mrMSP, "outer", "1.0.0")

			rec := f.share(t, mrMSP, "outer", "1.0.0")
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeWorkflowNotShareable, decodeMap(t, rec)["code"])
			assert.NotContains(t, f.tenantBytes(t, mrMSP, "outer"), "share")

			// A record written anyway (an older controller, a restored backup) is not runnable.
			vw, err := workflow.NewWorkflowStore(f.cs, mrMSP).GetWorkflow(context.Background(), "outer", sv)
			require.NoError(t, err)
			require.NoError(t, workflow.NewWorkflowShareStore(f.cs, nil).Put(context.Background(), &workflow.WorkflowShare{
				OwnerTenant: mrMSP, Name: "outer", Version: "1.0.0", ContentHash: vw.Publication.ContentHash,
				SharedBy: "someone", SharedAt: time.Now().UTC(),
			}))
			client := shareClient("client-user", mrClient1)
			rec = f.do(t, http.MethodPost, "/workflows/outer/execute", client, []byte("{}"))
			require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeWorkflowNotShareable, decodeMap(t, rec)["code"])
			all, err := f.engine.ListExecutions(context.Background(), mrClient1)
			require.NoError(t, err)
			assert.Empty(t, all, "nothing started")
			denied := f.runAudit(t, mrClient1)
			require.Len(t, denied, 1)
			assert.Equal(t, business.AuditResultDenied, denied[0].Result)
			assert.Equal(t, errCodeWorkflowNotShareable, denied[0].Details["reason"])
			assert.Equal(t, sharedRunCallsWorkflowsDetail, denied[0].Details["detail"])
		})
	}
}

// An overwrite of the pinned version that is not exactly what was shared (saved again
// without a Publication) is not shown or run as the shared version.
func TestWorkflowShare_OverwrittenPinnedVersionIsNotShared(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0", versionStep("1.0.0"))
	rec := f.do(t, http.MethodPut, "/workflows/patch", shareAdmin("msp-writer", mrMSP), mustMarshal(CreateWorkflowRequest{
		Version: "1.0.0", Steps: []workflow.Step{delayStep("overwrite-UNPUBLISHED", time.Millisecond)},
	}))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	client := shareClient("client-user", mrClient1)
	assert.Empty(t, listed(t, f.do(t, http.MethodGet, "/workflows", client, nil)))
	assert.Equal(t, http.StatusNotFound, f.do(t, http.MethodGet, "/workflows/patch", client, nil).Code)
	assert.Equal(t, http.StatusNotFound, f.do(t, http.MethodPost, "/workflows/patch/execute", client, []byte("{}")).Code)
	all, err := f.engine.ListExecutions(context.Background(), mrClient1)
	require.NoError(t, err)
	assert.Empty(t, all)
}

// A descendant's list and get of a shared version carry no owner-side records: no
// publication, signature or changelog, and nowhere the publisher's account ID. The
// owner's own view keeps the publication.
func TestWorkflowShare_DescendantViewCarriesNoOwnerRecords(t *testing.T) {
	f := newShareFixture(t)
	f.publishAndShare(t, mrMSP, "patch", "1.0.0")
	publisherID := f.publisher(t, mrMSP).accountID
	// The owner labels the shared version; tags are not part of the content hash, so the
	// version is still exactly what was shared.
	ws := workflow.NewWorkflowStore(f.cs, mrMSP)
	stored, err := ws.GetLatestWorkflow(context.Background(), "patch")
	require.NoError(t, err)
	stored.VersionTags = []string{"owner-internal-tag"}
	require.NoError(t, ws.StoreWorkflow(context.Background(), stored))
	client := shareClient("client-user", mrClient1)
	for _, rec := range []*httptest.ResponseRecorder{
		f.do(t, http.MethodGet, "/workflows", client, nil),
		f.do(t, http.MethodGet, "/workflows/patch", client, nil),
	} {
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		body := rec.Body.String()
		assert.Contains(t, body, `"read_only":true`)
		for _, key := range []string{`"publication"`, `"signature"`, `"changelog"`, `"signer_account_id"`, `"credential_id"`, "owner-internal-tag"} {
			assert.NotContains(t, body, key)
		}
		assert.NotContains(t, body, publisherID, "the publisher's account ID never reaches a descendant")
	}
	rec := f.do(t, http.MethodGet, "/workflows/patch", shareAdmin("msp-operator", mrMSP), nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"publication"`, "the owner's own view is unchanged")
	assert.Contains(t, rec.Body.String(), "owner-internal-tag", "the owner still sees its tags")
}

// When the tenant tree cannot be read it is not known what the caller's ancestors
// share. Get and execute then answer 503, never "not found" for a workflow that exists,
// and nothing starts.
func TestWorkflowShare_UnreadableTenantTreeAnswersUnavailable(t *testing.T) {
	f := newShareFixture(t)
	f.store(t, mrClient1, "own-wf", "1.0.0")
	client := mrOperator("client-operator", mrClient1)
	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, "/workflows/own-wf", client, nil).Code)

	f.withFailingTenantStore(t, &failingTenantStore{failPath: true})
	rec := f.do(t, http.MethodGet, "/workflows/own-wf", client, nil)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	rec = f.do(t, http.MethodPost, "/workflows/own-wf/execute", client, []byte("{}"))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	all, err := f.engine.ListExecutions(context.Background(), mrClient1)
	require.NoError(t, err)
	assert.Empty(t, all, "nothing started")
}
