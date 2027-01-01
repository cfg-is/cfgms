// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// A person who holds workflow:execute and not script:admin picks a library script to run
// now (Epic #6900): GET /scripts and GET /scripts/{id} answer them the run-pick view and
// nothing of what script:admin reads. These tests drive the real gate of the two routes over
// the run-now fixture's real library.

const (
	rwListRoute = "/api/v1/scripts"
	rwItemRoute = "/api/v1/scripts/{id}"
)

// getLibrary serves GET /scripts through the real gate as p, without a tap.
func (f *runWorkflowFixture) getLibrary(t *testing.T, p *Principal) *httptest.ResponseRecorder {
	t.Helper()
	return f.serve(t, p, http.MethodGet, rwListRoute, rwListRoute, "", "",
		f.srv.requireScriptLibraryRead(), f.srv.handleListScripts)
}

// getLibraryItem serves GET /scripts/{id} through the real gate as p, without a tap.
func (f *runWorkflowFixture) getLibraryItem(t *testing.T, p *Principal, id string) *httptest.ResponseRecorder {
	t.Helper()
	return f.serve(t, p, http.MethodGet, rwItemRoute, "/api/v1/scripts/"+id, "", "",
		f.srv.requireScriptLibraryRead(), f.srv.handleGetScriptLibraryItem)
}

// rwFields decodes the data of a success answer into a list of JSON objects.
func rwFields(t *testing.T, rec *httptest.ResponseRecorder) []map[string]interface{} {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	var list []map[string]interface{}
	if err := json.Unmarshal(env.Data, &list); err == nil {
		return list
	}
	var one map[string]interface{}
	require.NoError(t, json.Unmarshal(env.Data, &one))
	return []map[string]interface{}{one}
}

// rwAPIKeyTech is an API key of publishTenant that holds workflow:execute only.
func rwAPIKeyTech() *Principal {
	return &Principal{ID: "rw-key-tech", Name: "rw-key-tech", Channel: AuthChannelAPIKey, Assurance: session.AssuranceMachine,
		TenantID: publishTenant, Permissions: []string{"workflow:execute"}}
}

func TestScriptRunPick_TechSeesOnlyWhatARunNeeds(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	for _, p := range []*Principal{f.tech, rwAPIKeyTech()} {
		for name, items := range map[string][]map[string]interface{}{
			"list": rwFields(t, f.getLibrary(t, p)),
			"item": rwFields(t, f.getLibraryItem(t, p, rwScriptID)),
		} {
			require.Len(t, items, 1, name)
			it := items[0]
			assert.Equal(t, true, it["run_pick"], name)
			assert.Equal(t, rwScriptID, it["id"], name)
			assert.Equal(t, "Patch probe", it["name"], name)
			assert.Contains(t, it, "description", name)
			assert.Equal(t, "bash", it["shell"], name)
			version, ok := it["version"].(map[string]interface{})
			require.True(t, ok, name)
			assert.EqualValues(t, 1, version["major"], name)

			params, ok := it["parameters"].([]interface{})
			require.True(t, ok, name)
			require.Len(t, params, 2, name)
			zone := params[1].(map[string]interface{})
			assert.Equal(t, "zone", zone["name"], name)
			assert.Equal(t, "string", zone["type"], name)
			assert.Equal(t, true, zone["required"], name)

			// Nothing else: the fields a script:admin read carries are withheld.
			for _, withheld := range []string{"content", "hash", "signature", "metadata", "author", "tags", "category",
				"platform", "created_at", "updated_at", "idempotent", "timeout", "permissions", "privilege",
				"param_platform_bindings", "approval_hash", "publisher"} {
				assert.NotContains(t, it, withheld, "%s: %s is withheld", name, withheld)
			}
			for _, raw := range params {
				assert.NotContains(t, raw.(map[string]interface{}), "dna_path", "%s: the DNA binding is withheld", name)
				assert.NotContains(t, raw.(map[string]interface{}), "default", name)
			}
		}
	}
}

func TestScriptRunPick_ParameterFieldsAreKept(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	in := rwPublishInputOf("pick-enum", "1.0.0", "#!/bin/bash\necho x\n")
	in.Metadata.Parameters = []script.ScriptParameter{{Name: "level", Type: "string", Description: "How loud",
		AllowedValues: []string{"quiet", "loud"}, Default: "quiet", DNAPath: "os.level"}}
	_, err := f.f.library.Publish(context.Background(), publishTenant, in,
		script.PublishOptions{BeforeStore: func(*script.VersionedScript) error { return nil }})
	require.NoError(t, err)
	items := rwFields(t, f.getLibraryItem(t, f.tech, "pick-enum"))
	require.Len(t, items, 1)
	params := items[0]["parameters"].([]interface{})
	require.Len(t, params, 1)
	p := params[0].(map[string]interface{})
	assert.Equal(t, "level", p["name"])
	assert.Equal(t, "string", p["type"])
	assert.Equal(t, "How loud", p["description"])
	assert.Equal(t, false, p["required"])
	assert.Equal(t, []interface{}{"quiet", "loud"}, p["allowed_values"])
	assert.NotContains(t, p, "default")
	assert.NotContains(t, p, "dna_path")
}

func TestScriptRunPick_AdminAnswerIsUnchanged(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	for _, p := range []*Principal{f.person, wfEditor("rw-admin-only", publishTenant, "script:admin")} {
		list := rwFields(t, f.getLibrary(t, p))
		require.Len(t, list, 1)
		assert.NotContains(t, list[0], "run_pick", "the administrator's list is the library metadata")
		assert.Contains(t, list[0], "author")
		assert.Contains(t, list[0], "platform")
		assert.Contains(t, list[0], "created_at")

		item := rwFields(t, f.getLibraryItem(t, p, rwScriptID))[0]
		assert.NotContains(t, item, "run_pick")
		assert.Contains(t, item, "content", "the administrator still reads the script body")
		assert.Contains(t, item, "hash")
		assert.Contains(t, item, "metadata")
	}
}

func TestScriptRunPick_NeitherPermissionIsRefused(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	none := &Principal{ID: "rw-none", Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong, TenantID: publishTenant,
		Permissions: []string{"workflow:read", "workflow:list", "script:publish", "steward:read"}}
	assert.Equal(t, http.StatusForbidden, f.getLibrary(t, none).Code)
	assert.Equal(t, http.StatusForbidden, f.getLibraryItem(t, none, rwScriptID).Code)
}

func TestScriptRunPick_OtherTenantsLibraryIsNotVisible(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	f.receiveScript(t, rwChildTenant, "child-only", "1.0.0", "#!/bin/bash\necho child\n")
	f.receiveScript(t, publishTenant, "parent-only", "1.0.0", "#!/bin/bash\necho parent\n")

	parentIDs := map[string]bool{}
	for _, it := range rwFields(t, f.getLibrary(t, f.tech)) {
		parentIDs[it["id"].(string)] = true
	}
	assert.True(t, parentIDs["parent-only"])
	assert.False(t, parentIDs["child-only"], "a child tenant's library is not the caller's")
	assert.Equal(t, http.StatusNotFound, f.getLibraryItem(t, f.tech, "child-only").Code)

	child := f.rwChildTech(t)
	childIDs := map[string]bool{}
	for _, it := range rwFields(t, f.getLibrary(t, child)) {
		childIDs[it["id"].(string)] = true
	}
	assert.True(t, childIDs["child-only"])
	assert.False(t, childIDs[rwScriptID], "the parent's library is not the child tech's")
	assert.False(t, childIDs["parent-only"])
	assert.Equal(t, http.StatusNotFound, f.getLibraryItem(t, child, rwScriptID).Code)

	// A caller the request binds to no tenant reads no library: the tenant filter inside
	// listScriptsForCaller and getScriptForCaller refuses it, for the pick view as for
	// script:admin.
	noTenant := &Principal{ID: "rw-no-tenant", Channel: AuthChannelWebCookie, Assurance: session.AssuranceStrong,
		Permissions: []string{"workflow:execute"}}
	for path, template := range map[string]string{rwListRoute: rwListRoute, "/api/v1/scripts/" + rwScriptID: rwItemRoute} {
		rec := f.serveWithoutTenant(t, noTenant, template, path)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", path, rec.Body.String())
		assert.Equal(t, "TENANT_REQUIRED", rwErrorCode(t, rec), path)
	}
}

// serveWithoutTenant serves GET path through the real library gate as p with no tenant
// bound to the request (ctxkeys.TenantID empty), as no authenticated caller of a tenant is.
func (f *runWorkflowFixture) serveWithoutTenant(t *testing.T, p *Principal, template, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	ctx := context.WithValue(req.Context(), principalContextKey, p)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(""))
	handler := f.srv.handleListScripts
	if template == rwItemRoute {
		handler = f.srv.handleGetScriptLibraryItem
	}
	router := mux.NewRouter()
	router.Handle(template, f.srv.requireScriptLibraryRead()(http.HandlerFunc(handler))).Methods(http.MethodGet)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

// rwErrorCode is the code of an error answer.
func rwErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	require.NotNil(t, body.Error, rec.Body.String())
	return body.Error.Code
}

// A tech who holds only workflow:execute reads the library pick view and the run state,
// then runs the published version now: one POST, with the tap the execute needs.
func TestScriptRunPick_TechPicksAndRunsAPublishedVersionNow(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	require.Equal(t, []string{"workflow:execute"}, f.tech.Permissions, "the tech holds workflow:execute and nothing else")

	picked := rwFields(t, f.getLibrary(t, f.tech))
	require.Len(t, picked, 1)
	require.Equal(t, true, picked[0]["run_pick"])
	version := picked[0]["version"].(map[string]interface{})
	require.EqualValues(t, 1, version["major"])

	// The run state the tech reads is the one the administrator (f.person, script:admin and
	// workflow:read) reads: the same state, workflow id, version and content hash.
	adminView := f.state(t, "1.0.0")
	techView := rwStateView(t, f.getState(t, f.tech, "1.0.0"))
	require.Equal(t, runWorkflowPublished, techView.State)
	assert.Equal(t, adminView, techView)

	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("id:rw-dev-a")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	runID, _ := exec.GetVariables()["run_id"].(string)
	assert.NotEmpty(t, runID)
	assert.Len(t, f.queue.PeekForDevice("rw-dev-a"), 1)
}

// An unpublished version is read as unpublished by a tech and is refused when run.
func TestScriptRunPick_UnpublishedVersionIsNotRunnable(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	f.receive(t, publishTenant, "2.0.0", "#!/bin/bash\necho received\n")
	assert.Equal(t, runWorkflowUnpublished, rwStateView(t, f.getState(t, f.tech, "2.0.0")).State)
	assert.Equal(t, http.StatusConflict, f.execute(t, f.tech, "2.0.0", rwInputs("id:rw-dev-a")).Code)
}

// A stored version whose metadata is missing has nothing a run-pick view can be shaped
// from: the pick view answers 404, never an empty entry.
func TestScriptRunPick_ScriptWithoutMetadataIsNotFound(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	f.receiveScript(t, publishTenant, "no-meta", "1.0.0", "#!/bin/bash\necho x\n")
	ctx := context.Background()
	key := &cfgconfig.ConfigKey{TenantID: publishTenant, Namespace: "scripts", Name: "no-meta", Scope: "latest"}
	e, err := f.cs.GetConfig(ctx, key)
	require.NoError(t, err)
	var stored map[string]interface{}
	require.NoError(t, yaml.Unmarshal(e.Data, &stored))
	require.Contains(t, stored, "metadata")
	delete(stored, "metadata")
	e.Data, err = yaml.Marshal(stored)
	require.NoError(t, err)
	require.NoError(t, f.cs.StoreConfig(ctx, e))
	vs, err := f.f.library.GetForTenant(publishTenant, "no-meta", "")
	require.NoError(t, err, "the stored version still reads: only its metadata is gone")
	require.Nil(t, vs.Metadata)

	rec := f.getLibraryItem(t, f.tech, "no-meta")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "NOT_FOUND", rwErrorCode(t, rec))
}

// The run-pick rule holds on the routes as registerScriptRoutes registers them, not only on
// a gate built in the test: a caller holding workflow:execute and nothing else gets the pick
// view on both library reads and the run state, and 403 on every route that stays
// script:admin or script:publish. It runs twice: through the server's own router with a
// real API key (authentication, assurance and tenant middleware included), and as a person
// on a router that registerScriptRoutes builds.
func TestScriptRunPick_RegisteredRoutesAdmitExecuteOnlyToThePickAndNothingElse(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	key, err := f.srv.generateEphemeralKey("rw-execute-only", []string{"workflow:execute"}, time.Hour, publishTenant)
	require.NoError(t, err)

	personRouter := mux.NewRouter()
	registerScriptRoutes(f.srv, personRouter.PathPrefix("/api/v1").Subrouter())

	addr := 0
	callers := map[string]func(method, path, body string) *httptest.ResponseRecorder{
		"api key via the server router": func(method, path, body string) *httptest.ResponseRecorder {
			addr++
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.RemoteAddr = fmt.Sprintf("10.77.0.%d:5000", addr)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-API-Key", key.Key)
			rec := httptest.NewRecorder()
			f.srv.router.ServeHTTP(rec, req)
			return rec
		},
		"person via registerScriptRoutes": func(method, path, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			personRouter.ServeHTTP(rec, withPrincipal(req, f.tech))
			return rec
		},
	}
	item := "/api/v1/scripts/" + rwScriptID
	for name, call := range callers {
		t.Run(name, func(t *testing.T) {
			list := rwFields(t, call(http.MethodGet, "/api/v1/scripts", ""))
			require.Len(t, list, 1)
			assert.Equal(t, true, list[0]["run_pick"])
			assert.NotContains(t, list[0], "content")

			one := rwFields(t, call(http.MethodGet, item, ""))[0]
			assert.Equal(t, true, one["run_pick"])
			assert.Equal(t, rwScriptID, one["id"])
			assert.NotContains(t, one, "content")
			assert.NotContains(t, one, "hash")

			state := rwStateView(t, call(http.MethodGet, rwVersionPath("1.0.0"), ""))
			assert.Equal(t, runWorkflowPublished, state.State)

			for _, refused := range []struct{ method, path string }{
				{http.MethodPut, item + "/privilege"},
				{http.MethodGet, item + "/versions/1.0.0/permissions"},
				{http.MethodPut, item + "/versions/1.0.0/permissions"},
				{http.MethodPost, "/api/v1/scripts"},
				{http.MethodPost, item + "/versions"},
			} {
				rec := call(refused.method, refused.path, `{}`)
				assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s: %s", refused.method, refused.path, rec.Body.String())
			}
		})
	}
}
