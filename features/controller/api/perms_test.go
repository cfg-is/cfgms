// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	permsMSP    = "perms-msp"
	permsClient = "perms-client"
	permsRoute  = "/api/v1/scripts/{id}/versions/{version}/permissions"
	permRead    = "steward:read-scripts"
	permDNA     = "steward:read-dna"
)

// setScriptPerms stores a person-set list on vs through the same compare-and-set
// the PUT route uses after its checks. Tests elsewhere use it to give a version a list.
func setScriptPerms(t *testing.T, cs cfgconfig.ConfigStore, owner string, vs *script.VersionedScript, items ...string) {
	t.Helper()
	st, err := scriptVersionPerms(context.Background(), cs, owner, vs)
	require.NoError(t, err)
	_, err = casContentPerms(context.Background(), cs, owner, ContentPermissionList{
		Kind: contentPermsKindScript, ContentID: vs.Metadata.ID, Version: vs.Metadata.Version.String(),
		ApprovalHash: st.approvalHash, Items: normalizePerms(items), SetBy: "test-admin", SetAt: time.Now().UTC(),
	}, st.revision, func([]string) error { return nil })
	require.NoError(t, err)
}

type permsFixture struct {
	srv  *Server
	cs   cfgconfig.ConfigStore
	repo *script.TenantScriptRepository
}

func newPermsFixture(t *testing.T) *permsFixture {
	t.Helper()
	srv := setupTestServer(t)
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	repo, err := script.NewTenantScriptRepository(cs)
	require.NoError(t, err)
	srv.SetScriptRepository(repo)
	srv.SetPrivilegeStore(cs)
	for _, tr := range []*tenant.TenantRequest{{ID: permsMSP, ParentID: testRootTenantID}, {ID: permsClient, ParentID: permsMSP}} {
		_, err := srv.tenantManager.CreateTenant(context.Background(), tr)
		require.NoError(t, err)
	}
	return &permsFixture{srv: srv, cs: cs, repo: repo}
}

func (f *permsFixture) publish(t *testing.T, owner, id, version string) *script.VersionedScript {
	t.Helper()
	v, err := script.ParseVersion(version)
	require.NoError(t, err)
	lib, err := f.repo.ForTenant(owner)
	require.NoError(t, err)
	vs := &script.VersionedScript{
		Metadata: &script.ScriptMetadata{ID: id, Name: id, Version: v, Shell: script.ShellBash, Platform: []string{"linux"}},
		Content:  "echo " + version + "\n",
	}
	if _, getErr := lib.Get(id, ""); getErr != nil {
		require.NoError(t, lib.Create(vs))
	} else {
		require.NoError(t, lib.Update(vs))
	}
	stored, err := lib.Get(id, version)
	require.NoError(t, err)
	return stored
}

// person is a human editor (web session) of tenant holding script:admin and perms.
func person(id, tenantID string, perms ...string) *Principal {
	p := runPrincipal(id, append([]string{"script:admin"}, perms...), tenantID)
	p.Channel = AuthChannelWebCookie
	return p
}

func permsPath(id, version string) string {
	return "/api/v1/scripts/" + id + "/versions/" + version + "/permissions"
}

func (f *permsFixture) get(t *testing.T, p *Principal, id, version string) *httptest.ResponseRecorder {
	t.Helper()
	req := withPrincipal(httptest.NewRequest(http.MethodGet, permsPath(id, version), nil), p)
	return serveOnRoute(f.srv, http.MethodGet, permsRoute, "script", "admin", http.HandlerFunc(f.srv.handleGetScriptVersionPermissions), req)
}

func (f *permsFixture) put(t *testing.T, p *Principal, id, version, body string) *httptest.ResponseRecorder {
	t.Helper()
	return f.serve(f.putRequest(t, p, id, version, body))
}

// putRequest builds a tapped PUT; serve sends it (safe from several goroutines).
func (f *permsFixture) putRequest(t *testing.T, p *Principal, id, version, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, permsPath(id, version), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, p)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, p.ID, req, "script:admin"))
	return req
}

func (f *permsFixture) serve(req *http.Request) *httptest.ResponseRecorder {
	return serveOnRoute(f.srv, http.MethodPut, permsRoute, "script", "admin", http.HandlerFunc(f.srv.handlePutScriptVersionPermissions), req)
}

func permsBody(t *testing.T, approvalHash string, revision int64, items ...string) string {
	t.Helper()
	if items == nil {
		items = []string{}
	}
	b, err := json.Marshal(SetScriptVersionPermissionsRequest{Items: items, ApprovalHash: approvalHash, Revision: revision})
	require.NoError(t, err)
	return string(b)
}

func permsView(t *testing.T, rec *httptest.ResponseRecorder) ScriptVersionPermissions {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data ScriptVersionPermissions `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	return env.Data
}

// stored returns the record held for owner's version, or nil.
func (f *permsFixture) stored(t *testing.T, owner, id, version string) *ContentPermissionList {
	t.Helper()
	entry, err := f.cs.GetConfig(context.Background(), contentPermsKey(contentPermsKindScript, owner, id, version))
	if configMissing(err) {
		return nil
	}
	require.NoError(t, err)
	var rec ContentPermissionList
	require.NoError(t, json.Unmarshal(entry.Data, &rec))
	return &rec
}

// audits counts the permission list audit events of owner by result.
func (f *permsFixture) audits(t *testing.T, owner string) map[business.AuditResult]int {
	t.Helper()
	entries, err := f.srv.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: owner})
	require.NoError(t, err)
	out := map[business.AuditResult]int{}
	for _, e := range entries {
		if e.Action == auditActionContentPermsSet {
			out[e.Result]++
		}
	}
	return out
}

func TestScriptBasicSetHoldsNoAPIPermission(t *testing.T) {
	assert.Empty(t, ScriptBasicSet, "the basic set holds no API permission until a later epic adds the custom DNA property write")
	got := append(contentBasicSet(contentPermsKindScript), "x")
	assert.Equal(t, []string{"x"}, got)
	assert.Empty(t, ScriptBasicSet, "contentBasicSet returns a copy")
}

func TestScriptVersionPermissions_GetReceived(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")

	v := permsView(t, f.get(t, person("admin-m", permsMSP), "s1", "1.0.0"))
	assert.Equal(t, "s1", v.ScriptID)
	assert.Equal(t, "1.0.0", v.Version)
	assert.Equal(t, permsStateReceived, v.State)
	assert.Equal(t, []string{}, v.Items)
	assert.Equal(t, []string{}, v.BasicSet)
	assert.Equal(t, []string{}, v.Effective)
	assert.Empty(t, v.SetBy)
	assert.Empty(t, v.SetAt)
	assert.Zero(t, v.Revision)
	assert.Equal(t, script.ScriptApprovalHash(permsMSP, vs), v.ApprovalHash)

	rec := f.get(t, person("admin-m", permsMSP), "s1", "9.9.9")
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, "NOT_FOUND", codeOf(t, rec))
}

func TestScriptVersionPermissions_PutAndGetEdited(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	editor := person("admin-m", permsMSP, permRead, permDNA)
	hash := script.ScriptApprovalHash(permsMSP, vs)

	v := permsView(t, f.put(t, editor, "s1", "1.0.0", permsBody(t, hash, 0, permRead, permDNA, permRead)))
	assert.Equal(t, permsStateEdited, v.State)
	assert.Equal(t, []string{permDNA, permRead}, v.Items, "sorted and de-duplicated")
	assert.Equal(t, []string{permDNA, permRead}, v.Effective)
	assert.Equal(t, "admin-m", v.SetBy)
	assert.NotEmpty(t, v.SetAt)
	assert.Equal(t, int64(1), v.Revision)
	assert.Equal(t, hash, v.ApprovalHash)

	got := permsView(t, f.get(t, person("other-m", permsMSP), "s1", "1.0.0"))
	assert.Equal(t, v, got)

	rec := f.stored(t, permsMSP, "s1", "1.0.0")
	require.NotNil(t, rec)
	assert.Equal(t, contentPermsKindScript, rec.Kind)
	assert.Equal(t, hash, rec.ApprovalHash)
	assert.Equal(t, "admin-m", rec.SetBy)

	assert.Equal(t, map[business.AuditResult]int{business.AuditResultSuccess: 1}, f.audits(t, permsMSP))

	// --none: an empty list is a person-set list too.
	v = permsView(t, f.put(t, editor, "s1", "1.0.0", permsBody(t, hash, 1)))
	assert.Equal(t, permsStateEdited, v.State)
	assert.Equal(t, []string{}, v.Items)
	assert.Equal(t, int64(2), v.Revision)
}

func TestScriptVersionPermissions_PutRefusals(t *testing.T) {
	t.Parallel()
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	hash := script.ScriptApprovalHash(permsMSP, vs)
	editor := person("admin-m", permsMSP, permRead)

	for name, c := range map[string]struct {
		body   string
		status int
		code   string
	}{
		"unknown permission id": {permsBody(t, hash, 0, "no-such:perm"), http.StatusUnprocessableEntity, "PERMISSIONS_NOT_SETTABLE"},
		"empty permission id":   {permsBody(t, hash, 0, ""), http.StatusUnprocessableEntity, "PERMISSIONS_NOT_SETTABLE"},
		"stale approval hash":   {permsBody(t, strings.Repeat("0", 64), 0, permRead), http.StatusConflict, "VERSION_CHANGED"},
		"stale revision":        {permsBody(t, hash, 3, permRead), http.StatusConflict, "PERMISSIONS_CHANGED"},
		"item not held":         {permsBody(t, hash, 0, permRead, permDNA), http.StatusForbidden, "INSUFFICIENT_PERMISSIONS"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.put(t, editor, "s1", "1.0.0", c.body)
			require.Equal(t, c.status, rec.Code, rec.Body.String())
			assert.Equal(t, c.code, codeOf(t, rec))
			assert.Nil(t, f.stored(t, permsMSP, "s1", "1.0.0"), "nothing is stored")
		})
	}
	assert.Equal(t, map[business.AuditResult]int{business.AuditResultDenied: 5}, f.audits(t, permsMSP),
		"every refused edit is audited")

	rec := f.put(t, editor, "s1", "1.0.0", permsBody(t, hash, 0, permRead, permDNA))
	assert.Contains(t, rec.Body.String(), permDNA, "the refusal names the item not held")
	assert.NotContains(t, rec.Body.String(), `"`+permRead+`"`)

	for name, body := range map[string]string{
		"unknown field":    `{"items":[],"approval_hash":"` + hash + `","revision":0,"required_api_scope":["x"]}`,
		"missing hash":     `{"items":[],"revision":0}`,
		"negative":         `{"items":[],"approval_hash":"` + hash + `","revision":-1}`,
		"trailing data":    `{"items":[],"approval_hash":"` + hash + `","revision":0} {}`,
		"not json":         `items`,
		"items not a list": `{"items":"x","approval_hash":"` + hash + `","revision":0}`,
	} {
		rec := f.put(t, editor, "s1", "1.0.0", body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
	}
	assert.Nil(t, f.stored(t, permsMSP, "s1", "1.0.0"))
	assert.Equal(t, map[business.AuditResult]int{business.AuditResultDenied: 12}, f.audits(t, permsMSP),
		"a malformed body and a missing approval hash are audited refusals too")

	rec = f.put(t, editor, "s1", "9.9.9", permsBody(t, hash, 0))
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, 13, f.audits(t, permsMSP)[business.AuditResultDenied], "an unknown version is an audited refusal")
}

// Items already approved on the version may stay whoever edits: an editor who
// lacks them can narrow or keep the list but cannot add back an item it removed.
func TestScriptVersionPermissions_NarrowingByEditorLackingKeptItem(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	hash := script.ScriptApprovalHash(permsMSP, vs)
	full := person("full-m", permsMSP, permRead, permDNA)
	narrow := person("narrow-m", permsMSP)

	require.Equal(t, int64(1), permsView(t, f.put(t, full, "s1", "1.0.0", permsBody(t, hash, 0, permRead, permDNA))).Revision)

	v := permsView(t, f.put(t, narrow, "s1", "1.0.0", permsBody(t, hash, 1, permRead, permDNA)))
	assert.Equal(t, []string{permDNA, permRead}, v.Items, "keeping approved items needs no hold")
	assert.Equal(t, "narrow-m", v.SetBy)

	v = permsView(t, f.put(t, narrow, "s1", "1.0.0", permsBody(t, hash, 2, permRead)))
	assert.Equal(t, []string{permRead}, v.Items, "narrowing needs no hold")

	rec := f.put(t, narrow, "s1", "1.0.0", permsBody(t, hash, 3, permRead, permDNA))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", codeOf(t, rec))
	assert.Equal(t, []string{permRead}, f.stored(t, permsMSP, "s1", "1.0.0").Items, "the refused edit stored nothing")
}

// A list bound to an earlier approval hash approves nothing: the version reads as
// received (its revision still guards the next write) and the editor must hold
// every item again.
func TestScriptVersionPermissions_ListBoundToAnotherHashCountsAsReceived(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	_, err := casContentPerms(context.Background(), f.cs, permsMSP, ContentPermissionList{
		Kind: contentPermsKindScript, ContentID: "s1", Version: "1.0.0", ApprovalHash: "old-hash",
		Items: []string{permDNA}, SetBy: "earlier", SetAt: time.Now().UTC(),
	}, 0, func([]string) error { return nil })
	require.NoError(t, err)

	v := permsView(t, f.get(t, person("admin-m", permsMSP), "s1", "1.0.0"))
	assert.Equal(t, permsStateReceived, v.State)
	assert.Equal(t, []string{}, v.Effective)
	assert.Equal(t, int64(1), v.Revision)
	assert.Empty(t, v.SetBy)

	hash := script.ScriptApprovalHash(permsMSP, vs)
	rec := f.put(t, person("narrow-m", permsMSP), "s1", "1.0.0", permsBody(t, hash, 1, permDNA))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
}

// A version shared down from an ancestor is readable by the child without who set
// its list, and cannot be edited from the child.
func TestScriptVersionPermissions_AncestorOwnedVersion(t *testing.T) {
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "shared", "1.0.0")
	setScriptPerms(t, f.cs, permsMSP, vs, permRead)
	child := person("admin-c", permsClient, permRead)

	v := permsView(t, f.get(t, child, "shared", "1.0.0"))
	assert.Equal(t, permsStateEdited, v.State)
	assert.Equal(t, []string{permRead}, v.Items)
	assert.Empty(t, v.SetBy, "set_by of an ancestor's list is not shown")
	assert.Empty(t, v.SetAt)
	assert.Contains(t, f.get(t, person("admin-m", permsMSP), "shared", "1.0.0").Body.String(), `"set_by":"test-admin"`)

	rec := f.put(t, child, "shared", "1.0.0", permsBody(t, v.ApprovalHash, v.Revision))
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, []string{permRead}, f.stored(t, permsMSP, "shared", "1.0.0").Items)
	assert.Nil(t, f.stored(t, permsClient, "shared", "1.0.0"))

	// The chain runs from the caller up, never down: the root does not see it.
	rec = f.get(t, person("admin-r", testRootTenantID), "shared", "1.0.0")
	assert.Equal(t, http.StatusNotFound, rec.Code, "a parent never reads a child's library")
}

func TestScriptVersionPermissions_AuditFailureFailsClosed(t *testing.T) {
	t.Parallel()
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	useAppendFailingAuditManager(t, f.srv)
	editor := person("admin-m", permsMSP, permRead)
	hash := script.ScriptApprovalHash(permsMSP, vs)

	rec := f.put(t, editor, "s1", "1.0.0", permsBody(t, hash, 0, permRead))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
	assert.Nil(t, f.stored(t, permsMSP, "s1", "1.0.0"), "nothing is stored without its audit event")

	rec = f.put(t, editor, "s1", "1.0.0", permsBody(t, hash, 0, "no-such:perm"))
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec), "a refusal that cannot be audited fails closed too")
}

// Only a person sets a list: an API key or other non-human channel is refused.
func TestScriptVersionPermissions_NonHumanRefused(t *testing.T) {
	t.Parallel()
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	key := person("key-m", permsMSP, permRead)
	key.Channel = AuthChannelAPIKey
	rec := f.put(t, key, "s1", "1.0.0", permsBody(t, script.ScriptApprovalHash(permsMSP, vs), 0))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Nil(t, f.stored(t, permsMSP, "s1", "1.0.0"))
	assert.Equal(t, map[business.AuditResult]int{business.AuditResultDenied: 1}, f.audits(t, permsMSP))

	useAppendFailingAuditManager(t, f.srv)
	rec = f.put(t, key, "s1", "1.0.0", permsBody(t, script.ScriptApprovalHash(permsMSP, vs), 0))
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec), "the refusal fails closed when it cannot be audited")
}

// The PUT route takes a presence tap; the GET does not.
func TestScriptVersionPermissions_PresenceGate(t *testing.T) {
	f := newPermsFixture(t)
	f.publish(t, permsMSP, "s1", "1.0.0")
	p := person("admin-m", permsMSP)
	req := withPrincipal(httptest.NewRequest(http.MethodPut, permsPath("s1", "1.0.0"), strings.NewReader(`{}`)), p)
	rec := serveOnRoute(f.srv, http.MethodPut, permsRoute, "script", "admin", http.HandlerFunc(f.srv.handlePutScriptVersionPermissions), req)
	assertPresenceChallenge(t, rec, "script:admin")
	assert.Equal(t, http.StatusOK, f.get(t, p, "s1", "1.0.0").Code)
}

// Only the person route writes a list record: no other product code names the
// namespace or calls the compare-and-set (library sync, share and import never do;
// git sync names the prefix only to refuse a binding into it).
func TestContentPermissionRecordsHaveOneWriter(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)
	var writers []string
	for _, dir := range []string{"features", "pkg", "cmd", "api"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path) // #nosec G304 -- walks this repository's own source tree
			if err != nil {
				return err
			}
			if strings.Contains(string(src), "content-permissions-") || strings.Contains(string(src), "casContentPerms(") {
				rel, _ := filepath.Rel(root, path)
				writers = append(writers, filepath.ToSlash(rel))
			}
			return nil
		})
		require.NoError(t, err)
	}
	// pkg/gitsync/binding.go only names the prefix to refuse bindings into it.
	assert.Equal(t, []string{"features/controller/api/perms.go", "pkg/gitsync/binding.go"}, writers)
	src, err := os.ReadFile("perms.go")
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(string(src), "casContentPerms("), "one definition and one caller (storePermsEdit) of casContentPerms")
}

// ContentAPIScope is the one function that decides a script run's relay scope
// (Epic #6900): (script list ∩ workflow list) ∪ the basic set for a workflow
// step, the basic set only for an entry that is not a workflow step. A received
// script or workflow version contributes only the basic set.
func TestContentAPIScope_FromThePinnedVersionsLists(t *testing.T) {
	t.Parallel()
	f := newPermsFixture(t)
	ctx := context.Background()
	edited := f.publish(t, permsMSP, "s1", "1.0.0")
	setScriptPerms(t, f.cs, permsMSP, edited, permRead, permDNA)
	received := f.publish(t, permsMSP, "s2", "1.0.0")

	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	wfVersion := func(name string, items ...string) *script.ContentScopeWorkflow {
		vw := &workflow.VersionedWorkflow{Workflow: workflow.Workflow{Name: name}, SemanticVersion: *sv}
		if items != nil {
			setWorkflowPerms(t, f.cs, permsMSP, vw, items...)
		}
		hash, err := workflow.CanonicalWorkflowHash(vw)
		require.NoError(t, err)
		return &script.ContentScopeWorkflow{OwnerTenant: permsMSP, ID: name, Version: "1.0.0", ContentHash: hash}
	}
	wfBoth := wfVersion("wf-both", permRead, "steward:list")
	wfEmpty := wfVersion("wf-empty", []string{}...)
	wfReceived := wfVersion("wf-received")
	wfChanged := *wfBoth
	wfChanged.ContentHash = strings.Repeat("0", 64) // a list bound to other content does not count

	for _, tc := range []struct {
		name string
		req  script.APIScopeRequest
		want []string
	}{
		{"not a step: the basic set, never the script list", script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited}, ScriptBasicSet},
		{"not a step, received script: the basic set", script.APIScopeRequest{ScriptOwner: permsMSP, Script: received}, ScriptBasicSet},
		{"step: the intersection", script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited, Step: true, Workflow: wfBoth}, []string{permRead}},
		{"step, empty workflow list", script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited, Step: true, Workflow: wfEmpty}, ScriptBasicSet},
		{"step, received workflow", script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited, Step: true, Workflow: wfReceived}, ScriptBasicSet},
		{"step, workflow list bound to other content", script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited, Step: true, Workflow: &wfChanged}, ScriptBasicSet},
		{"step naming no workflow version", script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited, Step: true}, ScriptBasicSet},
		{"step, received script", script.APIScopeRequest{ScriptOwner: permsMSP, Script: received, Step: true, Workflow: wfBoth}, ScriptBasicSet},
		{"another tenant's script list is not read", script.APIScopeRequest{ScriptOwner: permsClient, Script: edited, Step: true, Workflow: wfBoth}, ScriptBasicSet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := f.srv.ContentAPIScope(ctx, tc.req)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.ElementsMatch(t, tc.want, got)
		})
	}

	// A list narrowed later is what the next call reads.
	setScriptPerms(t, f.cs, permsMSP, edited, permDNA)
	got, err := f.srv.ContentAPIScope(ctx, script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited, Step: true, Workflow: wfBoth})
	require.NoError(t, err)
	assert.Empty(t, got)

	// A store failure is not a damaged record: the dispatch retries it.
	_, err = contentAPIScope(ctx, namespaceFailStore{f.cs, "content-permissions-workflow"},
		script.APIScopeRequest{ScriptOwner: permsMSP, Script: edited, Step: true, Workflow: wfBoth})
	require.Error(t, err)
	assert.NotErrorIs(t, err, script.ErrAPIScopeRecordDamaged)
}

// An entry that is not a workflow step (an N-1 entry stored by the removed direct
// run route) has no workflow version whose list was checked: it gets the script
// basic set, whatever its script version's list holds.
func TestContentAPIScope_NonStepEntryGetsBasicSetOnly(t *testing.T) {
	t.Parallel()
	f := newPermsFixture(t)
	vs := f.publish(t, permsMSP, "s1", "1.0.0")
	setScriptPerms(t, f.cs, permsMSP, vs, "workflow:execute", permRead)

	got, err := f.srv.ContentAPIScope(context.Background(), script.APIScopeRequest{ScriptOwner: permsMSP, Script: vs})
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.ElementsMatch(t, ScriptBasicSet, got)
	assert.NotContains(t, got, "workflow:execute")
}
