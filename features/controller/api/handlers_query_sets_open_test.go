// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Tests of the ceremony that opens a risky osquery table for a query set. They drive the
// real handlers with a software authenticator and give the stored opening to the real
// verifier of a steward.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/osquery"
	stewardcommands "github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const openingSteward = "steward-opening"

type openingFixture struct {
	server  *Server
	steward *stewardcommands.Handler
	priv    *ecdsa.PrivateKey
	credID  []byte
	counter uint32
	setID   string
}

// newOpeningFixture has the account "opener" of msp-a, which may open tables, the set
// "desk" of msp-a and a steward of client-1.
func newOpeningFixture(t *testing.T) *openingFixture {
	t.Helper()
	server, certMgr := setupManifestServerWithoutAccount(t)
	seedTenantTree(t, server)
	require.NoError(t, server.controllerService.RegisterSteward(openingSteward, "client-1", "", "active"))
	createManifestAccount(t, server, AccountRequest{Username: "opener", TenantID: "msp-a", Permissions: []string{OpenRiskyTableGrant}})
	priv, pub := generateSyntheticCredential(t)
	f := &openingFixture{server: server, priv: priv, credID: []byte("opening-cred")}
	injectSignCredential(t, server, "opener", f.credID, pub, 0)
	f.steward, _ = newGrantSteward(t, certMgr, openingSteward)
	f.setID = createQuerySetFor(t, server, "msp-a", "desk")
	return f
}

func (f *openingFixture) person(t *testing.T) *Principal {
	return &Principal{ID: accountIDOf(t, f.server, "opener"), TenantID: "msp-a", Channel: AuthChannelWebCookie}
}

func (f *openingFixture) callAs(p *Principal, step, setID, table, sessID string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rbac/query-sets/"+setID+"/tables/"+table+"/open/"+step, body)
	req = withPrincipal(req, p)
	req = mux.SetURLVars(req, map[string]string{"id": setID, "table": table})
	if sessID != "" {
		req = req.WithContext(context.WithValue(req.Context(), webSessionIDContextKey, sessID))
	}
	rec := httptest.NewRecorder()
	if step == "begin" {
		f.server.handleOpenTableBegin(rec, req)
	} else {
		f.server.handleOpenTableFinish(rec, req)
	}
	return rec
}

func (f *openingFixture) beginCall(t *testing.T, table, sessID string, version int64) *httptest.ResponseRecorder {
	t.Helper()
	return f.callAs(f.person(t), "begin", f.setID, table, sessID, roleBody(t, map[string]any{"version": version}))
}

func beginOf(t *testing.T, rec *httptest.ResponseRecorder) QuerySetOpenBeginResponse {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data QuerySetOpenBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func (f *openingFixture) assertion(t *testing.T, begin QuerySetOpenBeginResponse) *bytes.Reader {
	t.Helper()
	f.counter++
	return webauthntest.Assert(t, f.priv, f.credID, tvRPID, tvOrigin, begin.Assertion.Response.Challenge.String(),
		webauthntest.WithSignCount(f.counter), webauthntest.WithFlags(0x05)).Reader()
}

func (f *openingFixture) finishCall(t *testing.T, table, sessID string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	return f.callAs(f.person(t), "finish", f.setID, table, sessID, body)
}

func (f *openingFixture) open(t *testing.T, table string) *httptest.ResponseRecorder {
	t.Helper()
	sess := "open-" + table
	begin := beginOf(t, f.beginCall(t, table, sess, f.stored(t).Version))
	return f.finishCall(t, table, sess, f.assertion(t, begin))
}

func (f *openingFixture) stored(t *testing.T) *business.QuerySet {
	t.Helper()
	set, err := f.server.rbacManager.GetRBACStore().GetQuerySet(context.Background(), f.setID)
	require.NoError(t, err)
	return set
}

func (f *openingFixture) read(t *testing.T, tenantID string) QuerySetInfo {
	t.Helper()
	rec := serve(f.server.handleGetQuerySet, querySetRequestAs(http.MethodGet, f.setID, tenantID, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return decodeQuerySetInfo(t, rec)
}

func decodeQuerySetInfo(t *testing.T, rec *httptest.ResponseRecorder) QuerySetInfo {
	t.Helper()
	var resp struct {
		Data QuerySetInfo `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

func (f *openingFixture) put(t *testing.T, tables ...string) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{"name": "desk", "tables": tables, "version": f.stored(t).Version}
	return serve(f.server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, f.setID, "msp-a", roleBody(t, body)))
}

func (f *openingFixture) mutateAccount(t *testing.T, change func(*account)) {
	t.Helper()
	acct, err := f.server.getAccount(context.Background(), "opener")
	require.NoError(t, err)
	change(acct)
	require.NoError(t, f.server.persistAccount(context.Background(), acct, "test"))
	f.server.cacheAccount(acct)
}

// stewardAccepts gives the stored opening to the verifier of the steward in the form that
// a raw query has it, with the roster the controller signs for it.
func (f *openingFixture) stewardAccepts(t *testing.T, table string) error {
	t.Helper()
	set := *f.stored(t)
	set.AllowRaw = true
	grant, err := osquery.NewReach("client-1", []osquery.RoleReach{{System: true, Set: &set}}, nil).For("client-1", func(owner, tenantID string) (bool, error) {
		return f.server.tenantSubtreeContainsErr(context.Background(), owner, tenantID)
	})
	require.NoError(t, err)
	checks, _, err := osquery.CheckRaw("SELECT 1 FROM "+table, []osquery.RawTarget{
		{Platform: "linux", Tables: osquery.NewRawTableList(grant.RawTables, grant.Openings)}})
	require.NoError(t, err)
	require.NoError(t, f.server.proveOpenings(context.Background(), f.server.newOpenerAccounts(), checks))
	require.Len(t, checks[0].Openings.Tables, 1)
	return f.steward.VerifyTableOpening(checks[0].Openings.Tables[0], checks[0].Openings.SignerManifest)
}

func TestOpenTable_CeremonyStoresAnOpeningTheStewardAccepts(t *testing.T) {
	f := newOpeningFixture(t)

	began := f.beginCall(t, "file", "s1", 1)
	beginBody := began.Body.String()
	begin := beginOf(t, began)
	assert.Equal(t, "file", begin.Table)
	require.NotEmpty(t, begin.Risks)
	assert.NotEmpty(t, begin.Risks[0].Reason)
	assert.NotEmpty(t, begin.Risks[0].Platforms)
	assert.Equal(t, []string{"windows"}, begin.ClosedOn)
	assert.Equal(t, querySetRef{ID: f.setID, TenantID: "msp-a", Name: "desk", Version: 1}, begin.QuerySet)
	assert.Contains(t, beginBody, `"allow_raw":false`)
	assert.Equal(t, operatorpayload.TableOpeningShell, begin.Envelope.Shell)
	assert.Equal(t, []string{"msp-a"}, begin.Envelope.Targets)
	assert.Empty(t, auditEntriesByAction(t, f.server, querySetAuditOpen), "begin changes nothing")

	rec := f.finishCall(t, "file", "s1", f.assertion(t, begin))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.EqualValues(t, 2, responseData(t, rec)["version"])

	stored := f.stored(t)
	assert.Equal(t, []string{"file", "uptime"}, stored.Tables)
	assert.EqualValues(t, 2, stored.Version)
	require.NotNil(t, stored.Opening("file"))
	assert.Equal(t, accountIDOf(t, f.server, "opener"), stored.Opening("file").OpenedBy)
	assert.NoError(t, f.stewardAccepts(t, "file"))

	info := f.read(t, "msp-a")
	assert.Equal(t, []string{"file", "uptime"}, info.Tables)
	require.Len(t, info.Openings, 1)
	assert.True(t, info.Openings[0].Usable, info.Openings[0].Reason)
	assert.Equal(t, "opener", info.Openings[0].OpenedByName)
	assert.NotNil(t, info.Openings[0].OpenedAt)

	below := f.read(t, "client-1")
	require.Len(t, below.Openings, 1)
	assert.Equal(t, QuerySetOpeningInfo{Table: "file", Usable: true}, below.Openings[0],
		"a set of a tenant above names no person")

	entries := auditEntriesByAction(t, f.server, querySetAuditOpen)
	require.Len(t, entries, 1)
	assert.Equal(t, business.AuditResultSuccess, entries[0].Result)
	assert.Equal(t, "msp-a", entries[0].TenantID)
	for _, key := range []string{"table", "reasons", "platforms", "credential_id", "version"} {
		assert.Contains(t, entries[0].Details, key)
	}
	assert.NotContains(t, entries[0].Details, "software_authenticator", "only a person opens a table")

	again := f.beginCall(t, "file", "s2", 2)
	assert.Equal(t, http.StatusConflict, again.Code, again.Body.String())
	assert.Equal(t, "TABLE_ALREADY_OPEN", codeOf(t, again))
}

func TestOpenTable_BeginRefusals(t *testing.T) {
	f := newOpeningFixture(t)
	foreign := createQuerySetFor(t, f.server, "msp-b", "of msp-b")
	refused := func(name string, rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		assert.Equal(t, status, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, code, codeOf(t, rec), name)
	}
	begin := func(p *Principal, setID, table string) *httptest.ResponseRecorder {
		return f.callAs(p, "begin", setID, table, "s", roleBody(t, map[string]any{"version": 1}))
	}
	person := f.person(t)

	for table, word := range map[string]string{"curl": "closed", "no_such_table": "not reviewed", "FILE": "not reviewed", "uptime": "is safe"} {
		rec := begin(person, f.setID, table)
		refused(table, rec, http.StatusBadRequest, "INVALID_QUERY_SET")
		assert.Contains(t, rec.Body.String(), word, table)
	}
	refused("shipped set", begin(person, "all", "file"), http.StatusForbidden, "SHIPPED_QUERY_SET_IMMUTABLE")
	refused("foreign tenant", begin(person, foreign, "file"), http.StatusNotFound, "QUERY_SET_NOT_FOUND")
	refused("stale version", f.beginCall(t, "file", "s", 7), http.StatusConflict, "VERSION_CONFLICT")
	refused("unknown body field", f.callAs(person, "begin", f.setID, "file", "s",
		roleBody(t, map[string]any{"version": 1, "table": "file"})), http.StatusBadRequest, "INVALID_JSON")
	for _, channel := range []AuthChannel{AuthChannelAPIKey, AuthChannelRelay, AuthChannelAutomationGrant} {
		p := *person
		p.Channel, p.Permissions = channel, []string{OpenRiskyTableGrant}
		refused("automation", begin(&p, f.setID, "file"), http.StatusForbidden, "INSUFFICIENT_PERMISSIONS")
	}
	refused("no web session", f.callAs(person, "begin", f.setID, "file", "",
		roleBody(t, map[string]any{"version": 1})), http.StatusBadRequest, "SESSION_REQUIRED")

	f.mutateAccount(t, func(a *account) { a.AllowSoftwareAuthenticator = true })
	refused("tenant agent", begin(person, f.setID, "file"), http.StatusForbidden, "FORBIDDEN")
	f.mutateAccount(t, func(a *account) {
		a.AllowSoftwareAuthenticator, a.Permissions = false, []string{OperatorPayloadSignGrant}
	})
	refused("no permission", begin(person, f.setID, "file"), http.StatusForbidden, "FORBIDDEN")
	f.mutateAccount(t, func(a *account) {
		a.TenantID, a.RootScope, a.AllowSoftwareAuthenticator = "", true, true
	})
	refused("root agent", begin(person, f.setID, "file"), http.StatusForbidden, "FORBIDDEN")
}

func TestOpenTable_FinishRefusals(t *testing.T) {
	f := newOpeningFixture(t)
	unchanged := func() {
		t.Helper()
		assert.Empty(t, f.stored(t).Openings)
		assert.EqualValues(t, 1, f.stored(t).Version)
	}
	refused := func(name string, rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		assert.Equal(t, status, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, code, codeOf(t, rec), name)
		unchanged()
	}
	start := func(sess string) QuerySetOpenBeginResponse {
		return beginOf(t, f.beginCall(t, "file", sess, 1))
	}

	refused("no begin", f.finishCall(t, "file", "none", bytes.NewReader(nil)), http.StatusBadRequest, "NO_ACTIVE_OPENING_SESSION")

	begin := start("path")
	refused("another table", f.finishCall(t, "process_envs", "path", f.assertion(t, begin)),
		http.StatusConflict, "TABLE_OPENING_CHANGED")

	begin = start("withdrawn")
	f.mutateAccount(t, func(a *account) { a.Permissions = nil })
	refused("permission withdrawn", f.finishCall(t, "file", "withdrawn", f.assertion(t, begin)),
		http.StatusForbidden, "FORBIDDEN")
	f.mutateAccount(t, func(a *account) { a.Permissions = []string{OpenRiskyTableGrant} })

	begin = start("agent")
	f.mutateAccount(t, func(a *account) { a.AllowSoftwareAuthenticator = true })
	refused("an agent account now", f.finishCall(t, "file", "agent", f.assertion(t, begin)),
		http.StatusForbidden, "FORBIDDEN")
	f.mutateAccount(t, func(a *account) { a.AllowSoftwareAuthenticator = false })

	// A publish ceremony of the same web session is another ceremony.
	begin = start("other")
	_, out := f.server.takePayloadSignSession(context.Background(), tableOpeningCeremony.sessionKey("other"))
	require.Equal(t, ceremonyOK, out)
	require.Equal(t, ceremonyOK, f.server.putPayloadSignSession(context.Background(),
		workflowPublishCeremony.sessionKey("other"), &operatorPayloadSignSession{accountID: f.person(t).ID}))
	refused("publish session", f.finishCall(t, "file", "other", f.assertion(t, begin)),
		http.StatusBadRequest, "NO_ACTIVE_OPENING_SESSION")

	begin = start("bad")
	refused("bad assertion", f.finishCall(t, "file", "bad",
		webauthntest.Assert(t, f.priv, f.credID, tvRPID, tvOrigin, "d3Jvbmc").Reader()),
		http.StatusBadRequest, "WEBAUTHN_VERIFY_ERROR")
	refused("second finish", f.finishCall(t, "file", "bad", f.assertion(t, begin)),
		http.StatusBadRequest, "NO_ACTIVE_OPENING_SESSION")

	begin = start("stale")
	require.Equal(t, http.StatusOK, f.put(t, "uptime").Code)
	rec := f.finishCall(t, "file", "stale", f.assertion(t, begin))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "VERSION_CONFLICT", codeOf(t, rec))
	assert.Empty(t, f.stored(t).Openings)
}

func TestOpenTable_NothingChangesWithoutTheAuditRecord(t *testing.T) {
	f := newOpeningFixture(t)
	begin := beginOf(t, f.beginCall(t, "file", "s1", 1))
	require.NoError(t, f.server.auditManager.Stop(context.Background()))

	rec := f.finishCall(t, "file", "s1", f.assertion(t, begin))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
	assert.Empty(t, f.stored(t).Openings)
	assert.Equal(t, []string{"uptime"}, f.stored(t).Tables)
	assert.EqualValues(t, 1, f.stored(t).Version)
}

func TestQuerySetAPI_UpdateKeepsDropsAndNeverMakesOpenings(t *testing.T) {
	f := newOpeningFixture(t)

	rec := serve(f.server.handleCreateQuerySet, querySetRequestAs(http.MethodPost, "", "msp-a",
		roleBody(t, map[string]any{"name": "at once", "tables": []string{"file"}})))
	assert.Equal(t, http.StatusBadRequest, rec.Code, "a create holds no risky table: %s", rec.Body.String())
	rec = f.put(t, "file", "uptime")
	assert.Equal(t, http.StatusBadRequest, rec.Code, "an update makes no opening: %s", rec.Body.String())
	rec = serve(f.server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, f.setID, "msp-a", roleBody(t, map[string]any{
		"name": "desk", "tables": []string{"file"}, "version": 1, "openings": []any{map[string]any{"table": "file"}},
	})))
	assert.Equal(t, "INVALID_JSON", codeOf(t, rec), "a client cannot send openings")

	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	require.Equal(t, http.StatusOK, f.open(t, "startup_items").Code)
	opening := *f.stored(t).Opening("file")

	rec = f.put(t, "file", "startup_items", "uptime")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, opening.Signature, f.stored(t).Opening("file").Signature)
	assert.NoError(t, f.stewardAccepts(t, "file"))

	rec = f.put(t, "file", "uptime")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Nil(t, f.stored(t).Opening("startup_items"), "the opening goes with the table")
	entries := auditEntriesByAction(t, f.server, querySetAuditUpdate)
	var removed []string
	for _, entry := range entries {
		raw, err := json.Marshal(entry.Details["openings_removed"])
		require.NoError(t, err)
		var tables []string
		require.NoError(t, json.Unmarshal(raw, &tables))
		removed = append(removed, tables...)
	}
	assert.Equal(t, []string{"startup_items"}, removed)

	require.Equal(t, http.StatusOK, f.put(t, "uptime").Code)
	assert.Empty(t, f.stored(t).Openings)
	rec = f.put(t, "file", "uptime")
	assert.Equal(t, http.StatusBadRequest, rec.Code, "a removed opening does not come back: %s", rec.Body.String())
}

func TestQuerySetAPI_UnusableOpeningSaysWhy(t *testing.T) {
	f := newOpeningFixture(t)
	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	original, err := f.server.getAccount(context.Background(), "opener")
	require.NoError(t, err)
	credentials := original.Credentials

	for reason, change := range map[string]func(*account){
		"disabled":          func(a *account) { a.Disabled = true },
		OpenRiskyTableGrant: func(a *account) { a.Permissions = nil },
		"passkey":           func(a *account) { a.Credentials = nil },
		"agent account":     func(a *account) { a.AllowSoftwareAuthenticator = true },
	} {
		f.mutateAccount(t, change)
		info := f.read(t, "msp-a")
		assert.Equal(t, []string{"file", "uptime"}, info.Tables, "the table stays in the list")
		require.Len(t, info.Openings, 1)
		assert.False(t, info.Openings[0].Usable, reason)
		assert.Contains(t, info.Openings[0].Reason, reason)
		usable, err := f.server.usableOpenings(context.Background(), f.server.newOpenerAccounts(), f.stored(t))
		require.NoError(t, err)
		assert.Equal(t, []string{"uptime"}, osquery.Effective(usable).Tables, reason)
		assert.Error(t, f.stewardAccepts(t, "file"), "the steward refuses it: %s", reason)
		f.mutateAccount(t, func(a *account) {
			a.Disabled, a.AllowSoftwareAuthenticator = false, false
			a.Permissions, a.Credentials = []string{OpenRiskyTableGrant}, credentials
		})
	}

	// An unusable opening can be replaced.
	f.mutateAccount(t, func(a *account) { a.Permissions = nil })
	createManifestAccount(t, f.server, AccountRequest{Username: "second", TenantID: "msp-a", Permissions: []string{OpenRiskyTableGrant}})
	priv, pub := generateSyntheticCredential(t)
	injectSignCredential(t, f.server, "second", []byte("second-cred"), pub, 0)
	p := &Principal{ID: accountIDOf(t, f.server, "second"), TenantID: "msp-a", Channel: AuthChannelWebCookie}
	begin := beginOf(t, f.callAs(p, "begin", f.setID, "file", "s2", roleBody(t, map[string]any{"version": 2})))
	rec := f.callAs(p, "finish", f.setID, "file", "s2", webauthntest.Assert(t, priv, []byte("second-cred"), tvRPID, tvOrigin,
		begin.Assertion.Response.Challenge.String(), webauthntest.WithSignCount(1), webauthntest.WithFlags(0x05)).Reader())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, f.stored(t).Openings, 1)
	assert.Equal(t, p.ID, f.stored(t).Openings[0].OpenedBy)
}

func TestQuerySetAPI_CatalogListsRiskyTables(t *testing.T) {
	server := setupTestServer(t)
	rec := serve(server.handleListQueryFactKinds, querySetRequestAs(http.MethodGet, "", "tenant-a", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data queryCatalog `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	for _, table := range resp.Data.RiskyTables {
		if table.Name != "file" {
			continue
		}
		require.NotEmpty(t, table.Risks)
		assert.NotEmpty(t, table.Risks[0].Reason)
		assert.Equal(t, []string{"windows"}, table.ClosedOn)
		return
	}
	t.Fatal("the catalogue names no risky table file")
}

func TestQuerySetAPI_DeleteRecordsTheOpenings(t *testing.T) {
	f := newOpeningFixture(t)
	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	rec := serve(f.server.handleDeleteQuerySet, querySetRequestAs(http.MethodDelete, f.setID, "msp-a", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	entries := auditEntriesByAction(t, f.server, querySetAuditDelete)
	require.Len(t, entries, 1)
	assert.Equal(t, []any{"file"}, entries[0].Details["openings_removed"])
}
