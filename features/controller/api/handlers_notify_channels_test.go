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

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const notifyChannelsPath = "/api/v1/automation/notify-channels"

// notifyChannelRoutesFixture runs the real notify channel routes behind the real
// requirePermission middleware (with presence tokens) on the run fixture's server,
// tenant tree and durable stores.
type notifyChannelRoutesFixture struct {
	*runFixture
	t     *testing.T
	mux   *mux.Router
	store *NotifyChannelStore
}

func newNotifyChannelRoutesFixture(t *testing.T) *notifyChannelRoutesFixture {
	t.Helper()
	rf := newRunFixture(t)
	store, err := NewNotifyChannelStore(pkgtesting.SetupTestStorage(t).GetConfigStore())
	require.NoError(t, err)
	rf.srv.SetNotifyChannelStore(store)
	r := mux.NewRouter()
	registerNotifyChannelRoutes(rf.srv, r.PathPrefix("/api/v1").Subrouter())
	return &notifyChannelRoutesFixture{runFixture: rf, t: t, mux: r, store: store}
}

func notifyAdmin(id, tenantID string) *Principal {
	return &Principal{
		ID: id, Assurance: session.AssuranceStrong, TenantID: tenantID,
		Permissions: []string{"notify-channel:create", "notify-channel:delete", "notify-channel:read"},
	}
}

func rootNotifyAdmin() *Principal {
	p := notifyAdmin("root-admin", "")
	p.GlobalScope, p.RootScoped = true, true
	return p
}

func (f *notifyChannelRoutesFixture) call(method, path string, body any, p *Principal, presencePerm string) *httptest.ResponseRecorder {
	f.t.Helper()
	raw := ""
	if body != nil {
		if s, ok := body.(string); ok {
			raw = s
		} else {
			b, err := json.Marshal(body)
			require.NoError(f.t, err)
			raw = string(b)
		}
	}
	req := httptest.NewRequest(method, path, strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, p)
	if presencePerm != "" {
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(f.t, f.srv, p.ID, req, presencePerm))
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

func (f *notifyChannelRoutesFixture) create(p *Principal, body any) *httptest.ResponseRecorder {
	return f.call(http.MethodPost, notifyChannelsPath, body, p, "notify-channel:create")
}

func (f *notifyChannelRoutesFixture) createOK(p *Principal, tenantID, name, url string) NotifyChannelView {
	f.t.Helper()
	rec := f.create(p, notifyChannelCreateRequest{Name: name, URL: url, TenantID: tenantID})
	require.Equal(f.t, http.StatusCreated, rec.Code, rec.Body.String())
	return channelOf(f.t, rec)
}

func channelOf(t *testing.T, rec *httptest.ResponseRecorder) NotifyChannelView {
	t.Helper()
	var resp struct {
		Data NotifyChannelView `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp), rec.Body.String())
	return resp.Data
}

func (f *notifyChannelRoutesFixture) list(p *Principal, query string) (*httptest.ResponseRecorder, []NotifyChannelView) {
	rec := f.call(http.MethodGet, notifyChannelsPath+query, nil, p, "")
	var resp struct {
		Data struct {
			Channels []NotifyChannelView `json:"channels"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec, resp.Data.Channels
}

func (f *notifyChannelRoutesFixture) remove(p *Principal, id string) *httptest.ResponseRecorder {
	return f.call(http.MethodDelete, notifyChannelsPath+"/"+id, nil, p, "")
}

func channelIDs(cs []NotifyChannelView) []string {
	ids := []string{}
	for _, c := range cs {
		ids = append(ids, c.ID)
	}
	return ids
}

func (f *notifyChannelRoutesFixture) stored(tenantIDs ...string) []*NotifyChannel {
	f.t.Helper()
	got, err := f.store.List(context.Background(), tenantIDs)
	require.NoError(f.t, err)
	return got
}

func TestNotifyChannels_CreateNeedsPresence_ReturnsRecordWithoutURL(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	body := notifyChannelCreateRequest{Name: "ops", URL: channelURL}

	rec := f.call(http.MethodPost, notifyChannelsPath, body, admin, "")
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`)
	assert.Empty(t, f.stored(runMSP), "a challenged request creates nothing")

	rec = f.create(admin, body)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	ch := channelOf(t, rec)
	assert.Equal(t, runMSP, ch.TenantID, "the tenant defaults to the caller's")
	assert.Equal(t, "ops", ch.Name)
	assert.Equal(t, "admin-1", ch.CreatedBy)
	assert.Equal(t, channelDisplay, ch.Display)
	assert.NotContains(t, rec.Body.String(), "secrettoken")
	assert.NotContains(t, rec.Body.String(), "/services/")

	listRec, listed := f.list(admin, "")
	require.Equal(t, http.StatusOK, listRec.Code, listRec.Body.String())
	assert.Equal(t, []string{ch.ID}, channelIDs(listed))
	assert.NotContains(t, listRec.Body.String(), "secrettoken")
}

func TestNotifyChannels_CreateValidationAndConflicts(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	for name, body := range map[string]any{
		"missing name":    map[string]any{"url": channelURL},
		"missing url":     map[string]any{"name": "ops"},
		"http url":        map[string]any{"name": "ops", "url": "http://hooks.example.com/x"},
		"userinfo":        map[string]any{"name": "ops", "url": "https://u:p@hooks.example.com/x"},
		"template":        map[string]any{"name": "ops", "url": "https://hooks.example.com/{{ .a }}"},
		"unknown field":   map[string]any{"name": "ops", "url": channelURL, "method": "GET"},
		"not an object":   "not an object",
		"trailing object": `{"name":"ops","url":"` + channelURL + `"}{}`,
	} {
		rec := f.create(admin, body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name+": "+rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "secrettoken", name)
	}
	assert.Empty(t, f.stored(runMSP))

	f.createOK(admin, "", "ops", channelURL)
	rec := f.create(admin, notifyChannelCreateRequest{Name: "second", URL: channelURL})
	assert.Equal(t, http.StatusConflict, rec.Code, "the same URL twice in one tenant: "+rec.Body.String())
	assert.Equal(t, "NOTIFY_CHANNEL_EXISTS", codeOf(t, rec))
	assert.NotContains(t, rec.Body.String(), "secrettoken")
	rec = f.create(admin, notifyChannelCreateRequest{Name: "ops", URL: channelOtherURL})
	assert.Equal(t, http.StatusConflict, rec.Code, "the same name twice in one tenant")
	assert.Len(t, f.stored(runMSP), 1)

	for i := 1; i < notifyChannelMaxPerTenant; i++ {
		_, err := f.store.Create(context.Background(), runMSP, "bulk-"+strings.Repeat("x", i), "https://hooks.example.com/"+strings.Repeat("x", i), "admin-1")
		require.NoError(t, err)
	}
	rec = f.create(admin, notifyChannelCreateRequest{Name: "over", URL: "https://hooks.example.com/over"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "NOTIFY_CHANNEL_LIMIT", codeOf(t, rec))
}

func TestNotifyChannels_DeleteNeedsStrongNoTap_NextResolveRefuses(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	ch := f.createOK(admin, "", "ops", channelURL)

	basic := notifyAdmin("basic-admin", runMSP)
	basic.Assurance = session.AssuranceBasic
	assert.Equal(t, http.StatusUnauthorized, f.remove(basic, ch.ID).Code)
	ok, err := f.store.IsTenantChannel(context.Background(), runMSP, channelURL)
	require.NoError(t, err)
	assert.True(t, ok, "a refused delete leaves the channel")

	rec := f.remove(admin, ch.ID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "secrettoken")
	ok, err = f.store.IsTenantChannel(context.Background(), runMSP, channelURL)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, http.StatusNotFound, f.remove(admin, ch.ID).Code, "a second delete finds nothing")
	assert.Equal(t, http.StatusNotFound, f.remove(admin, "0000").Code)
}

func TestNotifyChannels_PermissionAndAssuranceMatrix(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	existing := f.createOK(admin, "", "ops", channelURL)
	body := notifyChannelCreateRequest{Name: "second", URL: channelOtherURL}

	apiKey := notifyAdmin("key-1", runMSP)
	apiKey.Channel, apiKey.Assurance = AuthChannelAPIKey, session.AssuranceMachine
	assert.Equal(t, http.StatusForbidden, f.call(http.MethodPost, notifyChannelsPath, body, apiKey, "").Code, "API key refused on create")
	assert.Equal(t, http.StatusForbidden, f.remove(apiKey, existing.ID).Code, "API key refused on delete")

	noPerm := &Principal{ID: "viewer", Assurance: session.AssuranceStrong, TenantID: runMSP, Permissions: []string{"notify-channel:read"}}
	assert.Equal(t, http.StatusForbidden, f.call(http.MethodPost, notifyChannelsPath, body, noPerm, "").Code)
	assert.Equal(t, http.StatusForbidden, f.remove(noPerm, existing.ID).Code)

	// Read needs its own permission, not a tap.
	reader := &Principal{ID: "reader", Assurance: session.AssuranceBasic, TenantID: runMSP, Permissions: []string{"notify-channel:read"}}
	rec, listed := f.list(reader, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Len(t, listed, 1)
	writer := &Principal{ID: "writer", Assurance: session.AssuranceStrong, TenantID: runMSP, Permissions: []string{"notify-channel:create"}}
	assert.Equal(t, http.StatusForbidden, f.call(http.MethodGet, notifyChannelsPath, nil, writer, "").Code)

	assert.Len(t, f.stored(runMSP), 1, "nothing was created or removed by a refused call")
	assert.Empty(t, f.auditEntries(t, runMSP, notifyChannelAuditDelete))
}

// A grant credential cannot reach any of the three routes: the grant route table is closed.
func TestNotifyChannels_GrantCredentialRefusedOnAllRoutes(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	existing := f.createOK(admin, "", "ops", channelURL)

	for name, call := range map[string]func() *httptest.ResponseRecorder{
		"create": func() *httptest.ResponseRecorder {
			return f.do(http.MethodPost, notifyChannelsPath, f.cred, notifyChannelCreateRequest{Name: "x", URL: channelOtherURL})
		},
		"list": func() *httptest.ResponseRecorder { return f.do(http.MethodGet, notifyChannelsPath, f.cred, nil) },
		"delete": func() *httptest.ResponseRecorder {
			return f.do(http.MethodDelete, notifyChannelsPath+"/"+existing.ID, f.cred, nil)
		},
	} {
		rec := call()
		assert.Equal(t, http.StatusForbidden, rec.Code, name+": "+rec.Body.String())
		assert.Equal(t, "AUTOMATION_ROUTE_DENIED", codeOf(t, rec), name)
		assert.NotContains(t, rec.Body.String(), "secrettoken", name)
		var resp struct {
			Data any `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		assert.Nil(t, resp.Data, name+": a refusal carries no data")
	}
	got := f.stored(runMSP)
	require.Len(t, got, 1, "the grant created and removed nothing")
	assert.Equal(t, existing.ID, got[0].ID)
}

func TestNotifyChannels_TenantBoundary(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	mspAdmin := notifyAdmin("msp-admin", runMSP)
	childAdmin := notifyAdmin("client-admin", runClient1)
	mspChannel := f.createOK(mspAdmin, runMSP, "msp", channelURL)
	clientChannel := f.createOK(mspAdmin, runClient1, "client", channelOtherURL)
	otherChannel := f.createOK(notifyAdmin("other-admin", runOther), runOther, "other", "https://hooks.example.org/other")

	// Create outside the subtree is a 404; inside it, including a descendant, is fine.
	for _, target := range []string{runMSP, testRootTenantID, runOther, runClient2, "no-such-tenant"} {
		rec := f.create(childAdmin, notifyChannelCreateRequest{Name: "n", URL: "https://x.example.com/1", TenantID: target})
		assert.Equal(t, http.StatusNotFound, rec.Code, target+": "+rec.Body.String())
	}
	for _, target := range []string{runClient1, runSiteA} {
		rec := f.create(childAdmin, notifyChannelCreateRequest{Name: "n", URL: "https://x.example.com/1", TenantID: target})
		assert.Equal(t, http.StatusCreated, rec.Code, target+": "+rec.Body.String())
	}
	assert.Len(t, f.stored(runMSP, testRootTenantID, runOther, runClient2), 2, "nothing was created outside the subtree")

	// List shows the caller's subtree only.
	_, listed := f.list(childAdmin, "")
	assert.Len(t, listed, 3, "client-1 has two channels and site-a one")
	assert.NotContains(t, channelIDs(listed), mspChannel.ID)
	assert.NotContains(t, channelIDs(listed), otherChannel.ID)
	_, listed = f.list(mspAdmin, "")
	assert.Contains(t, channelIDs(listed), mspChannel.ID)
	assert.Contains(t, channelIDs(listed), clientChannel.ID)
	assert.NotContains(t, channelIDs(listed), otherChannel.ID)

	// Delete: a parent's channel and another MSP's channel are a 404 and stay.
	for _, ch := range []NotifyChannelView{mspChannel, otherChannel} {
		assert.Equal(t, http.StatusNotFound, f.remove(childAdmin, ch.ID).Code, ch.TenantID)
	}
	assert.Equal(t, http.StatusNotFound, f.remove(mspAdmin, otherChannel.ID).Code)
	assert.Len(t, f.stored(runMSP, runOther), 2)
	assert.Equal(t, http.StatusOK, f.remove(mspAdmin, clientChannel.ID).Code, "a parent removes a descendant's channel")
}

func TestNotifyChannels_RootScopedCallerMustNameTenant(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	root := rootNotifyAdmin()
	rec := f.create(root, notifyChannelCreateRequest{Name: "ops", URL: channelURL})
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "TENANT_REQUIRED", codeOf(t, rec))
	assert.Empty(t, f.stored(runMSP, testRootTenantID))

	// Naming a tenant is not enough: the root to MSP crossing still applies.
	rec = f.create(root, notifyChannelCreateRequest{Name: "ops", URL: channelURL, TenantID: runClient1})
	assert.NotEqual(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Empty(t, f.stored(runClient1))
}

func TestNotifyChannels_NoActorIs401(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	existing := f.createOK(notifyAdmin("admin-1", runMSP), "", "ops", channelURL)
	call := func(h http.HandlerFunc, method, path string, p *Principal) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(`{"name":"x","url":"https://x.example.com/z"}`))
		req = req.WithContext(withActor(req.Context(), p))
		req = mux.SetURLVars(req, map[string]string{"id": existing.ID})
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec
	}
	for _, tc := range noActorCases(runMSP) {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, call(f.srv.handleCreateNotifyChannel, http.MethodPost, notifyChannelsPath, tc.principal))
			assertAuthenticationRequired(t, call(f.srv.handleDeleteNotifyChannel, http.MethodDelete, notifyChannelsPath+"/x", tc.principal))
			assertAuthenticationRequired(t, call(f.srv.handleListNotifyChannels, http.MethodGet, notifyChannelsPath, tc.principal))
			assert.Len(t, f.stored(runMSP), 1)
			assert.Len(t, f.auditEntries(t, runMSP, notifyChannelAuditCreate), 1, "only the fixture's own create is audited")
		})
	}
}

func TestNotifyChannels_AuditEventsNameChannelNeverURL(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	ch := f.createOK(admin, runClient1, "ops", channelURL)
	require.Equal(t, http.StatusOK, f.remove(admin, ch.ID).Code)

	for _, action := range []string{notifyChannelAuditCreate, notifyChannelAuditDelete} {
		events := f.auditEntries(t, runClient1, action)
		require.Len(t, events, 1, action)
		e := events[0]
		assert.Equal(t, business.AuditResultSuccess, e.Result)
		assert.Equal(t, "admin-1", e.UserID)
		assert.Equal(t, ch.ID, e.Details["channel_id"])
		assert.Equal(t, "ops", e.Details["name"])
		assert.Equal(t, channelDisplay, e.Details["display"])
		assert.Equal(t, runClient1, e.Details["tenant"], "filed under the channel's tenant")
		raw, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "secrettoken", action)
		assert.NotContains(t, string(raw), "/services/", action)
		assert.NotContains(t, string(raw), channelURL, action)
	}
	assert.Empty(t, f.auditEntries(t, runMSP, notifyChannelAuditCreate), "not filed under the caller's tenant")
}

func TestNotifyChannels_NoAuditNoChange(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	admin := notifyAdmin("admin-1", runMSP)
	ch := f.createOK(admin, "", "ops", channelURL)

	audit := f.srv.auditManager
	f.srv.auditManager = nil
	rec := f.create(admin, notifyChannelCreateRequest{Name: "second", URL: channelOtherURL})
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, http.StatusServiceUnavailable, f.remove(admin, ch.ID).Code)
	assert.Len(t, f.stored(runMSP), 1, "no audit, no change")
	f.srv.auditManager = audit
}

func TestNotifyChannels_UnwiredStoreIs503(t *testing.T) {
	f := newNotifyChannelRoutesFixture(t)
	f.srv.SetNotifyChannelStore(nil)
	admin := notifyAdmin("admin-1", runMSP)
	assert.Equal(t, http.StatusServiceUnavailable, f.create(admin, notifyChannelCreateRequest{Name: "ops", URL: channelURL}).Code)
	assert.Equal(t, http.StatusServiceUnavailable, f.remove(admin, "abc").Code)
	rec, _ := f.list(admin, "")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}
