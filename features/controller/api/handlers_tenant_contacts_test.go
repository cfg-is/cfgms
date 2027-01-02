// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// contactsTestTree seeds root > msp-a > client-a1 > site-a1 and root > msp-b.
func contactsTestTree(t *testing.T) *Server {
	t.Helper()
	server := seedRootTenant(t, setupCrossingTestServer(t))
	ctx := context.Background()
	for _, r := range []*tenant.TenantRequest{
		{ID: "msp-a", ParentID: testRootTenantID},
		{ID: "client-a1", ParentID: "msp-a"},
		{ID: "site-a1", ParentID: "client-a1"},
		{ID: "msp-b", ParentID: testRootTenantID},
	} {
		_, err := server.tenantManager.CreateTenant(ctx, r)
		require.NoError(t, err)
	}
	return server
}

func contactsAdmin(tenantID string) *Principal {
	return &Principal{ID: tenantID + "-admin", TenantID: tenantID, Assurance: session.AssuranceStrong}
}

func callContacts(t *testing.T, server *Server, method, tenantID string, p *Principal, body string) *httptest.ResponseRecorder {
	t.Helper()
	var b []byte
	if body != "" {
		b = []byte(body)
	}
	req := requestAsPrincipal(t, method, "/api/v1/tenants/"+tenantID+"/admin-contacts", tenantID, p, b)
	rec := httptest.NewRecorder()
	if method == http.MethodGet {
		server.handleGetTenantAdminContacts(rec, req)
	} else {
		server.handlePutTenantAdminContacts(rec, req)
	}
	return rec
}

func decodeContacts(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var env struct {
		Data tenantAdminContactsBody `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env), rec.Body.String())
	return env.Data.Contacts
}

func TestAdminContacts_MSPAdminSetReadReplace(t *testing.T) {
	server := contactsTestTree(t)
	admin := contactsAdmin("msp-a")

	rec := callContacts(t, server, http.MethodGet, "msp-a", admin, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, decodeContacts(t, rec))

	rec = callContacts(t, server, http.MethodPut, "msp-a", admin, `{"contacts":["Ops@Example.com","sec@example.com","ops@example.com"]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"ops@example.com", "sec@example.com"}, decodeContacts(t, rec))

	rec = callContacts(t, server, http.MethodGet, "msp-a", admin, "")
	assert.Equal(t, []string{"ops@example.com", "sec@example.com"}, decodeContacts(t, rec))

	rec = callContacts(t, server, http.MethodPut, "msp-a", admin, `{"contacts":["new@example.com"]}`)
	require.Equal(t, http.StatusOK, rec.Code)
	rec = callContacts(t, server, http.MethodGet, "msp-a", admin, "")
	assert.Equal(t, []string{"new@example.com"}, decodeContacts(t, rec))

	// The MSP admin may also edit a descendant's contacts.
	rec = callContacts(t, server, http.MethodPut, "client-a1", admin, `{"contacts":["c@example.com"]}`)
	assert.Equal(t, http.StatusOK, rec.Code)

	// Empty list is allowed.
	rec = callContacts(t, server, http.MethodPut, "msp-a", admin, `{"contacts":[]}`)
	require.Equal(t, http.StatusOK, rec.Code)
	rec = callContacts(t, server, http.MethodGet, "msp-a", admin, "")
	assert.Empty(t, decodeContacts(t, rec))
}

func TestAdminContacts_InvalidRejected(t *testing.T) {
	server := contactsTestTree(t)
	admin := contactsAdmin("msp-a")

	var many []string
	for i := 0; i <= tenant.MaxAdminContacts; i++ {
		many = append(many, "u"+string(rune('a'+i%26))+strings.Repeat("x", i)+"@example.com")
	}
	manyJSON, _ := json.Marshal(map[string]any{"contacts": many})

	for name, body := range map[string]string{
		"not an address": `{"contacts":["nope"]}`,
		"display name":   `{"contacts":["Ops <ops@example.com>"]}`,
		"crlf":           `{"contacts":["a@example.com\r\nBcc: b@example.com"]}`,
		"too many":       string(manyJSON),
		"missing field":  `{}`,
		"bad json":       `{`,
	} {
		rec := callContacts(t, server, http.MethodPut, "msp-a", admin, body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, name)
	}
	rec := callContacts(t, server, http.MethodGet, "msp-a", admin, "")
	assert.Empty(t, decodeContacts(t, rec), "rejected writes leave contacts unchanged")
}

func TestAdminContacts_RootScopedCaller(t *testing.T) {
	server := contactsTestTree(t)
	ctx := context.Background()
	_, _, err := server.tenantManager.SetAdminContacts(ctx, "msp-a", []string{"ops@example.com"})
	require.NoError(t, err)
	root := rootScopedPrincipal("root-op-1")

	// No crossing: the crossing challenge, for read and write alike.
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		rec := callContacts(t, server, method, "msp-a", root, `{"contacts":["evil@example.com"]}`)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, method)
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "tenant-crossing")
	}

	now := time.Now().UTC()
	require.NoError(t, server.tenantCrossingStore.CreateTenantCrossing(ctx, &business.TenantCrossing{
		ID: "grant-1", TenantID: "msp-a", Kind: business.TenantCrossingKindGrant,
		GrantedBy: "msp-a-admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))

	rec := callContacts(t, server, http.MethodPut, "msp-a", root, `{"contacts":["evil@example.com"]}`)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "ROOT_SCOPED_CANNOT_EDIT_CONTACTS")

	got, err := server.tenantManager.GetAdminContacts(ctx, "msp-a")
	require.NoError(t, err)
	assert.Equal(t, []string{"ops@example.com"}, got, "contacts unchanged")
}

func TestAdminContacts_TenantIsolation(t *testing.T) {
	server := contactsTestTree(t)
	ctx := context.Background()
	_, _, err := server.tenantManager.SetAdminContacts(ctx, "msp-b", []string{"b@example.com"})
	require.NoError(t, err)
	_, _, err = server.tenantManager.SetAdminContacts(ctx, "msp-a", []string{"a@example.com"})
	require.NoError(t, err)

	adminA := contactsAdmin("msp-a")
	assert.Equal(t, http.StatusNotFound, callContacts(t, server, http.MethodGet, "msp-b", adminA, "").Code)
	assert.Equal(t, http.StatusNotFound, callContacts(t, server, http.MethodPut, "msp-b", adminA, `{"contacts":[]}`).Code)

	// A client-tenant admin cannot reach its parent MSP's contacts.
	client := contactsAdmin("client-a1")
	assert.Equal(t, http.StatusNotFound, callContacts(t, server, http.MethodPut, "msp-a", client, `{"contacts":["x@example.com"]}`).Code)
	assert.Equal(t, http.StatusNotFound, callContacts(t, server, http.MethodGet, "msp-a", client, "").Code)

	// Unknown tenant is indistinguishable.
	assert.Equal(t, http.StatusNotFound, callContacts(t, server, http.MethodGet, "no-such", adminA, "").Code)

	for id, want := range map[string][]string{"msp-a": {"a@example.com"}, "msp-b": {"b@example.com"}} {
		got, err := server.tenantManager.GetAdminContacts(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
}

func TestAdminContacts_GenericTenantEndpointsKeepAndRejectReservedKey(t *testing.T) {
	server := contactsTestTree(t)
	ctx := context.Background()
	_, _, err := server.tenantManager.SetAdminContacts(ctx, "msp-a", []string{"a@example.com"})
	require.NoError(t, err)

	// Update omitting metadata, and with other metadata, keeps the contacts.
	for _, body := range []string{`{"name":"msp-a"}`, `{"name":"msp-a","metadata":{"k":"v"}}`} {
		rec := putTenantAsScopedCaller(t, server, "msp-a", "msp-a", []byte(body))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		got, _ := server.tenantManager.GetAdminContacts(ctx, "msp-a")
		assert.Equal(t, []string{"a@example.com"}, got)
	}

	// Supplying the reserved key on update is a 400.
	rec := putTenantAsScopedCaller(t, server, "msp-a", "msp-a",
		[]byte(`{"name":"msp-a","metadata":{"cfgms.admin_contacts":"[\"evil@example.com\"]"}}`))
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	got, _ := server.tenantManager.GetAdminContacts(ctx, "msp-a")
	assert.Equal(t, []string{"a@example.com"}, got)

	// And on create.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants", strings.NewReader(
		`{"id":"msp-c","parent_id":"msp-a","metadata":{"cfgms.admin_contacts":"[\"evil@example.com\"]"}}`))
	req.Header.Set("Content-Type", "application/json")
	admin := contactsAdmin("msp-a")
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, admin))
	crec := httptest.NewRecorder()
	server.handleCreateTenant(crec, req)
	assert.Equal(t, http.StatusBadRequest, crec.Code, crec.Body.String())
}

func TestAdminContacts_AuditCarriesCountNotAddresses(t *testing.T) {
	server := contactsTestTree(t)
	ctx := context.Background()
	require.NotNil(t, server.auditManager)

	rec := callContacts(t, server, http.MethodPut, "msp-a", contactsAdmin("msp-a"),
		`{"contacts":["secret-person@example.com","other@example.com"]}`)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, server.auditManager.Flush(ctx))

	entries, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{
		TenantID: "msp-a", Actions: []string{"tenant.admin_contacts_updated"}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, business.AuditSeverityHigh, entries[0].Severity)
	raw, _ := json.Marshal(entries[0])
	assert.NotContains(t, string(raw), "secret-person@example.com")
	assert.Contains(t, string(raw), "contact_count")
}

// routeContacts sends a request through the whole router with the Strong session in
// auth, adding a presence tap for the request when tap is true.
func routeContacts(t *testing.T, server *Server, path, auth, body string, tap bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	if tap {
		withPresenceTap(t, server, req, "tenant:update")
	}
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	return rec
}

const contactsPathMSPA = "/api/v1/tenants/msp-a/admin-contacts"

func storedContacts(t *testing.T, server *Server) []string {
	t.Helper()
	got, err := server.tenantManager.GetAdminContacts(context.Background(), "msp-a")
	require.NoError(t, err)
	return got
}

func TestAdminContacts_RouterNeedsPresenceTap(t *testing.T) {
	server := contactsTestTree(t)
	setContacts(t, server, "old@acme-corp.example")
	auth := newStrongBearerHeader(t, server, []string{"tenant:update"}, "msp-a")
	body := `{"contacts":["new@acme-corp.example"]}`

	rec := routeContacts(t, server, contactsPathMSPA, auth, body, false)
	assertPresenceChallenge(t, rec, "tenant:update")
	assert.Equal(t, []string{"old@acme-corp.example"}, storedContacts(t, server))

	// A tap made for another request is refused.
	other := httptest.NewRequest(http.MethodPut, contactsPathMSPA, strings.NewReader(`{"contacts":[]}`))
	other.Header.Set("Authorization", auth)
	withPresenceTap(t, server, other, "tenant:update")
	req := httptest.NewRequest(http.MethodPut, contactsPathMSPA, strings.NewReader(body))
	req.Header.Set("Authorization", auth)
	req.Header.Set(presenceTokenHeader, other.Header.Get(presenceTokenHeader))
	rec = httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"old@acme-corp.example"}, storedContacts(t, server))

	rec = routeContacts(t, server, contactsPathMSPA, auth, body, true)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"new@acme-corp.example"}, storedContacts(t, server))

	// The tenant update, the other route under tenant:update, takes no tap.
	rec = routeContacts(t, server, "/api/v1/tenants/msp-a", auth, `{"name":"msp-a"}`, false)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

const contactsNotifiedAction = "tenant.admin_contacts_change_notified"

// contactsChangeRecord returns the one record of the notice about a changed list.
func contactsChangeRecord(t *testing.T, server *Server) *business.AuditEntry {
	t.Helper()
	entries := auditEntries(t, server, "msp-a")
	require.Equal(t, 1, countAction(entries, contactsNotifiedAction))
	e := findAuditEntryByAction(t, entries, contactsNotifiedAction)
	assert.Equal(t, business.AuditSeverityHigh, e.Severity)
	raw, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "@acme-corp.example", "the record holds no address")
	return e
}

func putContacts(t *testing.T, server *Server, p *Principal, body string) {
	t.Helper()
	rec := callContacts(t, server, http.MethodPut, "msp-a", p, body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestAdminContacts_ChangeMailsTheListBefore(t *testing.T) {
	smtp := newEmailTestSMTPServer(t)
	server := contactsTestTree(t)
	attachEmail(t, server, smtp)
	setContacts(t, server, "old-one@acme-corp.example", "old-two@acme-corp.example")
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "carol-admin", TenantID: "msp-a", Permissions: []string{"tenant:read"}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	acct, err := server.getAccount(context.Background(), "carol-admin")
	require.NoError(t, err)
	before := time.Now().UTC().Truncate(time.Second)

	putContacts(t, server, &Principal{ID: acct.ID, TenantID: "msp-a", Assurance: session.AssuranceStrong},
		`{"contacts":["fresh@acme-corp.example"]}`)

	e := contactsChangeRecord(t, server)
	assert.Equal(t, "sent", e.Details["outcome"])
	assert.Equal(t, "platform", e.Details["sender"])
	assert.Equal(t, acct.ID, e.UserID)

	msgs := smtp.Messages()
	require.Len(t, msgs, 1)
	assert.Contains(t, msgs[0], "old-one@acme-corp.example")
	assert.Contains(t, msgs[0], "old-two@acme-corp.example")
	assert.Contains(t, msgs[0], "Subject: Administrator contacts changed on tenant msp-a")
	assert.NotContains(t, msgs[0], "fresh@")
	text := mailText(t, msgs[0])
	assert.NotContains(t, text, "fresh@")
	assert.Contains(t, text, "msp-a")
	assert.Contains(t, text, "carol-admin")
	assert.Contains(t, text, "tenant.admin_contacts_updated")
	_, stamp, ok := strings.Cut(text, "Time: ")
	require.True(t, ok, text)
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(strings.SplitN(stamp, "\n", 2)[0]))
	require.NoError(t, err)
	assert.False(t, at.Before(before))
}

// Clearing the list is a change: the addresses that were on it are told.
func TestAdminContacts_ClearingTheListMailsIt(t *testing.T) {
	smtp := newEmailTestSMTPServer(t)
	server := contactsTestTree(t)
	attachEmail(t, server, smtp)
	setContacts(t, server, "old@acme-corp.example")

	putContacts(t, server, contactsAdmin("msp-a"), `{"contacts":[]}`)

	assert.Equal(t, "sent", contactsChangeRecord(t, server).Details["outcome"])
	require.Len(t, smtp.Messages(), 1)
	assert.Contains(t, smtp.Messages()[0], "old@acme-corp.example")
}

func TestAdminContacts_EmptyListBeforeSendsNoMail(t *testing.T) {
	for name, configured := range map[string]bool{"email configured": true, "email not configured": false} {
		t.Run(name, func(t *testing.T) {
			smtp := newEmailTestSMTPServer(t)
			server := contactsTestTree(t)
			if configured {
				attachEmail(t, server, smtp)
			}
			putContacts(t, server, contactsAdmin("msp-a"), `{"contacts":["first@acme-corp.example"]}`)
			assert.Equal(t, "no_contacts", contactsChangeRecord(t, server).Details["outcome"])
			assert.Empty(t, smtp.Messages())
		})
	}
}

func TestAdminContacts_UnchangedListSendsNothing(t *testing.T) {
	smtp := newEmailTestSMTPServer(t)
	server := contactsTestTree(t)
	attachEmail(t, server, smtp)
	setContacts(t, server, "a@acme-corp.example", "b@acme-corp.example")

	putContacts(t, server, contactsAdmin("msp-a"),
		`{"contacts":["B@Acme-Corp.example","a@acme-corp.example","a@acme-corp.example"]}`)

	assert.False(t, hasAction(auditEntries(t, server, "msp-a"), contactsNotifiedAction))
	assert.Empty(t, smtp.Messages())
}

func TestAdminContacts_MailProblemDoesNotFailTheChange(t *testing.T) {
	for name, tc := range map[string]struct {
		configured bool
		outcome    string
		sender     string
	}{
		"mail refused":   {configured: true, outcome: "failed", sender: "platform"},
		"not configured": {configured: false, outcome: "not_configured", sender: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &captureAllLogger{}
			smtp := newEmailTestSMTPServer(t)
			smtp.rejectRcpt = true
			server := seedRootTenant(t, setupCrossingTestServerWithLogger(t, logs))
			_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "msp-a", ParentID: testRootTenantID})
			require.NoError(t, err)
			if tc.configured {
				attachEmail(t, server, smtp)
			}
			setContacts(t, server, "old@acme-corp.example")

			putContacts(t, server, contactsAdmin("msp-a"), `{"contacts":["new@acme-corp.example"]}`)

			e := contactsChangeRecord(t, server)
			assert.Equal(t, tc.outcome, e.Details["outcome"])
			assert.Equal(t, tc.sender, e.Details["sender"])
			assert.Equal(t, []string{"new@acme-corp.example"}, storedContacts(t, server))
			assert.NotContains(t, logs.captured(), "@acme-corp.example", "addresses are never logged")
		})
	}
}

// readLimitedTenantStore is the real tenant store, except that reading one tenant
// fails after a number of reads.
type readLimitedTenantStore struct {
	tenant.Store
	id string

	mu     sync.Mutex
	reads  int
	writes int
}

func (s *readLimitedTenantStore) GetTenant(ctx context.Context, id string) (*business.TenantData, error) {
	if id == s.id {
		s.mu.Lock()
		s.reads--
		failed := s.reads < 0
		s.mu.Unlock()
		if failed {
			return nil, errors.New("tenant read unavailable")
		}
	}
	return s.Store.GetTenant(ctx, id)
}

func (s *readLimitedTenantStore) UpdateTenant(ctx context.Context, td *business.TenantData) error {
	s.mu.Lock()
	s.writes++
	s.mu.Unlock()
	return s.Store.UpdateTenant(ctx, td)
}

func TestAdminContacts_UnreadableListBeforeRefusesTheChange(t *testing.T) {
	server := contactsTestTree(t)
	setContacts(t, server, "old@acme-corp.example")
	v, ok := testTenantStores.Load(server.tenantManager)
	require.True(t, ok)
	real := v.(tenant.Store)
	// One read finds the tenant of the request; the read of the list then fails.
	wrapped := &readLimitedTenantStore{Store: real, id: "msp-a", reads: 1}
	server.tenantManager = tenant.NewManager(wrapped, nil)

	rec := callContacts(t, server, http.MethodPut, "msp-a", contactsAdmin("msp-a"), `{"contacts":["new@acme-corp.example"]}`)

	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "UPDATE_FAILED")
	assert.Zero(t, wrapped.writes, "nothing is stored")
	td, err := real.GetTenant(context.Background(), "msp-a")
	require.NoError(t, err)
	assert.Equal(t, []string{"old@acme-corp.example"}, tenant.AdminContactsFromMetadata(td.Metadata))
	assert.False(t, hasAction(auditEntries(t, server, "msp-a"), contactsNotifiedAction))
}
