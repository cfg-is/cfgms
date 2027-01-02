// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Tests of the questions that read an opened risky table, over real streams and with the
// real verifier of a steward, and of the ends of the ceremony that need a cluster, a race
// or a failed part.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const rawFile = "SELECT path FROM file WHERE path = '/etc/hosts'"

// openedDevices keeps what connected devices got and what the verifier of a steward said
// about the openings in it.
type openedDevices struct {
	mu       sync.Mutex
	requests map[string][]*transportpb.OsqueryQueryRequest
	verified map[string][]error
}

func (d *openedDevices) last(t *testing.T, id string) *transportpb.OsqueryQueryRequest {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	require.NotEmpty(t, d.requests[id], "%s got no query", id)
	return d.requests[id][len(d.requests[id])-1]
}

func (d *openedDevices) count(id string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests[id])
}

func (f *openingFixture) connectDevices(t *testing.T, ids ...string) *openedDevices {
	t.Helper()
	streams := newOsqueryStreams(t)
	f.server.SetOsqueryDispatcher(streams.handler)
	devices := &openedDevices{requests: map[string][]*transportpb.OsqueryQueryRequest{}, verified: map[string][]error{}}
	for _, id := range ids {
		streams.connectFunc(t, id, func(req *transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
			// connectFunc asks each new stream for os_version until it answers.
			if !slices.Contains(req.GetTables(), "os_version") {
				devices.mu.Lock()
				defer devices.mu.Unlock()
				devices.requests[id] = append(devices.requests[id], req)
				for _, opening := range req.GetOpenings() {
					devices.verified[id] = append(devices.verified[id], f.steward.VerifyTableOpening(opening, req.GetSignerManifest()))
				}
			}
			return &transportpb.OsqueryQueryResponse{Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
				TableJson: []byte(`{"columns":["path"],"rows":[["/etc/hosts"]]}`)}
		})
	}
	return devices
}

// asker gives the set raw queries and returns a person of msp-a whose role has it.
func (f *openingFixture) asker(t *testing.T) *Principal {
	t.Helper()
	rec := serve(f.server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, f.setID, "msp-a", roleBody(t, map[string]any{
		"name": "desk", "fact_kinds": []string{"uptime"}, "tables": []string{"uptime"}, "allow_raw": true, "version": f.stored(t).Version})))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	createRoleForTenant(t, f.server, "msp-a", "opened-role", "opened-role")
	require.NoError(t, f.server.rbacManager.SetRoleQuerySet(ctxkeys.WithSystem(context.Background()),
		"opened-role", business.DefaultQuerySetID, f.setID))
	return fqPerson(t, f.server, "file-asker", "msp-a", "opened-role")
}

func TestRawQuery_ReadsAnOpenedTableWhileTheOpenerMayOpenIt(t *testing.T) {
	f := newOpeningFixture(t)
	f.server.fleetQuery = seededFleetQuery(fqDevice("o-msp", "msp-a", "linux"), fqDevice("o-client", "client-1", "linux"),
		fqDevice("o-win", "client-1", "windows"))
	// Another passkey that counts on stewards must not travel with a question.
	createManifestAccount(t, f.server, AccountRequest{Username: "bystander", TenantID: "msp-a", Permissions: []string{OperatorPayloadSignGrant}})
	_, pub := generateSyntheticCredential(t)
	injectSignCredential(t, f.server, "bystander", []byte("bystander-cred"), pub, 0)
	asker := f.asker(t)
	devices := f.connectDevices(t, "o-msp", "o-client", "o-win")

	rec := postRawQuery(t, f.server, asker, rawBySelector(rawFile))
	assert.Equal(t, http.StatusBadRequest, rec.Code, "the table is closed until it is opened: %s", rec.Body.String())

	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	raw := beginOf(t, f.beginCall(t, "shell_history", "raw", f.stored(t).Version))
	assert.True(t, raw.QuerySet.AllowRaw, "the person sees that the set allows raw queries")
	got := answered(t, postRawQuery(t, f.server, asker, rawBySelector(rawFile)))
	assert.Equal(t, map[string]string{"o-msp": "answered", "o-client": "answered", "o-win": "refused"}, got.outcomes())
	assert.Zero(t, devices.count("o-win"), "the table is closed on Windows")
	for _, id := range []string{"o-msp", "o-client"} {
		req := devices.last(t, id)
		require.Len(t, req.GetOpenings(), 1, id)
		assert.Equal(t, "file", req.GetOpenings()[0].GetTable())
		var roster SignedRevocationManifest
		require.NoError(t, json.Unmarshal([]byte(req.GetSignerManifest()), &roster))
		require.Len(t, roster.Manifest.AuthorizedWebAuthnCredentials, 1, "only the passkey of the opening is named")
		assert.Equal(t, f.credID, roster.Manifest.AuthorizedWebAuthnCredentials[0].CredentialID)
		assert.Equal(t, []error{nil}, devices.verified[id], "the steward accepts the opening")
	}
	for _, entry := range auditEntriesByAction(t, f.server, fleetQuestionAction) {
		raw, err := json.Marshal(entry.Details["opened_tables"])
		require.NoError(t, err)
		assert.JSONEq(t, `[{"table":"file","query_set_id":"`+f.setID+`"}]`, string(raw), entry.TenantID)
	}

	kinds := routeCall(t, f.server, asker, http.MethodGet, "/api/v1/query/kinds", nil, "")
	require.Equal(t, http.StatusOK, kinds.Code, kinds.Body.String())
	var listed struct {
		Data fleetQueryKinds `json:"data"`
	}
	require.NoError(t, json.Unmarshal(kinds.Body.Bytes(), &listed))
	at := slices.IndexFunc(listed.Data.RawTables, func(table osquery.RawTable) bool { return table.Name == "file" })
	require.GreaterOrEqual(t, at, 0, kinds.Body.String())
	assert.Equal(t, []string{"darwin", "linux"}, listed.Data.RawTables[at].Platforms)
	assert.Contains(t, listed.Data.RawTables[at].Columns, "path")

	// A query over safe tables carries no opening and no roster.
	answered(t, postRawQuery(t, f.server, asker, rawBySelector(rawUptime)))
	assert.Empty(t, devices.last(t, "o-client").GetOpenings())
	assert.Empty(t, devices.last(t, "o-client").GetSignerManifest())

	opener, err := f.server.getAccount(context.Background(), "opener")
	require.NoError(t, err)
	credentials := opener.Credentials
	before := devices.count("o-client")
	for name, change := range map[string]func(*account){
		"disabled":      func(a *account) { a.Disabled = true },
		"no permission": func(a *account) { a.Permissions = nil },
		"no passkey":    func(a *account) { a.Credentials = nil },
	} {
		f.mutateAccount(t, change)
		rec := postRawQuery(t, f.server, asker, rawBySelector(rawFile))
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, before, devices.count("o-client"), "no device is asked: %s", name)
		f.mutateAccount(t, func(a *account) {
			a.Disabled, a.Permissions, a.Credentials = false, []string{OpenRiskyTableGrant}, credentials
		})
	}
	got = answered(t, postRawQuery(t, f.server, asker, rawBySelector(rawFile)))
	assert.Equal(t, "answered", got.outcomes()["o-client"], "the opening counts again with its opener")
}

// openAsRoot opens the table as a root administrator with a passkey of their own.
func (f *openingFixture) openAsRoot(t *testing.T, table string) *Principal {
	t.Helper()
	createManifestAccount(t, f.server, AccountRequest{Username: "root-opener", RootScope: true})
	priv, pub := generateSyntheticCredential(t)
	injectSignCredential(t, f.server, "root-opener", []byte("root-cred"), pub, 0)
	root := &Principal{ID: accountIDOf(t, f.server, "root-opener"), TenantID: testRootTenantID, GlobalScope: true, Channel: AuthChannelWebCookie}
	begin := beginOf(t, f.callAs(root, "begin", f.setID, table, "root-s", roleBody(t, map[string]any{"version": f.stored(t).Version})))
	rec := f.callAs(root, "finish", f.setID, table, "root-s", webauthntest.Assert(t, priv, []byte("root-cred"), tvRPID, tvOrigin,
		begin.Assertion.Response.Challenge.String(), webauthntest.WithSignCount(1), webauthntest.WithFlags(0x05)).Reader())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return root
}

// The passkey of a root administrator covers every tenant, so no steward can refuse an
// opening outside the tenant of the set: only the controller can.
func TestRawQuery_AnOpeningStaysInTheTenantOfItsSet(t *testing.T) {
	f := newOpeningFixture(t)
	asker := f.asker(t)
	root := f.openAsRoot(t, "file")
	devices := f.connectDevices(t, "o-client", "o-sibling")

	openers := f.server.newOpenerAccounts()
	set, err := f.server.usableOpenings(context.Background(), openers, f.stored(t))
	require.NoError(t, err)
	require.Len(t, set.Openings, 1)
	sql := rawFile
	answer, release, err := f.server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: &queryAsker{accountID: asker.ID, tenantID: testRootTenantID, openers: openers, reach: osquery.NewReach(testRootTenantID,
			[]osquery.RoleReach{{System: true, Set: set, QueryLimit: 1}}, nil)},
		actorType: business.AuditUserTypeHuman, raw: &sql, started: time.Now(),
		devices: []fleet.StewardResult{{ID: "o-client", Hostname: "1", TenantID: "client-1", OS: "linux"},
			{ID: "o-sibling", Hostname: "2", TenantID: "msp-b", OS: "linux"}},
	})
	require.NoError(t, err)
	release()
	assert.Equal(t, osquery.DeviceAnswered, answer.Devices[0].Outcome, answer.Devices[0].Reason)
	assert.Equal(t, osquery.DeviceRefused, answer.Devices[1].Outcome)
	assert.Equal(t, []error{nil}, devices.verified["o-client"])
	assert.Zero(t, devices.count("o-sibling"), "a device outside the tenant of the set gets nothing")

	// The tenant of the set sees the opening and not the person of the tenant above.
	info := f.read(t, "msp-a")
	require.Len(t, info.Openings, 1)
	assert.True(t, info.Openings[0].Usable, info.Openings[0].Reason)
	assert.Empty(t, info.Openings[0].OpenedBy)
	assert.Empty(t, info.Openings[0].OpenedByName)
	info = f.read(t, "") // a caller with the scope of the whole fleet
	require.Len(t, info.Openings, 1)
	assert.Equal(t, root.ID, info.Openings[0].OpenedBy)
	assert.Equal(t, "root-opener", info.Openings[0].OpenedByName)
}

func TestOpenTable_TwoFinishesAtTheSameTime(t *testing.T) {
	f := newOpeningFixture(t)
	tables := []string{"file", "startup_items"}
	finishes := make([]func() *httptest.ResponseRecorder, len(tables))
	person := f.person(t)
	for i, table := range tables {
		sess := "race-" + table
		begin := beginOf(t, f.beginCall(t, table, sess, 1))
		// Without a counter neither assertion looks like a copy of the other.
		body := webauthntest.Assert(t, f.priv, f.credID, tvRPID, tvOrigin, begin.Assertion.Response.Challenge.String(),
			webauthntest.WithSignCount(0), webauthntest.WithFlags(0x05)).Reader()
		finishes[i] = func() *httptest.ResponseRecorder { return f.callAs(person, "finish", f.setID, table, sess, body) }
	}
	recs := make([]*httptest.ResponseRecorder, len(tables))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, finish := range finishes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			recs[i] = finish()
		}()
	}
	close(start)
	wg.Wait()

	won := slices.IndexFunc(recs, func(rec *httptest.ResponseRecorder) bool { return rec.Code == http.StatusOK })
	require.GreaterOrEqual(t, won, 0, "%s / %s", recs[0].Body, recs[1].Body)
	lost := recs[1-won]
	assert.Equal(t, http.StatusConflict, lost.Code, lost.Body.String())
	assert.Equal(t, "VERSION_CONFLICT", codeOf(t, lost))
	stored := f.stored(t)
	assert.EqualValues(t, 2, stored.Version)
	require.Len(t, stored.Openings, 1)
	assert.Equal(t, tables[won], stored.Openings[0].Table)
}

// In a cluster the pending ceremony, with the version of the set, is in the shared store.
func TestOpenTable_CeremonyInACluster(t *testing.T) {
	f := newOpeningFixture(t)
	require.Equal(t, http.StatusOK, f.put(t, "uptime").Code)
	cluster := newClusterFixture(t)
	cluster.join(f.server)

	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	assert.EqualValues(t, 3, f.stored(t).Version)
	requireNoLocalCeremonyState(t, f.server)

	begin := beginOf(t, f.beginCall(t, "startup_items", "stale", 3))
	require.Equal(t, http.StatusOK, f.put(t, "file", "uptime").Code)
	assert.Equal(t, "VERSION_CONFLICT", codeOf(t, f.finishCall(t, "startup_items", "stale", f.assertion(t, begin))))

	begin = beginOf(t, f.beginCall(t, "startup_items", "down", 4))
	down := &failingNonceStore{NonceStore: cluster.nonces, failPut: true, failGet: true}
	f.server.SetNonceStore(down)
	assert.Equal(t, http.StatusServiceUnavailable, f.beginCall(t, "startup_items", "down", 4).Code)
	assert.Equal(t, http.StatusServiceUnavailable, f.finishCall(t, "startup_items", "down", f.assertion(t, begin)).Code)
	assert.Nil(t, f.stored(t).Opening("startup_items"))
}

func TestOpenTable_PartsThatFail(t *testing.T) {
	f := newOpeningFixture(t)
	refused := func(name string, rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		assert.Equal(t, status, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, code, codeOf(t, rec), name)
		assert.Empty(t, f.stored(t).Openings)
	}
	gone := f.person(t)
	gone.ID = "no-such-account"
	refused("deleted account", f.callAs(gone, "begin", f.setID, "file", "s", roleBody(t, map[string]any{"version": 1})),
		http.StatusNotFound, "ACCOUNT_NOT_FOUND")

	beginOf(t, f.beginCall(t, "file", "body", 1))
	refused("unreadable body", f.finishCall(t, "file", "body", iotest.ErrReader(errors.New("connection lost"))),
		http.StatusBadRequest, "INVALID_BODY")

	require.Equal(t, ceremonyOK, f.server.putPayloadSignSession(context.Background(), tableOpeningCeremony.sessionKey("late"),
		&operatorPayloadSignSession{accountID: f.person(t).ID, expires: time.Now().Add(-time.Second), version: 1}))
	refused("expired ceremony", f.finishCall(t, "file", "late", nil), http.StatusBadRequest, "SESSION_EXPIRED")

	begin := beginOf(t, f.beginCall(t, "file", "throttled", 1))
	for range 20 {
		f.server.recordSignFailures("throttled", "")
	}
	refused("throttled", f.finishCall(t, "file", "throttled", f.assertion(t, begin)), http.StatusTooManyRequests, "THROTTLED")

	f.mutateAccount(t, func(a *account) { a.Credentials = nil })
	refused("no passkey", f.beginCall(t, "file", "s", 1), http.StatusConflict, "NO_CREDENTIALS")

	f.server.SetWebAuthn(nil)
	refused("begin without WebAuthn", f.beginCall(t, "file", "s", 1), http.StatusServiceUnavailable, "WEBAUTHN_NOT_CONFIGURED")
	refused("finish without WebAuthn", f.finishCall(t, "file", "s", nil), http.StatusServiceUnavailable, "WEBAUTHN_NOT_CONFIGURED")
}
