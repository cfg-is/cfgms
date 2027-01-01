// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Raw queries (Issue #6542), with the real RBAC manager, the real stores, the real
// query check and real query streams.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/fleet"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	rawUptime = "SELECT days, hours FROM uptime"
	rawUsers  = "SELECT username FROM users"
	rawDebs   = "SELECT name, version FROM deb_packages"
)

// rawServer is a server with a person of the first MSP whose role allows raw queries over
// the tables. No device may be asked before the test gives the server a dispatcher.
func rawServer(t *testing.T, name string, tables []string, devices ...fleet.StewardData) (*Server, *Principal) {
	t.Helper()
	server := askerServer(t)
	server.fleetQuery = seededFleetQuery(devices...)
	server.SetOsqueryDispatcher(silentDispatcher{t})
	askingRole(t, server, asMSPA, "role-"+name, 200, true, tables...)
	return server, fqPerson(t, server, name, asMSPA, "role-"+name)
}

// postRawQuery sends the request through the whole router.
func postRawQuery(t *testing.T, server *Server, p *Principal, body any) *httptest.ResponseRecorder {
	t.Helper()
	return routeCall(t, server, p, http.MethodPost, "/api/v1/query/raw", body, "osquery:execute")
}

func rawBySelector(sql string) fleetRawQueryRequest {
	return fleetRawQueryRequest{SQL: sql, Selector: "all"}
}

func rawByIDs(sql string, ids ...string) fleetRawQueryRequest {
	return fleetRawQueryRequest{SQL: sql, Devices: ids}
}

// assertNothingAsked says that a refused query left no audit record and holds no place.
func assertNothingAsked(t *testing.T, server *Server) {
	t.Helper()
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))
	assertNoPlaces(t, server)
}

func assertNoPlaces(t *testing.T, server *Server) {
	t.Helper()
	assert.Zero(t, server.osqueryQuestions.Load())
	assert.Zero(t, server.rawQuestions.Taken())
}

// rawDevices are connected devices that keep what they were asked.
type rawDevices struct {
	streams *osqueryStreams
	mu      sync.Mutex
	asked   map[string][]string
}

func newRawDevices(t *testing.T, server *Server) *rawDevices {
	t.Helper()
	devices := &rawDevices{streams: newOsqueryStreams(t), asked: map[string][]string{}}
	server.SetOsqueryDispatcher(devices.streams.handler)
	return devices
}

// connect opens the stream of a device that answers with the table. before runs when a
// query of the test comes in.
func (d *rawDevices) connect(t *testing.T, id, table string, before func()) {
	t.Helper()
	d.streams.connectFunc(t, id, func(req *transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
		// connectFunc asks each new stream for os_version until it answers.
		if !strings.Contains(req.GetSql(), "os_version") {
			if before != nil {
				before()
			}
			d.mu.Lock()
			d.asked[id] = append(d.asked[id], req.GetSql()+" | "+strings.Join(req.GetTables(), ","))
			d.mu.Unlock()
		}
		return &transportpb.OsqueryQueryResponse{Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE, TableJson: []byte(table)}
	})
}

func (d *rawDevices) all() map[string][]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.asked
}

const rawRow = `{"columns":["days","hours"],"rows":[["3","1"]]}`

func TestRawQuery_AnswersOverRealStreams(t *testing.T) {
	server, person := rawServer(t, "rq-answer", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"),
		fqDevice("r-b", qaClient, "windows"), fqDevice("r-off", asMSPA, "linux"), fqDevice("r-unknown", asMSPA, ""),
		fqDevice("r-sibling", asMSPB, "linux"))
	devices := newRawDevices(t, server)
	var stored []*business.AuditEntry
	devices.connect(t, "r-a", rawRow, func() {
		entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{})
		assert.NoError(t, err)
		stored = slices.DeleteFunc(entries, func(e *business.AuditEntry) bool { return e.Action != fleetQuestionAction })
		assert.EqualValues(t, 1, server.osqueryQuestions.Load(), "a raw query takes a live place")
		assert.Equal(t, 1, server.rawQuestions.Taken(), "and a raw one")
	})
	devices.connect(t, "r-b", `{"columns":["hours","extra"],"rows":[["7","x"]]}`, nil)
	devices.connect(t, "r-sibling", rawRow, nil)

	rec := postRawQuery(t, server, person, rawBySelector("SELECT days,\n hours FROM uptime"))
	got := answered(t, rec)
	assert.Equal(t, "raw", got.Kind)
	assert.Equal(t, "live", got.Source)
	assert.Equal(t, []string{"days", "hours", "extra"}, got.Columns, "the union, in the order of the entries")
	assert.Equal(t, map[string]string{"r-a": "answered", "r-b": "answered", "r-off": "not_reached", "r-unknown": "not_available"}, got.outcomes())
	assert.Equal(t, []map[string]string{{"days": "3", "hours": "1"}}, got.Devices[0].Rows)
	assert.Equal(t, []map[string]string{{"hours": "7", "extra": "x"}}, got.Devices[1].Rows, "a device has its own columns")
	assert.NotContains(t, rec.Body.String(), "r-sibling")
	assert.Equal(t, map[string][]string{"r-a": {rawUptimeSent}, "r-b": {rawUptimeSent}}, devices.all())
	assertNoPlaces(t, server)

	require.Len(t, stored, 2, "both records are stored before a device is asked")
	counts := map[string]any{}
	for _, e := range stored {
		counts[e.TenantID] = e.Details["device_count"]
		assert.Equal(t, person.ID, e.UserID)
		assert.Equal(t, "raw_query", e.ResourceType)
		assert.Equal(t, "raw", e.Details["kind"])
		assert.Equal(t, "live", e.Details["source"])
		assert.Equal(t, []any{"SELECT days , hours FROM uptime"}, e.Details["query"])
		assert.Equal(t, false, e.Details["query_redacted"])
		assert.Equal(t, []any{"uptime"}, e.Details["tables"])
		assert.Equal(t, "/api/v1/query/raw", e.Path)
	}
	assert.EqualValues(t, 3, counts[asMSPA])
	assert.EqualValues(t, 1, counts[qaClient])

	got = answered(t, postRawQuery(t, server, person, rawByIDs(rawUptime, "r-off", "r-sibling", "no-such")))
	assert.Equal(t, []string{"r-off"}, got.ids())
	assert.Equal(t, 2, got.Summary.UnknownIDs)
	assert.Equal(t, []string{}, got.Columns)
	assert.NotContains(t, devices.all(), "r-sibling")
}

const rawUptimeSent = "SELECT days , hours FROM uptime | uptime"

func TestRawQuery_ATableOutsideTheSetIsRefused(t *testing.T) {
	t.Parallel()
	server, person := rawServer(t, "rq-outside", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"),
		fqDevice("r-w", qaClient, "windows"), fqDevice("r-unknown", asMSPA, ""))
	for name, c := range map[string]struct{ sql, reason string }{
		"another table": {rawUsers, "the table users is not in your set of tables"},
		"joined":        {"SELECT 1 FROM uptime CROSS JOIN users", "the table users is not in your set of tables"},
		"in a subquery": {"SELECT days FROM uptime WHERE EXISTS (SELECT 1 FROM users)", "the table users is not in your set of tables"},
		"a risky table": {"SELECT path FROM file", "the table file is"},
		"not a SELECT":  {"DELETE FROM uptime", "must start with SELECT"},
		"empty":         {"", "must have 1 to 8192 bytes"},
		"too long":      {rawUptime + strings.Repeat(" ", 8192), "must have 1 to 8192 bytes"},
	} {
		for target, req := range map[string]fleetRawQueryRequest{
			"every device":     rawBySelector(c.sql),
			"unknown platform": rawByIDs(c.sql, "r-unknown"),
			"no device":        rawByIDs(c.sql, "no-such"),
		} {
			rec := postRawQuery(t, server, person, req)
			refusedWith(t, rec, http.StatusBadRequest, "QUERY_REFUSED")
			assert.Contains(t, rec.Body.String(), c.reason, "%s, %s", name, target)
		}
	}
	assertNothingAsked(t, server)
}

func TestRawQuery_ASetWithoutRawAddsNoTable(t *testing.T) {
	server, person := rawServer(t, "rq-both", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"))
	askingRole(t, server, asMSPA, "rq-noraw", 200, false, "users")
	both := fqPerson(t, server, "rq-both-roles", asMSPA, "role-rq-both", "rq-noraw")
	require.Contains(t, grantOf(t, server, both, asMSPA).Tables, "users")

	rec := postRawQuery(t, server, both, rawBySelector(rawUsers))
	refusedWith(t, rec, http.StatusBadRequest, "QUERY_REFUSED")
	assert.Contains(t, rec.Body.String(), "the table users is not in your set of tables")

	// Without a set that allows raw queries the query is not even checked.
	none := fqPerson(t, server, "rq-noraw-only", asMSPA, "rq-noraw")
	for _, req := range []fleetRawQueryRequest{rawBySelector(rawUsers), rawByIDs(rawUsers, "no-such"), rawBySelector("")} {
		refusedWith(t, postRawQuery(t, server, none, req), http.StatusForbidden, "RAW_NOT_ALLOWED")
	}
	assertNothingAsked(t, server)

	newRawDevices(t, server).connect(t, "r-a", rawRow, nil)
	assert.Equal(t, 1, answered(t, postRawQuery(t, server, person, rawBySelector(rawUptime))).Summary.WithRows)
}

func TestRawQuery_AnAgentAccountIsAnswered(t *testing.T) {
	server, _ := rawServer(t, "rq-agent-role", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"))
	newRawDevices(t, server).connect(t, "r-a", rawRow, nil)
	agent := fqPerson(t, server, "rq-agent", asMSPA, "role-rq-agent-role")
	acct, err := server.loadAccountByIDFresh(context.Background(), agent.ID)
	require.NoError(t, err)
	acct.AllowSoftwareAuthenticator = true
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	agent.Channel, agent.ImplicitAdmin, agent.Permissions = AuthChannelCfgBearer, false, []string{"osquery:execute"}

	got := answered(t, postRawQuery(t, server, agent, rawBySelector(rawUptime)))
	assert.Equal(t, map[string]string{"r-a": "answered"}, got.outcomes())
}

func TestRawQuery_KeysAndScriptsAreRefused(t *testing.T) {
	server, person := rawServer(t, "rq-channels", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"))
	require.NotEmpty(t, grantOf(t, server, person, asMSPA).RawTables)
	for channel, code := range map[AuthChannel]string{
		AuthChannelAPIKey: "CALLER_CANNOT_ASK", AuthChannelAutomationGrant: "CALLER_CANNOT_ASK",
		AuthChannelUnknown: "CALLER_CANNOT_ASK", AuthChannelRelay: "SCRIPT_CANNOT_ASK",
	} {
		caller := *person
		caller.Channel = channel
		raw, err := json.Marshal(rawBySelector(rawUptime))
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		server.handleFleetRawQuery(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/query/raw", bytes.NewReader(raw)), &caller))
		refusedWith(t, rec, http.StatusForbidden, code)
	}

	// A stored key with the permission does not pass the route either.
	key := NewTestKey(t, server, []string{"osquery:execute"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/query/raw", strings.NewReader(`{"sql":"`+rawUptime+`","selector":"all"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assertNothingAsked(t, server)
}

// An account holds roles of its own tenant only, so the reach that differs between the
// tenants of one query is built here.
func TestRawQuery_EachDeviceIsCheckedWithTheTablesOfItsTenant(t *testing.T) {
	server, person := rawServer(t, "rq-tenants", []string{"uptime"})
	devices := newRawDevices(t, server)
	for _, id := range []string{"t-msp", "t-client", "t-sibling"} {
		devices.connect(t, id, rawRow, nil)
	}
	rawSet := func(tables ...string) *business.QuerySet { return &business.QuerySet{Tables: tables, AllowRaw: true} }
	asker := &queryAsker{accountID: person.ID, tenantID: asMSPA, reach: stewardosquery.NewReach(testRootTenantID, []stewardosquery.RoleReach{
		{TenantID: asMSPA, Set: rawSet("uptime"), QueryLimit: 1},
		{TenantID: qaClient, Set: rawSet("users"), QueryLimit: 1},
		{TenantID: asMSPB, Set: &business.QuerySet{Tables: []string{"uptime", "users"}}, QueryLimit: 1},
	})}
	ask := func(sql string) (*stewardosquery.FleetAnswer, error) {
		answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
			asker: asker, actorType: business.AuditUserTypeHuman, raw: &sql, started: time.Now(),
			devices: []fleet.StewardResult{{ID: "t-msp", Hostname: "1", TenantID: asMSPA, OS: "linux"},
				{ID: "t-client", Hostname: "2", TenantID: qaClient, OS: "linux"},
				{ID: "t-sibling", Hostname: "3", TenantID: asMSPB, OS: "linux"}},
		})
		if err == nil {
			release()
		}
		return answer, err
	}
	const notInSet = "query refused: the table users is not in your set of tables"

	answer, err := ask(rawUsers)
	require.NoError(t, err)
	require.Len(t, answer.Devices, 3)
	assert.Equal(t, stewardosquery.DeviceRefused, answer.Devices[0].Outcome)
	assert.Equal(t, notInSet, answer.Devices[0].Reason)
	assert.Equal(t, stewardosquery.DeviceAnswered, answer.Devices[1].Outcome)
	assert.Equal(t, stewardosquery.DeviceRefused, answer.Devices[2].Outcome)
	assert.Equal(t, errRawNotAllowed.Error(), answer.Devices[2].Reason, "its set does not allow raw queries")
	assert.Equal(t, 2, answer.Summary.Refused)
	assert.Equal(t, map[string][]string{"t-client": {rawUsers + " | users"}}, devices.all())

	// The client has the tables of both roles, the MSP only its own.
	answer, err = ask("SELECT 1 FROM users CROSS JOIN uptime")
	require.NoError(t, err)
	assert.Equal(t, notInSet, answer.Devices[0].Reason)
	assert.Equal(t, stewardosquery.DeviceAnswered, answer.Devices[1].Outcome)
	assert.Len(t, devices.all(), 1, "only the client's device was asked")

	_, err = ask("SELECT name FROM processes")
	assert.ErrorIs(t, err, osquerymodule.ErrQueryRefused)
	assertNoPlaces(t, server)
}

func TestRawQuery_ATableOfOnePlatform(t *testing.T) {
	server, person := rawServer(t, "rq-platform", []string{"deb_packages"},
		fqDevice("p-linux", asMSPA, "linux"), fqDevice("p-win", asMSPA, "windows"))
	devices := newRawDevices(t, server)
	devices.connect(t, "p-linux", `{"columns":["name","version"],"rows":[["a","1"]]}`, nil)
	devices.connect(t, "p-win", rawRow, nil)

	got := answered(t, postRawQuery(t, server, person, rawBySelector(rawDebs)))
	assert.Equal(t, map[string]string{"p-linux": "answered", "p-win": "refused"}, got.outcomes())
	assert.Equal(t, "query refused: the table deb_packages does not exist on windows", got.Devices[1].Reason)
	assert.NotContains(t, devices.all(), "p-win")

	refusedWith(t, postRawQuery(t, server, person, rawByIDs(rawDebs, "p-win")), http.StatusBadRequest, "QUERY_REFUSED")
}

// A device for which this node could not check the query is not refused, so the audit
// record does not name it among the refused ones, and its answer is failed.
func TestRawQuery_ACheckThatCouldNotBeMade(t *testing.T) {
	devices := []fleet.StewardResult{{ID: "c-failed"}, {ID: "c-refused"}, {ID: "c-unknown"}, {ID: "c-good"}}
	query, err := osquerymodule.CheckQuery("linux", []string{"uptime"}, rawUptime)
	require.NoError(t, err)
	checks := []stewardosquery.QueryCheck{{Err: osquerymodule.ErrCheckFailed}, {Err: osquerymodule.ErrQueryRefused},
		{Err: stewardosquery.ErrPlatformUnknown}, {Query: query}}

	prepared := splitRawDevices(devices, checks, query)

	assert.Equal(t, []fleet.StewardResult{devices[0], devices[2], devices[3]}, prepared.devices)
	assert.Equal(t, []stewardosquery.QueryCheck{checks[0], checks[2], checks[3]}, prepared.checks)
	require.Len(t, prepared.refused, 1)
	assert.Equal(t, stewardosquery.DeviceRefused, prepared.refused[0].Outcome)
	assert.Same(t, query, prepared.query)
	var entry stewardosquery.DeviceAnswer
	entry.SetLive(stewardosquery.Question{}, nil, checks[0].Err, time.Now())
	assert.Equal(t, stewardosquery.DeviceFailed, entry.Outcome)
	assert.Equal(t, "the query could not be checked, try again", entry.Reason)

	server, _ := rawServer(t, "rq-unchecked", []string{"uptime"})
	rec := httptest.NewRecorder()
	server.writeFleetQueryError(rec, osquerymodule.ErrCheckFailed)
	refusedWith(t, rec, http.StatusServiceUnavailable, "QUERY_NOT_CHECKED")
}

func TestRawQuery_ARootCallerNeedsACrossing(t *testing.T) {
	server, _ := rawServer(t, "rq-below-root", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"))
	wireCrossingStore(t, server)
	askingRole(t, server, testRootTenantID, "rq-root", 200, true, "uptime")
	root := fqPerson(t, server, "rq-root-person", testRootTenantID, "rq-root")
	root.RootScoped, root.GlobalScope = true, true
	ask := func() *httptest.ResponseRecorder {
		raw, err := json.Marshal(rawByIDs(rawUptime, "r-a"))
		require.NoError(t, err)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/query/raw", bytes.NewReader(raw))
		r = r.WithContext(context.WithValue(context.WithValue(r.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope()),
			principalContextKey, root))
		rec := httptest.NewRecorder()
		server.handleFleetRawQuery(rec, r)
		return rec
	}
	rec := ask()
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assertNothingAsked(t, server)

	newRawDevices(t, server).connect(t, "r-a", rawRow, nil)
	grantCrossing(t, server, root.ID, asMSPA)
	assert.Equal(t, map[string]string{"r-a": "answered"}, answered(t, ask()).outcomes())
}

func TestRawQuery_NothingIsAskedWithoutAPlaceOrTheAuditRecord(t *testing.T) {
	server, person := rawServer(t, "rq-busy", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"))
	server.osqueryQuestions.Store(maxLiveOsqueryQuestions)
	refusedWith(t, postRawQuery(t, server, person, rawBySelector(rawUptime)), http.StatusServiceUnavailable, "QUERY_BUSY")
	assert.EqualValues(t, maxLiveOsqueryQuestions, server.osqueryQuestions.Load())
	assert.Zero(t, server.rawQuestions.Taken(), "without a live place it holds no raw one")
	refusedWith(t, postRawQuery(t, server, person, rawBySelector("SELECT * FROM no_such_table")), http.StatusServiceUnavailable, "QUERY_BUSY")
	server.osqueryQuestions.Store(0)
	refusedWith(t, postRawQuery(t, server, person, rawBySelector("SELECT * FROM no_such_table")), http.StatusBadRequest, "QUERY_REFUSED")
	assertNothingAsked(t, server)

	require.NoError(t, server.auditManager.Stop(context.Background()))
	raw, err := json.Marshal(rawBySelector(rawUptime))
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	server.handleFleetRawQuery(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/query/raw", bytes.NewReader(raw)), person))
	refusedWith(t, rec, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE")
	assertNoPlaces(t, server)
}

func TestRawQuery_TheAuditRecordKeepsTheWholeQuery(t *testing.T) {
	server, person := rawServer(t, "rq-long", []string{"uptime"})
	// The white space at the start is not in the record.
	rest := "days AS token FROM uptime WHERE days IN ( " + strings.Repeat("'"+strings.Repeat("x", 50)+"' , ", 60) +
		"'password=abc' ) GROUP BY days HAVING token = 1 AND hours > 2"
	answered(t, postRawQuery(t, server, person, rawByIDs("SELECT"+strings.Repeat(" ", 3000)+rest, "no-such")))
	entries := auditEntriesByAction(t, server, fleetQuestionAction)
	require.Len(t, entries, 1)
	var text strings.Builder
	for _, part := range entries[0].Details["query"].([]any) {
		text.WriteString(part.(string))
	}
	assert.Equal(t, strings.Replace("SELECT "+rest, "password=abc", "password=[REDACTED]", 1), text.String())
	assert.Equal(t, true, entries[0].Details["query_redacted"])
	assert.NotContains(t, entries[0].Details, "query_cut")
	assert.Equal(t, []any{"uptime"}, entries[0].Details["tables"])
}

// Slow raw queries leave places for other accounts and for the fact kinds.
func TestRawQuery_HoldsOnlyAFewLivePlaces(t *testing.T) {
	server, person := rawServer(t, "rq-slow", []string{"uptime"}, fqDevice("r-slow", asMSPA, "linux"), fqDevice("r-off", asMSPA, "linux"))
	askingKinds(t, server, asMSPA, "rq-slow-kinds", 200, "uptime")
	others := []*Principal{fqPerson(t, server, "rq-slow-2", asMSPA, "role-rq-slow"), fqPerson(t, server, "rq-slow-3", asMSPA, "role-rq-slow")}
	kinds := fqPerson(t, server, "rq-slow-kind", asMSPA, "rq-slow-kinds")
	arrived, answer := make(chan struct{}, maxLiveOsqueryQuestions), make(chan struct{})
	newRawDevices(t, server).connect(t, "r-slow", rawRow, func() {
		arrived <- struct{}{}
		<-answer
	})
	slow := make(chan *stewardosquery.FleetAnswer, maxLiveOsqueryQuestions)
	hold := func(p *Principal) {
		asker, sql := askerOf(t, server, p), rawUptime
		go func() {
			got, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
				asker: asker, actorType: business.AuditUserTypeHuman, raw: &sql, started: time.Now(),
				devices: []fleet.StewardResult{{ID: "r-slow", TenantID: asMSPA, OS: "linux"}},
			})
			if assert.NoError(t, err) {
				release()
			}
			slow <- got
		}()
	}
	const ownLimit = "You already have 2 raw queries running on this controller, the most for one account; " +
		"wait until one of them has ended, then try again"
	const nodeLimit = "Too many questions are running on this controller, try again in a few seconds"
	busy := func(p *Principal, message string) {
		t.Helper()
		rec := postRawQuery(t, server, p, rawByIDs(rawUptime, "r-off"))
		refusedWith(t, rec, http.StatusServiceUnavailable, "QUERY_BUSY")
		assert.Contains(t, rec.Body.String(), message)
	}

	hold(person)
	hold(person)
	require.Eventually(t, func() bool { return server.rawQuestions.Taken() == 2 }, 30*time.Second, time.Millisecond)
	busy(person, ownLimit)
	answered(t, postRawQuery(t, server, others[0], rawByIDs(rawUptime, "r-off")))
	hold(others[0])
	hold(others[1])
	require.Eventually(t, func() bool { return server.rawQuestions.Taken() == 4 }, 30*time.Second, time.Millisecond)
	busy(others[1], nodeLimit)
	busy(person, ownLimit)
	answered(t, postFleetQuery(t, server, kinds, byIDs("uptime", []string{"r-off"})))
	assert.EqualValues(t, 4, server.osqueryQuestions.Load())

	<-arrived
	close(answer)
	for range 4 {
		<-slow
	}
	assertNoPlaces(t, server)
	answered(t, postRawQuery(t, server, person, rawByIDs(rawUptime, "r-off")))
}

func TestRawQuery_APanicGivesThePlacesBack(t *testing.T) {
	server, person := rawServer(t, "rq-panic", []string{"uptime"})
	sql := rawUptime
	assert.Panics(t, func() {
		_, _, _ = server.answerFleetQuestion(context.Background(), fleetQuestion{
			asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, raw: &sql,
			devices: []fleet.StewardResult{{ID: "r-a", TenantID: asMSPA, OS: "linux"}}, started: time.Now(),
			origin: func(*audit.AuditEventBuilder) { panic("of the test") },
		})
	})
	assertNoPlaces(t, server)
}

func TestRawQuery_BadBodies(t *testing.T) {
	server, person := rawServer(t, "rq-bodies", []string{"uptime"}, fqDevice("r-a", asMSPA, "linux"))
	many := slices.Repeat([]string{"d"}, maxQuestionDevices+1)
	encoded, err := json.Marshal(rawByIDs(rawUptime, many...))
	require.NoError(t, err)
	for name, c := range map[string]struct{ body, code string }{
		"not json":     {`{`, "INVALID_JSON"},
		"a kind":       {`{"sql":"x","kind":"os","selector":"all"}`, "INVALID_JSON"},
		"two objects":  {`{"sql":"x","selector":"all"}{}`, "INVALID_JSON"},
		"large":        {`{"selector":"all","sql":"` + strings.Repeat("a", fleetQueryMaxBody) + `"}`, "INVALID_JSON"},
		"both targets": {`{"sql":"x","selector":"all","devices":["r-a"]}`, "INVALID_TARGET"},
		"no target":    {`{"sql":"x"}`, "INVALID_TARGET"},
		"too many":     {string(encoded), "INVALID_TARGET"},
		"bad selector": {`{"sql":"x","selector":"nonsense:::"}`, "INVALID_SELECTOR"},
	} {
		rec := httptest.NewRecorder()
		server.handleFleetRawQuery(rec, withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/query/raw", strings.NewReader(c.body)), person))
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, c.code, errorCode(t, rec), name)
	}
	// "raw" is no fact kind.
	refusedWith(t, postFleetQuery(t, server, person, byIDs(stewardosquery.RawKind, []string{"r-a"})),
		http.StatusBadRequest, "INVALID_QUESTION")
	assertNothingAsked(t, server)
}

func TestRawQuery_CountsForTheLimitAndTheAlarm(t *testing.T) {
	t.Parallel()
	server := askerServer(t)
	server.fleetQuery = seededFleetQuery(fqDevice("r-a", asMSPA, "linux"), fqDevice("r-b", asMSPA, "linux"))
	server.SetOsqueryDispatcher(silentDispatcher{t})
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	askingRole(t, server, asMSPA, "rq-two", 2, true, "uptime")
	person := fqPerson(t, server, "rq-counted", asMSPA, "rq-two")
	asker := askerOf(t, server, person)
	prefill(t, counters, measureQuestions, asker, 9) // the line is 10
	prefill(t, counters, measureDevices, asker, 1997)

	refusedWith(t, postRawQuery(t, server, person, rawBySelector(rawUsers)), http.StatusBadRequest, "QUERY_REFUSED")
	assert.Empty(t, questionAlarms(t, server, asMSPA), "at both lines there is no alarm")
	refusedWith(t, postRawQuery(t, server, person, rawBySelector(rawUsers)), http.StatusBadRequest, "QUERY_REFUSED")
	rec := postRawQuery(t, server, person, rawBySelector(rawUsers))
	refusedWith(t, rec, http.StatusTooManyRequests, "QUERY_LIMIT_REACHED")
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))

	counts := map[any]any{}
	for _, alarm := range questionAlarms(t, server, asMSPA) {
		counts[alarm.Details["measure"]] = alarm.Details["count"]
	}
	assert.Equal(t, map[any]any{measureQuestions: 11.0, measureDevices: 2001.0}, counts)
}

func TestRawQuery_KindsListTheRawTables(t *testing.T) {
	t.Parallel()
	server, person := rawServer(t, "rq-kinds", []string{"uptime", "npm_packages"})
	askingRole(t, server, asMSPA, "rq-kinds-noraw", 200, false, "users")
	both := fqPerson(t, server, "rq-kinds-both", asMSPA, "role-rq-kinds", "rq-kinds-noraw")
	none := fqPerson(t, server, "rq-kinds-none", asMSPA, "rq-kinds-noraw")
	kinds := func(p *Principal) (raw bool, tables []stewardosquery.RawTable, body string) {
		rec := routeCall(t, server, p, http.MethodGet, "/api/v1/query/kinds", nil, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got struct {
			Data fleetQueryKinds `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		return got.Data.Raw, got.Data.RawTables, rec.Body.String()
	}
	for _, p := range []*Principal{person, both} {
		raw, tables, _ := kinds(p)
		assert.True(t, raw)
		require.Len(t, tables, 2)
		assert.Equal(t, "npm_packages", tables[0].Name)
		assert.Equal(t, []string{"darwin", "linux"}, tables[0].Platforms)
		assert.Equal(t, stewardosquery.RawTable{Name: "uptime", Platforms: []string{"darwin", "linux", "windows"},
			Columns: []string{"days", "hours", "minutes", "seconds", "total_seconds"}}, tables[1])
	}
	raw, _, body := kinds(none)
	assert.False(t, raw)
	assert.Contains(t, body, `"raw_tables":[]`)
}
