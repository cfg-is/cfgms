// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Questions about the fleet (Issue #6542), with the real RBAC manager, the real
// stores and real query streams.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/fleet"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	stewarddna "github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// silentDispatcher fails the test when a question reaches a steward.
type silentDispatcher struct{ t *testing.T }

func (d silentDispatcher) QuerySteward(_ context.Context, stewardID string, _ *osquerymodule.CheckedQuery, _ *stewardosquery.Budget) (*stewardosquery.Answer, error) {
	d.t.Errorf("a steward was asked: %s", stewardID)
	return nil, stewardosquery.ErrStewardNotConnected
}

var fqKinds = []string{"os", "custom_properties", "uptime", "patches", "services"}

// askingKinds stores a role of tenantID whose query set holds the fact kinds.
func askingKinds(t *testing.T, server *Server, tenantID, roleID string, limit int32, kinds ...string) {
	t.Helper()
	var tables []string
	for _, name := range kinds {
		kind, err := stewardosquery.LookupFactKind(name)
		require.NoError(t, err)
		tables = append(tables, kind.Tables()...)
	}
	slices.Sort(tables)
	now := time.Now().UTC()
	set := &business.QuerySet{ID: "set-" + roleID, TenantID: tenantID, Name: "set " + roleID, FactKinds: kinds,
		Tables: slices.Compact(tables), Version: 1, CreatedAt: now, UpdatedAt: now}
	ctx := ctxkeys.WithSystem(context.Background())
	require.NoError(t, server.rbacManager.GetRBACStore().StoreQuerySet(ctx, set))
	createRoleForTenant(t, server, tenantID, roleID, roleID)
	require.NoError(t, server.rbacManager.SetRoleQuerySet(ctx, roleID, business.DefaultQuerySetID, set.ID))
	if limit != business.DefaultQueryLimit {
		require.NoError(t, server.rbacManager.SetRoleQueryLimit(ctx, roleID, business.DefaultQueryLimit, limit))
	}
}

func fqDevice(id, tenantID, platform string) fleet.StewardData {
	attrs := map[string]string{"hostname": "host-" + id}
	if platform != "" {
		attrs["os"] = platform
	}
	return fleet.StewardData{ID: id, TenantID: tenantID, Status: "online",
		LastHeartbeat: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), DNAAttributes: attrs}
}

// fqServer is a server with a person of the first MSP who may ask fqKinds.
func fqServer(t *testing.T, devices ...fleet.StewardData) (*Server, *Principal) {
	t.Helper()
	server := askerServer(t)
	server.fleetQuery = seededFleetQuery(devices...)
	server.SetOsqueryDispatcher(silentDispatcher{t})
	askingKinds(t, server, asMSPA, "fq-role", 200, fqKinds...)
	return server, fqPerson(t, server, "fq-person", asMSPA, "fq-role")
}

func fqPerson(t *testing.T, server *Server, name, tenantID string, roleIDs ...string) *Principal {
	t.Helper()
	p := askingAccount(t, server, name, tenantID, roleIDs...)
	strong := osqueryStrongPrincipal()
	p.Assurance, p.CertSerial, p.ImplicitAdmin = strong.Assurance, strong.CertSerial, true
	return p
}

// fqStored gives the server a real DNA store and tag store.
func fqStored(t *testing.T, server *Server, facts map[string]map[string]string, tags map[string][]string) *fleetStorage.Manager {
	t.Helper()
	cfg := fleetStorage.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.EnableDeduplication = false
	storage, err := fleetStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	server.controllerService = service.NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	for id, attrs := range facts {
		fragments, envelopes, err := stewarddna.PartitionHostFacts(attrs, entitygraphtypes.DefaultTaxonomy(), nil)
		require.NoError(t, err)
		require.NoError(t, storage.Store(context.Background(), id,
			&common.DNA{Id: id, Fragments: fragments, Envelopes: envelopes}, nil))
	}
	store, err := tagstore.NewFromDSN("file:"+filepath.Join(t.TempDir(), "tags.db"), logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, store.Initialize(context.Background()))
	t.Cleanup(func() { _ = store.Close() })
	for id, list := range tags {
		require.NoError(t, store.Set(context.Background(), id, list))
	}
	server.controllerService.SetTagStore(store)
	return storage
}

func postFleetQuery(t *testing.T, server *Server, p *Principal, body any) *httptest.ResponseRecorder {
	t.Helper()
	encoded, ok := body.(string)
	if !ok {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		encoded = string(raw)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/query", bytes.NewReader([]byte(encoded)))
	req = req.WithContext(context.WithValue(withCallerTenant(req.Context(), p.TenantID), principalContextKey, p))
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, server, p.ID, req, "osquery:execute"))
	rec := httptest.NewRecorder()
	server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleFleetQuery)).ServeHTTP(rec, req)
	return rec
}

type fqDeviceAnswer struct {
	DeviceID   string              `json:"device_id"`
	Hostname   string              `json:"hostname"`
	TenantID   string              `json:"tenant_id"`
	Outcome    string              `json:"outcome"`
	Source     string              `json:"source"`
	ObservedAt *time.Time          `json:"observed_at"`
	LastSeen   *time.Time          `json:"last_seen"`
	Reason     string              `json:"reason"`
	Rows       []map[string]string `json:"rows"`
}

type fqAnswer struct {
	Kind    string                      `json:"kind"`
	Source  string                      `json:"source"`
	Columns []string                    `json:"columns"`
	AskedAt time.Time                   `json:"asked_at"`
	Summary stewardosquery.FleetSummary `json:"summary"`
	Devices []fqDeviceAnswer            `json:"devices"`
	Notes   []string                    `json:"notes"`
}

func (a fqAnswer) ids() []string {
	ids := []string{}
	for _, d := range a.Devices {
		ids = append(ids, d.DeviceID)
	}
	return ids
}

func (a fqAnswer) outcomes() map[string]string {
	outcomes := map[string]string{}
	for _, d := range a.Devices {
		outcomes[d.DeviceID] = d.Outcome
	}
	return outcomes
}

func answered(t *testing.T, rec *httptest.ResponseRecorder) fqAnswer {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Data fqAnswer `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	s := body.Data.Summary
	assert.Equal(t, len(body.Data.Devices), s.Devices)
	assert.Equal(t, s.Devices, s.Answered+s.Partial+s.NotReached+s.NotAvailable+s.NoData+s.Failed+s.Refused)
	return body.Data
}

func refusedWith(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	require.Equal(t, status, rec.Code, rec.Body.String())
	assert.Equal(t, code, errorCode(t, rec), rec.Body.String())
}

func byIDs(kind string, ids []string, filters ...fleetQueryFilter) fleetQueryRequest {
	return fleetQueryRequest{Kind: kind, Devices: ids, Filters: filters}
}

func TestFleetQuery_StoredFactsWithoutAskingAnyDevice(t *testing.T) {
	t.Parallel()
	offline := fqDevice("d-off", qaClient, "linux")
	offline.Status = "offline"
	server, person := fqServer(t, fqDevice("d-a", asMSPA, "linux"), offline,
		fqDevice("d-none", asMSPA, "linux"), fqDevice("d-bad", asMSPA, "linux"))
	fqStored(t, server, map[string]map[string]string{
		"d-a":   {"os": "linux", "os_name": "Distro", "hostname": "host-d-a"},
		"d-off": {"os": "linux", "os_name": "Other", "hostname": "host-d-off"},
	}, map[string][]string{"d-a": {"prod", "db"}, "d-off": {}})

	got := answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "os", Selector: "all"}))
	assert.Equal(t, "stored", got.Source)
	assert.Contains(t, got.Columns, "name")
	assert.Equal(t, []string{"d-a", "d-bad", "d-none", "d-off"}, got.ids(), "ordered by hostname")
	assert.Equal(t, map[string]string{"d-a": "answered", "d-bad": "no_data", "d-none": "no_data", "d-off": "answered"}, got.outcomes())
	assert.Equal(t, 2, got.Summary.WithRows)
	off := got.Devices[3]
	require.NotNil(t, off.ObservedAt)
	require.NotNil(t, off.LastSeen)
	assert.Equal(t, "Other", off.Rows[0]["name"])

	name := fleetQueryFilter{Column: "name", Op: "equals", Value: "distro"}
	got = answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "os", Selector: "all",
		Filters: []fleetQueryFilter{name}}))
	assert.Equal(t, 1, got.Summary.WithRows)
	assert.Equal(t, 2, got.Summary.Answered, "a device with no matching row has answered")

	// Narrowing: the ids of the last answer, with one more filter.
	got = answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"d-a", "d-a"}, name,
		fleetQueryFilter{Column: "os", Op: "contains", Value: "nux"})))
	assert.Equal(t, []string{"d-a"}, got.ids())
	assert.Equal(t, 1, got.Summary.WithRows)
	assert.Zero(t, got.Summary.UnknownIDs)

	got = answered(t, postFleetQuery(t, server, person, byIDs("custom_properties", []string{"d-a", "d-off", "d-none"})))
	assert.Equal(t, map[string]string{"d-a": "answered", "d-off": "answered", "d-none": "answered"}, got.outcomes())
	assert.Equal(t, []map[string]string{{"name": "db"}, {"name": "prod"}}, got.Devices[0].Rows)
}

func TestFleetQuery_AStoredRecordThatCannotBeReadHasFailed(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t, fqDevice("d-a", asMSPA, "linux"))
	cfg := fleetStorage.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.EnableDeduplication = false
	storage, err := fleetStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	server.controllerService = service.NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	fragments, envelopes, err := stewarddna.PartitionHostFacts(map[string]string{"os": "linux"}, entitygraphtypes.DefaultTaxonomy(), nil)
	require.NoError(t, err)
	for _, fragment := range fragments {
		fragment.CanonicalBytes = []byte("not a fragment")
	}
	require.NoError(t, storage.Store(context.Background(), "d-a",
		&common.DNA{Id: "d-a", Fragments: fragments, Envelopes: envelopes}, nil))

	got := answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"d-a"})))
	assert.Equal(t, map[string]string{"d-a": "failed"}, got.outcomes())
	assert.Equal(t, "the stored data of this device cannot be read", got.Devices[0].Reason)
}

func TestFleetQuery_AStoreThatFailsGivesNoErrorTextToTheCaller(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t, fqDevice("d-a", asMSPA, "linux"))
	fqStored(t, server, nil, map[string][]string{"d-a": {"prod"}})
	require.NoError(t, server.controllerService.TagStore().Close())

	got := answered(t, postFleetQuery(t, server, person, byIDs("custom_properties", []string{"d-a"})))
	assert.Equal(t, map[string]string{"d-a": "failed"}, got.outcomes())
	assert.Equal(t, "the stored data of this device cannot be read", got.Devices[0].Reason)
}

func TestFleetQuery_APanicGivesThePlaceBack(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t)
	fqStored(t, server, nil, nil)
	question, err := stewardosquery.NewQuestion("os", nil)
	require.NoError(t, err)
	assert.Panics(t, func() {
		_, _, _ = server.answerFleetQuestion(context.Background(), fleetQuestion{
			asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, question: question,
			devices: []fleet.StewardResult{{ID: "d-a", TenantID: asMSPA, OS: "linux"}}, started: time.Now(),
			origin: func(*audit.AuditEventBuilder) { panic("of the test") },
		})
	})
	assert.Zero(t, server.storedQuestions.Load())
}

func uptimeAnswer(req *transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
	return &transportpb.OsqueryQueryResponse{
		Outcome:   transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
		TableJson: []byte(`{"columns":["days","hours","minutes","total_seconds"],"rows":[["3","1","2","262920"]]}`),
	}
}

func TestFleetQuery_LiveOverRealStreams(t *testing.T) {
	streams := newOsqueryStreams(t)
	server, person := fqServer(t, fqDevice("l-ok", asMSPA, "linux"), fqDevice("l-part", qaClient, "linux"),
		fqDevice("l-off", asMSPA, "linux"), fqDevice("l-busy", asMSPA, "linux"), fqDevice("l-unknown", asMSPA, ""),
		fqDevice("l-bsd", asMSPA, "freebsd"))
	server.SetOsqueryDispatcher(streams.handler)

	var mu sync.Mutex
	var sql string
	var auditedFirst []int
	streams.connectFunc(t, "l-ok", func(req *transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
		if strings.Contains(req.GetSql(), "uptime") {
			// The records are stored before a device is asked.
			entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{})
			assert.NoError(t, err)
			count := 0
			for _, e := range entries {
				if e.Action == fleetQuestionAction {
					count++
				}
			}
			mu.Lock()
			sql, auditedFirst = req.GetSql(), append(auditedFirst, count)
			mu.Unlock()
		}
		return uptimeAnswer(req)
	})
	streams.connect(t, "l-part", &transportpb.OsqueryQueryResponse{
		Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_PARTIAL, Reason: "row limit",
		TableJson: []byte(`{"columns":["days"],"rows":[["4"]]}`),
	})
	streams.connect(t, "l-busy", &transportpb.OsqueryQueryResponse{Outcome: transportpb.OsqueryOutcome_OSQUERY_OUTCOME_BUSY})

	got := answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "uptime", Selector: "all",
		Filters: []fleetQueryFilter{{Column: "days", Op: "greater", Value: "2"}}}))
	assert.Equal(t, "live", got.Source)
	assert.Equal(t, map[string]string{"l-ok": "answered", "l-part": "partial", "l-off": "not_reached",
		"l-busy": "failed", "l-unknown": "not_available", "l-bsd": "not_available"}, got.outcomes())
	assert.Equal(t, 2, got.Summary.WithRows)
	for _, d := range got.Devices {
		assert.NotNil(t, d.LastSeen, d.DeviceID)
		assert.Equal(t, d.DeviceID == "l-ok" || d.DeviceID == "l-part", d.ObservedAt != nil, d.DeviceID)
		assert.Equal(t, d.DeviceID == "l-ok", d.Reason == "", d.DeviceID)
		if d.DeviceID == "l-off" {
			assert.Equal(t, "no connection of the device for live questions was found", d.Reason)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	assert.Contains(t, sql, "CAST ( coalesce ( days , '' ) AS REAL ) > CAST ( '2' AS REAL )")
	assert.Equal(t, []int{2}, auditedFirst, "one record for the asker's tenant and one for the client")
	assert.Zero(t, server.osqueryQuestions.Load())

	entries := auditEntriesByAction(t, server, fleetQuestionAction)
	require.Len(t, entries, 2)
	counts := map[string]any{}
	for _, e := range entries {
		assert.Equal(t, person.ID, e.UserID)
		assert.Equal(t, "uptime", e.Details["kind"])
		assert.Equal(t, "live", e.Details["source"])
		assert.Contains(t, e.Details, "filters")
		counts[e.TenantID] = e.Details["device_count"]
		assert.Equal(t, http.MethodPost, e.Method)
		assert.Equal(t, "/api/v1/query", e.Path)
		assert.NotEmpty(t, e.IPAddress)
		if e.TenantID == asMSPA {
			assert.Equal(t, "all", e.Details["selector"])
			assert.ElementsMatch(t, []any{"l-ok", "l-off", "l-busy", "l-unknown", "l-bsd"}, e.Details["device_ids"])
		} else {
			assert.NotContains(t, e.Details, "selector", "it can name other tenants")
		}
	}
	assert.EqualValues(t, 5, counts[asMSPA])
	assert.EqualValues(t, 1, counts[qaClient])
}

func TestFleetQuery_TheTimeLimitEndsTheLiveWork(t *testing.T) {
	streams := newOsqueryStreams(t)
	server, person := fqServer(t)
	server.SetOsqueryDispatcher(streams.handler)
	streams.connectFunc(t, "l-slow", func(*transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse { return nil })
	question, err := stewardosquery.NewQuestion("uptime", nil)
	require.NoError(t, err)

	answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, question: question,
		devices: []fleet.StewardResult{{ID: "l-slow", TenantID: asMSPA, OS: "linux"}},
		started: time.Now().Add(-questionTime + 200*time.Millisecond),
	})
	require.NoError(t, err)
	release()
	require.Len(t, answer.Devices, 1)
	assert.Equal(t, stewardosquery.DeviceFailed, answer.Devices[0].Outcome)
	assert.Equal(t, stewardosquery.ErrQuestionTimeLimit.Error(), answer.Devices[0].Reason)
}

func TestFleetQuery_StoredFactsNotReadInTimeHaveFailed(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t)
	fqStored(t, server, map[string]map[string]string{"d-a": {"os": "linux"}}, map[string][]string{"d-a": {"prod"}})
	for _, kind := range []string{"os", "custom_properties"} {
		question, err := stewardosquery.NewQuestion(kind, nil)
		require.NoError(t, err)
		answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
			asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, question: question,
			devices: []fleet.StewardResult{{ID: "d-a", TenantID: asMSPA, OS: "linux"}},
			started: time.Now().Add(-questionTime),
		})
		require.NoError(t, err)
		release()
		require.Len(t, answer.Devices, 1, "a device that was not read is in the answer")
		assert.Equal(t, stewardosquery.DeviceFailed, answer.Devices[0].Outcome)
		assert.Equal(t, stewardosquery.ErrQuestionTimeLimit.Error(), answer.Devices[0].Reason)
		assert.Equal(t, 1, answer.Summary.Failed)
	}
}

func TestFleetQuery_StoredFactsOfMoreThanOneBatch(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t)
	last := fmt.Sprintf("d-%05d", storedReadBatch)
	fqStored(t, server, map[string]map[string]string{"d-00000": {"os": "linux"}, last: {"os": "linux"}}, nil)
	devices := make([]fleet.StewardResult, storedReadBatch+1)
	for i := range devices {
		id := fmt.Sprintf("d-%05d", i)
		devices[i] = fleet.StewardResult{ID: id, Hostname: id, TenantID: asMSPA, OS: "linux"}
	}
	question, err := stewardosquery.NewQuestion("os", nil)
	require.NoError(t, err)
	answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: askerOf(t, server, person), actorType: business.AuditUserTypeHuman, question: question,
		devices: devices, started: time.Now(),
	})
	require.NoError(t, err)
	release()
	require.Len(t, answer.Devices, len(devices))
	assert.Equal(t, 2, answer.Summary.Answered)
	assert.Equal(t, last, answer.Devices[storedReadBatch].DeviceID)
	assert.Equal(t, stewardosquery.DeviceAnswered, answer.Devices[storedReadBatch].Outcome)
}

func TestFleetQuery_StoredAndLiveQuestionsHaveTheirOwnPlaces(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t, fqDevice("d-a", asMSPA, "linux"))
	fqStored(t, server, map[string]map[string]string{"d-a": {"os": "linux"}}, nil)

	server.osqueryQuestions.Store(maxLiveOsqueryQuestions)
	refusedWith(t, postFleetQuery(t, server, person, byIDs("uptime", []string{"d-a"})), http.StatusServiceUnavailable, "QUERY_BUSY")
	answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"d-a"})))

	server.storedQuestions.Store(maxStoredQuestions)
	refusedWith(t, postFleetQuery(t, server, person, byIDs("os", []string{"d-a"})), http.StatusServiceUnavailable, "QUERY_BUSY")
	assert.EqualValues(t, maxStoredQuestions, server.storedQuestions.Load(), "a refused question keeps no place")
	server.storedQuestions.Store(0)
	answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"d-a"})))
	assert.Zero(t, server.storedQuestions.Load())
}

func TestFleetQuery_DevicesOutsideTheReachAreNeverInAnAnswer(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t, fqDevice("d-client", qaClient, "linux"), fqDevice("d-own", asMSPA, "linux"),
		fqDevice("d-sibling", asMSPB, "linux"), fqDevice("d-root", testRootTenantID, "linux"))
	fqStored(t, server, nil, nil)

	got := answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "os", Selector: "all"}))
	assert.Equal(t, []string{"d-client", "d-own"}, got.ids())

	rec := postFleetQuery(t, server, person, byIDs("os", []string{"d-own", "d-sibling", "d-root", "no-such"}))
	got = answered(t, rec)
	assert.Equal(t, []string{"d-own"}, got.ids())
	assert.Equal(t, 3, got.Summary.UnknownIDs)
	assert.NotContains(t, rec.Body.String(), "d-sibling")
	assert.NotContains(t, rec.Body.String(), "d-root")

	// A person of the client reaches neither its parent nor a sibling.
	askingKinds(t, server, qaClient, "fq-client", 60, "os")
	client := fqPerson(t, server, "fq-client-person", qaClient, "fq-client")
	got = answered(t, postFleetQuery(t, server, client, byIDs("os", []string{"d-own", "d-client"})))
	assert.Equal(t, []string{"d-client"}, got.ids())
	assert.Equal(t, 1, got.Summary.UnknownIDs)

	for _, selectorExpr := range []string{asMSPB + "/all", asMSPA + "/all"} {
		rec = postFleetQuery(t, server, client, fleetQueryRequest{Kind: "os", Selector: selectorExpr})
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", selectorExpr, rec.Body.String())
	}
}

func TestFleetQuery_ARootCallerNeedsACrossing(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t, fqDevice("d-own", asMSPA, "linux"))
	wireCrossingStore(t, server)
	askingKinds(t, server, testRootTenantID, "fq-root", 60, "os")
	root := fqPerson(t, server, "fq-root-person", testRootTenantID, "fq-root")
	root.RootScoped, root.GlobalScope = true, true
	req := byIDs("os", []string{"d-own"})

	ask := func() *httptest.ResponseRecorder {
		raw, err := json.Marshal(req)
		require.NoError(t, err)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/query", bytes.NewReader(raw))
		r = r.WithContext(context.WithValue(context.WithValue(r.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope()),
			principalContextKey, root))
		rec := httptest.NewRecorder()
		server.handleFleetQuery(rec, r)
		return rec
	}
	rec := ask()
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))

	fqStored(t, server, nil, nil)
	grantCrossing(t, server, root.ID, asMSPA)
	got := answered(t, ask())
	assert.Equal(t, []string{"d-own"}, got.ids())
	entries := auditEntriesByAction(t, server, fleetQuestionAction)
	require.Len(t, entries, 2)
	assert.ElementsMatch(t, []string{testRootTenantID, asMSPA}, []string{entries[0].TenantID, entries[1].TenantID})
}

func TestFleetQuery_KindsOfATenant(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t, fqDevice("d-own", asMSPA, "linux"), fqDevice("d-client", qaClient, "linux"))
	fqStored(t, server, nil, nil)
	refusedWith(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "memory", Selector: "all"}),
		http.StatusForbidden, "KIND_NOT_ALLOWED")
	refusedWith(t, postFleetQuery(t, server, person, byIDs("memory", []string{"no-such"})),
		http.StatusForbidden, "KIND_NOT_ALLOWED")
	got := answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"no-such"})))
	assert.Equal(t, 1, got.Summary.UnknownIDs)
	assert.Empty(t, got.Devices)

}

// An account holds roles of its own tenant only, so the reach that differs between
// the tenants of one question is built here.
func TestFleetQuery_ATenantWhereTheKindIsNotGrantedIsRefused(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t)
	fqStored(t, server, nil, nil)
	set, ok := stewardosquery.ShippedQuerySet(stewardosquery.AllSetID)
	require.True(t, ok)
	asker := &queryAsker{accountID: person.ID, tenantID: asMSPA, reach: stewardosquery.NewReach(asMSPA,
		[]stewardosquery.RoleReach{{TenantID: qaClient, Set: set, QueryLimit: 1}})}
	question, err := stewardosquery.NewQuestion("os", nil)
	require.NoError(t, err)
	ask := func(devices ...fleet.StewardResult) (*stewardosquery.FleetAnswer, error) {
		answer, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
			asker: asker, actorType: business.AuditUserTypeHuman, question: question, devices: devices, started: time.Now()})
		if err == nil {
			release()
		}
		return answer, err
	}
	own := fleet.StewardResult{ID: "d-own", TenantID: asMSPA}
	answer, err := ask(own, fleet.StewardResult{ID: "d-client", TenantID: qaClient},
		fleet.StewardResult{ID: "d-gone", TenantID: "no-such-tenant"})
	require.NoError(t, err)
	outcomes := map[string]string{}
	for _, d := range answer.Devices {
		outcomes[d.DeviceID] = d.Outcome
	}
	assert.Equal(t, map[string]string{"d-own": "refused", "d-client": "no_data", "d-gone": "refused"}, outcomes)
	assert.Equal(t, 2, answer.Summary.Refused)

	_, err = ask(own)
	assert.ErrorIs(t, err, errQuestionKindNotAllowed)
	_, err = ask()
	assert.ErrorIs(t, err, errQuestionKindNotAllowed)
}

func TestFleetQuery_NothingIsAskedWithoutTheAuditRecord(t *testing.T) {
	server, person := fqServer(t, fqDevice("d-own", asMSPA, "linux"))
	require.NoError(t, server.auditManager.Stop(context.Background()))
	refusedWith(t, postFleetQuery(t, server, person, byIDs("uptime", []string{"d-own"})),
		http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE")
	assert.Zero(t, server.osqueryQuestions.Load())
}

func TestFleetQuery_Refusals(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t, fqDevice("d-own", asMSPA, "linux"))
	fqStored(t, server, nil, nil)
	many := make([]string, maxQuestionDevices+1)
	for i := range many {
		many[i] = "d"
	}
	for name, c := range map[string]struct {
		body any
		code string
	}{
		"not json":       {"{", "INVALID_JSON"},
		"unknown field":  {`{"kind":"os","selector":"all","sql":"x"}`, "INVALID_JSON"},
		"two objects":    {`{"kind":"os","selector":"all"}{}`, "INVALID_JSON"},
		"both targets":   {fleetQueryRequest{Kind: "os", Selector: "all", Devices: []string{"d-own"}}, "INVALID_TARGET"},
		"no target":      {fleetQueryRequest{Kind: "os", Devices: []string{}}, "INVALID_TARGET"},
		"too many":       {byIDs("os", many), "INVALID_TARGET"},
		"unknown kind":   {byIDs("passwords", []string{"d-own"}), "INVALID_QUESTION"},
		"unknown column": {byIDs("os", []string{"d-own"}, fleetQueryFilter{"nope", "equals", "1"}), "INVALID_QUESTION"},
		"unknown op":     {byIDs("os", []string{"d-own"}, fleetQueryFilter{"os", "like", "1"}), "INVALID_QUESTION"},
		"not a number":   {byIDs("os", []string{"d-own"}, fleetQueryFilter{"os", "greater", "x"}), "INVALID_QUESTION"},
		"unaskable":      {byIDs("services", []string{"d-own"}, fleetQueryFilter{"name", "equals", "PID_with_namespace"}), "INVALID_QUESTION"},
		"bad selector":   {fleetQueryRequest{Kind: "os", Selector: "nonsense:::"}, "INVALID_SELECTOR"},
	} {
		rec := postFleetQuery(t, server, person, c.body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, c.code, errorCode(t, rec), name)
	}
	large := `{"kind":"os","selector":"` + strings.Repeat("a", fleetQueryMaxBody) + `"}`
	rec := postFleetQuery(t, server, person, large)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))

	for channel, code := range map[AuthChannel]string{AuthChannelRelay: "SCRIPT_CANNOT_ASK", AuthChannelAPIKey: "CALLER_CANNOT_ASK"} {
		caller := *person
		caller.Channel = channel
		raw, err := json.Marshal(byIDs("os", []string{"d-own"}))
		require.NoError(t, err)
		r := withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/query", bytes.NewReader(raw)), &caller)
		rec := httptest.NewRecorder()
		server.handleFleetQuery(rec, r)
		refusedWith(t, rec, http.StatusForbidden, code)
	}
}

func TestFleetQuery_TheLimitOfTheRole(t *testing.T) {
	t.Parallel()
	server := askerServer(t)
	server.fleetQuery = seededFleetQuery()
	askingKinds(t, server, asMSPA, "fq-once", 1, "os")
	person := fqPerson(t, server, "fq-once-person", asMSPA, "fq-once")
	fqStored(t, server, nil, nil)
	answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: "os", Selector: "all"}))
	rec := postFleetQuery(t, server, person, fleetQueryRequest{Kind: "os", Selector: "all"})
	refusedWith(t, rec, http.StatusTooManyRequests, "QUERY_LIMIT_REACHED")
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
}

// fleetKindsOf returns the answer of GET /api/v1/query/kinds by name.
func fleetKindsOf(t *testing.T, server *Server, person *Principal) map[string]fleetQueryKind {
	t.Helper()
	rec := httptest.NewRecorder()
	server.handleFleetQueryKinds(rec, withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/query/kinds", nil), person))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Data fleetQueryKinds `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	kinds := map[string]fleetQueryKind{}
	for _, kind := range body.Data.Kinds {
		kinds[kind.Name] = kind
	}
	return kinds
}

func TestFleetQuery_KindsRoute(t *testing.T) {
	server, person := fqServer(t)
	rec := httptest.NewRecorder()
	server.handleFleetQueryKinds(rec, withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/query/kinds", nil), person))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Data fleetQueryKinds `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	platforms := map[string][]string{}
	for _, kind := range body.Data.Kinds {
		platforms[kind.Name] = kind.Platforms
		assert.NotEmpty(t, kind.Columns, kind.Name)
	}
	assert.Len(t, platforms, len(fqKinds))
	assert.Nil(t, platforms["os"])
	assert.Equal(t, []string{"windows"}, platforms["patches"])
	assert.Equal(t, stewardosquery.Operators(), body.Data.Operators)
	assert.NotContains(t, strings.ToUpper(rec.Body.String()), "SELECT", "never the text of a query")

	key := *person
	key.Channel = AuthChannelAPIKey
	rec = httptest.NewRecorder()
	server.handleFleetQueryKinds(rec, withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/query/kinds", nil), &key))
	refusedWith(t, rec, http.StatusForbidden, "CALLER_CANNOT_ASK")
}

// GET /api/v1/query/kinds takes osquery:list-catalog. A key that holds it passes the
// permission gate and is refused as a caller that is no person.
func TestFleetQuery_KindsRouteRequiresPermission(t *testing.T) {
	server, _ := fqServer(t)
	for permission, code := range map[string]string{
		"steward:read": "INSUFFICIENT_PERMISSIONS", "osquery:list-catalog": "CALLER_CANNOT_ASK",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/query/kinds", nil)
		req.Header.Set("X-API-Key", NewTestKey(t, server, []string{permission}))
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", permission, rec.Body.String())
		assert.Contains(t, rec.Body.String(), code, permission)
	}
}

func TestFleetQuery_TheAuditRecordsNameEveryDevice(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t)
	fqStored(t, server, nil, nil)
	asker := askerOf(t, server, fqPerson(t, server, "fq-audited", asMSPA, "fq-role"))
	question, err := stewardosquery.NewQuestion("os", nil)
	require.NoError(t, err)
	devices := []fleet.StewardResult{{ID: "elsewhere", TenantID: asMSPB, OS: "linux"}}
	var want []any
	for i := range 2 * maxAuditDeviceIDs {
		id := fmt.Sprintf("many-%04d", i)
		devices, want = append(devices, fleet.StewardResult{ID: id, TenantID: asMSPA, OS: "linux"}), append(want, id)
	}
	devices = append(devices, fleet.StewardResult{ID: "one-more", TenantID: asMSPA, OS: "linux"})
	want = append(want, "one-more")

	_, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: asker, actorType: business.AuditUserTypeHuman, question: question, devices: devices, started: time.Now(),
	})
	require.NoError(t, err)
	release()

	var named []any
	records := map[any]bool{}
	for _, e := range auditEntriesByAction(t, server, fleetQuestionAction) {
		if e.TenantID == asMSPB {
			assert.Equal(t, business.AuditResultDenied, e.Result)
			assert.EqualValues(t, 0, e.Details["device_count"])
			assert.Empty(t, e.Details["device_ids"])
			assert.EqualValues(t, 1, e.Details["refused_count"])
			assert.Equal(t, []any{"elsewhere"}, e.Details["refused_device_ids"])
			continue
		}
		assert.Equal(t, asMSPA, e.TenantID)
		assert.Equal(t, business.AuditResultSuccess, e.Result)
		assert.EqualValues(t, 2*maxAuditDeviceIDs+1, e.Details["device_count"])
		assert.EqualValues(t, 3, e.Details["records"])
		records[e.Details["record"]] = true
		ids, _ := e.Details["device_ids"].([]any)
		assert.LessOrEqual(t, len(ids), maxAuditDeviceIDs)
		named = append(named, ids...)
	}
	assert.Len(t, records, 3)
	assert.ElementsMatch(t, want, named)
}

func TestTenantRecords_AskedAndRefusedShareARecord(t *testing.T) {
	asked, refused := make([]string, maxAuditDeviceIDs-1), make([]string, 3)
	records := tenantRecords("t", asked, refused)
	require.Len(t, records, 2)
	assert.Len(t, records[0].asked, maxAuditDeviceIDs-1)
	assert.Len(t, records[0].refused, 1)
	assert.Empty(t, records[1].asked)
	assert.Len(t, records[1].refused, 2)
	assert.Len(t, tenantRecords("t", nil, nil), 1)
}

// unlistedStewards is a steward store that cannot list its records.
type unlistedStewards struct{ business.StewardStore }

func (unlistedStewards) ListStewards(context.Context) ([]*business.StewardRecord, error) {
	return nil, errors.New("forced steward list failure")
}

// TestFleetQuery_DecidesByTheRecordedTenant: a device is asked as one of the tenant that
// its record names, and nothing is asked when the records cannot be read.
func TestFleetQuery_DecidesByTheRecordedTenant(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t)
	svc := service.NewControllerService(logging.NewNoopLogger())
	server.controllerService = svc
	server.fleetQuery = fleet.NewMemoryQuery(&controllerServiceAdapter{svc: svc})
	records := pkgtesting.SetupTestStorage(t).GetStewardStore()
	svc.SetStewardStore(records)
	for id, recorded := range map[string]string{"stays": asMSPA, "moved": asMSPB} {
		require.NoError(t, svc.RegisterSteward(id, asMSPA, "addr-"+id, "online"))
		require.NoError(t, records.RegisterSteward(context.Background(),
			&business.StewardRecord{ID: id, TenantID: recorded, Status: business.StewardStatusActive}))
	}
	ask := func() *httptest.ResponseRecorder {
		return postFleetQuery(t, server, person, byIDs("os", []string{"stays", "moved", "never-seen"}))
	}

	answer := answered(t, ask())
	assert.Equal(t, map[string]string{"stays": "no_data"}, answer.outcomes())
	entries := auditEntriesByAction(t, server, fleetQuestionAction)
	require.Len(t, entries, 1)
	assert.EqualValues(t, 2, entries[0].Details["unknown_ids"])

	svc.SetStewardStore(unlistedStewards{records})
	refusedWith(t, ask(), http.StatusInternalServerError, "INTERNAL_ERROR")
	assert.Len(t, auditEntriesByAction(t, server, fleetQuestionAction), 1)
}
