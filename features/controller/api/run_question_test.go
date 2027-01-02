// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The questions of workflow runs and agent runs (Issue #6542), with the real RBAC
// manager, the real stores and real streams.
package api

import (
	"context"
	"encoding/json"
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
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// fqSet is the query set of the role that fqServer makes, owned by the first MSP.
const fqSet = "set-fq-role"

func runOf(workflow, kind string, devices ...string) stewardosquery.RunQuestion {
	run := stewardosquery.RunQuestion{RunID: "run-" + workflow, WorkflowID: workflow, TenantID: asMSPA,
		QuerySetID: fqSet, Question: stewardosquery.Question{Kind: kind}, Devices: devices}
	if len(devices) == 0 {
		run.Selector = "all"
	}
	return run
}

// runAnswered asks for the run and returns the answer in the form of the REST API.
func runAnswered(t *testing.T, server *Server, run stewardosquery.RunQuestion) fqAnswer {
	t.Helper()
	answer, release, err := server.AskForRun(context.Background(), run)
	require.NoError(t, err)
	defer release()
	raw, err := json.Marshal(answer)
	require.NoError(t, err)
	var got fqAnswer
	require.NoError(t, json.Unmarshal(raw, &got))
	return got
}

// runRefused asks for the run, which must be refused with want.
func runRefused(t *testing.T, server *Server, run stewardosquery.RunQuestion, want error, message string) {
	t.Helper()
	answer, release, err := server.AskForRun(context.Background(), run)
	assert.ErrorIs(t, err, want, message)
	assert.Nil(t, answer, message)
	assert.Nil(t, release, message)
}

// rowsOf returns the rows of each device of the answer.
func rowsOf(a fqAnswer) map[string][]map[string]string {
	rows := map[string][]map[string]string{}
	for _, d := range a.Devices {
		rows[d.DeviceID] = d.Rows
	}
	return rows
}

// storeSet stores a query set of tenantID over the fact kinds.
func storeSet(t *testing.T, server *Server, tenantID, id string, kinds ...string) *business.QuerySet {
	t.Helper()
	var tables []string
	for _, name := range kinds {
		kind, err := stewardosquery.LookupFactKind(name)
		require.NoError(t, err)
		tables = append(tables, kind.Tables()...)
	}
	slices.Sort(tables)
	now := time.Now().UTC()
	set := &business.QuerySet{ID: id, TenantID: tenantID, Name: id, FactKinds: kinds,
		Tables: slices.Compact(tables), Version: 1, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, server.rbacManager.GetRBACStore().StoreQuerySet(ctxkeys.WithSystem(context.Background()), set))
	return set
}

func TestRunQuestion_TheSameAnswerAsForAPerson(t *testing.T) {
	t.Parallel()
	streams := newOsqueryStreams(t)
	server, person := fqServer(t, fqDevice("same-a", asMSPA, "linux"), fqDevice("same-off", asMSPA, "linux"))
	server.SetOsqueryDispatcher(streams.handler)
	fqStored(t, server, map[string]map[string]string{"same-a": {"os": "linux", "os_name": "Distro"}}, nil)
	streams.connectFunc(t, "same-a", uptimeAnswer)

	for _, kind := range []string{"os", "uptime"} {
		byPerson := answered(t, postFleetQuery(t, server, person, fleetQueryRequest{Kind: kind, Selector: "all"}))
		byRun := runAnswered(t, server, runOf("wf-same", kind))
		assert.Equal(t, byPerson.ids(), byRun.ids(), kind)
		assert.Equal(t, byPerson.outcomes(), byRun.outcomes(), kind)
		assert.Equal(t, rowsOf(byPerson), rowsOf(byRun), kind)
		assert.NotEmpty(t, rowsOf(byRun)["same-a"], kind)
		assert.Equal(t, byPerson.Columns, byRun.Columns, kind)
		assert.Equal(t, byPerson.Source, byRun.Source, kind)
		assert.Equal(t, byPerson.Summary, byRun.Summary, kind)
	}
	assert.Zero(t, server.osqueryQuestions.Load())
	assert.Zero(t, server.storedQuestions.Load())
}

// A device whose stored DNA cannot be read may match the selector: the answer says that it
// is left out, also when no other device matches.
func TestRunQuestion_SaysWhichDevicesTheSelectorCouldNotDecide(t *testing.T) {
	t.Parallel()
	node, peer, dataDir := setupSelectionPeerNodes(t)
	server, _ := fqServer(t)
	createTestTenant(t, server, "client-1", asMSPA)
	run := runOf("wf-undecided", "uptime")
	run.TenantID, run.Selector = "client-1", "os:windows"

	server.fleetQuery = node.fleetQuery
	assert.Empty(t, runAnswered(t, server, run).Notes, "the DNA says that the device does not match")

	breakStoredDNA(t, dataDir, selectionSteward)
	server.fleetQuery = peer.fleetQuery
	got := runAnswered(t, server, run)
	assert.Empty(t, got.Devices)
	assert.Equal(t, []string{"Devices left out because the controller cannot read their stored DNA, so it cannot tell whether the selector matches them: 1."}, got.Notes)

	run.TenantID = asMSPA
	assert.Empty(t, runAnswered(t, server, run).Notes, "a device of another tenant is not counted")
}

// A device whose tags cannot be read has a note of its own, which names the tags.
func TestRunQuestion_SaysThatTheTagsOfADeviceCannotBeRead(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t)
	createTestTenant(t, server, "client-1", asMSPA)
	server.fleetQuery = setupUnreadTagsNode(t).fleetQuery
	run := runOf("wf-unread-tags", "uptime")
	run.TenantID, run.Selector = "client-1", "tag:env-prod"

	got := runAnswered(t, server, run)
	assert.Empty(t, got.Devices)
	assert.Equal(t, []string{"Devices left out because the controller cannot read their tags, so it cannot tell whether the selector matches them: 1."}, got.Notes)

	run.TenantID = asMSPA
	assert.Empty(t, runAnswered(t, server, run).Notes, "a device of another tenant is not counted")
}

func TestRunQuestion_EachShippedSetWorks(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t, fqDevice("ship-a", asMSPA, "linux"))
	fqStored(t, server, map[string]map[string]string{"ship-a": {"os": "linux"}}, nil)
	for _, set := range stewardosquery.ShippedQuerySets() {
		require.Contains(t, set.FactKinds, "os", set.ID)
		run := runOf("wf-ship-"+set.ID, "os")
		run.QuerySetID = set.ID
		assert.Equal(t, map[string]string{"ship-a": "answered"}, runAnswered(t, server, run).outcomes(), set.ID)
	}
}

func TestRunQuestion_AKindOutsideTheSetAsksNothing(t *testing.T) {
	// The dispatcher of fqServer fails the test when a device is contacted.
	server, _ := fqServer(t, fqDevice("out-a", asMSPA, "linux"))
	runRefused(t, server, runOf("wf-outside", "memory"), stewardosquery.ErrKindNotAllowed, "selector")
	runRefused(t, server, runOf("wf-outside-ids", "memory", "out-a"), stewardosquery.ErrKindNotAllowed, "devices")
	runRefused(t, server, runOf("wf-outside-none", "memory", "no-such"), stewardosquery.ErrKindNotAllowed, "no device")
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))
	assert.Zero(t, server.osqueryQuestions.Load())
}

func TestRunQuestion_WhatIsNotAQuestion(t *testing.T) {
	server, _ := fqServer(t, fqDevice("bad-a", asMSPA, "linux"))
	many := make([]string, maxQuestionDevices+1)
	for i := range many {
		many[i] = "d"
	}
	for name, change := range map[string]func(*stewardosquery.RunQuestion){
		"no run":       func(r *stewardosquery.RunQuestion) { r.RunID = "" },
		"no workflow":  func(r *stewardosquery.RunQuestion) { r.WorkflowID = "" },
		"no tenant":    func(r *stewardosquery.RunQuestion) { r.TenantID = "" },
		"no set":       func(r *stewardosquery.RunQuestion) { r.QuerySetID = "" },
		"no target":    func(r *stewardosquery.RunQuestion) { r.Selector = "" },
		"both targets": func(r *stewardosquery.RunQuestion) { r.Devices = []string{"bad-a"} },
		"too many":     func(r *stewardosquery.RunQuestion) { r.Selector, r.Devices = "", many },
		"bad selector": func(r *stewardosquery.RunQuestion) { r.Selector = "nonsense:::" },
		"unknown kind": func(r *stewardosquery.RunQuestion) { r.Question.Kind = "passwords" },
		"unknown column": func(r *stewardosquery.RunQuestion) {
			r.Question.Filters = []stewardosquery.Filter{{Column: "no", Op: "equals"}}
		},
		"unaskable value": func(r *stewardosquery.RunQuestion) {
			r.Question = stewardosquery.Question{Kind: "services",
				Filters: []stewardosquery.Filter{{Column: "name", Op: "equals", Value: "PID_with_namespace"}}}
		},
	} {
		run := runOf("wf-bad-"+strings.ReplaceAll(name, " ", "-"), "uptime")
		change(&run)
		runRefused(t, server, run, stewardosquery.ErrInvalidQuestion, name)
	}
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))
}

func TestRunQuestion_TheSetMustBeOneARoleOfTheTenantCouldName(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t, fqDevice("set-own", asMSPA, "linux"), fqDevice("set-client", qaClient, "linux"))
	fqStored(t, server, nil, nil)
	storeSet(t, server, asMSPB, "run-set-sibling", "os")
	storeSet(t, server, qaClient, "run-set-child", "os")

	for _, id := range []string{"run-set-unknown", "run-set-sibling", "run-set-child"} {
		run := runOf("wf-"+id, "os")
		run.QuerySetID = id
		runRefused(t, server, run, stewardosquery.ErrQuerySetNotAllowed, id)
	}
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))

	run := runOf("wf-parent-set", "os")
	run.TenantID = qaClient // fqSet is owned by the parent
	assert.Equal(t, []string{"set-client"}, runAnswered(t, server, run).ids())
}

func TestRunQuestion_ASetChangedOnAnotherNodeCountsAtOnce(t *testing.T) {
	t.Parallel()
	nodeA := askerServer(t)
	nodeB := secondNode(t, nodeA)
	nodeB.fleetQuery = seededFleetQuery(fqDevice("ha-a", asMSPA, "linux"))
	nodeB.SetOsqueryDispatcher(silentDispatcher{t})
	fqStored(t, nodeB, nil, nil)
	set := storeSet(t, nodeA, asMSPA, "run-set-ha", "os")
	run := runOf("wf-ha", "os")
	run.QuerySetID = set.ID
	assert.Equal(t, []string{"ha-a"}, runAnswered(t, nodeB, run).ids())

	set.FactKinds, set.Version = []string{"custom_properties"}, set.Version+1
	require.NoError(t, nodeA.rbacManager.GetRBACStore().StoreQuerySet(ctxkeys.WithSystem(context.Background()), set))
	runRefused(t, nodeB, run, stewardosquery.ErrKindNotAllowed, "changed on the other node")

	require.NoError(t, nodeA.rbacManager.GetRBACStore().DeleteQuerySet(ctxkeys.WithSystem(context.Background()), set.ID))
	runRefused(t, nodeB, run, stewardosquery.ErrQuerySetNotAllowed, "deleted on the other node")
}

func TestRunQuestion_StaysInItsOneTenant(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t, fqDevice("one-own", asMSPA, "linux"), fqDevice("one-client", qaClient, "linux"),
		fqDevice("one-sibling", asMSPB, "linux"), fqDevice("one-root", testRootTenantID, "linux"))
	fqStored(t, server, nil, nil)

	assert.Equal(t, []string{"one-own"}, runAnswered(t, server, runOf("wf-all", "os")).ids())
	got := runAnswered(t, server, runOf("wf-ids", "os", "one-own", "one-own", "one-client", "one-sibling", "one-root", "no-such"))
	assert.Equal(t, []string{"one-own"}, got.ids())
	assert.Equal(t, 4, got.Summary.UnknownIDs)
	only := runAnswered(t, server, runOf("wf-ids-others", "os", "one-client", "one-sibling", "one-root"))
	assert.Empty(t, only.Devices)
	assert.Equal(t, 3, only.Summary.UnknownIDs)

	own := runOf("wf-path-own", "os")
	own.Selector = asMSPA + "/all"
	assert.Equal(t, []string{"one-own"}, runAnswered(t, server, own).ids())
	for name, expr := range map[string]string{
		"sibling": asMSPB + "/all", "child": asMSPA + "/" + qaClient + "/all", "child alone": qaClient + "/all",
		"parent": testRootTenantID + "/all", "unknown": "no-such-tenant/all",
	} {
		run := runOf("wf-path-"+strings.ReplaceAll(name, " ", "-"), "os")
		run.Selector = expr
		runRefused(t, server, run, stewardosquery.ErrInvalidQuestion, name)
	}

	child := runOf("wf-child", "os", "one-own", "one-client")
	child.TenantID = qaClient
	got = runAnswered(t, server, child)
	assert.Equal(t, []string{"one-client"}, got.ids())
	assert.Equal(t, 1, got.Summary.UnknownIDs)
}

func TestRunQuestion_TheLimitOfAWorkflow(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t)
	fqStored(t, server, nil, nil)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	run := runOf("wf-limit", "os")
	// All but one of the questions of the minute.
	key := questionKeyPrefix + (&queryAsker{accountID: run.WorkflowID, tenantID: asMSPA, workflow: true}).counterID()
	for range business.AgentQueryLimit - 1 {
		_, _, err := counters.Increment(context.Background(), key, questionWindow)
		require.NoError(t, err)
	}

	runAnswered(t, server, run)
	_, _, err := server.AskForRun(context.Background(), run)
	require.ErrorIs(t, err, stewardosquery.ErrQueryLimitReached)
	var limited *stewardosquery.QueryLimitError
	require.ErrorAs(t, err, &limited)
	assert.Positive(t, limited.Wait)
	assert.LessOrEqual(t, limited.Wait, questionWindow)

	runAnswered(t, server, runOf("wf-limit-other", "os"))
	elsewhere := run
	elsewhere.TenantID = qaClient
	runAnswered(t, server, elsewhere)
	// An account whose id is that of the workflow has its own count.
	admitted, rec := admit(server, &queryAsker{accountID: run.WorkflowID, tenantID: asMSPA, reach: askerOf(t, server, person).reach})
	assert.True(t, admitted, rec.Body.String())
}

func TestRunQuestion_TheAlarmNamesAWorkflow(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t)
	fqStored(t, server, nil, nil)
	smtp := newEmailTestSMTPServer(t)
	attachEmail(t, server, smtp)
	_, err := server.tenantManager.SetAdminContacts(context.Background(), asMSPA, []string{"admin@acme-corp.example"})
	require.NoError(t, err)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	run := runOf("wf-alarm", "os")
	asker := &queryAsker{accountID: run.WorkflowID, tenantID: asMSPA, workflow: true}
	prefill(t, counters, measureQuestions, &queryAsker{accountID: asker.counterID()}, 5*int(business.AgentQueryLimit))

	runAnswered(t, server, run)

	alarms := questionAlarms(t, server, asMSPA)
	require.Len(t, alarms, 1)
	a := alarms[0]
	assert.Equal(t, "wf-alarm", a.UserID)
	assert.Equal(t, business.AuditUserTypeWorkflow, a.UserType)
	assert.Equal(t, "workflow", a.ResourceType)
	assert.Equal(t, "wf-alarm", a.Details["workflow_id"])
	assert.NotContains(t, a.Details, "account_id")
	assert.EqualValues(t, 5*business.AgentQueryLimit+1, a.Details["count"])
	assert.EqualValues(t, business.AgentQueryLimit, a.Details["query_limit"])
	msgs := smtp.Messages()
	require.Len(t, msgs, 1)
	text := strings.ReplaceAll(msgs[0], "=\r\n", "")
	for _, want := range []string{"A workflow has made unusual use", "Workflow: wf-alarm", "Query limit of a workflow: 600", "records of the workflow"} {
		assert.Contains(t, text, want)
	}
	assert.NotContains(t, text, "ccount")
}

func TestRunQuestion_TheAuditRecord(t *testing.T) {
	t.Parallel()
	server, _ := fqServer(t, fqDevice("aud-a", asMSPA, "linux"))
	fqStored(t, server, nil, nil)
	run := runOf("wf-audit", "os")
	run.Question.Filters = []stewardosquery.Filter{{Column: "name", Op: "contains", Value: "Dist"}}
	runAnswered(t, server, run)

	entries := auditEntriesByAction(t, server, fleetQuestionAction)
	require.Len(t, entries, 1)
	e := entries[0]
	assert.Equal(t, asMSPA, e.TenantID)
	assert.Equal(t, "wf-audit", e.UserID)
	assert.Equal(t, business.AuditUserTypeWorkflow, e.UserType)
	assert.Equal(t, business.AuditSeverityHigh, e.Severity)
	assert.Equal(t, "run-wf-audit", e.Details["run_id"])
	assert.Equal(t, fqSet, e.Details["query_set_id"])
	assert.Equal(t, "os", e.Details["kind"])
	assert.Equal(t, "stored", e.Details["source"])
	assert.Equal(t, "all", e.Details["selector"])
	assert.Contains(t, e.Details, "filters")
	assert.Equal(t, []any{"aud-a"}, e.Details["device_ids"])
}

func TestRunQuestion_NothingIsAskedWithoutAPlaceOrTheAuditRecord(t *testing.T) {
	server, _ := fqServer(t, fqDevice("none-a", asMSPA, "linux"))
	server.osqueryQuestions.Store(maxLiveOsqueryQuestions)
	runRefused(t, server, runOf("wf-busy", "uptime"), stewardosquery.ErrQuestionBusy, "busy")
	server.osqueryQuestions.Store(0)

	server.SetOsqueryDispatcher(nil)
	runRefused(t, server, runOf("wf-unavailable", "uptime"), stewardosquery.ErrQuestionUnavailable, "no dispatcher")
	server.SetOsqueryDispatcher(silentDispatcher{t})

	require.NoError(t, server.auditManager.Stop(context.Background()))
	runRefused(t, server, runOf("wf-unaudited", "uptime"), stewardosquery.ErrQuestionNotAudited, "audit")
	assert.Zero(t, server.osqueryQuestions.Load())
}

func TestRunQuestion_ACancelledContextEndsTheQuestion(t *testing.T) {
	t.Parallel()
	streams := newOsqueryStreams(t)
	server, _ := fqServer(t, fqDevice("cancel-a", asMSPA, "linux"))
	asked := make(chan struct{})
	var once sync.Once
	server.SetOsqueryDispatcher(streams.handler)
	streams.connectFunc(t, "cancel-a", func(req *transportpb.OsqueryQueryRequest) *transportpb.OsqueryQueryResponse {
		if strings.Contains(req.GetSql(), "uptime") {
			once.Do(func() { close(asked) })
		}
		return nil // the device never answers
	})

	gone, cancel := context.WithCancel(context.Background())
	cancel()
	_, release, err := server.AskForRun(gone, runOf("wf-gone", "uptime"))
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, release)
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	type result struct {
		answer  *stewardosquery.FleetAnswer
		release func()
		err     error
	}
	done := make(chan result, 1)
	go func() {
		answer, release, err := server.AskForRun(ctx, runOf("wf-cancel", "uptime"))
		done <- result{answer, release, err}
	}()
	select {
	case <-asked:
	case <-time.After(30 * time.Second):
		t.Fatal("the device was not asked")
	}
	stop()
	select {
	case got := <-done:
		require.NoError(t, got.err)
		require.Len(t, got.answer.Devices, 1)
		assert.Equal(t, stewardosquery.DeviceFailed, got.answer.Devices[0].Outcome)
		got.release()
	case <-time.After(30 * time.Second):
		t.Fatal("the question did not end")
	}
	assert.Zero(t, server.osqueryQuestions.Load())
}

func TestRunQuestion_NeedsAnActiveTenant(t *testing.T) {
	server, _ := fqServer(t, fqDevice("act-a", asMSPA, "linux"))
	storeSet(t, server, asMSPA, "set-active", "uptime")
	ctx := ctxkeys.WithSystem(context.Background())
	run := runOf("wf-active", "uptime")
	run.QuerySetID = "set-active"

	gone := run
	gone.TenantID = "no-such-tenant"
	runRefused(t, server, gone, stewardosquery.ErrTenantNotActive, "no tenant")
	_, err := server.tenantManager.SuspendTenant(ctx, asMSPA)
	require.NoError(t, err)
	runRefused(t, server, run, stewardosquery.ErrTenantNotActive, "suspended")
}

// TestTenantGrants_TheLogNamesTheAsker reads the log line of a tenant that cannot be
// decided, here because the request has ended. The tenant grants nothing then.
func TestTenantGrants_TheLogNamesTheAsker(t *testing.T) {
	server, person := fqServer(t)
	reach := askerOf(t, server, person).reach
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for asker, want := range map[*queryAsker]string{
		{accountID: "wf-log", tenantID: asMSPA, reach: reach, workflow: true}: "workflow",
		{accountID: "account-log", tenantID: asMSPA, reach: reach}:            "account",
	} {
		// The running server reads its logger, so the log is read on one that is not running.
		logger := logging.NewCapturingLogger()
		idle := &Server{logger: logger, tenantManager: server.tenantManager}
		grants := idle.tenantGrants(ended, asker, []fleet.StewardResult{{TenantID: qaClient}})
		assert.Equal(t, stewardosquery.Grant{}, grants[qaClient])
		require.Len(t, logger.WarnEntries, 1, want)
		assert.Equal(t, want, logger.WarnEntries[0]["asker_type"])
		assert.Equal(t, asker.accountID, logger.WarnEntries[0]["asker_id"])
	}
}
