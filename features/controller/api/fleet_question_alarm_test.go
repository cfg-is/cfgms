// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// The alarm on an unusual number of questions or of target devices (Issue #6542),
// with the real RBAC manager, the real stores and a real SMTP listener.
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// questionAlarms returns the alarm records of a tenant, after the announcements ended.
func questionAlarms(t *testing.T, server *Server, tenantID string) []*business.AuditEntry {
	t.Helper()
	return slices.DeleteFunc(auditEntries(t, server, tenantID), func(e *business.AuditEntry) bool {
		return e.Action != questionAlarmAuditAction
	})
}

// alarmAccount is an account of the first MSP with a role of the limit that may ask "os".
func alarmAccount(t *testing.T, server *Server, name string, limit int32) *queryAsker {
	t.Helper()
	askingKinds(t, server, asMSPA, "role-"+name, limit, "os")
	return askerOf(t, server, askingAccount(t, server, name, asMSPA, "role-"+name))
}

// admitInMinute admits one question on a node whose clock is that many minutes ahead:
// each minute is a new window of the query limit and the same window of the alarm.
func admitInMinute(t *testing.T, server *Server, counters business.RateCounterStore, minute int, asker *queryAsker) {
	t.Helper()
	server.rateCounterStore = pkgtesting.NewTestRateCounterStoreNodeView(counters, time.Duration(minute)*time.Minute)
	admitted, rec := admit(server, asker)
	require.True(t, admitted, rec.Body.String())
}

// prefill puts count into the alarm window of the account.
func prefill(t *testing.T, counters business.RateCounterStore, measure string, asker *queryAsker, count int) {
	t.Helper()
	_, _, err := counters.AddWindow(context.Background(), questionAlarmKey(measure, asker.accountID), questionAlarmWindow, count)
	require.NoError(t, err)
}

func askDevices(t *testing.T, server *Server, asker *queryAsker, kind string, count int) error {
	t.Helper()
	question, err := stewardosquery.NewQuestion(kind, nil)
	require.NoError(t, err)
	devices := make([]fleet.StewardResult, count)
	for i := range devices {
		devices[i] = fleet.StewardResult{ID: fmt.Sprintf("secret-device-%05d", i), TenantID: asMSPA, OS: "linux"}
	}
	_, release, err := server.answerFleetQuestion(context.Background(), fleetQuestion{
		asker: asker, actorType: business.AuditUserTypeHuman, question: question, devices: devices, started: time.Now(),
	})
	if err == nil {
		release()
	}
	return err
}

func TestQuestionAlarm_TheLineIsFiveTimesTheLimitOfTheRole(t *testing.T) {
	server := askerServer(t)
	counters := pkgtesting.SetupTestRateCounterStore()
	one := alarmAccount(t, server, "al-one", 1)
	two := alarmAccount(t, server, "al-two", 2)

	for minute := range 5 {
		admitInMinute(t, server, counters, minute, one)
		admitInMinute(t, server, counters, minute, two)
		admitInMinute(t, server, counters, minute, two)
	}
	assert.Empty(t, questionAlarms(t, server, asMSPA), "at the line there is no alarm")

	admitInMinute(t, server, counters, 5, one)
	alarms := questionAlarms(t, server, asMSPA)
	require.Len(t, alarms, 1)
	a := alarms[0]
	assert.Equal(t, business.AuditEventSecurityEvent, a.EventType)
	assert.Equal(t, business.AuditSeverityCritical, a.Severity)
	assert.Equal(t, one.accountID, a.UserID)
	assert.Equal(t, one.accountID, a.Details["account_id"])
	assert.Equal(t, "questions", a.Details["measure"])
	assert.EqualValues(t, 6, a.Details["count"])
	assert.EqualValues(t, 5, a.Details["line"])
	assert.EqualValues(t, 1, a.Details["query_limit"])
	assert.Equal(t, "1h0m0s", a.Details["window"])
	assert.Equal(t, "not_configured", a.Details["notification"])

	admitInMinute(t, server, counters, 6, one)
	assert.Len(t, questionAlarms(t, server, asMSPA), 1, "once in a window")

	admitInMinute(t, server, counters, 5, two)
	alarms = questionAlarms(t, server, asMSPA)
	require.Len(t, alarms, 2)
	i := slices.IndexFunc(alarms, func(e *business.AuditEntry) bool { return e.UserID == two.accountID })
	require.GreaterOrEqual(t, i, 0)
	assert.EqualValues(t, 11, alarms[i].Details["count"])
	assert.EqualValues(t, 10, alarms[i].Details["line"])
}

func TestQuestionAlarm_ANewWindowRaisesAgain(t *testing.T) {
	server := askerServer(t)
	counters := pkgtesting.SetupTestRateCounterStore()
	one := alarmAccount(t, server, "al-again", 1)
	for minute := range 7 {
		admitInMinute(t, server, counters, minute, one)
	}
	require.Len(t, questionAlarms(t, server, asMSPA), 1)

	for minute := range 6 {
		admitInMinute(t, server, counters, 70+minute, one)
	}
	assert.Len(t, questionAlarms(t, server, asMSPA), 2)
}

// The alarm of the first window comes in its last minute, so the note that it was raised is
// still there when the next window passes the line.
func TestQuestionAlarm_LateInOneWindowAndEarlyInTheNext(t *testing.T) {
	t.Parallel()
	server := askerServer(t)
	one := alarmAccount(t, server, "al-late", 1)
	key := questionAlarmKey(measureQuestions, one.accountID)
	raise := func(windowAge time.Duration) {
		server.localRateCounts.add(time.Now().Add(-windowAge), key, questionAlarmWindow, 5)
		server.countForQuestionAlarm(context.Background(), one, measureQuestions, 1)
	}

	raise(59 * time.Minute)
	require.Len(t, questionAlarms(t, server, asMSPA), 1)

	server.localRateCounts.mu.Lock()
	ended := server.localRateCounts.counts[key]
	ended.end = time.Now()
	server.localRateCounts.counts[key] = ended
	server.localRateCounts.mu.Unlock()
	raise(0)
	assert.Len(t, questionAlarms(t, server, asMSPA), 2)
}

func TestLocalRates_EndedWindowsAreRemoved(t *testing.T) {
	var rates localRates
	start := time.Now()
	rates.add(start, "short", time.Minute, 1)
	rates.add(start, "long", time.Hour, 2)

	count, _ := rates.add(start.Add(time.Minute), "short", time.Minute, 1)
	assert.Equal(t, 1, count, "a new window")
	count, windowStart := rates.add(start.Add(2*time.Minute), "long", time.Hour, 3)
	assert.Equal(t, 5, count)
	assert.True(t, start.Equal(windowStart))
	assert.Len(t, rates.counts, 1, "the ended window is gone")

	count, _ = rates.add(start.Add(time.Hour), "long", time.Hour, business.MaxRateCounterCount)
	assert.Equal(t, business.MaxRateCounterCount, count)
	count, _ = rates.add(start.Add(time.Hour), "long", time.Hour, 1)
	assert.Equal(t, business.MaxRateCounterCount, count, "stops at the highest count")
}

func TestQuestionAlarm_ARefusedByLimitQuestionDoesNotCount(t *testing.T) {
	server := askerServer(t)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	one := alarmAccount(t, server, "al-limit", 1)
	admitted, _ := admit(server, one)
	require.True(t, admitted)
	assertOverLimit(t, server, one)

	count, _, _, err := counters.Peek(context.Background(), questionAlarmKey(measureQuestions, one.accountID), questionAlarmWindow)
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

func TestQuestionAlarm_ParallelQuestionsRaiseOne(t *testing.T) {
	t.Parallel()
	for name, counters := range map[string]business.RateCounterStore{
		"shared": pkgtesting.SetupTestRateCounterStore(), "node": nil,
	} {
		server := askerServer(t)
		server.rateCounterStore = counters
		asker := alarmAccount(t, server, "al-parallel", 40)
		server.addInWindow(context.Background(), questionAlarmKey(measureQuestions, asker.accountID), questionAlarmWindow, 190)

		var wg sync.WaitGroup
		for range 30 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				admitted, _ := admit(server, asker)
				assert.True(t, admitted)
			}()
		}
		wg.Wait()
		alarms := questionAlarms(t, server, asMSPA)
		require.Len(t, alarms, 1, name)
		assert.Greater(t, alarms[0].Details["count"], float64(200), name)
	}
}

func TestQuestionAlarm_TwoNodesRaiseOneTogether(t *testing.T) {
	t.Parallel()
	nodeA := askerServer(t)
	nodeB := secondNode(t, nodeA)
	counters := pkgtesting.SetupTestRateCounterStore()
	asker := alarmAccount(t, nodeA, "al-nodes", 1)
	for minute := range 8 {
		node := []*Server{nodeA, nodeB}[minute%2]
		admitInMinute(t, node, counters, minute, asker)
	}
	assert.Len(t, append(questionAlarms(t, nodeA, asMSPA), questionAlarms(t, nodeB, asMSPA)...), 1)
}

func TestQuestionAlarm_TargetDevices(t *testing.T) {
	t.Parallel()
	server := askerServer(t)
	fqStored(t, server, nil, nil)
	server.rateCounterStore = pkgtesting.SetupTestRateCounterStore()
	asker := alarmAccount(t, server, "al-devices", 1)

	require.NoError(t, askDevices(t, server, asker, "os", 600))
	require.NoError(t, askDevices(t, server, asker, "os", 400))
	require.NoError(t, askDevices(t, server, asker, "os", 0))
	assert.Empty(t, questionAlarms(t, server, asMSPA), "at the line there is no alarm")

	// Refused devices count too.
	require.ErrorIs(t, askDevices(t, server, asker, "memory", 1), errQuestionKindNotAllowed)
	alarms := questionAlarms(t, server, asMSPA)
	require.Len(t, alarms, 1)
	assert.Equal(t, "devices", alarms[0].Details["measure"])
	assert.EqualValues(t, 1001, alarms[0].Details["count"])
	assert.EqualValues(t, 1000, alarms[0].Details["line"])

	require.NoError(t, askDevices(t, server, asker, "os", 5000))
	assert.Len(t, questionAlarms(t, server, asMSPA), 1)
}

func TestQuestionAlarm_SendsOneMailAndAnswersTheQuestion(t *testing.T) {
	t.Parallel()
	server, person := fqServer(t, fqDevice("secret-device", asMSPA, "linux"))
	fqStored(t, server, nil, nil)
	smtp := newEmailTestSMTPServer(t)
	attachEmail(t, server, smtp)
	_, err := server.tenantManager.SetAdminContacts(context.Background(), asMSPA, []string{"admin@acme-corp.example"})
	require.NoError(t, err)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	asker := askerOf(t, server, person)
	prefill(t, counters, measureQuestions, asker, 1000) // fq-role has the limit 200

	answered(t, postFleetQuery(t, server, person, byIDs("os", []string{"secret-device"},
		fleetQueryFilter{"name", "contains", "secret-filter"})))

	alarms := questionAlarms(t, server, asMSPA)
	require.Len(t, alarms, 1)
	assert.Equal(t, "sent", alarms[0].Details["notification"])
	assert.Equal(t, "platform", alarms[0].Details["sender"])
	msgs := smtp.Messages()
	require.Len(t, msgs, 1)
	text := strings.ReplaceAll(msgs[0], "=\r\n", "") // the line breaks of quoted-printable
	for _, want := range []string{"admin@acme-corp.example", "fq-person", person.ID, asMSPA, "questions", "1001", "1000", "200", "limit of the role"} {
		assert.Contains(t, text, want)
	}
	for _, not := range []string{"secret-device", "secret-filter"} {
		assert.NotContains(t, text, not)
	}
}

func TestQuestionAlarm_AQuestionRefusedLaterCounts(t *testing.T) {
	server, person := fqServer(t)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	prefill(t, counters, measureQuestions, askerOf(t, server, person), 1000)

	refusedWith(t, postFleetQuery(t, server, person, byIDs("memory", []string{"no-such"})),
		http.StatusForbidden, "KIND_NOT_ALLOWED")
	assert.Len(t, questionAlarms(t, server, asMSPA), 1)
}

func TestQuestionAlarm_NoContacts(t *testing.T) {
	t.Parallel()
	server := askerServer(t)
	smtp := newEmailTestSMTPServer(t)
	attachEmail(t, server, smtp)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	asker := alarmAccount(t, server, "al-nocontacts", 1)
	prefill(t, counters, measureQuestions, asker, 5)

	admitted, _ := admit(server, asker)
	require.True(t, admitted)
	alarms := questionAlarms(t, server, asMSPA)
	require.Len(t, alarms, 1)
	assert.Equal(t, "no_contacts", alarms[0].Details["notification"])
	assert.Empty(t, smtp.Messages())
}

func TestQuestionAlarm_ACounterStoreThatFailsDoesNotStopTheQuestion(t *testing.T) {
	t.Parallel()
	closed := pkgtesting.SetupTestRateCounterStore()
	require.NoError(t, closed.Close())
	// One key only: the count of the query limit takes it, the alarm count finds it full.
	full := pkgtesting.SetupTestRateCounterStoreWithMaxKeys(1)
	for name, counters := range map[string]business.RateCounterStore{"closed": closed, "full": full} {
		server := askerServer(t)
		server.rateCounterStore = counters
		asker := alarmAccount(t, server, "al-broken", 40)
		server.addLocalRate(questionAlarmKey(measureQuestions, asker.accountID), questionAlarmWindow, 200)

		rec := httptest.NewRecorder()
		assert.True(t, server.admitQuestion(rec, httptest.NewRequest(http.MethodPost, "/", nil), asker), name)
		assert.Len(t, questionAlarms(t, server, asMSPA), 1, "%s: the node counts", name)
	}
}

func TestQuestionAlarm_ACallerThatWentAwayStillCounts(t *testing.T) {
	server := askerServer(t)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	asker := alarmAccount(t, server, "al-gone", 1)
	prefill(t, counters, measureQuestions, asker, 5)

	gone, cancel := context.WithCancel(context.Background())
	cancel()
	server.countForQuestionAlarm(gone, asker, measureQuestions, 1)
	assert.Len(t, questionAlarms(t, server, asMSPA), 1)
}

func TestQuestionAlarm_ACountAboveTheLineWithoutAnAlarmRaisesIt(t *testing.T) {
	server := askerServer(t)
	counters := pkgtesting.SetupTestRateCounterStore()
	asker := alarmAccount(t, server, "al-late", 1)
	// Another node counted over the line and stopped before it raised the alarm.
	prefill(t, counters, measureQuestions, asker, 6)

	admitInMinute(t, server, counters, 0, asker)
	alarms := questionAlarms(t, server, asMSPA)
	require.Len(t, alarms, 1)
	assert.EqualValues(t, 7, alarms[0].Details["count"])
}

func TestQuestionAlarm_AHigherLimitInTheWindowRaisesNoSecondOne(t *testing.T) {
	server := askerServer(t)
	counters := pkgtesting.SetupTestRateCounterStore()
	server.rateCounterStore = counters
	asker := alarmAccount(t, server, "al-raised", 1)
	prefill(t, counters, measureQuestions, asker, 5)
	admitted, _ := admit(server, asker)
	require.True(t, admitted)
	require.Len(t, questionAlarms(t, server, asMSPA), 1)

	ctx := ctxkeys.WithSystem(context.Background())
	require.NoError(t, server.rbacManager.SetRoleQueryLimit(ctx, "role-al-raised", 1, 2))
	higher := *asker
	principal := &Principal{ID: asker.accountID, TenantID: asMSPA, Channel: AuthChannelWebCookie, AccountBound: true}
	higher.reach = askerOf(t, server, principal).reach
	require.EqualValues(t, 2, higher.reach.QueryLimit())
	server.countForQuestionAlarm(context.Background(), &higher, measureQuestions, 5) // 11, the line is 10
	assert.Len(t, questionAlarms(t, server, asMSPA), 1)
}

func TestQuestionAlarm_AMailThatUsesUpTheTimeLeavesTheAuditRecord(t *testing.T) {
	server := askerServer(t)
	asker := alarmAccount(t, server, "al-slow", 1)
	over, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	server.announceQuestionAlarm(over, questionAlarm{accountID: asker.accountID, tenantID: asMSPA,
		measure: measureQuestions, count: 6, line: 5, limit: 1})
	assert.Len(t, questionAlarms(t, server, asMSPA), 1)
}
