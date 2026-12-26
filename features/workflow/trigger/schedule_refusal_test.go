// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// refusedSchedules are schedules that cannot run and the reason a person is given.
var refusedSchedules = []struct{ name, cron, zone, want string }{
	{"a date that never comes", "0 0 31 2 *", "", "it names a date that never comes"},
	{"a time the clock change always skips", "30 2 8-14 3 0", "America/New_York", "it names a date that never comes"},
	{"nonsense", "every now and then", "", "a cron expression has 5 or 6 fields, this one has 4"},
	{"one word", "nonsense", "", "a cron expression has 5 or 6 fields, this one has 1"},
	{"empty", "", "", "the cron expression is missing"},
	{"a day out of range", "0 0 32 1 *", "", "day field: 32 is not inside 1-31"},
	{"a range that ends before it starts", "0 0 * * 5-1", "", "weekday field: 5-1 is not inside 0-6"},
	{"a step of nothing", "*/0 * * * *", "", `minute field: step "0" is not a number above 0`},
	{"two steps", "*/5/5 * * * *", "", `minute field: step "5/5" is not a number above 0`},
	{"a word in a field", "0 0 * JAN *", "", `month field: "JAN" is not a number`},
	{"a time zone nobody knows", "0 2 * * *", "Mars/Olympus", `time zone "Mars/Olympus" is not known`},
	{"the time zone of the node", "0 2 * * *", "Local", `time zone "Local" is that of a controller node`},
	// Known only where the system has a file of that name; refused as unknown elsewhere (Windows).
	{"the time zone of the node by its file", "0 2 * * *", "localtime", `time zone "localtime" is `},
	{"a time zone that is a folder", "0 2 * * *", "America", `time zone "America" is not known`},
}

func apiCall(t *testing.T, m *TriggerManagerImpl, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := withTestTenant(httptest.NewRequest(method, path, strings.NewReader(body)))
	rec := httptest.NewRecorder()
	newTestTriggerRouter(NewAPIHandler(m)).ServeHTTP(rec, req)
	var answer map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer), rec.Body.String())
	return rec.Code, answer
}

func scheduleBody(t *testing.T, id, cron, zone, status string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"id": id, "name": id, "type": "schedule", "workflow_name": "wf", "status": status,
		"schedule": map[string]any{"cron_expression": cron, "timezone": zone, "enabled": true},
	})
	require.NoError(t, err)
	return string(body)
}

// TestScheduleRefusal_SaysWhy: a create and an update with a schedule that cannot run answer
// 400 with the reason and change nothing, also for a trigger that is not active.
func TestScheduleRefusal_SaysWhy(t *testing.T) {
	for _, tc := range refusedSchedules {
		for _, status := range []string{"active", "inactive"} {
			t.Run(tc.name+" "+status, func(t *testing.T) {
				m := newRealTriggerManager()
				code, answer := apiCall(t, m, "POST", "/triggers", scheduleBody(t, "bad", tc.cron, tc.zone, status))
				assert.Equal(t, http.StatusBadRequest, code)
				assert.Equal(t, ReasonScheduleInvalid, answer["code"])
				assert.Contains(t, answer["error"], tc.want)
				assert.Empty(t, m.triggers)

				code, answer = apiCall(t, m, "POST", "/triggers", scheduleBody(t, "good", "0 2 * * *", "", status))
				require.Equal(t, http.StatusCreated, code, "%v", answer)
				code, answer = apiCall(t, m, "PUT", "/triggers/good", scheduleBody(t, "good", tc.cron, tc.zone, status))
				assert.Equal(t, http.StatusBadRequest, code)
				assert.Equal(t, ReasonScheduleInvalid, answer["code"])
				assert.Contains(t, answer["error"], tc.want)
				assert.Equal(t, "0 2 * * *", m.triggers["good"].Schedule.CronExpression)
			})
		}
	}
}

// TestScheduleRefusal_IsBounded: the reason quotes what was sent, but only the start of it.
func TestScheduleRefusal_IsBounded(t *testing.T) {
	_, answer := apiCall(t, newRealTriggerManager(), "POST", "/triggers",
		scheduleBody(t, "bad", "0 0 "+strings.Repeat("é", 4000)+" * *", "", "active"))
	message, _ := answer["error"].(string)
	assert.Contains(t, message, "day field")
	assert.LessOrEqual(t, len(message), maxErrorDetailBytes)
}

// sqliteTriggers is a trigger store on a database file.
func sqliteTriggers(t *testing.T) business.TriggerStore {
	t.Helper()
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "triggers.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	return sm.GetTriggerStore()
}

// storedSchedule stores a schedule trigger as a release that did not check the schedule did.
func storedSchedule(t *testing.T, ts business.TriggerStore, id, cron string, status TriggerStatus) {
	t.Helper()
	storedScheduleIn(t, ts, id, cron, "", status)
}

func storedScheduleIn(t *testing.T, ts business.TriggerStore, id, cron, zone string, status TriggerStatus) {
	t.Helper()
	trig := scheduleTrigger(id)
	trig.Schedule.Timezone = zone
	trig.TenantID, trig.Status, trig.Owner, trig.WorkflowVersion = testTenantID, status, "alice", "1.0.0"
	trig.Schedule.CronExpression = cron
	storeAsIs(t, ts, trig)
}

// storeAsIs writes trig to the store with no check, as an earlier release could have.
func storeAsIs(t *testing.T, ts business.TriggerStore, trig *Trigger) {
	t.Helper()
	trig.CreatedAt = time.Now()
	trig.UpdatedAt = trig.CreatedAt
	payload, err := marshalTriggerConfig(trig)
	require.NoError(t, err)
	require.NoError(t, ts.StoreTrigger(context.Background(), &business.TriggerRecord{
		ID: trig.ID, TenantID: trig.TenantID, Name: trig.Name, Type: string(trig.Type),
		Status: string(trig.Status), WorkflowName: trig.WorkflowName,
		ConfigPayload: payload, CreatedAt: trig.CreatedAt, UpdatedAt: trig.UpdatedAt,
	}))
}

// TestStoredSchedule_ThatCannotRunSaysWhy: a stored trigger whose schedule cannot run is
// loaded in error and answers the reason, found at the start or by a later read, until an
// update gives it a schedule that runs. Enabling one that is not active is refused.
func TestStoredSchedule_ThatCannotRunSaysWhy(t *testing.T) {
	ts := sqliteTriggers(t)
	storedSchedule(t, ts, "at-start", "0 0 30 2 *", TriggerStatusActive)
	storedSchedule(t, ts, "off", "0 0 31 2 *", TriggerStatusInactive)
	m := restartedManager(t, ts)
	storedSchedule(t, ts, "later", "nonsense", TriggerStatusActive)

	for id, want := range map[string]string{"at-start": "it names a date that never comes", "later": "a cron expression has 5 or 6 fields"} {
		code, answer := apiCall(t, m, "GET", "/triggers/"+id, "")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, "error", answer["status"])
		assert.Contains(t, answer["status_reason"], want)
		assert.Equal(t, []any{AttentionCannotRun}, answer["attention"])
	}
	for filter, want := range map[string]float64{AttentionAny: 2, AttentionCannotRun: 2, AttentionStopped: 0} {
		code, answer := apiCall(t, m, "GET", "/triggers?attention="+filter, "")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, want, answer["count"], filter)
	}

	for _, id := range []string{"off", "at-start"} {
		code, answer := apiCall(t, m, "POST", "/triggers/"+id+"/enable", "")
		assert.Equal(t, http.StatusBadRequest, code)
		assert.Equal(t, ReasonScheduleInvalid, answer["code"])
		assert.Contains(t, answer["error"], "never comes")
	}
	stored, err := ts.GetTrigger(context.Background(), "off")
	require.NoError(t, err)
	assert.Equal(t, string(TriggerStatusInactive), stored.Status)

	code, answer := apiCall(t, m, "PUT", "/triggers/at-start", scheduleBody(t, "at-start", "0 0 29 2 *", "", "active"))
	require.Equal(t, http.StatusOK, code, "%v", answer)
	_, answer = apiCall(t, m, "GET", "/triggers/at-start", "")
	assert.Equal(t, "active", answer["status"])
	assert.NotContains(t, answer, "status_reason")
}

// TestStoredSchedule_InTheNodesTimeZoneStillRuns: a trigger that an earlier release stored
// with the time zone Local is not stopped, and can be changed in everything else.
func TestStoredSchedule_InTheNodesTimeZoneStillRuns(t *testing.T) {
	ts := sqliteTriggers(t)
	storedScheduleIn(t, ts, "local", "0 2 * * *", "Local", TriggerStatusActive)
	m := restartedManager(t, ts)
	_, answer := apiCall(t, m, "GET", "/triggers/local", "")
	assert.Equal(t, "active", answer["status"])
	for _, change := range []string{"disable", "enable"} {
		code, answer := apiCall(t, m, "POST", "/triggers/local/"+change, "")
		require.Equal(t, http.StatusOK, code, "%v", answer)
	}
	assert.Len(t, scheduledOn(t, m), 1)

	for _, change := range []struct {
		zone string
		want int
	}{{"Local", http.StatusOK}, {"UTC", http.StatusOK}, {"Local", http.StatusBadRequest}} {
		code, answer := apiCall(t, m, "PUT", "/triggers/local", scheduleBody(t, "local", "0 3 * * *", change.zone, "active"))
		require.Equal(t, change.want, code, "%v", answer)
	}
}

// TestStoredSchedule_ThatIsMissingCanBeClaimed: a schedule trigger that an early release
// stored without its schedule has no owner, and is claimed like any other before its repair.
func TestStoredSchedule_ThatIsMissingCanBeClaimed(t *testing.T) {
	ts := sqliteTriggers(t)
	now := time.Now()
	require.NoError(t, ts.StoreTrigger(context.Background(), &business.TriggerRecord{ID: "old", TenantID: testTenantID, Name: "old",
		Type: string(TriggerTypeSchedule), Status: string(TriggerStatusActive), WorkflowName: "wf", CreatedAt: now, UpdatedAt: now}))
	m := restartedManager(t, ts)
	m.SetSetupAuthorizer(allowAllAuthorizer{})
	got, err := m.ClaimTrigger(contextWithTenantAndPrincipal(testTenantID, "alice"), "old", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Owner)
	assert.Equal(t, TriggerStatusError, got.Status)
	assert.Contains(t, got.StatusReason, "the trigger has no schedule")
}

// TestStatusReason_IsNeverTakenFromACaller: status_reason is computed, so a body cannot set
// it and the store never holds it. Nor can a body set scheduled_at.
func TestStatusReason_IsNeverTakenFromACaller(t *testing.T) {
	ts := sqliteTriggers(t)
	m := restartedManager(t, ts)
	body := `{"id":"n-1","name":"n-1","type":"manual","workflow_name":"wf","status_reason":"made up","scheduled_at":"2020-01-01T00:00:00Z"}`
	code, answer := apiCall(t, m, "POST", "/triggers", body)
	require.Equal(t, http.StatusCreated, code, "%v", answer)
	assert.NotContains(t, answer, "status_reason")
	code, answer = apiCall(t, m, "PUT", "/triggers/n-1", body)
	require.Equal(t, http.StatusOK, code, "%v", answer)
	assert.NotContains(t, answer, "status_reason")
	stored, err := ts.GetTrigger(context.Background(), "n-1")
	require.NoError(t, err)
	assert.NotContains(t, string(stored.ConfigPayload), "status_reason")
	assert.NotContains(t, string(stored.ConfigPayload), "scheduled_at")
}

// TestSchedule_AtAClockChange: a time the change skips is not run late, and one it repeats
// is due both times.
func TestSchedule_AtAClockChange(t *testing.T) {
	cs := NewCronScheduler(nil, NewTestWorkflowTrigger())
	for _, tc := range []struct{ cron, from, first, second string }{
		{"30 2 * * *", "2026-03-07T12:00:00Z", "2026-03-09T06:30:00Z", "2026-03-10T06:30:00Z"},
		{"30 1 * * *", "2026-11-01T00:00:00Z", "2026-11-01T05:30:00Z", "2026-11-01T06:30:00Z"},
	} {
		schedule, err := cs.parseCronExpression(tc.cron, "America/New_York")
		require.NoError(t, err)
		from, err := time.Parse(time.RFC3339, tc.from)
		require.NoError(t, err)
		first := cs.calculateNextRun(schedule, from)
		assert.Equal(t, tc.first, first.UTC().Format(time.RFC3339))
		assert.Equal(t, tc.second, cs.calculateNextRun(schedule, first).UTC().Format(time.RFC3339))
	}
}

// TestUpdate_KeepsTheStatusItDoesNotName: an update whose body names no status, or sends back
// the error a read answered, keeps the stored status, so an active trigger still fires.
func TestUpdate_KeepsTheStatusItDoesNotName(t *testing.T) {
	for _, status := range []string{"", "error"} {
		t.Run("status "+status, func(t *testing.T) {
			ts := sqliteTriggers(t)
			storedSchedule(t, ts, "broken", "0 0 30 2 *", TriggerStatusActive)
			storedSchedule(t, ts, "on", "0 2 * * *", TriggerStatusActive)
			storedSchedule(t, ts, "off", "0 2 * * *", TriggerStatusInactive)
			m := restartedManager(t, ts)
			for id, want := range map[string]TriggerStatus{"broken": TriggerStatusActive, "on": TriggerStatusActive, "off": TriggerStatusInactive} {
				before := storedTrigger(t, ts, id).LastDisabledAt
				code, answer := apiCall(t, m, "PUT", "/triggers/"+id, scheduleBody(t, id, "0 3 * * *", "", status))
				require.Equal(t, http.StatusOK, code, "%v", answer)
				assert.Equal(t, string(want), answer["status"], id)
				assert.Equal(t, want, storedTrigger(t, ts, id).Status, id)
				assert.Equal(t, want == TriggerStatusActive, scheduledFor(t, m, id), id)
				assert.Equal(t, before, storedTrigger(t, ts, id).LastDisabledAt, "nothing was disabled")
			}
		})
	}
}

// TestStoredStatus_LeftByAnEarlierUpdate: a trigger stored with no status or in error by an
// update of an earlier release is answered as inactive and can be enabled.
func TestStoredStatus_LeftByAnEarlierUpdate(t *testing.T) {
	ts := sqliteTriggers(t)
	storedSchedule(t, ts, "none", "0 2 * * *", "")
	storedSchedule(t, ts, "error", "0 2 * * *", TriggerStatusError)
	m := restartedManager(t, ts)
	for _, id := range []string{"none", "error"} {
		_, answer := apiCall(t, m, "GET", "/triggers/"+id, "")
		assert.Equal(t, "inactive", answer["status"], id)
		code, answer := apiCall(t, m, "POST", "/triggers/"+id+"/enable", "")
		require.Equal(t, http.StatusOK, code, "%v", answer)
		assert.True(t, scheduledFor(t, m, id), id)
	}
}

// TestClaim_OfAScheduleThatCannotRun: the claim is taken, since only the owner can repair the
// trigger, and its answer says that the trigger does not run, also when the claim resumes a
// trigger that was revoked while it was active.
func TestClaim_OfAScheduleThatCannotRun(t *testing.T) {
	ts := sqliteTriggers(t)
	storedSchedule(t, ts, "broken", "0 0 30 2 *", TriggerStatusActive)
	storedSchedule(t, ts, "revoked", "0 0 30 2 *", TriggerStatusActive)
	m := restartedManager(t, ts)
	m.SetSetupAuthorizer(allowAllAuthorizer{})
	rec := storedRecordOf(t, ts, "revoked")
	trig := storedTrigger(t, ts, "revoked")
	trig.Stopped = &StopRecord{Reason: StopReasonOwnerAccessRevoked, At: time.Now(), By: "admin", ResumeActive: true}
	payload, err := marshalTriggerConfig(trig)
	require.NoError(t, err)
	rec.ConfigPayload, rec.Status, rec.UpdatedAt = payload, string(TriggerStatusInactive), time.Now()
	require.NoError(t, ts.StoreTrigger(context.Background(), rec))

	bob := contextWithTenantAndPrincipal(testTenantID, "bob")
	for _, id := range []string{"broken", "revoked"} {
		claimed, err := m.ClaimTrigger(bob, id, &ClaimRequest{WorkflowVersion: "1.0.0"})
		require.NoError(t, err, id)
		read, err := m.GetTrigger(bob, id)
		require.NoError(t, err)
		for _, got := range []*Trigger{claimed, read} {
			assert.Equal(t, "bob", got.Owner, id)
			assert.Equal(t, TriggerStatusError, got.Status, id)
			assert.Equal(t, []string{AttentionCannotRun}, got.Attention, id)
			assert.Contains(t, got.StatusReason, "never comes", id)
		}
		assert.NotContains(t, string(storedRecordOf(t, ts, id).ConfigPayload), "status_reason")
	}

	require.NoError(t, m.DisableTrigger(bob, "broken"))
	read, err := m.GetTrigger(bob, "broken")
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusInactive, read.Status)
	assert.Empty(t, read.StatusReason)
}

// TestStatusReason_KeepsOtherErrorsOut: a trigger that could not be set up for another reason
// answers a general sentence and no error text.
func TestStatusReason_KeepsOtherErrorsOut(t *testing.T) {
	ts := sqliteTriggers(t)
	trig := &Trigger{ID: "s-1", Name: "s-1", Type: TriggerTypeSIEM, Status: TriggerStatusActive, WorkflowName: "wf",
		TenantID: testTenantID, Owner: "alice", WorkflowVersion: "1.0.0",
		SIEM: &SIEMConfig{EventTypes: []string{"login"}, WindowSize: 48 * time.Hour, Enabled: true}}
	payload, err := marshalTriggerConfig(trig)
	require.NoError(t, err)
	require.NoError(t, ts.StoreTrigger(context.Background(), &business.TriggerRecord{
		ID: trig.ID, TenantID: trig.TenantID, Name: trig.Name, Type: string(trig.Type), Status: string(trig.Status),
		WorkflowName: trig.WorkflowName, ConfigPayload: payload, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}))
	_, answer := apiCall(t, restartedManager(t, ts), "GET", "/triggers/s-1", "")
	assert.Equal(t, "error", answer["status"])
	assert.Equal(t, "the controller could not set the trigger up; its log says why", answer["status_reason"])
	assert.Equal(t, []any{AttentionCannotRun}, answer["attention"])
}
