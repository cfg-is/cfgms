// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// Epic #6900: a locked steward runs a signed script with its cfg API scope
// withheld, and the result of that command says so.

// startSignedRunDeclaring queues a person's signed run for device-1 of a library
// script whose version declares the API actions in scope.
func startSignedRunDeclaring(t *testing.T, h *lockdownHarness, scope []string) string {
	t.Helper()
	h.connectDeclared(t, "device-1", controlplaneTypes.FeatureLockedLibraryRun, controlplaneTypes.FeaturePersonRunVerified)
	runID := h.startSignedRun(t, "device-1", signedRun("device-1"), map[string]string{"zone": "eu"})
	h.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) { return scope, nil })
	return runID
}

// deviceReports delivers device-1's terminal event for the run's only job, as
// the steward sends it for commandID: script_completed (the script ran and
// exited with exitCode) or command_failed (the steward could not run it).
func (h *lockdownHarness) deviceReports(t *testing.T, runID string, eventType controlplaneTypes.EventType, commandID string, exitCode int) *run.JobRecord {
	t.Helper()
	job := h.onlyJob(t, runID)
	details := map[string]interface{}{"execution_id": job.ExecutionID}
	if eventType == controlplaneTypes.EventScriptCompleted {
		details["exit_code"], details["stdout"] = float64(exitCode), "done"
	} else {
		details["error"] = "failed to apply execution context: no user is logged in"
	}
	require.NoError(t, h.cp.injectEvent(context.Background(), &controlplaneTypes.Event{
		ID: "evt-" + commandID, Type: eventType, StewardID: "device-1", CommandID: commandID,
		Timestamp: time.Now(), Details: details,
	}))
	return h.onlyJob(t, runID)
}

// scriptRan reports device-1's script_completed result, exit code 0, for commandID.
func (h *lockdownHarness) scriptRan(t *testing.T, runID, commandID string) *run.JobRecord {
	t.Helper()
	return h.deviceReports(t, runID, controlplaneTypes.EventScriptCompleted, commandID, 0)
}

// withheldCommands reads the withheld commands the job records: the latest and
// the one before it.
func (h *lockdownHarness) withheldCommands(t *testing.T, jobID string) (latest, previous string) {
	t.Helper()
	require.NoError(t, h.db.QueryRow(`SELECT api_access_command, api_access_prev_command FROM script_run_jobs WHERE job_id = ?`,
		jobID).Scan(&latest, &previous))
	return latest, previous
}

// sendAgain re-sends device-1's dispatched entry, as after a send whose delivery
// is unknown: the entry goes back to the queue, the device slot is freed (the
// TTL sweep), and the device is dispatched. It returns the new command's ID.
func (h *lockdownHarness) sendAgain(t *testing.T) string {
	t.Helper()
	before := h.cp.sentCount()
	_, err := h.queueStore.RequeueStale(0)
	require.NoError(t, err)
	h.d.releaseDevice("device-1")
	h.d.dispatchForDevice(context.Background(), "device-1")
	require.Equal(t, before+1, h.cp.sentCount(), "the entry is sent again")
	return h.cp.lastSent().Command.ID
}

func TestDispatcher_APIAccess_LockedSendRecordsWhatItWithheld(t *testing.T) {
	for name, tc := range map[string]struct {
		locked    bool
		scope     []string
		wantScope bool
		wantNote  string
	}{
		"locked, the script declares API actions":   {true, []string{"runs:read"}, false, "ran without cfg API access (steward locked)"},
		"locked, the script declares none":          {true, nil, false, ""},
		"unlocked, the script declares API actions": {false, []string{"runs:read"}, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			if tc.locked {
				h.pred.lock("device-1")
			}
			runID := startSignedRunDeclaring(t, h, tc.scope)

			h.d.dispatchForDevice(context.Background(), "device-1")

			require.Equal(t, 1, h.cp.sentCount())
			cmd := h.cp.lastSent().Command
			if tc.wantScope {
				assert.Equal(t, tc.scope, cmd.Params["required_api_scope"])
			} else {
				assert.NotContains(t, cmd.Params, "required_api_scope")
			}
			sent := h.onlyJob(t, runID)
			latest, _ := h.withheldCommands(t, sent.JobID)
			if tc.wantNote != "" {
				assert.Equal(t, cmd.ID, latest, "the job records the command that withheld access")
			} else {
				assert.Empty(t, latest, "a command that withholds nothing is not recorded")
			}
			assert.Empty(t, run.JobNote(sent), "a job with no result yet does not claim the script ran")

			assert.Equal(t, tc.wantNote, run.JobNote(h.scriptRan(t, runID, cmd.ID)))
		})
	}
}

// The note says the script ran: a command the steward could not run has none,
// while a script that ran and failed keeps it.
func TestDispatcher_APIAccess_NoteOnlyWhenTheScriptRan(t *testing.T) {
	for name, tc := range map[string]struct {
		event    controlplaneTypes.EventType
		exitCode int
		wantNote string
	}{
		"the steward could not run the command": {controlplaneTypes.EventCommandFailed, 0, ""},
		"the script ran and failed":             {controlplaneTypes.EventScriptCompleted, 3, run.APIAccessWithheldNote},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			h.pred.lock("device-1")
			runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
			h.d.dispatchForDevice(context.Background(), "device-1")
			require.Equal(t, 1, h.cp.sentCount())

			job := h.deviceReports(t, runID, tc.event, h.cp.lastSent().Command.ID, tc.exitCode)

			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Empty(t, job.ResultCode)
			assert.Equal(t, tc.wantNote, run.JobNote(job))
		})
	}
}

// A send that cannot record what it withholds does not happen.
func TestDispatcher_APIAccess_FailedRecordSendsNothing(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("device-1")
	runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
	// The real store refuses exactly this write; every other one still works.
	_, err := h.db.Exec(`CREATE TRIGGER refuse_api_access BEFORE UPDATE OF api_access_command ON script_run_jobs
BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	require.NoError(t, err)

	h.d.dispatchForDevice(context.Background(), "device-1")

	assert.Zero(t, h.cp.sentCount())
	job := h.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusPending, job.Status)
	assert.Nil(t, job.DispatchedAt, "nothing says it was sent")
	assert.False(t, h.lockHeld("device-1"))
}

// A job that is no longer pending cannot record what the command withholds, so
// the command is not sent.
func TestDispatcher_APIAccess_JobNotPendingSendsNothing(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("device-1")
	runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
	job := h.onlyJob(t, runID)
	_, err := h.db.Exec(`UPDATE script_run_jobs SET status = 'cancelled' WHERE job_id = ?`, job.JobID)
	require.NoError(t, err)

	h.d.dispatchForDevice(context.Background(), "device-1")

	assert.Zero(t, h.cp.sentCount())
}

// A send whose stamp fails is not sent and leaves the job's record as it was:
// an earlier send's withheld command still labels that send's result.
func TestDispatcher_APIAccess_FailedStampRestoresTheRecord(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("device-1")
	runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
	job := h.onlyJob(t, runID)
	require.NoError(t, h.manager.RecordJobAPIAccess(context.Background(), runID, job.JobID, "cmd-earlier"))
	_, err := h.db.Exec(`CREATE TRIGGER refuse_stamp BEFORE UPDATE OF dispatched_at ON script_run_jobs
BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	require.NoError(t, err)

	h.d.dispatchForDevice(context.Background(), "device-1")

	assert.Zero(t, h.cp.sentCount())
	latest, previous := h.withheldCommands(t, job.JobID)
	assert.Equal(t, "cmd-earlier", latest, "the record is restored")
	assert.Empty(t, previous)
	assert.Equal(t, run.APIAccessWithheldNote, run.JobNote(h.scriptRan(t, runID, "cmd-earlier")))
}

// A command that never left the controller leaves no record of what it withheld.
func TestDispatcher_APIAccess_UnsentCommandLeavesNoRecord(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("device-1")
	runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
	h.cp.sendErr = controlplaneInterfaces.ErrStewardNotConnected

	h.d.dispatchForDevice(context.Background(), "device-1")

	job := h.onlyJob(t, runID)
	latest, previous := h.withheldCommands(t, job.JobID)
	assert.Empty(t, latest)
	assert.Empty(t, previous)
	assert.Nil(t, job.DispatchedAt)
}

// The note follows the command whose script reported the result, not the last
// send: of two sends of one entry, each labels only its own result.
func TestDispatcher_APIAccess_NoteFollowsTheReportingCommand(t *testing.T) {
	for name, tc := range map[string]struct {
		firstLocked, secondLocked bool
		reportFirst               bool
		wantNote                  string
	}{
		"first with access, second locked: the first reports":  {false, true, true, ""},
		"first with access, second locked: the second reports": {false, true, false, run.APIAccessWithheldNote},
		"first locked, second with access: the first reports":  {true, false, true, run.APIAccessWithheldNote},
		"first locked, second with access: the second reports": {true, false, false, ""},
		"both locked: the first reports":                       {true, true, true, run.APIAccessWithheldNote},
		"both locked: the second reports":                      {true, true, false, run.APIAccessWithheldNote},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			if tc.firstLocked {
				h.pred.lock("device-1")
			}
			runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
			h.d.dispatchForDevice(context.Background(), "device-1")
			require.Equal(t, 1, h.cp.sentCount())
			first := h.cp.lastSent().Command.ID

			h.pred.set("device-1", tc.secondLocked)
			second := h.sendAgain(t)
			require.NotEqual(t, first, second)

			reporting := second
			if tc.reportFirst {
				reporting = first
			}
			assert.Equal(t, tc.wantNote, run.JobNote(h.scriptRan(t, runID, reporting)))
		})
	}
}

// A send with access writes no record, so a store that refuses the record does
// not hold it back, and an earlier withheld command cannot label its result.
func TestDispatcher_APIAccess_SendWithAccessRecordsNothing(t *testing.T) {
	h := newLockdownHarness(t, true)
	runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
	job := h.onlyJob(t, runID)
	require.NoError(t, h.manager.RecordJobAPIAccess(context.Background(), runID, job.JobID, "cmd-earlier"))
	_, err := h.db.Exec(`CREATE TRIGGER refuse_api_access BEFORE UPDATE OF api_access_command ON script_run_jobs
BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	require.NoError(t, err)

	h.d.dispatchForDevice(context.Background(), "device-1")

	require.Equal(t, 1, h.cp.sentCount())
	assert.Empty(t, run.JobNote(h.scriptRan(t, runID, h.cp.lastSent().Command.ID)))
}

// A script whose process started and then failed (for example killed at its
// timeout) ran without cfg API access, and the steward says it started: its
// command_failed result keeps the note.
func TestDispatcher_APIAccess_StartedScriptThatFailedKeepsTheNote(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("device-1")
	runID := startSignedRunDeclaring(t, h, []string{"runs:read"})
	h.d.dispatchForDevice(context.Background(), "device-1")
	require.Equal(t, 1, h.cp.sentCount())
	commandID := h.cp.lastSent().Command.ID
	job := h.onlyJob(t, runID)

	require.NoError(t, h.cp.injectEvent(context.Background(), &controlplaneTypes.Event{
		ID: "evt-" + commandID, Type: controlplaneTypes.EventCommandFailed, StewardID: "device-1", CommandID: commandID,
		Timestamp: time.Now(), Details: map[string]interface{}{
			"execution_id":    job.ExecutionID,
			"error":           "script execution timed out after 1s",
			"timeout_seconds": "1",
			"script_started":  "true",
		},
	}))

	job = h.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Empty(t, job.ResultCode)
	assert.True(t, job.APIAccessWithheld)
	assert.Equal(t, run.APIAccessWithheldNote, run.JobNote(job))
}

// ranCommand counts a command_failed event as run only when its details say the
// script's process had started.
func TestRanCommand(t *testing.T) {
	for name, tc := range map[string]struct {
		eventType controlplaneTypes.EventType
		details   map[string]interface{}
		want      string
	}{
		"script_completed":                    {controlplaneTypes.EventScriptCompleted, map[string]interface{}{"exit_code": float64(0)}, "cmd-1"},
		"command_failed, started as a string": {controlplaneTypes.EventCommandFailed, map[string]interface{}{"script_started": "true"}, "cmd-1"},
		"command_failed, started as a bool":   {controlplaneTypes.EventCommandFailed, map[string]interface{}{"script_started": true}, "cmd-1"},
		"command_failed, no script_started":   {controlplaneTypes.EventCommandFailed, map[string]interface{}{"error": "no user is logged in"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			event := &controlplaneTypes.Event{Type: tc.eventType, CommandID: "cmd-1", Details: tc.details}
			assert.Equal(t, tc.want, ranCommand(event, tc.eventType == controlplaneTypes.EventCommandFailed))
		})
	}
}
