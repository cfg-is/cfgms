// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const lockedRunUnsupportedText = "this steward's version cannot run a library script while it is locked down; update the steward"

// startPersonLibraryRun queues what a person's run now of a script-run workflow
// queues for device, and returns the run ID.
func (h *lockdownHarness) startPersonLibraryRun(t *testing.T, device string) string {
	t.Helper()
	h.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) { return nil, nil })
	pin := h.libraryPin(t, "tenant-a", "lib-script")
	runID, err := run.StartScriptStep(context.Background(), h.manager, h.q, run.ScriptStep{
		Step: script.NewStepCapability(), Devices: []fleet.StewardResult{{ID: device, TenantID: "tenant-a"}},
		TenantID: "tenant-a", CreatedBy: "alice", ScriptRef: "lib-script", Shell: script.ShellBash, Pin: pin,
		Workflow:          &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "script-run-lib-script"},
		OperatorPrincipal: "alice", PersonRun: signedRun(device),
	})
	require.NoError(t, err)
	return runID
}

// settleFloor settles conn at the floor profile, as the end of its grace period does.
func settleFloor(conn *registry.StewardConnection) {
	floor := controlplaneTypes.FloorProfile()
	conn.SettleCapabilities(controlplaneTypes.CapabilityFloor, floor.CommandTypes, floor.SigningPayloadVersions)
}

// pastResolveWait is the start of a connection whose resolve wait (50 ms in the
// harness) is over and whose settle wait is not.
func pastResolveWait() time.Time { return time.Now().Add(-time.Second) }

// A locked steward whose settled connection does not declare the locked library
// run feature is sent nothing: its job ends with the controller's code and text,
// the entry is removed and the device slot is free. A connection still pending
// after the resolve wait is decided only once it settles.
func TestDispatcher_LockedLibraryRun_StewardTooOldIsNamed(t *testing.T) {
	for name, settle := range map[string]func(t *testing.T, h *lockdownHarness){
		"declared without the feature": func(t *testing.T, h *lockdownHarness) {
			h.connectDeclared(t, "old-1", "some_other_feature")
		},
		"floor profile": func(t *testing.T, h *lockdownHarness) {
			settleFloor(h.connect(t, "old-1"))
		},
		"settles to the floor after the resolve wait": func(t *testing.T, h *lockdownHarness) {
			conn := h.connectStartedAt(t, "old-1", pastResolveWait())
			time.AfterFunc(20*time.Millisecond, func() { settleFloor(conn) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			h.pred.lock("old-1")
			settle(t, h)
			runID := h.startPersonLibraryRun(t, "old-1")

			h.d.dispatchForDevice(context.Background(), "old-1")

			assert.Zero(t, h.cp.sentCount())
			assert.Empty(t, h.audit.allowed)
			job := h.onlyJob(t, runID)
			assert.Equal(t, run.ResultCodeLockedRunUnsupported, job.ResultCode)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Equal(t, lockedRunUnsupportedText, job.Stderr)
			assert.Equal(t, lockedRunUnsupportedText, run.JobResultDetail(job))
			assert.Empty(t, h.q.PeekForDevice("old-1"), "the entry is removed, not re-queued")
			assert.False(t, h.lockHeld("old-1"))
		})
	}
}

// A locked steward whose connection declares the feature after the resolve wait,
// before its grace period ends, is waited on and sent the library script.
func TestDispatcher_LockedLibraryRun_DeclaresAfterResolveWaitIsSent(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("new-1")
	conn := h.connectStartedAt(t, "new-1", pastResolveWait())
	runID := h.startPersonLibraryRun(t, "new-1")
	time.AfterFunc(20*time.Millisecond, func() {
		conn.SettleDeclaredCapabilities(controlplaneTypes.FloorProfile().CommandTypes,
			controlplaneTypes.SupportedSigningPayloadVersions(), []string{controlplaneTypes.FeatureLockedLibraryRun})
	})

	h.d.dispatchForDevice(context.Background(), "new-1")

	require.Equal(t, 1, h.cp.sentCount())
	assert.Equal(t, controlplaneTypes.CommandExecuteScript, h.cp.lastSent().Command.Type)
	assert.Empty(t, h.onlyJob(t, runID).ResultCode)
}

// Ending a locked library run the steward cannot run also ends, for good, a relay
// grant an earlier send of the execution left live.
func TestDispatcher_LockedLibraryRun_UnsupportedEndsALiveGrant(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "old-1")
	execID := h.startLibraryRun(t, "old-1")
	// The grant an earlier send of this execution left live.
	require.NoError(t, h.manager.CreateGrant("old-1", "tenant-a", execID, []string{"runs:read"}, time.Minute, business.RunOrigin{}))
	h.pred.lock("old-1")

	h.d.dispatchForDevice(context.Background(), "old-1")

	assert.Zero(t, h.cp.sentCount())
	_, err := h.manager.LookupGrant("old-1", execID)
	assert.ErrorIs(t, err, run.ErrGrantConsumed)
}

// The retry of an idempotent run follows an attempt that ran on the device: when
// the locked steward cannot run it, the job fails without the
// locked_run_unsupported code and its text says an earlier attempt ran.
func TestDispatcher_LockedLibraryRun_RetryDoesNotClaimNothingWasSent(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "old-1")
	runID := h.startPersonLibraryRun(t, "old-1")
	// Replace the first attempt's entry with its retry, as requeueIdempotent does.
	entries := h.q.PeekForDevice("old-1")
	require.Len(t, entries, 1)
	require.NoError(t, h.q.CancelExecution("old-1", entries[0].ExecutionID))
	retry := entries[0].RetryCopy("retry-1")
	retry.Metadata["retry_count"] = 1
	require.NoError(t, h.q.QueueExecution("old-1", retry))
	h.pred.lock("old-1")

	h.d.dispatchForDevice(context.Background(), "old-1")

	assert.Zero(t, h.cp.sentCount())
	job := h.onlyJob(t, runID)
	assert.Empty(t, job.ResultCode)
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Equal(t, "retry not sent: an earlier attempt ran on the device and failed; "+lockedRunUnsupportedText, job.Stderr)
	assert.NotContains(t, job.Stderr, "nothing")
	assert.Empty(t, h.q.PeekForDevice("old-1"), "the entry is removed, not re-queued")
	assert.False(t, h.lockHeld("old-1"))
}

// An unlocked steward without the feature is sent the library script as before.
func TestDispatcher_LockedLibraryRun_UnlockedStewardWithoutFeatureIsSent(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.connectDeclared(t, "normal-1")
	h.startPersonLibraryRun(t, "normal-1")

	h.d.dispatchForDevice(context.Background(), "normal-1")

	require.Equal(t, 1, h.cp.sentCount())
	assert.Equal(t, controlplaneTypes.CommandExecuteScript, h.cp.lastSent().Command.Type)
}

// When the capabilities of a locked steward cannot be read (this node holds no
// connection for it, nothing answers the question, or its connection never
// settles within the settle wait) nothing is sent, the job is not ended and the
// entry is left dispatched for a later cycle.
func TestDispatcher_LockedLibraryRun_UnreadableCapabilitiesKeepsEntry(t *testing.T) {
	for name, prepare := range map[string]func(t *testing.T, h *lockdownHarness){
		"no connection":        func(*testing.T, *lockdownHarness) {},
		"no capability source": func(_ *testing.T, h *lockdownHarness) { h.d.signingVersions = nil },
		"never settles": func(t *testing.T, h *lockdownHarness) {
			h.connectStartedAt(t, "gone-1", time.Now().Add(-2*lockdownSettleWait))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			h.pred.lock("gone-1")
			prepare(t, h)
			runID := h.startPersonLibraryRun(t, "gone-1")

			h.d.dispatchForDevice(context.Background(), "gone-1")

			assert.Zero(t, h.cp.sentCount())
			job := h.onlyJob(t, runID)
			assert.Empty(t, job.ResultCode)
			assert.False(t, job.Status.IsTerminal())
			assert.False(t, h.lockHeld("gone-1"))
			entries := h.q.PeekForDevice("gone-1")
			require.Len(t, entries, 1)
			assert.Equal(t, script.QueueStateDispatched, entries[0].State)
			_, warned := h.logs.FindWarn("Execution not sent: steward capabilities unavailable")
			assert.True(t, warned)
		})
	}
}

// A refusal by the lockdown also ends, for good, a relay grant an earlier send of
// the execution left live.
func TestDispatcher_Lockdown_RefusalEndsALiveGrant(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.d.SetGrantManager(h.manager)
	h.trackedJob(t, "locked-1", "exec-auto", nil, inlineExec())
	// The grant an earlier send of this execution left live.
	require.NoError(t, h.manager.CreateGrant("locked-1", "tenant-a", "exec-auto", []string{"runs:read"}, time.Minute, business.RunOrigin{}))
	h.pred.lock("locked-1")

	h.d.dispatchForDevice(context.Background(), "locked-1")

	assert.Zero(t, h.cp.sentCount())
	assert.Equal(t, run.ResultCodeRefused, h.onlyJob(t, "run-exec-auto").ResultCode)
	_, err := h.manager.LookupGrant("locked-1", "exec-auto")
	assert.ErrorIs(t, err, run.ErrGrantConsumed)
}
