// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/commands"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
)

func rejection(stewardID, commandID, reason string) *types.Response {
	return &types.Response{
		CommandID: commandID, StewardID: stewardID, Success: false, Message: reason,
		Timestamp: time.Now(), Details: map[string]interface{}{"reason": reason},
	}
}

// connectRejecting starts a steward client that refuses every command it
// receives with reason, as a real steward does: a response and no event.
func (e *trackerEnv) connectRejecting(t *testing.T, stewardID, reason string) {
	t.Helper()
	ctx := context.Background()
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": e.bus, "steward_id": stewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.NoError(t, client.SubscribeCommands(ctx, stewardID, cpinterfaces.CommandHandler(
		func(ctx context.Context, cmd *types.SignedCommand) error {
			return client.SendResponse(ctx, rejection(stewardID, cmd.Command.ID, reason))
		})))
}

func TestTrackerRecordsRejectionAsFailed(t *testing.T) {
	for _, reason := range []string{
		types.RejectionUnauthenticated, types.RejectionWrongSteward, types.RejectionStaleTimestamp,
		types.RejectionInvalidCommand, types.RejectionParamsTooLarge, types.RejectionDuplicateID,
	} {
		t.Run(reason, func(t *testing.T) {
			env := newTrackerEnv(t)
			env.connectRejecting(t, "steward-rejecting", reason)
			tracker := commands.NewTracker(commands.TrackerConfig{})
			pub := env.startPublisher(t, tracker.Track(env.server))

			require.NoError(t, pub.TriggerConfigSyncWithID(context.Background(), "reject-1", "steward-rejecting"))

			env.eventuallyScrapeContains(t, completionCount("sync_config", "failed", 1))
			assert.NotContains(t, scrapeSignals(t, env.reg), `outcome="timeout"`)
			assert.Equal(t, 0, tracker.InFlight())
		})
	}
}

func TestTrackerRejectionReasonFromMessage(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	cp := tracker.Local(env.server)
	require.NoError(t, cp.SendCommand(context.Background(), trackerSendCmd("msg-1", trackerSteward, types.CommandSyncConfig)))

	require.NoError(t, tracker.HandleResponse(context.Background(),
		&types.Response{CommandID: "msg-1", StewardID: trackerSteward, Message: types.RejectionStaleTimestamp}))

	assert.Equal(t, 0, tracker.InFlight())
	assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_config", "failed", 1)+"\n")
}

func TestTrackerTermFencedKeepsEntry(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	cp := tracker.Local(env.server)
	ctx := context.Background()
	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("fence-1", trackerSteward, types.CommandSyncConfig)))

	require.NoError(t, tracker.HandleResponse(ctx, rejection(trackerSteward, "fence-1", types.RejectionTermFenced)))
	assert.Equal(t, 1, tracker.InFlight())
	assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")

	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("fence-1", trackerSteward, types.CommandSyncConfig)))
	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "fence-1"}))
	out := scrapeSignals(t, env.reg)
	assert.Contains(t, out, completionCount("sync_config", "completed", 1)+"\n")
	assert.NotContains(t, out, `outcome="failed"`)
}

func TestTrackerDuplicateIDRejectionKeepsEarlierDelivery(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	cp := tracker.Local(env.server)
	ctx := context.Background()
	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("dup-1", trackerSteward, types.CommandSyncConfig)))
	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("dup-1", trackerSteward, types.CommandSyncConfig)))

	require.NoError(t, tracker.HandleResponse(ctx, rejection(trackerSteward, "dup-1", types.RejectionDuplicateID)))
	assert.Equal(t, 1, tracker.InFlight())
	assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "dup-1"}))
	out := scrapeSignals(t, env.reg)
	assert.Contains(t, out, completionCount("sync_config", "completed", 1)+"\n")
	assert.NotContains(t, out, `outcome="failed"`)
}

func TestTrackerResponseArrivingBeforeDeliveryReturns(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	ctx := context.Background()
	// The steward's refusal is handled while the inner send is still running.
	cp := tracker.Local(respondingDuringSend{ControlPlaneProvider: env.server, onSend: func(cmd *types.SignedCommand) {
		_ = tracker.HandleResponse(ctx, rejection(trackerSteward, cmd.Command.ID, types.RejectionInvalidCommand))
	}})

	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("early-1", trackerSteward, types.CommandSyncConfig)))
	assert.Equal(t, 0, tracker.InFlight())
	assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_config", "failed", 1)+"\n")
}

// respondingDuringSend wraps a real provider and runs onSend after the real
// send delivered the command and before it returns.
type respondingDuringSend struct {
	cpinterfaces.ControlPlaneProvider
	onSend func(cmd *types.SignedCommand)
}

func (r respondingDuringSend) SendCommand(ctx context.Context, cmd *types.SignedCommand) error {
	if err := r.ControlPlaneProvider.SendCommand(ctx, cmd); err != nil {
		return err
	}
	r.onSend(cmd)
	return nil
}

func TestTrackerIgnoresResponsesItMustNotAct(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	cp := tracker.Local(env.server)
	ctx := context.Background()
	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("ign-1", trackerSteward, types.CommandSyncConfig)))

	success := rejection(trackerSteward, "ign-1", types.RejectionInvalidCommand)
	success.Success = true
	for name, resp := range map[string]*types.Response{
		"nil":                nil,
		"success":            success,
		"unknown reason":     rejection(trackerSteward, "ign-1", "made_up"),
		"empty reason":       rejection(trackerSteward, "ign-1", ""),
		"another steward":    rejection("steward-other", "ign-1", types.RejectionInvalidCommand),
		"unknown command id": rejection(trackerSteward, "ign-unknown", types.RejectionInvalidCommand),
		"empty command id":   rejection(trackerSteward, "", types.RejectionInvalidCommand),
		"empty steward id":   rejection("", "ign-1", types.RejectionInvalidCommand),
	} {
		require.NoError(t, tracker.HandleResponse(ctx, resp), name)
		assert.Equal(t, 1, tracker.InFlight(), name)
	}
	assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")

	require.NoError(t, tracker.HandleResponse(ctx, rejection(trackerSteward, "ign-1", types.RejectionInvalidCommand)))
	require.NoError(t, tracker.HandleResponse(ctx, rejection(trackerSteward, "ign-1", types.RejectionInvalidCommand)))
	assert.Equal(t, 0, tracker.InFlight())
	assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_config", "failed", 1)+"\n")
}

// sendHook wraps a real provider: before runs ahead of the real send and may
// fail it; after runs once the real send delivered the command, before it returns.
type sendHook struct {
	cpinterfaces.ControlPlaneProvider
	before func(cmd *types.SignedCommand) error
	after  func(cmd *types.SignedCommand)
}

func (h sendHook) SendCommand(ctx context.Context, cmd *types.SignedCommand) error {
	if h.before != nil {
		if err := h.before(cmd); err != nil {
			return err
		}
	}
	if err := h.ControlPlaneProvider.SendCommand(ctx, cmd); err != nil {
		return err
	}
	if h.after != nil {
		h.after(cmd)
	}
	return nil
}

type hookedTracker struct {
	env     *trackerEnv
	tracker *commands.Tracker
	cp      cpinterfaces.ControlPlaneProvider
	mode    *sendMode
}

// sendMode picks what the hook does to the next send.
type sendMode struct {
	fail   bool
	refuse string
}

func newHookedTracker(t *testing.T) *hookedTracker {
	t.Helper()
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	mode := &sendMode{}
	ctx := context.Background()
	cp := tracker.Local(sendHook{
		ControlPlaneProvider: env.server,
		before: func(*types.SignedCommand) error {
			if mode.fail {
				return cpinterfaces.ErrStewardNotConnected
			}
			return nil
		},
		after: func(cmd *types.SignedCommand) {
			if mode.refuse != "" {
				_ = tracker.HandleResponse(ctx, rejection(trackerSteward, cmd.Command.ID, mode.refuse))
			}
		},
	})
	return &hookedTracker{env: env, tracker: tracker, cp: cp, mode: mode}
}

func (h *hookedTracker) send(t *testing.T, id string) error {
	t.Helper()
	return h.cp.SendCommand(context.Background(), trackerSendCmd(id, trackerSteward, types.CommandSyncConfig))
}

func (h *hookedTracker) complete(t *testing.T, id string) {
	t.Helper()
	require.NoError(t, h.tracker.HandleEvent(context.Background(),
		&types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: id}))
}

func (h *hookedTracker) requireCompletedOnce(t *testing.T) {
	t.Helper()
	out := scrapeSignals(t, h.env.reg)
	assert.Contains(t, out, completionCount("sync_config", "completed", 1)+"\n")
	assert.NotContains(t, out, `outcome="failed"`)
	assert.Equal(t, 0, h.tracker.InFlight())
}

func TestTrackerEarlyDuplicateIDRefusalOfResendKeepsRunningCommand(t *testing.T) {
	h := newHookedTracker(t)
	require.NoError(t, h.send(t, "early-dup"))

	h.mode.refuse = types.RejectionDuplicateID
	require.NoError(t, h.send(t, "early-dup"))
	h.mode.refuse = ""

	assert.Equal(t, 1, h.tracker.InFlight())
	assert.NotContains(t, scrapeSignals(t, h.env.reg), "cfgms_command_completion_seconds_count")

	h.complete(t, "early-dup")
	h.requireCompletedOnce(t)
}

func TestTrackerEarlyRefusalOfFirstSendRecordsFailedOnce(t *testing.T) {
	h := newHookedTracker(t)
	h.mode.refuse = types.RejectionInvalidCommand

	require.NoError(t, h.send(t, "early-first"))

	assert.Equal(t, 0, h.tracker.InFlight())
	assert.Contains(t, scrapeSignals(t, h.env.reg), completionCount("sync_config", "failed", 1)+"\n")
}

func TestTrackerFailedResendKeepsOutstandingDelivery(t *testing.T) {
	h := newHookedTracker(t)
	require.NoError(t, h.send(t, "resend-fail"))

	h.mode.fail = true
	require.True(t, errors.Is(h.send(t, "resend-fail"), cpinterfaces.ErrStewardNotConnected))
	h.mode.fail = false

	assert.Equal(t, 1, h.tracker.InFlight())
	h.complete(t, "resend-fail")
	h.requireCompletedOnce(t)
}

func TestTrackerFailedFirstSendRemovesEntry(t *testing.T) {
	h := newHookedTracker(t)
	h.mode.fail = true

	require.Error(t, h.send(t, "first-fail"))

	assert.Equal(t, 0, h.tracker.InFlight())
	assert.NotContains(t, scrapeSignals(t, h.env.reg), "cfgms_command_completion_seconds_count")
}

func TestTrackerTermFencedThenFailedRetryKeepsEntry(t *testing.T) {
	h := newHookedTracker(t)
	require.NoError(t, h.send(t, "fence-retry"))
	require.NoError(t, h.tracker.HandleResponse(context.Background(),
		rejection(trackerSteward, "fence-retry", types.RejectionTermFenced)))

	h.mode.fail = true
	require.Error(t, h.send(t, "fence-retry"))
	h.mode.fail = false
	assert.Equal(t, 1, h.tracker.InFlight())

	require.NoError(t, h.send(t, "fence-retry"))
	h.complete(t, "fence-retry")
	h.requireCompletedOnce(t)
}

func TestTrackerTermFencedThenRetryRefusedStaleIsFailed(t *testing.T) {
	h := newHookedTracker(t)
	require.NoError(t, h.send(t, "fence-stale"))
	require.NoError(t, h.tracker.HandleResponse(context.Background(),
		rejection(trackerSteward, "fence-stale", types.RejectionTermFenced)))

	h.mode.refuse = types.RejectionStaleTimestamp
	require.NoError(t, h.send(t, "fence-stale"))

	assert.Equal(t, 0, h.tracker.InFlight())
	assert.Contains(t, scrapeSignals(t, h.env.reg), completionCount("sync_config", "failed", 1)+"\n")
}

func TestTrackerFanOutCountsBeforeSend(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	client := env.connect(t, "steward-fan-ok", make(chan *types.SignedCommand, 16))
	cp := tracker.Local(env.server)
	ctx := context.Background()
	ids := []string{"steward-fan-ok", "steward-fan-gone"}

	result, err := cp.FanOutCommand(ctx, trackerSendCmd("fan-once", "", types.CommandSyncDNA), ids)
	require.NoError(t, err)
	require.Equal(t, []string{"steward-fan-ok"}, result.Succeeded)
	assert.Equal(t, 1, tracker.InFlight(), "the unreachable steward is not tracked")

	require.NoError(t, client.Stop(ctx))
	result, err = cp.FanOutCommand(ctx, trackerSendCmd("fan-once", "", types.CommandSyncDNA), ids)
	require.NoError(t, err)
	require.Empty(t, result.Succeeded)
	assert.Equal(t, 1, tracker.InFlight(), "a failed re-send keeps the entry its first delivery made")

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: "steward-fan-ok", CommandID: "fan-once"}))
	assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_dna", "completed", 1)+"\n")
	assert.Equal(t, 0, tracker.InFlight())
}

func TestTrackerResendAtCapJoinsAndSurvivesDuplicateIDRefusal(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{MaxPerSteward: 1})
	tracker.SetSignals(env.signals)
	ctx := context.Background()
	refuse := false
	cp := tracker.Local(sendHook{ControlPlaneProvider: env.server, after: func(cmd *types.SignedCommand) {
		if refuse {
			_ = tracker.HandleResponse(ctx, rejection(trackerSteward, cmd.Command.ID, types.RejectionDuplicateID))
		}
	}})
	send := func(id string) {
		require.NoError(t, cp.SendCommand(ctx, trackerSendCmd(id, trackerSteward, types.CommandSyncConfig)))
	}

	send("cap-x")
	send("cap-other")
	assert.Equal(t, 1, tracker.InFlight(), "a different command at the cap is not tracked")

	refuse = true
	send("cap-x")
	assert.Equal(t, 1, tracker.InFlight())
	assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "cap-x"}))
	assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_config", "completed", 1)+"\n")
}

func TestTrackerFanOutCountsEachListingOfASteward(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	env.connect(t, "steward-fan-twice", make(chan *types.SignedCommand, 16))
	cp := tracker.Local(env.server)
	ctx := context.Background()
	twice := []string{"steward-fan-twice", "steward-fan-twice"}

	result, err := cp.FanOutCommand(ctx, trackerSendCmd("fan-twice", "", types.CommandSyncDNA), twice)
	require.NoError(t, err)
	require.Equal(t, twice, result.Succeeded)

	require.NoError(t, tracker.HandleResponse(ctx, rejection("steward-fan-twice", "fan-twice", types.RejectionDuplicateID)))
	assert.Equal(t, 1, tracker.InFlight(), "the refusal of the second copy leaves the first delivery tracked")
	assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: "steward-fan-twice", CommandID: "fan-twice"}))
	out := scrapeSignals(t, env.reg)
	assert.Contains(t, out, completionCount("sync_dna", "completed", 1)+"\n")
	assert.NotContains(t, out, `outcome="failed"`)
	assert.Equal(t, 0, tracker.InFlight())
}

func TestTrackerFailedFanOutToAStewardListedTwiceLeavesNothing(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	cp := tracker.Local(env.server)

	result, err := cp.FanOutCommand(context.Background(), trackerSendCmd("fan-gone", "", types.CommandSyncDNA),
		[]string{"steward-fan-absent", "steward-fan-absent"})
	require.NoError(t, err)
	require.Empty(t, result.Succeeded)
	assert.Equal(t, 0, tracker.InFlight())
}

// A re-send whose inner send is still under way when the command ends and a
// later command reuses the ID must not take a hand-off away from that later
// command when it fails.
func TestTrackerFailedResendLeavesALaterCommandOfTheSameID(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	ctx := context.Background()
	plain := tracker.Local(env.server)
	send := func(cp cpinterfaces.ControlPlaneProvider) error {
		return cp.SendCommand(ctx, trackerSendCmd("reused-id", trackerSteward, types.CommandSyncConfig))
	}
	endsDuringSend := tracker.Local(sendHook{
		ControlPlaneProvider: env.server,
		before: func(*types.SignedCommand) error {
			require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "reused-id"}))
			require.NoError(t, send(plain))
			return cpinterfaces.ErrStewardNotConnected
		},
	})

	require.NoError(t, send(plain))
	require.Error(t, send(endsDuringSend))
	require.Equal(t, 1, tracker.InFlight())

	require.NoError(t, send(plain))
	require.NoError(t, tracker.HandleResponse(ctx, rejection(trackerSteward, "reused-id", types.RejectionDuplicateID)))
	assert.Equal(t, 1, tracker.InFlight(), "the later command still has its own delivery outstanding")
	assert.NotContains(t, scrapeSignals(t, env.reg), `outcome="failed"`)
}
