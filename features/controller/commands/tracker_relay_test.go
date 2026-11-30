// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
)

type relayRecorder struct {
	mu     sync.Mutex
	events []*types.Event
}

func (r *relayRecorder) relay(event *types.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *relayRecorder) snapshot() []*types.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*types.Event(nil), r.events...)
}

func TestTrackerRelaysTerminalEventOfUntrackedCommand(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	rec := &relayRecorder{}
	tracker.SetRelay(rec.relay)
	cp := tracker.Local(env.server)
	ctx := context.Background()
	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("tracked-1", trackerSteward, types.CommandSyncConfig)))

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "tracked-1"}))
	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandReceived, StewardID: trackerSteward, CommandID: "untracked-1"}))
	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandFailed, CommandID: "untracked-1"}))
	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandFailed, StewardID: trackerSteward}))
	require.NoError(t, tracker.HandleEvent(ctx, nil))
	assert.Empty(t, rec.snapshot(), "tracked, non-terminal and incomplete events are not relayed")

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandFailed, StewardID: trackerSteward, CommandID: "untracked-1"}))
	got := rec.snapshot()
	require.Len(t, got, 1)
	assert.Equal(t, trackerSteward, got[0].StewardID)
	assert.Equal(t, "untracked-1", got[0].CommandID)
	assert.Equal(t, types.EventCommandFailed, got[0].Type)
}

func TestTrackerWithoutRelayDropsUntrackedEvent(t *testing.T) {
	tracker := commands.NewTracker(commands.TrackerConfig{})
	require.NotPanics(t, func() {
		require.NoError(t, tracker.HandleEvent(context.Background(),
			&types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "nobody"}))
	})
	tracker.SetRelay(nil)
	require.NotPanics(t, func() {
		require.NoError(t, tracker.HandleEvent(context.Background(),
			&types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "nobody"}))
	})
}

func TestLocalProviderReceiveCommandEvent(t *testing.T) {
	type eventReceiver interface {
		ReceiveCommandEvent(ctx context.Context, event *types.Event) bool
	}
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	rec := &relayRecorder{}
	tracker.SetRelay(rec.relay)
	ctx := context.Background()

	local, ok := tracker.Local(env.server).(eventReceiver)
	require.True(t, ok, "the Local provider receives relayed events")
	require.NoError(t, local.(interface {
		SendCommand(context.Context, *types.SignedCommand) error
	}).SendCommand(ctx, trackerSendCmd("peer-1", trackerSteward, types.CommandSyncConfig)))

	assert.True(t, local.ReceiveCommandEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "peer-1"}))
	assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_config", "completed", 1)+"\n")
	assert.Equal(t, 0, tracker.InFlight())

	assert.False(t, local.ReceiveCommandEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "peer-1"}))
	assert.False(t, local.ReceiveCommandEvent(ctx, &types.Event{Type: types.EventCommandReceived, StewardID: trackerSteward, CommandID: "peer-1"}))
	assert.False(t, local.ReceiveCommandEvent(ctx, nil))
	assert.Empty(t, rec.snapshot(), "an event from a peer is never relayed again")

	_, ok = tracker.Origin(env.server).(eventReceiver)
	assert.False(t, ok, "the Origin provider does not receive relayed events")
	_, ok = tracker.Track(env.server).(eventReceiver)
	assert.False(t, ok, "the Track provider does not receive relayed events")
}
