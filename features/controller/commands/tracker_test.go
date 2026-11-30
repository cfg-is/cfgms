// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package commands_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/health"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

const trackerSteward = "steward-tracked"

// trackerEnv is a real memory control plane with one connected steward whose
// received commands arrive on received.
type trackerEnv struct {
	bus      *memory.Bus
	server   *memory.Provider
	client   *memory.Provider
	reg      *health.SignalRegistry
	signals  *commands.Signals
	received chan *types.SignedCommand
}

func newTrackerEnv(t *testing.T) *trackerEnv {
	t.Helper()
	ctx := context.Background()
	bus := memory.NewBus()

	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	env := &trackerEnv{bus: bus, server: server, received: make(chan *types.SignedCommand, 16)}
	env.client = env.connect(t, trackerSteward, env.received)

	env.reg = health.NewSignalRegistry()
	sig, err := commands.NewSignals(env.reg)
	require.NoError(t, err)
	env.signals = sig
	return env
}

// connect starts a real steward client for stewardID on the env's bus whose
// received commands arrive on received.
func (e *trackerEnv) connect(t *testing.T, stewardID string, received chan *types.SignedCommand) *memory.Provider {
	t.Helper()
	ctx := context.Background()
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": e.bus, "steward_id": stewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.NoError(t, client.SubscribeCommands(ctx, stewardID, cpinterfaces.CommandHandler(
		func(_ context.Context, cmd *types.SignedCommand) error {
			received <- cmd
			return nil
		})))
	return client
}

// startPublisher builds and starts a publisher over cp with the env's signals.
func (e *trackerEnv) startPublisher(t *testing.T, cp cpinterfaces.ControlPlaneProvider) *commands.Publisher {
	t.Helper()
	pub, err := commands.New(&commands.Config{ControlPlane: cp, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	pub.SetSignals(e.signals)
	require.NoError(t, pub.Start(context.Background()))
	t.Cleanup(func() { _ = pub.Stop(context.Background()) })
	return pub
}

// nextCommandID returns the ID of the next command the steward received.
func (e *trackerEnv) nextCommandID(t *testing.T) string {
	t.Helper()
	select {
	case cmd := <-e.received:
		return cmd.Command.ID
	case <-time.After(5 * time.Second):
		t.Fatal("steward received no command")
		return ""
	}
}

// reply publishes a steward event for commandID from the real steward client.
func (e *trackerEnv) reply(t *testing.T, stewardID, commandID string, eventType types.EventType) {
	t.Helper()
	require.NoError(t, e.client.PublishEvent(context.Background(), &types.Event{
		ID: commandID + "-" + string(eventType), Type: eventType, StewardID: stewardID, CommandID: commandID,
	}))
}

func (e *trackerEnv) eventuallyScrapeContains(t *testing.T, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return strings.Contains(scrapeSignals(t, e.reg), want+"\n")
	}, 5*time.Second, 5*time.Millisecond, "scrape never contained %q", want)
}

func TestTrackerRecordsConfigSyncCompletion(t *testing.T) {
	for _, tc := range []struct {
		event   types.EventType
		outcome string
	}{
		{types.EventCommandCompleted, commands.OutcomeCompleted},
		{types.EventCommandFailed, commands.OutcomeFailed},
	} {
		t.Run(tc.outcome, func(t *testing.T) {
			env := newTrackerEnv(t)
			pub := env.startPublisher(t, env.server)

			require.NoError(t, pub.TriggerConfigSyncWithID(context.Background(), "delivery-1", trackerSteward))
			id := env.nextCommandID(t)
			require.Equal(t, "delivery-1", id)
			env.reply(t, trackerSteward, id, tc.event)

			env.eventuallyScrapeContains(t, completionCount("sync_config", tc.outcome, 1))
		})
	}
}

// drain stops the server provider, which waits for every in-flight event
// handler, so the scrape afterwards reflects every event already published.
func (e *trackerEnv) drain(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, e.server.Stop(ctx))
}

func trackerSendCmd(id, stewardID string, cmdType types.CommandType) *types.SignedCommand {
	return &types.SignedCommand{Command: types.Command{ID: id, Type: cmdType, StewardID: stewardID, Timestamp: time.Now()}}
}

func TestTrackerRecordsPublishCommandCompletionAndTimeout(t *testing.T) {
	t.Run("completed", func(t *testing.T) {
		env := newTrackerEnv(t)
		pub := env.startPublisher(t, env.server)

		id, err := pub.PublishCommand(context.Background(), trackerSteward, types.CommandSyncDNA, nil)
		require.NoError(t, err)
		require.Equal(t, id, env.nextCommandID(t))
		env.reply(t, trackerSteward, id, types.EventCommandCompleted)

		env.eventuallyScrapeContains(t, completionCount("sync_dna", "completed", 1))
	})

	t.Run("timeout", func(t *testing.T) {
		env := newTrackerEnv(t)
		tracker := commands.NewTracker(commands.TrackerConfig{Window: 30 * time.Millisecond})
		pub := env.startPublisher(t, tracker.Track(env.server))

		_, err := pub.PublishCommand(context.Background(), trackerSteward, types.CommandSyncDNA, nil)
		require.NoError(t, err)

		env.eventuallyScrapeContains(t, completionCount("sync_dna", "timeout", 1))
		assert.Equal(t, 0, tracker.InFlight(), "an expired entry must be removed")
	})
}

func TestTrackerRecordsOnce(t *testing.T) {
	ctx := context.Background()

	t.Run("duplicate terminal event", func(t *testing.T) {
		env := newTrackerEnv(t)
		pub := env.startPublisher(t, env.server)

		id, err := pub.PublishCommand(ctx, trackerSteward, types.CommandSyncDNA, nil)
		require.NoError(t, err)
		env.reply(t, trackerSteward, id, types.EventCommandCompleted)
		env.eventuallyScrapeContains(t, completionCount("sync_dna", "completed", 1))

		env.reply(t, trackerSteward, id, types.EventCommandCompleted)
		env.drain(t)
		assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_dna", "completed", 1)+"\n")
	})

	t.Run("terminal event after timeout", func(t *testing.T) {
		env := newTrackerEnv(t)
		tracker := commands.NewTracker(commands.TrackerConfig{Window: 30 * time.Millisecond})
		pub := env.startPublisher(t, tracker.Track(env.server))

		id, err := pub.PublishCommand(ctx, trackerSteward, types.CommandSyncDNA, nil)
		require.NoError(t, err)
		env.eventuallyScrapeContains(t, completionCount("sync_dna", "timeout", 1))

		env.reply(t, trackerSteward, id, types.EventCommandCompleted)
		env.drain(t)
		out := scrapeSignals(t, env.reg)
		assert.NotContains(t, out, `cfgms_command_completion_seconds_count{command_type="sync_dna",outcome="completed"}`)
		assert.Contains(t, out, completionCount("sync_dna", "timeout", 1)+"\n")
	})

	t.Run("never tracked command", func(t *testing.T) {
		env := newTrackerEnv(t)
		env.startPublisher(t, env.server)

		env.reply(t, trackerSteward, "never-sent", types.EventCommandCompleted)
		env.drain(t)
		assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")
	})

	t.Run("another steward's event", func(t *testing.T) {
		env := newTrackerEnv(t)
		tracker := commands.NewTracker(commands.TrackerConfig{})
		pub := env.startPublisher(t, tracker.Track(env.server))

		id, err := pub.PublishCommand(ctx, trackerSteward, types.CommandSyncDNA, nil)
		require.NoError(t, err)
		env.reply(t, "steward-other", id, types.EventCommandCompleted)
		env.drain(t)
		assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")
		assert.Equal(t, 1, tracker.InFlight())
	})
}

func TestTrackerStopClearsEntries(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	cp := tracker.Track(env.server)
	ctx := context.Background()

	for _, id := range []string{"stop-1", "stop-2", "stop-3"} {
		require.NoError(t, cp.SendCommand(ctx, trackerSendCmd(id, trackerSteward, types.CommandSyncDNA)))
	}
	require.Equal(t, 3, tracker.InFlight())

	tracker.Stop()
	assert.Equal(t, 0, tracker.InFlight())

	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("after-stop", trackerSteward, types.CommandReconnect)))
	assert.Equal(t, 1, tracker.InFlight())
}

func TestTrackerCapsEntriesPerSteward(t *testing.T) {
	env := newTrackerEnv(t)
	env.connect(t, "steward-second", make(chan *types.SignedCommand, 16))
	tracker := commands.NewTracker(commands.TrackerConfig{MaxPerSteward: 3})
	tracker.SetSignals(env.signals)
	cp := tracker.Track(env.server)
	ctx := context.Background()

	for _, id := range []string{"cap-1", "cap-2", "cap-3", "cap-4", "cap-5"} {
		require.NoError(t, cp.SendCommand(ctx, trackerSendCmd(id, trackerSteward, types.CommandSyncDNA)))
	}
	assert.Equal(t, 3, tracker.InFlight())
	assert.Contains(t, scrapeSignals(t, env.reg), sendLine("sync_dna", "sent", 5)+"\n")

	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("second-1", "steward-second", types.CommandSyncDNA)))
	assert.Equal(t, 4, tracker.InFlight(), "another steward's commands are tracked")

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "cap-4"}))
	assert.Equal(t, 4, tracker.InFlight(), "an untracked command's completion changes nothing")
	assert.NotContains(t, scrapeSignals(t, env.reg), "cfgms_command_completion_seconds_count")

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "cap-1"}))
	assert.Equal(t, 3, tracker.InFlight())
	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("cap-6", trackerSteward, types.CommandSyncDNA)))
	assert.Equal(t, 4, tracker.InFlight(), "a completion frees a place for the steward")

	tracker.Stop()
	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("cap-7", trackerSteward, types.CommandSyncDNA)))
	assert.Equal(t, 1, tracker.InFlight(), "Stop resets the steward's count")
}

func TestTrackerPerStewardCountDoesNotDrift(t *testing.T) {
	const maxPer = 3
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{MaxPerSteward: maxPer})
	tracker.SetSignals(env.signals)
	cp := tracker.Track(env.server)
	ctx := context.Background()

	for i := 0; i < 2*maxPer; i++ {
		id := "done-" + strconv.Itoa(i)
		require.NoError(t, cp.SendCommand(ctx, trackerSendCmd(id, trackerSteward, types.CommandSyncDNA)))
		require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandFailed, StewardID: trackerSteward, CommandID: id}))
	}
	for i := 0; i < 2*maxPer; i++ {
		require.Error(t, cp.SendCommand(ctx, trackerSendCmd("late-"+strconv.Itoa(i), "steward-late", types.CommandSyncDNA)))
	}
	_, err := cp.FanOutCommand(ctx, trackerSendCmd("fan-late", "", types.CommandSyncDNA), []string{"steward-late"})
	require.NoError(t, err)
	require.Equal(t, 0, tracker.InFlight())

	env.connect(t, "steward-late", make(chan *types.SignedCommand, 16))
	for i := 0; i < maxPer; i++ {
		require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("again-"+strconv.Itoa(i), trackerSteward, types.CommandSyncDNA)))
		require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("now-"+strconv.Itoa(i), "steward-late", types.CommandSyncDNA)))
	}
	assert.Equal(t, 2*maxPer, tracker.InFlight())
}

func TestTrackerSendOutcomes(t *testing.T) {
	ctx := context.Background()

	t.Run("unconnected steward through the publisher", func(t *testing.T) {
		env := newTrackerEnv(t)
		tracker := commands.NewTracker(commands.TrackerConfig{})
		pub := env.startPublisher(t, tracker.Track(env.server))

		require.Error(t, pub.PublishCommandWithID(ctx, "missing-1", "steward-missing", types.CommandSyncConfig, nil))
		assert.Contains(t, scrapeSignals(t, env.reg), sendLine("sync_config", "send_failed", 1)+"\n")
		assert.Equal(t, 0, tracker.InFlight())
	})

	t.Run("send through Track without a publisher", func(t *testing.T) {
		env := newTrackerEnv(t)
		tracker := commands.NewTracker(commands.TrackerConfig{})
		tracker.SetSignals(env.signals)

		require.NoError(t, tracker.Track(env.server).SendCommand(ctx, trackerSendCmd("direct-1", trackerSteward, types.CommandSyncConfig)))
		assert.Contains(t, scrapeSignals(t, env.reg), sendLine("sync_config", "sent", 1)+"\n")
		assert.Equal(t, 1, tracker.InFlight())
	})
}

func TestTrackerResendUnderSameID(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	pub := env.startPublisher(t, tracker.Track(env.server))
	ctx := context.Background()

	require.NoError(t, pub.PublishCommandWithID(ctx, "dup-1", trackerSteward, types.CommandSyncConfig, nil))
	require.NoError(t, pub.PublishCommandWithID(ctx, "dup-1", trackerSteward, types.CommandSyncConfig, nil))
	assert.Contains(t, scrapeSignals(t, env.reg), sendLine("sync_config", "sent", 2)+"\n")
	assert.Equal(t, 1, tracker.InFlight())

	env.reply(t, trackerSteward, "dup-1", types.EventCommandCompleted)
	env.reply(t, trackerSteward, "dup-1", types.EventCommandCompleted)
	env.drain(t)
	assert.Contains(t, scrapeSignals(t, env.reg), completionCount("sync_config", "completed", 1)+"\n")
	assert.Equal(t, 0, tracker.InFlight())
}

// peerForwardingProvider decorates a real provider (not a mock of a CFGMS
// component): a local "not connected" send is reported as delivered, standing
// in for a forward to the peer controller that holds the steward's stream.
type peerForwardingProvider struct {
	cpinterfaces.ControlPlaneProvider
}

func (p peerForwardingProvider) SendCommand(ctx context.Context, cmd *types.SignedCommand) error {
	if err := p.ControlPlaneProvider.SendCommand(ctx, cmd); !errors.Is(err, cpinterfaces.ErrStewardNotConnected) {
		return err
	}
	return nil
}

func TestTrackerLayeringForwardedSendRecordsNothingLocally(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)
	origin := tracker.Origin(peerForwardingProvider{tracker.Local(env.server)})

	require.NoError(t, origin.SendCommand(context.Background(), trackerSendCmd("fwd-1", "steward-on-peer", types.CommandSyncConfig)))
	out := scrapeSignals(t, env.reg)
	assert.NotContains(t, out, sendLine("sync_config", "send_failed", 1))
	assert.NotContains(t, out, sendLine("sync_config", "sent", 1))
	assert.Equal(t, 0, tracker.InFlight())
}

func TestTrackerFanOut(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(env.signals)

	result, err := tracker.Track(env.server).FanOutCommand(context.Background(),
		trackerSendCmd("fan-1", "", types.CommandSyncDNA), []string{trackerSteward, "steward-missing"})
	require.NoError(t, err)
	require.Equal(t, []string{trackerSteward}, result.Succeeded)

	out := scrapeSignals(t, env.reg)
	assert.Contains(t, out, sendLine("sync_dna", "sent", 1)+"\n")
	assert.Contains(t, out, sendLine("sync_dna", "send_failed", 1)+"\n")
	assert.Equal(t, 1, tracker.InFlight())
}

func TestPublisherSharesTrackerOfTrackedProvider(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	pub := env.startPublisher(t, tracker.Track(env.server))
	ctx := context.Background()

	_, err := pub.PublishCommand(ctx, trackerSteward, types.CommandSyncDNA, nil)
	require.NoError(t, err)
	require.Equal(t, 1, tracker.InFlight(), "the publisher must send through the supplied tracker")

	var timedOut atomic.Bool
	_, err = pub.PublishCommandWithCallback(ctx, trackerSteward, types.CommandReconnect, nil,
		20*time.Millisecond, nil, func() { timedOut.Store(true) })
	require.NoError(t, err)
	require.Eventually(t, timedOut.Load, 5*time.Second, 5*time.Millisecond)

	env.eventuallyScrapeContains(t, completionCount("reconnect", "timeout", 1))
	assert.Equal(t, 1, tracker.InFlight(), "the callback command's entry must be gone; the default-window entry remains")
}

func TestPublisherCarriesCallerWindowToTracker(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	pub := env.startPublisher(t, tracker.Track(env.server))

	id, err := pub.PublishCommandWithCallback(context.Background(), trackerSteward, types.CommandReconnect, nil,
		40*time.Millisecond, nil, nil)
	require.NoError(t, err)
	require.Equal(t, id, env.nextCommandID(t))
	// A non-terminal event stops the publisher's callback timer, so only the
	// tracker's own timer, armed with the caller window, can record the timeout.
	env.reply(t, trackerSteward, id, types.EventCommandReceived)

	env.eventuallyScrapeContains(t, completionCount("reconnect", "timeout", 1))
	require.Eventually(t, func() bool { return tracker.InFlight() == 0 }, 5*time.Second, 5*time.Millisecond)
}

func TestTrackerNilSignals(t *testing.T) {
	env := newTrackerEnv(t)
	tracker := commands.NewTracker(commands.TrackerConfig{Window: 20 * time.Millisecond})
	cp := tracker.Track(env.server)
	ctx := context.Background()

	require.NoError(t, cp.SendCommand(ctx, trackerSendCmd("nil-1", trackerSteward, types.CommandSyncConfig)))
	require.Error(t, cp.SendCommand(ctx, trackerSendCmd("nil-2", "steward-missing", types.CommandSyncConfig)))
	_, err := cp.FanOutCommand(ctx, trackerSendCmd("nil-3", "", types.CommandSyncDNA), []string{trackerSteward, "steward-missing"})
	require.NoError(t, err)
	_, err = cp.FanOutCommand(ctx, trackerSendCmd("nil-4", "", types.CommandSyncDNA), nil)
	require.Error(t, err)

	require.NoError(t, tracker.HandleEvent(ctx, &types.Event{Type: types.EventCommandCompleted, StewardID: trackerSteward, CommandID: "nil-1"}))
	require.Eventually(t, func() bool { return tracker.InFlight() == 0 }, 5*time.Second, 5*time.Millisecond)

	pub, err := commands.New(&commands.Config{ControlPlane: cp, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	require.NoError(t, pub.Start(ctx))
	t.Cleanup(func() { _ = pub.Stop(context.Background()) })
	id, err := pub.PublishCommand(ctx, trackerSteward, types.CommandSyncDNA, nil)
	require.NoError(t, err)
	env.reply(t, trackerSteward, id, types.EventCommandFailed)
	require.Error(t, pub.PublishCommandWithID(ctx, "nil-5", "steward-missing", types.CommandSyncDNA, nil))
	require.Eventually(t, func() bool { return tracker.InFlight() == 0 }, 5*time.Second, 5*time.Millisecond)
	assert.NotContains(t, scrapeSignals(t, env.reg), "} 1", "no recorder was set, so nothing may be recorded")
}
