// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dispatcher

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/health"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// signalsEnv is the controller server's wiring in miniature: one tracked memory
// control plane shared by the dispatcher and a started command publisher, and
// one connected steward client whose received commands arrive on received.
type signalsEnv struct {
	client   *memory.Provider
	tracker  *commands.Tracker
	cp       cpinterfaces.ControlPlaneProvider
	reg      *health.SignalRegistry
	received chan *controlplaneTypes.SignedCommand
}

func newSignalsEnv(t *testing.T, stewardID string) *signalsEnv {
	t.Helper()
	ctx := context.Background()
	bus := memory.NewBus()

	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": stewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	received := make(chan *controlplaneTypes.SignedCommand, 16)
	require.NoError(t, client.SubscribeCommands(ctx, stewardID, func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
		received <- cmd
		return nil
	}))

	reg := health.NewSignalRegistry()
	sig, err := commands.NewSignals(reg)
	require.NoError(t, err)
	tracker := commands.NewTracker(commands.TrackerConfig{})
	tracker.SetSignals(sig)
	cp := tracker.Track(server)

	pub, err := commands.New(&commands.Config{ControlPlane: cp, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	require.NoError(t, pub.Start(ctx))
	t.Cleanup(func() { _ = pub.Stop(context.Background()) })

	return &signalsEnv{client: client, tracker: tracker, cp: cp, reg: reg, received: received}
}

// startDispatcher starts a dispatcher over the tracked provider. The poll
// interval is far beyond any test, so only the test's own dispatch calls send.
func (e *signalsEnv) startDispatcher(t *testing.T) (*Dispatcher, *script.ExecutionQueue) {
	t.Helper()
	q := newTestQueue(t, nil)
	d, err := New(&Config{Queue: q, ControlPlane: e.cp, PollInterval: 24 * time.Hour, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)
	return d, q
}

func (e *signalsEnv) nextCommand(t *testing.T) *controlplaneTypes.SignedCommand {
	t.Helper()
	select {
	case cmd := <-e.received:
		return cmd
	case <-time.After(5 * time.Second):
		t.Fatal("steward received no command")
		return nil
	}
}

func (e *signalsEnv) scrape(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	require.NoError(t, e.reg.WriteText(&sb))
	return sb.String()
}

func (e *signalsEnv) eventuallyScrapeContains(t *testing.T, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return strings.Contains(e.scrape(t), want+"\n")
	}, 5*time.Second, 5*time.Millisecond, "scrape never contained %q", want)
}

func commandSendLine(cmdType, outcome string, n int) string {
	return fmt.Sprintf(`cfgms_command_send_total{command_type=%q,outcome=%q} %d`, cmdType, outcome, n)
}

func commandCompletionCount(cmdType, outcome string, n int) string {
	return fmt.Sprintf(`cfgms_command_completion_seconds_count{command_type=%q,outcome=%q} %d`, cmdType, outcome, n)
}

func TestDispatcherSignals_ExecuteScriptSentAndCompleted(t *testing.T) {
	const device = "steward-signals-1"
	env := newSignalsEnv(t, device)
	d, q := env.startDispatcher(t)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), device, queuedExec("exec-signals-1", "script-abc")))
	d.dispatchForDevice(context.Background(), device)

	cmd := env.nextCommand(t)
	require.Equal(t, controlplaneTypes.CommandExecuteScript, cmd.Command.Type)
	require.NoError(t, env.client.PublishEvent(context.Background(), &controlplaneTypes.Event{
		ID: "evt-" + cmd.Command.ID, Type: controlplaneTypes.EventCommandCompleted,
		StewardID: device, CommandID: cmd.Command.ID, Timestamp: time.Now(),
	}))

	env.eventuallyScrapeContains(t, commandCompletionCount("execute_script", "completed", 1))
	assert.Contains(t, env.scrape(t), commandSendLine("execute_script", "sent", 1)+"\n")
	assert.Equal(t, 0, env.tracker.InFlight())
}

// Every dispatch attempt re-sends a failed entry, so the count is exact only
// because nothing but the test dispatches: the execution is queued after Start's
// startup sweep, the poll interval is a day and no heartbeat arrives.
func TestDispatcherSignals_ExecuteScriptToUnconnectedStewardSendFailed(t *testing.T) {
	env := newSignalsEnv(t, "steward-signals-connected")
	d, q := env.startDispatcher(t)

	const device = "steward-signals-absent"
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), device, queuedExec("exec-signals-absent", "script-abc")))
	d.dispatchForDevice(context.Background(), device)

	out := env.scrape(t)
	assert.Contains(t, out, commandSendLine("execute_script", "send_failed", 1)+"\n")
	assert.NotContains(t, out, `outcome="sent"`)
	assert.Equal(t, 0, env.tracker.InFlight())

	d.dispatchForDevice(context.Background(), device)
	assert.Contains(t, env.scrape(t), commandSendLine("execute_script", "send_failed", 2)+"\n", "each retry is its own failed send")
	assert.Equal(t, 0, env.tracker.InFlight())
}

func TestDispatcherSignals_StewardActionSent(t *testing.T) {
	const device = "steward-signals-action"
	env := newSignalsEnv(t, device)
	h := newActionHarness(t, func(cfg *Config) { cfg.ControlPlane = env.cp })
	h.enqueueAction(t, device, "service.start", x509ActionProof)

	h.d.dispatchForDevice(context.Background(), device)

	require.Equal(t, controlplaneTypes.CommandStewardAction, env.nextCommand(t).Command.Type)
	assert.Contains(t, env.scrape(t), commandSendLine("steward_action", "sent", 1)+"\n")
	assert.Equal(t, 1, env.tracker.InFlight())
}
