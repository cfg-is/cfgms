// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/dispatcher"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// TestNewCommandRejectionRecorder_HandsUnrecordedRefusalToDispatcher verifies
// the controller wiring: the recorder newCommandRejectionRecorder builds passes a
// steward's refusal of a dispatcher execute_script (a command with no delivery
// record) to the job dispatcher, which ends the execution instead of leaving it
// to be sent again.
func TestNewCommandRejectionRecorder_HandsUnrecordedRefusalToDispatcher(t *testing.T) {
	ctx := context.Background()
	const stewardID = "steward-wiring"
	logger := logging.NewNoopLogger()

	bus := memory.NewBus()
	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	queue := script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, nil, nil, time.Hour)
	t.Cleanup(queue.Stop)
	jobDispatcher, err := dispatcher.New(&dispatcher.Config{Queue: queue, ControlPlane: server, PollInterval: 24 * time.Hour, Logger: logger})
	require.NoError(t, err)
	require.NoError(t, jobDispatcher.Start(ctx))
	t.Cleanup(jobDispatcher.Stop)

	recorder := newCommandRejectionRecorder(logger, pkgtesting.SetupTestStorage(t), server, jobDispatcher)
	require.NotNil(t, recorder)

	steward := memory.New(memory.ModeClient)
	require.NoError(t, steward.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": stewardID}))
	require.NoError(t, steward.Start(ctx))
	t.Cleanup(func() { _ = steward.Stop(context.Background()) })
	received := make(chan string, 4)
	require.NoError(t, steward.SubscribeCommands(ctx, stewardID, func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
		received <- cmd.Command.ID
		return nil
	}))

	require.NoError(t, queue.QueueStepExecution(script.NewStepCapability(), stewardID, &script.QueuedExecution{
		ExecutionID: "exec-wiring", ScriptID: "script-wiring", ScriptRef: "script-wiring",
		Shell: script.ShellBash, Timeout: 5 * time.Minute,
	}))
	jobDispatcher.OnHeartbeat(stewardID)

	var commandID string
	select {
	case commandID = <-received:
	case <-time.After(10 * time.Second):
		t.Fatal("the steward never received the execute_script")
	}
	require.NoError(t, steward.SendResponse(ctx, &controlplaneTypes.Response{
		CommandID: commandID, StewardID: stewardID, Message: controlplaneTypes.RejectionUnauthenticated,
		Details:   map[string]interface{}{"reason": controlplaneTypes.RejectionUnauthenticated, "retryable": false},
		Timestamp: time.Now(),
	}))

	require.Eventually(t, func() bool {
		return len(queue.PeekForDevice(stewardID)) == 0
	}, 10*time.Second, 20*time.Millisecond, "the refused execution must leave the queue")
	require.Equal(t, int64(1), recorder.RejectionCounts()[controlplaneTypes.RejectionUnauthenticated])
	select {
	case again := <-received:
		t.Fatalf("the refused execution was sent again as %s", again)
	case <-time.After(200 * time.Millisecond):
	}
}
