// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package client

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/execution"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// TestSetupCommandHandler_RegistersRelayResponse verifies the command handler
// built by setupCommandHandler has a relay_response handler, so a controller's
// answer to a library script's API call is dispatched instead of failing with
// "no handler for command type". A locked steward refuses relay_response before
// dispatch; that is pinned by TestLocked_NoEnvelopeNonAllowedTypesAndLibraryScripts
// in features/steward/commands.
func TestSetupCommandHandler_RegistersRelayResponse(t *testing.T) {
	exec, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)

	capture := newEventCapture()
	c := newMinimalClientWithCP(t, newTestSession(), exec, capture, "steward-relay-resp", "tenant-relay-resp")

	handler, err := c.setupCommandHandler(context.Background(), "steward-relay-resp")
	require.NoError(t, err)

	cmd := &cpTypes.SignedCommand{Command: cpTypes.Command{
		ID:        "cmd-relay-resp-1",
		Type:      cpTypes.CommandRelayResponse,
		StewardID: "steward-relay-resp",
		TenantID:  "tenant-relay-resp",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"execution_id": "exec-with-no-relay",
			"sequence":     float64(1),
			"status":       float64(200),
			"body":         cpTypes.EncodeRelayBody([]byte("{}")),
		},
	}}
	require.NoError(t, handler.HandleCommand(context.Background(), cmd))
	handler.Wait()

	events := drainEvents(capture.events)
	var completed *cpTypes.Event
	for _, evt := range events {
		require.NotEqualf(t, cpTypes.EventCommandFailed, evt.Type,
			"relay_response must have a handler: %s", fmt.Sprint(evt.Details))
		if evt.Type == cpTypes.EventCommandCompleted {
			completed = evt
		}
	}
	require.NotNil(t, completed, "relay_response dispatch must complete")
	require.Equal(t, "cmd-relay-resp-1", completed.CommandID)
}
