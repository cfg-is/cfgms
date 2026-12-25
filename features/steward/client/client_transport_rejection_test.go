// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package client

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

const rejectionTestSteward = "steward-rejection-test"

// rejectionHarness is a real TransportClient wired to a real in-process
// control plane pair and a real commands.Handler.
type rejectionHarness struct {
	tc        *TransportClient
	handler   *commands.Handler
	responses chan *cpTypes.Response
}

// newRejectionControlPlane returns a started client-mode control plane for stewardID
// and the responses that its controller side receives.
func newRejectionControlPlane(t *testing.T, stewardID string) (*memory.Provider, chan *cpTypes.Response) {
	t.Helper()
	_, client, responses := newInProcessControlPlane(t, stewardID)
	return client, responses
}

// newInProcessControlPlane returns both started sides of a control plane for stewardID
// and the responses that the controller side receives.
func newInProcessControlPlane(t *testing.T, stewardID string) (server, client *memory.Provider, responses chan *cpTypes.Response) {
	t.Helper()
	ctx := context.Background()

	bus := memory.NewBus()
	server = memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	client = memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": stewardID}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = client.Stop(stopCtx)
		_ = server.Stop(stopCtx)
	})

	responses = make(chan *cpTypes.Response, 16)
	require.NoError(t, server.SubscribeResponses(ctx, func(_ context.Context, resp *cpTypes.Response) error {
		responses <- resp
		return nil
	}))
	return server, client, responses
}

func newRejectionHarness(t *testing.T) *rejectionHarness {
	t.Helper()
	client, responses := newRejectionControlPlane(t, rejectionTestSteward)

	handler, err := commands.New(&commands.Config{
		StewardID:      rejectionTestSteward,
		OnStatus:       func(context.Context, *cpTypes.Event) {},
		Logger:         newTestLogger(t),
		MaxParamsBytes: 64,
	})
	require.NoError(t, err)
	t.Cleanup(handler.Wait)

	tc := &TransportClient{
		logger:       newTestLogger(t),
		stewardID:    rejectionTestSteward,
		controlPlane: client,
	}
	return &rejectionHarness{tc: tc, handler: handler, responses: responses}
}

func rejectionCommand(id string) *cpTypes.SignedCommand {
	return &cpTypes.SignedCommand{Command: cpTypes.Command{
		ID:        id,
		Type:      cpTypes.CommandSyncConfig,
		StewardID: rejectionTestSteward,
		Timestamp: time.Now(),
	}}
}

func TestReceiveCommand_ReportsRejectionReason(t *testing.T) {
	tests := []struct {
		name      string
		reason    string
		retryable bool
		// build returns the command to receive after setup has run.
		setup    func(t *testing.T, h *rejectionHarness)
		build    func() *cpTypes.SignedCommand
		dispatch func(h *rejectionHarness) func(context.Context, *cpTypes.SignedCommand) error
		// uncommitted asserts the refusal left the term fence untouched: the ratchet
		// is unset, the high-water mark is zero and no in-flight term is held.
		uncommitted bool
	}{
		{
			name:      "term_fenced",
			reason:    "term_fenced",
			retryable: true,
			setup: func(t *testing.T, h *rejectionHarness) {
				c := rejectionCommand("seed")
				c.Command.Term = 5
				require.NoError(t, admitCommandTerm(h.tc, c))
			},
			build: func() *cpTypes.SignedCommand { return rejectionCommand("fenced") },
		},
		{
			name:   "unauthenticated",
			reason: "unauthenticated",
			build: func() *cpTypes.SignedCommand {
				c := rejectionCommand("unauth")
				c.Command.Type = cpTypes.CommandExecuteScript
				c.Command.Params = map[string]interface{}{"script_id": "lib-1"}
				return c
			},
		},
		{
			name:   "wrong_steward",
			reason: "wrong_steward",
			build: func() *cpTypes.SignedCommand {
				c := rejectionCommand("wrong")
				c.Command.StewardID = "someone-else"
				return c
			},
		},
		{
			name:   "stale_timestamp",
			reason: "stale_timestamp",
			build: func() *cpTypes.SignedCommand {
				c := rejectionCommand("stale")
				c.Command.Timestamp = time.Now().Add(-time.Hour)
				return c
			},
		},
		{
			name:   "duplicate_id",
			reason: "duplicate_id",
			setup: func(t *testing.T, h *rejectionHarness) {
				require.NoError(t, h.handler.HandleCommand(context.Background(), rejectionCommand("dup")))
			},
			build: func() *cpTypes.SignedCommand { return rejectionCommand("dup") },
		},
		{
			name:   "params_too_large",
			reason: "params_too_large",
			build: func() *cpTypes.SignedCommand {
				c := rejectionCommand("big")
				c.Command.Params = map[string]interface{}{"blob": string(make([]byte, 256))}
				return c
			},
		},
		{
			name:   "invalid_command",
			reason: "invalid_command",
			build:  func() *cpTypes.SignedCommand { return rejectionCommand("invalid") },
			dispatch: func(*rejectionHarness) func(context.Context, *cpTypes.SignedCommand) error {
				return func(context.Context, *cpTypes.SignedCommand) error { return errors.New("boom: secret detail") }
			},
		},
		{
			name:        "unsupported_command_type",
			reason:      "invalid_command",
			uncommitted: true,
			build: func() *cpTypes.SignedCommand {
				c := rejectionCommand("unsupported")
				c.Command.Term = 7
				return c
			},
			dispatch: func(*rejectionHarness) func(context.Context, *cpTypes.SignedCommand) error {
				return func(context.Context, *cpTypes.SignedCommand) error { return commands.ErrUnsupportedCommandType }
			},
		},
		{
			name:        "unknown_signing_payload_version",
			reason:      "invalid_command",
			uncommitted: true,
			build: func() *cpTypes.SignedCommand {
				c := rejectionCommand("unknown-version")
				c.Command.Term = 7
				return c
			},
			dispatch: func(*rejectionHarness) func(context.Context, *cpTypes.SignedCommand) error {
				return func(context.Context, *cpTypes.SignedCommand) error {
					return fmt.Errorf("refused command signing payload: %w: 99", cpTypes.ErrUnknownSigningPayloadVersion)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newRejectionHarness(t)
			if tt.setup != nil {
				tt.setup(t, h)
			}
			dispatch := h.handler.HandleCommand
			if tt.dispatch != nil {
				dispatch = tt.dispatch(h)
			}
			sc := tt.build()

			err := h.tc.receiveCommand(context.Background(), sc, dispatch)
			require.Error(t, err, "the original error must still be returned")

			if tt.uncommitted {
				h.tc.mu.RLock()
				set, highest, inflight := h.tc.termRatchetSet, h.tc.highestTermSeen, len(h.tc.inflightTerms)
				h.tc.mu.RUnlock()
				assert.False(t, set, "the refusal must not set the term ratchet")
				assert.Zero(t, highest, "the refusal must not move the high-water mark")
				assert.Zero(t, inflight, "the refusal must release its in-flight term reservation")
			}

			select {
			case resp := <-h.responses:
				assert.Equal(t, sc.Command.ID, resp.CommandID)
				assert.Equal(t, rejectionTestSteward, resp.StewardID)
				assert.False(t, resp.Success)
				assert.Equal(t, tt.reason, resp.Message)
				assert.Equal(t, tt.reason, resp.Details["reason"])
				assert.Equal(t, tt.retryable, resp.Details["retryable"])
				assert.NotContains(t, resp.Message, "secret detail", "the response carries the reason code only")
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for the rejection response")
			}

			select {
			case extra := <-h.responses:
				t.Fatalf("expected exactly one response, got a second for %q", extra.CommandID)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}

	t.Run("accepted command sends no response", func(t *testing.T) {
		h := newRejectionHarness(t)
		require.NoError(t, h.tc.receiveCommand(context.Background(), rejectionCommand("ok"), h.handler.HandleCommand))

		select {
		case resp := <-h.responses:
			t.Fatalf("accepted command produced a response: %q", resp.Message)
		case <-time.After(200 * time.Millisecond):
		}
	})

	t.Run("empty command ID sends no response", func(t *testing.T) {
		h := newRejectionHarness(t)
		err := h.tc.receiveCommand(context.Background(), rejectionCommand(""), func(context.Context, *cpTypes.SignedCommand) error {
			return errors.New("rejected")
		})
		require.Error(t, err)

		select {
		case resp := <-h.responses:
			t.Fatalf("empty command ID produced a response: %q", resp.Message)
		case <-time.After(200 * time.Millisecond):
		}
	})
}

// TestReconnectWithNewCredentials_RefusesWithoutRenewableCredentials: a client
// that cannot load a renewed certificate (no certificate manager) or has no
// control plane refuses, rather than re-dialling with the credential it has.
func TestReconnectWithNewCredentials_RefusesWithoutRenewableCredentials(t *testing.T) {
	h := newRejectionHarness(t)
	err := h.tc.ReconnectWithNewCredentials(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate manager")
	assert.False(t, (&TransportClient{logger: newTestLogger(t)}).ControlStreamConnected())
	assert.True(t, h.tc.ControlStreamConnected())
}
