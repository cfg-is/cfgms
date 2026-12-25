// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package changegate

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The pause begins once the changes in progress have been answered. When one takes longer,
// there is no pause.
func TestGate_WaitsForChangesInProgress(t *testing.T) {
	var gate Gate
	leave, _ := gate.enter()
	require.NotNil(t, leave)

	resume, err := gate.Pause(t.Context(), 50*time.Millisecond)
	require.ErrorIs(t, err, ErrInProgress)
	require.Nil(t, resume)
	other, _ := gate.enter()
	require.NotNil(t, other, "the gate is open again")
	other()

	time.AfterFunc(100*time.Millisecond, leave)
	start := time.Now()
	resume, err = gate.Pause(t.Context(), time.Minute)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, time.Since(start), 90*time.Millisecond)
	refused, reopened := gate.enter()
	require.Nil(t, refused)
	resume()
	resume() // may be called again
	<-reopened
	leave, _ = gate.enter()
	require.NotNil(t, leave)
	leave()
}

// A change that has been in progress for long, as the start of a fan-out can be, does not
// close the gate for the other requests at all.
func TestGate_LongChangePutsThePauseOff(t *testing.T) {
	var gate Gate
	leave, _ := gate.enter()
	require.NotNil(t, leave)
	for since := range gate.running {
		*since = since.Add(-InProgressLimit)
	}
	start := time.Now()
	_, err := gate.Pause(t.Context(), time.Minute)
	require.ErrorIs(t, err, ErrInProgress)
	assert.Less(t, time.Since(start), 10*time.Second, "at once")
	leave()
	leave() // may be called again
	resume, err := gate.Pause(t.Context(), time.Second)
	require.NoError(t, err)
	resume()
}

func TestGate_EndedContextPausesNothing(t *testing.T) {
	var gate Gate
	leave, _ := gate.enter()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := gate.Pause(ctx, time.Minute)
	require.ErrorIs(t, err, context.Canceled)
	leave()

	resume, err := gate.Pause(t.Context(), time.Second)
	require.NoError(t, err)
	_, err = gate.Pause(ctx, time.Second) // while another pause holds
	require.ErrorIs(t, err, context.Canceled)
	resume()
}

// A request that meets a pause goes on when the pause ends in time, and is refused when not.
func TestGate_EnterWaitsForTheEndOfAPause(t *testing.T) {
	var gate Gate
	resume, err := gate.Pause(t.Context(), time.Second)
	require.NoError(t, err)
	require.Nil(t, gate.Enter(t.Context(), 20*time.Millisecond))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Nil(t, gate.Enter(ctx, time.Minute))

	time.AfterFunc(50*time.Millisecond, resume)
	leave := gate.Enter(t.Context(), time.Minute)
	require.NotNil(t, leave)
	leave()
}
