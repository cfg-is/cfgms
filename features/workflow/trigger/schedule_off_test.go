// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestScheduleOff_SaysSoAndRunsOnlyAfterItIsTurnedOn: an active trigger created with its
// schedule off is marked, answers no next run and starts none, on every node. Enabling the
// trigger leaves the schedule off, since a person may want it so; an update that turns it on
// takes the mark away, and only then runs start.
func TestScheduleOff_SaysSoAndRunsOnlyAfterItIsTurnedOn(t *testing.T) {
	ts := sqliteTriggers(t)
	a, b := newFiringNode(t, ts), newFiringNode(t, ts)
	trig := scheduleTrigger("t1")
	trig.Schedule.Enabled = false
	require.NoError(t, a.CreateTrigger(ownerCtx(), trig))

	assertOff := func(n firingNode, off bool) {
		t.Helper()
		code, answer := apiCall(t, n.TriggerManagerImpl, "GET", "/triggers/t1", "")
		require.Equal(t, http.StatusOK, code)
		assert.Equal(t, "active", answer["status"])
		code, listed := apiCall(t, n.TriggerManagerImpl, "GET", "/triggers?attention=schedule_off", "")
		require.Equal(t, http.StatusOK, code)
		if off {
			assert.Equal(t, []any{AttentionScheduleOff}, answer["attention"])
			assert.Nil(t, nextExecution(t, n.TriggerManagerImpl, "t1"))
			assert.Len(t, listed["triggers"], 1)
			return
		}
		assert.NotContains(t, answer, "attention")
		assert.NotNil(t, nextExecution(t, n.TriggerManagerImpl, "t1"))
		assert.Empty(t, listed["triggers"])
	}
	assertOff(a, true)
	assertOff(b, true)
	a.due(t, 1, false)
	b.due(t, 2, false)
	assert.Zero(t, a.fires(t, "t1"), "a schedule that is off starts nothing")

	require.NoError(t, a.EnableTrigger(ownerCtx(), "t1"))
	assertOff(a, true)
	require.NoError(t, a.DisableTrigger(ownerCtx(), "t1"))
	_, answer := apiCall(t, a.TriggerManagerImpl, "GET", "/triggers/t1", "")
	assert.NotContains(t, answer, "attention", "a disabled trigger is not expected to run")
	require.NoError(t, a.EnableTrigger(ownerCtx(), "t1"))

	on, err := a.GetTrigger(ownerCtx(), "t1")
	require.NoError(t, err)
	on.Schedule.Enabled = true
	require.NoError(t, a.UpdateTrigger(ownerCtx(), on))
	assertOff(a, false)
	assertOff(b, false)
	assert.Zero(t, a.fires(t, "t1"), "no missed run is started")
	a.due(t, 1, false)
	assert.Equal(t, 1, a.fires(t, "t1"))
}
