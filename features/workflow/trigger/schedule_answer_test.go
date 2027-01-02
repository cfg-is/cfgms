// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSchedule_EveryNodeAnswersNextAndLastExecution: a schedule that has not fired
// answers when it is due next, through every node, and one that has fired answers the
// last start of the schedule, not of a run now, also through a node that did not fire it.
func TestSchedule_EveryNodeAnswersNextAndLastExecution(t *testing.T) {
	a, b, _, _, _ := twoNodesWithStores(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(ctx, scheduleTrigger("n-1")))

	schedules := func() []*ScheduleConfig {
		t.Helper()
		var out []*ScheduleConfig
		for _, node := range []*TriggerManagerImpl{a, b} {
			one, err := node.GetTrigger(ctx, "n-1")
			require.NoError(t, err)
			listed, err := node.ListTriggers(ctx, nil)
			require.NoError(t, err)
			require.Len(t, listed, 1)
			out = append(out, one.Schedule, listed[0].Schedule)
		}
		return out
	}
	for _, s := range schedules() {
		require.NotNil(t, s.NextExecution)
		assert.Equal(t, "02:00:00", s.NextExecution.Format(time.TimeOnly))
		assert.Equal(t, time.UTC, s.NextExecution.Location())
		assert.Positive(t, time.Until(*s.NextExecution))
		assert.LessOrEqual(t, time.Until(*s.NextExecution), 24*time.Hour)
		assert.Nil(t, s.LastExecution)
	}

	at := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Hour)
	for i, rec := range []FireRecord{
		{Outcome: FireOutcomeStarted, Kind: string(TriggerTypeSchedule)},
		{Outcome: FireOutcomeRefused, Kind: string(TriggerTypeSchedule), Reason: FireReasonNoTarget},
		{Outcome: FireOutcomeStarted, Kind: FireKindManual},
	} {
		rec.At = at.Add(time.Duration(i) * time.Hour)
		require.NoError(t, a.RecordTriggerFire(context.Background(), "n-1", rec, nil))
	}
	for _, s := range schedules() {
		require.NotNil(t, s.LastExecution)
		assert.True(t, at.Equal(*s.LastExecution), "%s", s.LastExecution)
	}

	require.NoError(t, a.DisableTrigger(ctx, "n-1"))
	for _, s := range schedules() {
		assert.Nil(t, s.NextExecution, "an inactive trigger is not due")
	}
}

func TestCronScheduler_AnsweredScheduleNextExecution(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	at := func(day, hour int) *time.Time {
		v := time.Date(2026, 1, day, hour, 0, 0, 0, time.UTC)
		return &v
	}
	for name, tc := range map[string]struct {
		config ScheduleConfig
		want   *time.Time
	}{
		"due tomorrow":              {ScheduleConfig{Enabled: true}, at(11, 2)},
		"in its own time zone":      {ScheduleConfig{Enabled: true, Timezone: "Etc/GMT-1"}, at(11, 1)},
		"due at its start time":     {ScheduleConfig{Enabled: true, StartTime: at(20, 2)}, at(20, 2)},
		"due at its end time":       {ScheduleConfig{Enabled: true, EndTime: at(11, 2)}, at(11, 2)},
		"over before it is due":     {ScheduleConfig{Enabled: true, EndTime: at(11, 1)}, nil},
		"run limit reached":         {ScheduleConfig{Enabled: true, MaxRuns: 2, CurrentRuns: 2}, nil},
		"run limit not reached":     {ScheduleConfig{Enabled: true, MaxRuns: 2, CurrentRuns: 1}, at(11, 2)},
		"schedule not enabled":      {ScheduleConfig{}, nil},
		"a stored next one is lost": {ScheduleConfig{NextExecution: at(9, 9)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			cs := NewCronScheduler(nil, NewTestWorkflowTrigger())
			trig := scheduleTrigger("s-1")
			tc.config.CronExpression = "0 2 * * *"
			trig.Schedule = &tc.config
			stored := tc.config
			require.NoError(t, cs.ScheduleWorkflow(context.Background(), trig, time.Now()))

			assert.Equal(t, tc.want, cs.AnsweredSchedule(trig, now).NextExecution)
			assert.Equal(t, stored, *trig.Schedule, "the trigger's own schedule is not changed")
		})
	}

	cs := NewCronScheduler(nil, NewTestWorkflowTrigger())
	trig := scheduleTrigger("s-2")
	assert.Nil(t, cs.AnsweredSchedule(trig, now).NextExecution, "a schedule this node has not armed")
	require.NoError(t, cs.ScheduleWorkflow(context.Background(), trig, time.Now()))
	assert.Equal(t, at(11, 2), cs.AnsweredSchedule(trig, now).NextExecution)
	assert.Equal(t, at(12, 2), cs.AnsweredSchedule(trig, *at(11, 2)).NextExecution, "a time that has come is not next")
}
