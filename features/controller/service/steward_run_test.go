// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/service"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const runSteward = "steward-run"

func runStore(t *testing.T) business.StewardStore {
	t.Helper()
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, store.RegisterSteward(context.Background(),
		&business.StewardRecord{ID: runSteward, TenantID: "tenant-a"}))
	return store
}

func runEvent(at time.Time, status string, outcomes ...interface{}) *controlplaneTypes.Event {
	return &controlplaneTypes.Event{
		Type: controlplaneTypes.EventConfigApplied, StewardID: runSteward, Timestamp: at,
		Details: map[string]interface{}{"status": status, "config_version": "v3", "apply_outcomes": outcomes,
			"config_id": business.StewardConfigID("tenant-a", "c1")},
	}
}

func outcome(resource, module, status, reason string) interface{} {
	return map[string]interface{}{"resource_id": resource, "module_name": module, "status": status, "error": reason}
}

func recordedRun(t *testing.T, store business.StewardStore, event *controlplaneTypes.Event) *business.StewardRunResult {
	t.Helper()
	service.RecordStewardRun(context.Background(), store, logging.NewNoopLogger(), event)
	rec, err := store.GetSteward(context.Background(), runSteward)
	require.NoError(t, err)
	return rec.LastRun
}

func TestRecordStewardRun_KeepsWhatWasNotApplied(t *testing.T) {
	store := runStore(t)
	at := time.Now().UTC().Add(-time.Minute)

	run := recordedRun(t, store, runEvent(at, "ERROR",
		outcome("motd", "file", "failed", "no such directory"),
		outcome("motd", "file", "failed", "second record"),
		outcome("agent", "service", "retry_exhausted", "gave up"),
		outcome("pkg", "package", "applied", ""),
		outcome("fw", "firewall", "partial", "deferred"),
		"not a record",
	))

	require.NotNil(t, run)
	assert.Equal(t, []business.StewardResourceNotApplied{
		{Resource: "motd", Module: "file", Reason: "no such directory"},
		{Resource: "agent", Module: "service", Reason: "gave up"},
	}, run.NotApplied)
	assert.Zero(t, run.NotAppliedOmitted)
	assert.Equal(t, "ERROR", run.Status)
	assert.Equal(t, "v3", run.ConfigVersion)
	assert.True(t, at.Equal(run.ReportedAt))
	assert.WithinDuration(t, time.Now(), run.ReceivedAt, time.Minute)
}

func TestRecordStewardRun_NamesAFailedModuleThatNoResourceUses(t *testing.T) {
	failed := func(message string) map[string]interface{} {
		return map[string]interface{}{"status": "ERROR", "message": message}
	}
	event := runEvent(time.Now(), "ERROR",
		outcome("web", "hyperv.vm", "failed", "not installed"), outcome("motd", "file", "applied", ""),
		outcome("db", "sql.login", "failed", "denied"))
	event.Details["message"] = "Configuration applied with errors"
	event.Details["modules"] = map[string]interface{}{
		"zeta": failed("no such version"),
		// The bundle failed to install, so the resource of its module failed too.
		"hyperv": failed("not installed"), "hyperv.vm": failed("Applied 0/1 resources (1 errors)"),
		"alpha\n": failed("refused"), "file": map[string]interface{}{"status": "OK"}, "broken": "text",
		// The bundle is installed, and one of its resources failed.
		"sql.login": failed("Applied 0/1 resources (1 errors)"),
	}

	run := recordedRun(t, runStore(t), event)
	require.NotNil(t, run)
	assert.Equal(t, []business.StewardResourceNotApplied{
		{Resource: "web", Module: "hyperv.vm", Reason: "not installed"},
		{Resource: "db", Module: "sql.login", Reason: "denied"},
		{Module: "alpha_", Reason: "refused"},
		{Module: "zeta", Reason: "no such version"},
	}, run.NotApplied)
}

// A module whose failed resources are all beyond the limit is named by them, not again.
func TestRecordStewardRun_ModulesCountInTheLimit(t *testing.T) {
	var outcomes []interface{}
	for i := 0; i < 100; i++ {
		outcomes = append(outcomes, outcome(fmt.Sprintf("r%d", i), "file", "failed", ""))
	}
	event := runEvent(time.Now(), "ERROR", append(outcomes, outcome("late", "service", "failed", ""))...)
	event.Details["modules"] = map[string]interface{}{
		"service": map[string]interface{}{"status": "ERROR"}, "widget": map[string]interface{}{"status": "ERROR"},
	}

	run := recordedRun(t, runStore(t), event)
	require.NotNil(t, run)
	assert.Len(t, run.NotApplied, 100)
	assert.Equal(t, 2, run.NotAppliedOmitted)
}

func TestRecordStewardRun_GivesTheReasonOfARunThatFailedAsAWhole(t *testing.T) {
	event := runEvent(time.Now(), "ERROR")
	event.Details["message"] = "Configuration parsing failed"
	run := recordedRun(t, runStore(t), event)
	require.NotNil(t, run)
	assert.Equal(t, []business.StewardResourceNotApplied{{Reason: "Configuration parsing failed"}}, run.NotApplied)

	event = runEvent(time.Now(), "OK")
	event.Details["message"] = "Configuration applied successfully"
	assert.Empty(t, recordedRun(t, runStore(t), event).NotApplied)
}

// The outcome records of a steward cross the wire as JSON.
func TestRecordStewardRun_ReadsTheStewardsOwnRecords(t *testing.T) {
	encoded, err := json.Marshal([]controlplaneTypes.ApplyOutcomeRecord{
		{ResourceID: "motd", ModuleName: "file", Status: "failed", Error: "no such directory"},
		{ResourceID: "pkg", ModuleName: "package", Status: "applied"},
	})
	require.NoError(t, err)
	event := runEvent(time.Now(), "ERROR")
	var decoded interface{}
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	event.Details["apply_outcomes"] = decoded

	run := recordedRun(t, runStore(t), event)
	require.NotNil(t, run)
	assert.Equal(t, []business.StewardResourceNotApplied{{Resource: "motd", Module: "file", Reason: "no such directory"}}, run.NotApplied)
}

func TestRecordStewardRun_DropsCharactersThatReorderText(t *testing.T) {
	run := recordedRun(t, runStore(t), runEvent(time.Now(), "ERROR",
		outcome("mo\u202etd\u2028", "fi\u2066le", "failed", "no\u200f such")))
	require.NotNil(t, run)
	assert.Equal(t, []business.StewardResourceNotApplied{{Resource: "motd", Module: "file", Reason: "no such"}}, run.NotApplied)
}

func TestRecordStewardRun_BoundsHostileValues(t *testing.T) {
	store := runStore(t)
	long := strings.Repeat("é", 1000)
	outcomes := []interface{}{outcome("a\nb\x1b"+long, "m\r"+long, "failed", "\xff\x00"+long)}
	for i := 0; i < 104; i++ {
		outcomes = append(outcomes, outcome(fmt.Sprintf("r%d", i), "file", "failed", ""))
	}
	event := runEvent(time.Now(), strings.Repeat("S", 100), outcomes...)
	event.Details["config_version"] = long

	run := recordedRun(t, store, event)

	require.NotNil(t, run)
	require.Len(t, run.NotApplied, 100)
	assert.Equal(t, 5, run.NotAppliedOmitted)
	first := run.NotApplied[0]
	for value, max := range map[string]int{
		first.Resource: 256, first.Module: 128, first.Reason: 512, run.ConfigVersion: 128, run.Status: 32,
	} {
		assert.LessOrEqual(t, len(value), max)
		assert.Greater(t, len(value), max-4)
		assert.True(t, utf8.ValidString(value))
		assert.NotContains(t, value, "\uFFFD")
		assert.False(t, strings.ContainsAny(value, "\n\r\x00\x1b"))
	}
	assert.True(t, strings.HasPrefix(first.Resource, "a_b_"))
}

func TestRecordStewardRun_ReportTime(t *testing.T) {
	run := recordedRun(t, runStore(t), runEvent(time.Time{}, "OK"))
	require.NotNil(t, run)
	assert.Equal(t, run.ReceivedAt, run.ReportedAt)
}

// A steward whose clock runs ahead delivers a queued older report last.
func TestRecordStewardRun_OrdersReportsOfAFastClock(t *testing.T) {
	store := runStore(t)
	fast := time.Now().Add(time.Hour)
	recordedRun(t, store, runEvent(fast.Add(time.Minute), "ERROR", outcome("motd", "file", "failed", "x")))
	run := recordedRun(t, store, runEvent(fast, "OK"))
	require.NotNil(t, run)
	assert.Equal(t, "ERROR", run.Status)

	run = recordedRun(t, store, runEvent(fast.Add(2*time.Minute), "OK"))
	assert.Equal(t, "OK", run.Status)
}

func TestRecordStewardRun_IgnoresWhatSaysNothing(t *testing.T) {
	store := runStore(t)
	assert.Nil(t, recordedRun(t, store, runEvent(time.Now(), "", outcome("motd", "file", "failed", "x"))))
	assert.Nil(t, recordedRun(t, store, &controlplaneTypes.Event{StewardID: runSteward}))
	assert.Nil(t, recordedRun(t, store, nil))

	// Neither a missing store nor an unknown steward fails the event.
	service.RecordStewardRun(context.Background(), nil, logging.NewNoopLogger(), runEvent(time.Now(), "OK"))
	unknown := runEvent(time.Now(), "OK")
	unknown.StewardID = "ghost"
	service.RecordStewardRun(context.Background(), store, logging.NewNoopLogger(), unknown)
}
