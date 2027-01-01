// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Fan-out records are new (namespace "workflow-fanouts"); no earlier shape of them
// exists, so there is no N-1 record to read.

func testFanoutID(n int) string {
	return "fo_" + strings.Repeat("0", 31) + string(rune('0'+n))
}

func testFanout(origin string, n int, at time.Time) *RunFanout {
	return &RunFanout{
		ID: testFanoutID(n), WorkflowName: "patch", Version: "1.2.0", OriginTenant: origin,
		StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "operator-1"}, StartedAt: at, State: RunFanoutStarting,
		Targets: []RunFanoutTarget{
			{TenantID: "client-1", Status: RunFanoutTargetStarted, ExecutionID: "exec_1"},
			{TenantID: "client-2", Status: RunFanoutTargetPending},
		},
	}
}

// A fan-out record survives a new storage manager over the same files.
func TestRunFanoutStore_DurableAcrossReopen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	open := func() *interfaces.StorageManager {
		sm, err := interfaces.CreateOSSStorageManager(filepath.Join(dir, "flatfile"), filepath.Join(dir, "cfgms.db"))
		require.NoError(t, err)
		return sm
	}
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	sm := open()
	require.NoError(t, NewRunFanoutStore(sm.GetConfigStore(), nil).Put(context.Background(), testFanout("msp", 1, at)))
	require.NoError(t, sm.Close())

	sm = open()
	t.Cleanup(func() { _ = sm.Close() })
	got, err := NewRunFanoutStore(sm.GetConfigStore(), nil).Get(context.Background(), "msp", testFanoutID(1))
	require.NoError(t, err)
	assert.Equal(t, testFanout("msp", 1, at), got)
}

// Put replaces the record of the same ID; Get reads only the origin tenant's record and
// refuses an ID of the wrong shape; List is newest first and bounded.
func TestRunFanoutStore_PutGetList(t *testing.T) {
	cs, _ := inheritFixture(t)
	store := NewRunFanoutStore(cs, nil)
	ctx := context.Background()
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	_, err := store.Get(ctx, "msp", testFanoutID(1))
	assert.ErrorIs(t, err, ErrRunFanoutNotFound)
	first := testFanout("msp", 1, base)
	require.NoError(t, store.Put(ctx, first))
	first.State = RunFanoutComplete
	first.Targets[1] = RunFanoutTarget{TenantID: "client-2", Status: RunFanoutTargetRefused, Reason: "start_refused"}
	require.NoError(t, store.Put(ctx, first))
	got, err := store.Get(ctx, "msp", testFanoutID(1))
	require.NoError(t, err)
	assert.Equal(t, first, got, "Put replaces the record")

	_, err = store.Get(ctx, "client-1", testFanoutID(1))
	assert.ErrorIs(t, err, ErrRunFanoutNotFound, "another tenant holds no such record")
	for _, bad := range []string{"", "fo_1", "../" + testFanoutID(1), strings.ToUpper(testFanoutID(1)), testFanoutID(1) + "0"} {
		_, err = store.Get(ctx, "msp", bad)
		assert.ErrorIs(t, err, ErrRunFanoutNotFound, bad)
	}

	require.NoError(t, store.Put(ctx, testFanout("msp", 3, base.Add(2*time.Minute))))
	require.NoError(t, store.Put(ctx, testFanout("msp", 2, base.Add(time.Minute))))
	require.NoError(t, store.Put(ctx, testFanout("msp", 4, base.Add(time.Minute))))
	require.NoError(t, store.Put(ctx, testFanout("client-1", 5, base)))
	list, err := store.List(ctx, "msp", 0)
	require.NoError(t, err)
	ids := make([]string, 0, len(list))
	for _, f := range list {
		ids = append(ids, f.ID)
	}
	assert.Equal(t, []string{testFanoutID(3), testFanoutID(4), testFanoutID(2), testFanoutID(1)}, ids, "newest first, ties by ID")
	list, err = store.List(ctx, "msp", 2)
	require.NoError(t, err)
	assert.Len(t, list, 2)
}

// A record missing a required field, or naming a target twice, is not stored.
func TestRunFanoutStore_InvalidRecordsAreRefused(t *testing.T) {
	cs, _ := inheritFixture(t)
	store := NewRunFanoutStore(cs, nil)
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	mutate := func(fn func(*RunFanout)) *RunFanout {
		f := testFanout("msp", 1, at)
		fn(f)
		return f
	}
	tooMany := make([]RunFanoutTarget, MaxRunFanoutTargets+1)
	for i := range tooMany {
		tooMany[i] = RunFanoutTarget{TenantID: "t-" + strings.Repeat("x", i+1), Status: RunFanoutTargetPending}
	}
	for name, bad := range map[string]*RunFanout{
		"bad id":          mutate(func(f *RunFanout) { f.ID = "fo_x" }),
		"no origin":       mutate(func(f *RunFanout) { f.OriginTenant = "" }),
		"bad name":        mutate(func(f *RunFanout) { f.WorkflowName = "../x" }),
		"bad version":     mutate(func(f *RunFanout) { f.Version = "latest" }),
		"no principal":    mutate(func(f *RunFanout) { f.StartedBy = RunInitiator{} }),
		"bad state":       mutate(func(f *RunFanout) { f.State = "done" }),
		"no targets":      mutate(func(f *RunFanout) { f.Targets = nil }),
		"too many":        mutate(func(f *RunFanout) { f.Targets = tooMany }),
		"repeated target": mutate(func(f *RunFanout) { f.Targets[1].TenantID = "client-1" }),
		"bad status":      mutate(func(f *RunFanout) { f.Targets[0].Status = "running" }),
		"bad tenant":      mutate(func(f *RunFanout) { f.Targets[0].TenantID = "a/b" }),
	} {
		assert.Error(t, store.Put(context.Background(), bad), name)
	}
}

// An undecodable record, or one whose body disagrees with its key, is skipped: the
// tenant's other fan-outs are still listed, and the bad one reads as not found.
func TestRunFanoutStore_CorruptRecordIsSkipped(t *testing.T) {
	cs, _ := inheritFixture(t)
	store := NewRunFanoutStore(cs, nil)
	ctx := context.Background()
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	require.NoError(t, store.Put(ctx, testFanout("msp", 1, at)))

	put := func(name string, data []byte) {
		require.NoError(t, cs.StoreConfig(ctx, &cfgconfig.ConfigEntry{
			Key:  &cfgconfig.ConfigKey{TenantID: "msp", Namespace: RunFanoutNamespace, Name: name},
			Data: data, Format: cfgconfig.ConfigFormatJSON,
		}))
	}
	put(testFanoutID(2), []byte(`{"id":`))
	foreign, err := json.Marshal(testFanout("client-1", 3, at))
	require.NoError(t, err)
	put(testFanoutID(3), foreign)
	renamed, err := json.Marshal(testFanout("msp", 5, at))
	require.NoError(t, err)
	put(testFanoutID(4), renamed)

	list, err := store.List(ctx, "msp", 0)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, testFanoutID(1), list[0].ID)
	for _, n := range []int{2, 3, 4} {
		_, err := store.Get(ctx, "msp", testFanoutID(n))
		assert.ErrorIs(t, err, ErrRunFanoutNotFound, n)
	}
}

// Schema evolution (N/N-1) of RunRecord.FanoutID, on every OSS execution store: a run
// started by a fan-out persists the ID and reads it back on a new engine; a record
// written without it reads as no fan-out; the record this code writes decodes in the
// previous shape, and a record of any other start writes no fan-out ID.
func TestRunRecord_FanoutIDSchemaEvolution(t *testing.T) {
	t.Parallel()
	fanned := manualRunRecord
	fanned.FanoutID = testFanoutID(7)
	for name, open := range executionStoreProviders() {
		t.Run(name, func(t *testing.T) {
			store := open(t)
			exec := runToCompletion(t, newExecutionStoreEngine(t, store), runRecordCtx("client-1", fanned), twoStepWorkflow("fanned-wf"))
			reread, err := newExecutionStoreEngine(t, store).GetExecution(context.Background(), "client-1", exec.ID)
			require.NoError(t, err)
			require.NotNil(t, reread.Record)
			assert.Equal(t, fanned, *reread.Record)

			payload, err := json.Marshal(map[string]any{
				"current_step": "second",
				"run_record":   previousRunRecord{StartedBy: manualRunRecord.StartedBy, Authority: manualRunRecord.Authority, Version: "1.2.0", OwnerTenant: "msp-a"},
			})
			require.NoError(t, err)
			require.NoError(t, store.Save(context.Background(), &business.WorkflowExecutionRecord{
				TenantID: "client-1", ExecutionID: "exec-old-fanout", WorkflowName: "old-wf",
				Status: string(StatusCompleted), StartTime: time.Now().UTC(), EndTime: time.Now().UTC(), Payload: payload,
			}))
			got, err := newExecutionStoreEngine(t, store).GetExecution(context.Background(), "client-1", "exec-old-fanout")
			require.NoError(t, err)
			require.NotNil(t, got.Record)
			assert.Empty(t, got.Record.FanoutID, "a record written without the field names no fan-out")
			assert.Equal(t, manualRunRecord, *got.Record)
		})
	}

	raw, err := json.Marshal(fanned)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"fanout_id":"`+testFanoutID(7)+`"`)
	var previous previousRunRecord
	require.NoError(t, json.Unmarshal(raw, &previous), "the previous reader decodes the new record")
	assert.Equal(t, "msp-a", previous.OwnerTenant)
	plain, err := json.Marshal(manualRunRecord)
	require.NoError(t, err)
	assert.NotContains(t, string(plain), "fanout", "a run not started by a fan-out writes no fan-out ID")
}

// A nested run of a fan-out run keeps the fan-out ID: it is part of that tenant's run.
func TestRunRecord_NestedRunKeepsFanoutID(t *testing.T) {
	rec := manualRunRecord
	rec.FanoutID = testFanoutID(8)
	ctx := withNestedRunRecord(context.Background(), &rec)
	got, _ := takeRunRecord(ctx, "client-1")
	require.NotNil(t, got)
	assert.Equal(t, testFanoutID(8), got.FanoutID)
	assert.Empty(t, got.Version)
}
