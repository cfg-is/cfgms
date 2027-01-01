// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The cleanups of the controller.
var (
	signatureCleanup = ExecutionCleanup{Marker: business.StoredRunSignatureMarker, Remove: workflow.WithoutStoredRunSignature}
	errorCleanup     = ExecutionCleanup{Marker: business.StoredErrorValueMarkers[0], Remove: workflow.WithoutStoredErrorValues}
)

// signedPayload is an execution payload with the person's run signature, which names
// value, on the run's origin and on the origin behind it.
func signedPayload(value string) []byte {
	return fmt.Appendf(nil, `{"current_step":"s1","later_field":9007199254740993,"run_origin":{"kind":"trigger","id":"t1",`+
		`"run_signature":{"parameters":{"token":%q}},"by":{"kind":"person","id":"alice","run_signature":{"parameters":{"token":%q}}}}}`,
		value, value)
}

const cleanedPayload = `{"current_step":"s1","later_field":9007199254740993,"run_origin":{"kind":"trigger","id":"t1",` +
	`"by":{"kind":"person","id":"alice"}}}`

func saveExecution(t *testing.T, store business.WorkflowExecutionStore, tenant, id, status string, payload []byte) {
	t.Helper()
	record := &business.WorkflowExecutionRecord{
		TenantID: tenant, ExecutionID: id, WorkflowName: "wf", Status: status,
		StartTime: time.Now().UTC().Truncate(time.Microsecond), Payload: payload,
	}
	if business.IsTerminalWorkflowExecutionStatus(status) {
		record.EndTime = record.StartTime.Add(time.Second)
	}
	require.NoError(t, store.Save(context.Background(), record))
}

func getExecution(t *testing.T, store business.WorkflowExecutionStore, tenant, id string) *business.WorkflowExecutionRecord {
	t.Helper()
	record, err := store.Get(context.Background(), tenant, id)
	require.NoError(t, err)
	return record
}

// signedLeft reports whether a stored payload still has a signature to remove.
func signedLeft(store business.WorkflowExecutionStore) bool {
	left, err := store.(business.WorkflowExecutionCleanupStore).ListExecutionsContaining(context.Background(),
		business.StoredRunSignatureMarker, business.WorkflowExecutionKey{}, 1)
	return err != nil || len(left) > 0
}

func newSQLiteExecutionStore(t *testing.T) business.WorkflowExecutionStore {
	t.Helper()
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "business.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	require.NotNil(t, sm.GetWorkflowExecutionStore())
	return sm.GetWorkflowExecutionStore()
}

// eachExecutionStore runs test over the execution store of each deployment mode.
func eachExecutionStore(t *testing.T, test func(t *testing.T, store business.WorkflowExecutionStore)) {
	t.Run("single node", func(t *testing.T) { test(t, newSQLiteExecutionStore(t)) })
	t.Run("cluster", func(t *testing.T) {
		test(t, clusterStorageFor(t, newIsolatedDatabaseDSN(t)).GetWorkflowExecutionStore())
	})
}

// startCleanup starts the cleanup as the controller does, at the given pace.
func startCleanup(t *testing.T, store business.WorkflowExecutionStore, pace conversionPace) (stop func()) {
	t.Helper()
	stop = startExecutionCleanup(store, nil, pace, signatureCleanup, errorCleanup)
	t.Cleanup(stop)
	return stop
}

// The signature is removed from the stored executions of every tenant and status, more
// of them than one page. Nothing else of a record changes.
func TestExecutionCleanup_RemovesTheRunSignatureFromStoredExecutions(t *testing.T) {
	eachExecutionStore(t, func(t *testing.T, store business.WorkflowExecutionStore) {
		value := randomValue(t)
		type key struct{ tenant, id string }
		before := map[key]*business.WorkflowExecutionRecord{}
		add := func(tenant, id, status string, payload []byte) {
			saveExecution(t, store, tenant, id, status, payload)
			before[key{tenant, id}] = getExecution(t, store, tenant, id)
		}
		for _, tenant := range []string{"", "tenant-x", "tenant-x/child"} {
			for _, status := range []string{"running", "completed", "failed"} {
				add(tenant, status, status, signedPayload(value))
			}
		}
		for i := range conversionPageSize + 5 {
			add("tenant-page", fmt.Sprintf("e-%03d", i), "completed", signedPayload(value))
		}
		add("tenant-x", "none", "completed", []byte(`{ "error": "boom" }`))
		add("tenant-x", "elsewhere", "completed", []byte(`{"step_results": {"s": {"run_signature": "output"}}}`))

		startCleanup(t, store, defaultConversionPace)
		last := before[key{"tenant-x/child", "running"}]
		require.Eventually(t, func() bool {
			got := getExecution(t, store, last.TenantID, last.ExecutionID)
			return !strings.Contains(string(got.Payload), value)
		}, time.Minute, 20*time.Millisecond)

		for k, want := range before {
			got := getExecution(t, store, k.tenant, k.id)
			assert.NotContains(t, string(got.Payload), value, k)
			if k.id == "none" || k.id == "elsewhere" {
				assert.Equal(t, want, got, k)
				continue
			}
			assert.JSONEq(t, cleanedPayload, string(got.Payload), k)
			assert.Contains(t, string(got.Payload), "9007199254740993", k)
			want.Payload = got.Payload
			assert.Equal(t, want, got, k)
		}
	})
}

// What follows the marker is removed from the errors of stored executions, in the same
// passes as the signature, also when one record holds both or is written later.
func TestExecutionCleanup_ShortensOlderErrorTexts(t *testing.T) {
	eachExecutionStore(t, func(t *testing.T, store business.WorkflowExecutionStore) {
		value := randomValue(t)
		text := business.StoredErrorValueMarkers[0] + value
		saveExecution(t, store, "tenant-x", "failed", "failed", []byte(`{"error":"step a: `+text+`"}`))
		saveExecution(t, store, "tenant-x/child", "caught", "completed",
			[]byte(`{"step_results":{"a":{"status":"failed","error":"`+text+`"}}}`))
		saveExecution(t, store, "tenant-x", "both", "running",
			[]byte(`{"error":"`+text+`","run_origin":{"kind":"person","run_signature":{"nonce":"`+value+`"}}}`))
		cleaned := func(tenant, id, want string) {
			t.Helper()
			require.Eventually(t, func() bool {
				return !strings.Contains(string(getExecution(t, store, tenant, id).Payload), value)
			}, 30*time.Second, 10*time.Millisecond)
			assert.JSONEq(t, want, string(getExecution(t, store, tenant, id).Payload))
		}

		startCleanup(t, store, quickPace)
		cleaned("tenant-x", "failed", `{"error":"step a: unable to parse expression"}`)
		cleaned("tenant-x/child", "caught",
			`{"step_results":{"a":{"status":"failed","error":"unable to parse expression"}}}`)
		cleaned("tenant-x", "both", `{"error":"unable to parse expression","run_origin":{"kind":"person"}}`)
		saveExecution(t, store, "tenant-x", "later", "failed", []byte(`{"error":"`+text+`"}`))
		cleaned("tenant-x", "later", `{"error":"unable to parse expression"}`)
	})
}

// A record that is saved again between the read and the replacement keeps what was
// saved, and the next pass cleans that.
func TestExecutionCleanup_KeepsANewerPayload(t *testing.T) {
	eachExecutionStore(t, func(t *testing.T, store business.WorkflowExecutionStore) {
		saveExecution(t, store, "tenant-x", "e", "running", signedPayload("older"))
		newer := []byte(`{"current_step":"s2","run_origin":{"kind":"person","run_signature":{}}}`)
		saves := 0
		c := ExecutionCleanup{
			Marker: business.StoredRunSignatureMarker,
			Remove: func(payload []byte) ([]byte, bool, error) {
				if saves++; saves == 1 {
					saveExecution(t, store, "tenant-x", "e", "completed", newer)
				}
				return workflow.WithoutStoredRunSignature(payload)
			},
		}

		require.NoError(t, c.pass(context.Background(), store.(business.WorkflowExecutionCleanupStore)))
		got := getExecution(t, store, "tenant-x", "e")
		assert.Equal(t, newer, got.Payload)
		assert.Equal(t, "completed", got.Status)

		require.NoError(t, c.pass(context.Background(), store.(business.WorkflowExecutionCleanupStore)))
		assert.JSONEq(t, `{"current_step":"s2","run_origin":{"kind":"person"}}`,
			string(getExecution(t, store, "tenant-x", "e").Payload))
	})
}

// A node that stores the signature can write it while the cleanup runs. A later pass
// removes it.
func TestExecutionCleanup_ALaterPassRemovesWhatIsWrittenAfterwards(t *testing.T) {
	eachExecutionStore(t, func(t *testing.T, store business.WorkflowExecutionStore) {
		saveExecution(t, store, "tenant-x", "first", "completed", signedPayload("v"))
		startCleanup(t, store, quickPace)
		require.Eventually(t, func() bool { return !signedLeft(store) }, 30*time.Second, 10*time.Millisecond)
		for _, id := range []string{"second", "third"} {
			saveExecution(t, store, "tenant-x", id, "completed", signedPayload("v"))
			require.Eventually(t, func() bool { return !signedLeft(store) }, 30*time.Second, 10*time.Millisecond)
			assert.JSONEq(t, cleanedPayload, string(getExecution(t, store, "tenant-x", id).Payload))
		}
	})
}

// A record that cannot be cleaned does not hold back the others. The warning names its
// tenant and execution and nothing of a payload.
func TestExecutionCleanup_FailingRecordDoesNotStopThePass(t *testing.T) {
	store := newSQLiteExecutionStore(t)
	value := randomValue(t)
	damaged := []byte(`{"run_origin":{"run_signature":"` + value + `"`)
	saveExecution(t, store, "tenant-x", "a-damaged", "completed", damaged)
	saveExecution(t, store, "tenant-x", "b", "completed", signedPayload(value))
	logger, logged := captureLogger(t)
	stop := startExecutionCleanup(store, logger, defaultConversionPace, signatureCleanup, errorCleanup)
	t.Cleanup(stop)

	require.Eventually(t, func() bool { return strings.Contains(logged(), "not all cleaned yet") }, 30*time.Second, 10*time.Millisecond)
	stop()
	stop()
	assert.Contains(t, logged(), "tenant-x")
	assert.Contains(t, logged(), "a-damaged")
	assert.NotContains(t, logged(), value)
	assert.Equal(t, damaged, getExecution(t, store, "tenant-x", "a-damaged").Payload)
	assert.JSONEq(t, cleanedPayload, string(getExecution(t, store, "tenant-x", "b").Payload))
}

func TestStartExecutionCleanup_StoreWithoutCleanup(t *testing.T) {
	remove := func([]byte) ([]byte, bool, error) {
		t.Error("nothing to read")
		return nil, false, nil
	}
	cleanup := ExecutionCleanup{Marker: business.StoredRunSignatureMarker, Remove: remove}
	StartExecutionCleanup(nil, nil, cleanup)()
	store := newSQLiteExecutionStore(t)
	saveExecution(t, store, "tenant-x", "e", "completed", signedPayload("v"))
	stop := StartExecutionCleanup(struct {
		business.WorkflowExecutionStore
	}{store}, nil, cleanup)
	stop()
	stop()
}

// Neither the payloads that the cleanup replaced nor one that was pruned before it are
// left in the database file once the run store has compacted it.
func TestExecutionCleanup_FileKeepsNothingOfTheSignature(t *testing.T) {
	testCleanedFileKeepsNothing(t, signatureCleanup, signedPayload)
}

func TestExecutionCleanup_FileKeepsNothingOfTheErrorText(t *testing.T) {
	testCleanedFileKeepsNothing(t, errorCleanup, func(value string) []byte {
		return []byte(`{"current_step":"s1","step_results":{"a":{"error":"` + business.StoredErrorValueMarkers[0] + value + `"}}}`)
	})
}

func testCleanedFileKeepsNothing(t *testing.T, cleanup ExecutionCleanup, payload func(value string) []byte) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "business.db")
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	runs, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	t.Cleanup(func() { _ = runs.Close() })
	require.NoError(t, runs.Init(ctx))
	store := sm.GetWorkflowExecutionStore()
	// More than a page each, which is left as free space.
	pruned, kept := strings.Repeat(randomValue(t), 200), strings.Repeat(randomValue(t), 200)
	marks := func() (n int) {
		require.NoError(t, runs.db.QueryRow(`SELECT count(*) FROM script_run_text_erase WHERE compacted = 0`).Scan(&n))
		return n
	}

	saveExecution(t, store, "tenant-pruned", "e", "completed", payload(pruned))
	require.Zero(t, marks(), "a new record replaces nothing")
	n, err := store.Prune(ctx, "tenant-pruned", 0)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, 1, marks(), "a pruned payload to clean")
	require.NoError(t, runs.eraseReplaced(ctx))
	assert.False(t, inFiles(t, path, pruned[:100]))

	saveExecution(t, store, "tenant-x", "e", "completed", payload(kept))
	require.Zero(t, marks())
	require.NoError(t, cleanup.pass(ctx, store.(business.WorkflowExecutionCleanupStore)))
	require.Equal(t, 1, marks(), "a replaced payload to clean")
	require.True(t, inFiles(t, path, kept[:100]), "the bytes are still in the files")
	require.NoError(t, runs.eraseReplaced(ctx))
	assert.False(t, inFiles(t, path, kept[:100]))
	var cleaned map[string]any
	require.NoError(t, json.Unmarshal(getExecution(t, store, "tenant-x", "e").Payload, &cleaned))
	assert.Equal(t, "s1", cleaned["current_step"])
}
