// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestScriptRunStore_Contract runs the shared ScriptRunStore contract (Issue
// #4528) against PostgreSQL.
func TestScriptRunStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseScriptRunStore(db, getTestConfig())
	require.NoError(t, err)
	business.ScriptRunStoreContract(t, store)
}

// TestExecutionQueueStore_Contract runs the shared ExecutionQueueStore contract
// (Issue #4528), including the concurrent-claim guarantee, against PostgreSQL.
func TestExecutionQueueStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseExecutionQueueStore(db, getTestConfig())
	require.NoError(t, err)
	business.ExecutionQueueStoreContract(t, store)
}

// TestScriptRunTables_UseCfgmsPrefix asserts the shared run tables carry the
// cfgms_ prefix and that the unprefixed names are not created (Issue #4548).
// Schema creation runs twice to prove it is idempotent.
func TestScriptRunTables_UseCfgmsPrefix(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	schemas := NewDatabaseSchemas()
	require.NoError(t, schemas.CreateScriptRunTables(ctx, db))
	require.NoError(t, schemas.CreateScriptRunTables(ctx, db))

	exists := func(name string) bool {
		var reg *string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, name).Scan(&reg))
		return reg != nil
	}
	for _, name := range []string{"cfgms_script_runs", "cfgms_script_run_jobs", "cfgms_execution_grants"} {
		require.True(t, exists(name), "%s must exist", name)
	}
	for _, name := range []string{"script_runs", "script_run_jobs", "execution_grants"} {
		require.False(t, exists(name), "%s must not exist", name)
	}
}

// TestScriptRunStore_GrantOriginMixedVersions: a grant row written by N-1 SQL (no
// origin column in the insert) reads back with no known origin, which the relay
// refuses; N-1 SQL still reads a grant written with an origin (Epic #6900).
func TestScriptRunStore_GrantOriginMixedVersions(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseScriptRunStore(db, getTestConfig())
	require.NoError(t, err)
	ctx := context.Background()
	now := time.Now().UTC()

	_, err = db.ExecContext(ctx, `INSERT INTO cfgms_execution_grants
		(execution_id, device_id, tenant_id, scope_json, created_at, expires_at, consumed)
		VALUES ($1, $2, $3, $4, $5, $6, false)`, "exec-n1", "dev-1", "tenant-1", `["runs:read"]`, now, now.Add(time.Hour))
	require.NoError(t, err)
	g, err := store.LookupGrant(ctx, "dev-1", "exec-n1")
	require.NoError(t, err)
	assert.False(t, g.Origin.Known(), "a grant written by N-1 has no known origin")

	origin := business.RunOrigin{Kind: business.RunOriginGrant, ID: "grant-1", Tenant: "tenant-1"}
	require.NoError(t, store.CreateExecutionGrant(ctx, &business.ExecutionGrant{DeviceID: "dev-1", TenantID: "tenant-1",
		ExecutionID: "exec-n", Scope: []string{"runs:read"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: origin}))
	var tenantID string
	var consumed bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT tenant_id, consumed FROM cfgms_execution_grants
		WHERE execution_id = $1 AND device_id = $2`, "exec-n", "dev-1").Scan(&tenantID, &consumed), "the N-1 read of an N grant")
	assert.Equal(t, "tenant-1", tenantID)
	assert.False(t, consumed)
	g, err = store.LookupGrant(ctx, "dev-1", "exec-n")
	require.NoError(t, err)
	assert.Equal(t, origin, g.Origin)
}

const sealedPayloadForTest = `{"cfgms_sealed_queue_entry":{}}`

// upgradeQueueStore is an execution queue store over a reset database.
func upgradeQueueStore(t *testing.T) (*DatabaseExecutionQueueStore, *sql.DB) {
	t.Helper()
	db := contractEnv(t, SchemaVersion, true)
	store, err := NewDatabaseExecutionQueueStore(db, getTestConfig())
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM cfgms_execution_queue`)
	require.NoError(t, err)
	return store, db
}

// olderQueueEntry is a row in the older format; hash and value are unique to id.
func olderQueueEntry(id, deviceID, state string) *business.ExecutionQueueEntry {
	now := time.Now().UTC().Truncate(time.Millisecond)
	e := &business.ExecutionQueueEntry{
		ExecutionID: id, DeviceID: deviceID, ParamHash: "plain-" + id, State: state,
		QueuedAt: now, ExpiresAt: now.Add(time.Hour), Payload: []byte(`{"note":"value-` + id + `"}`),
	}
	if state != business.ExecutionQueueStateQueued {
		e.DispatchedAt = &now
	}
	if state == business.ExecutionQueueStateCompleted || state == business.ExecutionQueueStateFailed {
		e.CompletedAt = &now
	}
	return e
}

func sealedReplacement(e *business.ExecutionQueueEntry, hash string) *business.ExecutionQueueEntry {
	sealed := *e
	sealed.ParamHash = hash
	sealed.Payload = []byte(sealedPayloadForTest)
	return &sealed
}

func queueRowText(t *testing.T, db *sql.DB, executionID string) string {
	t.Helper()
	var row string
	require.NoError(t, db.QueryRow(`SELECT q::text FROM cfgms_execution_queue q WHERE execution_id = $1`, executionID).Scan(&row))
	return row
}

// Once sealed entries are allowed, paging through the older-format entries
// replaces all of them, finished ones included.
func TestExecutionQueueStore_OlderEntriesOfEveryStateAreReplaced(t *testing.T) {
	store, db := upgradeQueueStore(t)
	ctx := context.Background()
	allowed, err := store.AllowSealedEntries(ctx)
	require.NoError(t, err)
	require.True(t, allowed)

	before := map[string]*business.ExecutionQueueEntry{}
	for _, state := range []string{
		business.ExecutionQueueStateQueued, business.ExecutionQueueStateDispatched,
		business.ExecutionQueueStateCompleted, business.ExecutionQueueStateFailed,
		business.ExecutionQueueStateExpired, business.ExecutionQueueStateCancelled,
	} {
		e := olderQueueEntry("exec-"+state, "device-"+state, state)
		require.NoError(t, store.Enqueue(ctx, e))
		before[e.ExecutionID], err = store.Get(ctx, e.ExecutionID)
		require.NoError(t, err)
	}
	sealed := olderQueueEntry("exec-already", "device-already", business.ExecutionQueueStateQueued)
	require.NoError(t, store.Enqueue(ctx, sealedReplacement(sealed, "keyed-already")))

	seen := []string{}
	after := ""
	for {
		page, err := store.ListOlderFormat(ctx, after, 4)
		require.NoError(t, err)
		if len(page) == 0 {
			break
		}
		assert.LessOrEqual(t, len(page), 4)
		for _, e := range page {
			assert.Greater(t, e.ExecutionID, after, "pages are ordered by execution ID")
			after = e.ExecutionID
			seen = append(seen, e.ExecutionID)
			replaced, err := store.ReplaceOlderFormat(ctx, sealedReplacement(e, "keyed-"+e.ExecutionID))
			require.NoError(t, err)
			assert.True(t, replaced)
		}
	}
	assert.Len(t, seen, len(before))

	var older int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM cfgms_execution_queue
		WHERE NOT (payload ? 'cfgms_sealed_queue_entry')`).Scan(&older))
	assert.Zero(t, older)
	for id, want := range before {
		got, err := store.Get(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, want.State, got.State)
		assert.Equal(t, want.DeviceID, got.DeviceID)
		assert.Equal(t, want.QueuedAt, got.QueuedAt)
		assert.Equal(t, want.ExpiresAt, got.ExpiresAt)
		assert.Equal(t, want.DispatchedAt, got.DispatchedAt)
		assert.Equal(t, want.CompletedAt, got.CompletedAt)
		assert.Equal(t, "keyed-"+id, got.ParamHash)
		row := queueRowText(t, db, id)
		assert.NotContains(t, row, "value-"+id)
		assert.NotContains(t, row, "plain-"+id)
	}
}

func TestExecutionQueueStore_ReplaceOlderFormatLeavesSealedAndCollidingEntries(t *testing.T) {
	store, db := upgradeQueueStore(t)
	ctx := context.Background()

	older := olderQueueEntry("exec-older", "device-1", business.ExecutionQueueStateQueued)
	require.NoError(t, store.Enqueue(ctx, older))
	require.NoError(t, store.Enqueue(ctx, sealedReplacement(
		olderQueueEntry("exec-sealed", "device-1", business.ExecutionQueueStateQueued), "keyed-same")))

	before := queueRowText(t, db, "exec-older")
	replaced, err := store.ReplaceOlderFormat(ctx, sealedReplacement(older, "keyed-same"))
	assert.ErrorIs(t, err, business.ErrDuplicateQueuedExecution)
	assert.False(t, replaced)
	assert.Equal(t, before, queueRowText(t, db, "exec-older"))

	before = queueRowText(t, db, "exec-sealed")
	replaced, err = store.ReplaceOlderFormat(ctx, sealedReplacement(
		olderQueueEntry("exec-sealed", "device-1", business.ExecutionQueueStateQueued), "keyed-other"))
	require.NoError(t, err)
	assert.False(t, replaced)
	assert.Equal(t, before, queueRowText(t, db, "exec-sealed"))
}

// race starts both calls together.
func race(a, b func()) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, f := range []func(){a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			f()
		}()
	}
	close(start)
	wg.Wait()
}

const raceRounds = 100

func TestExecutionQueueStore_ReplaceOlderFormatKeepsARacingCancel(t *testing.T) {
	store, _ := upgradeQueueStore(t)
	ctx := context.Background()
	for i := 0; i < raceRounds; i++ {
		e := olderQueueEntry(fmt.Sprintf("exec-%d", i), fmt.Sprintf("device-%d", i), business.ExecutionQueueStateQueued)
		require.NoError(t, store.Enqueue(ctx, e))
		var replaceErr, cancelErr error
		race(func() { _, replaceErr = store.ReplaceOlderFormat(ctx, sealedReplacement(e, "keyed-"+e.ExecutionID)) },
			func() { cancelErr = store.Cancel(ctx, e.DeviceID, e.ExecutionID) })
		require.NoError(t, replaceErr)
		require.NoError(t, cancelErr)
		got, err := store.Get(ctx, e.ExecutionID)
		require.NoError(t, err)
		require.Equal(t, business.ExecutionQueueStateCancelled, got.State, "round %d", i)
		require.Equal(t, "keyed-"+e.ExecutionID, got.ParamHash, "round %d", i)
	}
}

// The same execution queued while its older entry is replaced: by a node that
// stores it sealed, and by one that still stores the older format. Each names the
// other format's value in AlternateParamHash.
func TestExecutionQueueStore_ReplaceOlderFormatRacingEnqueueQueuesOnce(t *testing.T) {
	for _, format := range []string{"sealed", "older"} {
		t.Run(format, func(t *testing.T) {
			store, db := upgradeQueueStore(t)
			ctx := context.Background()
			twice := 0
			for i := 0; i < raceRounds; i++ {
				device := fmt.Sprintf("device-%d", i)
				e := olderQueueEntry(fmt.Sprintf("exec-%d", i), device, business.ExecutionQueueStateQueued)
				require.NoError(t, store.Enqueue(ctx, e))
				plain, keyed := e.ParamHash, "keyed-"+e.ExecutionID
				again := olderQueueEntry(fmt.Sprintf("exec-again-%d", i), device, business.ExecutionQueueStateQueued)
				again.ParamHash, again.AlternateParamHash = plain, keyed
				if format == "sealed" {
					again = sealedReplacement(again, keyed)
					again.AlternateParamHash = plain
				}
				var replaceErr, enqueueErr error
				race(func() { _, replaceErr = store.ReplaceOlderFormat(ctx, sealedReplacement(e, keyed)) },
					func() { enqueueErr = store.Enqueue(ctx, again) })
				require.NoError(t, replaceErr)
				if enqueueErr != nil {
					require.ErrorIs(t, enqueueErr, business.ErrDuplicateQueuedExecution)
				}
				var queued int
				require.NoError(t, db.QueryRow(`SELECT count(*) FROM cfgms_execution_queue
					WHERE device_id = $1 AND state = 'queued'`, device).Scan(&queued))
				if queued != 1 {
					twice++
				}
			}
			assert.Zero(t, twice, "rounds that queued the execution twice")
		})
	}
}

// The replace waits for the device's enqueue lock.
func TestExecutionQueueStore_ReplaceOlderFormatHoldsTheEnqueueLock(t *testing.T) {
	store, db := upgradeQueueStore(t)
	ctx := context.Background()
	e := olderQueueEntry("exec-locked", "device-locked", business.ExecutionQueueStateQueued)
	require.NoError(t, store.Enqueue(ctx, e))
	enqueue, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = enqueue.Rollback() }()
	require.NoError(t, lockDeviceEnqueue(ctx, enqueue, e.DeviceID))

	short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	_, err = store.ReplaceOlderFormat(short, sealedReplacement(e, "keyed-locked"))
	require.Error(t, err)
	assert.Contains(t, queueRowText(t, db, e.ExecutionID), "plain-exec-locked")

	require.NoError(t, enqueue.Rollback())
	replaced, err := store.ReplaceOlderFormat(ctx, sealedReplacement(e, "keyed-locked"))
	require.NoError(t, err)
	assert.True(t, replaced)
}

// Asking whether sealed entries are allowed does not wait for a node that holds
// the schema version row, as one that starts does.
func TestExecutionQueueStore_SealedEntriesAllowedTakesNoLock(t *testing.T) {
	store, db := upgradeQueueStore(t)
	insertNode(t, db, "node-old", 1, 0)
	gate, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = gate.Rollback() }()
	_, err = gate.Exec(`SELECT 1 FROM cfgms_schema_version WHERE id = 1 FOR UPDATE`)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	allowed, err := store.SealedEntriesAllowed(ctx)
	require.NoError(t, err)
	assert.False(t, allowed)
}

func TestExecutionQueueStore_SealedEntriesAllowed(t *testing.T) {
	ctx := context.Background()
	staleBy := (business.NodeRegistryStaleAfter + time.Minute).Seconds()
	cases := map[string]struct {
		block   func(t *testing.T, db *sql.DB)
		release string
	}{
		"live node at version 1": {
			block:   func(t *testing.T, db *sql.DB) { insertNode(t, db, "node-old", 1, 0) },
			release: `UPDATE cfgms_node_registry SET updated_at = now() - ($1::double precision * interval '1 second')`,
		},
		"live node at version 0": {
			block: func(t *testing.T, db *sql.DB) {
				_, err := db.Exec(`INSERT INTO cfgms_node_registry (node_id, address) VALUES ('node-legacy', 'addr')`)
				require.NoError(t, err)
			},
			release: `UPDATE cfgms_node_registry SET updated_at = now() - ($1::double precision * interval '1 second')`,
		},
		"recent gate pass at version 1": {
			block: func(t *testing.T, db *sql.DB) {
				require.NoError(t, checkSchemaVersion(context.Background(), db, schemaRange{SchemaVersion: 1}))
			},
			release: `UPDATE cfgms_schema_version SET recent_gate_at = now() - ($1::double precision * interval '1 second')`,
		},
	}
	t.Run("no older node", func(t *testing.T) {
		db := contractEnv(t, SchemaVersion, true)
		store, err := NewDatabaseExecutionQueueStore(db, getTestConfig())
		require.NoError(t, err)
		allowed, err := store.AllowSealedEntries(ctx)
		require.NoError(t, err)
		assert.True(t, allowed)
		requireUnchanged(t, db, 4, 5)
	})
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			db := contractEnv(t, SchemaVersion, true)
			store, err := NewDatabaseExecutionQueueStore(db, getTestConfig())
			require.NoError(t, err)
			tc.block(t, db)

			allowed, err := store.AllowSealedEntries(ctx)
			require.NoError(t, err)
			assert.False(t, allowed)
			requireUnchanged(t, db, 0, 0)

			_, err = db.Exec(tc.release, staleBy)
			require.NoError(t, err)
			allowed, err = store.SealedEntriesAllowed(ctx)
			require.NoError(t, err)
			assert.False(t, allowed, "asking changes nothing")
			allowed, err = store.AllowSealedEntries(ctx)
			require.NoError(t, err)
			assert.True(t, allowed, "the same store goes on once the older node is gone")

			insertNode(t, db, "node-after", 1, 0)
			allowed, err = store.SealedEntriesAllowed(ctx)
			require.NoError(t, err)
			assert.True(t, allowed, "stays allowed")
		})
	}
}

func TestScriptRunStore_ListsAndReplacesTextsInTheOlderForm(t *testing.T) {
	db := contractEnv(t, SchemaVersion, true)
	store, err := NewDatabaseScriptRunStore(db, getTestConfig())
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM cfgms_script_runs`)
	require.NoError(t, err)
	ctx := context.Background()
	sealed := business.SealedScriptRunTextPrefix + `{}}`
	for id, text := range map[string]string{"run-a": "echo a", "run-b": "", "run-c": sealed, "run-d": "echo d", "run-e": "echo e"} {
		require.NoError(t, store.CreateRun(ctx, &business.ScriptRun{
			RunID: id, TenantID: "tenant-" + id, CreatedAt: time.Now(), Status: "completed", InlineContent: text,
		}))
	}

	page, err := store.ListUnsealedText(ctx, "", 2)
	require.NoError(t, err)
	assert.Equal(t, []business.ScriptRunText{
		{RunID: "run-a", TenantID: "tenant-run-a", Text: "echo a"}, {RunID: "run-d", TenantID: "tenant-run-d", Text: "echo d"},
	}, page)
	page, err = store.ListUnsealedText(ctx, "run-d", 2)
	require.NoError(t, err)
	assert.Equal(t, []business.ScriptRunText{{RunID: "run-e", TenantID: "tenant-run-e", Text: "echo e"}}, page)

	require.NoError(t, store.ReplaceText(ctx, "run-a", "echo a", sealed))
	require.NoError(t, store.ReplaceText(ctx, "run-d", "echo before", sealed))
	got, err := store.GetRun(ctx, "run-a")
	require.NoError(t, err)
	assert.Equal(t, sealed, got.InlineContent)
	got, err = store.GetRun(ctx, "run-d")
	require.NoError(t, err)
	assert.Equal(t, "echo d", got.InlineContent, "a text that changed since is left alone")
}

// A node at version 2 reads sealed queue entries and command texts, and one at version 4
// also trigger configurations. Each format waits for its own readers only: the step of
// the later one, while it is blocked, does not hold back the earlier ones.
func TestStoredFormats_EachWaitsForItsReaders(t *testing.T) {
	for version, want := range map[int]struct{ queueAndRuns, triggers bool }{
		1: {false, false}, 2: {true, false}, 3: {true, false}, 4: {true, true}, 5: {true, true},
	} {
		t.Run(fmt.Sprintf("node at version %d", version), func(t *testing.T) {
			db := contractEnv(t, SchemaVersion, true)
			ctx := context.Background()
			queue, err := NewDatabaseExecutionQueueStore(db, getTestConfig())
			require.NoError(t, err)
			runs, err := NewDatabaseScriptRunStore(db, getTestConfig())
			require.NoError(t, err)
			triggers, err := NewDatabaseTriggerStore(db, getTestConfig())
			require.NoError(t, err)
			insertNode(t, db, "node-other", version, 0)
			requireAnswer := func(want bool, ask func(context.Context) (bool, error)) {
				t.Helper()
				allowed, err := ask(ctx)
				require.NoError(t, err)
				assert.Equal(t, want, allowed)
			}

			requireAnswer(want.queueAndRuns, runs.AllowSealedText)
			requireAnswer(want.queueAndRuns, runs.SealedTextAllowed)
			requireAnswer(want.queueAndRuns, queue.AllowSealedEntries)
			requireAnswer(want.queueAndRuns, queue.SealedEntriesAllowed)
			requireAnswer(want.triggers, triggers.AllowSealedConfig)
			requireAnswer(want.triggers, triggers.SealedConfigAllowed)
			switch {
			case want.triggers:
				requireUnchanged(t, db, 4, 5)
			case want.queueAndRuns:
				requireUnchanged(t, db, 2, 3)
			default:
				requireUnchanged(t, db, 0, 0)
			}

			_, err = db.Exec(`DELETE FROM cfgms_node_registry`)
			require.NoError(t, err)
			requireAnswer(want.triggers, triggers.SealedConfigAllowed)
			requireAnswer(true, triggers.AllowSealedConfig)
			requireAnswer(true, runs.SealedTextAllowed)
		})
	}
}
