// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// walDSN opens the database at path in the journal mode that the SQLite storage
// provider gives the controller's database file.
func walDSN(path string) string { return "file:" + path + "?_pragma=journal_mode(WAL)" }

// openSealedRunStore opens the run database at path as a single-node controller
// does. raw is the store underneath, which returns the columns as they are stored.
func openSealedRunStore(t *testing.T, path string, secrets secretsif.SecretStore) (sealed RunStore, raw *RunStoreSQL) {
	t.Helper()
	raw, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	require.NoError(t, raw.Init(context.Background()))
	store := NewSealedRunStoreSQL(raw, secrets, logging.NewNoopLogger())
	t.Cleanup(func() { closeRunStore(t, store) })
	return store, raw
}

func closeRunStore(t *testing.T, store RunStore) {
	t.Helper()
	closer, ok := store.(interface{ Close() error })
	require.True(t, ok, "the store must release its database")
	require.NoError(t, closer.Close())
}

func commandRun(runID, text string, status RunStatus) *RunRecord {
	now := time.Now().UTC().Truncate(time.Second)
	return &RunRecord{
		RunID: runID, TenantID: "tenant-x", CreatedBy: "admin", CreatedAt: now,
		Status: status, InlineContent: text, Shell: "bash", JobCount: 1,
	}
}

// inFiles reports whether the database file at path or its write-ahead log holds
// value. The -shm file is left out: it holds the index of the log and lock bytes,
// no content, and Windows does not let another handle read the locked bytes.
func inFiles(t *testing.T, path, value string) bool {
	t.Helper()
	files, err := filepath.Glob(path + "*")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		if strings.HasSuffix(file, "-shm") {
			continue
		}
		content, err := os.ReadFile(file)
		require.NoError(t, err)
		if bytes.Contains(content, []byte(value)) {
			return true
		}
	}
	return false
}

func TestSealedRunStore_CommandTextIsEncryptedInTheDatabaseAndReadBackUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.db")
	backend := NewTestSecretBackend(t)
	value := randomValue(t)
	text := "deploy --password '" + value + "'"

	store, raw := openSealedRunStore(t, path, backend.Store(t))
	require.NoError(t, store.CreateRun(commandRun("run-a", text, RunStatusRunning)))
	reference := commandRun("run-b", "", RunStatusRunning)
	reference.ScriptRef = "inventory"
	require.NoError(t, store.CreateRun(reference))

	stored, err := raw.GetRun("run-a")
	require.NoError(t, err)
	assert.NotContains(t, stored.InlineContent, value)
	assert.False(t, inFiles(t, path, value))
	stored, err = raw.GetRun("run-b")
	require.NoError(t, err)
	assert.Empty(t, stored.InlineContent, "a run without a command text gets none")

	closeRunStore(t, store)
	reopened, _ := openSealedRunStore(t, path, backend.Store(t))
	got, err := reopened.GetRun("run-a")
	require.NoError(t, err)
	assert.Equal(t, text, got.InlineContent, "a restarted controller reads the text")
	runs, err := reopened.ListRuns("tenant-x", 10, 0)
	require.NoError(t, err)
	texts := map[string]string{}
	for _, r := range runs {
		texts[r.RunID] = r.InlineContent
	}
	assert.Equal(t, map[string]string{"run-a": text, "run-b": ""}, texts)
}

func TestSealedRunStore_NothingIsStoredWhenTheTextCannotBeEncrypted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.db")
	value := randomValue(t)
	store, raw := openSealedRunStore(t, path, nil)

	record := commandRun("run-a", "echo "+value, RunStatusRunning)
	err := store.CreateRun(record)
	require.ErrorIs(t, err, errQueueKeyUnavailable)
	assert.NotContains(t, err.Error(), value)
	assert.Equal(t, "echo "+value, record.InlineContent, "the caller's record is not changed")

	runs, err := raw.ListRuns("tenant-x", 10, 0)
	require.NoError(t, err)
	assert.Empty(t, runs)
	assert.False(t, inFiles(t, path, value))
}

// The runs stored before the upgrade are encrypted, finished ones included, and
// read back unchanged. There are more of them than one page.
func TestSealedRunStore_StoredTextsAreEncryptedAfterTheUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.db")
	previous, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	require.NoError(t, previous.Init(context.Background()))
	value := randomValue(t)
	statuses := []RunStatus{RunStatusRunning, RunStatusCompleted, RunStatusFailed}
	want := map[string]string{}
	for i := range conversionPageSize + 5 {
		runID := fmt.Sprintf("run-%03d", i)
		want[runID] = fmt.Sprintf("echo %d %s", i, value)
		require.NoError(t, previous.CreateRun(commandRun(runID, want[runID], statuses[i%len(statuses)])))
	}
	want["run-empty"] = ""
	require.NoError(t, previous.CreateRun(commandRun("run-empty", "", RunStatusCompleted)))
	require.NoError(t, previous.Close())

	store, raw := openSealedRunStore(t, path, NewTestSecretBackend(t).Store(t))
	require.Eventually(t, func() bool {
		left, err := raw.ListUnsealedText(context.Background(), "", 1)
		return err == nil && len(left) == 0
	}, 30*time.Second, 20*time.Millisecond)

	runs, err := store.ListRuns("tenant-x", len(want)+1, 0)
	require.NoError(t, err)
	require.Len(t, runs, len(want))
	for _, r := range runs {
		assert.Equal(t, want[r.RunID], r.InlineContent, r.RunID)
	}
	stored, err := raw.ListRuns("tenant-x", len(want)+1, 0)
	require.NoError(t, err)
	for _, r := range stored {
		assert.NotContains(t, r.InlineContent, value, r.RunID)
	}
	assert.Eventually(t, func() bool { return !inFiles(t, path, value) }, 30*time.Second, 50*time.Millisecond,
		"the files hold nothing of the replaced texts")
}

// convertAndStop encrypts the text of an older run in the database at path and
// stops before the file is compacted.
func convertAndStop(t *testing.T, path, value string) {
	t.Helper()
	ctx := context.Background()
	raw, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	require.NoError(t, raw.Init(ctx))
	text := strings.Repeat("echo "+value+"\n", 200) // more than a page, which is left as free space
	require.NoError(t, raw.CreateRun(commandRun("run-a", text, RunStatusCompleted)))
	require.NoError(t, raw.ReplaceText(ctx, "run-a", text, business.SealedScriptRunTextPrefix+`{}}`))
	require.NoError(t, raw.Close())
	require.True(t, inFiles(t, path, value), "the bytes are still in free space")
}

func TestSealedRunStore_RestartedControllerFinishesTheCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.db")
	value := randomValue(t)
	convertAndStop(t, path, value)

	_, _ = openSealedRunStore(t, path, NewTestSecretBackend(t).Store(t))

	assert.Eventually(t, func() bool { return !inFiles(t, path, value) }, 30*time.Second, 50*time.Millisecond)
}

// A writer keeps the file from being compacted, and a reader the write-ahead log
// from being emptied. The try after that does the second part only.
func TestRunStoreSQL_CompactionOfADatabaseInUse(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "runs.db")
	value := randomValue(t)
	convertAndStop(t, path, value)
	raw, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })

	other, err := raw.db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = other.Close() })
	exec := func(query string) {
		_, err := other.ExecContext(ctx, query)
		require.NoError(t, err, query)
	}

	exec(`BEGIN IMMEDIATE`)
	require.ErrorContains(t, raw.eraseReplaced(ctx), "compact the database")
	exec(`ROLLBACK`)
	require.False(t, raw.tooLargeToCompact, "a writer in between is not a file that is too large")

	exec(`BEGIN`)
	var n int
	require.NoError(t, other.QueryRowContext(ctx, `SELECT count(*) FROM script_runs`).Scan(&n))
	require.ErrorContains(t, raw.eraseReplaced(ctx), "the database is in use")
	exec(`ROLLBACK`)

	raw.compactMaxBytes = 0 // compacting again would fail
	require.NoError(t, raw.eraseReplaced(ctx))
	assert.False(t, inFiles(t, path, value))
	due, _, err := raw.eraseDue(ctx, other)
	require.NoError(t, err)
	assert.False(t, due, "nothing is left to do")

	conns := []*sql.Conn{other}
	for range 3 {
		conn, err := raw.db.Conn(ctx)
		require.NoError(t, err)
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		var wait int
		require.NoError(t, conn.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&wait))
		assert.Equal(t, 15000, wait, "the lock wait of every connection is as before")
		_ = conn.Close()
	}
}

// Compacting a large file would hold up the writes of the other stores for too long.
func TestRunStoreSQL_LargeDatabaseIsNotCompacted(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "runs.db")
	value := randomValue(t)
	convertAndStop(t, path, value)
	raw, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	_, err = raw.db.Exec(`CREATE TABLE job_output (content BLOB)`)
	require.NoError(t, err)
	_, err = raw.db.Exec(`INSERT INTO job_output VALUES (zeroblob(?))`, int64(defaultCompactMaxBytes))
	require.NoError(t, err)

	require.ErrorContains(t, raw.eraseReplaced(ctx), "too large to be compacted")
	require.NoError(t, raw.eraseReplaced(ctx), "reported once per start")
	assert.True(t, inFiles(t, path, value))

	restarted, err := NewRunStoreSQLFromDSN(walDSN(path))
	require.NoError(t, err)
	t.Cleanup(func() { _ = restarted.Close() })
	logger, logged := captureLogger(t)
	store := newSealedRunStore(restarted, NewTestSecretBackend(t).Store(t), logger,
		conversionPace{rest: time.Hour, retry: time.Hour})
	require.Eventually(t, func() bool { return strings.Contains(logged(), "too large to be compacted") },
		30*time.Second, 10*time.Millisecond)
	closeRunStore(t, store)
	assert.Contains(t, logged(), "the stored command texts are encrypted")
	assert.NotContains(t, logged(), "not all encrypted yet")
}

// A text stored in the older form after a finished pass is found by a later one.
func TestSealedRunStore_ConversionRunsAgain(t *testing.T) {
	raw, _ := newFileRunStore(t)
	require.NoError(t, raw.Init(context.Background()))
	store := newSealedRunStore(raw, NewTestSecretBackend(t).Store(t), nil,
		conversionPace{rest: 10 * time.Millisecond, retry: 10 * time.Millisecond})
	t.Cleanup(func() { closeRunStore(t, store) })
	for _, runID := range []string{"run-a", "run-b"} {
		require.NoError(t, raw.CreateRun(commandRun(runID, "echo "+runID, RunStatusRunning)))
		require.Eventually(t, func() bool {
			stored, err := raw.GetRun(runID)
			return err == nil && strings.HasPrefix(stored.InlineContent, business.SealedScriptRunTextPrefix)
		}, 30*time.Second, 10*time.Millisecond, runID)
	}
}

// One run whose text cannot be replaced does not hold back the runs behind it.
func TestSealedRunStore_FailingRowDoesNotStopTheConversion(t *testing.T) {
	ctx := context.Background()
	raw, _ := newFileRunStore(t)
	require.NoError(t, raw.Init(ctx))
	for _, runID := range []string{"run-a", "run-b"} {
		require.NoError(t, raw.CreateRun(commandRun(runID, "echo "+runID, RunStatusCompleted)))
	}
	_, err := raw.db.Exec(`CREATE TRIGGER refuse BEFORE UPDATE ON script_runs WHEN OLD.run_id = 'run-a'
		BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	require.NoError(t, err)
	store := &sealedRunStore{
		runTextStore: raw, sealer: queueSealer{secrets: NewTestSecretBackend(t).Store(t), logger: loggerOrNoop(nil)},
		logger: loggerOrNoop(nil),
	}

	err = store.convertTexts(ctx)
	require.ErrorContains(t, err, "run run-a")
	require.False(t, errors.As(err, new(*eraseError)), "a text is not encrypted yet")
	left, err := raw.ListUnsealedText(ctx, "", 10)
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, "run-a", left[0].RunID)
}

func TestSealedRunStore_ReplaceLeavesAChangedTextAlone(t *testing.T) {
	_, raw := openSealedRunStore(t, filepath.Join(t.TempDir(), "runs.db"), nil)
	require.NoError(t, raw.CreateRun(commandRun("run-a", "echo now", RunStatusRunning)))
	require.NoError(t, raw.ReplaceText(context.Background(), "run-a", "echo before", "replacement"))
	got, err := raw.GetRun("run-a")
	require.NoError(t, err)
	assert.Equal(t, "echo now", got.InlineContent)
}

// A text that was copied to another run does not open there, and the run itself
// stays readable.
func TestSealedRunStore_TextOfAnotherRunDoesNotOpen(t *testing.T) {
	store, raw := openSealedRunStore(t, filepath.Join(t.TempDir(), "runs.db"), NewTestSecretBackend(t).Store(t))
	require.NoError(t, store.CreateRun(commandRun("run-a", "echo a", RunStatusRunning)))
	stored, err := raw.GetRun("run-a")
	require.NoError(t, err)
	moved := commandRun("run-b", stored.InlineContent, RunStatusCompleted)
	require.NoError(t, raw.CreateRun(moved))

	got, err := store.GetRun("run-b")
	require.NoError(t, err)
	assert.Equal(t, stored.InlineContent, got.InlineContent, "it is shown as stored")
	assert.Equal(t, RunStatusCompleted, got.Status)
	got, err = store.GetRun("run-a")
	require.NoError(t, err)
	assert.Equal(t, "echo a", got.InlineContent)
}

// A node that cannot load the key still returns its runs, and logs that once per
// call and not once per run. Reading creates no key.
func TestSealedRunStore_WithoutTheKeyRunsStayReadable(t *testing.T) {
	ctx := context.Background()
	backend := NewTestSecretBackend(t)
	sealer := NewTestSecretBackend(t).Store(t)
	for name, secrets := range map[string]secretsif.SecretStore{"no secret store": nil, "no key": backend.Store(t)} {
		t.Run(name, func(t *testing.T) {
			raw, _ := newFileRunStore(t)
			require.NoError(t, raw.Init(ctx))
			logger, logged := captureLogger(t)
			// Without its background conversion, which would create the key.
			store := &sealedRunStore{runTextStore: raw, sealer: queueSealer{secrets: secrets, logger: logger}, logger: logger}
			want := map[string]string{"run-plain": "echo b"}
			require.NoError(t, raw.CreateRun(commandRun("run-plain", "echo b", RunStatusRunning)))
			for _, runID := range []string{"run-a", "run-b"} {
				text, err := queueKeysOf(t, sealer).sealRunText(runID, "tenant-x", "echo a")
				require.NoError(t, err)
				want[runID] = text
				require.NoError(t, raw.CreateRun(commandRun(runID, text, RunStatusCompleted)))
			}

			runs, err := store.ListRuns("tenant-x", 10, 0)
			require.NoError(t, err)
			texts := map[string]string{}
			for _, r := range runs {
				texts[r.RunID] = r.InlineContent
			}
			assert.Equal(t, want, texts)
			assert.Equal(t, 1, strings.Count(logged(), "this node cannot load the key"))
			assert.NotContains(t, logged(), "echo", "no command text is logged")
		})
	}
	_, err := backend.Store(t).GetSecret(ctx, testSealingKeyRef)
	assert.ErrorIs(t, err, secretsif.ErrSecretNotFound)
}

func TestSealedRunStore_CloseReleasesTheDatabase(t *testing.T) {
	raw, _ := newFileRunStore(t)
	require.NoError(t, raw.Init(context.Background()))
	manager := NewManager(NewSealedRunStoreSQL(raw, nil, nil), nil)
	require.NoError(t, manager.Close())
	assert.Error(t, raw.db.Ping())
}

// A command that only looks like an encrypted text is shown, not hidden.
func TestSealedRunStore_LookalikeCommandIsShown(t *testing.T) {
	store, raw := openSealedRunStore(t, filepath.Join(t.TempDir(), "runs.db"), NewTestSecretBackend(t).Store(t))
	for i, text := range []string{business.SealedScriptRunTextPrefix + `1}; echo shown`, business.SealedScriptRunTextPrefix + `{"v":1,"kid":"x"}}`} {
		stored, written := fmt.Sprintf("run-stored-%d", i), fmt.Sprintf("run-written-%d", i)
		require.NoError(t, raw.CreateRun(commandRun(stored, text, RunStatusCompleted)))
		require.NoError(t, store.CreateRun(commandRun(written, text, RunStatusCompleted)))
		for _, runID := range []string{stored, written} {
			got, err := store.GetRun(runID)
			require.NoError(t, err)
			assert.Equal(t, text, got.InlineContent, runID)
		}
	}
}

// goldenSecretStore holds a fixed sealing secret, for the stored forms written
// out in the tests.
func goldenSecretStore(t *testing.T) secretsif.SecretStore {
	t.Helper()
	secrets := NewTestSecretBackend(t).Store(t)
	storeGoldenSecret(t, secrets)
	return secrets
}

func storeGoldenSecret(t *testing.T, secrets secretsif.SecretStore) {
	t.Helper()
	_, created, err := secrets.CompareAndSwapSecret(context.Background(), testSealingKeyRef, 0, &secretsif.SecretRequest{
		TenantID: "system/execution-queue", Key: "sealing-key", CreatedBy: "test",
		Value: base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
	})
	require.NoError(t, err)
	require.True(t, created)
}

const goldenSealedRunText = `{"cfgms_sealed_run_text":{"v":1,"kid":"3287bd6148cd1ef0","nonce":"+70fjMQIvBJb3+6c","ciphertext":"AvCYdD4YY4kaOOcSn08b6mpi796BcdLpyVPy"}}`

// The stored form is a contract between versions: a node must open what another
// version stored.
func TestSealedRunStore_StoredFormIsFixed(t *testing.T) {
	store, raw := openSealedRunStore(t, filepath.Join(t.TempDir(), "runs.db"), goldenSecretStore(t))
	require.NoError(t, raw.CreateRun(commandRun("run-golden", goldenSealedRunText, RunStatusCompleted)))
	got, err := store.GetRun("run-golden")
	require.NoError(t, err)
	assert.Equal(t, "echo golden", got.InlineContent)
}

// openClusterRunStore is one node's run store over its cluster storage. The storage of
// every node of a test is opened before the first run store, as a controller does it: the
// nodes share one connection pool here, and while a storage creates its tables no
// background conversion may use that pool.
func openClusterRunStore(t *testing.T, storage *interfaces.StorageManager, secrets secretsif.SecretStore) *sealedRunStore {
	t.Helper()
	store, ok := NewSharedRunStore(storage.GetScriptRunStore(), secrets, logging.NewNoopLogger()).(*sealedRunStore)
	require.True(t, ok)
	t.Cleanup(func() { closeRunStore(t, store) })
	return store
}

// requireNotInRunTable fails when a column of a stored run holds value.
func requireNotInRunTable(t *testing.T, db *sql.DB, value string) {
	t.Helper()
	var holding int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM cfgms_script_runs r WHERE strpos(r::text, $1) > 0`, value).Scan(&holding))
	require.Zero(t, holding)
}

func TestSharedRunStore_CommandTextIsEncryptedAndReadOnAnotherNode(t *testing.T) {
	dsn, backend, value := newIsolatedDatabaseDSN(t), NewTestSecretBackend(t), randomValue(t)
	storageA, storageB := clusterStorageFor(t, dsn), clusterStorageFor(t, dsn)
	nodeA := openClusterRunStore(t, storageA, backend.Store(t))
	nodeB := openClusterRunStore(t, storageB, backend.Store(t))

	require.NoError(t, nodeA.CreateRun(commandRun("run-a", "echo "+value, RunStatusRunning)))

	requireNotInRunTable(t, openTestDB(t, dsn), value)
	got, err := nodeB.GetRun("run-a")
	require.NoError(t, err)
	assert.Equal(t, "echo "+value, got.InlineContent)
	runs, err := nodeB.ListRuns("tenant-x", 10, 0)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	assert.Equal(t, "echo "+value, runs[0].InlineContent)
}

func TestSharedRunStore_NothingIsStoredWhenTheTextCannotBeEncrypted(t *testing.T) {
	dsn, value := newIsolatedDatabaseDSN(t), randomValue(t)
	store := openClusterRunStore(t, clusterStorageFor(t, dsn), nil)

	err := store.CreateRun(commandRun("run-a", "echo "+value, RunStatusRunning))

	require.ErrorIs(t, err, errQueueKeyUnavailable)
	assert.NotContains(t, err.Error(), value)
	runs, err := store.ListRuns("tenant-x", 10, 0)
	require.NoError(t, err)
	assert.Empty(t, runs)
}

// While a node that does not read encrypted texts is live, this version stores the
// older form and converts nothing. Once that node is gone it writes encrypted
// texts and encrypts the stored ones, finished runs included, without a restart.
func TestSharedRunStore_OlderNodeKeepsTheOlderFormUntilItIsGone(t *testing.T) {
	ctx := context.Background()
	dsn, value := newIsolatedDatabaseDSN(t), randomValue(t)
	db := openTestDB(t, dsn)
	createNodeRegistry(t, db)
	_, err := db.Exec(`INSERT INTO cfgms_node_registry (node_id, address, version, schema_required)
		VALUES ('node-older', 'addr', 'test', 1)`)
	require.NoError(t, err)
	storage, olderStorage, keylessStorage := clusterStorageFor(t, dsn), clusterStorageFor(t, dsn), clusterStorageFor(t, dsn)
	store := openClusterRunStore(t, storage, NewTestSecretBackend(t).Store(t))
	previous := &sharedRunStore{store: olderStorage.GetScriptRunStore()}

	want := map[string]string{}
	for _, status := range []RunStatus{RunStatusRunning, RunStatusCompleted, RunStatusFailed} {
		runID := "run-" + string(status)
		want[runID] = "echo " + runID + " " + value
		require.NoError(t, store.CreateRun(commandRun(runID, want[runID], status)))
		got, err := previous.GetRun(runID)
		require.NoError(t, err)
		assert.Equal(t, want[runID], got.InlineContent, "the older node reads it")
	}
	require.ErrorIs(t, store.convertTexts(ctx), errSealedFormNotAllowed)
	keyless := openClusterRunStore(t, keylessStorage, nil)
	require.ErrorIs(t, keyless.CreateRun(commandRun("run-keyless", "echo "+value, RunStatusRunning)), errQueueKeyUnavailable)
	runs, err := previous.ListRuns("tenant-x", 10, 0)
	require.NoError(t, err)
	assert.Len(t, runs, len(want), "a node without the key stores no run")

	_, err = db.Exec(`UPDATE cfgms_node_registry SET updated_at = now() - interval '10 minutes'`)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE cfgms_schema_version SET recent_gate_required = 1,
		recent_gate_at = now() - interval '10 minutes' WHERE id = 1`)
	require.NoError(t, err)

	require.NoError(t, store.convertTexts(ctx))
	want["run-later"] = "echo later " + value
	require.NoError(t, store.CreateRun(commandRun("run-later", want["run-later"], RunStatusRunning)))
	got, err := previous.GetRun("run-later")
	require.NoError(t, err)
	assert.NotContains(t, got.InlineContent, value)
	requireNotInRunTable(t, db, value)
	for runID, text := range want {
		got, err := store.GetRun(runID)
		require.NoError(t, err)
		assert.Equal(t, text, got.InlineContent, runID)
	}
	var floor int
	require.NoError(t, db.QueryRow(`SELECT min_node_version FROM cfgms_schema_version WHERE id = 1`).Scan(&floor))
	assert.Equal(t, 4, floor, "the version gate refuses a node that does not read them from here on")
}
