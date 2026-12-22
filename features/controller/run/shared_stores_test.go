// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// controllerNode is one controller's view of the cluster-shared stores: its own
// ExecutionQueue and run Manager instances over the same database tables.
type controllerNode struct {
	queue   *scriptmodule.ExecutionQueue
	manager *Manager
}

func newControllerNode(t *testing.T, secrets TestSecretBackend) controllerNode {
	t.Helper()
	sm := newTestClusterStorage(t)
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(),
		0, NewSharedQueueStore(sm.GetExecutionQueueStore(), secrets.Store(t), logging.NewNoopLogger()), nil, 0)
	t.Cleanup(queue.Stop)
	return controllerNode{queue: queue, manager: NewManager(NewSharedRunStore(sm.GetScriptRunStore()), queue)}
}

// TestSharedStores_RunAcceptedOnOneNodeCompletesOnAnother reproduces Issue
// #4528: a command run accepted by node A for a steward whose session is on
// node B must be claimable and completable by node B, and node A must then
// report the completed run.
func TestSharedStores_RunAcceptedOnOneNodeCompletesOnAnother(t *testing.T) {
	ctx := context.Background()
	secrets := NewTestSecretBackend(t)
	nodeA := newControllerNode(t, secrets)
	nodeB := newControllerNode(t, secrets)
	device := fmt.Sprintf("steward-xnode-%d", time.Now().UnixNano())

	runID, err := SynthesizeCommandRun(ctx, nodeA.manager, nodeA.queue,
		&staticFleetQuery{results: []fleet.StewardResult{{ID: device, TenantID: "tenant-x"}}},
		"tenant-x", "admin", fleet.Filter{IDs: []string{device}}, "hostname", scriptmodule.ShellPowerShell,
		nil, nil, nil, "nonce-"+device, time.Now().Add(time.Hour), 0)
	require.NoError(t, err)

	// Node B sees the run node A created.
	run, err := nodeB.manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, run.Status)

	// Node B (holding the session) claims the work; node A finds nothing left to claim.
	claimed, err := nodeB.queue.DequeueForDevice(device)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	execID := claimed[0].ExecutionID

	// Node B resolves the run linkage from the shared queue, as its dispatcher's
	// completion handler does, and records the result.
	var jobID string
	for _, qe := range nodeB.queue.PeekForDevice(device) {
		if qe.ExecutionID == execID {
			assert.Equal(t, runID, qe.Metadata["workflow_run_id"], "run linkage survives the shared store")
			jobID, _ = qe.Metadata["job_id"].(string)
		}
	}
	require.NotEmpty(t, jobID, "node B must find node A's job linkage")
	require.NoError(t, nodeB.queue.AcknowledgeCompletion(execID, device, scriptmodule.QueueStateCompleted, &scriptmodule.ExecutionResult{ExitCode: 0}))
	require.NoError(t, nodeB.manager.RecordJobResult(ctx, runID, jobID, execID, false, "HOST-B", "", 0))

	// Node A reports the completed run and captured output.
	run, err = nodeA.manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, RunStatusCompleted, run.Status)
	jobs, err := nodeA.manager.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "HOST-B", jobs[0].Output)
}

// TestSharedStores_ActionEnvelopeSurvivesRoundTripAcrossNodes enqueues a steward
// action through node A's store and dequeues it through node B's: Kind, Action
// and the whole operator envelope arrive unchanged (Issue #4625).
func TestSharedStores_ActionEnvelopeSurvivesRoundTripAcrossNodes(t *testing.T) {
	ctx := context.Background()
	secrets := NewTestSecretBackend(t)
	nodeA := newControllerNode(t, secrets)
	nodeB := newControllerNode(t, secrets)
	device := fmt.Sprintf("steward-envelope-%d", time.Now().UnixNano())
	proof := &CommandSignature{
		Algorithm: "ecdsa-sha256", Value: "c2ln+/==", PublicKey: "-----BEGIN PUBLIC KEY-----\n<k>&\n-----END PUBLIC KEY-----\n",
	}
	expiresAt := time.Now().Add(time.Minute)
	spec := scriptmodule.StewardActionSpec{Verb: "service.stop", TargetKind: "service", TargetName: "spooler", Parameters: map[string]string{"a": "b"}}

	runID, err := SynthesizeActionRunForDevices(ctx, nodeA.manager, nodeA.queue,
		[]fleet.StewardResult{{ID: device, TenantID: "tenant-x"}}, "tenant-x", "admin", fleet.Filter{},
		spec, proof, []string{device, "other"}, "nonce-"+device, expiresAt)
	require.NoError(t, err)

	run, err := nodeB.manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, RunKindStewardAction, run.Kind, "the run kind survives the shared run store")
	assert.JSONEq(t, `{"verb":"service.stop","target_kind":"service","target_name":"spooler","parameters":{"a":"b"}}`, string(run.ActionJSON))

	claimed, err := nodeB.queue.DequeueForDevice(device)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	qe := claimed[0]
	assert.Equal(t, scriptmodule.QueueKindStewardAction, qe.Kind)
	require.NotNil(t, qe.Action)
	assert.Equal(t, spec, *qe.Action)
	assert.Equal(t, scriptmodule.StewardActionTimeout, qe.Timeout)
	assert.Equal(t, proof.Algorithm, qe.Metadata["signature_algorithm"])
	assert.Equal(t, proof.Value, qe.Metadata["signature_value"])
	assert.Equal(t, proof.PublicKey, qe.Metadata["signature_public_key"])
	assert.Equal(t, "nonce-"+device, qe.Metadata["nonce"])
	assert.Equal(t, expiresAt.UTC().Format(time.RFC3339), qe.Metadata["expires_at"])
	assert.ElementsMatch(t, []interface{}{device, "other"}, qe.Metadata["targets"])
}

// randomValue returns a value that cannot occur by chance in a stored row.
func randomValue(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return "param-" + hex.EncodeToString(b)
}

// queueNode is one controller node's queue over the database at dsn.
type queueNode struct {
	queue *scriptmodule.ExecutionQueue
	store scriptmodule.QueueStore
}

func newQueueNode(t *testing.T, dsn string, secrets secretsif.SecretStore) queueNode {
	t.Helper()
	sm := clusterStorageFor(t, dsn)
	store := NewSharedQueueStore(sm.GetExecutionQueueStore(), secrets, logging.NewNoopLogger())
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), 0, store, nil, 0)
	t.Cleanup(queue.Stop)
	return queueNode{queue: queue, store: store}
}

func paramExecution(executionID, value string) *scriptmodule.QueuedExecution {
	return &scriptmodule.QueuedExecution{
		ExecutionID: executionID,
		Shell:       scriptmodule.ShellBash,
		Parameters:  map[string]string{"password": value},
		Environment: map[string]string{"APP_TOKEN": value},
		Metadata:    map[string]interface{}{"note": value},
	}
}

// rawQueueRows reads every column of the device's rows from every execution
// queue table, as an operator with database access sees them.
func rawQueueRows(t *testing.T, dsn, deviceID string) []map[string]string {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	out := []map[string]string{}
	for _, table := range []string{"cfgms_execution_queue", "cfgms_execution_queue_v2"} {
		var exists bool
		require.NoError(t, db.QueryRow("SELECT to_regclass($1) IS NOT NULL", table).Scan(&exists))
		if !exists {
			continue
		}
		out = append(out, rawTableRows(t, db, table, deviceID)...)
	}
	return out
}

func rawTableRows(t *testing.T, db *sql.DB, table, deviceID string) []map[string]string {
	t.Helper()
	rows, err := db.Query("SELECT * FROM "+table+" WHERE device_id = $1", deviceID)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	require.NoError(t, err)

	var out []map[string]string
	for rows.Next() {
		values := make([][]byte, len(columns))
		targets := make([]interface{}, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		require.NoError(t, rows.Scan(targets...))
		row := map[string]string{"table": table}
		for i, column := range columns {
			row[column] = string(values[i])
		}
		out = append(out, row)
	}
	require.NoError(t, rows.Err())
	return out
}

func assertNoColumnHolds(t *testing.T, rows []map[string]string, forbidden ...string) {
	t.Helper()
	for _, row := range rows {
		for column, stored := range row {
			for _, value := range forbidden {
				assert.False(t, strings.Contains(stored, value), "column %s holds a value it must not", column)
			}
		}
	}
}

const testSealingKeyRef = "system/execution-queue/sealing-key"

func storedSealingKey(t *testing.T, secrets secretsif.SecretStore) []byte {
	t.Helper()
	secret, err := secrets.GetSecret(context.Background(), testSealingKeyRef)
	require.NoError(t, err)
	key, err := base64.StdEncoding.DecodeString(secret.Value)
	require.NoError(t, err)
	require.Len(t, key, 32)
	return key
}

func hmacHex(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestSharedQueueStore_StoredRowHoldsNoParameterValueAndAnotherNodeReadsIt(t *testing.T) {
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t)
	nodeA := newQueueNode(t, dsn, secrets.Store(t))
	nodeB := newQueueNode(t, dsn, secrets.Store(t))
	device, value := "steward-seal-"+randomValue(t), randomValue(t)
	execID := "exec-" + randomValue(t)

	require.NoError(t, nodeA.queue.QueueExecution(device, paramExecution(execID, value)))

	rows := rawQueueRows(t, dsn, device)
	require.Len(t, rows, 1)
	plainHash := scriptmodule.ComputeParamHash("", device, map[string]string{"password": value}, "", nil)
	assertNoColumnHolds(t, rows, value, plainHash)
	assert.Contains(t, rows[0]["payload"], "cfgms_sealed_queue_entry")
	assert.NotEmpty(t, rows[0]["param_hash"])

	seenByB := nodeB.queue.PeekForDevice(device)
	require.Len(t, seenByB, 1, "a second node reads the sealed entry")
	assert.Equal(t, value, seenByB[0].Parameters["password"])

	claimed, err := nodeB.queue.DequeueForDevice(device)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, value, claimed[0].Parameters["password"])
	assert.Equal(t, value, claimed[0].Environment["APP_TOKEN"])
	assert.Equal(t, value, claimed[0].Metadata["note"])
}

func TestSharedQueueStore_EncryptionFailureStoresNothingAndNamesNoValue(t *testing.T) {
	dsn := testDatabaseDSN(t)

	malformed := NewTestSecretBackend(t)
	badValue := base64.StdEncoding.EncodeToString([]byte("too-short-key"))
	_, ok, err := malformed.Store(t).CompareAndSwapSecret(context.Background(), testSealingKeyRef, 0, &secretsif.SecretRequest{
		TenantID: "system/execution-queue", Key: "sealing-key", Value: badValue, CreatedBy: "test",
	})
	require.NoError(t, err)
	require.True(t, ok)

	// The stored key was written under another key file, so this store cannot
	// decrypt it.
	healthy := NewTestSecretBackend(t)
	seeded := newQueueNode(t, dsn, healthy.Store(t))
	require.NoError(t, seeded.queue.QueueExecution("steward-seed-"+randomValue(t),
		paramExecution("exec-"+randomValue(t), randomValue(t))))
	undecryptable := healthy
	undecryptable.keyFile = newTestKeyFile(t)

	cases := map[string]secretsif.SecretStore{
		"malformed stored key":     malformed.Store(t),
		"undecryptable stored key": undecryptable.Store(t),
		"no secret store":          nil,
	}
	for name, secrets := range cases {
		t.Run(name, func(t *testing.T) {
			node := newQueueNode(t, dsn, secrets)
			device, value := "steward-refused-"+randomValue(t), randomValue(t)
			execID := "exec-" + randomValue(t)

			err := node.queue.QueueExecution(device, paramExecution(execID, value))

			require.Error(t, err)
			assert.Contains(t, err.Error(), execID)
			assert.Contains(t, err.Error(), "not stored because it could not be encrypted")
			assert.NotContains(t, err.Error(), value)
			assert.NotContains(t, err.Error(), badValue)
			assert.NotContains(t, err.Error(), "too-short-key")
			if name == "undecryptable stored key" {
				key := storedSealingKey(t, healthy.Store(t))
				assert.NotContains(t, err.Error(), base64.StdEncoding.EncodeToString(key))
			}
			assert.Empty(t, rawQueueRows(t, dsn, device), "nothing may be stored")
		})
	}

	kept, err := malformed.Store(t).GetSecret(context.Background(), testSealingKeyRef)
	require.NoError(t, err)
	assert.Equal(t, badValue, kept.Value, "an existing secret is never overwritten")
}

func TestSharedQueueStore_NodeWithoutTheKeyClaimsNothing(t *testing.T) {
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t)
	nodeA := newQueueNode(t, dsn, secrets.Store(t))
	blind := secrets
	blind.keyFile = newTestKeyFile(t)
	nodeB := newQueueNode(t, dsn, blind.Store(t))
	device := "steward-blind-" + randomValue(t)
	require.NoError(t, nodeA.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), randomValue(t))))

	_, err := nodeB.store.Dequeue(device)
	require.Error(t, err)
	_, err = nodeB.store.List(device)
	require.Error(t, err)

	rows := rawQueueRows(t, dsn, device)
	require.Len(t, rows, 1)
	assert.Equal(t, business.ExecutionQueueStateQueued, rows[0]["state"], "the entry is left for a node that can open it")
}

func TestSharedQueueStore_DedupIsKeyedAndWorksAcrossNodes(t *testing.T) {
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t)
	nodeA := newQueueNode(t, dsn, secrets.Store(t))
	nodeB := newQueueNode(t, dsn, secrets.Store(t))
	device, value := "steward-dedup-"+randomValue(t), randomValue(t)

	require.NoError(t, nodeA.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), value)))
	assert.ErrorIs(t, nodeA.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), value)),
		scriptmodule.ErrDuplicateExecution)
	assert.ErrorIs(t, nodeB.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), value)),
		scriptmodule.ErrDuplicateExecution)

	rows := rawQueueRows(t, dsn, device)
	require.Len(t, rows, 1)
	stored := rows[0]["param_hash"]

	// What someone who guesses the parameter computes without the secret.
	guessed := scriptmodule.ComputeParamHash("", device, map[string]string{"password": value}, "", nil)
	assert.NotEqual(t, guessed, stored)
	otherKey := make([]byte, 32)
	_, err := rand.Read(otherKey)
	require.NoError(t, err)
	assert.NotEqual(t, hmacHex(otherKey, guessed), stored)

	dedupKey, err := hkdf.Key(sha256.New, storedSealingKey(t, secrets.Store(t)), nil, "cfgms/execution-queue/dedup/v1", 32)
	require.NoError(t, err)
	assert.Equal(t, hmacHex(dedupKey, guessed), stored)
}

func TestSharedQueueStore_NodesStartingTogetherUseOneKey(t *testing.T) {
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t)
	device := "steward-race-" + randomValue(t)
	const count = 6
	nodes := make([]queueNode, count)
	for i := range nodes {
		nodes[i] = newQueueNode(t, dsn, secrets.Store(t))
	}

	var wg sync.WaitGroup
	errs := make([]error, count)
	for i := range nodes {
		wg.Add(1)
		execution := paramExecution("exec-"+randomValue(t), randomValue(t))
		go func() {
			defer wg.Done()
			errs[i] = nodes[i].queue.QueueExecution(device, execution)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}

	entries, err := newQueueNode(t, dsn, secrets.Store(t)).store.List(device)
	require.NoError(t, err)
	assert.Len(t, entries, count)
}

// The database-backed secret store is the one a cluster runs, with a
// compare-and-swap that is atomic across nodes.
func TestSharedQueueStore_DatabaseBackedSecretStoreHoldsTheKey(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	backend := TestSecretBackend{provider: "database", config: map[string]interface{}{"dsn": dsn}, keyFile: newTestKeyFile(t)}
	secretsA := backend.Store(t)
	require.True(t, secretsif.CompareAndSwapIsClusterAtomic(secretsA))
	nodeA := newQueueNode(t, dsn, secretsA)
	nodeB := newQueueNode(t, dsn, backend.Store(t))
	device, value := "steward-dbsecret-"+randomValue(t), randomValue(t)

	require.NoError(t, nodeA.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), value)))
	claimed, err := nodeB.queue.DequeueForDevice(device)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, value, claimed[0].Parameters["password"])

	accessor, ok := secretsA.(secretsif.TenantSecretAccessor)
	require.True(t, ok)
	_, err = accessor.GetTenantSecret(context.Background(), "system/execution-queue", "sealing-key")
	require.NoError(t, err)
}

func sealedTestRow(t *testing.T, value string) (*sharedQueueStore, *business.ExecutionQueueEntry) {
	t.Helper()
	store, ok := NewSharedQueueStore(nil, NewTestSecretBackend(t).Store(t), logging.NewNoopLogger()).(*sharedQueueStore)
	require.True(t, ok)
	row, err := store.sealedRow(&scriptmodule.QueueEntry{
		ExecutionID: "exec-a", DeviceID: "device-a", ParamHash: "plain-hash",
		State: scriptmodule.QueueStateQueued, Parameters: map[string]string{"password": value},
	})
	require.NoError(t, err)
	return store, row
}

func TestSharedQueueStore_SealedPayloadOpensOnlyOnItsOwnRow(t *testing.T) {
	value := randomValue(t)
	store, row := sealedTestRow(t, value)
	assert.NotContains(t, string(row.Payload), value)
	assert.Equal(t, "plain-hash", row.OlderFormatParamHash)
	assert.NotEqual(t, "plain-hash", row.ParamHash)

	entry, err := store.decode(row)
	require.NoError(t, err)
	assert.Equal(t, value, entry.Parameters["password"])
	assert.Equal(t, "plain-hash", entry.ParamHash)

	for name, change := range map[string]func(*business.ExecutionQueueEntry){
		"another execution": func(r *business.ExecutionQueueEntry) { r.ExecutionID = "exec-b" },
		"another device":    func(r *business.ExecutionQueueEntry) { r.DeviceID = "device-b" },
	} {
		t.Run(name, func(t *testing.T) {
			moved := *row
			change(&moved)
			_, err := store.decode(&moved)
			require.Error(t, err)
			assert.Contains(t, err.Error(), moved.ExecutionID)
			assert.NotContains(t, err.Error(), value)
		})
	}
}

func TestSharedQueueStore_TamperedPayloadDoesNotOpen(t *testing.T) {
	store, row := sealedTestRow(t, randomValue(t))
	var envelope map[string]map[string]interface{}
	require.NoError(t, json.Unmarshal(row.Payload, &envelope))
	sealed := envelope["cfgms_sealed_queue_entry"]
	ciphertext, err := base64.StdEncoding.DecodeString(sealed["ciphertext"].(string))
	require.NoError(t, err)
	nonce := sealed["nonce"]

	ciphertext[0] ^= 0x01
	cases := map[string]map[string]interface{}{
		"changed ciphertext": {"v": 1, "nonce": nonce, "ciphertext": base64.StdEncoding.EncodeToString(ciphertext)},
		"short nonce":        {"v": 1, "nonce": "AAAA", "ciphertext": sealed["ciphertext"]},
		"unknown version":    {"v": 2, "nonce": nonce, "ciphertext": sealed["ciphertext"]},
	}
	for name, changed := range cases {
		t.Run(name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]interface{}{"cfgms_sealed_queue_entry": changed})
			require.NoError(t, err)
			tampered := *row
			tampered.Payload = payload
			_, err = store.decode(&tampered)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tampered.ExecutionID)
		})
	}
}

// previousBuildParamHash is the previous build's de-duplication value of a
// script execution with no script reference and one "password" parameter:
// sha256(scriptRef|deviceID|sorted parameter JSON), written out here.
func previousBuildParamHash(deviceID, value string) string {
	sum := sha256.Sum256([]byte("|" + deviceID + `|{"password":"` + value + `"}`))
	return hex.EncodeToString(sum[:])
}

// insertPreviousBuildRow writes a queue row with the statement and the plain JSON
// payload of the build before queue entries were encrypted (main 0d3a00d2b),
// written out rather than marshalled by today's code.
func insertPreviousBuildRow(t *testing.T, db *sql.DB, executionID, deviceID, state, value string) {
	t.Helper()
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	hash := previousBuildParamHash(deviceID, value)
	payload := fmt.Sprintf(`{"execution_id":%q,"device_id":%q,"tenant_id":"","script_ref":"","shell":"bash",`+
		`"parameters":{"password":%q},"timeout":0,"queued_at":%q,"expires_at":%q,"state":%q,"param_hash":%q}`,
		executionID, deviceID, value, now.Format(time.RFC3339Nano), expires.Format(time.RFC3339Nano), state, hash)
	_, err := db.Exec(`INSERT INTO cfgms_execution_queue (execution_id, device_id, param_hash, state, queued_at, expires_at,
		dispatched_at, completed_at, payload) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		executionID, deviceID, hash, state, now, expires, nil, nil, payload)
	require.NoError(t, err)
}

func olderRowCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow("SELECT count(*) FROM cfgms_execution_queue").Scan(&n))
	return n
}

func TestSharedQueueStore_CleanupExpiredEncryptsOlderFormatRows(t *testing.T) {
	// Isolated: the cleanup pass covers every row in the database.
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	adapter, ok := node.store.(*sharedQueueStore)
	require.True(t, ok)

	values := map[string]string{}
	for _, state := range []string{"queued", "completed", "failed", "expired", "cancelled"} {
		values["device-"+state] = randomValue(t)
		insertPreviousBuildRow(t, db, "exec-"+state, "device-"+state, state, values["device-"+state])
	}

	assert.ErrorIs(t, node.queue.QueueExecution("device-queued", paramExecution("exec-again", values["device-queued"])),
		scriptmodule.ErrDuplicateExecution, "a run the previous build queued is not queued again")

	_, err = node.store.CleanupExpired()
	require.NoError(t, err)

	assert.Zero(t, olderRowCount(t, db))
	for device, value := range values {
		rows := rawQueueRows(t, dsn, device)
		require.Len(t, rows, 1, device)
		assertNoColumnHolds(t, rows, value,
			scriptmodule.ComputeParamHash("", device, map[string]string{"password": value}, "", nil))
		entry, err := adapter.decode(&business.ExecutionQueueEntry{
			ExecutionID: rows[0]["execution_id"], DeviceID: rows[0]["device_id"],
			State: rows[0]["state"], Payload: []byte(rows[0]["payload"]),
		})
		require.NoError(t, err)
		assert.Equal(t, value, entry.Parameters["password"])
		assert.Equal(t, strings.TrimPrefix(device, "device-"), string(entry.State))
	}

	assert.ErrorIs(t, node.queue.QueueExecution("device-queued", paramExecution("exec-again-2", values["device-queued"])),
		scriptmodule.ErrDuplicateExecution, "a converted run is still de-duplicated")
	claimed, err := node.queue.DequeueForDevice("device-queued")
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, values["device-queued"], claimed[0].Parameters["password"])
}

// A previous-build node still running can queue an entry that is already queued
// in the current format. That one waits; the others are converted.
func TestSharedQueueStore_OlderDuplicateWaitsWithoutBlockingOthers(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	value := randomValue(t)

	require.NoError(t, node.queue.QueueExecution("device-dup", paramExecution("exec-current", value)))
	insertPreviousBuildRow(t, db, "exec-older-dup", "device-dup", "queued", value)
	insertPreviousBuildRow(t, db, "exec-older-other", "device-other", "queued", randomValue(t))

	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	assert.Equal(t, 1, olderRowCount(t, db))

	_, err = node.queue.DequeueForDevice("device-dup")
	require.NoError(t, err)
	require.NoError(t, node.queue.AcknowledgeCompletion("exec-current", "device-dup", scriptmodule.QueueStateCompleted, &scriptmodule.ExecutionResult{}))
	require.NoError(t, node.queue.AcknowledgeCompletion("exec-older-dup", "device-dup", scriptmodule.QueueStateCompleted, &scriptmodule.ExecutionResult{}))
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	assert.Zero(t, olderRowCount(t, db))
}

// A whole page of older rows that cannot be converted yet must not hide the rows
// behind it from the same pass.
func TestSharedQueueStore_CleanupPagesPastMoreThanAPageOfOlderDuplicates(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	const duplicates, others = olderFormatPageSize + 5, 5
	for i := 0; i < duplicates; i++ {
		value := fmt.Sprintf("value-%d", i)
		require.NoError(t, node.queue.QueueExecution("device-dup", paramExecution(fmt.Sprintf("current-%03d", i), value)))
		insertPreviousBuildRow(t, db, fmt.Sprintf("a-dup-%03d", i), "device-dup", "queued", value)
	}
	for i := 0; i < others; i++ {
		insertPreviousBuildRow(t, db, fmt.Sprintf("b-old-%d", i), "device-other", "completed", randomValue(t))
	}

	_, err = node.store.CleanupExpired()
	require.NoError(t, err)

	assert.Equal(t, duplicates, olderRowCount(t, db), "only the duplicates wait")
	assert.Len(t, rawQueueRows(t, dsn, "device-other"), others)
}

// corruptSealedRow flips one ciphertext byte of a stored sealed entry.
func corruptSealedRow(t *testing.T, db *sql.DB, executionID string) {
	t.Helper()
	var payload []byte
	require.NoError(t, db.QueryRow(`SELECT payload FROM cfgms_execution_queue_v2 WHERE execution_id = $1`, executionID).Scan(&payload))
	var envelope sealedPayload
	require.NoError(t, json.Unmarshal(payload, &envelope))
	require.NotNil(t, envelope.Sealed)
	envelope.Sealed.Ciphertext[0] ^= 0x01
	payload, err := json.Marshal(&envelope)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE cfgms_execution_queue_v2 SET payload = $1 WHERE execution_id = $2`, payload, executionID)
	require.NoError(t, err)
}

func openTestDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSharedQueueStore_UnopenableEntryDoesNotHoldBackTheOthers(t *testing.T) {
	dsn := testDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	logger := logging.NewCapturingLogger()
	node.store.(*sharedQueueStore).logger = logger
	device := "steward-badrow-" + randomValue(t)
	bad, good := "exec-bad-"+randomValue(t), "exec-good-"+randomValue(t)
	require.NoError(t, node.queue.QueueExecution(device, paramExecution(bad, randomValue(t))))
	require.NoError(t, node.queue.QueueExecution(device, paramExecution(good, randomValue(t))))
	corruptSealedRow(t, openTestDB(t, dsn), bad)

	claimed, err := node.queue.DequeueForDevice(device)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, good, claimed[0].ExecutionID)
	listed, err := node.store.List(device)
	require.NoError(t, err)
	require.Len(t, listed, 1)

	require.Equal(t, 1, logger.WarnCount(), "the entry is reported once")
	entry, found := logger.FindWarn("Execution queue: skipping an entry that cannot be opened")
	require.True(t, found)
	assert.Equal(t, logging.LogEntry{"execution_id": bad}, entry)
}

func TestSharedQueueStore_EntrySealedUnderAnotherKeyIsReportedAsSuch(t *testing.T) {
	dsn := testDatabaseDSN(t)
	writer := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	// A node whose secret was replaced: a different sealing key.
	reader := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	logger := logging.NewCapturingLogger()
	adapter := reader.store.(*sharedQueueStore)
	adapter.logger = logger
	device, value := "steward-otherkey-"+randomValue(t), randomValue(t)
	execID := "exec-" + randomValue(t)
	require.NoError(t, writer.queue.QueueExecution(device, paramExecution(execID, value)))

	for i := 0; i < 2; i++ {
		entries, err := reader.store.List(device)
		require.NoError(t, err)
		assert.Empty(t, entries)
	}
	require.Equal(t, 1, logger.WarnCount())
	entry, found := logger.FindWarn("Execution queue: skipping an entry sealed under another key")
	require.True(t, found)
	assert.Equal(t, logging.LogEntry{"execution_id": execID}, entry)

	rows := rawQueueRows(t, dsn, device)
	require.Len(t, rows, 1)
	_, err := adapter.decode(&business.ExecutionQueueEntry{ExecutionID: execID, DeviceID: device, Payload: []byte(rows[0]["payload"])})
	require.ErrorIs(t, err, errSealedUnderAnotherKey)
	assert.NotContains(t, err.Error(), value)
}

func TestSharedQueueStore_HungSecretStoreDoesNotBlockTheQueue(t *testing.T) {
	// Isolated: the test locks the secret store's table.
	dsn := newIsolatedDatabaseDSN(t)
	backend := TestSecretBackend{provider: "database", config: map[string]interface{}{"dsn": dsn}, keyFile: newTestKeyFile(t)}
	node := newQueueNode(t, dsn, backend.Store(t))
	node.store.(*sharedQueueStore).sealer.loadTimeout = time.Second
	tx, err := openTestDB(t, dsn).Begin()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.Exec(`LOCK TABLE configs IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- node.queue.QueueExecution("device-hung", paramExecution("exec-hung", "value")) }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "was not stored because it could not be encrypted")
	case <-time.After(20 * time.Second):
		t.Fatal("the key load did not end at its timeout")
	}
}

// A real logger writes everything the queue logs, on success and on every
// failure path, to a file; no parameter value, de-duplication value or key may
// appear in it.
func TestSharedQueueStore_LogsHoldNoParameterValueOrKey(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	logFile, err := os.Create(filepath.Join(t.TempDir(), "queue.log"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = logFile.Close() })
	stdout := os.Stdout
	os.Stdout = logFile
	logger := logging.NewLogger("debug") // keeps the stdout it is built with
	os.Stdout = stdout

	secrets := NewTestSecretBackend(t)
	node := newQueueNode(t, dsn, secrets.Store(t))
	adapter := node.store.(*sharedQueueStore)
	adapter.logger = logger
	db := openTestDB(t, dsn)
	value := randomValue(t)

	// Enqueue, conversion, dequeue.
	insertPreviousBuildRow(t, db, "exec-older", "device-older", "queued", value)
	require.NoError(t, node.queue.QueueExecution("device-new", paramExecution("exec-new", value)))
	require.NoError(t, node.queue.QueueExecution("device-new", paramExecution("exec-bad", randomValue(t))))
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	// An unopenable entry.
	corruptSealedRow(t, db, "exec-bad")
	for _, device := range []string{"device-new", "device-older"} {
		claimed, err := node.queue.DequeueForDevice(device)
		require.NoError(t, err)
		require.Len(t, claimed, 1)
	}
	// Encryption failure, on enqueue and in a conversion pass.
	blind := secrets
	blind.keyFile = newTestKeyFile(t)
	blindNode := newQueueNode(t, dsn, blind.Store(t))
	blindNode.store.(*sharedQueueStore).logger = logger
	insertPreviousBuildRow(t, db, "exec-older-2", "device-older-2", "queued", value)
	insertPreviousBuildRow(t, db, "exec-older-3", "device-older-3", "queued", value)
	failure := blindNode.queue.QueueExecution("device-blind", paramExecution("exec-blind", value))
	require.Error(t, failure)
	logger.Error("enqueue failed", "error", logging.SanitizeLogValue(failure.Error()))
	_, err = blindNode.store.CleanupExpired()
	require.NoError(t, err)

	written, err := os.ReadFile(logFile.Name())
	require.NoError(t, err)
	output := string(written)
	require.Contains(t, output, "exec-bad", "the log is the one the queue wrote to")
	assert.Equal(t, 1, strings.Count(output, "cannot be encrypted now"), "a pass without a key warns once")

	key := storedSealingKey(t, secrets.Store(t))
	forbidden := []string{value, base64.StdEncoding.EncodeToString(key), hex.EncodeToString(key)}
	for _, device := range []string{"device-new", "device-older", "device-older-2", "device-blind"} {
		forbidden = append(forbidden, previousBuildParamHash(device, value))
	}
	for i, secret := range forbidden {
		assert.False(t, strings.Contains(output, secret), "the log holds forbidden value %d", i)
	}
}

// The conversion still runs when expiring fails on the older table.
func TestSharedQueueStore_CleanupConvertsWhenExpiringFails(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db := openTestDB(t, dsn)
	insertPreviousBuildRow(t, db, "exec-older", "device-older", "queued", randomValue(t))
	_, err := db.Exec(`CREATE FUNCTION cfgms_test_refuse_update() RETURNS trigger LANGUAGE plpgsql
		AS $$ BEGIN RAISE EXCEPTION 'older table refuses updates'; END $$`)
	require.NoError(t, err)
	_, err = db.Exec(`CREATE TRIGGER cfgms_test_refuse_update BEFORE UPDATE ON cfgms_execution_queue
		FOR EACH STATEMENT EXECUTE FUNCTION cfgms_test_refuse_update()`)
	require.NoError(t, err)

	_, err = node.store.CleanupExpired()
	require.ErrorContains(t, err, "older table refuses updates")
	assert.Zero(t, olderRowCount(t, db))
}
