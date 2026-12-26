// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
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
	"reflect"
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
	secretStore, logger := secrets.Store(t), logging.NewNoopLogger()
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(),
		0, NewSharedQueueStore(sm.GetExecutionQueueStore(), secretStore, logger), nil, 0)
	t.Cleanup(queue.Stop)
	manager := NewManager(NewSharedRunStore(sm.GetScriptRunStore(), secretStore, logger), queue)
	t.Cleanup(func() { _ = manager.Close() })
	return controllerNode{queue: queue, manager: manager}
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

// rawQueueRows reads every column of the device's rows from the execution queue
// table, as an operator with database access sees them.
func rawQueueRows(t *testing.T, dsn, deviceID string) []map[string]string {
	t.Helper()
	rows, err := openTestDB(t, dsn).Query("SELECT * FROM cfgms_execution_queue WHERE device_id = $1", deviceID)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	require.NoError(t, err)

	out := []map[string]string{}
	for rows.Next() {
		values := make([][]byte, len(columns))
		targets := make([]interface{}, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		require.NoError(t, rows.Scan(targets...))
		row := map[string]string{}
		for i, column := range columns {
			row[column] = string(values[i])
		}
		out = append(out, row)
	}
	require.NoError(t, rows.Err())
	return out
}

func openTestDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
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

// paramHashOf is the de-duplication value of paramExecution on deviceID.
func paramHashOf(deviceID, value string) string {
	return scriptmodule.ComputeParamHash("", deviceID, map[string]string{"password": value}, "", nil)
}

func adapterOf(t *testing.T, node queueNode) *sharedQueueStore {
	t.Helper()
	adapter, ok := node.store.(*sharedQueueStore)
	require.True(t, ok)
	return adapter
}

func queueKeysOf(t *testing.T, secrets secretsif.SecretStore) *queueKeys {
	t.Helper()
	keys, err := (&queueSealer{secrets: secrets, logger: logging.NewNoopLogger()}).keys(context.Background())
	require.NoError(t, err)
	return keys
}

// sealedRowFor builds the row of one execution in the sealed format.
func sealedRowFor(t *testing.T, keys *queueKeys, executionID, deviceID, state, value string) *business.ExecutionQueueEntry {
	t.Helper()
	now := time.Now().UTC()
	entry := &scriptmodule.QueueEntry{
		ExecutionID: executionID, DeviceID: deviceID, Shell: scriptmodule.ShellBash,
		Parameters:  map[string]string{"password": value},
		Environment: map[string]string{"APP_TOKEN": value},
		Metadata:    map[string]interface{}{"note": value},
		QueuedAt:    now, ExpiresAt: now.Add(time.Hour),
		State: scriptmodule.QueueState(state), ParamHash: paramHashOf(deviceID, value),
	}
	plaintext, err := json.Marshal(entry)
	require.NoError(t, err)
	payload, err := keys.seal(executionID, deviceID, plaintext)
	require.NoError(t, err)
	row := &business.ExecutionQueueEntry{
		ExecutionID: executionID, DeviceID: deviceID, ParamHash: keys.dedupValue(entry.ParamHash),
		State: state, QueuedAt: entry.QueuedAt, ExpiresAt: entry.ExpiresAt, Payload: payload,
		AlternateParamHash: entry.ParamHash,
	}
	if state == business.ExecutionQueueStateDispatched {
		at := now.Add(-time.Hour)
		row.DispatchedAt = &at
	}
	return row
}

// insertSealedRow stores a row as a build that writes the sealed format does.
func insertSealedRow(t *testing.T, db *sql.DB, secrets secretsif.SecretStore, executionID, deviceID, state, value string) {
	t.Helper()
	row := sealedRowFor(t, queueKeysOf(t, secrets), executionID, deviceID, state, value)
	_, err := db.Exec(`INSERT INTO cfgms_execution_queue (execution_id, device_id, param_hash, state, queued_at, expires_at,
		dispatched_at, payload) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		row.ExecutionID, row.DeviceID, row.ParamHash, row.State, row.QueuedAt, row.ExpiresAt,
		row.DispatchedAt, string(row.Payload))
	require.NoError(t, err)
}

// insertOlderRow stores a row in the older format: the entry itself as payload
// and the plain hash.
func insertOlderRow(t *testing.T, db *sql.DB, executionID, deviceID, state, value string) {
	t.Helper()
	now := time.Now().UTC()
	entry := &scriptmodule.QueueEntry{
		ExecutionID: executionID, DeviceID: deviceID, Shell: scriptmodule.ShellBash,
		Parameters:  map[string]string{"password": value},
		Environment: map[string]string{"APP_TOKEN": value},
		Metadata:    map[string]interface{}{"note": value},
		QueuedAt:    now, ExpiresAt: now.Add(time.Hour),
		State: scriptmodule.QueueState(state), ParamHash: paramHashOf(deviceID, value),
	}
	var dispatchedAt, completedAt *time.Time
	switch state {
	case business.ExecutionQueueStateDispatched:
		dispatchedAt = &now
	case business.ExecutionQueueStateCompleted, business.ExecutionQueueStateFailed:
		dispatchedAt, completedAt = &now, &now
	}
	payload, err := json.Marshal(entry)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO cfgms_execution_queue (execution_id, device_id, param_hash, state, queued_at, expires_at,
		dispatched_at, completed_at, payload) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		executionID, deviceID, entry.ParamHash, state, entry.QueuedAt, entry.ExpiresAt,
		dispatchedAt, completedAt, string(payload))
	require.NoError(t, err)
}

// assertNoColumnHolds checks every column of every row for each forbidden string.
func assertNoColumnHolds(t *testing.T, rows []map[string]string, forbidden ...string) {
	t.Helper()
	for _, row := range rows {
		for column, stored := range row {
			for i, f := range forbidden {
				assert.False(t, strings.Contains(stored, f), "column %s holds forbidden value %d", column, i)
			}
		}
	}
}

// assertSealedPayload checks that the stored payload carries the envelope field.
func assertSealedPayload(t *testing.T, payload string) {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(payload), &fields))
	assert.Contains(t, fields, business.SealedExecutionQueueField)
}

func olderRowCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM cfgms_execution_queue
		WHERE NOT (payload ? 'cfgms_sealed_queue_entry')`).Scan(&n))
	return n
}

// createNodeRegistry creates the node registry table as the storage provider
// does, so that a node can be registered before any store starts.
func createNodeRegistry(t *testing.T, db *sql.DB) {
	t.Helper()
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS cfgms_node_registry (
		node_id TEXT PRIMARY KEY, address TEXT NOT NULL, version TEXT NOT NULL DEFAULT '',
		started_at TIMESTAMP WITH TIME ZONE, updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
		schema_required INTEGER NOT NULL DEFAULT 0, schema_min_tolerated INTEGER NOT NULL DEFAULT 0)`)
	require.NoError(t, err)
}

func registerOlderNode(t *testing.T, db *sql.DB) {
	t.Helper()
	createNodeRegistry(t, db)
	_, err := db.Exec(`INSERT INTO cfgms_node_registry (node_id, address, version, schema_required)
		VALUES ('node-older', 'addr', 'test', 1)`)
	require.NoError(t, err)
}

// corruptSealedRow flips one ciphertext byte of a stored sealed entry.
func corruptSealedRow(t *testing.T, db *sql.DB, executionID string) {
	t.Helper()
	var payload []byte
	require.NoError(t, db.QueryRow(`SELECT payload FROM cfgms_execution_queue WHERE execution_id = $1`, executionID).Scan(&payload))
	var envelope sealedPayload
	require.NoError(t, json.Unmarshal(payload, &envelope))
	require.NotNil(t, envelope.Sealed)
	envelope.Sealed.Ciphertext[0] ^= 0x01
	payload, err := json.Marshal(&envelope)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE cfgms_execution_queue SET payload = $1 WHERE execution_id = $2`, string(payload), executionID)
	require.NoError(t, err)
}

func TestSharedQueueStore_WithoutTheKeyNothingIsStoredAndNoSealedEntryIsClaimed(t *testing.T) {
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
	writer := newQueueNode(t, dsn, healthy.Store(t))
	require.NoError(t, writer.queue.QueueExecution("steward-seed-"+randomValue(t),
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
			assert.Contains(t, err.Error(), "was not stored")
			assert.Contains(t, err.Error(), execID)
			assert.NotContains(t, err.Error(), value)
			assert.NotContains(t, err.Error(), badValue)
			assert.NotContains(t, err.Error(), "too-short-key")
			if name == "undecryptable stored key" {
				key := storedSealingKey(t, healthy.Store(t))
				assert.NotContains(t, err.Error(), base64.StdEncoding.EncodeToString(key))
			}
			assert.Empty(t, rawQueueRows(t, dsn, device), "nothing may be stored")

			insertSealedRow(t, openTestDB(t, dsn), healthy.Store(t), execID, device, business.ExecutionQueueStateQueued, value)
			_, err = node.store.Dequeue(device)
			require.ErrorIs(t, err, errQueueKeyUnavailable)
			_, err = node.store.List(device)
			require.ErrorIs(t, err, errQueueKeyUnavailable)
			rows := rawQueueRows(t, dsn, device)
			require.Len(t, rows, 1)
			assert.Equal(t, business.ExecutionQueueStateQueued, rows[0]["state"], "the entry is left for a node that can open it")

			unsealed := "steward-unsealed-" + randomValue(t)
			insertOlderRow(t, openTestDB(t, dsn), "exec-"+randomValue(t), unsealed, business.ExecutionQueueStateQueued, value)
			listed, err := node.store.List(unsealed)
			require.NoError(t, err, "an entry that needs no key is read without it")
			require.Len(t, listed, 1)
			claimed, err := node.store.Dequeue(unsealed)
			require.NoError(t, err)
			require.Len(t, claimed, 1)
			assert.Equal(t, value, claimed[0].Parameters["password"])
		})
	}

	kept, err := malformed.Store(t).GetSecret(context.Background(), testSealingKeyRef)
	require.NoError(t, err)
	assert.Equal(t, badValue, kept.Value, "an existing secret is never overwritten")
}

// On a node without the sealing key one sealed entry does not hide the work of the
// other devices from the listing that every dispatch cycle starts from.
func TestSharedQueueStore_WithoutTheKeyTheOtherDevicesAreStillListed(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	healthy := NewTestSecretBackend(t).Store(t)
	db := openTestDB(t, dsn)
	node := newQueueNode(t, dsn, nil)
	logger, logged := captureLogger(t)
	adapterOf(t, node).logger = logger
	insertSealedRow(t, db, healthy, "exec-sealed", "device-sealed", business.ExecutionQueueStateQueued, randomValue(t))
	insertOlderRow(t, db, "exec-other", "device-other", business.ExecutionQueueStateQueued, randomValue(t))

	byDevice := node.queue.ListQueuedExecutions()
	require.Len(t, byDevice, 1)
	require.Len(t, byDevice["device-other"], 1)
	assert.Equal(t, "exec-other", byDevice["device-other"][0].ExecutionID)
	assert.Equal(t, 1, node.queue.GetTotalQueueDepth())
	assert.Equal(t, 1, strings.Count(logged(), "this node cannot load the sealing key"), "logged when it starts, not per listing")
	assert.Contains(t, logged(), "sealed entries that need the key: 1")

	_, err := node.store.List("device-sealed")
	require.ErrorIs(t, err, errQueueKeyUnavailable, "for one device the sealed entry is not reported as absent")
}

func databaseSecretBackend(t *testing.T, dsn string) TestSecretBackend {
	t.Helper()
	return TestSecretBackend{provider: "database", config: map[string]interface{}{"dsn": dsn}, keyFile: newTestKeyFile(t)}
}

func TestSharedQueueStore_NodesStartingTogetherUseOneKey(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	backend := databaseSecretBackend(t, dsn)
	device := "steward-race-" + randomValue(t)
	const count = 6
	nodes := make([]queueNode, count)
	for i := range nodes {
		nodes[i] = newQueueNode(t, dsn, backend.Store(t))
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, count)
	for i := range nodes {
		wg.Add(1)
		execution := paramExecution("exec-"+randomValue(t), randomValue(t))
		go func() {
			defer wg.Done()
			<-start
			errs[i] = nodes[i].queue.QueueExecution(device, execution)
		}()
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}

	keys := make([]*queueKeys, count)
	for i := range nodes {
		loaded, err := adapterOf(t, nodes[i]).sealer.keys(context.Background())
		require.NoError(t, err)
		keys[i] = loaded
		assert.Equal(t, keys[0].id, loaded.id, "node %d uses another key", i)
	}
	for i := range nodes {
		value := randomValue(t)
		row := sealedRowFor(t, keys[i], "exec-sealed", "device-sealed", business.ExecutionQueueStateQueued, value)
		entry, err := adapterOf(t, nodes[(i+1)%count]).decode(row)
		require.NoError(t, err)
		assert.Equal(t, value, entry.Parameters["password"])
	}
}

// The database-backed secret store is the one a cluster runs, with a
// compare-and-swap that is atomic across nodes.
func TestSharedQueueStore_DatabaseBackedSecretStoreHoldsTheKey(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	backend := databaseSecretBackend(t, dsn)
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
	secrets := NewTestSecretBackend(t).Store(t)
	store, ok := NewSharedQueueStore(nil, secrets, logging.NewNoopLogger()).(*sharedQueueStore)
	require.True(t, ok)
	return store, sealedRowFor(t, queueKeysOf(t, secrets), "exec-a", "device-a", business.ExecutionQueueStateQueued, value)
}

func TestSharedQueueStore_SealedPayloadOpensOnlyOnItsOwnRow(t *testing.T) {
	value := randomValue(t)
	store, row := sealedTestRow(t, value)
	assert.NotContains(t, string(row.Payload), value)

	entry, err := store.decode(row)
	require.NoError(t, err)
	assert.Equal(t, value, entry.Parameters["password"])
	assert.Equal(t, paramHashOf("device-a", value), entry.ParamHash)

	for name, change := range map[string]func(*business.ExecutionQueueEntry){
		"another execution": func(r *business.ExecutionQueueEntry) { r.ExecutionID = "exec-b" },
		"another device":    func(r *business.ExecutionQueueEntry) { r.DeviceID = "device-b" },
	} {
		t.Run(name, func(t *testing.T) {
			moved := *row
			change(&moved)
			_, err := store.decode(&moved)
			require.ErrorContains(t, err, "failed authentication")
			assert.Contains(t, err.Error(), moved.ExecutionID)
			assert.NotContains(t, err.Error(), value)
		})
	}
}

func TestSharedQueueStore_TamperedPayloadDoesNotOpen(t *testing.T) {
	store, row := sealedTestRow(t, randomValue(t))
	cases := map[string]struct {
		change func(*sealedEntry)
		reason string
	}{
		"changed ciphertext": {func(e *sealedEntry) { e.Ciphertext[0] ^= 0x01 }, "failed authentication"},
		"short nonce":        {func(e *sealedEntry) { e.Nonce = e.Nonce[:3] }, "unsupported sealed entry"},
		"unknown version":    {func(e *sealedEntry) { e.Version = 2 }, "unsupported sealed entry"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var envelope sealedPayload
			require.NoError(t, json.Unmarshal(row.Payload, &envelope))
			tc.change(envelope.Sealed)
			payload, err := json.Marshal(&envelope)
			require.NoError(t, err)
			tampered := *row
			tampered.Payload = payload
			_, err = store.decode(&tampered)
			require.ErrorContains(t, err, tc.reason)
			assert.Contains(t, err.Error(), tampered.ExecutionID)
		})
	}
}

func TestSharedQueueStore_UnopenableEntryDoesNotHoldBackTheOthers(t *testing.T) {
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t).Store(t)
	node := newQueueNode(t, dsn, secrets)
	logger := logging.NewCapturingLogger()
	adapterOf(t, node).logger = logger
	db := openTestDB(t, dsn)
	device := "steward-badrow-" + randomValue(t)
	bad, sealed, written := "exec-bad-"+randomValue(t), "exec-sealed-"+randomValue(t), "exec-written-"+randomValue(t)
	insertSealedRow(t, db, secrets, bad, device, business.ExecutionQueueStateQueued, randomValue(t))
	insertSealedRow(t, db, secrets, sealed, device, business.ExecutionQueueStateQueued, randomValue(t))
	require.NoError(t, node.queue.QueueExecution(device, paramExecution(written, randomValue(t))))
	corruptSealedRow(t, db, bad)

	claimed, err := node.queue.DequeueForDevice(device)
	require.NoError(t, err)
	require.Len(t, claimed, 2)
	assert.ElementsMatch(t, []string{sealed, written}, []string{claimed[0].ExecutionID, claimed[1].ExecutionID})
	listed, err := node.store.List(device)
	require.NoError(t, err)
	require.Len(t, listed, 2)

	require.Equal(t, 1, logger.WarnCount(), "the entry is reported once")
	entry, found := logger.FindWarn("Execution queue: skipping an entry that cannot be opened")
	require.True(t, found)
	assert.Equal(t, logging.LogEntry{"execution_id": bad, "error": "execution queue: decode entry " + bad + ": sealed entry failed authentication"}, entry)
}

func TestSharedQueueStore_EntrySealedUnderAnotherKeyIsReportedAsSuch(t *testing.T) {
	dsn := testDatabaseDSN(t)
	// A node whose secret was replaced: a different sealing key.
	replaced := NewTestSecretBackend(t).Store(t)
	queueKeysOf(t, replaced)
	reader := newQueueNode(t, dsn, replaced)
	logger := logging.NewCapturingLogger()
	adapter := adapterOf(t, reader)
	adapter.logger = logger
	device, value := "steward-otherkey-"+randomValue(t), randomValue(t)
	execID := "exec-" + randomValue(t)
	insertSealedRow(t, openTestDB(t, dsn), NewTestSecretBackend(t).Store(t), execID, device,
		business.ExecutionQueueStateQueued, value)

	for i := 0; i < 2; i++ {
		entries, err := reader.store.List(device)
		require.NoError(t, err)
		assert.Empty(t, entries)
	}
	require.Equal(t, 1, logger.WarnCount())
	entry, found := logger.FindWarn("Execution queue: skipping an entry that cannot be opened")
	require.True(t, found)
	assert.Equal(t, logging.LogEntry{"execution_id": execID, "error": "execution queue: decode entry " + execID + ": sealed under another key"}, entry)

	rows := rawQueueRows(t, dsn, device)
	require.Len(t, rows, 1)
	_, err := adapter.decode(&business.ExecutionQueueEntry{ExecutionID: execID, DeviceID: device, Payload: []byte(rows[0]["payload"])})
	require.ErrorIs(t, err, errSealedUnderAnotherKey)
	assert.NotContains(t, err.Error(), value)
}

func TestSharedQueueStore_HungSecretStoreDoesNotBlockTheQueue(t *testing.T) {
	// Isolated: the test locks the secret store's table.
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, databaseSecretBackend(t, dsn).Store(t))
	adapterOf(t, node).sealer.loadTimeout = time.Second
	tx, err := openTestDB(t, dsn).Begin()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.Exec(`LOCK TABLE configs IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)

	const callers = 40
	start := time.Now()
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range errs {
		execution := paramExecution(fmt.Sprintf("exec-hung-%d", i), "value")
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = node.queue.QueueExecution("device-hung", execution)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.ErrorContains(t, err, "was not stored")
	}
	assert.Less(t, time.Since(start), 20*time.Second, "the callers share one failed load instead of waiting in turn")
}

func TestSharedQueueStore_QueuedEntryIsStoredSealed(t *testing.T) {
	field, ok := reflect.TypeOf(sealedPayload{}).FieldByName("Sealed")
	require.True(t, ok)
	assert.Equal(t, field.Tag.Get("json"), business.SealedExecutionQueueField)

	dsn := newIsolatedDatabaseDSN(t)
	secrets := NewTestSecretBackend(t)
	nodeA := newQueueNode(t, dsn, secrets.Store(t))
	nodeB := newQueueNode(t, dsn, secrets.Store(t))
	device, value := "steward-sealed", randomValue(t)

	require.NoError(t, nodeA.queue.QueueExecution(device, paramExecution("exec-sealed", value)))

	rows := rawQueueRows(t, dsn, device)
	require.Len(t, rows, 1)
	assertNoColumnHolds(t, rows, value, paramHashOf(device, value))
	assertSealedPayload(t, rows[0]["payload"])

	claimed, err := nodeB.queue.DequeueForDevice(device)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, "exec-sealed", claimed[0].ExecutionID)
	assert.Equal(t, scriptmodule.ShellBash, claimed[0].Shell)
	assert.Equal(t, map[string]string{"password": value}, claimed[0].Parameters)
	assert.Equal(t, map[string]string{"APP_TOKEN": value}, claimed[0].Environment)
	assert.Equal(t, value, claimed[0].Metadata["note"])
}

// Older-format entries of every state are sealed in place by CleanupExpired.
func TestSharedQueueStore_CleanupSealsOlderEntriesOfEveryState(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db := openTestDB(t, dsn)
	states := []string{
		business.ExecutionQueueStateQueued, business.ExecutionQueueStateDispatched,
		business.ExecutionQueueStateCompleted, business.ExecutionQueueStateFailed,
		business.ExecutionQueueStateExpired, business.ExecutionQueueStateCancelled,
	}
	values := map[string]string{}
	for _, state := range states {
		values[state] = randomValue(t)
		insertOlderRow(t, db, "exec-"+state, "device-"+state, state, values[state])
	}
	refuse := func() {
		t.Helper()
		err := node.queue.QueueExecution("device-queued",
			paramExecution("exec-again-"+randomValue(t), values[business.ExecutionQueueStateQueued]))
		assert.ErrorIs(t, err, scriptmodule.ErrDuplicateExecution)
	}
	refuse()

	_, err := node.store.CleanupExpired()
	require.NoError(t, err)

	assert.Zero(t, olderRowCount(t, db))
	for _, state := range states {
		rows := rawQueueRows(t, dsn, "device-"+state)
		require.Len(t, rows, 1, state)
		assertNoColumnHolds(t, rows, values[state], paramHashOf("device-"+state, values[state]))
		assertSealedPayload(t, rows[0]["payload"])
		assert.Equal(t, state, rows[0]["state"])
		entry, err := node.store.Get("exec-" + state)
		require.NoError(t, err)
		assert.Equal(t, values[state], entry.Parameters["password"])
		assert.Equal(t, values[state], entry.Environment["APP_TOKEN"])
		assert.Equal(t, values[state], entry.Metadata["note"])
	}
	refuse()

	for _, state := range []string{business.ExecutionQueueStateQueued, business.ExecutionQueueStateDispatched} {
		claimed, err := node.queue.DequeueForDevice("device-" + state)
		require.NoError(t, err)
		require.Len(t, claimed, 1, state)
		assert.Equal(t, values[state], claimed[0].Parameters["password"])
		require.NoError(t, node.queue.AcknowledgeCompletion("exec-"+state, "device-"+state,
			scriptmodule.QueueStateCompleted, &scriptmodule.ExecutionResult{}))
	}
}

func TestSharedQueueStore_OnePassSealsMoreThanOnePage(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db := openTestDB(t, dsn)
	const count = 2*olderFormatPageSize + 5
	for i := 0; i < count; i++ {
		insertOlderRow(t, db, fmt.Sprintf("exec-%04d", i), "device-pages", business.ExecutionQueueStateQueued, randomValue(t))
	}

	_, err := node.store.CleanupExpired()
	require.NoError(t, err)

	assert.Zero(t, olderRowCount(t, db))
}

func TestSharedQueueStore_QueuedDuplicateDoesNotHoldBackTheOthers(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	secrets := NewTestSecretBackend(t).Store(t)
	node := newQueueNode(t, dsn, secrets)
	logger := logging.NewCapturingLogger()
	adapterOf(t, node).logger = logger
	db := openTestDB(t, dsn)
	// The duplicates sort before the other entries and fill more than one page.
	const duplicates, others = olderFormatPageSize + 20, 5
	for i := 0; i < duplicates; i++ {
		device, value := fmt.Sprintf("device-dup-%04d", i), randomValue(t)
		insertSealedRow(t, db, secrets, fmt.Sprintf("exec-z-sealed-%04d", i), device, business.ExecutionQueueStateQueued, value)
		insertOlderRow(t, db, fmt.Sprintf("exec-a-older-%04d", i), device, business.ExecutionQueueStateQueued, value)
	}
	for i := 0; i < others; i++ {
		insertOlderRow(t, db, fmt.Sprintf("exec-b-other-%d", i), "device-other", business.ExecutionQueueStateQueued, randomValue(t))
	}

	_, err := node.store.CleanupExpired()
	require.NoError(t, err)

	assert.Equal(t, duplicates, olderRowCount(t, db), "only the duplicates stay in the older format")
	var queued int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM cfgms_execution_queue WHERE state = 'queued'`).Scan(&queued))
	assert.Equal(t, 2*duplicates+others, queued)
	assert.Zero(t, logger.WarnCount(), "a duplicate that waits is not a failure")

	for i := 0; i < duplicates; i++ {
		require.NoError(t, node.store.Cancel(fmt.Sprintf("device-dup-%04d", i), fmt.Sprintf("exec-a-older-%04d", i)))
	}
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)

	assert.Zero(t, olderRowCount(t, db))
}

func TestSharedQueueStore_ConversionRestsAfterACleanPass(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db := openTestDB(t, dsn)
	_, err := node.store.CleanupExpired()
	require.NoError(t, err)

	insertOlderRow(t, db, "exec-later", "device-later", business.ExecutionQueueStateQueued, randomValue(t))
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	assert.Equal(t, 1, olderRowCount(t, db), "no new search during the rest")

	adapterOf(t, node).olderFormatRest = time.Time{}
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	assert.Zero(t, olderRowCount(t, db))
}

func TestSharedQueueStore_ConversionRunsWhenExpiringFails(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	db := openTestDB(t, dsn)
	insertOlderRow(t, db, "exec-older", "device-older", business.ExecutionQueueStateQueued, randomValue(t))
	for _, statement := range []string{
		`CREATE FUNCTION refuse_state_change() RETURNS trigger LANGUAGE plpgsql AS
			$$ BEGIN RAISE EXCEPTION 'state changes are refused'; END $$`,
		`CREATE TRIGGER refuse_state_change BEFORE UPDATE OF state ON cfgms_execution_queue
			FOR EACH STATEMENT EXECUTE FUNCTION refuse_state_change()`,
	} {
		_, err := db.Exec(statement)
		require.NoError(t, err)
	}

	_, err := node.store.CleanupExpired()

	require.ErrorContains(t, err, "state changes are refused")
	assert.Zero(t, olderRowCount(t, db))
}

// The sealed format is read by controllers that are already deployed: these values
// were written once and must stay readable. A change that breaks this test needs a
// new envelope version.
func TestSealedFormat_StoredFormIsFixed(t *testing.T) {
	secrets := goldenSecretStore(t)
	store, ok := NewSharedQueueStore(nil, secrets, nil).(*sharedQueueStore)
	require.True(t, ok)

	entry, err := store.decode(&business.ExecutionQueueEntry{
		ExecutionID: "exec-golden", DeviceID: "device-golden", State: "queued",
		ExpiresAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Payload: []byte(goldenSealedPayload),
	})
	require.NoError(t, err)
	assert.Equal(t, "golden-value", entry.Parameters["password"])
	assert.Equal(t, "plain-hash", entry.ParamHash)
	assert.Equal(t, goldenDedupValue, queueKeysOf(t, secrets).dedupValue("plain-hash"))
}

const (
	goldenSealedPayload = `{"cfgms_sealed_queue_entry":{"v":1,"kid":"3287bd6148cd1ef0","nonce":"aOIAKyEM9oOTe+LM","ciphertext":"dOcelSb87s5tDH0FKaqtjClH1S9asxKFeeaqJU9n+m4gf+fOfh6dD9f8xaO3z7Uw/DmWJtRV2NwvxnzBgUfPHtyc1fVFEz0vOMUVzgjaEemN+RUQIHuKCP2H2fAYI86NhoO0+/Cv+fhS4WkXWPgO9P8xWVJ75EVmU34Ii6R8EU2/iCrx+OrcS9BPuK//+vSO76jf+KvGiQVhsmuLixZk0BNaVtZImvgGRwtoA6ySAvotbG7kSi6wnNhg3mnKnBc6/QpehWiICzkF+Eyi7ycAuN/DEqHuB1LVzV1hbpsXiCd/3+zaNTWpNnqS8IhpX60w6NEodHMTNTF2Ui8nvXzG2T/AKTmLgvRUS/j7HLCknviTvxaUc95TQsXqyg=="},"timeout":"sealed"}`
	goldenDedupValue    = "0346141ff543ca596c4cb3f57615a67c21c9950a30222043b846be4a46298009"
)

func TestSharedQueueStore_SealedEntryWithAChangedExpiryDoesNotOpen(t *testing.T) {
	store, row := sealedTestRow(t, randomValue(t))
	row.ExpiresAt = row.ExpiresAt.Add(time.Hour)
	_, err := store.decode(row)
	require.ErrorContains(t, err, "expiry does not match")
}

func TestSharedQueueStore_ReplacedKeyIsReadAgain(t *testing.T) {
	backend := NewTestSecretBackend(t)
	secrets := backend.Store(t)
	store, ok := NewSharedQueueStore(nil, secrets, nil).(*sharedQueueStore)
	require.True(t, ok)
	first, err := store.sealer.keys(context.Background())
	require.NoError(t, err)
	require.NoError(t, secrets.DeleteSecret(context.Background(), testSealingKeyRef))
	second := queueKeysOf(t, backend.Store(t))
	require.NotEqual(t, first.id, second.id)
	value := randomValue(t)
	row := sealedRowFor(t, second, "exec-a", "device-a", business.ExecutionQueueStateQueued, value)

	_, err = store.decode(row)
	require.ErrorIs(t, err, errSealedUnderAnotherKey, "the store is not read for every such entry")

	store.sealer.loadedAt = time.Now().Add(-queueKeyRecheckAfter)
	entry, err := store.decode(row)
	require.NoError(t, err)
	assert.Equal(t, value, entry.Parameters["password"])
}

// captureLogger returns a debug logger and a function that returns what it wrote.
func captureLogger(t *testing.T) (logging.Logger, func() string) {
	t.Helper()
	logFile, err := os.Create(filepath.Join(t.TempDir(), "queue.log"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = logFile.Close() })
	stdout := os.Stdout
	os.Stdout = logFile
	logger := logging.NewLogger("debug") // keeps the stdout it is built with
	os.Stdout = stdout
	return logger, func() string {
		output, err := os.ReadFile(logFile.Name())
		require.NoError(t, err)
		return string(output)
	}
}

// A real logger writes everything the queue logs, on success and on every
// failure path, to a file; no parameter value, de-duplication value or key may
// appear in it.
func TestSharedQueueStore_LogsHoldNoParameterValueOrKey(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	logger, logged := captureLogger(t)
	secrets := NewTestSecretBackend(t)
	store := secrets.Store(t)
	node := newQueueNode(t, dsn, store)
	adapterOf(t, node).logger = logger
	db := openTestDB(t, dsn)
	value := randomValue(t)

	require.NoError(t, node.queue.QueueExecution("device-written", paramExecution("exec-written", value)))
	insertSealedRow(t, db, store, "exec-sealed", "device-sealed", business.ExecutionQueueStateQueued, value)
	insertSealedRow(t, db, store, "exec-bad", "device-bad", business.ExecutionQueueStateQueued, value)
	corruptSealedRow(t, db, "exec-bad")
	for _, device := range []string{"device-written", "device-sealed", "device-bad"} {
		_, err := node.queue.DequeueForDevice(device)
		require.NoError(t, err)
	}
	blind := secrets
	blind.keyFile = newTestKeyFile(t)
	blindNode := newQueueNode(t, dsn, blind.Store(t))
	adapterOf(t, blindNode).logger = logger
	failure := blindNode.queue.QueueExecution("device-blind", paramExecution("exec-blind", value))
	require.Error(t, failure)
	logger.Error("enqueue failed", "error", logging.SanitizeLogValue(failure.Error()))
	_, failure = blindNode.store.Dequeue("device-sealed")
	require.Error(t, failure)
	logger.Error("dequeue failed", "error", logging.SanitizeLogValue(failure.Error()))

	// A blocked pass, a failing one and one that converts.
	insertOlderRow(t, db, "exec-older", "device-older", business.ExecutionQueueStateQueued, value)
	registerOlderNode(t, db)
	_, err := db.Exec(`UPDATE cfgms_schema_version SET min_node_version = 0, contract_applied = 0,
		recent_gate_required = NULL, recent_gate_at = NULL WHERE id = 1`)
	require.NoError(t, err)
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	require.Equal(t, 1, olderRowCount(t, db))
	_, err = db.Exec(`DELETE FROM cfgms_node_registry`)
	require.NoError(t, err)
	for _, statement := range []string{
		`CREATE FUNCTION refuse_replace() RETURNS trigger LANGUAGE plpgsql AS
			$$ BEGIN RAISE EXCEPTION 'replace is refused'; END $$`,
		`CREATE TRIGGER refuse_replace BEFORE UPDATE OF payload ON cfgms_execution_queue
			FOR EACH ROW EXECUTE FUNCTION refuse_replace()`,
	} {
		_, err = db.Exec(statement)
		require.NoError(t, err)
	}
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	require.Equal(t, 1, olderRowCount(t, db))
	_, err = db.Exec(`DROP TRIGGER refuse_replace ON cfgms_execution_queue`)
	require.NoError(t, err)
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	require.Zero(t, olderRowCount(t, db))

	output := logged()
	require.Contains(t, output, "exec-bad", "the log is the one the queue wrote to")
	assert.Contains(t, output, "cannot read encrypted entries is still running")
	assert.Contains(t, output, "older-format entries are left")
	assert.Contains(t, output, "encrypted older-format entries")

	key := storedSealingKey(t, secrets.Store(t))
	keys := queueKeysOf(t, store)
	forbidden := []string{value, base64.StdEncoding.EncodeToString(key), hex.EncodeToString(key)}
	for _, device := range []string{"device-written", "device-sealed", "device-bad", "device-blind", "device-older"} {
		forbidden = append(forbidden, paramHashOf(device, value), keys.dedupValue(paramHashOf(device, value)))
	}
	for i, secret := range forbidden {
		assert.False(t, strings.Contains(output, secret), "the log holds forbidden value %d", i)
	}
}

// Reading and claiming create no key: a lost one is not replaced by a read.
func TestSharedQueueStore_OnlyQueueingCreatesTheKey(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	backend := NewTestSecretBackend(t)
	node := newQueueNode(t, dsn, backend.Store(t))
	insertSealedRow(t, openTestDB(t, dsn), NewTestSecretBackend(t).Store(t), "exec-lost", "device-lost",
		business.ExecutionQueueStateQueued, randomValue(t))

	_, err := node.store.Dequeue("device-lost")
	require.ErrorIs(t, err, errQueueKeyUnavailable)
	claimed, err := node.store.Dequeue("device-empty")
	require.NoError(t, err)
	assert.Empty(t, claimed)
	_, err = node.store.CleanupExpired()
	require.NoError(t, err, "a cycle without an older entry needs no key")
	_, err = backend.Store(t).GetSecret(context.Background(), testSealingKeyRef)
	require.ErrorIs(t, err, secretsif.ErrSecretNotFound)

	require.NoError(t, node.queue.QueueExecution("device-new", paramExecution("exec-new", randomValue(t))))
	_, err = backend.Store(t).GetSecret(context.Background(), testSealingKeyRef)
	require.NoError(t, err)
}
