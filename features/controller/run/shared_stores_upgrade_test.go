// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Rolling upgrade of a cluster: one database holds entries written by the
// previous build, by this build and in the sealed format.
package run

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// previousQueueEntry is the previous build's scriptmodule.QueueEntry: its field
// names and shapes at main 0d3a00d2b.
type previousQueueEntry struct {
	ExecutionID      string                 `json:"execution_id"`
	DeviceID         string                 `json:"device_id"`
	TenantID         string                 `json:"tenant_id"`
	ScriptRef        string                 `json:"script_ref"`
	Shell            string                 `json:"shell"`
	Parameters       map[string]string      `json:"parameters,omitempty"`
	Environment      map[string]string      `json:"environment,omitempty"`
	Timeout          time.Duration          `json:"timeout"`
	QueuedAt         time.Time              `json:"queued_at"`
	ExpiresAt        time.Time              `json:"expires_at"`
	DispatchedAt     *time.Time             `json:"dispatched_at,omitempty"`
	CompletedAt      *time.Time             `json:"completed_at,omitempty"`
	State            string                 `json:"state"`
	ParamHash        string                 `json:"param_hash"`
	ExecutionContext string                 `json:"execution_context,omitempty"`
	Metadata         map[string]interface{} `json:"metadata,omitempty"`
	Kind             string                 `json:"kind,omitempty"`
	Action           json.RawMessage        `json:"action,omitempty"`
}

// previousBuildNode is the previous build's queue store: the SQL of
// pkg/storage/providers/database/execution_queue_store.go and the adapter's
// encode and decode of shared_stores.go at main 0d3a00d2b, kept as written. It
// is what a node that has not been upgraded runs, so it must not follow later
// changes to the store.
type previousBuildNode struct {
	db *sql.DB
}

const previousBuildColumns = `execution_id, device_id, param_hash, state, queued_at, expires_at,
	dispatched_at, completed_at, payload`

func previousBuildNullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

// insert is the previous build's Enqueue statement over an already marshalled
// payload.
func (p previousBuildNode) insert(e *previousQueueEntry, payload string) error {
	_, err := p.db.ExecContext(context.Background(), `INSERT INTO cfgms_execution_queue (`+previousBuildColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		e.ExecutionID, e.DeviceID, e.ParamHash, e.State, e.QueuedAt.UTC(), e.ExpiresAt.UTC(),
		previousBuildNullTime(e.DispatchedAt), previousBuildNullTime(e.CompletedAt), payload)
	return err
}

// previousBuildCollect is the previous store's scan: it does not read the payload.
func previousBuildCollect(rows *sql.Rows) ([]*business.ExecutionQueueEntry, error) {
	defer func() { _ = rows.Close() }()
	var entries []*business.ExecutionQueueEntry
	for rows.Next() {
		b := &business.ExecutionQueueEntry{}
		var dispatchedAt, completedAt sql.NullTime
		if err := rows.Scan(&b.ExecutionID, &b.DeviceID, &b.ParamHash, &b.State, &b.QueuedAt, &b.ExpiresAt,
			&dispatchedAt, &completedAt, &b.Payload); err != nil {
			return nil, err
		}
		if dispatchedAt.Valid {
			b.DispatchedAt = &dispatchedAt.Time
		}
		if completedAt.Valid {
			b.CompletedAt = &completedAt.Time
		}
		entries = append(entries, b)
	}
	return entries, rows.Err()
}

// previousBuildDecode is the previous adapter's decode, which runs after the
// store returned: one entry it cannot decode fails the call.
func previousBuildDecode(stored []*business.ExecutionQueueEntry) ([]*previousQueueEntry, error) {
	entries := make([]*previousQueueEntry, 0, len(stored))
	for _, b := range stored {
		e := &previousQueueEntry{}
		if err := json.Unmarshal(b.Payload, e); err != nil {
			return nil, fmt.Errorf("execution queue: decode entry %s: %w", b.ExecutionID, err)
		}
		e.ExecutionID = b.ExecutionID
		e.DeviceID = b.DeviceID
		e.State = b.State
		e.DispatchedAt, e.CompletedAt = b.DispatchedAt, b.CompletedAt
		entries = append(entries, e)
	}
	return entries, nil
}

func (p previousBuildNode) dequeue(deviceID string) ([]*previousQueueEntry, error) {
	ctx := context.Background()
	now := time.Now().UTC()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `UPDATE cfgms_execution_queue SET state = 'expired'
		WHERE device_id = $1 AND state = 'queued' AND expires_at < $2`, deviceID, now); err != nil {
		return nil, err
	}

	rows, err := tx.QueryContext(ctx, `SELECT `+previousBuildColumns+` FROM cfgms_execution_queue
		WHERE device_id = $1 AND state IN ('queued', 'dispatched')
		ORDER BY queued_at
		FOR UPDATE SKIP LOCKED`, deviceID)
	if err != nil {
		return nil, err
	}
	entries, err := previousBuildCollect(rows)
	if err != nil {
		return nil, err
	}

	var claim []string
	for _, e := range entries {
		if e.State == business.ExecutionQueueStateQueued {
			claim = append(claim, e.ExecutionID)
			e.State = business.ExecutionQueueStateDispatched
			claimedAt := now
			e.DispatchedAt = &claimedAt
		}
	}
	if len(claim) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE cfgms_execution_queue
			SET state = 'dispatched', dispatched_at = $1
			WHERE execution_id = ANY($2)`, now, pq.Array(claim)); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return previousBuildDecode(entries)
}

func (p previousBuildNode) list(deviceID string) ([]*previousQueueEntry, error) {
	var (
		rows *sql.Rows
		err  error
	)
	ctx := context.Background()
	if deviceID != "" {
		rows, err = p.db.QueryContext(ctx, `SELECT `+previousBuildColumns+` FROM cfgms_execution_queue
			WHERE device_id = $1 AND state IN ('queued', 'dispatched') ORDER BY queued_at`, deviceID)
	} else {
		rows, err = p.db.QueryContext(ctx, `SELECT `+previousBuildColumns+` FROM cfgms_execution_queue
			WHERE state IN ('queued', 'dispatched') ORDER BY queued_at`)
	}
	if err != nil {
		return nil, err
	}
	entries, err := previousBuildCollect(rows)
	if err != nil {
		return nil, err
	}
	return previousBuildDecode(entries)
}

func previousBuildRequireOneRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return business.ErrExecutionQueueEntryNotFound
	}
	return nil
}

func (p previousBuildNode) acknowledge(executionID, deviceID, state string) error {
	res, err := p.db.ExecContext(context.Background(), `UPDATE cfgms_execution_queue SET state = $1, completed_at = $2
		WHERE execution_id = $3 AND device_id = $4 AND state = 'dispatched'`,
		state, time.Now().UTC(), executionID, deviceID)
	if err != nil {
		return err
	}
	return previousBuildRequireOneRow(res)
}

const (
	upgradeDevice  = "steward-upgrade"
	upgradeCommand = "Get-Service | Where-Object Status -eq 'Stopped'"
	upgradeValue   = "pw-previous-7f3a9c2e"
	// upgradeParamHash is the de-duplication value the previous build stored for
	// this command, shell, parameter and device.
	upgradeParamHash = "c26794fb0c79dabdf768474fbd8ed040d1fa07051e21a536bfc8cd09a0a5af80"
)

// enqueueAsPreviousBuild stores the inline command entry exactly as a node of the
// previous build marshalled it.
func (c upgradeCluster) enqueueAsPreviousBuild(t *testing.T, executionID string) {
	t.Helper()
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	payload := `{"execution_id":"` + executionID + `","device_id":"steward-upgrade","tenant_id":"","script_ref":"",` +
		`"shell":"powershell","parameters":{"password":"pw-previous-7f3a9c2e"},"timeout":0,` +
		`"queued_at":"` + now.Format(time.RFC3339Nano) + `","expires_at":"` + expires.Format(time.RFC3339Nano) + `",` +
		`"state":"queued","param_hash":"c26794fb0c79dabdf768474fbd8ed040d1fa07051e21a536bfc8cd09a0a5af80",` +
		`"metadata":{"inline_script_content":"Get-Service | Where-Object Status -eq 'Stopped'",` +
		`"job_id":"job-` + executionID + `","tenant_id":"tenant-x","workflow_run_id":"run-` + executionID + `"}}`
	require.NoError(t, c.previous.insert(&previousQueueEntry{
		ExecutionID: executionID, DeviceID: upgradeDevice, ParamHash: upgradeParamHash,
		State: business.ExecutionQueueStateQueued, QueuedAt: now, ExpiresAt: expires,
	}, payload))
}

// upgradeCluster is an upgraded node and a previous-build node over one database
// of their own.
type upgradeCluster struct {
	db       *sql.DB
	secrets  secretsif.SecretStore
	newNode  queueNode
	previous previousBuildNode
}

func newUpgradeCluster(t *testing.T) upgradeCluster {
	t.Helper()
	dsn := newIsolatedDatabaseDSN(t)
	secrets := NewTestSecretBackend(t).Store(t)
	node := newQueueNode(t, dsn, secrets)
	db := openTestDB(t, dsn)
	return upgradeCluster{db: db, secrets: secrets, newNode: node, previous: previousBuildNode{db: db}}
}

func inlineCommandExecution(executionID, value string) *scriptmodule.QueuedExecution {
	return &scriptmodule.QueuedExecution{
		ExecutionID: executionID,
		Shell:       scriptmodule.ShellPowerShell,
		Parameters:  map[string]string{"password": value},
		Metadata: map[string]interface{}{
			"inline_script_content": upgradeCommand,
			"tenant_id":             "tenant-x",
			"workflow_run_id":       "run-" + executionID,
			"job_id":                "job-" + executionID,
		},
	}
}

func assertInlineCommandIntact(t *testing.T, got *scriptmodule.QueuedExecution, executionID, value string) {
	t.Helper()
	assert.Equal(t, executionID, got.ExecutionID)
	assert.Equal(t, value, got.Parameters["password"])
	assert.Equal(t, upgradeCommand, got.Metadata["inline_script_content"])
	assert.Equal(t, "tenant-x", got.Metadata["tenant_id"])
	assert.Equal(t, "run-"+executionID, got.Metadata["workflow_run_id"])
	assert.Equal(t, "job-"+executionID, got.Metadata["job_id"])
}

// assertNothingLeftToSend checks that neither node still holds work to send.
func (c upgradeCluster) assertNothingLeftToSend(t *testing.T) {
	t.Helper()
	byNew, err := c.newNode.queue.DequeueForDevice(upgradeDevice)
	require.NoError(t, err)
	assert.Empty(t, byNew)
	byPrevious, err := c.previous.dequeue(upgradeDevice)
	require.NoError(t, err)
	assert.Empty(t, byPrevious)
}

func TestUpgrade_EntryInPreviousVersionFormatIsReadAndSent(t *testing.T) {
	c := newUpgradeCluster(t)
	c.enqueueAsPreviousBuild(t, "exec-old")
	assert.ErrorIs(t, c.newNode.queue.QueueExecution(upgradeDevice, inlineCommandExecution("exec-again", upgradeValue)),
		scriptmodule.ErrDuplicateExecution)

	claimed, err := c.newNode.queue.DequeueForDevice(upgradeDevice)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assertInlineCommandIntact(t, claimed[0], "exec-old", upgradeValue)

	prepared, err := c.newNode.queue.PrepareExecutionForDevice(context.Background(), upgradeDevice, "tenant-x", claimed[0])
	require.NoError(t, err)
	assert.Equal(t, upgradeCommand, prepared.ScriptContent)

	require.NoError(t, c.newNode.queue.AcknowledgeCompletion("exec-old", upgradeDevice,
		scriptmodule.QueueStateCompleted, &scriptmodule.ExecutionResult{}))
	c.assertNothingLeftToSend(t)
}

func (c upgradeCluster) rowState(t *testing.T, executionID string) string {
	t.Helper()
	var state string
	require.NoError(t, c.db.QueryRow(`SELECT state FROM cfgms_execution_queue WHERE execution_id = $1`, executionID).Scan(&state))
	return state
}

func TestSealedFormat_EntryIsListedSentAndAcknowledged(t *testing.T) {
	c := newUpgradeCluster(t)
	value := randomValue(t)
	insertSealedRow(t, c.db, c.secrets, "exec-sealed", "device-sealed", business.ExecutionQueueStateQueued, value)

	listed, err := c.newNode.store.List("device-sealed")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, value, listed[0].Parameters["password"])

	claimed, err := c.newNode.queue.DequeueForDevice("device-sealed")
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, "exec-sealed", claimed[0].ExecutionID)
	assert.Equal(t, value, claimed[0].Parameters["password"])
	assert.Equal(t, value, claimed[0].Environment["APP_TOKEN"])
	assert.Equal(t, value, claimed[0].Metadata["note"])

	require.NoError(t, c.newNode.queue.AcknowledgeCompletion("exec-sealed", "device-sealed",
		scriptmodule.QueueStateCompleted, &scriptmodule.ExecutionResult{}))
	assert.Equal(t, business.ExecutionQueueStateCompleted, c.rowState(t, "exec-sealed"))

	finished, err := c.newNode.store.Get("exec-sealed")
	require.NoError(t, err)
	assert.Equal(t, scriptmodule.QueueStateCompleted, finished.State)
	assert.Equal(t, value, finished.Parameters["password"])
}

// A build that predates the sealed format must fail on a sealed entry, not take it
// for an entry with nothing in it.
// A node of the previous build sends nothing for a sealed entry. It leaves the
// entry claimed, and a node of this build sends it once.
func TestSealedFormat_PreviousVersionNodeSendsNothingAndTheEntryIsSentOnce(t *testing.T) {
	c := newUpgradeCluster(t)
	value := randomValue(t)
	insertSealedRow(t, c.db, c.secrets, "exec-sealed", "device-sealed", business.ExecutionQueueStateQueued, value)

	listed, err := c.previous.list("")
	require.ErrorContains(t, err, "decode entry exec-sealed")
	assert.Empty(t, listed)
	sent, err := c.previous.dequeue("device-sealed")
	require.ErrorContains(t, err, "decode entry exec-sealed")
	assert.Empty(t, sent)
	assert.Equal(t, business.ExecutionQueueStateDispatched, c.rowState(t, "exec-sealed"))

	n, err := c.newNode.store.RequeueStale(0)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	claimed, err := c.newNode.queue.DequeueForDevice("device-sealed")
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, value, claimed[0].Parameters["password"])
	require.NoError(t, c.newNode.queue.AcknowledgeCompletion("exec-sealed", "device-sealed", scriptmodule.QueueStateCompleted, nil))
	n, err = c.newNode.store.RequeueStale(0)
	require.NoError(t, err)
	assert.Zero(t, n, "nothing is left to send")
}

func TestSealedFormat_EntryIsCancelled(t *testing.T) {
	c := newUpgradeCluster(t)
	insertSealedRow(t, c.db, c.secrets, "exec-sealed", "device-sealed", business.ExecutionQueueStateQueued, randomValue(t))

	require.NoError(t, c.newNode.store.Cancel("device-sealed", "exec-sealed"))

	assert.Equal(t, business.ExecutionQueueStateCancelled, c.rowState(t, "exec-sealed"))
	claimed, err := c.newNode.queue.DequeueForDevice("device-sealed")
	require.NoError(t, err)
	assert.Empty(t, claimed)
}

func TestSealedFormat_EntryIsExpiredByCleanup(t *testing.T) {
	c := newUpgradeCluster(t)
	insertSealedRow(t, c.db, c.secrets, "exec-sealed", "device-sealed", business.ExecutionQueueStateQueued, randomValue(t))
	_, err := c.db.Exec(`UPDATE cfgms_execution_queue SET expires_at = now() - interval '1 minute'`)
	require.NoError(t, err)

	n, err := c.newNode.store.CleanupExpired()
	require.NoError(t, err)

	assert.Equal(t, 1, n)
	assert.Equal(t, business.ExecutionQueueStateExpired, c.rowState(t, "exec-sealed"))
}

func TestSealedFormat_StaleEntryIsRequeuedAndSentAgain(t *testing.T) {
	c := newUpgradeCluster(t)
	value := randomValue(t)
	insertSealedRow(t, c.db, c.secrets, "exec-sealed", "device-sealed", business.ExecutionQueueStateDispatched, value)

	n, err := c.newNode.store.RequeueStale(time.Minute)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, business.ExecutionQueueStateQueued, c.rowState(t, "exec-sealed"))

	claimed, err := c.newNode.queue.DequeueForDevice("device-sealed")
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, value, claimed[0].Parameters["password"])
	assert.Equal(t, business.ExecutionQueueStateDispatched, c.rowState(t, "exec-sealed"))
}

func TestSealedFormat_QueuedSealedEntryRefusesTheSameExecution(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	secrets := NewTestSecretBackend(t)
	nodeA := newQueueNode(t, dsn, secrets.Store(t))
	nodeB := newQueueNode(t, dsn, secrets.Store(t))
	device, value := "steward-dedup-"+randomValue(t), randomValue(t)
	require.NoError(t, nodeA.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), value)))

	for _, node := range []queueNode{nodeA, nodeB} {
		assert.ErrorIs(t, node.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), value)),
			scriptmodule.ErrDuplicateExecution)
	}

	rows := rawQueueRows(t, dsn, device)
	require.Len(t, rows, 1)
	stored, plain := rows[0]["param_hash"], paramHashOf(device, value)
	assert.NotEqual(t, plain, stored)
	otherKey := make([]byte, 32)
	_, err := rand.Read(otherKey)
	require.NoError(t, err)
	assert.NotEqual(t, hmacHex(otherKey, plain), stored)
	dedupKey, err := hkdf.Key(sha256.New, storedSealingKey(t, secrets.Store(t)), nil, "cfgms/execution-queue/dedup/v1", 32)
	require.NoError(t, err)
	assert.Equal(t, hmacHex(dedupKey, plain), stored)
}

func TestSealedFormat_QueuedOlderEntryRefusesTheSealedOne(t *testing.T) {
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t).Store(t)
	store := clusterStorageFor(t, dsn).GetExecutionQueueStore()
	device, value := "steward-dedup-"+randomValue(t), randomValue(t)
	insertOlderRow(t, openTestDB(t, dsn), "exec-"+randomValue(t), device, business.ExecutionQueueStateQueued, value)

	err := store.Enqueue(context.Background(),
		sealedRowFor(t, queueKeysOf(t, secrets), "exec-"+randomValue(t), device, business.ExecutionQueueStateQueued, value))

	assert.ErrorIs(t, err, business.ErrDuplicateQueuedExecution)
	assert.Len(t, rawQueueRows(t, dsn, device), 1)
}

// readerBuildNode is the queue store of the build that reads sealed entries and
// writes the older format (schema version 2): its SQL and its decode of both formats,
// written out. Like previousBuildNode it must not follow later changes.
type readerBuildNode struct {
	db    *sql.DB
	aead  cipher.AEAD
	dedup []byte
	keyID string
}

func newReaderBuildNode(t *testing.T, db *sql.DB, secrets secretsif.SecretStore) readerBuildNode {
	t.Helper()
	ctx := context.Background()
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	_, _, err = secrets.CompareAndSwapSecret(ctx, "system/execution-queue/sealing-key", 0, &secretsif.SecretRequest{
		TenantID: "system/execution-queue", Key: "sealing-key", CreatedBy: "test",
		Value: base64.StdEncoding.EncodeToString(raw),
	})
	require.NoError(t, err)
	stored, err := secrets.GetSecret(ctx, "system/execution-queue/sealing-key")
	require.NoError(t, err)
	secret, err := base64.StdEncoding.DecodeString(stored.Value)
	require.NoError(t, err)

	derive := func(info string, size int) []byte {
		key, err := hkdf.Key(sha256.New, secret, nil, info, size)
		require.NoError(t, err)
		return key
	}
	block, err := aes.NewCipher(derive("cfgms/execution-queue/payload/v1", 32))
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	return readerBuildNode{db: db, aead: aead, dedup: derive("cfgms/execution-queue/dedup/v1", 32),
		keyID: hex.EncodeToString(derive("cfgms/execution-queue/key-id/v1", 8))}
}

// enqueue stores e in the older format. A queued entry with the keyed value of
// e's hash, which a sealed entry carries, refuses it.
func (n readerBuildNode) enqueue(e *previousQueueEntry) error {
	ctx := context.Background()
	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, n.dedup)
	mac.Write([]byte(e.ParamHash))
	tx, err := n.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '10s'`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"cfgms_execution_queue/"+e.DeviceID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO cfgms_execution_queue (execution_id, device_id, param_hash, state,
			queued_at, expires_at, dispatched_at, completed_at, payload)
		SELECT $1::text, $2::text, $3::text, $4::text, $5::timestamptz, $6::timestamptz,
			$7::timestamptz, $8::timestamptz, $9::jsonb
		WHERE NOT EXISTS (SELECT 1 FROM cfgms_execution_queue
			WHERE device_id = $2::text AND state = 'queued' AND param_hash = NULLIF($10::text, ''))`,
		e.ExecutionID, e.DeviceID, e.ParamHash, e.State, e.QueuedAt.UTC(), e.ExpiresAt.UTC(),
		previousBuildNullTime(e.DispatchedAt), previousBuildNullTime(e.CompletedAt), string(payload),
		hex.EncodeToString(mac.Sum(nil)))
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" && pqErr.Constraint == "idx_execution_queue_queued_dedup" {
		return business.ErrDuplicateQueuedExecution
	}
	if err != nil {
		return err
	}
	if rows, err := res.RowsAffected(); err != nil || rows == 0 {
		return business.ErrDuplicateQueuedExecution
	}
	return tx.Commit()
}

func (n readerBuildNode) decode(executionID, deviceID string, expiresAt time.Time, payload []byte) (*previousQueueEntry, error) {
	var probe struct {
		Sealed *struct {
			Version    int    `json:"v"`
			KeyID      string `json:"kid"`
			Nonce      []byte `json:"nonce"`
			Ciphertext []byte `json:"ciphertext"`
		} `json:"cfgms_sealed_queue_entry"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return nil, err
	}
	e := &previousQueueEntry{}
	if probe.Sealed == nil {
		return e, json.Unmarshal(payload, e)
	}
	if probe.Sealed.Version != 1 || len(probe.Sealed.Nonce) != n.aead.NonceSize() || probe.Sealed.KeyID != n.keyID {
		return nil, errors.New("unsupported sealed entry")
	}
	plaintext, err := n.aead.Open(nil, probe.Sealed.Nonce, probe.Sealed.Ciphertext,
		[]byte("cfgms/execution-queue/v1\x00"+executionID+"\x00"+deviceID+"\x00"+n.keyID))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(plaintext, e); err != nil {
		return nil, err
	}
	if e.ExpiresAt.Sub(expiresAt).Abs() > time.Millisecond {
		return nil, errors.New("expiry does not match the sealed entry")
	}
	return e, nil
}

func (n readerBuildNode) collect(rows *sql.Rows) ([]*previousQueueEntry, error) {
	defer func() { _ = rows.Close() }()
	entries := make([]*previousQueueEntry, 0)
	for rows.Next() {
		var executionID, deviceID, state string
		var expiresAt time.Time
		var payload []byte
		if err := rows.Scan(&executionID, &deviceID, &state, &expiresAt, &payload); err != nil {
			return nil, err
		}
		e, err := n.decode(executionID, deviceID, expiresAt, payload)
		if err != nil {
			return nil, fmt.Errorf("decode entry %s: %w", executionID, err)
		}
		e.ExecutionID, e.DeviceID, e.State = executionID, deviceID, state
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (n readerBuildNode) list(deviceID string) ([]*previousQueueEntry, error) {
	rows, err := n.db.QueryContext(context.Background(), `SELECT execution_id, device_id, state, expires_at, payload
		FROM cfgms_execution_queue WHERE device_id = $1 AND state IN ('queued', 'dispatched') ORDER BY queued_at`, deviceID)
	if err != nil {
		return nil, err
	}
	return n.collect(rows)
}

func (n readerBuildNode) dequeue(deviceID string) ([]*previousQueueEntry, error) {
	ctx := context.Background()
	now := time.Now().UTC()
	tx, err := n.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE cfgms_execution_queue SET state = 'expired'
		WHERE device_id = $1 AND state = 'queued' AND expires_at < $2`, deviceID, now); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT execution_id, device_id, state, expires_at, payload
		FROM cfgms_execution_queue WHERE device_id = $1 AND state IN ('queued', 'dispatched')
		ORDER BY queued_at
		FOR UPDATE SKIP LOCKED`, deviceID)
	if err != nil {
		return nil, err
	}
	entries, err := n.collect(rows)
	if err != nil {
		return nil, err
	}
	var claim []string
	for _, e := range entries {
		if e.State == "queued" {
			claim = append(claim, e.ExecutionID)
			e.State = "dispatched"
		}
	}
	if len(claim) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE cfgms_execution_queue
			SET state = 'dispatched', dispatched_at = $1
			WHERE execution_id = ANY($2)`, now, pq.Array(claim)); err != nil {
			return nil, err
		}
	}
	return entries, tx.Commit()
}

func (n readerBuildNode) acknowledge(executionID, deviceID, state string) error {
	res, err := n.db.ExecContext(context.Background(), `UPDATE cfgms_execution_queue SET state = $1, completed_at = $2
		WHERE execution_id = $3 AND device_id = $4 AND state = 'dispatched'`,
		state, time.Now().UTC(), executionID, deviceID)
	if err != nil {
		return err
	}
	return previousBuildRequireOneRow(res)
}

func (n readerBuildNode) cancel(deviceID, executionID string) error {
	res, err := n.db.ExecContext(context.Background(), `UPDATE cfgms_execution_queue SET state = 'cancelled'
		WHERE execution_id = $1 AND device_id = $2 AND state IN ('queued', 'dispatched')`,
		executionID, deviceID)
	if err != nil {
		return err
	}
	return previousBuildRequireOneRow(res)
}

// readerEntry is an entry as the reading build queues it.
func readerEntry(executionID, deviceID, value, paramHash string) *previousQueueEntry {
	now := time.Now().UTC()
	return &previousQueueEntry{
		ExecutionID: executionID, DeviceID: deviceID, Shell: "powershell",
		Parameters: map[string]string{"password": value},
		QueuedAt:   now, ExpiresAt: now.Add(time.Hour), State: "queued", ParamHash: paramHash,
		Metadata: map[string]interface{}{
			"inline_script_content": upgradeCommand, "tenant_id": "tenant-x",
			"workflow_run_id": "run-" + executionID, "job_id": "job-" + executionID,
		},
	}
}

// readerCluster is a node of this build and one of the reading build.
func readerCluster(t *testing.T) (upgradeCluster, readerBuildNode) {
	t.Helper()
	c := newUpgradeCluster(t)
	return c, newReaderBuildNode(t, c.db, c.secrets)
}

func (c upgradeCluster) assertReaderHasNothingToSend(t *testing.T, reader readerBuildNode) {
	t.Helper()
	byNew, err := c.newNode.queue.DequeueForDevice(upgradeDevice)
	require.NoError(t, err)
	assert.Empty(t, byNew)
	byReader, err := reader.dequeue(upgradeDevice)
	require.NoError(t, err)
	assert.Empty(t, byReader)
}

func (c upgradeCluster) payloadOf(t *testing.T, executionID string) string {
	t.Helper()
	var payload string
	require.NoError(t, c.db.QueryRow(`SELECT payload FROM cfgms_execution_queue WHERE execution_id = $1`, executionID).Scan(&payload))
	return payload
}

func TestUpgrade_ReadingBuildSendsAnEntryOfThisBuild(t *testing.T) {
	c, reader := readerCluster(t)
	require.NoError(t, c.newNode.queue.QueueExecution(upgradeDevice, inlineCommandExecution("exec-new", upgradeValue)))
	assertSealedPayload(t, c.payloadOf(t, "exec-new"))

	listed, err := reader.list(upgradeDevice)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	sent, err := reader.dequeue(upgradeDevice)
	require.NoError(t, err)
	require.Len(t, sent, 1)
	assert.Equal(t, "exec-new", sent[0].ExecutionID)
	assert.Equal(t, upgradeValue, sent[0].Parameters["password"])
	assert.Equal(t, upgradeCommand, sent[0].Metadata["inline_script_content"])
	assert.Equal(t, "job-exec-new", sent[0].Metadata["job_id"])
	require.NoError(t, reader.acknowledge("exec-new", upgradeDevice, "completed"))
	c.assertReaderHasNothingToSend(t, reader)
}

func TestUpgrade_ReadingBuildCancelsAnEntryOfThisBuild(t *testing.T) {
	c, reader := readerCluster(t)
	require.NoError(t, c.newNode.queue.QueueExecution(upgradeDevice, inlineCommandExecution("exec-new", upgradeValue)))

	require.NoError(t, reader.cancel(upgradeDevice, "exec-new"))

	assert.Equal(t, business.ExecutionQueueStateCancelled, c.rowState(t, "exec-new"))
	c.assertReaderHasNothingToSend(t, reader)
}

func TestUpgrade_ThisBuildSendsAnEntryOfTheReadingBuild(t *testing.T) {
	c, reader := readerCluster(t)
	require.NoError(t, reader.enqueue(readerEntry("exec-old", upgradeDevice, upgradeValue, upgradeParamHash)))

	listed, err := c.newNode.store.List(upgradeDevice)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	claimed, err := c.newNode.queue.DequeueForDevice(upgradeDevice)
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assertInlineCommandIntact(t, claimed[0], "exec-old", upgradeValue)
	require.NoError(t, c.newNode.queue.AcknowledgeCompletion("exec-old", upgradeDevice,
		scriptmodule.QueueStateCompleted, &scriptmodule.ExecutionResult{}))
	c.assertReaderHasNothingToSend(t, reader)
}

func TestUpgrade_DuplicatesAreRefusedBetweenThisAndTheReadingBuild(t *testing.T) {
	t.Run("entry of this build", func(t *testing.T) {
		c, reader := readerCluster(t)
		require.NoError(t, c.newNode.queue.QueueExecution(upgradeDevice, inlineCommandExecution("exec-new", upgradeValue)))
		err := reader.enqueue(readerEntry("exec-again", upgradeDevice, upgradeValue, upgradeParamHash))
		assert.ErrorIs(t, err, business.ErrDuplicateQueuedExecution)
	})
	t.Run("entry of the reading build", func(t *testing.T) {
		c, reader := readerCluster(t)
		require.NoError(t, reader.enqueue(readerEntry("exec-old", upgradeDevice, upgradeValue, upgradeParamHash)))
		err := c.newNode.queue.QueueExecution(upgradeDevice, inlineCommandExecution("exec-again", upgradeValue))
		assert.ErrorIs(t, err, scriptmodule.ErrDuplicateExecution)
	})
}

func TestUpgrade_EntrySealedWhileTheReadingBuildRunsIsSentOnce(t *testing.T) {
	for _, claimedFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("claimed first %v", claimedFirst), func(t *testing.T) {
			c, reader := readerCluster(t)
			require.NoError(t, reader.enqueue(readerEntry("exec-old", upgradeDevice, upgradeValue, upgradeParamHash)))
			var sent []*previousQueueEntry
			var err error
			if claimedFirst {
				sent, err = reader.dequeue(upgradeDevice)
				require.NoError(t, err)
			}

			_, err = c.newNode.store.CleanupExpired()
			require.NoError(t, err)
			assertSealedPayload(t, c.payloadOf(t, "exec-old"))

			if !claimedFirst {
				sent, err = reader.dequeue(upgradeDevice)
				require.NoError(t, err)
			}
			require.Len(t, sent, 1)
			assert.Equal(t, upgradeValue, sent[0].Parameters["password"])
			require.NoError(t, reader.acknowledge("exec-old", upgradeDevice, "completed"))
			c.assertReaderHasNothingToSend(t, reader)
		})
	}
}

func TestUpgrade_ConcurrentDequeuesClaimEachEntryOnce(t *testing.T) {
	c, reader := readerCluster(t)
	for _, statement := range []string{
		`CREATE TABLE claim_log (execution_id TEXT)`,
		`CREATE FUNCTION log_claim() RETURNS trigger LANGUAGE plpgsql AS
			$$ BEGIN INSERT INTO claim_log VALUES (NEW.execution_id); RETURN NEW; END $$`,
		`CREATE TRIGGER log_claim AFTER UPDATE ON cfgms_execution_queue FOR EACH ROW
			WHEN (OLD.state = 'queued' AND NEW.state = 'dispatched') EXECUTE FUNCTION log_claim()`,
	} {
		_, err := c.db.Exec(statement)
		require.NoError(t, err)
	}
	values := map[string]string{}
	for i := 0; i < 10; i++ {
		oldID, newID := fmt.Sprintf("exec-old-%d", i), fmt.Sprintf("exec-new-%d", i)
		values[oldID], values[newID] = randomValue(t), randomValue(t)
		require.NoError(t, reader.enqueue(readerEntry(oldID, upgradeDevice, values[oldID],
			paramHashOf(upgradeDevice, values[oldID]))))
		require.NoError(t, c.newNode.queue.QueueExecution(upgradeDevice, inlineCommandExecution(newID, values[newID])))
	}

	var mu sync.Mutex
	received := map[string]string{}
	var errs []error
	receive := func(id, value string) {
		mu.Lock()
		defer mu.Unlock()
		received[id] = value
	}
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			claimed, err := c.newNode.queue.DequeueForDevice(upgradeDevice)
			if err != nil {
				fail(err)
			}
			for _, e := range claimed {
				receive(e.ExecutionID, e.Parameters["password"])
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			claimed, err := reader.dequeue(upgradeDevice)
			if err != nil {
				fail(err)
			}
			for _, e := range claimed {
				receive(e.ExecutionID, e.Parameters["password"])
			}
		}()
	}
	close(start)
	wg.Wait()

	require.Empty(t, errs)
	assert.Equal(t, values, received, "every entry is handed out with its value")
	var claims, distinct int
	require.NoError(t, c.db.QueryRow(`SELECT count(*), count(DISTINCT execution_id) FROM claim_log`).Scan(&claims, &distinct))
	assert.Equal(t, len(values), claims, "each queued entry is claimed once")
	assert.Equal(t, len(values), distinct)
}

// A deploy that skipped the reading build: while a node that cannot read sealed
// entries is live, this build keeps the older format, and it goes on to seal
// without a restart once that node is gone.
func TestUpgrade_OlderNodeKeepsTheOlderFormatUntilItIsGone(t *testing.T) {
	dsn := newIsolatedDatabaseDSN(t)
	db := openTestDB(t, dsn)
	registerOlderNode(t, db)
	node := newQueueNode(t, dsn, NewTestSecretBackend(t).Store(t))
	older := previousBuildNode{db: db}
	upgrade, ok := adapterOf(t, node).store.(business.ExecutionQueueUpgradeStore)
	require.True(t, ok)
	allowed, err := upgrade.SealedEntriesAllowed(context.Background())
	require.NoError(t, err)
	require.False(t, allowed)

	require.NoError(t, node.queue.QueueExecution(upgradeDevice, inlineCommandExecution("exec-new", upgradeValue)))

	var payload []byte
	var paramHash string
	require.NoError(t, db.QueryRow(`SELECT payload, param_hash FROM cfgms_execution_queue WHERE execution_id = 'exec-new'`).
		Scan(&payload, &paramHash))
	assert.Equal(t, upgradeParamHash, paramHash)
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&previousQueueEntry{}), "the older node knows every field")
	listed, err := older.list("")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	sent, err := older.dequeue(upgradeDevice)
	require.NoError(t, err)
	require.Len(t, sent, 1)
	assert.Equal(t, upgradeValue, sent[0].Parameters["password"])
	assert.Equal(t, upgradeCommand, sent[0].Metadata["inline_script_content"])
	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	assert.Equal(t, 1, olderRowCount(t, db), "nothing is converted while the older node is live")
	require.NoError(t, older.acknowledge("exec-new", upgradeDevice, "completed"))

	// The older node is gone: its registry row and any gate pass of it are stale.
	_, err = db.Exec(`UPDATE cfgms_node_registry SET updated_at = now() - interval '10 minutes'`)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE cfgms_schema_version SET recent_gate_required = 1,
		recent_gate_at = now() - interval '10 minutes' WHERE id = 1`)
	require.NoError(t, err)

	_, err = node.store.CleanupExpired()
	require.NoError(t, err)
	require.NoError(t, node.queue.QueueExecution("steward-later", paramExecution("exec-later", randomValue(t))))
	assertSealedPayload(t, upgradeCluster{db: db}.payloadOf(t, "exec-later"))
	assert.Zero(t, olderRowCount(t, db))
	entry, err := node.store.Get("exec-new")
	require.NoError(t, err)
	assert.Equal(t, upgradeValue, entry.Parameters["password"])
	// The floor makes the version gate refuse a node below it from here on.
	var floor int
	require.NoError(t, db.QueryRow(`SELECT min_node_version FROM cfgms_schema_version WHERE id = 1`).Scan(&floor))
	assert.Equal(t, 2, floor)
}
