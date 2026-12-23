// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Rolling upgrade of a cluster: one database holds entries written by the
// previous build, by this build and in the sealed format.
package run

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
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

func (p previousBuildNode) cancel(deviceID, executionID string) error {
	res, err := p.db.ExecContext(context.Background(), `UPDATE cfgms_execution_queue SET state = 'cancelled'
		WHERE execution_id = $1 AND device_id = $2 AND state IN ('queued', 'dispatched')`,
		executionID, deviceID)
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

func TestUpgrade_WrittenEntryIsInThePreviousVersionFormat(t *testing.T) {
	c := newUpgradeCluster(t)
	require.NoError(t, c.newNode.queue.QueueExecution(upgradeDevice, inlineCommandExecution("exec-new", upgradeValue)))

	var payload []byte
	var paramHash string
	require.NoError(t, c.db.QueryRow(`SELECT payload, param_hash FROM cfgms_execution_queue WHERE execution_id = 'exec-new'`).
		Scan(&payload, &paramHash))
	var read previousQueueEntry
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&read))
	assert.Equal(t, "exec-new", read.ExecutionID)
	assert.Equal(t, upgradeDevice, read.DeviceID)
	assert.Equal(t, "powershell", read.Shell)
	assert.Equal(t, map[string]string{"password": upgradeValue}, read.Parameters)
	assert.Equal(t, upgradeCommand, read.Metadata["inline_script_content"])
	assert.Equal(t, upgradeParamHash, read.ParamHash)
	assert.Equal(t, upgradeParamHash, paramHash)

	listed, err := c.previous.list("")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	sent, err := c.previous.dequeue(upgradeDevice)
	require.NoError(t, err)
	require.Len(t, sent, 1)
	assert.Equal(t, upgradeValue, sent[0].Parameters["password"])
	assert.Equal(t, upgradeCommand, sent[0].Metadata["inline_script_content"])
	assert.Equal(t, "job-exec-new", sent[0].Metadata["job_id"])
	require.NoError(t, c.previous.acknowledge("exec-new", upgradeDevice, "completed"))
	assert.ErrorIs(t, c.previous.cancel(upgradeDevice, "exec-new"), business.ErrExecutionQueueEntryNotFound)
	c.assertNothingLeftToSend(t)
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
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t)
	nodeA := newQueueNode(t, dsn, secrets.Store(t))
	nodeB := newQueueNode(t, dsn, secrets.Store(t))
	device, value := "steward-dedup-"+randomValue(t), randomValue(t)
	insertSealedRow(t, openTestDB(t, dsn), secrets.Store(t), "exec-"+randomValue(t), device,
		business.ExecutionQueueStateQueued, value)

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

func TestSealedFormat_QueuedEntryOfThisBuildRefusesTheSealedOne(t *testing.T) {
	dsn := testDatabaseDSN(t)
	secrets := NewTestSecretBackend(t).Store(t)
	node := newQueueNode(t, dsn, secrets)
	device, value := "steward-dedup-"+randomValue(t), randomValue(t)
	require.NoError(t, node.queue.QueueExecution(device, paramExecution("exec-"+randomValue(t), value)))

	err := clusterStorageFor(t, dsn).GetExecutionQueueStore().Enqueue(context.Background(),
		sealedRowFor(t, queueKeysOf(t, secrets), "exec-"+randomValue(t), device, business.ExecutionQueueStateQueued, value))

	assert.ErrorIs(t, err, business.ErrDuplicateQueuedExecution)
	assert.Len(t, rawQueueRows(t, dsn, device), 1)
}
