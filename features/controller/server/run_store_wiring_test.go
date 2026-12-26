// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	workflowtrigger "github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The run manager of a single-node controller encrypts the command text of a run
// with a key from the secret store the server passes it, and reads it back.
func TestInitializeRunManager_SingleNodeEncryptsTheCommandText(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "business.db")
	cfg := &config.Config{Storage: &config.StorageConfig{
		Provider: "flatfile", SQLitePath: path, FlatfileRoot: filepath.Join(dir, "flatfile"),
	}}
	// How New builds the secret store it hands to the run manager.
	secrets, err := api.NewSecretStore(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secrets.Close() })
	manager := initializeRunManager(ctx, cfg, nil, nil, secrets, controllerrun.CompactionHooks{}, logging.NewNoopLogger())
	require.NotNil(t, manager)
	t.Cleanup(func() { _ = manager.Close() })
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), 0, scriptmodule.NewInMemoryQueueStore(), nil, 0)
	t.Cleanup(queue.Stop)

	const text = "echo run-store-wiring-value"
	runID, err := controllerrun.SynthesizeCommandRunForDevices(ctx, manager, queue,
		[]fleet.StewardResult{{ID: "device-a", TenantID: "tenant-x"}}, "tenant-x", "admin", fleet.Filter{},
		text, scriptmodule.ShellBash, nil, nil, nil, nil, "", time.Time{}, 0)
	require.NoError(t, err)

	got, err := manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, text, got.InlineContent)
	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(stored), runID)
	assert.NotContains(t, string(stored), "run-store-wiring-value")
	_, err = secrets.GetSecret(ctx, "system/execution-queue/sealing-key")
	require.NoError(t, err)
}

// goldenRunText is the stored form of "echo golden" that
// TestSealedRunStore_StoredFormIsFixed in features/controller/run opens.
const goldenRunText = `{"cfgms_sealed_run_text":{"v":1,"kid":"3287bd6148cd1ef0","nonce":"+70fjMQIvBJb3+6c","ciphertext":"AvCYdD4YY4kaOOcSn08b6mpi796BcdLpyVPy"}}`

// createGoldenKey stores the key goldenRunText is encrypted with.
func createGoldenKey(t *testing.T, secrets secretsif.SecretStore) {
	t.Helper()
	_, created, err := secrets.CompareAndSwapSecret(context.Background(), "system/execution-queue/sealing-key", 0,
		&secretsif.SecretRequest{
			TenantID: "system/execution-queue", Key: "sealing-key", CreatedBy: "test",
			Value: base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
		})
	require.NoError(t, err)
	require.True(t, created)
}

// createGoldenRun stores a run with goldenRunText in the SQLite database at dsn.
func createGoldenRun(t *testing.T, dsn string) {
	t.Helper()
	raw, err := controllerrun.NewRunStoreSQLFromDSN(dsn)
	require.NoError(t, err)
	require.NoError(t, raw.Init(context.Background()))
	require.NoError(t, raw.CreateRun(&controllerrun.RunRecord{
		RunID: "run-golden", TenantID: "tenant-x", CreatedAt: time.Now(),
		Status: controllerrun.RunStatusCompleted, InlineContent: goldenRunText,
	}))
	require.NoError(t, raw.Close())
}

// A started single-node controller opens an encrypted command text through the run
// manager New builds.
func TestServer_RunManagerOpensAnEncryptedCommandText(t *testing.T) {
	ctx := context.Background()
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	cfg := relayWiringConfig(t)
	srv, _ := relayWiringStart(t, cfg)
	createGoldenKey(t, srv.routerSecretStore)
	createGoldenRun(t, cfg.Storage.SQLitePath)

	got, err := srv.runManager.GetRun(ctx, "run-golden")
	require.NoError(t, err)
	assert.Equal(t, "echo golden", got.InlineContent)
}

// goldenTriggerConfig is the stored configuration that
// TestSealedTriggerStore_StoredFormIsFixed in features/controller/run opens.
const goldenTriggerConfig = `{"cfgms_sealed_trigger_config":{"v":1,"kid":"3287bd6148cd1ef0","nonce":"XQU9cS8obc6DRPmm","ciphertext":"OtXtpbbwofEJNwzLm05RYEORa3V3zBFeF5EBgCNzCZ7t/gl8PXHSEIxiKJHmf9o0AMF5uw/R+t1xug0YGEfWOLEQSwvdFiNRGuUfXX2E8vpz81wj0FoStw1s8Ux5rL19HO/IN0vugwEMBSD24mp4TGbDHv8tBIfWdjbf+1K4ipq7vxrD4Qhgms5oNsRPeptBg3xc/lX2mhRV9ZEalhz6z4/slQ1220xM8qq1STB9sKL5KLcQ75x+dYXGtcVUJ44M72Q0aFmngW8WXevaelGHL5QY7FYPSy2ZY0wTM60ArS8tXPOfQke1vWl9jfehYoDKB+30KTA5iEMWenUhXSGw17Rg6DqmEGdeCNzHxfqkdt4MMZgVeEGDi9u36ZNmEUYbL2S0HHvMFhSXUDo="},"path":0}`

// A started controller opens an encrypted trigger configuration through the trigger
// manager New builds.
func TestServer_TriggerManagerOpensAnEncryptedConfiguration(t *testing.T) {
	ctx := context.Background()
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	srv, _ := relayWiringStart(t, relayWiringConfig(t))
	createGoldenKey(t, srv.routerSecretStore)
	require.NoError(t, srv.storageManager.GetTriggerStore().StoreTrigger(ctx, &business.TriggerRecord{
		ID: "trigger-golden", TenantID: "tenant-x", Name: "golden", Type: "schedule", Status: "inactive",
		WorkflowName: "wf", ConfigPayload: []byte(goldenTriggerConfig),
	}))

	got, err := srv.triggerManager.LoadTriggerForFire(ctx, "trigger-golden")
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"param_token": "golden"}, got.Variables)
}

// conversionLoops counts the running background conversions of the run and trigger
// stores and cleanups of stored executions of this process.
func conversionLoops() int {
	stacks := make([]byte, 1<<20)
	for {
		n := runtime.Stack(stacks, true)
		if n < len(stacks) {
			return strings.Count(string(stacks[:n]), "created by github.com/cfgis/cfgms/features/controller/run.startConversion")
		}
		stacks = make([]byte, 2*len(stacks))
	}
}

// steadyConversionLoops is conversionLoops once the count has stopped changing. A test
// starts from it: a conversion that an earlier test stopped can still be leaving, and
// would make the starting count too high.
func steadyConversionLoops() int {
	count := conversionLoops()
	for same := 0; same < 50; same++ {
		time.Sleep(time.Millisecond)
		if n := conversionLoops(); n != count {
			count, same = n, 0
		}
	}
	return count
}

// A started controller stores a trigger configuration encrypted, whether its trigger
// manager writes it or it was stored before, and stopping the controller ends the
// background conversion.
func TestServer_TriggerConfigurationIsStoredEncrypted(t *testing.T) {
	const value = "trigger-store-wiring-value"
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	loops := steadyConversionLoops()
	cfg := relayWiringConfig(t)
	record := func(id string) *business.TriggerRecord {
		return &business.TriggerRecord{
			ID: id, TenantID: "tenant-x", Name: id, Type: "schedule", Status: "active", WorkflowName: "wf",
			ConfigPayload: fmt.Appendf(nil, `{"v":2,"trigger":{"id":%q,"tenant_id":"tenant-x","name":%q,"type":"schedule",`+
				`"status":"active","workflow_name":"wf","variables":{"param_token":%q},`+
				`"schedule":{"cron_expression":"0 2 * * *","enabled":true}}}`, id, id, value),
		}
	}
	before, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	require.NoError(t, err)
	require.NoError(t, before.GetTriggerStore().StoreTrigger(context.Background(), record("stored-before")))
	require.NoError(t, before.Close())
	srv, stop := relayWiringStart(t, cfg)
	require.Greater(t, conversionLoops(), loops)
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-x")
	raw := srv.storageManager.GetTriggerStore()
	encrypted := func(id string) bool {
		stored, err := raw.GetTrigger(ctx, id)
		return err == nil && strings.HasPrefix(string(stored.ConfigPayload), business.SealedTriggerConfigPrefix)
	}

	require.Eventually(t, func() bool { return encrypted("stored-before") }, 30*time.Second, 20*time.Millisecond)
	// The first pass is over, so what follows is the write of the trigger manager.
	require.NoError(t, raw.StoreTrigger(ctx, record("written")))
	require.False(t, encrypted("written"))
	require.NoError(t, srv.triggerManager.RecordTriggerFire(ctx, "written",
		workflowtrigger.FireRecord{At: time.Now().UTC(), Outcome: workflowtrigger.FireOutcomeRefused, Reason: "test"}, nil))
	for _, id := range []string{"stored-before", "written"} {
		require.True(t, encrypted(id), id)
		stored, err := raw.GetTrigger(ctx, id)
		require.NoError(t, err)
		assert.NotContains(t, string(stored.ConfigPayload), value, id)
		got, err := srv.triggerManager.LoadTriggerForFire(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, value, got.Variables["param_token"], id)
	}

	// A stopped conversion can still be in the count for a moment: its goroutine may end
	// just after the stop returns.
	stop()
	assert.Eventually(t, func() bool { return conversionLoops() == loops }, 5*time.Second, time.Millisecond,
		"no conversion outlives the controller")
	_, err = raw.GetTrigger(ctx, "written")
	require.Error(t, err, "the database is closed")
}

// The background conversion and the cleanups of stored executions and of the log end with
// the controller, also for a controller that was never started and for one whose
// construction fails.
func TestServer_TriggerConversionEndsWithoutAStart(t *testing.T) {
	useFileLog(t, t.TempDir(), t.TempDir())
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	loops := steadyConversionLoops()
	srv, err := New(relayWiringConfig(t), logging.NewNoopLogger())
	require.NoError(t, err)
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			_ = srv.Stop()
		}
	})

	// What New registers for a later failure, here with the wiring run once more.
	// A count after a stop waits: the goroutine may end just after the stop returns.
	started := conversionLoops()
	controllerrun.StopTriggerConversion(srv.triggerStore)
	srv.stopExecutionCleanup()
	srv.stopLogCleanup()
	require.Eventually(t, func() bool { return conversionLoops() == started-3 }, 5*time.Second, time.Millisecond)
	running := conversionLoops()
	var opened openedStoreList
	w := &apiWiring{srv: srv, apiWiringInputs: apiWiringInputs{openedStores: &opened}}
	require.NoError(t, w.wireWorkflow())
	require.Equal(t, running+3, conversionLoops())
	opened.releaseAll(logging.NewNoopLogger())
	require.Eventually(t, func() bool { return conversionLoops() == running }, 5*time.Second, time.Millisecond)
	_, err = srv.storageManager.GetTriggerStore().ListTriggers(context.Background(), business.TriggerStoreFilter{})
	require.NoError(t, err, "the storage manager owns the trigger store")

	// Stop, without a Start.
	require.NoError(t, w.wireWorkflow())
	require.Equal(t, running+3, conversionLoops())
	stopped = true
	require.NoError(t, srv.Stop())
	assert.Eventually(t, func() bool { return conversionLoops() == loops }, 5*time.Second, time.Millisecond)
}

// A started controller removes the person's run signature and the values in older error
// texts from a stored execution, and stopping the controller ends the cleanup.
func TestServer_StoredExecutionLosesTheRunSignature(t *testing.T) {
	const value = "execution-cleanup-wiring-value"
	ctx := context.Background()
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	loops := steadyConversionLoops()
	cfg := relayWiringConfig(t)
	before, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	require.NoError(t, err)
	require.NoError(t, before.GetWorkflowExecutionStore().Save(ctx, &business.WorkflowExecutionRecord{
		TenantID: "tenant-x", ExecutionID: "stored", WorkflowName: "wf", Status: "completed",
		StartTime: time.Now().UTC(), EndTime: time.Now().UTC(),
		Payload: []byte(`{"run_origin":{"kind":"person","run_signature":{"nonce":"` + value + `"}},` +
			`"error":"` + business.StoredErrorValueMarkers[0] + value + `",` +
			`"step_results":{"a":{"error":"` + business.StoredErrorValueMarkers[0] + value + `"}}}`),
	}))
	require.NoError(t, before.Close())
	srv, stop := relayWiringStart(t, cfg)
	require.Greater(t, conversionLoops(), loops)
	store := srv.storageManager.GetWorkflowExecutionStore()

	require.Eventually(t, func() bool {
		got, err := store.Get(ctx, "tenant-x", "stored")
		return err == nil && !strings.Contains(string(got.Payload), value)
	}, 30*time.Second, 20*time.Millisecond)
	got, err := store.Get(ctx, "tenant-x", "stored")
	require.NoError(t, err)
	assert.JSONEq(t, `{"run_origin":{"kind":"person"},"error":"unable to parse expression",`+
		`"step_results":{"a":{"error":"unable to parse expression"}}}`, string(got.Payload))

	stop()
	assert.Eventually(t, func() bool { return conversionLoops() == loops }, 5*time.Second, time.Millisecond,
		"no cleanup outlives the controller")
}

// A controller encrypts the pending signature record in the shared nonce store, removes
// what has expired there, and ends that with the controller.
func TestServer_PendingSignatureRecordFollowsTheAtRestRule(t *testing.T) {
	const value = "pending-record-wiring-value"
	ctx := context.Background()
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	loops := steadyConversionLoops()
	cfg := relayWiringConfig(t)
	before, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	require.NoError(t, err)
	require.NoError(t, before.GetNonceStore().PutNonce(ctx, "expired", []byte(value), -time.Hour))
	require.NoError(t, before.Close())
	expired := filepath.Join(cfg.Storage.FlatfileRoot, "nonces", "refresh_nonces.json")
	stored, err := os.ReadFile(expired)
	require.NoError(t, err)
	require.Contains(t, string(stored), `"expired"`)

	srv, stop := relayWiringStart(t, cfg)
	require.Eventually(t, func() bool {
		stored, err := os.ReadFile(expired)
		return err == nil && !strings.Contains(string(stored), `"expired"`)
	}, 30*time.Second, 20*time.Millisecond)
	require.NotEmpty(t, api.SealedNonceKeyPrefixes())
	for _, prefix := range api.SealedNonceKeyPrefixes() {
		require.NoError(t, srv.httpServer.NonceStore().PutNonce(ctx, prefix+"s1", []byte(value), time.Minute))
		entry, found, err := srv.storageManager.GetNonceStore().GetAndConsumeNonce(ctx, prefix+"s1")
		require.NoError(t, err)
		require.True(t, found)
		assert.NotContains(t, string(entry), value)
	}

	stop()
	assert.Eventually(t, func() bool { return conversionLoops() == loops }, 5*time.Second, time.Millisecond,
		"no cleanup outlives the controller")
}

// initializeRunManager builds a run manager that opens an encrypted command text
// with the key from the secret store it is given, in both deployment modes.
func TestInitializeRunManager_OpensAnEncryptedCommandText(t *testing.T) {
	ctx := context.Background()
	newConfig := func(t *testing.T) (*config.Config, secretsif.SecretStore) {
		dir := t.TempDir()
		cfg := &config.Config{Storage: &config.StorageConfig{
			Provider: "flatfile", SQLitePath: filepath.Join(dir, "business.db"), FlatfileRoot: filepath.Join(dir, "flatfile"),
		}}
		// A secret store of its own: this test fixes the sealing key.
		t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(dir, "secrets"))
		// How New builds the secret store it hands to the run manager.
		secrets, err := api.NewSecretStore(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = secrets.Close() })
		createGoldenKey(t, secrets)
		return cfg, secrets
	}
	requireOpens := func(t *testing.T, manager *controllerrun.Manager) {
		require.NotNil(t, manager)
		t.Cleanup(func() { _ = manager.Close() })
		got, err := manager.GetRun(ctx, "run-golden")
		require.NoError(t, err)
		assert.Equal(t, "echo golden", got.InlineContent)
	}

	t.Run("single node", func(t *testing.T) {
		cfg, secrets := newConfig(t)
		createGoldenRun(t, cfg.Storage.SQLitePath)
		requireOpens(t, initializeRunManager(ctx, cfg, nil, nil, secrets, controllerrun.CompactionHooks{}, logging.NewNoopLogger()))
	})
	t.Run("cluster", func(t *testing.T) {
		dsn := isolatedQueueDatabaseDSN(t)
		storageManager, err := interfaces.CreateClusterStorageManager(dsn, hex.EncodeToString(make([]byte, 32)), nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = storageManager.Close() })
		cfg, secrets := newConfig(t)
		cfg.HA = &config.HAConfig{Mode: "cluster"}
		require.NoError(t, storageManager.GetScriptRunStore().CreateRun(ctx, &business.ScriptRun{
			RunID: "run-golden", TenantID: "tenant-x", CreatedAt: time.Now(), Status: "completed", InlineContent: goldenRunText,
		}))
		requireOpens(t, initializeRunManager(ctx, cfg, storageManager, nil, secrets, controllerrun.CompactionHooks{}, logging.NewNoopLogger()))
	})
}
