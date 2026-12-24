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

	workflowtrigger "github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const triggerTenant = "tenant-x"

// triggerRecord is the record of a schedule trigger whose runs get value. Its
// configuration is written out, so the tests do not depend on how the manager writes it.
func triggerRecord(id, value string) *business.TriggerRecord {
	return &business.TriggerRecord{
		ID: id, TenantID: triggerTenant, Name: id, Type: "schedule", Status: "active", WorkflowName: "wf",
		ConfigPayload: fmt.Appendf(nil, `{"v":2,"trigger":{"id":%q,"tenant_id":%q,"name":%q,"type":"schedule","status":"active",`+
			`"workflow_name":"wf","workflow_version":"1.0.0","owner":"alice","variables":{"param_token":%q},`+
			`"schedule":{"cron_expression":"0 2 * * *","enabled":true}}}`, id, triggerTenant, id, value),
	}
}

// sealTrigger returns record with its configuration encrypted under keys for the
// trigger named id.
func sealTrigger(t *testing.T, keys *queueKeys, record *business.TriggerRecord, id string) *business.TriggerRecord {
	t.Helper()
	sealed, err := keys.sealWith(keys.trigger, record.ConfigPayload, triggerConfigAdditionalData(id, keys.id))
	require.NoError(t, err)
	stored := *record
	stored.ConfigPayload, err = json.Marshal(&sealedTriggerConfig{Sealed: sealed})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(stored.ConfigPayload), business.SealedTriggerConfigPrefix))
	return &stored
}

// eachTriggerStore runs test over the trigger store of each deployment mode.
func eachTriggerStore(t *testing.T, test func(t *testing.T, raw business.TriggerStore)) {
	t.Run("single node", func(t *testing.T) { test(t, newSQLiteTriggerStore(t)) })
	t.Run("cluster", func(t *testing.T) { test(t, clusterStorageFor(t, newIsolatedDatabaseDSN(t)).GetTriggerStore()) })
}

func newSQLiteTriggerStore(t *testing.T) business.TriggerStore {
	t.Helper()
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "business.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	require.NotNil(t, sm.GetTriggerStore())
	return sm.GetTriggerStore()
}

// startTriggerManager returns a started trigger manager over store.
func startTriggerManager(t *testing.T, store business.TriggerStore) *workflowtrigger.TriggerManagerImpl {
	t.Helper()
	manager := workflowtrigger.NewControllerTriggerManager(nil, nil)
	manager.SetPersistence(store, nil)
	require.NoError(t, manager.Start(context.Background()))
	t.Cleanup(func() { _ = manager.Stop(context.Background()) })
	return manager
}

func triggerContext() context.Context {
	return context.WithValue(context.Background(), ctxkeys.TenantID, triggerTenant)
}

// A trigger whose configuration is stored encrypted is read like any other, and keeps
// its variables when a fire is recorded and when it is disabled and revoked.
func TestSealedTriggerStore_EncryptedConfigurationIsReadAndSurvivesEveryWrite(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := triggerContext()
		secrets, value := NewTestSecretBackend(t).Store(t), randomValue(t)
		require.NoError(t, raw.StoreTrigger(ctx, sealTrigger(t, queueKeysOf(t, secrets), triggerRecord("sealed", value), "sealed")))
		require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("second", value)))
		store := NewSealedTriggerStore(raw, secrets, nil)
		manager := startTriggerManager(t, store)

		requireVariables := func(step string) {
			t.Helper()
			for _, id := range []string{"sealed", "second"} {
				got, err := manager.LoadTriggerForFire(ctx, id)
				require.NoError(t, err, step)
				assert.Equal(t, map[string]interface{}{"param_token": value}, got.Variables, "%s: %s", step, id)
				assert.Equal(t, "alice", got.Owner, "%s: %s", step, id)
				require.NotNil(t, got.Schedule, "%s: %s", step, id)
			}
		}
		requireVariables("read")
		listed, err := manager.ListTriggers(ctx, nil)
		require.NoError(t, err)
		require.Len(t, listed, 2)
		for _, trigger := range listed {
			assert.Equal(t, workflowtrigger.TriggerStatusActive, trigger.Status, trigger.ID)
			assert.Equal(t, value, trigger.Variables["param_token"], trigger.ID)
		}

		for _, id := range []string{"sealed", "second"} {
			require.NoError(t, manager.RecordTriggerFire(ctx, id,
				workflowtrigger.FireRecord{At: time.Now().UTC(), Outcome: workflowtrigger.FireOutcomeRefused, Reason: "test"}, nil))
		}
		requireVariables("fire recorded")
		got, err := manager.LoadTriggerForFire(ctx, "sealed")
		require.NoError(t, err)
		require.NotNil(t, got.LastFire)

		require.NoError(t, manager.DisableTrigger(ctx, "sealed"))
		got, err = manager.LoadTriggerForFire(ctx, "sealed")
		require.NoError(t, err)
		require.Equal(t, workflowtrigger.TriggerStatusInactive, got.Status)
		requireVariables("disabled")

		revoked, err := manager.RevokeTriggersOwnedBy(ctx, "alice", "bob")
		require.NoError(t, err)
		require.Len(t, revoked, 2)
		for _, r := range revoked {
			assert.Equal(t, workflowtrigger.RevokeOutcomeRevoked, r.Outcome, r.TriggerID)
		}
		requireVariables("revoked")
	})
}

// The conditional and insert-only writes reach the wrapped store.
func TestSealedTriggerStore_ConditionalWrites(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := context.Background()
		store := NewSealedTriggerStore(raw, NewTestSecretBackend(t).Store(t), nil)
		inserted, err := store.(business.TriggerInserter).InsertTrigger(ctx, triggerRecord("a", "one"))
		require.NoError(t, err)
		require.True(t, inserted)
		inserted, err = store.(business.TriggerInserter).InsertTrigger(ctx, triggerRecord("a", "two"))
		require.NoError(t, err)
		assert.False(t, inserted)

		stored, err := store.GetTrigger(ctx, "a")
		require.NoError(t, err)
		changed := triggerRecord("a", "three")
		written, err := store.(business.TriggerConditionalStorer).StoreTriggerIfUnchanged(ctx, changed, stored.UpdatedAt)
		require.NoError(t, err)
		assert.True(t, written)
		written, err = store.(business.TriggerConditionalStorer).StoreTriggerIfUnchanged(ctx, triggerRecord("a", "four"), stored.UpdatedAt)
		require.NoError(t, err)
		assert.False(t, written, "the record changed in between")
		stored, err = store.GetTrigger(ctx, "a")
		require.NoError(t, err)
		assert.Contains(t, string(stored.ConfigPayload), "three")
	})
}

// TestSealedTriggerStore_ScheduleClaims: the wrapper the controller uses claims in the
// wrapped store, and fails, never claims, over a store without claims.
func TestSealedTriggerStore_ScheduleClaims(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := context.Background()
		due := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
		var nodes [2]business.TriggerScheduleClaimer
		for i := range nodes {
			claimer, ok := NewSealedTriggerStore(raw, NewTestSecretBackend(t).Store(t), nil).(business.TriggerScheduleClaimer)
			require.True(t, ok)
			nodes[i] = claimer
		}
		claimed, _, err := nodes[0].ClaimScheduleDue(ctx, "n-1", due, due.Add(time.Minute))
		require.NoError(t, err)
		assert.True(t, claimed)
		claimed, through, err := nodes[1].ClaimScheduleDue(ctx, "n-1", due, due.Add(time.Hour))
		require.NoError(t, err)
		assert.False(t, claimed)
		assert.True(t, due.Add(time.Minute).Equal(through))
	})

	plain := struct{ business.TriggerStore }{newSQLiteTriggerStore(t)}
	claimed, _, err := NewSealedTriggerStore(plain, NewTestSecretBackend(t).Store(t), nil).(business.TriggerScheduleClaimer).ClaimScheduleDue(context.Background(), "n-1", time.Now(), time.Now())
	require.ErrorIs(t, err, errTriggerStoreLacks)
	assert.False(t, claimed)
}

// A trigger whose configuration does not open is not loaded, so it does not fire, and
// nothing writes over what is stored. It does not hold back the others.
func TestSealedTriggerStore_UnopenableConfigurationFailsClosed(t *testing.T) {
	backend := NewTestSecretBackend(t)
	keys := queueKeysOf(t, backend.Store(t))
	otherKey := NewTestSecretBackend(t)
	require.NotEqual(t, keys.id, queueKeysOf(t, otherKey.Store(t)).id)
	for name, tc := range map[string]struct {
		node TestSecretBackend
		seal func(t *testing.T, record *business.TriggerRecord) *business.TriggerRecord
		log  string
	}{
		"sealed for another trigger": {backend, func(t *testing.T, r *business.TriggerRecord) *business.TriggerRecord {
			return sealTrigger(t, keys, r, "other")
		}, "failed authentication"},
		"moved to another tenant": {backend, func(t *testing.T, r *business.TriggerRecord) *business.TriggerRecord {
			moved := *r
			moved.ConfigPayload = []byte(strings.Replace(string(r.ConfigPayload), triggerTenant, "tenant-y", 1))
			require.NotEqual(t, r.ConfigPayload, moved.ConfigPayload)
			return sealTrigger(t, keys, &moved, r.ID)
		}, "of another tenant"},
		"damaged, without the marker for an older build": {backend, func(_ *testing.T, r *business.TriggerRecord) *business.TriggerRecord {
			r.ConfigPayload = []byte(business.SealedTriggerConfigPrefix + `{"v":1}}`)
			return r
		}, "unsupported sealed entry"},
		"damaged, with a configuration beside it": {backend, func(_ *testing.T, r *business.TriggerRecord) *business.TriggerRecord {
			r.ConfigPayload = []byte(business.SealedTriggerConfigPrefix + `{"v":1},` + string(r.ConfigPayload[1:]))
			return r
		}, "unsupported sealed entry"},
		"sealed under another key": {otherKey, func(t *testing.T, r *business.TriggerRecord) *business.TriggerRecord {
			return sealTrigger(t, keys, r, r.ID)
		}, "sealed under another key"},
		"node lost the key file": {backend.WithoutKeyFile(t), func(t *testing.T, r *business.TriggerRecord) *business.TriggerRecord {
			return sealTrigger(t, keys, r, r.ID)
		}, "cannot load the key"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := triggerContext()
			raw, value := newSQLiteTriggerStore(t), randomValue(t)
			require.NoError(t, raw.StoreTrigger(ctx, tc.seal(t, triggerRecord("sealed", value))))
			require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("other", value)))
			before, err := raw.GetTrigger(ctx, "sealed")
			require.NoError(t, err)
			logger, logged := captureLogger(t)
			manager := startTriggerManager(t, NewSealedTriggerStore(raw, tc.node.Store(t), logger))

			_, err = manager.LoadTriggerForFire(ctx, "sealed")
			require.Error(t, err, "it cannot fire")
			assert.NotContains(t, err.Error(), value)
			_, err = manager.GetTrigger(ctx, "sealed")
			require.Error(t, err)
			require.Error(t, manager.RecordTriggerFire(ctx, "sealed", workflowtrigger.FireRecord{At: time.Now().UTC(), Outcome: "refused"}, nil))
			require.Error(t, manager.DisableTrigger(ctx, "sealed"))
			other, err := manager.GetTrigger(ctx, "other")
			require.NoError(t, err)
			assert.Equal(t, value, other.Variables["param_token"])

			after, err := raw.GetTrigger(ctx, "sealed")
			require.NoError(t, err)
			assert.Equal(t, before, after, "the stored record is as before")
			assert.Equal(t, 1, strings.Count(logged(), tc.log), "logged once, not once per read")
			assert.NotContains(t, logged(), value)
		})
	}
}

// goldenSealedTrigger is the stored configuration of the trigger "trigger-golden",
// encrypted with the key of goldenSecretStore.
const goldenSealedTrigger = `{"cfgms_sealed_trigger_config":{"v":1,"kid":"3287bd6148cd1ef0","nonce":"XQU9cS8obc6DRPmm","ciphertext":"OtXtpbbwofEJNwzLm05RYEORa3V3zBFeF5EBgCNzCZ7t/gl8PXHSEIxiKJHmf9o0AMF5uw/R+t1xug0YGEfWOLEQSwvdFiNRGuUfXX2E8vpz81wj0FoStw1s8Ux5rL19HO/IN0vugwEMBSD24mp4TGbDHv8tBIfWdjbf+1K4ipq7vxrD4Qhgms5oNsRPeptBg3xc/lX2mhRV9ZEalhz6z4/slQ1220xM8qq1STB9sKL5KLcQ75x+dYXGtcVUJ44M72Q0aFmngW8WXevaelGHL5QY7FYPSy2ZY0wTM60ArS8tXPOfQke1vWl9jfehYoDKB+30KTA5iEMWenUhXSGw17Rg6DqmEGdeCNzHxfqkdt4MMZgVeEGDi9u36ZNmEUYbL2S0HHvMFhSXUDo="},"path":0}`

// The stored form is a contract between versions: a node must open what another
// version stored, and a version that does not know the form must fail to decode it.
func TestSealedTriggerStore_StoredFormIsFixed(t *testing.T) {
	ctx := triggerContext()
	raw := newSQLiteTriggerStore(t)
	record := triggerRecord("trigger-golden", "")
	record.ConfigPayload = []byte(goldenSealedTrigger)
	require.NoError(t, raw.StoreTrigger(ctx, record))

	got, err := startTriggerManager(t, NewSealedTriggerStore(raw, goldenSecretStore(t), nil)).GetTrigger(ctx, "trigger-golden")
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"param_token": "golden"}, got.Variables)

	_, err = startTriggerManager(t, raw).LoadTriggerForFire(ctx, "trigger-golden")
	require.ErrorContains(t, err, "failed to unmarshal config payload")
}

// A trigger that is loaded and then changes to a configuration that does not open is
// taken out of service.
func TestSealedTriggerStore_LoadedTriggerThatNoLongerOpensIsStopped(t *testing.T) {
	ctx := triggerContext()
	raw, secrets := newSQLiteTriggerStore(t), NewTestSecretBackend(t).Store(t)
	require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("a", "value")))
	manager := startTriggerManager(t, NewSealedTriggerStore(raw, secrets, nil))
	got, err := manager.GetTrigger(ctx, "a")
	require.NoError(t, err)
	require.Equal(t, workflowtrigger.TriggerStatusActive, got.Status)

	require.NoError(t, raw.StoreTrigger(ctx, sealTrigger(t, queueKeysOf(t, secrets), triggerRecord("a", "value"), "b")))

	got, err = manager.GetTrigger(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, workflowtrigger.TriggerStatusError, got.Status)
	_, err = manager.LoadTriggerForFire(ctx, "a")
	assert.Error(t, err)
}

// A configuration that opens again and then breaks again is logged again.
func TestSealedTriggerStore_EachFailureIsLogged(t *testing.T) {
	ctx := triggerContext()
	secrets := NewTestSecretBackend(t).Store(t)
	keys := queueKeysOf(t, secrets)
	logger, logged := captureLogger(t)
	store, ok := NewSealedTriggerStore(newSQLiteTriggerStore(t), secrets, logger).(*sealedTriggerStore)
	require.True(t, ok)
	for _, sealedFor := range []string{"b", "b", "a", "b"} {
		store.openConfigs(ctx, sealTrigger(t, keys, triggerRecord("a", "value"), sealedFor))
	}
	assert.Equal(t, 2, strings.Count(logged(), "does not open"))
}

// A node without the key opens the triggers once the key is there, without a restart. A
// canceled request does not leave a failed key load behind.
func TestSealedTriggerStore_KeyThatArrivesLater(t *testing.T) {
	ctx := triggerContext()
	raw, secrets := newSQLiteTriggerStore(t), NewTestSecretBackend(t).Store(t)
	record := triggerRecord("trigger-golden", "")
	record.ConfigPayload = []byte(goldenSealedTrigger)
	require.NoError(t, raw.StoreTrigger(ctx, record))
	logger, logged := captureLogger(t)
	store, ok := NewSealedTriggerStore(raw, secrets, logger).(*sealedTriggerStore)
	require.True(t, ok)
	for range 2 {
		got, err := store.GetTrigger(ctx, "trigger-golden")
		require.NoError(t, err)
		require.Equal(t, unopenableConfig, string(got.ConfigPayload))
		damaged := triggerRecord("damaged", "")
		damaged.ConfigPayload = []byte(business.SealedTriggerConfigPrefix + `null}`)
		store.openConfigs(ctx, damaged)
		require.Equal(t, unopenableConfig, string(damaged.ConfigPayload))
	}
	assert.Equal(t, 1, strings.Count(logged(), "cannot load the key"))
	assert.NotContains(t, logged(), "available again")

	storeGoldenSecret(t, secrets)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	store.openConfigs(canceled, record)

	assert.Contains(t, string(record.ConfigPayload), `"param_token":"golden"`)
	assert.Contains(t, logged(), "the key is available again")
}

func TestNewSealedTriggerStore_NoStore(t *testing.T) {
	assert.Nil(t, NewSealedTriggerStore(nil, nil, nil))
}
