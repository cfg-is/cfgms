// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"database/sql"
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
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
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

// openTriggerStore returns raw as the controller wraps it. Its background conversion
// ends before raw is closed.
func openTriggerStore(t *testing.T, raw business.TriggerStore, secrets secretsif.SecretStore, logger logging.Logger, pace conversionPace) *sealedTriggerStore {
	t.Helper()
	store := newSealedTriggerStore(raw, secrets, logger, pace)
	t.Cleanup(func() { StopTriggerConversion(store) })
	return store
}

// quickPace makes the background conversion look again at once.
var quickPace = conversionPace{rest: 10 * time.Millisecond, retry: 10 * time.Millisecond}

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
		store := openTriggerStore(t, raw, secrets, nil, defaultConversionPace)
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
		store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
		inserted, err := store.InsertTrigger(ctx, triggerRecord("a", "one"))
		require.NoError(t, err)
		require.True(t, inserted)
		inserted, err = store.InsertTrigger(ctx, triggerRecord("a", "two"))
		require.NoError(t, err)
		assert.False(t, inserted)

		stored, err := store.GetTrigger(ctx, "a")
		require.NoError(t, err)
		changed := triggerRecord("a", "three")
		written, err := store.StoreTriggerIfUnchanged(ctx, changed, stored.UpdatedAt)
		require.NoError(t, err)
		assert.True(t, written)
		written, err = store.StoreTriggerIfUnchanged(ctx, triggerRecord("a", "four"), stored.UpdatedAt)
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
		require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("n-1", "one")))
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
			manager := startTriggerManager(t, openTriggerStore(t, raw, tc.node.Store(t), logger, defaultConversionPace))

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

	got, err := startTriggerManager(t, openTriggerStore(t, raw, goldenSecretStore(t), nil, defaultConversionPace)).GetTrigger(ctx, "trigger-golden")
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
	manager := startTriggerManager(t, openTriggerStore(t, raw, secrets, nil, defaultConversionPace))
	got, err := manager.GetTrigger(ctx, "a")
	require.NoError(t, err)
	require.Equal(t, workflowtrigger.TriggerStatusActive, got.Status)

	require.NoError(t, raw.StoreTrigger(ctx, sealTrigger(t, queueKeysOf(t, secrets), triggerRecord("a", "value"), "b")))

	got, err = manager.GetTrigger(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, workflowtrigger.TriggerStatusError, got.Status)
	_, err = manager.LoadTriggerForFire(ctx, "a")
	assert.Error(t, err)

	other := startTriggerManager(t, openTriggerStore(t, raw, secrets, nil, defaultConversionPace))
	require.Error(t, other.DeleteTrigger(ctx, "a"), "a node that has not loaded it")
	_, err = raw.GetTrigger(ctx, "a")
	require.NoError(t, err)
	require.NoError(t, manager.DeleteTrigger(ctx, "a"), "the node that loaded it")
	_, err = raw.GetTrigger(ctx, "a")
	require.ErrorIs(t, err, business.ErrTriggerNotFound)
}

// A configuration that opens again and then breaks again is logged again.
func TestSealedTriggerStore_EachFailureIsLogged(t *testing.T) {
	ctx := triggerContext()
	secrets := NewTestSecretBackend(t).Store(t)
	keys := queueKeysOf(t, secrets)
	logger, logged := captureLogger(t)
	store := openTriggerStore(t, newSQLiteTriggerStore(t), secrets, logger, defaultConversionPace)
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
	store := openTriggerStore(t, raw, secrets, logger, defaultConversionPace)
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

// rawTrigger returns the stored record of the trigger with every column as the store
// holds it, and the same as text.
func rawTrigger(t *testing.T, raw business.TriggerStore, id string) (*business.TriggerRecord, string) {
	t.Helper()
	record, err := raw.GetTrigger(context.Background(), id)
	require.NoError(t, err)
	return record, fmt.Sprintf("%+v config=%s", *record, record.ConfigPayload)
}

// requireStoredEncrypted fails when a column of the stored trigger holds value.
func requireStoredEncrypted(t *testing.T, raw business.TriggerStore, id, value, step string) {
	t.Helper()
	record, row := rawTrigger(t, raw, id)
	require.True(t, isSealedConfig(record.ConfigPayload), step)
	require.NotContains(t, row, value, step)
}

// storeOlderForm stores the record of the trigger as a node that writes the older form.
func storeOlderForm(t *testing.T, raw business.TriggerStore, record *business.TriggerRecord, value string) {
	t.Helper()
	require.NoError(t, raw.StoreTrigger(context.Background(), record))
	_, row := rawTrigger(t, raw, record.ID)
	require.Contains(t, row, value)
}

// Every write of the trigger manager stores the configuration encrypted, and the
// manager returns it unchanged.
func TestSealedTriggerStore_EveryWriteOfTheManagerIsEncrypted(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := triggerContext()
		value := randomValue(t)
		store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
		StopTriggerConversion(store) // only the writes encrypt in this test
		manager := startTriggerManager(t, store)
		check := func(id, step string) {
			t.Helper()
			requireStoredEncrypted(t, raw, id, value, step)
			got, err := manager.LoadTriggerForFire(ctx, id)
			require.NoError(t, err, step)
			assert.Equal(t, map[string]interface{}{"param_token": value}, got.Variables, step)
		}
		// olderForm puts the stored trigger back in the older form, so that the next check
		// shows what the write in between did.
		olderForm := func(id string) {
			t.Helper()
			record, err := store.GetTrigger(ctx, id)
			require.NoError(t, err)
			storeOlderForm(t, raw, record, value)
		}
		newTrigger := func(description string) *workflowtrigger.Trigger {
			return &workflowtrigger.Trigger{
				ID: "made", Name: "made", Description: description, Type: workflowtrigger.TriggerTypeSchedule,
				WorkflowName: "wf", Variables: map[string]interface{}{"param_token": value},
				Schedule: &workflowtrigger.ScheduleConfig{CronExpression: "0 2 * * *", Enabled: true},
			}
		}

		require.NoError(t, manager.CreateTrigger(ctx, newTrigger("first")))
		check("made", "create")
		created, err := raw.GetTrigger(ctx, "made")
		require.NoError(t, err)
		got, err := manager.GetTrigger(ctx, "made")
		require.NoError(t, err)
		assert.True(t, created.UpdatedAt.Equal(got.UpdatedAt), "the manager has the stored time")

		require.NoError(t, manager.UpdateTrigger(ctx, newTrigger("second")))
		check("made", "update")

		olderForm("made")
		require.NoError(t, manager.RecordTriggerFire(ctx, "made",
			workflowtrigger.FireRecord{At: time.Now().UTC(), Outcome: workflowtrigger.FireOutcomeRefused, Reason: "test"}, nil))
		check("made", "fire recorded")

		require.NoError(t, manager.DisableTrigger(ctx, "made"))
		check("made", "disable")

		storeOlderForm(t, raw, triggerRecord("owned", value), value)
		revoked, err := manager.RevokeTriggersOwnedBy(ctx, "alice", "bob")
		require.NoError(t, err)
		require.Len(t, revoked, 1)
		require.Equal(t, workflowtrigger.RevokeOutcomeRevoked, revoked[0].Outcome)
		check("owned", "revoke")
	})
}

// triggerWrites are the writes of a trigger store on an existing record.
var triggerWrites = map[string]func(ctx context.Context, s *sealedTriggerStore, r *business.TriggerRecord, stored time.Time) error{
	"store": func(ctx context.Context, s *sealedTriggerStore, r *business.TriggerRecord, _ time.Time) error {
		return s.StoreTrigger(ctx, r)
	},
	"store if unchanged": func(ctx context.Context, s *sealedTriggerStore, r *business.TriggerRecord, stored time.Time) error {
		_, err := s.StoreTriggerIfUnchanged(ctx, r, stored)
		return err
	},
	"update state": func(ctx context.Context, s *sealedTriggerStore, r *business.TriggerRecord, stored time.Time) error {
		_, err := s.UpdateTriggerState(ctx, r.ID, business.TriggerVersion{UpdatedAt: stored}, r.Status, r.ConfigPayload, time.Time{})
		return err
	},
	"insert": func(ctx context.Context, s *sealedTriggerStore, r *business.TriggerRecord, _ time.Time) error {
		r.ID = "new"
		_, err := s.InsertTrigger(ctx, r)
		return err
	},
}

// The caller's record keeps its configuration and gets the times the store set.
func TestSealedTriggerStore_WriteLeavesTheRecordAsTheStoreWould(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := context.Background()
		store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
		for _, name := range []string{"store", "store if unchanged", "insert"} {
			require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("a", "before")))
			before, _ := rawTrigger(t, raw, "a")
			record := triggerRecord("a", "after")
			require.NoError(t, triggerWrites[name](ctx, store, record, before.UpdatedAt), name)
			assert.Equal(t, triggerRecord("a", "after").ConfigPayload, record.ConfigPayload, name)
			after, _ := rawTrigger(t, raw, record.ID)
			require.True(t, isSealedConfig(after.ConfigPayload), name)
			assert.True(t, after.UpdatedAt.Equal(record.UpdatedAt), "%s: %s, %s", name, after.UpdatedAt, record.UpdatedAt)
			if name == "store" {
				assert.False(t, record.CreatedAt.IsZero(), "this write does not report the stored value")
				continue
			}
			assert.WithinDuration(t, after.CreatedAt, record.CreatedAt, time.Microsecond, name)
		}
	})
}

// A state write that expects a configuration applies while the stored one, in either form,
// still opens to it.
func TestSealedTriggerStore_StateWriteComparesTheOpenedConfiguration(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := context.Background()
		store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
		StopTriggerConversion(store)
		write := func(expected business.TriggerVersion, value string) bool {
			t.Helper()
			written, err := store.UpdateTriggerState(ctx, "a", expected, "active", triggerRecord("a", value).ConfigPayload, time.Time{})
			require.NoError(t, err)
			return written
		}
		read := func() business.TriggerVersion {
			t.Helper()
			record, err := store.GetTrigger(ctx, "a")
			require.NoError(t, err)
			return business.TriggerVersion{UpdatedAt: record.UpdatedAt, ConfigPayload: record.ConfigPayload}
		}
		storeOlderForm(t, raw, triggerRecord("a", "first"), "first")
		first := read()
		require.NoError(t, store.convertConfigs(ctx))
		require.True(t, write(first, "second"), "the conversion does not change the configuration")
		assert.False(t, write(first, "third"))
		second := read()
		assert.Equal(t, triggerRecord("a", "second").ConfigPayload, second.ConfigPayload)
		require.True(t, write(second, "third"))
		require.NoError(t, store.DeleteTrigger(ctx, "a"))
		assert.False(t, write(second, "fourth"))
	})
}

// requireWritesRefused runs every write of record against a store that must refuse it.
func requireWritesRefused(t *testing.T, raw business.TriggerStore, store *sealedTriggerStore, record *business.TriggerRecord, value string, names ...string) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, raw.StoreTrigger(ctx, triggerRecord(record.ID, "before")))
	StopTriggerConversion(store)
	before, _ := rawTrigger(t, raw, record.ID)
	for _, name := range names {
		written := *record
		err := triggerWrites[name](ctx, store, &written, before.UpdatedAt)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), value, name)
		written.ID = record.ID
		assert.Equal(t, *record, written, "%s: the caller's record is not changed", name)
		stored, err := raw.ListTriggers(ctx, business.TriggerStoreFilter{})
		require.NoError(t, err)
		require.Len(t, stored, 1, name)
		assert.Equal(t, before, stored[0], "%s: nothing is stored", name)
	}
}

func TestSealedTriggerStore_NothingIsStoredWithoutTheKey(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		value := randomValue(t)
		logger, logged := captureLogger(t)
		store := openTriggerStore(t, raw, nil, logger, defaultConversionPace)
		requireWritesRefused(t, raw, store, triggerRecord("a", value), value, "store", "store if unchanged", "update state", "insert")
		_, err := store.UpdateTriggerState(context.Background(), "a", business.TriggerVersion{UpdatedAt: time.Now()}, "active", triggerRecord("a", value).ConfigPayload, time.Time{})
		require.ErrorIs(t, err, errQueueKeyUnavailable)
		require.ErrorIs(t, store.convertConfigs(context.Background()), errQueueKeyUnavailable)
		assert.NotContains(t, logged(), value)
	})
}

// What does not open, and what would not open once it is encrypted, is not stored.
func TestSealedTriggerStore_PayloadThatIsNoConfigurationIsRefused(t *testing.T) {
	all := []string{"store", "store if unchanged", "update state", "insert"}
	value := randomValue(t)
	for name, tc := range map[string]struct {
		payload string
		writes  []string
	}{
		"did not open":      {unopenableConfig, all},
		"encrypted already": {goldenSealedTrigger, all},
		"of another tenant": {strings.Replace(string(triggerRecord("a", value).ConfigPayload), triggerTenant, "tenant-y", 1),
			[]string{"store", "store if unchanged", "insert"}},
	} {
		t.Run(name, func(t *testing.T) {
			raw := newSQLiteTriggerStore(t)
			store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
			record := triggerRecord("a", value)
			record.ConfigPayload = []byte(tc.payload)
			requireWritesRefused(t, raw, store, record, value, tc.writes...)
		})
	}
}

// A trigger without a configuration needs no key.
func TestSealedTriggerStore_EmptyConfigurationIsStoredAsItIs(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := context.Background()
		store := openTriggerStore(t, raw, nil, nil, defaultConversionPace)
		record := triggerRecord("a", "")
		record.ConfigPayload = nil
		require.NoError(t, store.StoreTrigger(ctx, record))
		require.NoError(t, store.convertConfigs(ctx), "there is nothing to convert")
		got, err := store.GetTrigger(ctx, "a")
		require.NoError(t, err)
		assert.Empty(t, got.ConfigPayload)
		require.Error(t, store.StoreTrigger(ctx, nil))
	})
}

// A wrapped store without the upgrade capability is given encrypted configurations only.
func TestSealedTriggerStore_StoreWithoutUpgradeCapability(t *testing.T) {
	ctx := context.Background()
	raw, value := newSQLiteTriggerStore(t), randomValue(t)
	store := openTriggerStore(t, struct{ business.TriggerStore }{raw}, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
	require.NoError(t, store.StoreTrigger(ctx, triggerRecord("a", value)))
	requireStoredEncrypted(t, raw, "a", value, "store")
	require.NoError(t, store.convertConfigs(ctx))
	for _, name := range []string{"store if unchanged", "update state", "insert"} {
		require.ErrorIs(t, triggerWrites[name](ctx, store, triggerRecord("a", value), time.Now()), errTriggerStoreLacks, name)
	}
}

// The configurations stored in the older form are encrypted in the background, those of
// inactive and stopped triggers included. Nothing else of a record changes, and the
// trigger loads and fires as before. There are more of them than one page.
func TestSealedTriggerStore_StoredConfigurationsAreEncrypted(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := triggerContext()
		value := randomValue(t)
		before := map[string]*business.TriggerRecord{}
		add := func(record *business.TriggerRecord) {
			storeOlderForm(t, raw, record, value)
			before[record.ID], _ = rawTrigger(t, raw, record.ID)
		}
		add(triggerRecord("active", value))
		inactive := triggerRecord("inactive", value)
		inactive.Status = "inactive"
		add(inactive)
		stopped := triggerRecord("stopped", value)
		stopped.Status = "inactive"
		stopped.ConfigPayload = []byte(strings.Replace(string(stopped.ConfigPayload), `"owner":"alice"`,
			`"owner":"alice","stopped":{"reason":"owner_deleted"}`, 1))
		add(stopped)
		webhook := triggerRecord("webhook", value)
		webhook.Type, webhook.WebhookPath, webhook.WebhookMethod = "webhook", "/hooks/a", []string{"POST"}
		webhook.BearerTokenRef, webhook.HMACSecretRef, webhook.APICredentialRef = "ref-bearer", "ref-hmac", "ref-api"
		webhook.BasicUsernameRef, webhook.BasicCredentialRef = "ref-user", "ref-pass"
		add(webhook)
		webhookOnly := triggerRecord("webhook-only", value)
		webhookOnly.ConfigPayload = fmt.Appendf(nil, `{"path":"/hooks/b","headers":{"X-Note":%q}}`, value)
		add(webhookOnly)
		for i := range conversionPageSize {
			add(triggerRecord(fmt.Sprintf("page-%03d", i), value))
		}

		store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
		require.Eventually(t, func() bool {
			left, err := raw.(business.TriggerConfigUpgradeStore).ListUnsealedConfigs(ctx, "", 1)
			return err == nil && len(left) == 0
		}, time.Minute, 20*time.Millisecond)

		for id, want := range before {
			requireStoredEncrypted(t, raw, id, value, id)
			got, err := store.GetTrigger(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, want, got, id)
		}
		manager := startTriggerManager(t, store)
		for _, id := range []string{"active", "inactive", "stopped", "page-007"} {
			got, err := manager.LoadTriggerForFire(ctx, id)
			require.NoError(t, err, id)
			assert.Equal(t, value, got.Variables["param_token"], id)
			assert.Equal(t, before[id].Status, string(got.Status), id)
			assert.Equal(t, id == "stopped", got.Stopped != nil, id)
			require.NoError(t, manager.RecordTriggerFire(ctx, id,
				workflowtrigger.FireRecord{At: time.Now().UTC(), Outcome: workflowtrigger.FireOutcomeRefused, Reason: "test"}, nil))
			requireStoredEncrypted(t, raw, id, value, id)
		}
	})
}

// A trigger that changed after the conversion read it keeps what was stored since.
func TestSealedTriggerStore_ConversionKeepsANewerConfiguration(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx := context.Background()
		upgrade := raw.(business.TriggerConfigUpgradeStore)
		store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
		StopTriggerConversion(store)
		allowed, err := upgrade.AllowSealedConfig(ctx)
		require.NoError(t, err)
		require.True(t, allowed)
		require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("a", "older")))
		listed, err := upgrade.ListUnsealedConfigs(ctx, "", 10)
		require.NoError(t, err)
		require.Len(t, listed, 1)

		for _, write := range []business.TriggerStore{raw, store} {
			require.NoError(t, write.StoreTrigger(ctx, triggerRecord("a", "newer")))
			before, _ := rawTrigger(t, raw, "a")
			require.NoError(t, store.convertConfig(ctx, upgrade, listed[0]))
			after, _ := rawTrigger(t, raw, "a")
			assert.Equal(t, before, after)
		}
		got, err := store.GetTrigger(ctx, "a")
		require.NoError(t, err)
		assert.Contains(t, string(got.ConfigPayload), "newer")
	})
}

// No configuration stays in the older form: also a damaged one and one of another tenant
// than its record's are encrypted. They do not open then, and the log names the trigger.
// The latter opens again for a controller that starts after the tenant was corrected.
func TestSealedTriggerStore_ConversionLeavesNoConfigurationOut(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		ctx, value, secrets := triggerContext(), randomValue(t), NewTestSecretBackend(t).Store(t)
		moved := triggerRecord("a-moved", value)
		moved.TenantID = "tenant-y"
		storeOlderForm(t, raw, moved, value)
		damaged := triggerRecord("a-damaged", value)
		damaged.ConfigPayload = damaged.ConfigPayload[:len(damaged.ConfigPayload)-1]
		storeOlderForm(t, raw, damaged, value)
		storeOlderForm(t, raw, triggerRecord("b", value), value)
		logger, logged := captureLogger(t)
		store := openTriggerStore(t, raw, secrets, logger, defaultConversionPace)
		StopTriggerConversion(store)
		require.NoError(t, store.convertConfigs(ctx))

		manager := startTriggerManager(t, store)
		for id, opens := range map[string]bool{"b": true, "a-damaged": false, "a-moved": false} {
			requireStoredEncrypted(t, raw, id, value, id)
			_, err := manager.LoadTriggerForFire(ctx, id)
			require.Equal(t, opens, err == nil, id)
		}
		assert.Contains(t, logged(), "a-damaged")
		assert.Contains(t, logged(), "a-moved")
		assert.NotContains(t, logged(), value)

		record, _ := rawTrigger(t, raw, "a-moved")
		record.TenantID = triggerTenant
		require.NoError(t, raw.StoreTrigger(ctx, record))
		restarted := startTriggerManager(t, openTriggerStore(t, raw, secrets, nil, defaultConversionPace))
		got, err := restarted.GetTrigger(ctx, "a-moved")
		require.NoError(t, err)
		assert.Equal(t, workflowtrigger.TriggerStatusActive, got.Status)
		assert.Equal(t, value, got.Variables["param_token"])
	})
}

// A configuration that cannot be replaced now is logged by trigger ID and does not hold
// back the ones behind it.
func TestSealedTriggerStore_FailingRecordDoesNotStopTheConversion(t *testing.T) {
	ctx, value := context.Background(), randomValue(t)
	path := filepath.Join(t.TempDir(), "business.db")
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	raw := sm.GetTriggerStore()
	storeOlderForm(t, raw, triggerRecord("a", value), value)
	storeOlderForm(t, raw, triggerRecord("b", value), value)
	runs, err := NewRunStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = runs.Close() })
	_, err = runs.db.Exec(`CREATE TRIGGER refuse BEFORE UPDATE OF payload ON triggers WHEN OLD.id = 'a'
		BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	require.NoError(t, err)

	store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
	StopTriggerConversion(store)
	err = store.convertConfigs(ctx)
	require.ErrorContains(t, err, "trigger a: ")
	assert.NotContains(t, err.Error(), value)
	requireStoredEncrypted(t, raw, "b", value, "the one behind it")
	_, err = runs.db.Exec(`DROP TRIGGER refuse`)
	require.NoError(t, err)
	require.NoError(t, store.convertConfigs(ctx))
	requireStoredEncrypted(t, raw, "a", value, "the next pass")
}

// A node that reads the encrypted form and writes the older one can put a trigger back
// into it. A later pass encrypts it again.
func TestSealedTriggerStore_WriteBackInTheOlderFormIsEncryptedLater(t *testing.T) {
	eachTriggerStore(t, func(t *testing.T, raw business.TriggerStore) {
		value := randomValue(t)
		store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, quickPace)
		require.NoError(t, store.StoreTrigger(context.Background(), triggerRecord("a", value)))
		for range 2 {
			require.NoError(t, raw.StoreTrigger(context.Background(), triggerRecord("a", value)))
			require.Eventually(t, func() bool {
				record, err := raw.GetTrigger(context.Background(), "a")
				return err == nil && isSealedConfig(record.ConfigPayload)
			}, 30*time.Second, 10*time.Millisecond)
			requireStoredEncrypted(t, raw, "a", value, "later pass")
		}
	})
}

// registerNode registers a live node of the schema version.
func registerNode(t *testing.T, db *sql.DB, schemaVersion int) {
	t.Helper()
	createNodeRegistry(t, db)
	_, err := db.Exec(`INSERT INTO cfgms_node_registry (node_id, address, version, schema_required)
		VALUES ('node-other', 'addr', 'test', $1)`, schemaVersion)
	require.NoError(t, err)
}

// While a node that does not read the encrypted form is live, this version writes the
// older one and converts nothing. Once that node is gone the background conversion goes
// on without a restart.
func TestSealedTriggerStore_OlderNodeKeepsTheOlderFormUntilItIsGone(t *testing.T) {
	ctx := triggerContext()
	dsn, value := newIsolatedDatabaseDSN(t), randomValue(t)
	db := openTestDB(t, dsn)
	registerNode(t, db, 3)
	raw := clusterStorageFor(t, dsn).GetTriggerStore()
	storeOlderForm(t, raw, triggerRecord("stored", value), value)
	logger, logged := captureLogger(t)
	store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), logger, quickPace)

	require.NoError(t, store.StoreTrigger(ctx, triggerRecord("written", value)))
	require.ErrorIs(t, openTriggerStore(t, raw, nil, nil, defaultConversionPace).
		StoreTrigger(ctx, triggerRecord("keyless", value)), errQueueKeyUnavailable)
	require.Eventually(t, func() bool { return strings.Contains(logged(), "is still running") }, 30*time.Second, 10*time.Millisecond)
	time.Sleep(20 * quickPace.retry) // several passes
	older := startTriggerManager(t, raw)
	for _, id := range []string{"stored", "written"} {
		got, err := older.LoadTriggerForFire(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, value, got.Variables["param_token"], "the older node reads %s", id)
	}
	assert.Equal(t, 1, strings.Count(logged(), "is still running"), "logged once, not once per pass")
	var floor int
	require.NoError(t, db.QueryRow(`SELECT min_node_version FROM cfgms_schema_version WHERE id = 1`).Scan(&floor))
	assert.Equal(t, 2, floor, "queue entries and command texts do not wait for the trigger configurations")

	_, err := db.Exec(`UPDATE cfgms_node_registry SET updated_at = now() - interval '10 minutes'`)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		for _, id := range []string{"stored", "written"} {
			record, err := raw.GetTrigger(ctx, id)
			if err != nil || !isSealedConfig(record.ConfigPayload) {
				return false
			}
		}
		return true
	}, 30*time.Second, 10*time.Millisecond)
	require.NoError(t, store.StoreTrigger(ctx, triggerRecord("later", value)))
	for _, id := range []string{"stored", "written", "later"} {
		requireStoredEncrypted(t, raw, id, value, id)
		got, err := store.GetTrigger(ctx, id)
		require.NoError(t, err)
		assert.Contains(t, string(got.ConfigPayload), value, id)
	}
	require.NoError(t, db.QueryRow(`SELECT min_node_version FROM cfgms_schema_version WHERE id = 1`).Scan(&floor))
	assert.Equal(t, 4, floor, "the version gate refuses a node that does not read them from here on")
	assert.NotContains(t, logged(), value)
}

// A node at schema version 4 reads the encrypted form, so it is written beside it.
func TestSealedTriggerStore_EncryptedFormIsWrittenBesideANodeThatReadsIt(t *testing.T) {
	dsn, value := newIsolatedDatabaseDSN(t), randomValue(t)
	registerNode(t, openTestDB(t, dsn), 4)
	raw := clusterStorageFor(t, dsn).GetTriggerStore()
	store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
	StopTriggerConversion(store)
	require.NoError(t, store.StoreTrigger(context.Background(), triggerRecord("a", value)))
	requireStoredEncrypted(t, raw, "a", value, "beside a version 4 node")
}

// Close ends the conversion and closes the wrapped store; StopTriggerConversion leaves
// the wrapped store to its owner.
func TestSealedTriggerStore_CloseAndStop(t *testing.T) {
	ctx := context.Background()
	raw := newSQLiteTriggerStore(t)
	store := NewSealedTriggerStore(raw, NewTestSecretBackend(t).Store(t), nil)
	for range 2 {
		StopTriggerConversion(store)
	}
	select {
	case <-store.(*sealedTriggerStore).conversion.done:
	default:
		t.Fatal("the conversion still runs")
	}
	require.NoError(t, store.StoreTrigger(ctx, triggerRecord("a", "value")), "the store stays usable")
	require.NoError(t, store.Close())
	_, err := raw.GetTrigger(ctx, "a")
	require.Error(t, err, "the wrapped store is closed")
	StopTriggerConversion(raw)
	StopTriggerConversion(nil)
}

// The run store of the same database file removes what replaced configurations leave in
// it. A replacement that comes while it does so is not lost.
func TestSealedTriggerStore_FileKeepsNothingOfReplacedConfigurations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "business.db")
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	value := strings.Repeat(randomValue(t), 200) // more than a page, which is left as free space
	raw := sm.GetTriggerStore()
	require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("a", value)))
	store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
	StopTriggerConversion(store)
	require.NoError(t, store.convertConfigs(ctx))
	runs, err := NewRunStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = runs.Close() })
	require.NoError(t, runs.Init(ctx))
	require.True(t, inFiles(t, path, value[:100]), "the bytes are still in free space")

	// Each trigger does what a replacement does, just before and just after the file is
	// compacted.
	const replacement = ` BEGIN
		INSERT INTO script_run_text_replaced (id) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM script_run_text_replaced);
		UPDATE script_run_text_erase SET compacted = 0;
	END`
	for _, event := range []string{
		`DELETE ON script_run_text_replaced`,
		`UPDATE ON script_run_text_erase WHEN NEW.compacted = 1`,
	} {
		_, err = runs.db.Exec(`CREATE TRIGGER meanwhile AFTER ` + event + replacement)
		require.NoError(t, err)
		require.ErrorIs(t, runs.eraseReplaced(ctx), errReplacedMeanwhile, event)
		require.False(t, compactedAsBool(t, runs), "the file is compacted again")
		_, err = runs.db.Exec(`DROP TRIGGER meanwhile`)
		require.NoError(t, err)
	}
	// The row stays for a controller that is started again.
	require.NoError(t, runs.Close())
	runs, err = NewRunStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = runs.Close() })
	require.NoError(t, runs.Init(ctx))
	require.False(t, compactedAsBool(t, runs))
	require.NoError(t, runs.eraseReplaced(ctx))
	assert.False(t, inFiles(t, path, value[:100]))
	var rows int
	require.NoError(t, runs.db.QueryRow(`SELECT count(*) FROM script_run_text_erase`).Scan(&rows))
	assert.Zero(t, rows, "nothing is left to do")
}

// A file that could not be compacted is compacted by the next controller.
func TestEraseReplaced_FailedCompactionStaysDue(t *testing.T) {
	ctx := context.Background()
	runs, path := newFileRunStore(t)
	require.NoError(t, runs.Init(ctx))
	value := strings.Repeat(randomValue(t), 200)
	require.NoError(t, runs.CreateRun(commandRun("run-a", value, RunStatusCompleted)))
	require.NoError(t, runs.ReplaceText(ctx, "run-a", value, business.SealedScriptRunTextPrefix+`{}}`))
	// VACUUM attaches a database of its own, and only that fails here.
	runs.db.SetMaxOpenConns(1)
	for i := range 10 {
		_, err := runs.db.Exec(fmt.Sprintf(`ATTACH ':memory:' AS other_%d`, i))
		require.NoError(t, err)
	}
	require.ErrorContains(t, runs.eraseReplaced(ctx), "too many attached databases")
	require.False(t, compactedAsBool(t, runs))
	require.NoError(t, runs.Close())
	require.True(t, inFiles(t, path, value[:100]), "the bytes are still in free space")

	runs, err := NewRunStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = runs.Close() })
	require.NoError(t, runs.Init(ctx))
	require.NoError(t, runs.eraseReplaced(ctx))
	assert.False(t, inFiles(t, path, value[:100]))
}

// compactedAsBool reads script_run_text_erase.compacted as the previous version does,
// which fails for any value but 0 and 1.
func compactedAsBool(t *testing.T, s *RunStoreSQL) bool {
	t.Helper()
	var compacted bool
	require.NoError(t, s.db.QueryRow(`SELECT compacted FROM script_run_text_erase`).Scan(&compacted))
	return compacted
}

// The previous version of the controller can be started on the file again. Whatever step
// this version stopped at, the previous one reads the row and finishes the work.
func TestEraseReplaced_PreviousVersionFinishesIt(t *testing.T) {
	ctx := context.Background()
	for name, stopAt := range map[string]string{
		"before the file is compacted": `DELETE ON script_run_text_replaced`,
		"after the file is compacted":  `UPDATE ON script_run_text_erase`,
		"before the row is removed":    `DELETE ON script_run_text_erase`,
	} {
		t.Run(name, func(t *testing.T) {
			runs, path := newFileRunStore(t)
			require.NoError(t, runs.Init(ctx))
			value := strings.Repeat(randomValue(t), 200)
			require.NoError(t, runs.CreateRun(commandRun("run-a", value, RunStatusCompleted)))
			require.NoError(t, runs.ReplaceText(ctx, "run-a", value, business.SealedScriptRunTextPrefix+`{}}`))
			_, err := runs.db.Exec(`CREATE TRIGGER stop BEFORE ` + stopAt + ` BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
			require.NoError(t, err)
			require.ErrorContains(t, runs.eraseReplaced(ctx), "stopped")
			_, err = runs.db.Exec(`DROP TRIGGER stop`)
			require.NoError(t, err)

			// The statements of the previous version.
			steps := []string{`PRAGMA wal_checkpoint(TRUNCATE)`, `DELETE FROM script_run_text_erase`}
			if !compactedAsBool(t, runs) {
				steps = append([]string{`VACUUM`, `UPDATE script_run_text_erase SET compacted = 1`}, steps...)
			}
			for _, step := range steps {
				_, err := runs.db.Exec(step)
				require.NoError(t, err, step)
			}
			assert.False(t, inFiles(t, path, value[:100]))
			require.NoError(t, runs.eraseReplaced(ctx), "this version finds nothing left to do")
		})
	}
}

// Every statement that replaces or deletes a configuration in the older form leaves the
// file to be compacted; one on an encrypted configuration does not.
func TestSealedTriggerStore_EveryReplacementOfTheOlderFormIsErased(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "business.db")
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	runs, err := NewRunStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = runs.Close() })
	raw := sm.GetTriggerStore()
	store := openTriggerStore(t, raw, NewTestSecretBackend(t).Store(t), nil, defaultConversionPace)
	StopTriggerConversion(store)
	due := func() bool {
		var rows int
		require.NoError(t, runs.db.QueryRow(`SELECT count(*) FROM script_run_text_erase, script_run_text_replaced
			WHERE compacted = 0`).Scan(&rows))
		_, err := runs.db.Exec(`DELETE FROM script_run_text_erase; DELETE FROM script_run_text_replaced`)
		require.NoError(t, err)
		return rows == 1
	}
	storedAt := func(id string) time.Time {
		record, err := raw.GetTrigger(ctx, id)
		require.NoError(t, err)
		return record.UpdatedAt
	}

	for name, write := range map[string]func(id string) error{
		"StoreTrigger": func(id string) error { return store.StoreTrigger(ctx, triggerRecord(id, "new")) },
		"StoreTriggerIfUnchanged": func(id string) error {
			_, err := store.StoreTriggerIfUnchanged(ctx, triggerRecord(id, "new"), storedAt(id))
			return err
		},
		"UpdateTriggerState": func(id string) error {
			_, err := store.UpdateTriggerState(ctx, id, business.TriggerVersion{UpdatedAt: storedAt(id)}, "inactive", triggerRecord(id, "new").ConfigPayload, time.Time{})
			return err
		},
		"conversion":    func(string) error { return store.convertConfigs(ctx) },
		"DeleteTrigger": func(id string) error { return store.DeleteTrigger(ctx, id) },
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, raw.StoreTrigger(ctx, triggerRecord("older", "old")))
			require.False(t, due(), "a new trigger replaces nothing")
			require.NoError(t, write("older"))
			assert.True(t, due())

			require.NoError(t, store.StoreTrigger(ctx, triggerRecord("encrypted", "old")))
			require.NoError(t, write("encrypted"))
			assert.False(t, due(), "nothing in the older form was replaced")
			_ = raw.DeleteTrigger(ctx, "older")
			_ = raw.DeleteTrigger(ctx, "encrypted")
			due()
		})
	}
}

// A trigger that this node cannot read is not reported as absent when it is deleted.
func TestSealedTriggerStore_DeleteOfAnUnreadableTriggerIsRefused(t *testing.T) {
	ctx := triggerContext()
	raw := newSQLiteTriggerStore(t)
	backend := NewTestSecretBackend(t)
	require.NoError(t, raw.StoreTrigger(ctx, sealTrigger(t, queueKeysOf(t, backend.Store(t)), triggerRecord("a", "value"), "a")))
	store := openTriggerStore(t, raw, backend.WithoutKeyFile(t).Store(t), nil, defaultConversionPace)
	manager := startTriggerManager(t, store)

	err := manager.DeleteTrigger(ctx, "a")
	require.ErrorContains(t, err, "cannot be read by this node")
	require.NotErrorIs(t, err, workflowtrigger.ErrTriggerNotFound)
	_, err = raw.GetTrigger(ctx, "a")
	require.NoError(t, err, "it is still stored")

	other := context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-y")
	require.ErrorIs(t, manager.DeleteTrigger(other, "a"), workflowtrigger.ErrTriggerNotFound, "another tenant learns nothing")
	require.ErrorIs(t, manager.DeleteTrigger(ctx, "absent"), workflowtrigger.ErrTriggerNotFound)
}

// `cfg migrate --provider secrets` copies what an unfiltered list returns. The key has to
// be part of it, or migrated triggers do not open.
func TestSealingKey_IsPartOfASecretsMigration(t *testing.T) {
	ctx := context.Background()
	secrets := NewTestSecretBackend(t).Store(t)
	queueKeysOf(t, secrets)
	listed, err := secrets.ListSecrets(ctx, &secretsif.SecretFilter{})
	require.NoError(t, err)
	names := make([]string, 0, len(listed))
	for _, meta := range listed {
		names = append(names, meta.TenantID+"/"+meta.Key)
	}
	assert.Contains(t, names, queueKeyTenant+"/"+queueKeyName)
}
