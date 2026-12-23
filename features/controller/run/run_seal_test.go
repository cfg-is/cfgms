// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// openSealedRunStore returns the run store of a single-node controller. raw is the
// store underneath, which returns the columns as they are stored.
func openSealedRunStore(t *testing.T, secrets secretsif.SecretStore) (sealed RunStore, raw *RunStoreSQL) {
	t.Helper()
	raw, _ = newFileRunStore(t)
	require.NoError(t, raw.Init(context.Background()))
	return NewSealedRunStoreSQL(raw, secrets, logging.NewNoopLogger()), raw
}

func commandRun(runID, text string, status RunStatus) *RunRecord {
	now := time.Now().UTC().Truncate(time.Second)
	return &RunRecord{
		RunID: runID, TenantID: "tenant-x", CreatedBy: "admin", CreatedAt: now,
		Status: status, InlineContent: text, Shell: "bash", JobCount: 1,
	}
}

// Every node reads an encrypted command text before any version writes one, and
// stores its own in the form the previous version reads.
func TestSealedRunStore_ReadsAnEncryptedTextAndWritesTheEarlierForm(t *testing.T) {
	secrets := NewTestSecretBackend(t).Store(t)
	single, raw := openSealedRunStore(t, secrets)
	stores := map[string]func(t *testing.T) (store, previous RunStore){
		"single node": func(*testing.T) (RunStore, RunStore) { return single, raw },
		"cluster": func(t *testing.T) (RunStore, RunStore) {
			shared := newTestClusterStorage(t).GetScriptRunStore()
			return NewSharedRunStore(shared, secrets, logging.NewNoopLogger()), &sharedRunStore{store: shared}
		},
	}
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			store, previous := open(t)
			tenant, sealedID, writtenID := "tenant-"+randomValue(t), "run-sealed-"+randomValue(t), "run-written-"+randomValue(t)
			text, err := queueKeysOf(t, secrets).sealRunText(sealedID, tenant, "echo sealed")
			require.NoError(t, err)
			record := commandRun(sealedID, text, RunStatusCompleted)
			record.TenantID = tenant
			require.NoError(t, previous.CreateRun(record))
			record = commandRun(writtenID, "echo written", RunStatusRunning)
			record.TenantID = tenant
			require.NoError(t, store.CreateRun(record))

			want := map[string]string{sealedID: "echo sealed", writtenID: "echo written"}
			for runID, text := range want {
				got, err := store.GetRun(runID)
				require.NoError(t, err)
				assert.Equal(t, text, got.InlineContent)
			}
			runs, err := store.ListRuns(tenant, 10, 0)
			require.NoError(t, err)
			require.Len(t, runs, 2)
			for _, r := range runs {
				assert.Equal(t, want[r.RunID], r.InlineContent)
			}
			got, err := previous.GetRun(writtenID)
			require.NoError(t, err)
			assert.Equal(t, "echo written", got.InlineContent, "the previous version reads it")
		})
	}
}

// A text that was copied to another run does not open there, and the run itself
// stays readable.
func TestSealedRunStore_TextOfAnotherRunDoesNotOpen(t *testing.T) {
	secrets := NewTestSecretBackend(t).Store(t)
	store, raw := openSealedRunStore(t, secrets)
	text, err := queueKeysOf(t, secrets).sealRunText("run-a", "tenant-x", "echo a")
	require.NoError(t, err)
	require.NoError(t, raw.CreateRun(commandRun("run-b", text, RunStatusCompleted)))

	got, err := store.GetRun("run-b")
	require.NoError(t, err)
	assert.Equal(t, text, got.InlineContent, "it is shown as stored")
	assert.Equal(t, RunStatusCompleted, got.Status)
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
			store := NewSealedRunStoreSQL(raw, secrets, logger)
			want := map[string]string{"run-plain": "echo b"}
			require.NoError(t, store.CreateRun(commandRun("run-plain", "echo b", RunStatusRunning)))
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
	store, raw := openSealedRunStore(t, NewTestSecretBackend(t).Store(t))
	for i, text := range []string{sealedRunTextPrefix + `1}; echo shown`, sealedRunTextPrefix + `{"v":1,"kid":"x"}}`} {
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
	_, created, err := secrets.CompareAndSwapSecret(context.Background(), testSealingKeyRef, 0, &secretsif.SecretRequest{
		TenantID: "system/execution-queue", Key: "sealing-key", CreatedBy: "test",
		Value: base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
	})
	require.NoError(t, err)
	require.True(t, created)
	return secrets
}

const goldenSealedRunText = `{"cfgms_sealed_run_text":{"v":1,"kid":"3287bd6148cd1ef0","nonce":"+70fjMQIvBJb3+6c","ciphertext":"AvCYdD4YY4kaOOcSn08b6mpi796BcdLpyVPy"}}`

// The stored form is a contract between versions: a node must open what another
// version stored.
func TestSealedRunStore_StoredFormIsFixed(t *testing.T) {
	store, raw := openSealedRunStore(t, goldenSecretStore(t))
	require.NoError(t, raw.CreateRun(commandRun("run-golden", goldenSealedRunText, RunStatusCompleted)))
	got, err := store.GetRun("run-golden")
	require.NoError(t, err)
	assert.Equal(t, "echo golden", got.InlineContent)
}
