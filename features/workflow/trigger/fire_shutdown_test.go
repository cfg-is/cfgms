// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// narrowTriggerStore is a real sqlite trigger store seen through the plain TriggerStore
// interface only: it offers no conditional update (business.TriggerStateUpdater). When
// armed, its next GetTrigger signals entered and waits for gate.
type narrowTriggerStore struct {
	business.TriggerStore
	armed   atomic.Bool
	entered chan struct{}
	gate    chan struct{}
}

func (n *narrowTriggerStore) GetTrigger(ctx context.Context, id string) (*business.TriggerRecord, error) {
	if n.armed.CompareAndSwap(true, false) {
		close(n.entered)
		<-n.gate
	}
	return n.TriggerStore.GetTrigger(ctx, id)
}

func newNarrowStoreManager(t *testing.T, wt WorkflowTrigger) (*TriggerManagerImpl, *narrowTriggerStore) {
	t.Helper()
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "triggers.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	store := &narrowTriggerStore{TriggerStore: sm.GetTriggerStore(), entered: make(chan struct{}), gate: make(chan struct{})}
	_, hasUpdater := interface{}(store).(business.TriggerStateUpdater)
	require.False(t, hasUpdater, "the narrow store hides the conditional update")
	mgr := NewControllerTriggerManager(nil, wt)
	mgr.SetPersistence(store, newTestSecretStore(t))
	return mgr, store
}

// TestStop_ReturnsWithAWebhookFireInFlight: Stop does not hold the manager lock while
// the webhook handler waits for its in-flight fire, and the fire records its outcome.
func TestStop_ReturnsWithAWebhookFireInFlight(t *testing.T) {
	f := &Firer{}
	mgr, store := newNarrowStoreManager(t, firerWorkflowTrigger{f: f})
	f.Recorder = mgr
	require.NoError(t, mgr.Start(context.Background()))
	ctx := contextWithTenantAndPrincipal("tenant-s", "alice")
	require.NoError(t, mgr.CreateTrigger(ctx, &Trigger{ID: "s-1", Name: "s-1", Type: TriggerTypeWebhook, WorkflowName: "wf",
		WorkflowVersion: "1.0.0", Webhook: &WebhookConfig{Path: "/s-1", Enabled: true}}))

	store.armed.Store(true)
	_, err := mgr.webhookHandler.HandleWebhook(ctx, "s-1", []byte(`{}`), map[string]string{})
	require.NoError(t, err)
	<-store.entered // the fire is in flight, blocked in its store read

	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Stop(context.Background()) }()
	time.Sleep(50 * time.Millisecond) // let Stop reach the handler wait
	close(store.gate)
	select {
	case err := <-stopped:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return while a fire was in flight")
	}
	mgr.mutex.RLock()
	last := mgr.triggers["s-1"].LastFire
	mgr.mutex.RUnlock()
	require.NotNil(t, last, "the in-flight fire recorded its outcome")
	assert.Equal(t, FireReasonAuthorizationUnavailable, last.Reason)
}

// TestRecordTriggerFire_StoreWithoutConditionalUpdateWritesNothing: without the
// conditional update the fire record stays on this node: the stored record is not
// rewritten and a deleted record is not re-created.
func TestRecordTriggerFire_StoreWithoutConditionalUpdateWritesNothing(t *testing.T) {
	mgr, store := newNarrowStoreManager(t, NewTestWorkflowTrigger())
	ctx := contextWithTenantAndPrincipal("tenant-r", "alice")
	tr := manualTrigger("r-1")
	tr.WorkflowVersion = "1.0.0"
	require.NoError(t, mgr.CreateTrigger(ctx, tr))
	before, err := store.TriggerStore.GetTrigger(ctx, "r-1")
	require.NoError(t, err)

	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "r-1", fireRec(), nil))
	after, err := store.TriggerStore.GetTrigger(ctx, "r-1")
	require.NoError(t, err)
	assert.Equal(t, string(before.ConfigPayload), string(after.ConfigPayload), "nothing written to the store")
	assert.True(t, before.UpdatedAt.Equal(after.UpdatedAt))
	got, err := mgr.GetTrigger(ctx, "r-1")
	require.NoError(t, err)
	assert.NotNil(t, got.LastFire, "recorded on this node")

	require.NoError(t, store.DeleteTrigger(ctx, "r-1"))
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "r-1", fireRec(), nil))
	_, err = store.TriggerStore.GetTrigger(ctx, "r-1")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound)
}

// TestDisable_ClearsAStopSoAClaimKeepsItInactive: an admin's disable after a stop
// replaces the stop as the reason the trigger is inactive; the last fire stays.
func TestDisable_ClearsAStopSoAClaimKeepsItInactive(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	alice := contextWithTenantAndPrincipal("tenant-d", "alice")
	require.NoError(t, mgr.CreateTrigger(alice, scheduleTrigger("d-1")))
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "d-1", fireRec(),
		&StopRecord{Reason: FireReasonOwnerDisabled, At: time.Now().UTC(), DecidedOwner: "alice"}))

	require.NoError(t, mgr.DisableTrigger(alice, "d-1"))
	got, err := mgr.GetTrigger(alice, "d-1")
	require.NoError(t, err)
	assert.Nil(t, got.Stopped)
	assert.NotNil(t, got.LastFire)

	got, err = mgr.ClaimTrigger(contextWithTenantAndPrincipal("tenant-d", "bob"), "d-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusInactive, got.Status, "an admin's disable survives a claim")
}

// TestFireRecord_SinceCarriesARunOfTheSameOutcome: since is kept while outcome and reason
// repeat and restarts when they change.
func TestFireRecord_SinceCarriesARunOfTheSameOutcome(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	ctx := contextWithTenantAndPrincipal("tenant-q", "alice")
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("q-1")))
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	refused := func(at time.Time) FireRecord {
		return FireRecord{At: at, Outcome: FireOutcomeRefused, Reason: FireReasonOwnerDeleted}
	}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "q-1", refused(t0), nil))
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "q-1", refused(t0.Add(time.Minute)), nil))
	got, err := mgr.LoadTriggerForFire(context.Background(), "q-1")
	require.NoError(t, err)
	assert.True(t, got.LastFire.Since.Equal(t0))
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "q-1", fireRec(), nil))
	t1 := t0.Add(2 * time.Minute)
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "q-1", refused(t1), nil))
	got, err = mgr.LoadTriggerForFire(context.Background(), "q-1")
	require.NoError(t, err)
	assert.True(t, got.LastFire.Since.Equal(t1), "a new run of absences starts a new since")
}
