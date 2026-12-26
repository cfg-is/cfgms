// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func fireRec() FireRecord {
	return FireRecord{At: time.Now().UTC().Truncate(time.Second), Outcome: FireOutcomeStarted}
}

// TestRecordTriggerFire_DeletedOnAnotherNodeIsNotRecreated: node A records a fire of a
// trigger node B deleted; nothing is written and A forgets the trigger on its next load.
func TestRecordTriggerFire_DeletedOnAnotherNodeIsNotRecreated(t *testing.T) {
	a, b, _, store, _ := twoNodesWithStores(t, time.Hour)
	b.SetSetupAuthorizer(allowAllAuthorizer{})
	a.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(ctx, scheduleTrigger("d-1")))
	_, err := b.GetTrigger(ctx, "d-1")
	require.NoError(t, err)
	require.NoError(t, b.DeleteTrigger(ctx, "d-1"))

	require.NoError(t, a.RecordTriggerFire(context.Background(), "d-1", fireRec(), nil))
	_, err = store.GetTrigger(context.Background(), "d-1")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound, "a fire record never re-creates a deleted trigger")

	_, err = a.LoadTriggerForFire(context.Background(), "d-1")
	assert.ErrorIs(t, err, ErrTriggerGone)
	assert.False(t, scheduledFor(t, a, "d-1"), "the gone trigger is unregistered on the firing node")
}

// TestRecordTriggerFire_DisabledOnAnotherNodeStaysDisabled: a fire record written by a
// stale node keeps the status another node stored.
func TestRecordTriggerFire_DisabledOnAnotherNodeStaysDisabled(t *testing.T) {
	a, b, _, store, _ := twoNodesWithStores(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(ctx, scheduleTrigger("x-1")))
	_, err := b.GetTrigger(ctx, "x-1")
	require.NoError(t, err)
	require.NoError(t, b.DisableTrigger(ctx, "x-1"))

	require.NoError(t, a.RecordTriggerFire(context.Background(), "x-1", fireRec(), nil))
	rec, err := store.GetTrigger(context.Background(), "x-1")
	require.NoError(t, err)
	assert.Equal(t, string(TriggerStatusInactive), rec.Status)
	loaded, err := a.LoadTriggerForFire(context.Background(), "x-1")
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusInactive, loaded.Status, "the fire path sees the stored status")
	require.NotNil(t, loaded.LastFire)
}

// TestRecordTriggerFire_LeavesSecretsAndUpdatedAt: a plain fire record changes neither
// the credential references nor updated_at; a stop bumps updated_at and is applied only
// while the stored owner is the one the decision was made for.
func TestRecordTriggerFire_LeavesSecretsAndUpdatedAt(t *testing.T) {
	mgr, ts := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-w", "alice")
	require.NoError(t, mgr.CreateTrigger(ctx, &Trigger{ID: "w-1", Name: "w-1", Type: TriggerTypeWebhook, WorkflowName: "wf",
		WorkflowVersion: "1.0.0", Webhook: &WebhookConfig{Path: "/w-1", Authentication: &WebhookAuth{Type: WebhookAuthBearer, BearerToken: "tok"}}}))
	before, err := ts.GetTrigger(ctx, "w-1")
	require.NoError(t, err)

	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "w-1", fireRec(), nil))
	after, err := ts.GetTrigger(ctx, "w-1")
	require.NoError(t, err)
	assert.Equal(t, before.BearerTokenRef, after.BearerTokenRef)
	assert.True(t, before.UpdatedAt.Equal(after.UpdatedAt), "a fire record does not bump updated_at")
	assert.NotEqual(t, string(before.ConfigPayload), string(after.ConfigPayload))
	got, err := mgr.GetTrigger(ctx, "w-1")
	require.NoError(t, err)
	assert.Equal(t, "tok", got.Webhook.Authentication.BearerToken, "this node keeps its credentials")
	require.NotNil(t, got.LastFire)

	// A stop decided for another owner (claimed in between) is not applied.
	stop := &StopRecord{Reason: FireReasonOwnerDisabled, At: time.Now().UTC(), DecidedOwner: "mallory"}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "w-1", fireRec(), stop))
	got, err = mgr.GetTrigger(ctx, "w-1")
	require.NoError(t, err)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, TriggerStatusActive, got.Status)

	stop.DecidedOwner = "alice"
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "w-1", fireRec(), stop))
	stopped, err := ts.GetTrigger(ctx, "w-1")
	require.NoError(t, err)
	assert.Equal(t, string(TriggerStatusInactive), stopped.Status)
	assert.True(t, stopped.UpdatedAt.After(before.UpdatedAt), "a stop bumps updated_at")
	assert.Equal(t, before.BearerTokenRef, stopped.BearerTokenRef)
}

// TestRecordTriggerFire_StopAdvancesUpdatedAt: a stop stores an updated_at later than
// the stored one, even when the stored value is ahead of this node's clock, so other
// nodes' reconcile sees the stop.
func TestRecordTriggerFire_StopAdvancesUpdatedAt(t *testing.T) {
	mgr, ts := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-w", "alice")
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("s-1")))
	read, err := ts.GetTrigger(ctx, "s-1")
	require.NoError(t, err)
	updater, ok := ts.(business.TriggerStateUpdater)
	require.True(t, ok, "the SQLite trigger store updates conditionally")
	future := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	moved, err := updater.UpdateTriggerState(ctx, "s-1", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, read.Status, read.ConfigPayload, future)
	require.NoError(t, err)
	require.True(t, moved)

	stop := &StopRecord{Reason: FireReasonOwnerDisabled, At: time.Now().UTC(), DecidedOwner: "alice"}
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "s-1", fireRec(), stop))
	stopped, err := ts.GetTrigger(ctx, "s-1")
	require.NoError(t, err)
	assert.Equal(t, string(TriggerStatusInactive), stopped.Status)
	assert.True(t, stopped.UpdatedAt.After(future), "updated_at %s must be after the stored %s", stopped.UpdatedAt, future)
}

// TestNoSetupAuthorizer_TriggerHasNoOwner: a manager without a set-up authorizer stores
// a create with no owner, no authorization record and no pinned content, whatever the
// context or body say, and refuses every claim.
func TestNoSetupAuthorizer_TriggerHasNoOwner(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	ctx := contextWithTenantAndPrincipal("tenant-n", "alice")
	body := manualTrigger("na-1")
	body.WorkflowVersion = "1.0.0"
	body.Owner, body.WorkflowHash, body.AuthorizedBy = "mallory", "forged-hash", "mallory"
	require.NoError(t, mgr.CreateTrigger(ctx, body))
	got, err := mgr.GetTrigger(ctx, "na-1")
	require.NoError(t, err)
	assert.Empty(t, got.Owner)
	assert.Empty(t, got.AuthorizedBy)
	assert.Empty(t, got.WorkflowHash)
	assert.Contains(t, got.Attention, AttentionOwnerUnknown)
	_, err = mgr.ClaimTrigger(ctx, "na-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	assert.ErrorIs(t, err, ErrSetupForbidden)
}

// TestClaim_InheritsNothingAndReactivatesOnlyAStop covers the claim rules: a version is
// required, scope and authority reset, the authorization record is the claimant's, a
// stopped trigger becomes active and an admin-disabled one stays inactive.
func TestClaim_InheritsNothingAndReactivatesOnlyAStop(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	alice := contextWithTenantAndPrincipal("tenant-c", "alice")
	bob := contextWithTenantAndPrincipal("tenant-c", "bob")
	tr := scheduleTrigger("c-1")
	tr.Scope = &TriggerScope{Mode: ScopeModeClients}
	require.NoError(t, mgr.CreateTrigger(alice, tr))

	_, err := mgr.ClaimTrigger(bob, "c-1", nil)
	var se *SetupError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "not_pinned", se.Reason)
	assert.ErrorIs(t, err, ErrSetupInvalid)

	before := time.Now()
	got, err := mgr.ClaimTrigger(bob, "c-1", &ClaimRequest{WorkflowVersion: "2.0.0"})
	require.NoError(t, err)
	assert.Equal(t, ScopeModeOwn, got.Scope.Mode, "the previous owner's scope is not inherited")
	assert.Equal(t, AuthorityOwner, got.Authority.Kind)
	assert.Equal(t, "bob", got.AuthorizedBy)
	assert.False(t, got.AuthorizedAt.Before(before))
	assert.Equal(t, "2.0.0", got.WorkflowVersion)

	// Stopped by a fire: the claim re-arms it.
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "c-1", fireRec(),
		&StopRecord{Reason: FireReasonOwnerDisabled, At: time.Now().UTC(), DecidedOwner: "bob"}))
	got, err = mgr.ClaimTrigger(alice, "c-1", &ClaimRequest{WorkflowVersion: "2.0.0"})
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusActive, got.Status)
	assert.Nil(t, got.Stopped)
	assert.True(t, scheduledFor(t, mgr, "c-1"))

	// Disabled by an admin: the claim keeps it inactive.
	require.NoError(t, mgr.DisableTrigger(alice, "c-1"))
	got, err = mgr.ClaimTrigger(bob, "c-1", &ClaimRequest{WorkflowVersion: "2.0.0"})
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusInactive, got.Status)
}

// TestUpdate_WorkflowNameChangeIsASetupChange: renaming the workflow re-authorizes the
// trigger.
func TestUpdate_WorkflowNameChangeIsASetupChange(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-u", "alice")
	tr := manualTrigger("u-1")
	tr.WorkflowVersion = "1.0.0"
	require.NoError(t, mgr.CreateTrigger(ctx, tr))
	first, err := mgr.GetTrigger(ctx, "u-1")
	require.NoError(t, err)

	same := manualTrigger("u-1")
	same.WorkflowVersion = "1.0.0"
	require.NoError(t, mgr.UpdateTrigger(ctx, same))
	got, err := mgr.GetTrigger(ctx, "u-1")
	require.NoError(t, err)
	assert.True(t, got.AuthorizedAt.Equal(first.AuthorizedAt), "an unchanged set-up keeps its authorization record")

	renamed := manualTrigger("u-1")
	renamed.WorkflowName = "other-wf"
	renamed.WorkflowVersion = "1.0.0"
	require.NoError(t, mgr.UpdateTrigger(ctx, renamed))
	got, err = mgr.GetTrigger(ctx, "u-1")
	require.NoError(t, err)
	assert.True(t, got.AuthorizedAt.After(first.AuthorizedAt), "a workflow rename is a set-up change")
	assert.False(t, setupFieldsEqual(&Trigger{WorkflowName: "a"}, &Trigger{WorkflowName: "b"}))
	assert.False(t, setupFieldsEqual(&Trigger{WorkflowHash: "a"}, &Trigger{WorkflowHash: "b"}))
}

// TestLoadTriggerForFire_ReturnsAPrivateCopy: the loaded trigger is not this node's
// stored object.
func TestLoadTriggerForFire_ReturnsAPrivateCopy(t *testing.T) {
	mgr, _ := sqliteSetupManager(t)
	ctx := contextWithTenantAndPrincipal("tenant-p", "alice")
	require.NoError(t, mgr.CreateTrigger(ctx, scheduleTrigger("p-1")))
	loaded, err := mgr.LoadTriggerForFire(context.Background(), "p-1")
	require.NoError(t, err)
	loaded.Status = TriggerStatusError
	got, err := mgr.GetTrigger(ctx, "p-1")
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusActive, got.Status)
	_, err = mgr.LoadTriggerForFire(context.Background(), "no-such")
	assert.True(t, errors.Is(err, ErrTriggerGone))
}

// TestScope_SurvivesReopenAndOldPayloadIsOwn: a stored scope comes back after the manager
// and the store are re-opened over the same files, and a payload written before scopes
// existed loads as own.
func TestScope_SurvivesReopenAndOldPayloadIsOwn(t *testing.T) {
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "triggers.db")
	open := func() (business.TriggerStore, func()) {
		sm, err := interfaces.CreateOSSStorageManager(dir, db)
		require.NoError(t, err)
		return sm.GetTriggerStore(), func() { _ = sm.Close() }
	}
	ts, closeStore := open()
	mgr := restartedManager(t, ts)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	ctx := contextWithTenantAndPrincipal("tenant-z", "alice")
	named := manualTrigger("z-1")
	named.WorkflowVersion = "1.0.0"
	named.Scope = &TriggerScope{Mode: ScopeModeTenants, Tenants: []string{"client-a", "client-b"}}
	require.NoError(t, mgr.CreateTrigger(ctx, named))
	clients := manualTrigger("z-2")
	clients.WorkflowVersion = "1.0.0"
	clients.Scope = &TriggerScope{Mode: ScopeModeClients}
	require.NoError(t, mgr.CreateTrigger(ctx, clients))
	now := time.Now().UTC()
	require.NoError(t, ts.StoreTrigger(ctx, &business.TriggerRecord{ID: "z-old", TenantID: "tenant-z", Name: "z-old", Type: "manual",
		Status: "active", WorkflowName: "wf", CreatedAt: now, UpdatedAt: now,
		ConfigPayload: []byte(`{"v":2,"trigger":{"id":"z-old","name":"z-old","type":"manual","workflow_name":"wf","owner":"alice","workflow_version":"1.0.0"}}`)}))
	require.NoError(t, mgr.Stop(context.Background()))
	closeStore()

	ts, closeStore = open()
	t.Cleanup(closeStore)
	re := restartedManager(t, ts)
	got, err := re.GetTrigger(ctx, "z-1")
	require.NoError(t, err)
	assert.Equal(t, ScopeModeTenants, got.Scope.Mode)
	assert.Equal(t, []string{"client-a", "client-b"}, got.Scope.Tenants)
	got, err = re.GetTrigger(ctx, "z-2")
	require.NoError(t, err)
	assert.Equal(t, ScopeModeClients, got.Scope.Mode)
	got, err = re.GetTrigger(ctx, "z-old")
	require.NoError(t, err)
	assert.Equal(t, ScopeModeOwn, got.Scope.Mode)
	assert.Equal(t, []string{"tenant-z"}, got.ScopeTenants())
}
