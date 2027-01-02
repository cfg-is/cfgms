// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// revokeFixture is a started manager over a real sqlite store with two of alice's
// triggers in two tenants and one of bob's.
func revokeFixture(t *testing.T) (*TriggerManagerImpl, business.TriggerStore, *recordingAuditor) {
	t.Helper()
	mgr, ts := sqliteSetupManager(t)
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	auditor := &recordingAuditor{}
	mgr.SetSetupAuditor(auditor)
	require.NoError(t, mgr.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("a-1")))
	require.NoError(t, mgr.CreateTrigger(contextWithTenantAndPrincipal("tenant-b", "alice"), scheduleTrigger("a-2")))
	require.NoError(t, mgr.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), scheduleTrigger("b-1")))
	auditor.events = nil
	return mgr, ts, auditor
}

func storedTrigger(t *testing.T, ts business.TriggerStore, id string) *Trigger {
	t.Helper()
	rec, err := ts.GetTrigger(context.Background(), id)
	require.NoError(t, err)
	got, err := triggerFromRecord(rec)
	require.NoError(t, err)
	return got
}

// TestRevokeOwnedBy_StopsEveryTriggerOfTheOwner: every trigger the owner owns, in every
// tenant, is stopped with owner_access_revoked and the administrator, made inactive with
// LastDisabledAt stamped and unregistered; another owner's trigger is untouched; a second
// call leaves the revoked triggers as they are.
func TestRevokeOwnedBy_StopsEveryTriggerOfTheOwner(t *testing.T) {
	mgr, ts, auditor := revokeFixture(t)
	before := time.Now().UTC()

	out, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	require.Len(t, out, 2)
	tenants := map[string]bool{}
	for _, r := range out {
		assert.Equal(t, RevokeOutcomeRevoked, r.Outcome)
		tenants[r.TenantID] = true
		got := storedTrigger(t, ts, r.TriggerID)
		assert.Equal(t, TriggerStatusInactive, got.Status)
		require.NotNil(t, got.Stopped)
		assert.Equal(t, StopReasonOwnerAccessRevoked, got.Stopped.Reason)
		assert.Equal(t, "admin-1", got.Stopped.By)
		assert.True(t, got.Revoked())
		assert.Equal(t, "alice", got.Owner, "the person stays the recorded owner")
		assert.False(t, got.LastDisabledAt.Before(before.Truncate(time.Microsecond)), "a run already started ends at its next step")
		assert.False(t, scheduledFor(t, mgr, r.TriggerID), "a revoked schedule is unregistered")
	}
	assert.Equal(t, map[string]bool{"tenant-a": true, "tenant-b": true}, tenants)

	bob := storedTrigger(t, ts, "b-1")
	assert.Equal(t, TriggerStatusActive, bob.Status)
	assert.Nil(t, bob.Stopped)
	assert.True(t, scheduledFor(t, mgr, "b-1"))

	require.Len(t, auditor.events, 2)
	for _, ev := range auditor.events {
		assert.Equal(t, "trigger.revoke", ev.Action)
		assert.Equal(t, SetupAuditSuccess, ev.Result)
		assert.Equal(t, StopReasonOwnerAccessRevoked, ev.Reason)
		assert.True(t, ev.Settled, "the revocation is stored")
	}

	first := storedTrigger(t, ts, "a-1")
	again, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-2")
	require.NoError(t, err)
	for _, r := range again {
		assert.Equal(t, RevokeOutcomeAlreadyRevoked, r.Outcome)
	}
	second := storedTrigger(t, ts, "a-1")
	assert.Equal(t, "admin-1", second.Stopped.By, "an already revoked trigger is left as it is")
	assert.True(t, first.UpdatedAt.Equal(second.UpdatedAt))
	assert.Len(t, auditor.events, 2, "an already revoked trigger is not audited again")
}

// TestRevokeOwnedBy_RevokedTriggerResumesOnlyByClaim: enable refuses a revoked trigger
// (ErrTriggerRevoked, audited as denied); an update or a disable keeps it revoked and
// inactive; a claim makes it active under the claimant.
func TestRevokeOwnedBy_RevokedTriggerResumesOnlyByClaim(t *testing.T) {
	mgr, ts, auditor := revokeFixture(t)
	_, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	auditor.events = nil
	alice := contextWithTenantAndPrincipal("tenant-a", "alice")
	bob := contextWithTenantAndPrincipal("tenant-a", "bob")

	err = mgr.EnableTrigger(bob, "a-1")
	require.ErrorIs(t, err, ErrTriggerRevoked)
	assert.Equal(t, ReasonTriggerRevoked, setupReason(err))
	require.Len(t, auditor.events, 1)
	assert.Equal(t, "trigger.enable", auditor.events[0].Action)
	assert.Equal(t, SetupAuditDenied, auditor.events[0].Result)
	assert.True(t, storedTrigger(t, ts, "a-1").Revoked())

	update := scheduleTrigger("a-1")
	update.Status = TriggerStatusActive
	update.Description = "changed"
	require.NoError(t, mgr.UpdateTrigger(alice, update))
	got := storedTrigger(t, ts, "a-1")
	assert.Equal(t, TriggerStatusInactive, got.Status, "an update does not revive a revoked trigger")
	assert.True(t, got.Revoked(), "an update does not clear the revocation")
	assert.Equal(t, "changed", got.Description)

	require.NoError(t, mgr.DisableTrigger(bob, "a-1"))
	assert.True(t, storedTrigger(t, ts, "a-1").Revoked(), "a disable keeps it revoked")
	require.ErrorIs(t, mgr.EnableTrigger(bob, "a-1"), ErrTriggerRevoked)

	// a-2 was revoked while active and only updated: a claim resumes it.
	tenantB := contextWithTenantAndPrincipal("tenant-b", "bob")
	claimed, err := mgr.ClaimTrigger(tenantB, "a-2", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, "bob", claimed.Owner)
	assert.Equal(t, TriggerStatusActive, claimed.Status)
	assert.Nil(t, claimed.Stopped)
	got = storedTrigger(t, ts, "a-2")
	assert.Equal(t, "bob", got.Owner)
	assert.Equal(t, TriggerStatusActive, got.Status)
	assert.True(t, scheduledFor(t, mgr, "a-2"), "the claim re-registers the schedule")

	// a-1 was disabled after the revocation: the claim lifts the revocation and leaves it
	// disabled.
	claimed, err = mgr.ClaimTrigger(bob, "a-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	assert.Nil(t, claimed.Stopped)
	assert.Equal(t, TriggerStatusInactive, storedTrigger(t, ts, "a-1").Status)
}

// TestRevokeOwnedBy_ClaimedOrDeletedTriggerIsNotRevoked: the revocation is applied only
// while the stored trigger still has the owner: a trigger claimed by someone else (here
// on another node, so this node's copy is stale) is not revoked, and a deleted trigger is
// not re-created.
func TestRevokeOwnedBy_ClaimedOrDeletedTriggerIsNotRevoked(t *testing.T) {
	a, b, _, store, _ := twoNodesWithStores(t, time.Hour)
	a.SetSetupAuthorizer(allowAllAuthorizer{})
	b.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, a.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("r-1")))
	require.NoError(t, a.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("r-2")))
	bob := contextWithTenantAndPrincipal("tenant-a", "bob")
	_, err := b.GetTrigger(bob, "r-1")
	require.NoError(t, err)
	_, err = b.ClaimTrigger(bob, "r-1", &ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	require.NoError(t, b.DeleteTrigger(bob, "r-2"))

	// The write for alice meets bob's claim: node a's own copy still names alice.
	outcome, _ := a.revokeOne(context.Background(), "r-1", "alice", "admin-1")
	assert.Equal(t, RevokeOutcomeNotOwned, outcome)
	got := storedTrigger(t, store, "r-1")
	assert.Equal(t, "bob", got.Owner)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, TriggerStatusActive, got.Status)

	outcome, _ = a.revokeOne(context.Background(), "r-2", "alice", "admin-1")
	assert.Equal(t, RevokeOutcomeNotOwned, outcome)
	_, err = store.GetTrigger(context.Background(), "r-2")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound, "a revocation never re-creates a deleted trigger")

	out, err := a.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	assert.Empty(t, out, "the owner's triggers are listed from the store, not this node's copies")
}

// TestRevokeOwnedBy_SurvivesRestart: after the manager is rebuilt over the same store the
// revoked trigger stays revoked, inactive and unregistered, and its enable is still
// refused; the other owner's trigger is still scheduled.
func TestRevokeOwnedBy_SurvivesRestart(t *testing.T) {
	mgr, ts, _ := revokeFixture(t)
	_, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	require.NoError(t, mgr.Stop(context.Background()))

	restarted := restartedManager(t, ts)
	got, err := restarted.GetTrigger(contextWithTenant("tenant-a"), "a-1")
	require.NoError(t, err)
	assert.True(t, got.Revoked())
	assert.Equal(t, "admin-1", got.Stopped.By)
	assert.Equal(t, TriggerStatusInactive, got.Status)
	assert.False(t, scheduledFor(t, restarted, "a-1"))
	assert.True(t, scheduledFor(t, restarted, "b-1"), "the kept trigger is scheduled again")
	require.ErrorIs(t, restarted.EnableTrigger(contextWithTenantAndPrincipal("tenant-a", "bob"), "a-1"), ErrTriggerRevoked)
}

// TestRevokeOwnedBy_InMemoryManager: a manager without persistence revokes its own
// copies.
func TestRevokeOwnedBy_InMemoryManager(t *testing.T) {
	mgr := NewControllerTriggerManager(nil, NewTestWorkflowTrigger())
	require.NoError(t, mgr.Start(context.Background()))
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	mgr.SetSetupAuthorizer(allowAllAuthorizer{})
	require.NoError(t, mgr.CreateTrigger(contextWithTenantAndPrincipal("tenant-a", "alice"), scheduleTrigger("m-1")))

	out, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, RevokeOutcomeRevoked, out[0].Outcome)
	got, err := mgr.GetTrigger(contextWithTenant("tenant-a"), "m-1")
	require.NoError(t, err)
	assert.True(t, got.Revoked())
	assert.False(t, scheduledFor(t, mgr, "m-1"))
}

// TestRevokeOwnedBy_ConcurrentWithFires: revocations and fire records race on the same
// stored triggers; every trigger ends revoked and keeps a fire record (run with -race).
func TestRevokeOwnedBy_ConcurrentWithFires(t *testing.T) {
	mgr, ts, _ := revokeFixture(t)
	mgr.SetSetupAuditor(nil)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
		}()
		go func() {
			defer wg.Done()
			_ = mgr.RecordTriggerFire(context.Background(), "a-1", fireRec(), nil)
		}()
	}
	wg.Wait()
	_, err := mgr.RevokeTriggersOwnedBy(context.Background(), "alice", "admin-1")
	require.NoError(t, err)
	require.NoError(t, mgr.RecordTriggerFire(context.Background(), "a-1", fireRec(), nil))
	for _, id := range []string{"a-1", "a-2"} {
		assert.True(t, storedTrigger(t, ts, id).Revoked(), "a fire record keeps the revocation: %s", id)
	}
	assert.NotNil(t, storedTrigger(t, ts, "a-1").LastFire)
}
