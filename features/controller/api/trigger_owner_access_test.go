// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// revokeSetUp revokes, through the real trigger manager, every trigger ownerID owns, as
// an administrator's revoke-set-up choice does, and requires that it listed them.
func revokeSetUp(t *testing.T, mgr trigger.OwnerSetUp, ownerID string) []trigger.OwnerRevocation {
	t.Helper()
	out, err := mgr.RevokeTriggersOwnedBy(context.Background(), ownerID, "test-admin")
	require.NoError(t, err)
	return out
}

// scheduledFire fires trigger id the way its schedule does (no run-now caller) and
// returns the refusal reason ("" when a run started) and the trigger as stored after.
func (f *triggerFireFixture) scheduledFire(t *testing.T, id string) (string, *trigger.Trigger) {
	t.Helper()
	_, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: id}, nil)
	reason := trigger.FireRefusalReason(err)
	if reason == "" {
		require.NoError(t, err)
	}
	got, err := f.mgr.LoadTriggerForFire(context.Background(), id)
	require.NoError(t, err)
	return reason, got
}

// TestTriggerOwnerAccess_ChangeKeepsTriggersRunning: a disabled owner who also lost
// workflow:execute keeps a scheduled fire of their trigger running in every tenant of
// its scope; nothing is dropped or stopped and the owner stays the owner.
func TestTriggerOwnerAccess_ChangeKeepsTriggersRunning(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("wide", "1.0.0", tenantsScope(scClient1, scClient2))))
	f.mutatePerson(t, "ts-alice", func(a *account) {
		a.Disabled = true
		a.Permissions = []string{"trigger:manage"}
	})

	reason, got := f.scheduledFire(t, "wide")
	require.Empty(t, reason)
	assert.ElementsMatch(t, []string{scClient1, scClient2}, got.LastFire.Targets)
	assert.Empty(t, got.LastFire.Dropped, "no tenant is dropped for the owner's access")
	assert.Nil(t, got.Stopped)
	assert.Equal(t, trigger.TriggerStatusActive, got.Status)
	assert.Equal(t, alice.ID, got.Owner)
	for _, run := range got.LastFire.Runs {
		exec := waitDoneIn(t, f.engine, run.Tenant, run.ExecutionID)
		assert.Equal(t, workflow.StatusCompleted, exec.Status)
	}
}

// TestTriggerOwnerAccess_OwnerDeletedKeepsRunning: a deleted owner who was not
// root-bound is an access change like any other: each fire runs and the trigger is not
// stopped, however long the owner has been gone (the root-bound and unknown cases are
// in trigger_deleted_owner_test.go).
func TestTriggerOwnerAccess_OwnerDeletedKeepsRunning(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	dan := f.person(t, "ts-dan", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(dan, tsMSPA), setupTrigger("del", "1.0.0", nil)))
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-dan")
	require.Less(t, rec.Code, 300, rec.Body.String())

	reason, got := f.scheduledFire(t, "del")
	assert.Empty(t, reason)
	assert.Nil(t, got.Stopped)
	f.backdateMissingOwner(t, "del", 6*time.Minute)
	reason, got = f.scheduledFire(t, "del")
	assert.Empty(t, reason)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, dan.ID, got.Owner)
}

// TestTriggerOwnerAccess_RootRuleUnchanged: the ADR-025 root rule stays for an owner of
// the root tenant: with an active crossing even a disabled root-tenant owner's trigger in
// an MSP tenant runs; once the crossing ends the tenant is dropped (owner_lost_access),
// at fire and for a run already running.
func TestTriggerOwnerAccess_RootRuleUnchanged(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	wireCrossingStore(t, f.server)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)
	f.storeRaw(t, "rooted", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q`, rooted.ID, f.pinnedHash(t, "1.0.0")))
	now := time.Now()
	require.NoError(t, f.server.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "cross-rooted", TenantID: tsMSPA, Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	f.mutatePerson(t, "ts-rooted", func(a *account) { a.Disabled = true })

	reason, got := f.scheduledFire(t, "rooted")
	require.Empty(t, reason, "a disabled root-tenant owner runs while a crossing allows it")
	assert.Equal(t, []string{tsMSPA}, got.LastFire.Targets)
	origin := *trigger.RunOrigin(got, nil, time.Now())
	live, err := f.server.RunOriginLive(context.Background(), origin, tsMSPA)
	require.NoError(t, err)
	assert.Empty(t, live)

	require.NoError(t, f.server.tenantCrossingStore.RevokeTenantCrossing(context.Background(), "cross-rooted"))
	live, err = f.server.RunOriginLive(context.Background(), origin, tsMSPA)
	require.NoError(t, err)
	assert.Equal(t, trigger.FireReasonOwnerLostAccess, live, "a running run ends with the crossing")
	reason, got = f.scheduledFire(t, "rooted")
	assert.Equal(t, trigger.FireReasonOwnerLostAccess, reason)
	assert.Equal(t, []trigger.FireDroppedTenant{{Tenant: tsMSPA, Reason: trigger.FireReasonOwnerLostAccess}}, got.LastFire.Dropped)
	assert.Nil(t, got.Stopped)
}

// hookedOriginCheck installs on f's engine the server's origin check with hook run once
// before the check of the run's second step: timing-free, the hook lands while the
// first step has finished and before the second starts.
func (f *triggerFireFixture) hookedOriginCheck(hook func()) {
	var calls atomic.Int64
	f.engine.SetRunOriginCheck(func(ctx context.Context, origin business.RunOrigin, tenantID string) (string, error) {
		if calls.Add(1) == 2 {
			hook()
		}
		return f.server.RunOriginLive(ctx, origin, tenantID)
	})
}

// TestTriggerOwnerAccess_RunningRunAndRevoke: a run fired before its owner is disabled
// runs to completion; a run fired before its owner's set-up is revoked ends before its
// next step.
func TestTriggerOwnerAccess_RunningRunAndRevoke(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, twoStepVersion("2.0.0"))

	t.Run("owner disabled without revoke: the run completes", func(t *testing.T) {
		owner := f.person(t, "ts-keep", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(owner, tsMSPA), setupTrigger("keep", "2.0.0", nil)))
		f.hookedOriginCheck(func() {
			f.mutatePerson(t, "ts-keep", func(a *account) { a.Disabled = true })
		})
		reason, got := f.scheduledFire(t, "keep")
		require.Empty(t, reason)
		done := waitDoneIn(t, f.engine, tsMSPA, got.LastFire.Runs[0].ExecutionID)
		assert.Equal(t, workflow.StatusCompleted, done.Status)
		assert.ElementsMatch(t, []string{"first", "second"}, firedSteps(done))
	})
	t.Run("owner's set-up revoked: the run ends before its next step", func(t *testing.T) {
		owner := f.person(t, "ts-rev", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(owner, tsMSPA), setupTrigger("rev", "2.0.0", nil)))
		f.hookedOriginCheck(func() { revokeSetUp(t, f.mgr, owner.ID) })
		reason, got := f.scheduledFire(t, "rev")
		require.Empty(t, reason)
		done := waitDoneIn(t, f.engine, tsMSPA, got.LastFire.Runs[0].ExecutionID)
		assert.Equal(t, workflow.StatusCancelled, done.Status)
		assert.Equal(t, []string{"first"}, firedSteps(done))
		assert.Contains(t, done.Error, workflow.ErrRunOriginRevoked.Error())
		reason, _ = f.scheduledFire(t, "rev")
		assert.Equal(t, trigger.FireReasonTriggerNotActive, reason, "the next fire is refused")
	})
}

// TestTriggerOwnerAccess_SetUpAndClaimStillCheckThePerson: an access change keeps
// existing triggers running, but setting one up or claiming one still checks the person:
// a disabled account is refused at set-up and at claim, and so is a person without
// workflow:execute at claim.
func TestTriggerOwnerAccess_SetUpAndClaimStillCheckThePerson(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	carol := f.person(t, "ts-carol", tsMSPA, false, setupPerms...)
	f.mutatePerson(t, "ts-carol", func(a *account) { a.Disabled = true })
	// A disabled account is not a person who may set anything up.
	assert.Equal(t, "not_a_person", setupReasonOf(t, f.mgr.CreateTrigger(ctxFor(carol, tsMSPA), setupTrigger("c-msp", "1.0.0", nil))))
	_, err := f.mgr.ClaimTrigger(ctxFor(carol, tsMSPA), "b-msp", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	assert.Equal(t, "not_a_person", setupReasonOf(t, err))

	dave := f.person(t, "ts-dave", tsMSPA, false, "trigger:create", "trigger:update", "trigger:manage")
	_, err = f.mgr.ClaimTrigger(ctxFor(dave, tsMSPA), "b-msp", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	assert.Equal(t, "permission_missing", setupReasonOf(t, err))
	assert.Equal(t, f.bob.ID, f.load(t, "b-msp").Owner, "no refused claim changed the owner")
}
