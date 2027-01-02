// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// fireCopy is what one trigger.fire entry says under a client tenant.
type fireCopy struct {
	result  business.AuditResult
	outcome interface{}
	reason  interface{}
	// These are nil when the entry does not hold them.
	stopped, scheduleStopped, runNow interface{}
}

func refusedCopy(reason string) fireCopy {
	return fireCopy{result: business.AuditResultDenied, outcome: trigger.FireOutcomeRefused, reason: reason}
}

// runNow is c for a fire that someone ran now.
func runNow(c fireCopy) fireCopy {
	c.runNow = true
	return c
}

// fireEntries is the trigger.fire entries of trigger id under tenantID, oldest first.
func (f *triggerSetupFixture) fireEntries(t *testing.T, tenantID, id string) []*business.AuditEntry {
	t.Helper()
	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{
		TenantID: tenantID, ResourceIDs: []string{id}, Actions: []string{"trigger.fire"},
	})
	require.NoError(t, err)
	slices.SortFunc(entries, func(a, b *business.AuditEntry) int { return cmp.Compare(a.SequenceNumber, b.SequenceNumber) })
	return entries
}

// fireCopies is fireEntries of a client tenant as fireCopy values. It checks that each
// entry names the trigger and its tenant and none of the fixture's other client tenants.
func (f *triggerSetupFixture) fireCopies(t *testing.T, tenantID, id string) []fireCopy {
	t.Helper()
	var out []fireCopy
	for _, e := range f.fireEntries(t, tenantID, id) {
		out = append(out, fireCopy{e.Result, e.Details["outcome"], e.Details["reason"], e.Details["stopped"], e.Details["schedule_stopped"], e.Details["run_now"]})
		assert.Equal(t, id, e.Details["trigger_id"])
		assert.Equal(t, tsMSPA, e.Details["trigger_tenant"])
		raw, err := json.Marshal(e)
		require.NoError(t, err)
		for _, other := range []string{scClient1, scClient2, scClient3, scClient9, tsSite1} {
			if other != tenantID {
				assert.NotContains(t, string(raw), `"`+other+`"`, "%s's entry names another client", tenantID)
			}
		}
	}
	return out
}

// revokePublisher revokes what the fixture's publisher set up, so no version they published
// verifies.
func (f *triggerSetupFixture) revokePublisher(t *testing.T) {
	t.Helper()
	rec := accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/"+f.pub.username+"/revoke-set-up", nil,
		map[string]string{"username": f.pub.username}, testAdminPrincipal())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// useTenantStore makes the server read its tenants through the store wrap returns for the
// fixture's real one, until the test ends.
func (f *triggerSetupFixture) useTenantStore(t *testing.T, wrap func(tenant.Store) tenant.Store) {
	t.Helper()
	v, ok := testTenantStores.Load(f.server.tenantManager)
	require.True(t, ok)
	healthy := f.server.tenantManager
	t.Cleanup(func() { f.server.tenantManager = healthy })
	f.server.tenantManager = tenant.NewManager(wrap(v.(tenant.Store)), nil)
}

// bothWideScopes is a tenants and a clients scope that cover client-1, client-2 and the
// suspended client-3.
func bothWideScopes() map[string]*trigger.TriggerScope {
	return map[string]*trigger.TriggerScope{
		"tenants": tenantsScope(scClient1, scClient2, scClient3),
		"clients": clientsScope(),
	}
}

// TestTriggerFireAudit_AStopIsSeenByEveryCoveredTenant: a fire that a revoked or an expired
// grant refuses stops the trigger, and every client its scope covers, a suspended one too,
// has the refusal and the stop in its own audit. The trigger's tenant has one entry that
// names them. No other tenant has any.
func TestTriggerFireAudit_AStopIsSeenByEveryCoveredTenant(t *testing.T) {
	for name, scope := range bothWideScopes() {
		t.Run(name, func(t *testing.T) {
			f := newTriggerFireFixture(t)
			f.addClient(t, scClient3, tsMSPA)
			f.publishVersion(t, approvedVersion("1.0.0"))
			alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
			soon := time.Now().Add(time.Hour)
			revoked, expired := f.newGrant(t, tsMSPA, nil), f.newGrant(t, tsMSPA, &soon)
			require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("rev", "1.0.0", revoked, scope)))
			require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("exp", "1.0.0", expired, scope)))
			f.addSuspendedClient3(t)
			_, err := f.grants.Revoke(context.Background(), tsMSPA, revoked, "admin")
			require.NoError(t, err)
			f.expireGrant(t, tsMSPA, expired)

			for id, reason := range map[string]string{"rev": trigger.FireReasonGrantRevoked, "exp": trigger.FireReasonGrantExpired} {
				got, stored := f.fireScoped(t, alice, id, nil)
				require.Equal(t, reason, got)
				require.NotNil(t, stored.Stopped)
				want := runNow(refusedCopy(reason))
				want.stopped = true
				for _, client := range []string{scClient1, scClient2, scClient3} {
					assert.Equal(t, []fireCopy{want}, f.fireCopies(t, client, id), "%s %s", id, client)
				}
				own := f.fireEntries(t, tsMSPA, id)
				require.Len(t, own, 1)
				assert.Equal(t, reason, own[0].Details["reason"])
				assert.Equal(t, scClient1+","+scClient2+","+scClient3, own[0].Details["affected_tenants"])
				for _, other := range []string{tsSite1, tsMSPB, scClient9} {
					assert.Empty(t, f.fireEntries(t, other, id), other)
				}
			}
		})
	}
}

// TestTriggerFireAudit_ARefusalAfterTheTargetsIsSeenByEachTenant: a fire refused for its
// version, after the run tenants were resolved, is recorded under each of them with that
// reason, and under a tenant it had left out with the reason for that.
func TestTriggerFireAudit_ARefusalAfterTheTargetsIsSeenByEachTenant(t *testing.T) {
	for name, scope := range bothWideScopes() {
		t.Run(name, func(t *testing.T) {
			f := newTriggerFireFixture(t)
			f.addClient(t, scClient3, tsMSPA)
			f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
			alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
			require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("ver", "1.0.0", scope)))
			f.addSuspendedClient3(t)
			f.revokePublisher(t)

			reason, stored := f.fireScoped(t, alice, "ver", nil)
			require.Equal(t, trigger.FireReasonVersionNotVerified, reason)
			require.Nil(t, stored.Stopped)
			for _, client := range []string{scClient1, scClient2} {
				assert.Equal(t, []fireCopy{runNow(refusedCopy(reason))}, f.fireCopies(t, client, "ver"), client)
			}
			assert.Equal(t, []fireCopy{runNow(refusedCopy(trigger.FireReasonTenantUnavailable))}, f.fireCopies(t, scClient3, "ver"))
		})
	}
}

// TestTriggerFireAudit_ATenantThatLeftTheSubtreeGetsNothing: a listed tenant that was moved
// to another MSP or deleted is named in the trigger's tenant only, for a fire that started
// runs and for one that was refused.
func TestTriggerFireAudit_ATenantThatLeftTheSubtreeGetsNothing(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.addClient(t, scClient3, tsMSPA)
	f.addClient(t, "ts-client-1e", tsMSPA)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("mv", "1.0.0", tenantsScope(scClient1, scClient2, scClient3, "ts-client-1e"))))
	f.addSuspendedClient3(t)
	f.reparent(t, scClient2, tsMSPB)
	require.NoError(t, f.server.tenantManager.DeleteTenant(context.Background(), "ts-client-1e"))

	reason, _ := f.fireScoped(t, alice, "mv", nil)
	require.Empty(t, reason)
	require.NoError(t, f.mgr.DisableTrigger(ctxFor(alice, tsMSPA), "mv"))
	reason, _ = f.fireScoped(t, alice, "mv", nil)
	require.Equal(t, trigger.FireReasonTriggerNotActive, reason)

	started := runNow(fireCopy{result: business.AuditResultSuccess, outcome: trigger.FireOutcomeStarted})
	refused := runNow(refusedCopy(reason))
	assert.Equal(t, []fireCopy{started, refused}, f.fireCopies(t, scClient1, "mv"))
	assert.Equal(t, []fireCopy{runNow(refusedCopy(trigger.FireReasonTenantUnavailable)), refused}, f.fireCopies(t, scClient3, "mv"))
	assert.Empty(t, f.fireEntries(t, scClient2, "mv"))
	assert.Empty(t, f.fireEntries(t, "ts-client-1e", "mv"))
	own := f.fireEntries(t, tsMSPA, "mv")
	require.Len(t, own, 5, "the started fire, its three dropped tenants and the refused fire")
	assert.Equal(t, scClient1+","+scClient3, own[4].Details["affected_tenants"])
}

// TestTriggerFireAudit_ACallerWhoMayNotRunItIsSeenByTheTenants: a run now refused for its
// caller is recorded under each tenant it would have run in.
func TestTriggerFireAudit_ACallerWhoMayNotRunItIsSeenByTheTenants(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	viewer := f.person(t, "ts-viewer", tsMSPA, false, "trigger:manage")
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("now", "1.0.0", clientsScope())))
	_, err := f.mgr.ExecuteTrigger(ctxFor(viewer, tsMSPA), "now", nil)
	require.ErrorIs(t, err, trigger.ErrSetupForbidden)
	for _, client := range []string{scClient1, scClient2} {
		assert.Equal(t, []fireCopy{runNow(refusedCopy(trigger.FireReasonRunNowNotPermitted))}, f.fireCopies(t, client, "now"), client)
	}
}

// TestTriggerFireAudit_AnEventIsSeenByItsTenantOnly: a refused fire for an event mapped to
// one client is recorded under that client and no other; a stop is seen by all of them.
func TestTriggerFireAudit_AnEventIsSeenByItsTenantOnly(t *testing.T) {
	f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("ev", "1.0.0", grantID, clientsScope())))
	f.addSuspendedClient3(t)
	outside := refusedCopy(trigger.FireReasonEventTenantOutsideScope)
	for _, eventTenant := range []string{scClient3, scClient9} {
		reason, _ := f.fireWithEventTenant(t, alice, "ev", eventTenant, nil)
		require.Equal(t, trigger.FireReasonEventTenantOutsideScope, reason)
	}
	assert.Equal(t, []fireCopy{outside}, f.fireCopies(t, scClient3, "ev"))
	for _, other := range []string{scClient1, scClient2, scClient9} {
		assert.Empty(t, f.fireEntries(t, other, "ev"), other)
	}

	_, err := f.grants.Revoke(context.Background(), tsMSPA, grantID, "admin")
	require.NoError(t, err)
	reason, _ := f.fireWithEventTenant(t, alice, "ev", scClient1, nil)
	require.Equal(t, trigger.FireReasonGrantRevoked, reason)
	stop := refusedCopy(reason)
	stop.stopped = true
	assert.Equal(t, []fireCopy{stop}, f.fireCopies(t, scClient1, "ev"))
	assert.Equal(t, []fireCopy{stop}, f.fireCopies(t, scClient2, "ev"))
	assert.Equal(t, []fireCopy{outside, stop}, f.fireCopies(t, scClient3, "ev"))
}

// TestTriggerFireAudit_TenantsThatCannotBeRead: a fire refused while a tenant cannot be read
// is recorded under the trigger's tenant and the tenants that can be.
func TestTriggerFireAudit_TenantsThatCannotBeRead(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("rd", "1.0.0", tenantsScope(scClient1, scClient2))))
	f.useTenantStore(t, func(real tenant.Store) tenant.Store { return ancestryFailingFor{Store: real, id: scClient1} })

	reason, _ := f.fireScoped(t, alice, "rd", nil)
	require.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	assert.Empty(t, f.fireEntries(t, scClient1, "rd"))
	assert.Equal(t, []fireCopy{runNow(refusedCopy(reason))}, f.fireCopies(t, scClient2, "rd"))
	own := f.fireEntries(t, tsMSPA, "rd")
	require.Len(t, own, 1)
	assert.Equal(t, scClient2, own[0].Details["affected_tenants"])
	assert.Equal(t, true, own[0].Details["affected_incomplete"])
}

// ancestryHanging is the real tenant store whose ancestry lookup answers only when its
// context ends.
type ancestryHanging struct{ tenant.Store }

func (ancestryHanging) IsTenantAncestor(ctx context.Context, _, _ string) (bool, error) {
	<-ctx.Done()
	return false, ctx.Err()
}

// TestTriggerFireAudit_ASlowTenantReadKeepsTheRecord: tenants that do not answer use up only
// part of the time, so the fire is still recorded under the trigger's tenant.
func TestTriggerFireAudit_ASlowTenantReadKeepsTheRecord(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.useTenantStore(t, func(real tenant.Store) tenant.Store { return ancestryHanging{Store: real} })
	tr := setupTrigger("slow", "1.0.0", tenantsScope(scClient1, scClient2))
	tr.TenantID = tsMSPA
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	rec := trigger.FireRecord{At: time.Now().UTC(), Outcome: trigger.FireOutcomeRefused, Reason: trigger.FireReasonOwnerUnknown}
	require.ErrorIs(t, f.server.AuditTriggerFire(ctx, tr, rec, false), context.DeadlineExceeded)
	require.NoError(t, ctx.Err(), "time is left to write the record")
	own := f.fireEntries(t, tsMSPA, "slow")
	require.Len(t, own, 1)
	assert.Equal(t, true, own[0].Details["affected_incomplete"])
}

// TestTriggerFireAudit_ARelayCallerHidesNoTenant: a run now and a disable by a caller who is
// locked to one tenant, as a script that acts through the relay is, are recorded under every
// tenant they affect.
func TestTriggerFireAudit_ARelayCallerHidesNoTenant(t *testing.T) {
	f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("rel", "1.0.0", grantID, tenantsScope(scClient1, scClient2))))
	_, err := f.grants.Revoke(context.Background(), tsMSPA, grantID, "admin")
	require.NoError(t, err)
	locked := ctxkeys.WithExactTenantLock(ctxFor(alice, tsMSPA), tsMSPA)
	_, err = f.mgr.ExecuteTrigger(locked, "rel", nil)
	require.Equal(t, trigger.FireReasonGrantRevoked, trigger.FireRefusalReason(err))
	require.NoError(t, f.mgr.DisableTrigger(locked, "rel"))

	stop := refusedCopy(trigger.FireReasonGrantRevoked)
	stop.stopped = true
	stop = runNow(stop)
	for _, client := range []string{scClient1, scClient2} {
		assert.Equal(t, []fireCopy{stop}, f.fireCopies(t, client, "rel"), client)
		disabled, err := f.server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{
			TenantID: client, ResourceIDs: []string{"rel"}, Actions: []string{"trigger.disable"}})
		require.NoError(t, err)
		assert.Len(t, disabled, 1, client)
	}
}

// claimingAuthorizer is the real fire-time check, after which someone else claims the
// trigger before its answer is stored.
type claimingAuthorizer struct {
	trigger.FireAuthorizer
	claim func()
}

func (a claimingAuthorizer) AuthorizeTriggerFire(ctx context.Context, trig *trigger.Trigger) (*trigger.FirePlan, *trigger.FireRefusal) {
	plan, refusal := a.FireAuthorizer.AuthorizeTriggerFire(ctx, trig)
	a.claim()
	return plan, refusal
}

// TestTriggerFireAudit_AStopThatWasNotAppliedIsNotSaid: a fire that would stop the trigger,
// which was claimed meanwhile and stays active, is recorded as refused and not as a stop.
func TestTriggerFireAudit_AStopThatWasNotAppliedIsNotSaid(t *testing.T) {
	f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("clm", "1.0.0", grantID, clientsScope())))
	_, err := f.grants.Revoke(context.Background(), tsMSPA, grantID, "admin")
	require.NoError(t, err)
	f.firer.Authorizer = claimingAuthorizer{FireAuthorizer: f.server, claim: func() {
		_, err := f.mgr.ClaimTrigger(ctxFor(bob, tsMSPA), "clm", &trigger.ClaimRequest{WorkflowVersion: "1.0.0", Scope: clientsScope()})
		require.NoError(t, err)
	}}
	_, err = f.firer.Fire(context.Background(), &trigger.Trigger{ID: "clm"}, nil)
	require.Equal(t, trigger.FireReasonGrantRevoked, trigger.FireRefusalReason(err))

	stored := f.stored(t, bob, "clm")
	require.Nil(t, stored.Stopped)
	require.Equal(t, trigger.TriggerStatusActive, stored.Status)
	assert.Equal(t, []fireCopy{refusedCopy(trigger.FireReasonGrantRevoked)}, f.fireCopies(t, scClient1, "clm"))
	own := f.fireEntries(t, tsMSPA, "clm")
	require.Len(t, own, 1)
	assert.NotContains(t, own[0].Details, "stopped")
}

// TestTriggerFireAudit_ARootTriggerAffectsNoOtherTenant: a trigger of the root tenant, whose
// stored scope no set-up allows, is recorded under the root tenant only.
func TestTriggerFireAudit_ARootTriggerAffectsNoOtherTenant(t *testing.T) {
	f := newTriggerFireFixture(t)
	root := f.server.rootTenantID(context.Background())
	require.NotEmpty(t, root)
	tr := setupTrigger("root-t", "1.0.0", clientsScope())
	tr.TenantID = root
	rec := trigger.FireRecord{At: time.Now().UTC(), Outcome: trigger.FireOutcomeRefused, Reason: trigger.FireReasonAuthorizationUnavailable}
	require.NoError(t, f.server.AuditTriggerFire(context.Background(), tr, rec, false))
	assert.Len(t, f.fireEntries(t, root, "root-t"), 1)
	for _, msp := range []string{tsMSPA, tsMSPB} {
		assert.Empty(t, f.fireEntries(t, msp, "root-t"), msp)
	}
}

// TestTriggerFireAudit_AScheduleItsErrorHandlingStopsIsSeen: the refused scheduled start
// that makes error_handling stop the schedule says so under every tenant; the one before
// it does not.
func TestTriggerFireAudit_AScheduleItsErrorHandlingStopsIsSeen(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	tr := setupTrigger("sch", "1.0.0", clientsScope())
	tr.Type = trigger.TriggerTypeSchedule
	tr.Schedule = &trigger.ScheduleConfig{CronExpression: "0 0 1 1 *", Enabled: true}
	tr.ErrorHandling = &trigger.TriggerErrorHandling{OnError: trigger.TriggerErrorActionContinue, MaxConsecutiveFailures: 2}
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), tr))
	f.revokePublisher(t)

	for range 2 {
		_, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: "sch"}, nil)
		require.Equal(t, trigger.FireReasonVersionNotVerified, trigger.FireRefusalReason(err))
	}
	first := refusedCopy(trigger.FireReasonVersionNotVerified)
	second := first
	second.scheduleStopped = true
	for _, client := range []string{scClient1, scClient2} {
		assert.Equal(t, []fireCopy{first, second}, f.fireCopies(t, client, "sch"), client)
	}
	own := f.fireEntries(t, tsMSPA, "sch")
	require.Len(t, own, 2)
	assert.NotContains(t, own[0].Details, "schedule_stopped")
	assert.Equal(t, true, own[1].Details["schedule_stopped"])
	assert.NotContains(t, own[1].Details, "stopped", "the trigger itself stays active")
}

// TestTriggerFireAudit_ARunNowWhoseClientIsGoneIsSeen: a run now whose request has ended
// is refused, and recorded under every tenant all the same.
func TestTriggerFireAudit_ARunNowWhoseClientIsGoneIsSeen(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("gone", "1.0.0", clientsScope())))
	require.NoError(t, f.mgr.DisableTrigger(ctxFor(alice, tsMSPA), "gone"))
	ctx, cancel := context.WithCancel(ctxFor(alice, tsMSPA))
	cancel()
	_, err := f.mgr.ExecuteTrigger(ctx, "gone", nil)
	reason := trigger.FireRefusalReason(err)
	require.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason, "nothing can be read for a request that has ended")
	for _, client := range []string{scClient1, scClient2} {
		assert.Equal(t, []fireCopy{runNow(refusedCopy(reason))}, f.fireCopies(t, client, "gone"), client)
	}
}
