// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The set-up grant (ADR-036 Amendment 3, Epic #6621): set-up refusals, storage,
// restamping, audit, run-now and the fire-time check, all through the real server,
// trigger manager over a durable store, engine and audit manager.

const (
	sgPerm  = "steward:list" // known, no presence, not on the never or held lists
	sgPerm2 = "steward:move"
)

var sgPerms = append([]string{sgPerm, sgPerm2}, setupPerms...)

// wireRunRulePolicy gives the fixture's server the real in-memory assurance policy store
// and the tenant paths of the fixture tree, which the run-permission rule reads.
func wireRunRulePolicy(s *Server) {
	s.assurancePolicyStore = newTestAssurancePolicyStore()
	s.tenantStore = newTestTenantStoreWithPath(map[string][]string{
		testRootTenantID: {testRootTenantID},
		tsMSPA:           {testRootTenantID, tsMSPA},
		tsClient1:        {testRootTenantID, tsMSPA, tsClient1},
		tsSite1:          {testRootTenantID, tsMSPA, tsClient1, tsSite1},
	})
}

func withGrant(tr *trigger.Trigger, perms ...string) *trigger.Trigger {
	tr.SetupGrant = &trigger.SetupGrant{Permissions: perms}
	return tr
}

func TestSetupGrant_SetupRefusals(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	wireRunRulePolicy(f.server)
	alice := f.person(t, "ts-alice", tsMSPA, false, sgPerms...)
	poor := f.person(t, "ts-poor", tsMSPA, false, setupPerms...) // holds no grant permission
	require.NoError(t, f.server.assurancePolicyStore.SetPolicy(context.Background(), &business.AssurancePolicy{
		TenantID: tsClient1, Overrides: []business.AssurancePolicyOverride{{PermissionID: sgPerm2, RequireUserPresence: true}},
	}))
	many := make([]string, 0, 33)
	for i := 0; i < 33; i++ {
		many = append(many, "steward:p"+strings.Repeat("a", i))
	}
	overGrant := withGrant(setupTrigger("sg-auth", "1.0.0", nil), sgPerm)
	overGrant.Authority = &trigger.TriggerAuthority{Kind: trigger.AuthorityGrant, GrantID: "some-grant"}

	cases := []struct {
		name   string
		who    *Principal
		tr     *trigger.Trigger
		status int
		code   string
	}{
		{"too many", alice, withGrant(setupTrigger("sg1", "1.0.0", nil), many...), 400, "setup_grant_too_many"},
		{"empty entry", alice, withGrant(setupTrigger("sg2", "1.0.0", nil), sgPerm, ""), 400, "setup_grant_permission_invalid"},
		{"malformed entry", alice, withGrant(setupTrigger("sg3", "1.0.0", nil), "Not A Permission"), 400, "setup_grant_permission_invalid"},
		{"duplicate entry", alice, withGrant(setupTrigger("sg4", "1.0.0", nil), sgPerm, sgPerm), 400, "setup_grant_permission_invalid"},
		{"with grant authority", alice, overGrant, 400, "setup_grant_with_grant_authority"},
		{"unknown permission", alice, withGrant(setupTrigger("sg5", "1.0.0", nil), "nonexistent:perm"), 400, "setup_grant_unknown_permission"},
		{"never list", alice, withGrant(setupTrigger("sg6", "1.0.0", nil), "config:push"), 403, "setup_grant_never_list"},
		{"never list creating keys", alice, withGrant(setupTrigger("sg7", "1.0.0", nil), "api-key:create"), 403, "setup_grant_never_list"},
		{"presence", alice, withGrant(setupTrigger("sg8", "1.0.0", nil), "rbac:create-role"), 403, "setup_grant_needs_presence"},
		{"presence in one target tenant only", alice, withGrant(setupTrigger("sg9", "1.0.0", tenantsScope(tsMSPA, tsClient1)), sgPerm2), 403, "setup_grant_needs_presence"},
		{"held for decision", alice, withGrant(setupTrigger("sg10", "1.0.0", nil), "session:create"), 403, "setup_grant_permission_held"},
		{"person does not hold it", poor, withGrant(setupTrigger("sg11", "1.0.0", nil), sgPerm), 403, "setup_grant_permission_missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.doTrigger(t, tc.who, http.MethodPost, "/api/v1/triggers", tc.tr)
			assert.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), `"code":"`+tc.code+`"`)
		})
	}

	t.Run("person holds it in the trigger tenant but not in a scope tenant", func(t *testing.T) {
		// carol's account lives in client-1, so ts-msp-a is outside her reach: the scope
		// refusal comes first and nothing is stored either way.
		carol := f.person(t, "ts-carol", tsClient1, false, sgPerms...)
		err := f.mgr.CreateTrigger(ctxFor(carol, tsMSPA), withGrant(setupTrigger("sg12", "1.0.0", nil), sgPerm))
		require.Error(t, err)
	})

	t.Run("allowed grant is stored", func(t *testing.T) {
		rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", withGrant(setupTrigger("sg-ok", "1.0.0", nil), sgPerm, sgPerm2))
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	})

	t.Run("policy read error fails closed with 503", func(t *testing.T) {
		f.server.assurancePolicyStore = errorAssurancePolicyStore{}
		rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", withGrant(setupTrigger("sg-503", "1.0.0", nil), sgPerm))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), `"code":"setup_grant_unavailable"`)
	})
}

// clockPast waits until the wall clock reads later than ts, so a stamp taken next is
// strictly after ts whatever the clock's resolution.
func clockPast(t *testing.T, ts time.Time) {
	t.Helper()
	require.Eventually(t, func() bool { return time.Now().After(ts) }, time.Second, time.Millisecond)
}

func TestSetupGrant_StoredStampedRestampedAndRemoved(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	f.publish(t, "1.1.0", false)
	wireRunRulePolicy(f.server)
	alice := f.person(t, "ts-alice", tsMSPA, false, sgPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, sgPerms...)
	ctxA, ctxB := ctxFor(alice, tsMSPA), ctxFor(bob, tsMSPA)

	// set_by and set_at in the body are ignored.
	forged := withGrant(setupTrigger("s1", "1.0.0", nil), sgPerm)
	forged.SetupGrant.SetBy, forged.SetupGrant.SetAt = "mallory", time.Unix(1, 0)
	before := time.Now().Add(-time.Second)
	require.NoError(t, f.mgr.CreateTrigger(ctxA, forged))
	got, err := f.mgr.GetTrigger(ctxA, "s1")
	require.NoError(t, err)
	require.NotNil(t, got.SetupGrant)
	assert.Equal(t, []string{sgPerm}, got.SetupGrant.Permissions)
	assert.Equal(t, alice.ID, got.SetupGrant.SetBy)
	assert.True(t, got.SetupGrant.SetAt.After(before), "stamped now, not the body's time")
	firstAt := got.SetupGrant.SetAt

	// A restart reads it back from the durable store.
	restarted := trigger.NewControllerTriggerManager(nil, &recordingWorkflowTrigger{})
	restarted.SetPersistence(f.ts, f.server.secretStore)
	require.NoError(t, restarted.Start(context.Background()))
	t.Cleanup(func() { _ = restarted.Stop(context.Background()) })
	re, err := restarted.GetTrigger(ctxA, "s1")
	require.NoError(t, err)
	assert.Equal(t, got.SetupGrant, re.SetupGrant)

	// GET over REST returns it.
	rec := f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers/s1", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"setup_grant":{"permissions":["`+sgPerm+`"],"set_by":"`+alice.ID+`","set_at":"`)

	// An update changing nothing keeps the stamp: the update itself is stamped later
	// (its UpdatedAt), the grant keeps the first stamp.
	clockPast(t, firstAt)
	require.NoError(t, f.mgr.UpdateTrigger(ctxA, withGrant(setupTrigger("s1", "1.0.0", nil), sgPerm)))
	same, _ := f.mgr.GetTrigger(ctxA, "s1")
	require.True(t, same.UpdatedAt.After(firstAt), "the update is stamped after the grant was")
	assert.Equal(t, firstAt, same.SetupGrant.SetAt)

	// A change of the grant, then of another set-up field, restamps. The clock has moved
	// past the previous stamp before each update, so a restamp is strictly later.
	clockPast(t, same.SetupGrant.SetAt)
	require.NoError(t, f.mgr.UpdateTrigger(ctxA, withGrant(setupTrigger("s1", "1.0.0", nil), sgPerm, sgPerm2)))
	changed, _ := f.mgr.GetTrigger(ctxA, "s1")
	assert.True(t, changed.SetupGrant.SetAt.After(firstAt), "restamped by the update that changed the grant")
	clockPast(t, changed.SetupGrant.SetAt)
	require.NoError(t, f.mgr.UpdateTrigger(ctxA, withGrant(setupTrigger("s1", "1.1.0", nil), sgPerm, sgPerm2)))
	bumped, _ := f.mgr.GetTrigger(ctxA, "s1")
	assert.True(t, bumped.SetupGrant.SetAt.After(changed.SetupGrant.SetAt), "a new version restamps the grant")

	// A claim is a full set-up: it drops the grant unless it names one, and stamps the claimant.
	claimed, err := f.mgr.ClaimTrigger(ctxB, "s1", &trigger.ClaimRequest{WorkflowVersion: "1.1.0",
		SetupGrant: &trigger.SetupGrant{Permissions: []string{sgPerm}, SetBy: "mallory"}})
	require.NoError(t, err)
	assert.Equal(t, bob.ID, claimed.SetupGrant.SetBy)
	claimed, err = f.mgr.ClaimTrigger(ctxA, "s1", &trigger.ClaimRequest{WorkflowVersion: "1.1.0"})
	require.NoError(t, err)
	assert.Nil(t, claimed.SetupGrant, "a claim inherits no grant")

	// An update without setup_grant removes it.
	require.NoError(t, f.mgr.UpdateTrigger(ctxA, withGrant(setupTrigger("s1", "1.1.0", nil), sgPerm)))
	require.NoError(t, f.mgr.UpdateTrigger(ctxA, setupTrigger("s1", "1.1.0", nil)))
	gone, _ := f.mgr.GetTrigger(ctxA, "s1")
	assert.Nil(t, gone.SetupGrant)
	rec = f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers/s1", nil)
	assert.NotContains(t, rec.Body.String(), "setup_grant")

	// An older stored trigger without the field reads as no grant.
	f.storeRaw(t, "old", `,"owner":"x"`)
	old, err := f.mgr.GetTrigger(ctxA, "old")
	require.NoError(t, err)
	assert.Nil(t, old.SetupGrant)
}

func TestSetupGrant_AuditDetails(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	wireRunRulePolicy(f.server)
	alice := f.person(t, "ts-alice", tsMSPA, false, sgPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), withGrant(setupTrigger("au", "1.0.0", nil), sgPerm, sgPerm2)))
	require.Error(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), withGrant(setupTrigger("au2", "1.0.0", nil), "config:push")))

	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tsMSPA})
	require.NoError(t, err)
	var okEntry, denied *business.AuditEntry
	for _, e := range entries {
		if e.Action != "trigger.create" {
			continue
		}
		if e.Result == business.AuditResultSuccess {
			okEntry = e
		} else {
			denied = e
		}
	}
	require.NotNil(t, okEntry)
	assert.Equal(t, sgPerm+","+sgPerm2, okEntry.Details["setup_grant"])
	assert.Equal(t, alice.ID, okEntry.Details["setup_grant_set_by"])
	assert.NotEmpty(t, okEntry.Details["setup_grant_set_at"])
	require.NotNil(t, denied)
	assert.Equal(t, "setup_grant_never_list", denied.Details["reason"])
}

func TestSetupGrant_RunNowOwnerOnly(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	wireRunRulePolicy(f.server)
	alice := f.person(t, "ts-alice", tsMSPA, false, sgPerms...)
	other := f.person(t, "ts-other", tsMSPA, false, sgPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), withGrant(setupTrigger("rn", "1.0.0", nil), sgPerm)))

	rec := f.doTrigger(t, other, http.MethodPost, "/api/v1/triggers/rn/execute", nil)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"code":"setup_grant_owner_only"`)

	reason, exec := f.fire(t, alice, "rn", nil)
	require.Empty(t, reason)
	require.NotNil(t, exec.Record)
	assert.Equal(t, []string{sgPerm}, exec.Record.SetupGrantPermissions)
}

func TestSetupGrant_Fire(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	wireRunRulePolicy(f.server)
	alice := f.person(t, "ts-alice", tsMSPA, false, sgPerms...)
	ctxA := ctxFor(alice, tsMSPA)

	t.Run("no grant: the plan and the run carry nothing", func(t *testing.T) {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("none", "1.0.0", nil)))
		reason, exec := f.fire(t, alice, "none", nil)
		require.Empty(t, reason)
		assert.Empty(t, exec.Record.SetupGrantPermissions)
		stored, err := f.engine.GetExecution(context.Background(), tsMSPA, exec.ID)
		require.NoError(t, err)
		assert.Empty(t, stored.Record.SetupGrantPermissions)
		plan, refusal := f.server.AuthorizeTriggerFire(context.Background(), f.stored(t, alice, "none"))
		require.Nil(t, refusal)
		assert.Nil(t, plan.SetupGrant)
	})

	t.Run("allowed: the checked list is on the plan and on the persisted execution", func(t *testing.T) {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, withGrant(setupTrigger("ok", "1.0.0", nil), sgPerm, sgPerm2)))
		plan, refusal := f.server.AuthorizeTriggerFire(context.Background(), f.stored(t, alice, "ok"))
		require.Nil(t, refusal)
		assert.Equal(t, []string{sgPerm, sgPerm2}, plan.SetupGrant)
		reason, exec := f.fire(t, alice, "ok", map[string]interface{}{"setup_grant_permissions": []interface{}{"config:push"}})
		require.Empty(t, reason)
		waitDone(t, f.engine, exec.ID)
		stored, err := f.engine.GetExecution(context.Background(), tsMSPA, exec.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{sgPerm, sgPerm2}, stored.Record.SetupGrantPermissions, "a payload never sets it")
		assert.Equal(t, "ok", stored.Record.SetupGrantTriggerID, "the run names the trigger whose grant it carries")
	})

	t.Run("owner lost a permission", func(t *testing.T) {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, withGrant(setupTrigger("lost", "1.0.0", nil), sgPerm)))
		f.mutatePerson(t, "ts-alice", func(a *account) {
			kept := a.Permissions[:0:0]
			for _, p := range a.Permissions {
				if p != sgPerm {
					kept = append(kept, p)
				}
			}
			a.Permissions = kept
		})
		reason, exec := f.fire(t, alice, "lost", nil)
		assert.Equal(t, trigger.FireReasonSetupGrantPermissionLost, reason)
		assert.Nil(t, exec)
		got := f.stored(t, alice, "lost")
		assert.Nil(t, got.Stopped, "a refusal, not a stop")
		assert.Equal(t, map[string]string{tsMSPA: trigger.FireReasonSetupGrantPermissionLost}, dropped(got.LastFire), "the target is dropped with the reason")
		f.mutatePerson(t, "ts-alice", func(a *account) { a.Permissions = append(a.Permissions, sgPerm) })
	})

	t.Run("the rule now refuses it", func(t *testing.T) {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, withGrant(setupTrigger("rule", "1.0.0", nil), sgPerm2)))
		require.NoError(t, f.server.assurancePolicyStore.SetPolicy(context.Background(), &business.AssurancePolicy{
			TenantID: tsMSPA, Overrides: []business.AssurancePolicyOverride{{PermissionID: sgPerm2, RequireUserPresence: true}},
		}))
		reason, exec := f.fire(t, alice, "rule", nil)
		assert.Equal(t, trigger.FireReasonSetupGrantNotAllowed, reason)
		assert.Nil(t, exec)
	})

	t.Run("a policy read error refuses the whole fire", func(t *testing.T) {
		f.server.assurancePolicyStore = errorAssurancePolicyStore{}
		reason, _ := f.fire(t, alice, "ok", nil)
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
		assert.Empty(t, f.stored(t, alice, "ok").LastFire.Dropped, "a read error is not a drop")
	})
}

// A target tenant that fails the set-up-grant check is dropped with the reason and the
// other targets fire (ADR-036 Amendment 3 point 6); with no target left the fire is
// refused. A policy read error still refuses the whole fire (fail closed).
func TestSetupGrant_FireDropsATargetThatFailsTheCheck(t *testing.T) {
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	wireRunRulePolicy(f.server)
	alice := f.person(t, "ts-alice", tsMSPA, false, sgPerms...)
	ctxA := ctxFor(alice, tsMSPA)
	requirePresence := func(tenantID string) {
		require.NoError(t, f.server.assurancePolicyStore.SetPolicy(context.Background(), &business.AssurancePolicy{
			TenantID: tenantID, Overrides: []business.AssurancePolicyOverride{{PermissionID: sgPerm2, RequireUserPresence: true}},
		}))
	}
	require.NoError(t, f.mgr.CreateTrigger(ctxA, withGrant(setupTrigger("part", "1.0.0", tenantsScope(tsMSPA, tsClient1)), sgPerm2)))

	t.Run("the rule refuses it in one target: that target is dropped, the other fires", func(t *testing.T) {
		requirePresence(tsClient1)
		reason, exec := f.fire(t, alice, "part", nil)
		require.Empty(t, reason)
		require.NotNil(t, exec)
		assert.Equal(t, []string{sgPerm2}, exec.Record.SetupGrantPermissions)
		last := f.stored(t, alice, "part").LastFire
		require.NotNil(t, last)
		assert.Equal(t, trigger.FireOutcomeStarted, last.Outcome)
		assert.Equal(t, []string{tsMSPA}, last.Targets)
		assert.Equal(t, map[string]string{tsClient1: trigger.FireReasonSetupGrantNotAllowed}, dropped(last))
		require.Len(t, last.Runs, 1)
		assert.Equal(t, tsMSPA, last.Runs[0].Tenant)
	})

	t.Run("refused when every target fails it", func(t *testing.T) {
		requirePresence(tsMSPA)
		reason, exec := f.fire(t, alice, "part", nil)
		assert.Equal(t, trigger.FireReasonSetupGrantNotAllowed, reason)
		assert.Nil(t, exec)
		got := f.stored(t, alice, "part")
		assert.Equal(t, map[string]string{tsMSPA: trigger.FireReasonSetupGrantNotAllowed, tsClient1: trigger.FireReasonSetupGrantNotAllowed}, dropped(got.LastFire))
		assert.Nil(t, got.Stopped, "a refusal, not a stop")
	})

	t.Run("mixed drop reasons with none left refuse as no_target", func(t *testing.T) {
		require.NoError(t, f.server.assurancePolicyStore.SetPolicy(context.Background(), &business.AssurancePolicy{TenantID: tsMSPA}))
		f.moveAccount(t, "ts-alice", tsClient1) // ts-msp-a is now outside alice's reach
		t.Cleanup(func() { f.moveAccount(t, "ts-alice", tsMSPA) })
		reason, exec := f.fire(t, alice, "part", nil)
		assert.Equal(t, trigger.FireReasonNoTarget, reason)
		assert.Nil(t, exec)
		assert.Equal(t, map[string]string{tsMSPA: trigger.FireReasonOwnerLostAccess, tsClient1: trigger.FireReasonSetupGrantNotAllowed},
			dropped(f.stored(t, alice, "part").LastFire))
	})
}
