// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// setupRecord is what one set-up audit entry says under a tenant.
type setupRecord struct {
	action  string
	result  business.AuditResult
	inScope interface{}
	reason  interface{}
}

// fixtureClientID matches a whole client or site tenant ID of the trigger fixtures. They all
// begin with ts-client- or ts-site-; addClient requires it of the ones that a test adds.
var fixtureClientID = regexp.MustCompile(`ts-(?:client|site)-[a-z0-9-]+`)

// assertNamesNoOtherClient checks that e, an entry under tenantID, holds the ID of no other
// client or site tenant of the fixture, also not inside a list ("a,b") or a pair ("a=reason").
func assertNamesNoOtherClient(t *testing.T, tenantID string, e *business.AuditEntry) {
	t.Helper()
	raw, err := json.Marshal(e)
	require.NoError(t, err)
	for _, id := range fixtureClientID.FindAllString(string(raw), -1) {
		assert.Equal(t, tenantID, id, "%s's entry of %s names another client", tenantID, e.Action)
	}
}

// setupRecords is the set-up audit entries of trigger id under tenantID, oldest first. For
// a tenant other than the trigger's (ts-msp-a) it also checks that each entry holds the
// trigger's id, tenant and owner, and names none of the fixture's other client tenants.
func (f *triggerSetupFixture) setupRecords(t *testing.T, tenantID, id, owner string) []setupRecord {
	t.Helper()
	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{
		TenantID: tenantID, ResourceIDs: []string{id},
	})
	require.NoError(t, err)
	// By sequence number: two entries can have the same timestamp.
	slices.SortFunc(entries, func(a, b *business.AuditEntry) int { return cmp.Compare(a.SequenceNumber, b.SequenceNumber) })
	var out []setupRecord
	for _, e := range entries {
		require.Equal(t, "trigger", e.ResourceType)
		out = append(out, setupRecord{e.Action, e.Result, e.Details["in_scope"], e.Details["reason"]})
		if tenantID == tsMSPA {
			continue
		}
		assert.Equal(t, id, e.Details["trigger_id"])
		assert.Equal(t, tsMSPA, e.Details["trigger_tenant"])
		assert.Equal(t, owner, e.Details["owner"])
		assertNamesNoOtherClient(t, tenantID, e)
	}
	return out
}

func okRecord(action string, inScope interface{}) setupRecord {
	return setupRecord{action: action, result: business.AuditResultSuccess, inScope: inScope}
}

func failedRecord(action string, inScope interface{}, reason string) setupRecord {
	return setupRecord{action, business.AuditResultFailure, inScope, reason}
}

// TestTriggerSetupAudit_EveryCoveredTenantSeesEachAction: each set-up action on a trigger
// with a tenants or a clients scope is recorded under every client the scope covers, a
// suspended one too, and under no other tenant.
func TestTriggerSetupAudit_EveryCoveredTenantSeesEachAction(t *testing.T) {
	for name, scope := range map[string]*trigger.TriggerScope{
		"tenants": tenantsScope(scClient1, scClient2, scClient3),
		"clients": clientsScope(),
	} {
		t.Run(name, func(t *testing.T) {
			f := newTriggerSetupFixture(t)
			f.addClient(t, scClient3, tsMSPA)
			f.publish(t, "1.0.0", false)
			alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
			ctx := ctxFor(alice, tsMSPA)

			require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("all", "1.0.0", scope)))
			require.NoError(t, f.mgr.UpdateTrigger(ctx, setupTrigger("all", "1.0.0", scope)))
			_, err := f.mgr.ClaimTrigger(ctx, "all", &trigger.ClaimRequest{WorkflowVersion: "1.0.0", Scope: scope})
			require.NoError(t, err)
			f.addSuspendedClient3(t)
			require.NoError(t, f.mgr.DisableTrigger(ctx, "all"))
			require.NoError(t, f.mgr.EnableTrigger(ctx, "all"))
			rec := accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-alice/revoke-set-up", nil,
				map[string]string{"username": "ts-alice"}, testAdminPrincipal())
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, []string{"all"}, decodeRevocation(t, rec).RevokedSetUp)
			require.NoError(t, f.mgr.DeleteTrigger(ctx, "all"))

			actions := []string{"trigger.create", "trigger.update", "trigger.claim", "trigger.disable", "trigger.enable", "trigger.revoke", "trigger.delete"}
			var own, copied []setupRecord
			for _, a := range actions {
				own = append(own, okRecord(a, nil))
				copied = append(copied, okRecord(a, true))
			}
			own[slices.Index(actions, "trigger.revoke")].reason = trigger.StopReasonOwnerAccessRevoked
			assert.Equal(t, own, f.setupRecords(t, tsMSPA, "all", alice.ID))
			for _, client := range []string{scClient1, scClient2, scClient3} {
				assert.Equal(t, copied, f.setupRecords(t, client, "all", alice.ID), client)
			}
			for _, other := range []string{tsSite1, tsMSPB, scClient9} {
				assert.Empty(t, f.setupRecords(t, other, "all", alice.ID), other)
			}
		})
	}
}

// TestTriggerSetupAudit_ATenantThatLeavesTheScopeSeesIt: an update or a claim that takes a
// tenant out of the scope, by its list or by its mode, is recorded under that tenant with
// in_scope false; the next change is not.
func TestTriggerSetupAudit_ATenantThatLeavesTheScopeSeesIt(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)
	update := func(scope *trigger.TriggerScope) {
		t.Helper()
		require.NoError(t, f.mgr.UpdateTrigger(ctx, setupTrigger("sc", "1.0.0", scope)))
	}

	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("sc", "1.0.0", tenantsScope(scClient1, scClient2))))
	update(tenantsScope(scClient1))
	update(clientsScope())
	update(tenantsScope(tsMSPA, scClient2))
	update(nil)
	update(nil)
	assert.Equal(t, []setupRecord{
		okRecord("trigger.create", true), okRecord("trigger.update", true), okRecord("trigger.update", true),
		okRecord("trigger.update", false),
	}, f.setupRecords(t, scClient1, "sc", alice.ID))
	assert.Equal(t, []setupRecord{
		okRecord("trigger.create", true), okRecord("trigger.update", false), okRecord("trigger.update", true),
		okRecord("trigger.update", true), okRecord("trigger.update", false),
	}, f.setupRecords(t, scClient2, "sc", alice.ID))
	assert.Len(t, f.setupRecords(t, tsMSPA, "sc", alice.ID), 6, "one entry per action under the trigger's tenant")

	// A claim that names no scope resets it to own.
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("cl", "1.0.0", clientsScope())))
	before := len(f.setupRecords(t, scClient1, "cl", alice.ID))
	require.Equal(t, 1, before)
	_, err := f.mgr.ClaimTrigger(ctxFor(bob, tsMSPA), "cl", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.NoError(t, err)
	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	claims, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: scClient1, Actions: []string{"trigger.claim"}})
	require.NoError(t, err)
	require.Len(t, claims, 1)
	assert.Equal(t, false, claims[0].Details["in_scope"])
	assert.Equal(t, bob.ID, claims[0].Details["owner"])
	assert.Equal(t, bob.ID, claims[0].UserID)
}

// TestTriggerSetupAudit_ARefusedActionStaysUnderTheTriggersTenant: a refused create, update
// or claim is recorded under the trigger's tenant only, whatever its scope and the stored
// scope cover.
func TestTriggerSetupAudit_ARefusedActionStaysUnderTheTriggersTenant(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("ref", "1.0.0", clientsScope())))

	require.Error(t, f.mgr.UpdateTrigger(ctx, setupTrigger("ref", "9.9.9", clientsScope())))
	require.Error(t, f.mgr.UpdateTrigger(ctx, setupTrigger("ref", "1.0.0", tenantsScope(scClient1, scClient9))))
	_, err := f.mgr.ClaimTrigger(ctx, "ref", &trigger.ClaimRequest{WorkflowVersion: "9.9.9", Scope: clientsScope()})
	require.Error(t, err)
	require.Error(t, f.mgr.CreateTrigger(ctx, setupTrigger("ref-2", "9.9.9", clientsScope())))

	for _, client := range []string{scClient1, scClient2} {
		assert.Equal(t, []setupRecord{okRecord("trigger.create", true)}, f.setupRecords(t, client, "ref", alice.ID), client)
		assert.Empty(t, f.setupRecords(t, client, "ref-2", alice.ID), client)
	}
	assert.Empty(t, f.setupRecords(t, scClient9, "ref", alice.ID))
	denied := 0
	for _, r := range f.setupRecords(t, tsMSPA, "ref", alice.ID) {
		if r.result == business.AuditResultDenied {
			denied++
		}
	}
	assert.Equal(t, 3, denied)
}

// TestTriggerSetupAudit_ATenantOutsideTheSubtreeGetsNothing: a listed tenant that was moved
// to another MSP or deleted gets no record of a later change, and stops no change.
func TestTriggerSetupAudit_ATenantOutsideTheSubtreeGetsNothing(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.addClient(t, "ts-client-1e", tsMSPA)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("mv", "1.0.0", tenantsScope(scClient1, scClient2, "ts-client-1e"))))
	f.reparent(t, scClient2, tsMSPB)
	require.NoError(t, f.server.tenantManager.DeleteTenant(context.Background(), "ts-client-1e"))

	require.NoError(t, f.mgr.DisableTrigger(ctx, "mv"))
	require.NoError(t, f.mgr.UpdateTrigger(ctx, setupTrigger("mv", "1.0.0", nil)))
	created := okRecord("trigger.create", true)
	assert.Equal(t, []setupRecord{created, okRecord("trigger.disable", true), okRecord("trigger.update", false)}, f.setupRecords(t, scClient1, "mv", alice.ID))
	assert.Equal(t, []setupRecord{created}, f.setupRecords(t, scClient2, "mv", alice.ID))
	assert.Equal(t, []setupRecord{created}, f.setupRecords(t, "ts-client-1e", "mv", alice.ID))
	assert.Len(t, f.setupRecords(t, tsMSPA, "mv", alice.ID), 3)
}

// childListingFailingStore is the real tenant store whose listing of ts-msp-a's clients
// fails.
type childListingFailingStore struct{ tenant.Store }

func (s childListingFailingStore) ListTenants(ctx context.Context, filter *business.TenantFilter) ([]*business.TenantData, error) {
	if filter != nil && filter.ParentID == tsMSPA {
		return nil, errors.New("client listing unavailable")
	}
	return s.Store.ListTenants(ctx, filter)
}

// TestTriggerSetupAudit_TenantsThatCannotBeRead: while the clients cannot be listed, an
// update that takes them out of the scope is refused, leaves the stored trigger and is
// recorded as a failure; a disable is made and is recorded under the trigger's tenant.
func TestTriggerSetupAudit_TenantsThatCannotBeRead(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("rd", "1.0.0", clientsScope())))

	f.useTenantStore(t, func(real tenant.Store) tenant.Store { return childListingFailingStore{Store: real} })

	err := f.mgr.UpdateTrigger(ctx, setupTrigger("rd", "1.0.0", nil))
	require.ErrorIs(t, err, trigger.ErrSetupAuditUnavailable)
	stored, err := f.mgr.LoadTriggerForFire(context.Background(), "rd")
	require.NoError(t, err)
	assert.Equal(t, trigger.ScopeModeClients, stored.EffectiveScopeMode())

	require.NoError(t, f.mgr.DisableTrigger(ctx, "rd"))
	assert.Equal(t, []setupRecord{
		okRecord("trigger.create", nil), failedRecord("trigger.update", nil, "audit_failed"), okRecord("trigger.disable", nil),
	}, f.setupRecords(t, tsMSPA, "rd", alice.ID))
	assert.Equal(t, []setupRecord{okRecord("trigger.create", true)}, f.setupRecords(t, scClient1, "rd", alice.ID))
}

// ancestryFailingFor is the real tenant store whose ancestry lookup of one tenant fails.
type ancestryFailingFor struct {
	tenant.Store
	id string
}

func (s ancestryFailingFor) IsTenantAncestor(ctx context.Context, ancestor, id string) (bool, error) {
	if id == s.id {
		return false, errors.New("tenant ancestry unavailable")
	}
	return s.Store.IsTenantAncestor(ctx, ancestor, id)
}

// TestTriggerSetupAudit_OneTenantThatCannotBeRead: while one listed tenant cannot be read, a
// disable is recorded under the tenants that could be, and so is the failure of a refused
// update and of a refused claim, with the reason and without in_scope.
func TestTriggerSetupAudit_OneTenantThatCannotBeRead(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("one", "1.0.0", tenantsScope(scClient1, scClient2))))

	f.useTenantStore(t, func(real tenant.Store) tenant.Store { return ancestryFailingFor{Store: real, id: scClient1} })

	require.NoError(t, f.mgr.DisableTrigger(ctx, "one"))
	created, disabled := okRecord("trigger.create", true), okRecord("trigger.disable", true)
	assert.Equal(t, []setupRecord{created}, f.setupRecords(t, scClient1, "one", alice.ID))
	assert.Equal(t, []setupRecord{created, disabled}, f.setupRecords(t, scClient2, "one", alice.ID))
	assert.Len(t, f.setupRecords(t, tsMSPA, "one", alice.ID), 2)

	// The scope check of these set-ups passes: only the scope they replace names the tenant
	// that cannot be read.
	require.ErrorIs(t, f.mgr.UpdateTrigger(ctx, setupTrigger("one", "1.0.0", tenantsScope(scClient2))), trigger.ErrSetupAuditUnavailable)
	_, err := f.mgr.ClaimTrigger(ctx, "one", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
	require.ErrorIs(t, err, trigger.ErrSetupAuditUnavailable)
	assert.Equal(t, []setupRecord{
		created, disabled, failedRecord("trigger.update", nil, "audit_failed"), failedRecord("trigger.claim", nil, "audit_failed"),
	}, f.setupRecords(t, scClient2, "one", alice.ID))
	assert.Equal(t, []setupRecord{created}, f.setupRecords(t, scClient1, "one", alice.ID))
	stored, err := f.mgr.LoadTriggerForFire(context.Background(), "one")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{scClient1, scClient2}, stored.ScopeTenants(), "the scope is what it was")
}

// TestTriggerSetupAudit_AFailureSaysWhetherTheChangeStays: the copies of a failed change
// name the reason. They hold in_scope only when the change stays, and then it is that of
// the changed scope.
func TestTriggerSetupAudit_AFailureSaysWhetherTheChangeStays(t *testing.T) {
	f := newTriggerSetupFixture(t)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)
	record := func(id, reason string, notMade bool) {
		t.Helper()
		before, after := setupTrigger(id, "1.0.0", tenantsScope(scClient1)), setupTrigger(id, "1.0.0", tenantsScope(scClient2))
		for _, tr := range []*trigger.Trigger{before, after} {
			tr.TenantID, tr.Owner = tsMSPA, alice.ID
		}
		require.NoError(t, (&triggerSetupAuditor{s: f.server}).RecordTriggerSetup(ctx, trigger.SetupAuditEvent{
			Action: "trigger.update", Trigger: after, Previous: before, Settled: true,
			Result: trigger.SetupAuditFailure, Reason: reason, NotMade: notMade,
		}))
	}

	record("stays", "audit_failed_not_undone", false)
	assert.Equal(t, []setupRecord{failedRecord("trigger.update", false, "audit_failed_not_undone")}, f.setupRecords(t, scClient1, "stays", alice.ID))
	assert.Equal(t, []setupRecord{failedRecord("trigger.update", true, "audit_failed_not_undone")}, f.setupRecords(t, scClient2, "stays", alice.ID))

	record("undone", "audit_failed", true)
	for _, client := range []string{scClient1, scClient2} {
		assert.Equal(t, []setupRecord{failedRecord("trigger.update", nil, "audit_failed")}, f.setupRecords(t, client, "undone", alice.ID), client)
	}
}

// TestTriggerSetupAudit_ACreateThatIsNotStoredSaysSo: a create whose ID another node has
// just stored is recorded as done and then as failed, under every tenant alike.
func TestTriggerSetupAudit_ACreateThatIsNotStoredSaysSo(t *testing.T) {
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	now := time.Now().UTC()
	require.NoError(t, f.ts.StoreTrigger(context.Background(), &business.TriggerRecord{
		ID: "dup", TenantID: tsMSPB, Name: "dup", Type: string(trigger.TriggerTypeManual), Status: string(trigger.TriggerStatusActive),
		WorkflowName: tsWF, CreatedAt: now, UpdatedAt: now,
	}))

	require.Error(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("dup", "1.0.0", clientsScope())))
	for _, client := range []string{scClient1, scClient2} {
		assert.Equal(t, []setupRecord{
			okRecord("trigger.create", true), failedRecord("trigger.create", nil, "store_failed"),
		}, f.setupRecords(t, client, "dup", alice.ID), client)
	}
	assert.Len(t, f.setupRecords(t, tsMSPA, "dup", alice.ID), 2)
}
