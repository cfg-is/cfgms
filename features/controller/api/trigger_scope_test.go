// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
)

// The scope tests use the set-up fixture's tree, read as: root > ts-msp-a > {client-1
// (ts-client-1), client-2 (ts-client-1b), client-3 (ts-client-1c, suspended)}, and
// root > ts-msp-b > client-9 (ts-client-2).
const (
	scClient1 = tsClient1
	scClient2 = "ts-client-1b"
	scClient3 = "ts-client-1c"
	scClient9 = tsClient2
)

// addSuspendedClient3 creates client-3 under ts-msp-a and suspends it.
func (f *triggerSetupFixture) addSuspendedClient3(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: scClient3, ParentID: tsMSPA}); err != nil && !errors.Is(err, tenant.ErrTenantExists) {
		require.NoError(t, err)
	}
	_, err := f.server.tenantManager.SuspendTenant(ctx, scClient3)
	require.NoError(t, err)
}

func clientsScope() *trigger.TriggerScope {
	return &trigger.TriggerScope{Mode: trigger.ScopeModeClients}
}

func setupReasonOf(t *testing.T, err error) string {
	t.Helper()
	var se *trigger.SetupError
	require.ErrorAs(t, err, &se)
	return se.Reason
}

// TestTriggerScope_SetupMatrix: who may set up which scope, and that every unavailable
// tenant gets the same answer.
func TestTriggerScope_SetupMatrix(t *testing.T) {
	t.Parallel()
	f := newTriggerSetupFixture(t)
	f.addSuspendedClient3(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctx := ctxFor(alice, tsMSPA)

	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("named", "1.0.0", tenantsScope(scClient1, scClient2))))
	require.NoError(t, f.mgr.CreateTrigger(ctx, setupTrigger("clients", "1.0.0", clientsScope())))
	got, err := f.mgr.GetTrigger(ctx, "clients")
	require.NoError(t, err)
	assert.Equal(t, trigger.ScopeModeClients, got.Scope.Mode)

	// Unavailable tenants: one identical 404 for each.
	var bodies []string
	for _, id := range []string{scClient9, tsMSPB, testRootTenantID, "ts-no-such-tenant"} {
		err := f.mgr.CreateTrigger(ctx, setupTrigger("refused", "1.0.0", tenantsScope(scClient1, id)))
		assert.ErrorIs(t, err, trigger.ErrScopeTenantUnavailable, id)
		assert.Equal(t, "scope_tenant_unavailable", setupReasonOf(t, err), id)
		rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("refused", "1.0.0", tenantsScope(id)))
		require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		bodies = append(bodies, withoutTimestamp(t, rec.Body.String()))
	}
	for _, b := range bodies {
		assert.Equal(t, bodies[0], b, "client-9, msp-b, root (msp-a's parent) and an unknown id answer byte-identically")
	}

	many := make([]string, workflow.MaxRunFanoutTargets+1)
	for i := range many {
		many[i] = fmt.Sprintf("ts-x-%d", i)
	}
	assert.Equal(t, "scope_tenant_duplicate", setupReasonOf(t, f.mgr.CreateTrigger(ctx, setupTrigger("refused", "1.0.0", tenantsScope(scClient1, scClient1)))))
	assert.Equal(t, "scope_tenants_too_many", setupReasonOf(t, f.mgr.CreateTrigger(ctx, setupTrigger("refused", "1.0.0", tenantsScope(many...)))))
	_, err = f.mgr.GetTrigger(ctx, "refused")
	assert.Error(t, err, "no refused trigger was stored")

	// A creator without workflow:execute.
	nox := f.person(t, "ts-nox", tsMSPA, false, "trigger:create")
	assert.Equal(t, "permission_missing", setupReasonOf(t, f.mgr.CreateTrigger(ctxFor(nox, tsMSPA), setupTrigger("nox", "1.0.0", tenantsScope(scClient1)))))

	// Root-scope and root-tenant creators: scope own only.
	operator := f.person(t, "ts-operator", "", true, setupPerms...)
	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)
	for _, p := range []*Principal{operator, rooted} {
		for _, scope := range []*trigger.TriggerScope{tenantsScope(tsMSPA), clientsScope()} {
			err := f.mgr.CreateTrigger(ctxFor(p, testRootTenantID), setupTrigger("root", "1.0.0", scope))
			assert.Equal(t, "scope_root_unsupported", setupReasonOf(t, err))
			assert.ErrorIs(t, err, trigger.ErrSetupInvalid)
		}
	}

	// A client-1 owner naming its sibling client-2: refused like an unknown tenant.
	carol := f.person(t, "ts-carol", scClient1, false, setupPerms...)
	rec := f.doTrigger(t, carol, http.MethodPost, "/api/v1/triggers", setupTrigger("sib", "1.0.0", tenantsScope(scClient2)))
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, bodies[0], withoutTimestamp(t, rec.Body.String()))
}

// TestTriggerScope_TenantIDMustMatchExactly: a case, space or path variant of a tenant id
// gets the same answer as an unknown tenant.
func TestTriggerScope_TenantIDMustMatchExactly(t *testing.T) {
	t.Parallel()
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("u", "1.0.0", tenantsScope("ts-no-such-tenant")))
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	unknown := withoutTimestamp(t, rec.Body.String())
	for _, id := range []string{"TS-Client-1", "Ts-client-1", " " + scClient1, tsMSPA + "/" + scClient1} {
		rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers", setupTrigger("v", "1.0.0", tenantsScope(id)))
		require.Equal(t, http.StatusNotFound, rec.Code, "%q: %s", id, rec.Body.String())
		assert.Equal(t, unknown, withoutTimestamp(t, rec.Body.String()), "%q answers like an unknown tenant", id)
	}
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("exact", "1.0.0", tenantsScope(scClient1))))
}
