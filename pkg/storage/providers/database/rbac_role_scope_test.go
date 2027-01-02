// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// A role of a tenant below the caller's, written through the RBAC manager to the real
// PostgreSQL store. The store allows a tenant caller its own tenant only, so the write
// needs the context the role routes build with rbac.WithRoleTenant. These tests skip
// when the test database is unavailable.
package database

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
)

func newRoleScopeManager(t *testing.T) (*rbac.Manager, *DatabaseRBACStore) {
	t.Helper()
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	auditStore, err := NewDatabaseAuditStore(db, getTestConfig())
	require.NoError(t, err)
	store, err := NewDatabaseRBACStore(db, getTestConfig())
	require.NoError(t, err)
	manager := rbac.NewManagerWithStorage(auditStore, store)
	require.NoError(t, manager.Initialize(ctxkeys.WithSystem(context.Background())))
	t.Cleanup(func() { _ = manager.Close(context.Background()) })
	return manager, store
}

// roleScopeCaller is the context of a request by an account of tenantID.
func roleScopeCaller(tenantID string) context.Context {
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope(tenantID))
	return rbac.WithSensitiveOperationJustification(ctx, "test: a role of a tenant below")
}

func TestDatabaseRBACStore_RoleOfATenantBelowTheCallers(t *testing.T) {
	manager, store := newRoleScopeManager(t)
	below := rbac.WithRoleTenant(roleScopeCaller("msp"), "msp-client")
	system := ctxkeys.WithSystem(context.Background())
	role := func(name, permission string) *common.Role {
		return &common.Role{Id: "below", Name: name, TenantId: "msp-client", PermissionIds: []string{permission}}
	}

	require.NoError(t, manager.CreateRole(below, role("Created", "steward.read")))
	stored, err := store.GetRole(system, "below")
	require.NoError(t, err)
	assert.Equal(t, "msp-client", stored.TenantId)
	assert.Equal(t, []string{"steward.read"}, stored.PermissionIds)

	require.NoError(t, manager.UpdateRole(below, role("Changed", "config.read")))
	stored, err = store.GetRole(system, "below")
	require.NoError(t, err)
	assert.Equal(t, "Changed", stored.Name)
	assert.Equal(t, []string{"config.read"}, stored.PermissionIds)

	require.NoError(t, manager.DeleteRole(below, "below"))
	_, err = store.GetRole(system, "below")
	require.ErrorContains(t, err, "not found")
}

func TestDatabaseRBACStore_RoleOfAnotherTenantStaysRefused(t *testing.T) {
	manager, store := newRoleScopeManager(t)

	for name, ctx := range map[string]context.Context{
		"context not moved":       roleScopeCaller("msp"),
		"moved to another tenant": rbac.WithRoleTenant(roleScopeCaller("msp"), "msp-client-2"),
		"moved to no tenant":      rbac.WithRoleTenant(roleScopeCaller("msp"), ""),
		"locked to its tenant":    rbac.WithRoleTenant(ctxkeys.WithExactTenantLock(roleScopeCaller("msp"), "msp"), "msp-client"),
	} {
		err := manager.CreateRole(ctx, &common.Role{Id: "refused", Name: "Refused", TenantId: "msp-client"})
		require.ErrorIs(t, err, ErrCrossTenantAccessDenied, name)
		_, err = store.GetRole(ctxkeys.WithSystem(context.Background()), "refused")
		require.ErrorContains(t, err, "not found", name)
	}
}
