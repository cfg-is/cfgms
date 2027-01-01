// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package rbac

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func queryLimitOf(t *testing.T, m *Manager, roleID string) int32 {
	t.Helper()
	cached, err := m.GetRole(context.Background(), roleID)
	require.NoError(t, err)
	stored, err := m.GetRBACStore().GetRole(context.Background(), roleID)
	require.NoError(t, err)
	assert.Equal(t, stored.QueryLimit, cached.QueryLimit, "cache and store of %s", roleID)
	return cached.QueryLimit
}

func TestTenantAgentRole(t *testing.T) {
	manager := startManager(t, filepath.Join(t.TempDir(), "rbac.db"))
	ctx := context.Background()
	require.NoError(t, manager.CreateTenantDefaultRoles(ctx, "tenant-a"))
	role, err := manager.GetRole(ctx, "tenant-a.tenant.agent")
	require.NoError(t, err)
	assert.Equal(t, "Tenant Agent", role.Name)
	assert.Equal(t, "Read-only access within tenant scope for an agent account, with a question limit for machine speed",
		role.Description)
	assert.Equal(t, []string{"steward.read", "config.read", "module.read", "tenant.read"}, role.PermissionIds)
	assert.Equal(t, "tenant-a", role.TenantId)
	assert.False(t, role.IsSystemRole)
	assert.Equal(t, business.AgentDefaultQuerySetID, querySetOf(t, manager, role.Id))
	assert.Equal(t, business.AgentQueryLimit, queryLimitOf(t, manager, role.Id))
}

func TestRoleWritesKeepTheQueryLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rbac.db")
	manager := startManager(t, path)
	ctx := WithSensitiveOperationJustification(context.Background(), "test of the query limit of a role")
	role := &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}
	require.NoError(t, manager.CreateRole(ctx, role))
	assert.Equal(t, business.DefaultQueryLimit, queryLimitOf(t, manager, "desk"))

	require.NoError(t, manager.UpdateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a", QueryLimit: 90}))
	require.NoError(t, manager.UpdateRole(ctx, &common.Role{Id: "desk", Name: "Front desk", TenantId: "tenant-a"}))
	assert.Equal(t, int32(90), queryLimitOf(t, manager, "desk"))
	assert.Error(t, manager.UpdateRole(ctx,
		&common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a", QueryLimit: business.MaxQueryLimit + 1}))
	assert.Error(t, manager.CreateRole(ctx,
		&common.Role{Id: "other", Name: "Other", TenantId: "tenant-a", QueryLimit: -1}))
	_, err := manager.GetRole(ctx, "other")
	assert.Error(t, err)

	// A chosen limit of a system role survives a controller start.
	system, err := manager.GetRBACStore().GetRole(ctx, "system.admin")
	require.NoError(t, err)
	require.NoError(t, manager.GetRBACStore().SetRoleQueryLimit(ctx, system.Id, system.QueryLimit, 120))
	assert.Equal(t, int32(120), queryLimitOf(t, startManager(t, path), "system.admin"))
}

func TestSetRoleQueryLimit_ChangesTheLimitAlone(t *testing.T) {
	manager := startManager(t, filepath.Join(t.TempDir(), "rbac.db"))
	ctx := WithSensitiveOperationJustification(context.Background(), "test of the query limit of a role")
	require.NoError(t, manager.CreateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}))
	// A permission change made by another node, which this cache does not hold.
	require.NoError(t, manager.GetRBACStore().UpdateRole(ctx, &common.Role{
		Id: "desk", Name: "Desk", TenantId: "tenant-a", PermissionIds: []string{"steward.read"}}))

	require.NoError(t, manager.SetRoleQueryLimit(ctx, "desk", business.DefaultQueryLimit, 90))
	assert.Equal(t, int32(90), queryLimitOf(t, manager, "desk"))
	cached, err := manager.GetRole(ctx, "desk")
	require.NoError(t, err)
	assert.Equal(t, []string{"steward.read"}, cached.PermissionIds, "the cache holds the record of the store")
	assert.ErrorIs(t, manager.SetRoleQueryLimit(ctx, "desk", business.DefaultQueryLimit, 100),
		business.ErrRoleQueryLimitChanged)
	assert.Equal(t, int32(90), queryLimitOf(t, manager, "desk"))
}
