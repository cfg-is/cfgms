// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package memory

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestStoreKeepsTheQueryLimitOfARole(t *testing.T) {
	store := NewStore()
	ctx := context.Background()
	limit := func(id string) int32 {
		role, err := store.GetRole(ctx, id)
		require.NoError(t, err)
		return role.QueryLimit
	}
	named := func(id string, limit int32) *common.Role {
		return &common.Role{Id: id, Name: id, TenantId: "tenant-a", QueryLimit: limit}
	}

	require.NoError(t, store.CreateRole(ctx, named("desk", 0)))
	assert.Equal(t, business.DefaultQueryLimit, limit("desk"))
	require.NoError(t, store.UpdateRole(ctx, named("desk", 90)))
	require.NoError(t, store.UpdateRole(ctx, named("desk", 0)))
	assert.Equal(t, int32(90), limit("desk"), "an update without a limit keeps it")
	assert.Error(t, store.UpdateRole(ctx, named("desk", -1)))
	assert.Error(t, store.CheckRoleUpdate(named("desk", business.MaxQueryLimit+1)))
	assert.Error(t, store.CreateRole(ctx, named("other", -1)))

	store.LoadRoles([]*common.Role{named("desk", business.DefaultQueryLimit), named("loaded", 0)})
	assert.Equal(t, int32(90), limit("desk"), "loading the default roles keeps a chosen limit")
	assert.Equal(t, business.DefaultQueryLimit, limit("loaded"))
}
