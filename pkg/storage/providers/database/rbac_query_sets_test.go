// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package database

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestDatabaseRBACStore_QuerySetContract(t *testing.T) {
	business.QuerySetContract(t, ctxkeys.WithSystem(context.Background()), newDeleteRoleTestStore(t))
}

// The API decides that an administrator of a parent tenant may act on a tenant below
// and writes with a system context; the store itself lets a tenant caller act on its
// own tenant only.
func TestDatabaseRBACStore_RoleOfAnotherTenantNeedsTheSystemContext(t *testing.T) {
	store := newDeleteRoleTestStore(t)
	parent := context.WithValue(context.Background(), ctxkeys.TenantScopeKey, ctxkeys.NewTenantScope("qs-parent"))
	system := ctxkeys.WithSystem(parent)
	role := &common.Role{Id: "qs-child-role", Name: "desk", TenantId: "qs-child"}
	require.NoError(t, store.StoreRole(system, role))
	t.Cleanup(func() { _ = store.DeleteRole(ctxkeys.WithSystem(context.Background()), role.Id) })

	assert.ErrorIs(t, store.SetRoleQuerySet(parent, role.Id, business.DefaultQuerySetID, "all"), ErrCrossTenantAccessDenied)
	renamed := &common.Role{Id: role.Id, Name: "front desk", TenantId: "qs-child", QuerySetId: "agent-default"}
	assert.ErrorIs(t, store.UpdateRoleAndQuerySet(parent, renamed, business.DefaultQuerySetID), ErrCrossTenantAccessDenied)
	require.NoError(t, store.SetRoleQuerySet(system, role.Id, business.DefaultQuerySetID, "all"))
	require.NoError(t, store.UpdateRoleAndQuerySet(system, renamed, "all"))
}

// legacyRBACRolesSchemaPG is rbac_roles as the previous version creates it.
const legacyRBACRolesSchemaPG = `
CREATE TABLE rbac_roles (
	id VARCHAR(255) PRIMARY KEY,
	name VARCHAR(255) NOT NULL,
	description TEXT DEFAULT '',
	permission_ids JSONB NOT NULL DEFAULT '[]',
	is_system_role BOOLEAN NOT NULL DEFAULT FALSE,
	tenant_id VARCHAR(255) DEFAULT '',
	parent_role_id VARCHAR(255) DEFAULT NULL,
	inheritance_type INTEGER DEFAULT 0,
	created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
	FOREIGN KEY (parent_role_id) REFERENCES rbac_roles(id) ON DELETE SET NULL
)`

// legacyRoleUpsertPG is the role write of the previous version.
const legacyRoleUpsertPG = `
INSERT INTO rbac_roles (id, name, description, permission_ids, is_system_role, tenant_id)
VALUES ($1, $2, '', '[]', false, 'tenant-a')
ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, updated_at = NOW()`

func TestCreateRBACTables_UpgradesRolesWithoutAQuerySet(t *testing.T) {
	skipInKeepSchemaMode(t, "seeds a legacy rbac_roles table the applied schema already holds")
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	for _, table := range []string{"rbac_role_assignments", "rbac_roles"} {
		require.NoError(t, dropTableForTest(ctx, db, table))
	}
	t.Cleanup(func() { _ = dropTableForTest(context.Background(), db, "rbac_roles") })
	_, err := db.ExecContext(ctx, legacyRBACRolesSchemaPG)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, legacyRoleUpsertPG, "old-role", "Old")
	require.NoError(t, err)

	schemas := NewDatabaseSchemas()
	require.NoError(t, schemas.CreateRBACTables(ctx, db))
	require.NoError(t, schemas.CreateRBACTables(ctx, db), "a second start")

	set := func(id string) string {
		var value string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT query_set_id FROM rbac_roles WHERE id = $1`, id).Scan(&value))
		return value
	}
	assert.Equal(t, business.DefaultQuerySetID, set("old-role"))

	// A node of the previous version keeps writing next to this one.
	_, err = db.ExecContext(ctx, `UPDATE rbac_roles SET query_set_id = 'all' WHERE id = 'old-role'`)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, legacyRoleUpsertPG, "old-role", "Renamed")
	require.NoError(t, err)
	assert.Equal(t, "all", set("old-role"), "an old write does not clear the set")
	_, err = db.ExecContext(ctx, legacyRoleUpsertPG, "new-old-role", "New")
	require.NoError(t, err)
	assert.Equal(t, business.DefaultQuerySetID, set("new-old-role"))
}

func TestRLSQuerySets(t *testing.T) {
	owner := newDeleteRoleTestStore(t)
	const role = "cfgms_query_set_probe"
	probe := provisionTableProbe(t, owner.db, role, newProbePassword(t), "rbac_query_sets")
	// The shared probe has no DELETE, which the delete policy needs to be tested.
	_, err := owner.db.Exec("GRANT DELETE ON rbac_query_sets TO " + role)
	require.NoError(t, err)
	store := &DatabaseRBACStore{db: probe}
	ctx := context.Background()
	now := time.Now().UTC()
	set := &business.QuerySet{ID: "rls-set", TenantID: "rls-tenant-a", Name: "a", Version: 1, CreatedAt: now, UpdatedAt: now}
	t.Cleanup(func() { _ = owner.DeleteQuerySet(context.Background(), set.ID) })

	require.NoError(t, store.StoreQuerySet(ctx, set))
	set.Version = 2
	require.NoError(t, store.StoreQuerySet(ctx, set))
	_, err = store.GetQuerySet(ctx, set.ID)
	require.NoError(t, err)

	// Without the tenant of the row, and with another one, no write reaches it.
	for _, tenant := range []string{"", "rls-tenant-b"} {
		n, err := store.execAsTenant(ctx, tenant, `DELETE FROM rbac_query_sets WHERE id = $1`, set.ID)
		require.NoError(t, err)
		assert.Zero(t, n, "delete as %q", tenant)
		_, err = store.execAsTenant(ctx, tenant, `INSERT INTO rbac_query_sets
			(id, tenant_id, name, version, created_at, updated_at) VALUES ('rls-other', 'rls-tenant-a', 'x', 1, now(), now())`)
		assert.Error(t, err, "insert as %q", tenant)
	}
	visible := func(tenant string) int {
		tx, err := probe.BeginTx(ctx, &sql.TxOptions{})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		require.NoError(t, setTenantLocal(ctx, tx, tenant))
		var n int
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT count(*) FROM rbac_query_sets WHERE id = $1`, set.ID).Scan(&n))
		return n
	}
	assert.Equal(t, 1, visible("rls-tenant-a"))
	assert.Equal(t, 0, visible("rls-tenant-b"))

	require.NoError(t, store.DeleteQuerySet(ctx, set.ID))
}
