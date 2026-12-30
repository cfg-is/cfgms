// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
)

// QuerySetContract verifies the query set methods of an RBACStore and how it
// keeps the query set of a role. IDs and tenants are unique per call, so the
// store need not be empty. ctx must be allowed to write roles of any tenant.
func QuerySetContract(t *testing.T, ctx context.Context, store RBACStore) {
	t.Helper()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	t.Run("query sets", func(t *testing.T) { querySetRecordContract(t, ctx, store, suffix) })
	t.Run("query set names", func(t *testing.T) { querySetNameContract(t, ctx, store, suffix) })
	t.Run("role query set", func(t *testing.T) { roleQuerySetContract(t, ctx, store, suffix) })
	t.Run("set role query set", func(t *testing.T) { setRoleQuerySetContract(t, ctx, store, suffix) })
}

func querySetRecordContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	tenant, other := "qs-a-"+suffix, "qs-b-"+suffix
	now := time.Now().UTC().Truncate(time.Millisecond)
	set := &QuerySet{
		ID: "set-1-" + suffix, TenantID: tenant, Name: "Helpdesk", Description: "desk",
		FactKinds: []string{"os", "processes"}, Tables: []string{"processes"}, AllowRaw: true,
		Version: 1, CreatedAt: now, UpdatedAt: now,
		Openings: []QuerySetOpening{contractOpening("shell_history", now), contractOpening("authorized_keys", now)},
	}
	require.NoError(t, store.StoreQuerySet(ctx, set))
	assert.ErrorIs(t, store.StoreQuerySet(ctx, set), ErrQuerySetVersionConflict, "a second create of the ID")

	got, err := store.GetQuerySet(ctx, set.ID)
	require.NoError(t, err)
	assert.True(t, got.CreatedAt.Equal(now))
	assert.True(t, got.UpdatedAt.Equal(now))
	got.CreatedAt, got.UpdatedAt = now, now
	assert.Equal(t, set, got)

	listed, err := store.ListQuerySets(ctx, tenant)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, set.Openings, listed[0].Openings, "ListQuerySets")

	changed := *set
	changed.Version, changed.Openings = 2, []QuerySetOpening{contractOpening("process_envs", now.Add(time.Minute))}
	require.NoError(t, store.StoreQuerySet(ctx, &changed))
	got, err = store.GetQuerySet(ctx, set.ID)
	require.NoError(t, err)
	assert.Equal(t, changed.Openings, got.Openings, "an update replaces the openings")

	next := *set
	next.Openings = nil
	next.Name, next.FactKinds, next.Tables, next.AllowRaw = "Desk", nil, nil, false
	next.Version, next.UpdatedAt = 3, now.Add(time.Second)
	next.CreatedAt = now.Add(time.Hour)
	require.NoError(t, store.StoreQuerySet(ctx, &next))
	got, err = store.GetQuerySet(ctx, set.ID)
	require.NoError(t, err)
	assert.Equal(t, "Desk", got.Name)
	assert.Equal(t, int64(3), got.Version)
	assert.False(t, got.AllowRaw)
	assert.Empty(t, got.FactKinds)
	assert.Empty(t, got.Tables)
	assert.Empty(t, got.Openings, "an update without openings removes them")
	assert.True(t, got.CreatedAt.Equal(now), "an update keeps the creation time")

	stale := *set
	stale.Name, stale.Version = "Stale", 3
	assert.ErrorIs(t, store.StoreQuerySet(ctx, &stale), ErrQuerySetVersionConflict, "a lost update")
	moved := next
	moved.TenantID, moved.Version = other, 4
	assert.ErrorIs(t, store.StoreQuerySet(ctx, &moved), ErrQuerySetVersionConflict, "a set does not change its tenant")

	later := next
	later.Version = 7
	require.NoError(t, store.StoreQuerySet(ctx, &later), "the migration tool writes a higher version at once")

	second := &QuerySet{ID: "set-2-" + suffix, TenantID: other, Name: "Other", Version: 1, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, store.StoreQuerySet(ctx, second))
	mine, err := store.ListQuerySets(ctx, tenant)
	require.NoError(t, err)
	require.Len(t, mine, 1)
	assert.Equal(t, set.ID, mine[0].ID)
	assert.Empty(t, mine[0].Openings)
	all, err := store.ListQuerySets(ctx, "")
	require.NoError(t, err)
	var ids []string
	for _, s := range all {
		ids = append(ids, s.ID)
	}
	assert.Subset(t, ids, []string{set.ID, second.ID})

	require.NoError(t, store.DeleteQuerySet(ctx, set.ID))
	require.NoError(t, store.DeleteQuerySet(ctx, second.ID))
	_, err = store.GetQuerySet(ctx, set.ID)
	assert.ErrorIs(t, err, ErrQuerySetNotFound)
	assert.ErrorIs(t, store.DeleteQuerySet(ctx, set.ID), ErrQuerySetNotFound)
}

// contractOpening returns an opening of the table with every field set.
func contractOpening(table string, at time.Time) QuerySetOpening {
	return QuerySetOpening{
		Table: table, OpenedBy: "account-1", OpenedAt: at, Nonce: "nonce-" + table,
		ExpiresAt:    at.Add(5 * time.Minute),
		CredentialID: []byte{0x00, 0x01, 0xff}, AuthenticatorData: []byte{0x02, 0x00},
		ClientDataJSON: []byte(`{"type":"webauthn.get"}`), Signature: []byte{0xde, 0xad},
	}
}

// querySetNameContract verifies that a name is unique in its tenant, ignoring case.
func querySetNameContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	tenant, now := "qs-name-"+suffix, time.Now().UTC()
	set := func(id, tenantID, name string, version int64) *QuerySet {
		return &QuerySet{ID: id + suffix, TenantID: tenantID, Name: name, Version: version, CreatedAt: now, UpdatedAt: now}
	}
	require.NoError(t, store.StoreQuerySet(ctx, set("name-1-", tenant, "Help Desk", 1)))
	assert.ErrorIs(t, store.StoreQuerySet(ctx, set("name-2-", tenant, "help desk", 1)), ErrQuerySetNameTaken)
	require.NoError(t, store.StoreQuerySet(ctx, set("name-2-", tenant, "Other", 1)))
	assert.ErrorIs(t, store.StoreQuerySet(ctx, set("name-2-", tenant, "HELP DESK", 2)), ErrQuerySetNameTaken, "a rename")
	require.NoError(t, store.StoreQuerySet(ctx, set("name-1-", tenant, "HELP DESK", 2)), "the set itself may change the case")
	require.NoError(t, store.StoreQuerySet(ctx, set("name-3-", tenant+"-b", "Help Desk", 1)), "another tenant")
	for _, id := range []string{"name-1-", "name-2-", "name-3-"} {
		require.NoError(t, store.DeleteQuerySet(ctx, id+suffix))
	}
}

// roleQuerySet returns the set of the role, read in every way the store offers.
func roleQuerySet(t *testing.T, ctx context.Context, store RBACStore, tenant, id string) string {
	t.Helper()
	role, err := store.GetRole(ctx, id)
	require.NoError(t, err)
	listed, err := store.ListRoles(ctx, tenant)
	require.NoError(t, err)
	found := false
	for _, r := range listed {
		if r.Id == id {
			found = true
			assert.Equal(t, role.QuerySetId, r.QuerySetId, "ListRoles")
		}
	}
	assert.True(t, found, "ListRoles misses %s", id)
	return role.QuerySetId
}

func roleQuerySetContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	tenant := "qs-role-" + suffix
	role := func(id, set string) *common.Role {
		return &common.Role{Id: id + "-" + suffix, Name: id, TenantId: tenant, QuerySetId: set}
	}

	require.NoError(t, store.StoreRole(ctx, role("plain", "")))
	assert.Equal(t, DefaultQuerySetID, roleQuerySet(t, ctx, store, tenant, "plain-"+suffix))

	require.NoError(t, store.StoreRole(ctx, role("chosen", "all")))
	require.NoError(t, store.StoreRole(ctx, role("chosen", "")))
	require.NoError(t, store.UpdateRole(ctx, role("chosen", "")))
	assert.Equal(t, "all", roleQuerySet(t, ctx, store, tenant, "chosen-"+suffix), "a write without a set keeps it")

	// Default roles are written again at each controller start.
	require.NoError(t, store.StoreBulkRoles(ctx, []*common.Role{role("chosen", "")}))
	require.NoError(t, store.StoreBulkRoles(ctx, []*common.Role{role("chosen", DefaultQuerySetID)}))
	assert.Equal(t, "all", roleQuerySet(t, ctx, store, tenant, "chosen-"+suffix), "a bulk write keeps the set")

	require.NoError(t, store.UpdateRole(ctx, role("chosen", "agent-default")))
	assert.Equal(t, "agent-default", roleQuerySet(t, ctx, store, tenant, "chosen-"+suffix))

	require.NoError(t, store.StoreBulkRoles(ctx, []*common.Role{role("bulk", ""), role("bulkset", "all")}))
	assert.Equal(t, DefaultQuerySetID, roleQuerySet(t, ctx, store, tenant, "bulk-"+suffix))
	assert.Equal(t, "all", roleQuerySet(t, ctx, store, tenant, "bulkset-"+suffix))

	subject := &common.Subject{
		Id: "qs-subject-" + suffix, Type: common.SubjectType_SUBJECT_TYPE_USER,
		DisplayName: "u", TenantId: tenant, IsActive: true,
	}
	require.NoError(t, store.StoreSubject(ctx, subject))
	require.NoError(t, store.StoreRoleAssignment(ctx, &common.RoleAssignment{
		Id: "qs-assignment-" + suffix, SubjectId: subject.Id, RoleId: "chosen-" + suffix, TenantId: tenant,
	}))
	held, err := store.GetSubjectRoles(ctx, subject.Id, tenant)
	require.NoError(t, err)
	require.Len(t, held, 1)
	assert.Equal(t, "agent-default", held[0].QuerySetId, "GetSubjectRoles")

	require.NoError(t, store.DeleteRoleAssignment(ctx, subject.Id, "chosen-"+suffix, tenant))
	require.NoError(t, store.DeleteSubject(ctx, subject.Id))
	for _, id := range []string{"plain", "chosen", "bulk", "bulkset"} {
		require.NoError(t, store.DeleteRole(ctx, id+"-"+suffix))
	}
}

// setRoleQuerySetContract verifies that SetRoleQuerySet changes the set alone, that
// UpdateRoleAndQuerySet changes the role in one step, and that neither writes when the
// stored set is not the previous one.
func setRoleQuerySetContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	tenant := "qs-set-" + suffix
	id := "set-alone-" + suffix
	role := &common.Role{Id: id, Name: "desk", TenantId: tenant, PermissionIds: []string{"steward.read"}}
	require.NoError(t, store.StoreRole(ctx, role))
	require.NoError(t, store.SetRoleQuerySet(ctx, id, DefaultQuerySetID, "all"))
	got, err := store.GetRole(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "all", got.QuerySetId)
	assert.Equal(t, "desk", got.Name)
	assert.Equal(t, []string{"steward.read"}, got.PermissionIds)

	assert.InDelta(t, time.Now().Unix(), got.UpdatedAt, 3600, "Unix seconds")
	assert.InDelta(t, time.Now().Unix(), got.CreatedAt, 3600, "Unix seconds")

	assert.Error(t, store.SetRoleQuerySet(ctx, id, "all", ""), "a role always has a set")
	missing := store.SetRoleQuerySet(ctx, "no-role-"+suffix, DefaultQuerySetID, "all")
	require.Error(t, missing)
	assert.NotErrorIs(t, missing, ErrRoleQuerySetChanged)
	assert.ErrorIs(t, store.SetRoleQuerySet(ctx, id, DefaultQuerySetID, "agent-default"), ErrRoleQuerySetChanged)
	assert.Equal(t, "all", roleQuerySet(t, ctx, store, tenant, id))

	renamed := &common.Role{Id: id, Name: "front desk", TenantId: tenant, QuerySetId: "agent-default"}
	assert.ErrorIs(t, store.UpdateRoleAndQuerySet(ctx, renamed, DefaultQuerySetID), ErrRoleQuerySetChanged)
	got, err = store.GetRole(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "desk", got.Name, "a refused change writes nothing")
	assert.Equal(t, "all", got.QuerySetId)
	require.NoError(t, store.UpdateRoleAndQuerySet(ctx, renamed, "all"))
	got, err = store.GetRole(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "front desk", got.Name)
	assert.Equal(t, "agent-default", got.QuerySetId)
	assert.Empty(t, got.PermissionIds)
	unnamed := &common.Role{Id: id, Name: "x", TenantId: tenant}
	assert.Error(t, store.UpdateRoleAndQuerySet(ctx, unnamed, "agent-default"), "a role always has a set")
	gone := &common.Role{Id: "gone-" + suffix, Name: "x", TenantId: tenant, QuerySetId: "all"}
	assert.Error(t, store.UpdateRoleAndQuerySet(ctx, gone, DefaultQuerySetID))
	_, err = store.GetRole(ctx, gone.Id)
	assert.Error(t, err, "a deleted role does not come back")
	require.NoError(t, store.DeleteRole(ctx, id))
}
