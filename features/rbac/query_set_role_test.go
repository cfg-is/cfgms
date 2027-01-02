// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package rbac

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// startManager opens the database at path and initializes a manager on it, as a
// controller start does.
func startManager(t *testing.T, path string) *Manager {
	t.Helper()
	storage, err := interfaces.CreateOSSStorageManager(path+".flatfile", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	manager := NewManagerWithStorage(storage.GetAuditStore(), storage.GetRBACStore())
	require.NoError(t, manager.Initialize(context.Background()))
	t.Cleanup(func() { _ = manager.Close(context.Background()) })
	return manager
}

func querySetOf(t *testing.T, m *Manager, roleID string) string {
	t.Helper()
	cached, err := m.GetRole(context.Background(), roleID)
	require.NoError(t, err)
	stored, err := m.GetRBACStore().GetRole(context.Background(), roleID)
	require.NoError(t, err)
	assert.Equal(t, stored.QuerySetId, cached.QuerySetId, "cache and store of %s", roleID)
	return cached.QuerySetId
}

func TestDefaultRolesNameAQuerySet(t *testing.T) {
	manager := startManager(t, filepath.Join(t.TempDir(), "rbac.db"))
	ctx := context.Background()
	require.NoError(t, manager.CreateTenantDefaultRoles(ctx, "tenant-a"))
	for _, role := range DefaultRoles {
		set, limit := business.DefaultQuerySetID, business.DefaultQueryLimit
		if role.Id == "tenant.agent" {
			set, limit = business.AgentDefaultQuerySetID, business.AgentQueryLimit
		}
		assert.Equal(t, set, role.QuerySetId, role.Id)
		assert.Equal(t, limit, role.QueryLimit, role.Id)
		id := role.Id
		if !role.IsSystemRole {
			id = "tenant-a." + id
		}
		assert.Equal(t, set, querySetOf(t, manager, id), id)
		assert.Equal(t, limit, queryLimitOf(t, manager, id), id)
	}
}

func TestControllerStartKeepsAChosenQuerySet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rbac.db")
	ctx := WithSensitiveOperationJustification(context.Background(), "test of the query set of default roles")
	first := startManager(t, path)
	require.NoError(t, first.CreateTenantDefaultRoles(ctx, "tenant-a"))
	for _, id := range []string{"system.admin", "tenant-a.tenant.admin"} {
		role, err := first.GetRBACStore().GetRole(ctx, id)
		require.NoError(t, err)
		role.QuerySetId = "all"
		require.NoError(t, first.GetRBACStore().UpdateRole(ctx, role))
	}

	second := startManager(t, path)
	assert.Equal(t, "all", querySetOf(t, second, "system.admin"))
	assert.Equal(t, "all", querySetOf(t, second, "tenant-a.tenant.admin"))
}

func TestRoleWritesKeepTheQuerySet(t *testing.T) {
	manager := startManager(t, filepath.Join(t.TempDir(), "rbac.db"))
	ctx := WithSensitiveOperationJustification(context.Background(), "test of the query set of a role update")
	role := &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}
	require.NoError(t, manager.CreateRole(ctx, role))
	assert.Equal(t, business.DefaultQuerySetID, role.QuerySetId)
	assert.Equal(t, business.DefaultQuerySetID, querySetOf(t, manager, "desk"))

	require.NoError(t, manager.UpdateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a", QuerySetId: "all"}))
	require.NoError(t, manager.UpdateRole(ctx, &common.Role{Id: "desk", Name: "Front desk", TenantId: "tenant-a"}))
	assert.Equal(t, "all", querySetOf(t, manager, "desk"))

	// A change made by another node, which this cache does not hold.
	require.NoError(t, manager.GetRBACStore().UpdateRole(ctx,
		&common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a", QuerySetId: "agent-default"}))
	require.NoError(t, manager.UpdateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}))
	stored, err := manager.GetRBACStore().GetRole(ctx, "desk")
	require.NoError(t, err)
	assert.Equal(t, "agent-default", stored.QuerySetId, "an update without a set must not write the cached one")
}

// A permission change made by another node, which this cache does not hold, is
// not lost when the set is changed.
func TestSetRoleQuerySet_ChangesTheSetAlone(t *testing.T) {
	manager := startManager(t, filepath.Join(t.TempDir(), "rbac.db"))
	ctx := WithSensitiveOperationJustification(context.Background(), "test of the query set of a role")
	require.NoError(t, manager.CreateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}))
	require.NoError(t, manager.GetRBACStore().UpdateRole(ctx, &common.Role{
		Id: "desk", Name: "Desk", TenantId: "tenant-a", PermissionIds: []string{"steward.read"}}))

	require.NoError(t, manager.SetRoleQuerySet(ctx, "desk", business.DefaultQuerySetID, "all"))
	stored, err := manager.GetRBACStore().GetRole(ctx, "desk")
	require.NoError(t, err)
	assert.Equal(t, "all", stored.QuerySetId)
	assert.Equal(t, []string{"steward.read"}, stored.PermissionIds)
	cached, err := manager.GetRole(ctx, "desk")
	require.NoError(t, err)
	assert.Equal(t, "all", cached.QuerySetId)
	assert.Equal(t, []string{"steward.read"}, cached.PermissionIds, "the cache holds the record of the store")
}

// interruptedStore is a real store. ended runs after a query set of a role is written,
// and refuse, when set, is the answer to every role update.
type interruptedStore struct {
	business.RBACStore
	ended  func()
	refuse error
}

func (s *interruptedStore) SetRoleQuerySet(ctx context.Context, roleID, previous, next string) error {
	err := s.RBACStore.SetRoleQuerySet(ctx, roleID, previous, next)
	s.ended()
	return err
}

func (s *interruptedStore) UpdateRole(ctx context.Context, role *common.Role) error {
	if s.refuse != nil {
		return s.refuse
	}
	return s.RBACStore.UpdateRole(ctx, role)
}

func (s *interruptedStore) UpdateRoleAndQuerySet(ctx context.Context, role *common.Role, previous string) error {
	if s.refuse != nil {
		return s.refuse
	}
	return s.RBACStore.UpdateRoleAndQuerySet(ctx, role, previous)
}

func startInterruptedManager(t *testing.T, store *interruptedStore) *Manager {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rbac.db")
	storage, err := interfaces.CreateOSSStorageManager(path+".flatfile", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	store.RBACStore = storage.GetRBACStore()
	manager := NewManagerWithStorage(storage.GetAuditStore(), store)
	require.NoError(t, manager.Initialize(context.Background()))
	t.Cleanup(func() { _ = manager.Close(context.Background()) })
	return manager
}

// The change is made when the store has it: a request that ends between the write and
// the reload is not a failure, and this node's memory still follows.
func TestSetRoleQuerySet_RequestEndsAfterTheWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(WithSensitiveOperationJustification(context.Background(), "test of a request that ends"))
	defer cancel()
	manager := startInterruptedManager(t, &interruptedStore{ended: cancel})
	require.NoError(t, manager.CreateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}))
	require.NoError(t, manager.SetRoleQuerySet(ctx, "desk", business.DefaultQuerySetID, "all"))
	require.Error(t, ctx.Err())
	assert.Equal(t, "all", querySetOf(t, manager, "desk"))
}

func TestRefusedRoleUpdate_LeavesNothingInMemory(t *testing.T) {
	ctx := WithSensitiveOperationJustification(context.Background(), "test of a refused role update")
	store := &interruptedStore{}
	manager := startInterruptedManager(t, store)
	require.NoError(t, manager.CreateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}))
	store.refuse = errors.New("the store refuses")
	change := func() *common.Role {
		return &common.Role{Id: "desk", Name: "Taken over", TenantId: "tenant-a", PermissionIds: []string{"steward.delete"}, QuerySetId: "all"}
	}
	for name, err := range map[string]error{
		"update":         manager.UpdateRole(ctx, change()),
		"update and set": manager.UpdateRoleAndQuerySet(ctx, change(), business.DefaultQuerySetID),
	} {
		require.ErrorIs(t, err, store.refuse, name)
	}
	cached, err := manager.GetRole(ctx, "desk")
	require.NoError(t, err)
	assert.Equal(t, "Desk", cached.Name)
	assert.Empty(t, cached.PermissionIds)
	assert.Equal(t, business.DefaultQuerySetID, cached.QuerySetId)
}

// Two nodes on one store: what one made, the other deletes with the tenant.
func TestDeletedTenantDoesNotComeBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rbac.db")
	ctx := WithSensitiveOperationJustification(context.Background(), "test of the records of a deleted tenant")
	node, other := startManager(t, path), startManager(t, path)
	require.NoError(t, other.CreateTenantDefaultRoles(ctx, "tenant-a"))
	require.NoError(t, other.CreateRole(ctx, &common.Role{Id: "desk", Name: "Desk", TenantId: "tenant-a"}))
	store := node.GetRBACStore()
	for id, tenant := range map[string]string{"set-a": "tenant-a", "set-b": "tenant-b"} {
		require.NoError(t, store.StoreQuerySet(ctx, &business.QuerySet{ID: id, TenantID: tenant, Name: "mine", Version: 1}))
	}

	require.NoError(t, node.DeleteRolesByTenant(ctx, "tenant-a"))
	require.NoError(t, node.DeleteQuerySetsByTenant(ctx, "tenant-a"))
	roles, err := node.ListStoredRoles(ctx, "tenant-a")
	require.NoError(t, err)
	require.NotEmpty(t, roles, "system roles stay")
	for _, role := range roles {
		assert.True(t, role.IsSystemRole, role.Id)
	}
	sets, err := store.ListQuerySets(ctx, "")
	require.NoError(t, err)
	require.Len(t, sets, 1)
	assert.Equal(t, "set-b", sets[0].ID)
}

// Rows left in the store, and in this node's memory, by a deletion that failed.
func TestCreateTenantDefaultRoles_NothingLeftOverCounts(t *testing.T) {
	manager := startManager(t, filepath.Join(t.TempDir(), "rbac.db"))
	ctx := WithSensitiveOperationJustification(context.Background(), "test of left-over rows of a tenant")
	require.NoError(t, manager.CreateTenantDefaultRoles(ctx, "tenant-a"))
	require.NoError(t, manager.SetRoleQuerySet(ctx, "tenant-a.tenant.admin", business.DefaultQuerySetID, "all"))
	require.NoError(t, manager.GetRBACStore().StoreQuerySet(ctx,
		&business.QuerySet{ID: "left-over", TenantID: "tenant-a", Name: "old", Version: 1}))

	require.NoError(t, manager.CreateTenantDefaultRoles(ctx, "tenant-a"))
	assert.Equal(t, business.DefaultQuerySetID, querySetOf(t, manager, "tenant-a.tenant.admin"))
	sets, err := manager.GetRBACStore().ListQuerySets(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Empty(t, sets)
}

// No write of a subject gives it a query set or takes one away; SetSubjectQuerySet
// alone changes it, and this node's memory follows.
func TestSubjectWritesKeepTheQuerySet(t *testing.T) {
	manager := startManager(t, filepath.Join(t.TempDir(), "rbac.db"))
	ctx := context.Background()
	subject := func(name, set string) *common.Subject {
		return &common.Subject{Id: "desk-user", Type: common.SubjectType_SUBJECT_TYPE_USER,
			DisplayName: name, TenantId: "tenant-a", IsActive: true, QuerySetId: set}
	}
	setOf := func() string {
		cached, err := manager.GetSubject(ctx, "desk-user")
		require.NoError(t, err)
		stored, err := manager.GetRBACStore().GetSubject(ctx, "desk-user")
		require.NoError(t, err)
		assert.Equal(t, stored.QuerySetId, cached.QuerySetId, "cache and store")
		return stored.QuerySetId
	}

	require.NoError(t, manager.CreateSubject(ctx, subject("Desk", "all")))
	assert.Empty(t, setOf(), "a create gives no set")
	require.NoError(t, manager.UpdateSubject(ctx, subject("Desk two", "all")))
	assert.Empty(t, setOf(), "an update gives no set")

	require.NoError(t, manager.SetSubjectQuerySet(ctx, "desk-user", "tenant-a", "", "agent-default"))
	assert.Equal(t, "agent-default", setOf())
	assert.ErrorIs(t, manager.SetSubjectQuerySet(ctx, "desk-user", "tenant-a", "", "all"), business.ErrSubjectQuerySetChanged)
	for _, named := range []string{"", "all"} {
		require.NoError(t, manager.UpdateSubject(ctx, subject("Desk three", named)))
		assert.Equal(t, "agent-default", setOf(), "an update naming %q keeps the set", named)
	}
	require.NoError(t, manager.SetSubjectQuerySet(ctx, "desk-user", "tenant-a", "agent-default", ""))
	assert.Empty(t, setOf())
}
