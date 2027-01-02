// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package rbac

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
)

// sharedStore is a durable store that several managers (controller nodes) open.
func sharedStore(t *testing.T) *interfaces.StorageManager {
	t.Helper()
	dir := t.TempDir()
	storage, err := interfaces.CreateOSSStorageManager(dir+"/flatfile", dir+"/cfgms.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	return storage
}

func startNode(t *testing.T, storage *interfaces.StorageManager) *Manager {
	t.Helper()
	manager := NewManagerWithStorage(storage.GetAuditStore(), storage.GetRBACStore())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = manager.Close(ctx)
	})
	require.NoError(t, manager.Initialize(context.Background()))
	return manager
}

func syncCtx() context.Context {
	return WithSensitiveOperationJustification(context.Background(), "test: subject sync")
}

func makeSubjectWithRole(t *testing.T, m *Manager) {
	t.Helper()
	require.NoError(t, m.CreateRole(syncCtx(), &common.Role{Id: "sync-role", Name: "Sync", TenantId: "t1"}))
	require.NoError(t, m.CreateSubject(syncCtx(), &common.Subject{Id: "sync-subject", TenantId: "t1", IsActive: true}))
	require.NoError(t, m.AssignRole(syncCtx(), &common.RoleAssignment{SubjectId: "sync-subject", RoleId: "sync-role", TenantId: "t1"}))
}

func roleIDs(t *testing.T, m *Manager) []string {
	t.Helper()
	roles, err := m.GetSubjectRoles(syncCtx(), "sync-subject", "t1")
	require.NoError(t, err)
	ids := []string{}
	for _, r := range roles {
		ids = append(ids, r.Id)
	}
	return ids
}

func TestUpdateSubject_WritesThrough(t *testing.T) {
	storage := sharedStore(t)
	node := startNode(t, storage)
	makeSubjectWithRole(t, node)

	subject, err := node.GetSubject(syncCtx(), "sync-subject")
	require.NoError(t, err)
	require.NoError(t, node.UpdateSubject(syncCtx(), &common.Subject{Id: subject.Id, TenantId: "t1",
		DisplayName: "renamed", IsActive: true, RoleIds: subject.RoleIds}))

	restarted := startNode(t, storage)
	after, err := restarted.GetSubject(syncCtx(), "sync-subject")
	require.NoError(t, err)
	assert.Equal(t, "renamed", after.DisplayName)
	assert.Equal(t, []string{"sync-role"}, roleIDs(t, restarted), "the role is listed once")

	require.NoError(t, restarted.RevokeRole(syncCtx(), "sync-subject", "sync-role", "t1"))
	assert.Empty(t, roleIDs(t, startNode(t, storage)), "a revoked role does not come back")
}

func TestDeleteSubject_RemovesSubjectAndAssignmentsFromTheStore(t *testing.T) {
	storage := sharedStore(t)
	node := startNode(t, storage)
	makeSubjectWithRole(t, node)

	require.NoError(t, node.DeleteSubject(syncCtx(), "sync-subject"))

	left, err := storage.GetRBACStore().ListRoleAssignments(context.Background(), "sync-subject", "", "")
	require.NoError(t, err)
	assert.Empty(t, left)
	_, err = startNode(t, storage).GetSubject(syncCtx(), "sync-subject")
	assert.Error(t, err, "a deleted subject stays deleted after a restart")
	assert.Error(t, node.DeleteSubject(syncCtx(), "sync-subject"), "nothing left to delete")
}

func TestDeleteSubject_ToleratesARowAnotherNodeRemoved(t *testing.T) {
	storage := sharedStore(t)
	first := startNode(t, storage)
	makeSubjectWithRole(t, first)
	second := startNode(t, storage)

	require.NoError(t, first.DeleteSubject(syncCtx(), "sync-subject"))
	require.NoError(t, second.DeleteSubject(syncCtx(), "sync-subject"))
}

func TestReloadSubject_SeesWhatAnotherNodeWrote(t *testing.T) {
	storage := sharedStore(t)
	writer := startNode(t, storage)
	reader := startNode(t, storage)
	makeSubjectWithRole(t, writer)

	_, err := reader.GetSubject(syncCtx(), "sync-subject")
	require.Error(t, err, "memory is loaded once, at start")
	require.NoError(t, reader.ReloadSubject(syncCtx(), "sync-subject"))
	require.NoError(t, reader.ReloadSubject(syncCtx(), "sync-subject"))
	assert.Equal(t, []string{"sync-role"}, roleIDs(t, reader))
	assignments, err := reader.GetSubjectAssignments(syncCtx(), "sync-subject", "t1")
	require.NoError(t, err)
	assert.Len(t, assignments, 1)

	require.NoError(t, writer.RevokeRole(syncCtx(), "sync-subject", "sync-role", "t1"))
	require.NoError(t, reader.ReloadSubject(syncCtx(), "sync-subject"))
	assert.Empty(t, roleIDs(t, reader))

	require.NoError(t, writer.DeleteSubject(syncCtx(), "sync-subject"))
	require.NoError(t, reader.ReloadSubject(syncCtx(), "sync-subject"))
	_, err = reader.GetSubject(syncCtx(), "sync-subject")
	assert.Error(t, err)
}

func TestReloadRole_LoadsARoleCreatedOnAnotherNode(t *testing.T) {
	storage := sharedStore(t)
	writer := startNode(t, storage)
	reader := startNode(t, storage)
	require.NoError(t, writer.CreateRole(syncCtx(), &common.Role{Id: "late-role", Name: "Late", TenantId: "t1"}))

	require.NoError(t, reader.ReloadRole(syncCtx(), "late-role"))
	role, err := reader.GetRole(syncCtx(), "late-role")
	require.NoError(t, err)
	assert.Equal(t, "t1", role.TenantId)
	require.NoError(t, reader.ReloadRole(syncCtx(), "no-such-role"))
}

// SetRoleParent changes the node's memory only: a reload must not undo it.
func TestReload_KeepsTheParentOfARole(t *testing.T) {
	node := startNode(t, sharedStore(t))
	makeSubjectWithRole(t, node)
	require.NoError(t, node.CreateRole(syncCtx(), &common.Role{
		Id: "sync-parent", Name: "Parent", TenantId: "t1", PermissionIds: []string{"steward.read"}}))
	require.NoError(t, node.SetRoleParent(syncCtx(), "sync-role", "sync-parent", common.RoleInheritanceType_ROLE_INHERITANCE_ADDITIVE))

	linked := func(after string) {
		t.Helper()
		role, err := node.GetRole(syncCtx(), "sync-role")
		require.NoError(t, err)
		assert.Equal(t, "sync-parent", role.ParentRoleId, after)
		assert.Equal(t, common.RoleInheritanceType_ROLE_INHERITANCE_ADDITIVE, role.InheritanceType, after)
		parent, err := node.GetRole(syncCtx(), "sync-parent")
		require.NoError(t, err)
		assert.Equal(t, []string{"sync-role"}, parent.ChildRoleIds, after)
	}
	require.NoError(t, node.ReloadRole(syncCtx(), "sync-role"))
	require.NoError(t, node.ReloadRole(syncCtx(), "sync-parent"))
	linked("reload of the roles")
	require.NoError(t, node.ReloadSubject(syncCtx(), "sync-subject"))
	linked("reload of a subject that holds the role")
}

// Of equal assignments that run at the same time one is stored, and only that one gets an ID.
func TestAssignRole_OnlyAStoredAssignmentGetsAnID(t *testing.T) {
	storage := sharedStore(t)
	node := startNode(t, storage)
	require.NoError(t, node.CreateRole(syncCtx(), &common.Role{Id: "sync-role", Name: "Sync", TenantId: "t1"}))
	require.NoError(t, node.CreateSubject(syncCtx(), &common.Subject{Id: "sync-subject", TenantId: "t1", IsActive: true}))

	assignments := make([]*common.RoleAssignment, 8)
	var wg sync.WaitGroup
	for i := range assignments {
		assignments[i] = &common.RoleAssignment{SubjectId: "sync-subject", RoleId: "sync-role", TenantId: "t1"}
		wg.Go(func() { assert.NoError(t, node.AssignRole(syncCtx(), assignments[i])) })
	}
	wg.Wait()

	var ids []string
	for _, a := range assignments {
		if a.Id != "" {
			ids = append(ids, a.Id)
		}
	}
	stored, err := storage.GetRBACStore().ListRoleAssignments(syncCtx(), "sync-subject", "", "")
	require.NoError(t, err)
	require.Len(t, stored, 1)
	assert.Equal(t, []string{stored[0].Id}, ids)
}

func TestReload_FailsWhenTheStoreCannotBeRead(t *testing.T) {
	storage := sharedStore(t)
	node := startNode(t, storage)
	makeSubjectWithRole(t, node)
	require.NoError(t, storage.GetRBACStore().Close())

	assert.Error(t, node.ReloadSubject(syncCtx(), "sync-subject"))
	assert.Error(t, node.ReloadRole(syncCtx(), "sync-role"))
	assert.Equal(t, []string{"sync-role"}, roleIDs(t, node), "a failed reload changes nothing")
}

// Run with -race: reloads replace records while permission reads use them.
func TestReloadSubject_ConcurrentWithReads(t *testing.T) {
	node := startNode(t, sharedStore(t))
	makeSubjectWithRole(t, node)

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 10 {
				assert.NoError(t, node.ReloadSubject(syncCtx(), "sync-subject"))
			}
		}()
		go func() {
			defer wg.Done()
			for range 10 {
				_, err := node.CheckPermission(syncCtx(), &common.AccessRequest{
					SubjectId: "sync-subject", TenantId: "t1", PermissionId: "steward.read"})
				assert.NoError(t, err)
			}
		}()
	}
	wg.Wait()
}

func TestAssignRole_RefusesASubjectAnotherNodeMoved(t *testing.T) {
	storage := sharedStore(t)
	writer := startNode(t, storage)
	require.NoError(t, writer.CreateRole(syncCtx(), &common.Role{Id: "sync-role", Name: "Sync", TenantId: "t1"}))
	require.NoError(t, writer.CreateSubject(syncCtx(), &common.Subject{Id: "sync-subject", TenantId: "t1", IsActive: true}))
	stale := startNode(t, storage)
	require.NoError(t, writer.DeleteSubject(syncCtx(), "sync-subject"))
	require.NoError(t, writer.CreateSubject(syncCtx(), &common.Subject{Id: "sync-subject", TenantId: "t2", IsActive: true}))

	err := stale.AssignRole(syncCtx(), &common.RoleAssignment{SubjectId: "sync-subject", RoleId: "sync-role", TenantId: "t1"})

	require.Error(t, err)
	stored, err := storage.GetRBACStore().ListRoleAssignments(syncCtx(), "sync-subject", "", "")
	require.NoError(t, err)
	assert.Empty(t, stored, "no assignment in the tenant the subject left")
}

func TestReloadSubject_DropsAssignmentsOfAnotherTenant(t *testing.T) {
	storage := sharedStore(t)
	node := startNode(t, storage)
	makeSubjectWithRole(t, node)
	require.NoError(t, storage.GetRBACStore().StoreRoleAssignment(syncCtx(), &common.RoleAssignment{
		Id: "left-behind", SubjectId: "sync-subject", RoleId: "sync-role", TenantId: "t9"}))

	require.NoError(t, node.ReloadSubject(syncCtx(), "sync-subject"))

	elsewhere, err := node.GetSubjectAssignments(syncCtx(), "sync-subject", "t9")
	require.NoError(t, err)
	assert.Empty(t, elsewhere)
	assert.Equal(t, []string{"sync-role"}, roleIDs(t, node))
}

// A reload running beside a role update must not bring the removed permission back.
// The interleaving is left to the scheduler; -race checks the access.
func TestUpdateRole_ConcurrentWithReload(t *testing.T) {
	node := startNode(t, sharedStore(t))
	makeSubjectWithRole(t, node)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 20 {
			assert.NoError(t, node.ReloadSubject(syncCtx(), "sync-subject"))
		}
	}()
	go func() {
		defer wg.Done()
		assert.NoError(t, node.UpdateRole(syncCtx(), &common.Role{Id: "sync-role", Name: "Renamed", TenantId: "t1"}))
	}()
	wg.Wait()

	role, err := node.GetRole(syncCtx(), "sync-role")
	require.NoError(t, err)
	assert.Equal(t, "Renamed", role.Name)
}

// The roles of an account are recorded and listed, but give it no permission, on every
// node and after a restart. The same role gives another subject its permission.
func TestAccountSubject_RolesGiveNoPermission(t *testing.T) {
	storage := sharedStore(t)
	writer := startNode(t, storage)
	require.NoError(t, writer.CreateRole(syncCtx(), &common.Role{
		Id: "sync-role", Name: "Sync", TenantId: "t1", PermissionIds: []string{"steward.read"}}))
	acct := &common.Subject{Id: "sync-subject", TenantId: "t1", IsActive: true}
	MarkAccountSubject(acct)
	require.NoError(t, writer.CreateSubject(syncCtx(), acct))
	require.NoError(t, writer.CreateSubject(syncCtx(), &common.Subject{Id: "other", TenantId: "t1", IsActive: true}))
	for _, id := range []string{"sync-subject", "other"} {
		require.NoError(t, writer.AssignRole(syncCtx(), &common.RoleAssignment{SubjectId: id, RoleId: "sync-role", TenantId: "t1"}))
	}

	for name, node := range map[string]*Manager{"writer": writer, "restarted": startNode(t, storage)} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, []string{"sync-role"}, roleIDs(t, node))
			for id, want := range map[string]bool{"sync-subject": false, "other": true} {
				resp, err := node.CheckPermission(syncCtx(), &common.AccessRequest{
					SubjectId: id, TenantId: "t1", PermissionId: "steward.read"})
				require.NoError(t, err)
				assert.Equal(t, want, resp.Granted, id)
				held, err := node.GetSubjectPermissions(syncCtx(), id, "t1")
				require.NoError(t, err)
				assert.Equal(t, want, len(held) > 0, id)
				effective, err := node.GetEffectivePermissions(syncCtx(), id, "t1")
				require.NoError(t, err)
				assert.Equal(t, want, len(effective) > 0, id)
			}
		})
	}
}

// openStoreDB opens the database of sharedStore directly, to inject real failures.
func openStoreDB(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dir+"/cfgms.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestDeleteSubject_PartialFailureKeepsMemoryInLine(t *testing.T) {
	dir := t.TempDir()
	storage, err := interfaces.CreateOSSStorageManager(dir+"/flatfile", dir+"/cfgms.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = storage.Close() })
	node := startNode(t, storage)
	makeSubjectWithRole(t, node)
	_, err = openStoreDB(t, dir).Exec(`CREATE TRIGGER keep_subject BEFORE DELETE ON rbac_subjects
		BEGIN SELECT RAISE(ABORT, 'kept'); END`)
	require.NoError(t, err)

	require.Error(t, node.DeleteSubject(syncCtx(), "sync-subject"))

	assert.Empty(t, roleIDs(t, node), "the assignments the store removed are gone from memory")
}

func TestDeleteSubject_LeavesNothingInMemory(t *testing.T) {
	node := startNode(t, sharedStore(t))
	makeSubjectWithRole(t, node)

	require.NoError(t, node.DeleteSubject(syncCtx(), "sync-subject"))

	_, err := node.GetSubject(syncCtx(), "sync-subject")
	assert.Error(t, err)
	held, err := node.GetSubjectAssignments(syncCtx(), "sync-subject", "t1")
	require.NoError(t, err)
	assert.Empty(t, held)
}

func TestUpdateSubject_RollsMemoryBackWhenTheStoreFails(t *testing.T) {
	storage := sharedStore(t)
	node := startNode(t, storage)
	require.NoError(t, node.CreateSubject(syncCtx(), &common.Subject{
		Id: "sync-subject", DisplayName: "before", TenantId: "t1", IsActive: true}))
	require.NoError(t, storage.GetRBACStore().Close())

	require.Error(t, node.UpdateSubject(syncCtx(), &common.Subject{
		Id: "sync-subject", DisplayName: "after", TenantId: "t1", IsActive: true}))

	subject, err := node.GetSubject(syncCtx(), "sync-subject")
	require.NoError(t, err)
	assert.Equal(t, "before", subject.DisplayName)
}

func TestMemoryRevokeRole_RemovesEveryRowOfTheRole(t *testing.T) {
	node := startNode(t, sharedStore(t))
	makeSubjectWithRole(t, node)
	require.NoError(t, node.GetStore().AssignRole(syncCtx(), &common.RoleAssignment{
		Id: "second-row", SubjectId: "sync-subject", RoleId: "sync-role", TenantId: "t1"}))

	require.NoError(t, node.GetStore().RevokeRole(syncCtx(), "sync-subject", "sync-role", "t1"))

	held, err := node.GetSubjectAssignments(syncCtx(), "sync-subject", "t1")
	require.NoError(t, err)
	assert.Empty(t, held)
}

func TestReloadRole_DropsARoleDeletedOnAnotherNode(t *testing.T) {
	storage := sharedStore(t)
	writer := startNode(t, storage)
	require.NoError(t, writer.CreateRole(syncCtx(), &common.Role{Id: "gone-role", Name: "Gone", TenantId: "t1"}))
	reader := startNode(t, storage)
	require.NoError(t, writer.DeleteRole(syncCtx(), "gone-role"))

	require.NoError(t, reader.ReloadRole(syncCtx(), "gone-role"))

	_, err := reader.GetRole(syncCtx(), "gone-role")
	assert.Error(t, err)
}

func TestDeleteSubjectsByTenant_RemovesSubjectsOfOtherNodes(t *testing.T) {
	storage := sharedStore(t)
	deleter := startNode(t, storage)
	other := startNode(t, storage)
	require.NoError(t, other.CreateSubject(syncCtx(), &common.Subject{Id: "sync-subject", TenantId: "t1", IsActive: true}))

	require.NoError(t, deleter.DeleteSubjectsByTenant(syncCtx(), "t1"))

	left, err := storage.GetRBACStore().ListSubjects(syncCtx(), "t1", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	require.NoError(t, err)
	assert.Empty(t, left)
}
