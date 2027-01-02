// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"context"
	"fmt"
	"strconv"
	"sync"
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
	t.Run("role query limit", func(t *testing.T) { roleQueryLimitContract(t, ctx, store, suffix) })
	t.Run("set role query limit", func(t *testing.T) { setRoleQueryLimitContract(t, ctx, store, suffix) })
	t.Run("subject query set", func(t *testing.T) { subjectQuerySetContract(t, ctx, store, suffix) })
	t.Run("set subject query set", func(t *testing.T) { setSubjectQuerySetContract(t, ctx, store, suffix) })
	t.Run("most query sets of a tenant", func(t *testing.T) { querySetLimitContract(t, ctx, store, suffix) })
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

// roleQueryLimit returns the limit of the role, read in every way the store offers.
func roleQueryLimit(t *testing.T, ctx context.Context, store RBACStore, tenant, id string) int32 {
	t.Helper()
	role, err := store.GetRole(ctx, id)
	require.NoError(t, err)
	listed, err := store.ListRoles(ctx, tenant)
	require.NoError(t, err)
	found := false
	for _, r := range listed {
		if r.Id == id {
			found = true
			assert.Equal(t, role.QueryLimit, r.QueryLimit, "ListRoles")
		}
	}
	assert.True(t, found, "ListRoles misses %s", id)
	return role.QueryLimit
}

// limitRoles are the roles of one run of the role query limit contract.
type limitRoles struct {
	ctx            context.Context
	store          RBACStore
	tenant, suffix string
}

func (l limitRoles) role(id string, limit int32) *common.Role {
	return &common.Role{Id: "ql-" + id + "-" + l.suffix, Name: id, TenantId: l.tenant, QueryLimit: limit}
}

func (l limitRoles) held(t *testing.T, id string) int32 {
	t.Helper()
	return roleQueryLimit(t, l.ctx, l.store, l.tenant, l.role(id, 0).Id)
}

func roleQueryLimitContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	l := limitRoles{ctx: ctx, store: store, tenant: "ql-role-" + suffix, suffix: suffix}
	keptQueryLimitContract(t, l)
	bulkQueryLimitContract(t, l)
	refusedQueryLimitContract(t, l)
	assignedQueryLimitContract(t, l)
	for _, id := range []string{"plain", "chosen", "bulk", "bulklimit"} {
		require.NoError(t, store.DeleteRole(ctx, l.role(id, 0).Id))
	}
}

// keptQueryLimitContract verifies the default and that a write of a whole role
// without a limit keeps the stored one.
func keptQueryLimitContract(t *testing.T, l limitRoles) {
	t.Helper()
	require.NoError(t, l.store.StoreRole(l.ctx, l.role("plain", 0)))
	assert.Equal(t, DefaultQueryLimit, l.held(t, "plain"))

	require.NoError(t, l.store.StoreRole(l.ctx, l.role("chosen", MaxQueryLimit)))
	require.NoError(t, l.store.StoreRole(l.ctx, l.role("chosen", 0)))
	require.NoError(t, l.store.UpdateRole(l.ctx, l.role("chosen", 0)))
	assert.Equal(t, MaxQueryLimit, l.held(t, "chosen"), "a write without a limit keeps it")
	named := l.role("chosen", 0)
	named.QuerySetId = "all"
	require.NoError(t, l.store.UpdateRoleAndQuerySet(l.ctx, named, DefaultQuerySetID))
	assert.Equal(t, MaxQueryLimit, l.held(t, "chosen"), "a change of the set without a limit keeps it")
}

// bulkQueryLimitContract verifies that a bulk write never changes a stored limit,
// and that a named limit is written otherwise.
func bulkQueryLimitContract(t *testing.T, l limitRoles) {
	t.Helper()
	require.NoError(t, l.store.StoreBulkRoles(l.ctx, []*common.Role{l.role("chosen", 0)}))
	require.NoError(t, l.store.StoreBulkRoles(l.ctx, []*common.Role{l.role("chosen", DefaultQueryLimit)}))
	assert.Equal(t, MaxQueryLimit, l.held(t, "chosen"), "a bulk write keeps the limit")

	require.NoError(t, l.store.UpdateRole(l.ctx, l.role("chosen", 1)))
	assert.Equal(t, int32(1), l.held(t, "chosen"))
	named := l.role("chosen", 2)
	named.QuerySetId = "agent-default"
	require.NoError(t, l.store.UpdateRoleAndQuerySet(l.ctx, named, "all"))
	assert.Equal(t, int32(2), l.held(t, "chosen"))

	require.NoError(t, l.store.StoreBulkRoles(l.ctx,
		[]*common.Role{l.role("bulk", 0), l.role("bulklimit", AgentQueryLimit)}))
	assert.Equal(t, DefaultQueryLimit, l.held(t, "bulk"))
	assert.Equal(t, AgentQueryLimit, l.held(t, "bulklimit"))
}

// refusedQueryLimitContract verifies that no whole write takes an invalid limit.
func refusedQueryLimitContract(t *testing.T, l limitRoles) {
	t.Helper()
	for _, limit := range []int32{-1, MaxQueryLimit + 1} {
		assert.Error(t, l.store.StoreRole(l.ctx, l.role("chosen", limit)), "limit %d", limit)
		assert.Error(t, l.store.UpdateRole(l.ctx, l.role("chosen", limit)), "limit %d", limit)
		assert.Error(t, l.store.StoreBulkRoles(l.ctx, []*common.Role{l.role("refused", limit)}), "limit %d", limit)
	}
	assert.Equal(t, int32(2), l.held(t, "chosen"), "a refused write writes nothing")
}

// assignedQueryLimitContract verifies that the roles of a subject carry their limit.
func assignedQueryLimitContract(t *testing.T, l limitRoles) {
	t.Helper()
	subject := &common.Subject{
		Id: "ql-subject-" + l.suffix, Type: common.SubjectType_SUBJECT_TYPE_USER,
		DisplayName: "u", TenantId: l.tenant, IsActive: true,
	}
	roleID := l.role("chosen", 0).Id
	require.NoError(t, l.store.StoreSubject(l.ctx, subject))
	require.NoError(t, l.store.StoreRoleAssignment(l.ctx, &common.RoleAssignment{
		Id: "ql-assignment-" + l.suffix, SubjectId: subject.Id, RoleId: roleID, TenantId: l.tenant,
	}))
	roles, err := l.store.GetSubjectRoles(l.ctx, subject.Id, l.tenant)
	require.NoError(t, err)
	require.Len(t, roles, 1)
	assert.Equal(t, int32(2), roles[0].QueryLimit, "GetSubjectRoles")

	require.NoError(t, l.store.DeleteRoleAssignment(l.ctx, subject.Id, roleID, l.tenant))
	require.NoError(t, l.store.DeleteSubject(l.ctx, subject.Id))
}

// setRoleQueryLimitContract verifies that SetRoleQueryLimit changes the limit alone
// and writes nothing when the stored limit is not the previous one.
func setRoleQueryLimitContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	tenant := "ql-set-" + suffix
	id := "limit-alone-" + suffix
	role := &common.Role{Id: id, Name: "desk", TenantId: tenant, PermissionIds: []string{"steward.read"}, QuerySetId: "all"}
	require.NoError(t, store.StoreRole(ctx, role))
	require.NoError(t, store.SetRoleQueryLimit(ctx, id, DefaultQueryLimit, 90))
	got, err := store.GetRole(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, int32(90), got.QueryLimit)
	assert.Equal(t, "desk", got.Name)
	assert.Equal(t, "all", got.QuerySetId)
	assert.Equal(t, []string{"steward.read"}, got.PermissionIds)

	for _, limit := range []int32{0, -1, MaxQueryLimit + 1} {
		assert.Error(t, store.SetRoleQueryLimit(ctx, id, 90, limit), "limit %d", limit)
	}
	missing := store.SetRoleQueryLimit(ctx, "no-role-"+suffix, DefaultQueryLimit, 90)
	require.Error(t, missing)
	assert.NotErrorIs(t, missing, ErrRoleQueryLimitChanged)
	assert.ErrorIs(t, store.SetRoleQueryLimit(ctx, id, DefaultQueryLimit, 120), ErrRoleQueryLimitChanged)
	assert.Equal(t, int32(90), roleQueryLimit(t, ctx, store, tenant, id))
	require.NoError(t, store.DeleteRole(ctx, id))
}

// limitSets are the query sets of one tenant in the query set limit contract.
type limitSets struct {
	ctx            context.Context
	store          RBACStore
	tenant, suffix string
}

func (l limitSets) set(id, name string, version int64) *QuerySet {
	now := time.Now().UTC()
	return &QuerySet{ID: id + "-" + l.suffix, TenantID: l.tenant, Name: name, Version: version, CreatedAt: now, UpdatedAt: now}
}

// querySetLimitContract verifies that a tenant holds at most MaxQuerySetsPerTenant
// sets, also when creates run at the same time.
func querySetLimitContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	l := limitSets{ctx: ctx, store: store, tenant: "qs-full-" + suffix, suffix: suffix}
	t.Cleanup(func() {
		sets, err := store.ListQuerySets(ctx, l.tenant)
		require.NoError(t, err)
		for _, s := range sets {
			require.NoError(t, store.DeleteQuerySet(ctx, s.ID))
		}
	})
	for i := 0; i < MaxQuerySetsPerTenant-1; i++ {
		n := strconv.Itoa(i)
		require.NoError(t, store.StoreQuerySet(ctx, l.set("full-"+n, "full "+n, 1)))
	}
	lastQuerySetPlaceContract(t, l)
	fullTenantContract(t, l)
}

// lastQuerySetPlaceContract creates many sets at the same time in a tenant that has
// room for one.
func lastQuerySetPlaceContract(t *testing.T, l limitSets) {
	t.Helper()
	const creators = 16
	errs := make([]error, creators)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range creators {
		n := strconv.Itoa(i)
		set := l.set("last-"+n, "last "+n, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = l.store.StoreQuerySet(l.ctx, set)
		}()
	}
	close(start)
	wg.Wait()
	created := 0
	for _, err := range errs {
		if err == nil {
			created++
			continue
		}
		assert.ErrorIs(t, err, ErrQuerySetLimit)
	}
	assert.Equal(t, 1, created, "exactly one create takes the last place")
	held, err := l.store.ListQuerySets(l.ctx, l.tenant)
	require.NoError(t, err)
	assert.Len(t, held, MaxQuerySetsPerTenant)
}

// fullTenantContract verifies the other writes in a tenant that holds the most sets.
func fullTenantContract(t *testing.T, l limitSets) {
	t.Helper()
	store, ctx := l.store, l.ctx
	assert.ErrorIs(t, store.StoreQuerySet(ctx, l.set("full-0", "again", 1)), ErrQuerySetVersionConflict, "a used ID")
	require.NoError(t, store.StoreQuerySet(ctx, l.set("full-0", "renamed", 2)), "an update in a full tenant")
	assert.ErrorIs(t, store.StoreQuerySet(ctx, l.set("full-1", "RENAMED", 2)), ErrQuerySetNameTaken)

	other := l.set("other", "other", 1)
	other.TenantID = l.tenant + "-b"
	require.NoError(t, store.StoreQuerySet(ctx, other), "another tenant has its own limit")
	require.NoError(t, store.DeleteQuerySet(ctx, other.ID))

	require.NoError(t, store.DeleteQuerySet(ctx, "full-0-"+l.suffix))
	assert.ErrorIs(t, store.StoreQuerySet(ctx, l.set("taken", "full 1", 1)), ErrQuerySetNameTaken)
	require.NoError(t, store.StoreQuerySet(ctx, l.set("freed", "freed", 1)), "a deleted set frees its place")
}

// subjectQuerySet returns the own set of the subject, read in every way the store offers.
func subjectQuerySet(t *testing.T, ctx context.Context, store RBACStore, tenant, id string) string {
	t.Helper()
	subject, err := store.GetSubject(ctx, id)
	require.NoError(t, err)
	for name, filter := range map[string]struct {
		tenant string
		kind   common.SubjectType
	}{
		"tenant":          {tenant, common.SubjectType_SUBJECT_TYPE_UNSPECIFIED},
		"type":            {"", common.SubjectType_SUBJECT_TYPE_USER},
		"tenant and type": {tenant, common.SubjectType_SUBJECT_TYPE_USER},
		"all":             {"", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED},
	} {
		listed, err := store.ListSubjects(ctx, filter.tenant, filter.kind)
		require.NoError(t, err)
		found := false
		for _, s := range listed {
			if s.Id == id {
				found = true
				assert.Equal(t, subject.QuerySetId, s.QuerySetId, "ListSubjects by %s", name)
			}
		}
		assert.True(t, found, "ListSubjects by %s misses %s", name, id)
	}
	return subject.QuerySetId
}

func contractSubject(id, tenant, querySetID string) *common.Subject {
	return &common.Subject{
		Id: id, Type: common.SubjectType_SUBJECT_TYPE_USER, DisplayName: id,
		TenantId: tenant, IsActive: true, QuerySetId: querySetID,
	}
}

// subjectQuerySetContract verifies that a write that inserts a subject takes its own
// set and that a write on a stored subject keeps the stored one.
func subjectQuerySetContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	tenant := "qs-subject-" + suffix
	writes := map[string]func(*common.Subject) error{
		"store":  func(s *common.Subject) error { return store.StoreSubject(ctx, s) },
		"update": func(s *common.Subject) error { return store.UpdateSubject(ctx, s) },
		"bulk":   func(s *common.Subject) error { return store.StoreBulkSubjects(ctx, []*common.Subject{s}) },
	}
	for name, insert := range map[string]string{"store": "all", "bulk": "agent-default"} {
		id := "own-" + name + "-" + suffix
		require.NoError(t, writes[name](contractSubject(id, tenant, insert)))
		assert.Equal(t, insert, subjectQuerySet(t, ctx, store, tenant, id), "%s inserts the value", name)
		for write, rewrite := range writes {
			for _, value := range []string{"", "other"} {
				require.NoError(t, rewrite(contractSubject(id, tenant, value)))
				assert.Equal(t, insert, subjectQuerySet(t, ctx, store, tenant, id), "%s with %q keeps it", write, value)
			}
		}
		require.NoError(t, store.DeleteSubject(ctx, id))
	}
	plain := "own-none-" + suffix
	require.NoError(t, store.StoreSubject(ctx, contractSubject(plain, tenant, "")))
	require.NoError(t, store.UpdateSubject(ctx, contractSubject(plain, tenant, "all")))
	assert.Empty(t, subjectQuerySet(t, ctx, store, tenant, plain), "an update gives no set")
	require.NoError(t, store.DeleteSubject(ctx, plain))
}

// setSubjectQuerySetContract verifies that SetSubjectQuerySet changes the set alone
// and writes nothing when the stored set is not the previous one.
func setSubjectQuerySetContract(t *testing.T, ctx context.Context, store RBACStore, suffix string) {
	t.Helper()
	tenant := "qs-own-" + suffix
	id := "own-alone-" + suffix
	subject := contractSubject(id, tenant, "")
	subject.Attributes = map[string]string{"k": "v"}
	require.NoError(t, store.StoreSubject(ctx, subject))

	require.NoError(t, store.SetSubjectQuerySet(ctx, id, tenant, "", "all"))
	assert.Equal(t, "all", subjectQuerySet(t, ctx, store, tenant, id))
	got, err := store.GetSubject(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, id, got.DisplayName)
	assert.Equal(t, map[string]string{"k": "v"}, got.Attributes)

	assert.ErrorIs(t, store.SetSubjectQuerySet(ctx, id, tenant, "", "agent-default"), ErrSubjectQuerySetChanged)
	assert.Equal(t, "all", subjectQuerySet(t, ctx, store, tenant, id), "a refused change writes nothing")
	require.NoError(t, store.SetSubjectQuerySet(ctx, id, tenant, "all", ""))
	assert.Empty(t, subjectQuerySet(t, ctx, store, tenant, id))

	moved := contractSubject(id, tenant+"-moved", "")
	require.NoError(t, store.UpdateSubject(ctx, moved))
	assert.ErrorIs(t, store.SetSubjectQuerySet(ctx, id, tenant, "", "all"), ErrSubjectQuerySetChanged,
		"the subject is no longer in the tenant the change was allowed for")
	assert.Empty(t, subjectQuerySet(t, ctx, store, tenant+"-moved", id))

	missing := store.SetSubjectQuerySet(ctx, "no-subject-"+suffix, tenant, "", "all")
	require.Error(t, missing)
	assert.NotErrorIs(t, missing, ErrSubjectQuerySetChanged)
	_, err = store.GetSubject(ctx, "no-subject-"+suffix)
	assert.Error(t, err, "no subject is created")
	require.NoError(t, store.DeleteSubject(ctx, id))
}
