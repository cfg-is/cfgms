// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package tenant

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// newLockTestManager is a manager over the tree root > {msp-a > client-1 > site-1, msp-b}.
func newLockTestManager(t *testing.T) *Manager {
	t.Helper()
	m := newTestTenantManager(t)
	ctx := context.Background()
	for _, req := range []*TenantRequest{
		{ID: "msp-a", ParentID: testRootTenantID},
		{ID: "client-1", ParentID: "msp-a"},
		{ID: "site-1", ParentID: "client-1"},
		{ID: "msp-b", ParentID: testRootTenantID},
	} {
		_, err := m.CreateTenant(ctx, req)
		require.NoError(t, err)
	}
	return m
}

func tenantIDs(ts []*business.TenantData) []string {
	out := make([]string, 0, len(ts))
	for _, td := range ts {
		out = append(out, td.ID)
	}
	return out
}

func TestManagerExactTenantLock_IsTenantAncestor(t *testing.T) {
	m := newLockTestManager(t)
	open := context.Background()
	locked := ctxkeys.WithExactTenantLock(open, "msp-a")

	for _, tc := range []struct {
		ancestor, descendant string
		open, locked         bool
	}{
		{"msp-a", "client-1", true, false},
		{"msp-a", "site-1", true, false},
		{testRootTenantID, "client-1", true, false},
		{testRootTenantID, "msp-b", true, false},
		{testRootTenantID, "msp-a", true, true}, // upward: the locked tenant's own ancestry answers as today
	} {
		got, err := m.IsTenantAncestor(open, tc.ancestor, tc.descendant)
		require.NoError(t, err)
		assert.Equal(t, tc.open, got, "open %s>%s", tc.ancestor, tc.descendant)
		got, err = m.IsTenantAncestor(locked, tc.ancestor, tc.descendant)
		require.NoError(t, err)
		assert.Equal(t, tc.locked, got, "locked %s>%s", tc.ancestor, tc.descendant)
	}

	got, err := m.IsTenantAncestor(ctxkeys.WithExactTenantLock(open, ""), testRootTenantID, "msp-a")
	require.NoError(t, err)
	assert.False(t, got, "an empty lock reaches nothing")
}

func TestManagerExactTenantLock_Listings(t *testing.T) {
	m := newLockTestManager(t)
	open := context.Background()
	locked := ctxkeys.WithExactTenantLock(open, "msp-a")

	all, err := m.ListTenants(open, &business.TenantFilter{})
	require.NoError(t, err)
	assert.Subset(t, tenantIDs(all), []string{"msp-a", "client-1", "site-1", "msp-b"})
	all, err = m.ListTenants(locked, &business.TenantFilter{})
	require.NoError(t, err)
	assert.Equal(t, []string{"msp-a"}, tenantIDs(all))
	none, err := m.ListTenants(locked, &business.TenantFilter{ParentID: "msp-a"})
	require.NoError(t, err)
	assert.Empty(t, none)
	all, err = m.ListTenants(ctxkeys.WithExactTenantLock(open, ""), nil)
	require.NoError(t, err)
	assert.Empty(t, all, "an empty lock lists nothing")

	kids, err := m.GetChildTenants(open, "msp-a")
	require.NoError(t, err)
	assert.Equal(t, []string{"client-1"}, tenantIDs(kids))
	kids, err = m.GetChildTenants(locked, "msp-a")
	require.NoError(t, err)
	assert.Empty(t, kids, "the locked tenant has no children")
	kids, err = m.GetChildTenants(locked, testRootTenantID)
	require.NoError(t, err)
	assert.Equal(t, []string{"msp-a"}, tenantIDs(kids), "at most the locked tenant is listed")

	h, err := m.GetTenantHierarchy(open, "msp-a")
	require.NoError(t, err)
	assert.Equal(t, []string{"client-1"}, h.Children)
	h, err = m.GetTenantHierarchy(locked, "msp-a")
	require.NoError(t, err)
	assert.Empty(t, h.Children)
	assert.Equal(t, []string{testRootTenantID, "msp-a"}, h.Path, "the path upward answers as today")
	h, err = m.GetTenantHierarchy(locked, testRootTenantID)
	require.NoError(t, err)
	assert.Equal(t, []string{"msp-a"}, h.Children)
	h, err = m.GetTenantHierarchy(locked, "client-1")
	require.NoError(t, err)
	assert.Empty(t, h.Children, "site-1 is outside the lock")
}

// Upward questions and the deployment root answer as today under the lock, and a
// locked call never poisons the root cache.
func TestManagerExactTenantLock_UpwardQuestionsUnchanged(t *testing.T) {
	m := newLockTestManager(t)
	locked := ctxkeys.WithExactTenantLock(context.Background(), "client-1")

	assert.Equal(t, testRootTenantID, m.RootTenantID(locked))
	path, err := m.GetTenantPath(locked, "client-1")
	require.NoError(t, err)
	assert.Equal(t, []string{testRootTenantID, "msp-a", "client-1"}, path)
	td, err := m.GetTenant(locked, "client-1")
	require.NoError(t, err)
	assert.Equal(t, "client-1", td.ID)
	assert.Equal(t, "msp-a", m.ResolveOwningMSPID(locked, "client-1"))
	chain, err := LibraryChain(locked, m, "client-1", testRootTenantID)
	require.NoError(t, err)
	assert.NotEmpty(t, chain)
	assert.Equal(t, testRootTenantID, m.RootTenantID(context.Background()))
}
