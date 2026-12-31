// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package tenant

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestManager_ResolveOwningMSPID(t *testing.T) {
	m := newTestTenantManager(t)
	ctx := context.Background()
	for _, r := range []*TenantRequest{
		{ID: "msp-a", ParentID: testRootTenantID},
		{ID: "client-1", ParentID: "msp-a"},
		{ID: "site-1", ParentID: "client-1"},
		{ID: "msp-b", ParentID: testRootTenantID},
	} {
		_, err := m.CreateTenant(ctx, r)
		require.NoError(t, err)
	}

	assert.Equal(t, "msp-a", m.ResolveOwningMSPID(ctx, "msp-a"), "the MSP seam tenant owns itself")
	assert.Equal(t, "msp-a", m.ResolveOwningMSPID(ctx, "client-1"), "child resolves to its MSP")
	assert.Equal(t, "msp-a", m.ResolveOwningMSPID(ctx, "site-1"), "grandchild resolves to its MSP")
	assert.Equal(t, "msp-b", m.ResolveOwningMSPID(ctx, "msp-b"))
	assert.Empty(t, m.ResolveOwningMSPID(ctx, testRootTenantID), "the root has no owning MSP")
	assert.Empty(t, m.ResolveOwningMSPID(ctx, "missing"), "an unknown tenant has no owning MSP")
	assert.Empty(t, m.ResolveOwningMSPID(ctx, ""), "an empty id has no owning MSP")
}

func TestManager_ResolveOwningMSPID_DetachedAndRootless(t *testing.T) {
	ctx := context.Background()

	t.Run("detached tenant whose parent does not exist", func(t *testing.T) {
		m := newTestTenantManager(t)
		now := time.Now()
		require.NoError(t, m.store.CreateTenant(ctx, &business.TenantData{
			ID: "detached", Name: "detached", ParentID: "ghost-parent",
			Status: business.TenantStatusActive, CreatedAt: now, UpdatedAt: now}))
		assert.Empty(t, m.ResolveOwningMSPID(ctx, "detached"))
	})

	t.Run("no root tenant at all", func(t *testing.T) {
		m := newBareTestTenantManager(t)
		assert.Empty(t, m.ResolveOwningMSPID(ctx, "anything"))
	})
}

func TestManager_ResolveMSPAdminContacts_UsesOwningMSP(t *testing.T) {
	m := newTestTenantManager(t)
	ctx := context.Background()
	for _, r := range []*TenantRequest{
		{ID: "msp-a", ParentID: testRootTenantID},
		{ID: "client-1", ParentID: "msp-a"},
	} {
		_, err := m.CreateTenant(ctx, r)
		require.NoError(t, err)
	}
	_, _, err := m.SetAdminContacts(ctx, "msp-a", []string{"ops@example.com"})
	require.NoError(t, err)
	assert.Equal(t, []string{"ops@example.com"}, m.ResolveMSPAdminContacts(ctx, "client-1"))
	assert.Empty(t, m.ResolveMSPAdminContacts(ctx, "missing"))
}

func TestManager_SetAdminContacts_ReturnsTheListBefore(t *testing.T) {
	m := newTestTenantManager(t)
	ctx := context.Background()
	_, err := m.CreateTenant(ctx, &TenantRequest{ID: "msp-a", ParentID: testRootTenantID})
	require.NoError(t, err)

	before, saved, err := m.SetAdminContacts(ctx, "msp-a", []string{"a@example.com"})
	require.NoError(t, err)
	assert.Empty(t, before)
	assert.Equal(t, []string{"a@example.com"}, saved)

	before, saved, err = m.SetAdminContacts(ctx, "msp-a", []string{})
	require.NoError(t, err)
	assert.Equal(t, []string{"a@example.com"}, before)
	assert.Empty(t, saved)
}

// Changes made at the same time run one after the other, so each one is answered
// with the list that it replaced.
func TestManager_SetAdminContacts_ConcurrentChangesEachGetTheirListBefore(t *testing.T) {
	m := newTestTenantManager(t)
	ctx := context.Background()
	_, err := m.CreateTenant(ctx, &TenantRequest{ID: "msp-a", ParentID: testRootTenantID})
	require.NoError(t, err)

	const changes = 8
	type change struct {
		before, saved []string
		err           error
	}
	results := make(chan change, changes)
	for i := range changes {
		go func() {
			before, saved, err := m.SetAdminContacts(ctx, "msp-a", []string{fmt.Sprintf("u%d@example.com", i)})
			results <- change{before, saved, err}
		}()
	}

	// next maps the list a change replaced to the list it stored.
	next := map[string]string{}
	for range changes {
		select {
		case r := <-results:
			require.NoError(t, r.err)
			next[strings.Join(r.before, ",")] = strings.Join(r.saved, ",")
		case <-time.After(30 * time.Second):
			t.Fatal("a change did not finish")
		}
	}
	require.Len(t, next, changes, "no two changes replaced the same list")

	last := ""
	for range changes {
		var ok bool
		last, ok = next[last]
		require.True(t, ok, "the changes form one chain from the empty list")
	}
	stored, err := m.GetAdminContacts(ctx, "msp-a")
	require.NoError(t, err)
	assert.Equal(t, last, strings.Join(stored, ","))
}
