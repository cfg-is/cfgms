// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package tenant

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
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

// readHookStore is the real store. At the read number at of the record of id it starts
// other, as another request would be served at that moment: other is done before the read
// returns, or, when the reader holds the lock of changeRecord, as soon as that lock is free.
type readHookStore struct {
	Store
	m     *Manager
	id    string
	other func() error

	mu   sync.Mutex
	at   int
	done chan error // not nil once other has started
}

func (s *readHookStore) hook(read ...*business.TenantData) {
	if !slices.ContainsFunc(read, func(td *business.TenantData) bool { return td != nil && td.ID == s.id }) {
		return
	}
	s.mu.Lock()
	s.at--
	start := s.at == 0
	if start {
		s.done = make(chan error, 1)
	}
	s.mu.Unlock()
	if !start {
		return
	}
	if s.m.recordMu.TryLock() {
		s.m.recordMu.Unlock()
		s.done <- s.other()
		return
	}
	go func() { s.done <- s.other() }()
}

func (s *readHookStore) GetTenant(ctx context.Context, id string) (*business.TenantData, error) {
	td, err := s.Store.GetTenant(ctx, id)
	s.hook(td)
	return td, err
}

func (s *readHookStore) GetChildTenants(ctx context.Context, id string) ([]*business.TenantData, error) {
	children, err := s.Store.GetChildTenants(ctx, id)
	s.hook(children...)
	return children, err
}

// atEachRead runs change once for each time that it reads the record of client-1, with
// other at that read, and then check. client-1 is below msp-a.
func atEachRead(t *testing.T, setUp, change, other func(*Manager) error, check func(*testing.T, *business.TenantData)) {
	t.Helper()
	ctx := context.Background()
	for at := 1; ; at++ {
		m := newTestTenantManager(t)
		for _, r := range []*TenantRequest{{ID: "msp-a", ParentID: testRootTenantID}, {ID: "client-1", ParentID: "msp-a"}} {
			_, err := m.CreateTenant(ctx, r)
			require.NoError(t, err)
		}
		require.NoError(t, setUp(m))

		inner := m.store
		store := &readHookStore{Store: inner, m: m, id: "client-1", other: func() error { return other(m) }, at: at}
		m.store = store
		require.NoError(t, change(m))
		if store.done == nil {
			require.Greater(t, at, 1, "the change reads the record of client-1")
			return
		}
		select {
		case err := <-store.done:
			require.NoError(t, err)
		case <-time.After(30 * time.Second):
			t.Fatal("the other change did not finish")
		}
		stored, err := inner.GetTenant(ctx, "client-1")
		require.NoError(t, err)
		t.Logf("the other change came at read %d", at)
		check(t, stored)
	}
}

// No other change of a tenant puts back contacts that were replaced while it ran.
func TestManager_OtherChangesKeepTheNewestAdminContacts(t *testing.T) {
	ctx := context.Background()
	setContacts := func(m *Manager, address string) error {
		_, _, err := m.SetAdminContacts(ctx, "client-1", []string{address})
		return err
	}
	for name, change := range map[string]func(*Manager) error{
		"update": func(m *Manager) error {
			_, err := m.UpdateTenant(ctx, "client-1", &TenantRequest{Name: "renamed"})
			return err
		},
		"restore of the parent": func(m *Manager) error {
			_, err := m.RestoreTenant(ctx, "msp-a")
			return err
		},
		"restore": func(m *Manager) error {
			_, err := m.RestoreTenant(ctx, "client-1")
			return err
		},
		"suspension of the parent": func(m *Manager) error {
			_, err := m.SuspendTenant(ctx, "msp-a")
			return err
		},
		"suspension": func(m *Manager) error {
			_, err := m.SuspendTenant(ctx, "client-1")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			atEachRead(t,
				func(m *Manager) error {
					if _, err := m.SuspendTenant(ctx, "msp-a"); err != nil {
						return err
					}
					return setContacts(m, "old@example.com")
				},
				change,
				func(m *Manager) error { return setContacts(m, "new@example.com") },
				func(t *testing.T, stored *business.TenantData) {
					assert.Equal(t, []string{"new@example.com"}, AdminContactsFromMetadata(stored.Metadata))
				})
		})
	}
}

// An update that waits, for example for a git host, does not undo a suspension.
func TestManager_UpdateTenantKeepsASuspensionThatCameMeanwhile(t *testing.T) {
	ctx := context.Background()
	atEachRead(t,
		func(*Manager) error { return nil },
		func(m *Manager) error {
			_, err := m.UpdateTenant(ctx, "client-1", &TenantRequest{Name: "renamed"})
			return err
		},
		func(m *Manager) error {
			_, err := m.SuspendTenant(ctx, "client-1")
			return err
		},
		func(t *testing.T, stored *business.TenantData) {
			assert.Equal(t, "renamed", stored.Name)
			assert.Equal(t, business.TenantStatusSuspended, stored.Status)
			assert.True(t, stored.DirectlySuspended)
		})
}
