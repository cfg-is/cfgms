// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package storage

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// closeTestBound ends a wait of these tests that would else hang. No wait reaches it
// when the store works, so its length costs nothing.
const closeTestBound = 60 * time.Second

func newCloseTestManager(t *testing.T, backend BackendType, dataDir string) *Manager {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Backend = backend
	cfg.DataDir = dataDir
	m, err := NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	return m
}

// holdDNAWrites takes the write lock of the store's database file through a second
// handle, so a Store of m waits in its insert until release is called.
func holdDNAWrites(t *testing.T, m *Manager) (release func()) {
	t.Helper()
	backend, ok := m.storage.(*SQLiteBackend)
	require.True(t, ok)

	// The store's connection does not wait for a lock by itself. Its pool has one
	// connection, which is never replaced, so the PRAGMA holds for every statement.
	_, err := backend.db.Exec(fmt.Sprintf("PRAGMA busy_timeout = %d", (2 * closeTestBound).Milliseconds()))
	require.NoError(t, err)

	db, err := sqlitefile.Open(filepath.Join(m.config.DataDir, "dna.db"))
	require.NoError(t, err)
	conn, err := db.Conn(context.Background())
	require.NoError(t, err)
	_, err = conn.ExecContext(context.Background(), "BEGIN IMMEDIATE")
	require.NoError(t, err)

	release = sync.OnceFunc(func() { endHold(t, db, conn) })
	t.Cleanup(release)
	return release
}

func endHold(t *testing.T, db *sql.DB, conn *sql.Conn) {
	t.Helper()
	_, err := conn.ExecContext(context.Background(), "ROLLBACK")
	assert.NoError(t, err)
	assert.NoError(t, conn.Close())
	assert.NoError(t, db.Close())
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, closeTestBound, time.Millisecond, what)
}

func receive(t *testing.T, what string, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(closeTestBound):
		require.FailNow(t, what+" did not return")
		return nil
	}
}

func goCall(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

func closeHasBegun(m *Manager) bool {
	m.calls.mu.Lock()
	defer m.calls.mu.Unlock()
	return m.calls.closed
}

func TestManagerClose_WaitsForARunningStore(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	m := newCloseTestManager(t, BackendSQLite, dataDir)
	backend := m.storage.(*SQLiteBackend)
	release := holdDNAWrites(t, m)

	dna := createTestDNA(t, "held-device", map[string]string{"os": "linux"})
	stored := goCall(func() error { return m.Store(ctx, "held-device", dna, nil) })
	waitUntil(t, "the Store holds the backend's write mutex for its insert", func() bool {
		if backend.mutex.TryRLock() {
			backend.mutex.RUnlock()
			return false
		}
		return true
	})

	closed := goCall(m.Close)
	waitUntil(t, "Close has begun", func() bool { return closeHasBegun(m) })

	late := goCall(func() error { return m.Store(ctx, "late-device", dna, nil) })
	require.ErrorIs(t, receive(t, "a Store after Close began", late), ErrStoreClosed)
	select {
	case err := <-stored:
		require.FailNow(t, "the held Store returned before its write was released", "error: %v", err)
	case err := <-closed:
		require.FailNow(t, "Close returned while a Store was running", "error: %v", err)
	default:
	}

	release()
	require.NoError(t, receive(t, "the held Store", stored))
	require.NoError(t, receive(t, "Close", closed))

	reopened := newCloseTestManager(t, BackendSQLite, dataDir)
	record, err := reopened.GetLatestByDeviceID(ctx, "held-device")
	require.NoError(t, err)
	assert.Equal(t, "held-device", record.DeviceID)
	_, err = reopened.GetLatestByDeviceID(ctx, "late-device")
	assert.ErrorIs(t, err, ErrDNARecordNotFound)
}

func TestManager_EveryEntryPointRefusesAfterClose(t *testing.T) {
	ctx := context.Background()
	const id = "device-1"
	dna := createTestDNA(t, id, map[string]string{"os": "linux"})

	entryPoints := map[string]func(m *Manager) error{
		"Store":      func(m *Manager) error { return m.Store(ctx, id, dna, nil) },
		"GetHistory": func(m *Manager) error { _, err := m.GetHistory(ctx, id, nil); return err },
		"GetLatest":  func(m *Manager) error { _, err := m.GetLatest(ctx, id); return err },
		"GetCurrent": func(m *Manager) error { _, err := m.GetCurrent(ctx, id); return err },
		"GetStorageStats": func(m *Manager) error {
			_, err := m.GetStorageStats(ctx)
			return err
		},
		"QueryFleet":       func(m *Manager) error { _, err := m.QueryFleet(ctx, nil); return err },
		"ListAllDeviceIDs": func(m *Manager) error { _, err := m.ListAllDeviceIDs(ctx); return err },
		"Ping":             func(m *Manager) error { return m.Ping(ctx) },
		"GetLatestByDeviceID": func(m *Manager) error {
			_, err := m.GetLatestByDeviceID(ctx, id)
			return err
		},
		"GetHistoryByDeviceID": func(m *Manager) error {
			_, _, err := m.GetHistoryByDeviceID(ctx, id, nil)
			return err
		},
		"SetDeviceTenant":   func(m *Manager) error { return m.SetDeviceTenant(ctx, id, "tenant-1") },
		"GetDeviceTenant":   func(m *Manager) error { _, _, err := m.GetDeviceTenant(ctx, id); return err },
		"ListDeviceTenants": func(m *Manager) error { _, err := m.ListDeviceTenants(ctx); return err },
		"SweepHistory":      func(m *Manager) error { _, err := m.SweepHistory(ctx); return err },
	}

	listed := []string{"Close", "SetMaintenanceLease", "RetentionTotals"}
	for name := range entryPoints {
		listed = append(listed, name)
	}
	var exported []string
	managerType := reflect.TypeOf((*Manager)(nil))
	for i := 0; i < managerType.NumMethod(); i++ {
		exported = append(exported, managerType.Method(i).Name)
	}
	require.ElementsMatch(t, exported, listed, "every exported method of *Manager is in this test")

	for _, backend := range []BackendType{BackendSQLite, BackendFile} {
		t.Run(string(backend), func(t *testing.T) {
			m := newCloseTestManager(t, backend, t.TempDir())
			require.NoError(t, m.Close())
			for name, call := range entryPoints {
				t.Run(name, func(t *testing.T) {
					require.NotPanics(t, func() { assert.ErrorIs(t, call(m), ErrStoreClosed) })
				})
			}
		})
	}
}

// blockingCloseBackend is the manager's real backend, with the start of its Close held
// back until release and its Close calls counted.
type blockingCloseBackend struct {
	Backend
	started  chan struct{}
	release  chan struct{}
	closes   atomic.Int32
	finished atomic.Bool
}

func (b *blockingCloseBackend) Close() error {
	if b.closes.Add(1) == 1 {
		close(b.started)
	}
	<-b.release
	err := b.Backend.Close()
	b.finished.Store(true)
	return err
}

func TestManagerClose_Twice(t *testing.T) {
	newBlocking := func(t *testing.T) (*Manager, *blockingCloseBackend) {
		m := newCloseTestManager(t, BackendSQLite, t.TempDir())
		b := &blockingCloseBackend{
			Backend: m.storage,
			started: make(chan struct{}),
			release: make(chan struct{}),
		}
		m.storage = b
		return m, b
	}

	t.Run("one after the other", func(t *testing.T) {
		m, backend := newBlocking(t)
		close(backend.release)
		require.NoError(t, m.Close())
		require.NoError(t, m.Close())
		assert.EqualValues(t, 1, backend.closes.Load(), "the second Close closes nothing again")
	})

	t.Run("at the same time", func(t *testing.T) {
		m, backend := newBlocking(t)
		release := sync.OnceFunc(func() { close(backend.release) })
		t.Cleanup(release)

		closeAndCheck := func() error {
			if err := m.Close(); err != nil {
				return err
			}
			if !backend.finished.Load() {
				return fmt.Errorf("Close returned before the store was closed")
			}
			return nil
		}
		first := goCall(closeAndCheck)
		select {
		case <-backend.started:
		case <-time.After(closeTestBound):
			require.FailNow(t, "the first Close did not reach the backend")
		}

		others := make([]<-chan error, 8)
		for i := range others {
			others[i] = goCall(closeAndCheck)
		}
		// Gives a Close that does not wait the time to return early. A store that works
		// passes whatever the timing is.
		time.Sleep(50 * time.Millisecond)
		release()

		require.NoError(t, receive(t, "the first Close", first))
		for _, other := range others {
			require.NoError(t, receive(t, "a concurrent Close", other))
		}
		assert.EqualValues(t, 1, backend.closes.Load(), "only the first Close closes the backend")
	})
}

func TestManagerClose_BesideManyStores(t *testing.T) {
	const (
		workers           = 16
		storesBeforeClose = 2 * workers
	)
	ctx := context.Background()
	dataDir := t.TempDir()
	m := newCloseTestManager(t, BackendSQLite, dataDir)

	dna := createTestDNA(t, "many-stores", map[string]string{"os": "linux"})
	var succeeded atomic.Int32
	storedIDs := make([][]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each worker stores until it is refused, so Close always meets running calls.
			for n := 0; ; n++ {
				id := fmt.Sprintf("device-%d-%d", w, n)
				if errs[w] = m.Store(ctx, id, dna, nil); errs[w] != nil {
					return
				}
				storedIDs[w] = append(storedIDs[w], id)
				succeeded.Add(1)
			}
		}()
	}
	waitUntil(t, "the workers have stored records", func() bool { return succeeded.Load() >= storesBeforeClose })
	require.NoError(t, m.Close())
	wg.Wait()

	var want []string
	for w := range workers {
		require.ErrorIs(t, errs[w], ErrStoreClosed)
		want = append(want, storedIDs[w]...)
	}

	reopened := newCloseTestManager(t, BackendSQLite, dataDir)
	got, err := reopened.ListAllDeviceIDs(ctx)
	require.NoError(t, err)
	assert.ElementsMatch(t, want, got, "the reopened store has the records of the calls that returned nil and no other")
}
