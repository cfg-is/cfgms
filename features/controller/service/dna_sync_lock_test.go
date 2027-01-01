// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"modernc.org/sqlite"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/controller/fleet/storage"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// lockWaitBound ends a wait of these tests that would else hang. No wait reaches it
// when the locks are right, so its length costs nothing.
const lockWaitBound = 60 * time.Second

// heldWritesDir is the directory name of a DNA store whose writes a test holds.
const heldWritesDir = "held-dna-writes"

// The connection of the DNA store does not wait for a file lock: a write that meets one
// fails at once. The stores in a heldWritesDir wait instead, so that holdWrites makes
// their writes slow. A hook reaches the store's own connection, and is registered before
// any connection is opened.
func init() {
	sqlite.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, dsn string) error {
		if !strings.Contains(dsn, heldWritesDir) {
			return nil
		}
		wait := strconv.FormatInt((4 * lockWaitBound).Milliseconds(), 10)
		_, err := conn.ExecContext(context.Background(), "PRAGMA busy_timeout = "+wait, nil)
		return err
	})
}

// slowWriteFixture is a controller service on a real SQLite DNA store and a real steward
// store, with the stewards sync-a and other-b registered.
type slowWriteFixture struct {
	svc      *ControllerService
	dna      *storage.Manager
	stewards business.StewardStore
	dataDir  string
	calls    sync.WaitGroup
}

func newSlowWriteFixture(t *testing.T) *slowWriteFixture {
	t.Helper()
	f := &slowWriteFixture{dataDir: filepath.Join(t.TempDir(), heldWritesDir)}
	f.dna = openFleetStorageAt(t, f.dataDir)
	t.Cleanup(func() { assert.NoError(t, f.dna.Close()) })
	// Runs after the release of holdWrites and before the Close: a test that fails must
	// not close the store under a call that still writes.
	t.Cleanup(f.calls.Wait)
	f.stewards = newSharedStewardStore(t, "sync-a")
	require.NoError(t, f.stewards.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: "other-b", TenantID: "tenant-a", Status: business.StewardStatusActive, RegisteredAt: time.Now().UTC(),
	}))
	f.svc = NewControllerServiceWithStorage(logging.NewNoopLogger(), f.dna)
	f.svc.SetStewardStore(f.stewards)
	for _, id := range []string{"sync-a", "other-b"} {
		require.NoError(t, f.svc.RegisterSteward(id, "tenant-a", "", "active"))
	}
	return f
}

// holdWrites takes the write lock of the DNA store's database file through a second
// handle: a write of the store waits until release is called.
func (f *slowWriteFixture) holdWrites(t *testing.T) (release func()) {
	t.Helper()
	db, err := sqlitefile.Open(filepath.Join(f.dataDir, "dna.db"))
	require.NoError(t, err)
	conn, err := db.Conn(context.Background())
	require.NoError(t, err)
	_, err = conn.ExecContext(context.Background(), "BEGIN IMMEDIATE")
	require.NoError(t, err)
	release = sync.OnceFunc(func() {
		_, err := conn.ExecContext(context.Background(), "ROLLBACK")
		assert.NoError(t, err)
		assert.NoError(t, conn.Close())
		assert.NoError(t, db.Close())
	})
	t.Cleanup(release)
	return release
}

// startHeldSync syncs dna while the writes of the store are held, and returns once the
// registry entry has the new DNA: the sync then has only its write left.
func (f *slowWriteFixture) startHeldSync(t *testing.T, dna *commonpb.DNA) (synced <-chan error) {
	t.Helper()
	synced = f.start(func() error {
		_, err := f.svc.SyncDNA(context.Background(), dna)
		return err
	})
	require.Eventually(t, func() bool {
		return f.svc.registryDNA(dna.Id).GetSyncFingerprint() == dna.SyncFingerprint
	}, lockWaitBound, time.Millisecond, "the registry can be read, and holds the new DNA, while the write is held")
	return synced
}

func (f *slowWriteFixture) latestRecord(t *testing.T, stewardID string) *storage.DNARecord {
	t.Helper()
	rec, err := f.dna.GetLatestByDeviceID(context.Background(), stewardID)
	require.NoError(t, err)
	return rec
}

// start runs fn in its own goroutine and returns the channel that gets its error.
func (f *slowWriteFixture) start(fn func() error) <-chan error {
	done := make(chan error, 1)
	f.calls.Go(func() { done <- fn() })
	return done
}

func requireReturns(t *testing.T, what string, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.NoError(t, err, what)
	case <-time.After(lockWaitBound):
		require.FailNow(t, what+" did not return")
	}
}

func requireRunning(t *testing.T, what string, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.FailNow(t, what+" returned while the write was held", "error: %v", err)
	default:
	}
}

func revisionDNA(stewardID, revision string) *commonpb.DNA {
	dna := makeTestDNA(stewardID, map[string]string{"hostname": "host-a", "os": "linux", "revision": revision})
	dna.SyncFingerprint = "revision-" + revision
	return dna
}

func requireSameDNA(t *testing.T, want, got *commonpb.DNA) {
	t.Helper()
	require.Equal(t, want.GetSyncFingerprint(), got.GetSyncFingerprint())
	require.True(t, proto.Equal(want, got), "same snapshot: want %v, got %v", want, got)
}

// TestSyncDNA_SlowWriteDoesNotBlockTheRegistry: while the DNA write of one steward is
// held, this node records the heartbeats of that steward and of another one, down to
// the durable record, and reads its registry.
func TestSyncDNA_SlowWriteDoesNotBlockTheRegistry(t *testing.T) {
	f := newSlowWriteFixture(t)
	release := f.holdWrites(t)
	dna := revisionDNA("sync-a", "1")
	synced := f.startHeldSync(t, dna)

	for _, id := range []string{"other-b", "sync-a"} {
		requireReturns(t, "RecordHeartbeat of "+id, f.start(func() error {
			assert.True(t, f.svc.RecordHeartbeat(id, "v9.9.9", time.Now()))
			return nil
		}))
		requireReturns(t, "RecordHealthReasons of "+id, f.start(func() error {
			f.svc.RecordHealthReasons(id, []controlplaneTypes.HealthReason{{Code: "disk_low"}})
			return nil
		}))
		rec, err := f.stewards.GetSteward(context.Background(), id)
		require.NoError(t, err)
		assert.Equal(t, "v9.9.9", rec.Version, "the heartbeat of %s reached the durable record", id)
		assert.Len(t, rec.HealthReasons, 1, "the health reasons of %s reached the durable record", id)
	}
	requireReturns(t, "GetStewardCount", f.start(func() error {
		assert.Equal(t, 2, f.svc.GetStewardCount())
		return nil
	}))
	requireRunning(t, "SyncDNA", synced)

	release()
	requireReturns(t, "SyncDNA", synced)
	requireSameDNA(t, dna, f.latestRecord(t, "sync-a").DNA)
}

// TestSyncDNA_LatestRecordIsTheEntry: syncs of one steward that run at the same time
// leave the same snapshot in the registry entry and in the latest stored record. Only
// the end of a round shows a wrong order, so there are many short rounds.
func TestSyncDNA_LatestRecordIsTheEntry(t *testing.T) {
	f := newSlowWriteFixture(t)
	const rounds, syncsPerRound = 25, 8

	for round := range rounds {
		begin := make(chan struct{})
		var wg sync.WaitGroup
		for i := range syncsPerRound {
			wg.Go(func() {
				<-begin
				status, err := f.svc.SyncDNA(context.Background(), revisionDNA("sync-a", strconv.Itoa(round*syncsPerRound+i)))
				assert.NoError(t, err)
				assert.Equal(t, commonpb.Status_OK, status.GetCode())
			})
		}
		close(begin)
		wg.Wait()
		requireSameDNA(t, f.svc.registryDNA("sync-a"), f.latestRecord(t, "sync-a").DNA)
	}
}

// requireWaits checks that a call which changes the registry entry of sync-a does not
// change it while an earlier DNA write of that steward is held.
func (f *slowWriteFixture) requireWaits(t *testing.T, changed func(entry *StewardInfo) bool) {
	t.Helper()
	require.Never(t, func() bool { return changed(f.svc.liveStewardsSnapshot(nil)["sync-a"]) },
		200*time.Millisecond, 10*time.Millisecond, "the entry changes only after the running write")
}

// TestSyncDNA_StatusChangeDuringTheWriteStays: a status set while a sync of the steward
// is in its write is stored after it, with the DNA of that sync.
func TestSyncDNA_StatusChangeDuringTheWriteStays(t *testing.T) {
	f := newSlowWriteFixture(t)
	release := f.holdWrites(t)
	dna := revisionDNA("sync-a", "1")
	synced := f.startHeldSync(t, dna)

	tampered := string(business.StewardStatusTampered)
	updated := f.start(func() error {
		return f.svc.UpdateStewardStatusDurable("sync-a", "tenant-a", tampered)
	})
	f.requireWaits(t, func(entry *StewardInfo) bool { return entry.Status == tampered })
	requireRunning(t, "SyncDNA", synced)

	release()
	requireReturns(t, "SyncDNA", synced)
	requireReturns(t, "UpdateStewardStatusDurable", updated)
	rec := f.latestRecord(t, "sync-a")
	assert.Equal(t, tampered, rec.Status)
	requireSameDNA(t, dna, rec.DNA)
}

// dnaWriters are the calls besides SyncDNA that change the registry entry of sync-a and
// store DNA for it. Each gives the entry the status "registered".
var dnaWriters = map[string]func(svc *ControllerService) error{
	"UpdateStewardStatusDurable": func(svc *ControllerService) error {
		return svc.UpdateStewardStatusDurable("sync-a", "tenant-a", "registered")
	},
	"ProcessHeartbeat": func(svc *ControllerService) error {
		_, err := svc.ProcessHeartbeat(context.Background(), &controllerpb.HeartbeatRequest{StewardId: "sync-a", Status: "registered"})
		return err
	},
	"RegisterSteward": func(svc *ControllerService) error {
		return svc.RegisterSteward("sync-a", "tenant-a", "", "registered")
	},
	"AcceptRegistration": func(svc *ControllerService) error {
		_, err := svc.AcceptRegistration(context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-a"), &controllerpb.RegisterRequest{
			Version: "v1", IsReconnection: true, InitialDna: revisionDNA("sync-a", "registration"),
		})
		return err
	},
}

func isRegistered(entry *StewardInfo) bool { return entry.Status == "registered" }

// TestDNAWriters_AfterARunningSync: what a call writes to the entry while a sync of the
// steward is in its write is also the latest stored record.
func TestDNAWriters_AfterARunningSync(t *testing.T) {
	for name, write := range dnaWriters {
		t.Run(name, func(t *testing.T) {
			f := newSlowWriteFixture(t)
			release := f.holdWrites(t)
			synced := f.startHeldSync(t, revisionDNA("sync-a", "1"))
			written := f.start(func() error { return write(f.svc) })
			f.requireWaits(t, isRegistered)

			release()
			requireReturns(t, "SyncDNA", synced)
			requireReturns(t, name, written)
			rec := f.latestRecord(t, "sync-a")
			assert.Equal(t, "registered", rec.Status)
			requireSameDNA(t, f.svc.registryDNA("sync-a"), rec.DNA)
		})
	}
}

// TestDNAWriters_BeforeASync: a sync that starts while another call stores DNA of the
// steward changes the entry, and is stored, after that write.
func TestDNAWriters_BeforeASync(t *testing.T) {
	for name, write := range dnaWriters {
		t.Run(name, func(t *testing.T) {
			f := newSlowWriteFixture(t)
			release := f.holdWrites(t)
			written := f.start(func() error { return write(f.svc) })
			require.Eventually(t, func() bool { return isRegistered(f.svc.liveStewardsSnapshot(nil)["sync-a"]) },
				lockWaitBound, time.Millisecond, "the registry can be read while the write is held")

			dna := revisionDNA("sync-a", "1")
			synced := f.start(func() error {
				_, err := f.svc.SyncDNA(context.Background(), dna)
				return err
			})
			f.requireWaits(t, func(entry *StewardInfo) bool { return entry.DNA.GetSyncFingerprint() == dna.SyncFingerprint })
			requireRunning(t, name, written)

			release()
			requireReturns(t, name, written)
			requireReturns(t, "SyncDNA", synced)
			requireSameDNA(t, dna, f.latestRecord(t, "sync-a").DNA)
			requireSameDNA(t, dna, f.svc.registryDNA("sync-a"))
		})
	}
}

// firstEntryWriters are the calls that give a steward its first registry entry on a node
// and store DNA for it.
var firstEntryWriters = map[string]func(svc *ControllerService) error{
	"EnsureSteward": func(svc *ControllerService) error {
		svc.EnsureSteward("sync-a", "", "active")
		return nil
	},
	"RecordHeartbeat": func(svc *ControllerService) error {
		svc.RecordHeartbeat("sync-a", "v1", time.Now())
		return nil
	},
	"RegisterSteward": func(svc *ControllerService) error {
		return svc.RegisterSteward("sync-a", "tenant-a", "", "active")
	},
	// The steward gets a new ID.
	"AcceptRegistration": func(svc *ControllerService) error {
		_, err := svc.AcceptRegistration(context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-a"), &controllerpb.RegisterRequest{
			Version: "v1", InitialDna: revisionDNA("not-registered", "registration"),
		})
		return err
	},
}

// newNode is a controller service on the stores of f with an empty registry, as after a
// restart of the node without a warm load.
func (f *slowWriteFixture) newNode() *ControllerService {
	node := NewControllerServiceWithStorage(logging.NewNoopLogger(), f.dna)
	node.SetStewardStore(f.stewards)
	return node
}

// TestFirstEntryWriters_BeforeASync: a sync that starts while the DNA of the steward's
// first entry on this node is stored changes the entry, and is stored, after that write.
func TestFirstEntryWriters_BeforeASync(t *testing.T) {
	for name, write := range firstEntryWriters {
		t.Run(name, func(t *testing.T) {
			f := newSlowWriteFixture(t)
			_, err := f.svc.SyncDNA(context.Background(), revisionDNA("sync-a", "stored"))
			require.NoError(t, err)
			node := f.newNode()

			release := f.holdWrites(t)
			written := f.start(func() error { return write(node) })
			var stewardID string
			require.Eventually(t, func() bool {
				for id := range node.liveStewardsSnapshot(nil) {
					stewardID = id
				}
				return stewardID != ""
			}, lockWaitBound, time.Millisecond, "the steward gets its entry while the write is held")
			if stewardID != "sync-a" {
				// Without a record a sync reads the tenant from the DNA store, and would wait
				// for the held connection of the store, not for the steward's lock.
				require.NoError(t, f.stewards.RegisterSteward(context.Background(), &business.StewardRecord{
					ID: stewardID, TenantID: "tenant-a", Status: business.StewardStatusRegistered, RegisteredAt: time.Now().UTC(),
				}))
			}

			dna := revisionDNA(stewardID, "1")
			synced := f.start(func() error {
				_, err := node.SyncDNA(context.Background(), dna)
				return err
			})
			require.Never(t, func() bool { return node.registryDNA(stewardID).GetSyncFingerprint() == dna.SyncFingerprint },
				200*time.Millisecond, 10*time.Millisecond, "the entry changes only after the running write")
			requireRunning(t, name, written)

			release()
			requireReturns(t, name, written)
			requireReturns(t, "SyncDNA", synced)
			requireSameDNA(t, dna, node.registryDNA(stewardID))
			requireSameDNA(t, dna, f.latestRecord(t, stewardID).DNA)
		})
	}
}

// TestFirstEntryWriters_AtTheSameTime: calls that give a steward its first entry, and a
// sync that is accepted as soon as there is one, leave the same snapshot in the registry
// entry and in the latest stored record. Only the end of a round shows a wrong order, so
// there are many short rounds.
func TestFirstEntryWriters_AtTheSameTime(t *testing.T) {
	f := newSlowWriteFixture(t)
	const rounds = 100
	for round := range rounds {
		node := f.newNode()
		begin := make(chan struct{})
		var wg sync.WaitGroup
		for name, write := range firstEntryWriters {
			if name == "AcceptRegistration" {
				continue // it writes for a steward of its own
			}
			wg.Go(func() {
				<-begin
				assert.NoError(t, write(node), name)
			})
		}
		wg.Go(func() {
			<-begin
			assert.Eventually(t, func() bool {
				status, err := node.SyncDNA(context.Background(), revisionDNA("sync-a", strconv.Itoa(round)))
				return err == nil && status.GetCode() == commonpb.Status_OK
			}, lockWaitBound, 50*time.Microsecond)
		})
		close(begin)
		wg.Wait()
		requireSameDNA(t, node.registryDNA("sync-a"), f.latestRecord(t, "sync-a").DNA)
	}
}

// TestPutEntry_WhenAnotherCallAddsTheFirstEntry: when another call adds the steward's
// first entry while putEntry builds its own, putEntry builds the entry again, replaces the
// other one and runs its store step under the steward's DNA write lock. The test calls
// putEntry directly, so that its build step can place the other call at that moment.
func TestPutEntry_WhenAnotherCallAddsTheFirstEntry(t *testing.T) {
	f := newSlowWriteFixture(t)
	node := f.newNode()
	builds, stores := 0, 0

	node.putEntry("sync-a", func() *StewardInfo {
		builds++
		if builds == 1 {
			node.EnsureSteward("sync-a", "", "active")
			require.Equal(t, 1, node.GetStewardCount(), "the other call added the entry")
		}
		return newDurableEntry("sync-a", "tenant-a", "registered", revisionDNA("sync-a", strconv.Itoa(builds)), false, time.Now())
	}, func() {
		stores++
		assert.False(t, node.dnaWriteLock("sync-a").TryLock(), "the lock is held while the DNA is stored")
		entry := node.liveStewardsSnapshot(nil)["sync-a"]
		assert.Equal(t, "registered", entry.Status)
		assert.Equal(t, "revision-2", entry.DNA.GetSyncFingerprint(), "the entry was built again after the other call")
	})

	assert.Equal(t, 2, builds)
	assert.Equal(t, 1, stores)
	assert.True(t, node.dnaWriteLock("sync-a").TryLock(), "the lock is free afterwards")
}

// registryLockProbe is a context that looks at ControllerService.mu each time the store
// it is passed to asks for the context's Done channel. The calls under test run in the
// goroutine of the test, so the lock is free unless they hold it.
type registryLockProbe struct {
	context.Context
	svc        *ControllerService
	asked, bad int
}

func (p *registryLockProbe) Done() <-chan struct{} {
	p.asked++
	if p.svc.mu.TryLock() {
		p.svc.mu.Unlock()
	} else {
		p.bad++
	}
	return p.Context.Done()
}

// TestDNAStoreCalls_RunWithoutTheRegistryLock: the functions that change the registry
// from or into the DNA store do not hold the registry lock while they call the store.
func TestDNAStoreCalls_RunWithoutTheRegistryLock(t *testing.T) {
	for name, call := range map[string]func(ctx context.Context, svc *ControllerService) error{
		"SyncDNA": func(ctx context.Context, svc *ControllerService) error {
			_, err := svc.SyncDNA(ctx, revisionDNA("sync-a", "2"))
			return err
		},
		"ProcessHeartbeat": func(ctx context.Context, svc *ControllerService) error {
			_, err := svc.ProcessHeartbeat(ctx, &controllerpb.HeartbeatRequest{StewardId: "sync-a", Status: "active"})
			return err
		},
		"LoadFromStorage": func(ctx context.Context, svc *ControllerService) error {
			return svc.LoadFromStorage(ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSlowWriteFixture(t)
			_, err := f.svc.SyncDNA(context.Background(), revisionDNA("sync-a", "1"))
			require.NoError(t, err)
			svc := f.svc
			if name == "LoadFromStorage" {
				svc = NewControllerServiceWithStorage(logging.NewNoopLogger(), f.dna)
			}

			probe := &registryLockProbe{Context: context.Background(), svc: svc}
			require.NoError(t, call(probe, svc))
			assert.NotZero(t, probe.asked, "the store was called with the context")
			assert.Zero(t, probe.bad, "store calls made with the registry lock held")
			assert.Equal(t, 2, svc.GetStewardCount())
		})
	}
}

// TestDNAWriteLock_OnlyForStewardsWithAnEntry: calls that name unknown stewards leave no
// lock behind, and a steward from the warm load gets one with its first DNA write.
func TestDNAWriteLock_OnlyForStewardsWithAnEntry(t *testing.T) {
	f := newSlowWriteFixture(t)
	ctx := context.Background()
	node := f.newNode()
	require.NoError(t, node.LoadFromStorage(ctx))
	require.Equal(t, 2, node.GetStewardCount())

	result, err := node.SyncDNA(ctx, revisionDNA("unknown", "1"))
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, result.Code)
	assert.Equal(t, DNANotStored, result.Outcome)
	status, err := node.ProcessHeartbeat(ctx, &controllerpb.HeartbeatRequest{StewardId: "unknown", Status: "active"})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, status.Code)
	require.Error(t, node.UpdateStewardStatusDurable("unknown", "tenant-a", "active"))
	assert.False(t, node.RecordHeartbeat("unknown", "v1", time.Now()))
	node.EnsureSteward("unknown", "", "active")
	require.Equal(t, 2, node.GetStewardCount())
	assert.Empty(t, node.dnaWriteLocks)

	_, err = node.SyncDNA(ctx, revisionDNA("sync-a", "1"))
	require.NoError(t, err)
	assert.Len(t, node.dnaWriteLocks, 1)
	assert.Contains(t, node.dnaWriteLocks, "sync-a")
}
