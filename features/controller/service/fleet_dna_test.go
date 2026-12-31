// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

func listedByID(t *testing.T, node *ControllerService) map[string]*StewardInfo {
	t.Helper()
	listed := node.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	byID := make(map[string]*StewardInfo, len(listed))
	for _, steward := range listed {
		byID[steward.ID] = steward
	}
	require.Len(t, byID, len(listed), "each steward is listed once")
	return byID
}

func dnaFact(info *StewardInfo, key string) string {
	return FlattenDNAFragments(info.DNA.GetFragments())[key]
}

// A node that loaded a steward when it started lists it with the DNA that the steward has
// stored through another node since, and keeps its entry as it is.
func TestListFleetStewards_DNAStoredThroughAnotherNode(t *testing.T) {
	f := newLoadedEntryFixture(t)

	listed := listedByID(t, f.nodeB)["cluster-member"]
	require.NotNil(t, listed)
	assert.Equal(t, "linux", dnaFact(listed, "os"))
	assert.False(t, listed.DNAUnread())
	assert.Equal(t, "windows", FlattenDNAFragments(f.nodeB.registryDNA("cluster-member").GetFragments())["os"],
		"the list does not change the registry entry")
}

// A steward with a connection to the node is listed with the DNA of its entry, and with
// the stored DNA again after it left.
func TestListFleetStewards_ConnectedAndLeftSteward(t *testing.T) {
	f := newLoadedEntryFixture(t)
	conn := connectTo(t, f.nodeB)
	assert.Equal(t, "windows", dnaFact(listedByID(t, f.nodeB)["cluster-member"], "os"))

	f.nodeB.CapabilityConnectionClosed(conn)
	assert.Equal(t, "linux", dnaFact(listedByID(t, f.nodeB)["cluster-member"], "os"))
}

// A stored record without fragments, and no stored record, leave the DNA of the entry.
func TestListFleetStewards_NoStoredDNAKeepsTheEntrys(t *testing.T) {
	storage := newTestFleetStorage(t)
	node := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, storage.Store(context.Background(), "empty-record", makeTestDNA("empty-record", nil), nil))
	node.mu.Lock()
	for _, id := range []string{"empty-record", "no-record"} {
		node.stewards[id] = &StewardInfo{ID: id, TenantID: "tenant-a", Status: "active",
			DNA: makeTestDNA(id, map[string]string{"hostname": "in-memory"}), Metrics: map[string]string{}}
	}
	node.mu.Unlock()

	listed := listedByID(t, node)
	require.Len(t, listed, 2)
	for id, steward := range listed {
		assert.Equal(t, "in-memory", dnaFact(steward, "hostname"), id)
		assert.False(t, steward.DNAUnread(), id)
	}
}

// Stored DNA that cannot be read is listed as unread, never as the older DNA of the
// entry, and hides no other steward. Both kinds of fault are covered: a record that
// cannot be decoded, and a row that fails the query of the whole batch.
func TestListFleetStewards_UnreadableStoredDNA(t *testing.T) {
	for _, column := range []string{"dna_json", "timestamp"} {
		t.Run(column, func(t *testing.T) {
			dataDir := t.TempDir()
			storage := openFleetStorageAt(t, dataDir)
			t.Cleanup(func() { _ = storage.Close() })
			node := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
			for _, id := range []string{"good", "bad"} {
				require.NoError(t, node.RegisterStewardWithAttributes(id, "tenant-a", "addr", "active",
					map[string]string{"hostname": "old-host", "os": "old-os"}))
				storeHostDNA(t, storage, id, "new-host-"+id)
			}
			breakStoredColumn(t, dataDir, column, "bad")

			listed := listedByID(t, node)
			require.Len(t, listed, 2)
			bad := listed["bad"]
			assert.True(t, bad.DNAUnread())
			assert.Equal(t, "bad", bad.DNA.GetId())
			assert.Empty(t, bad.DNA.GetFragments())
			encoded, err := json.Marshal(bad)
			require.NoError(t, err)
			for _, old := range []string{"old-host", "old-os"} {
				assert.NotContains(t, string(encoded), old)
			}
			assert.Equal(t, "new-host-good", dnaFact(listed["good"], "hostname"))
			assert.False(t, listed["good"].DNAUnread())

			entry, known := node.GetStewardInfo("bad")
			require.True(t, known)
			assert.Equal(t, "old-host", dnaFact(entry, "hostname"), "the registry entry is unchanged")
			assert.False(t, entry.DNAUnread())
		})
	}
}

// An entry marked unread is listed with the stored DNA once that can be read, also when
// the steward is connected. The entry keeps its mark.
func TestListFleetStewards_UnreadEntryOfConnectedSteward(t *testing.T) {
	f := newLoadedEntryFixture(t)
	connectTo(t, f.nodeB)
	f.nodeB.mu.Lock()
	f.nodeB.stewards["cluster-member"].dnaUnread = true
	f.nodeB.mu.Unlock()

	listed := listedByID(t, f.nodeB)["cluster-member"]
	assert.Equal(t, "linux", dnaFact(listed, "os"))
	assert.False(t, listed.DNAUnread())
	entry, known := f.nodeB.GetStewardInfo("cluster-member")
	require.True(t, known)
	assert.True(t, entry.DNAUnread())
}

// With the DNA history table unreadable every steward that is not connected is unread,
// the connected one keeps the DNA of its entry, and no stored DNA is read per steward.
func TestListFleetStewards_UnreadableDNATable(t *testing.T) {
	dataDir := t.TempDir()
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	logger := pkgtesting.NewMockLogger(true)
	node := NewControllerServiceWithStorage(logger, storage)
	ids := []string{"connected", "away-1", "away-2"}
	for _, id := range ids {
		require.NoError(t, node.RegisterStewardWithAttributes(id, "tenant-a", "addr", "active",
			map[string]string{"hostname": "old-" + id}))
	}
	require.NoError(t, node.ResetCapabilities(context.Background(),
		&registry.StewardConnection{StewardID: "connected", ConnectionID: "c1"}))

	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "dna.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	_, err = db.Exec("ALTER TABLE dna_history RENAME TO dna_history_gone")
	require.NoError(t, err)

	listed := listedByID(t, node)
	require.Len(t, listed, 3)
	assert.Equal(t, "old-connected", dnaFact(listed["connected"], "hostname"))
	assert.False(t, listed["connected"].DNAUnread())
	for _, id := range ids[1:] {
		assert.True(t, listed[id].DNAUnread(), id)
		assert.Empty(t, listed[id].DNA.GetFragments(), id)
	}
	warnings := logger.GetLogs("warn")
	assert.Len(t, warnings, 2, "the failed list of device IDs and one summary: %v", warnings)
}

// A device with no entry on the node is listed with the tenant, status, time and DNA of
// its stored record, and as unread when that cannot be read.
func TestListFleetStewards_DeviceWithoutEntry(t *testing.T) {
	dataDir := t.TempDir()
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	for _, id := range []string{"stored", "broken"} {
		require.NoError(t, storage.Store(context.Background(), id,
			makeTestDNA(id, map[string]string{"hostname": "host-" + id}),
			&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	}
	require.NoError(t, storage.SetDeviceTenant(context.Background(), "broken", "tenant-a"))
	breakStoredColumn(t, dataDir, "dna_json", "broken")
	node := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	records := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, records.RegisterSteward(context.Background(),
		&business.StewardRecord{ID: "never-synced", TenantID: "tenant-a", Status: business.StewardStatusActive}))
	node.SetStewardStore(records)

	listed := listedByID(t, node)
	require.Len(t, listed, 3)
	assert.Equal(t, "tenant-a", listed["stored"].TenantID)
	assert.Equal(t, "active", listed["stored"].Status)
	assert.False(t, listed["stored"].LastHeartbeat.IsZero())
	assert.Equal(t, "host-stored", dnaFact(listed["stored"], "hostname"))
	assert.False(t, listed["stored"].DNAUnread())
	assert.True(t, listed["broken"].DNAUnread())
	assert.False(t, listed["never-synced"].DNAUnread())
}

// The list reads stored DNA in batches. One unreadable row in each batch makes each
// batch query fail once, and the warning of that names the size of the batch: the two
// sizes are those of two queries for more than storedDNABatch stewards.
func TestListFleetStewards_ReadsInBatches(t *testing.T) {
	dataDir := t.TempDir()
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	logger := pkgtesting.NewMockLogger(true)
	node := NewControllerServiceWithStorage(logger, storage)
	total := storedDNABatch + 10
	for i := range total {
		id := storedDNATestID(i)
		storeHostDNA(t, storage, id, "host-"+id)
		require.NoError(t, storage.SetDeviceTenant(context.Background(), id, "tenant-a"))
	}
	bad := []string{storedDNATestID(0), storedDNATestID(total - 1)}
	for _, id := range bad {
		breakStoredColumn(t, dataDir, "timestamp", id)
	}

	listed := listedByID(t, node)
	require.Len(t, listed, total)
	for id, steward := range listed {
		if slices.Contains(bad, id) {
			require.True(t, steward.DNAUnread(), id)
			continue
		}
		require.Equal(t, "host-"+id, dnaFact(steward, "hostname"))
	}
	var sizes []any
	for _, entry := range logger.GetLogs("warn") {
		if entry.Message == "Failed to read stored DNA of a batch; reading each steward" {
			sizes = append(sizes, logValue(entry.Data, "count"))
		}
	}
	assert.Equal(t, []any{storedDNABatch, 10}, sizes)
}

func logValue(keysAndValues []any, key string) any {
	for i := 0; i+1 < len(keysAndValues); i += 2 {
		if keysAndValues[i] == key {
			return keysAndValues[i+1]
		}
	}
	return nil
}

// The list keeps the DNA that it read and reads it again only when the store holds another
// latest record. The DNA of a record is broken here without a change of its version, time
// or content hash, so a list that read it again would show the steward as unread.
func TestListFleetStewards_KeepsUnchangedDNA(t *testing.T) {
	dataDir := t.TempDir()
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	writer := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	node := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	for _, id := range []string{"same", "changed"} {
		require.NoError(t, storage.SetDeviceTenant(context.Background(), id, "tenant-a"))
		storeHostDNA(t, storage, id, "first-host")
	}

	first := listedByID(t, node)["same"]
	require.Equal(t, "first-host", dnaFact(first, "hostname"))
	first.DNA.Fragments = nil
	breakStoredColumn(t, dataDir, "dna_json", "same")
	storeHostDNA(t, storage, "changed", "second-host")

	listed := listedByID(t, node)
	assert.Equal(t, "first-host", dnaFact(listed["same"], "hostname"),
		"the kept DNA answers, and a caller that changed its copy did not change it")
	listed["same"].DNA.Fragments = nil
	assert.Equal(t, "first-host", dnaFact(listedByID(t, node)["same"], "hostname"))
	assert.Equal(t, "second-host", dnaFact(listed["changed"], "hostname"))
	assert.True(t, listedByID(t, writer)["same"].DNAUnread(), "precondition: the stored DNA cannot be read")
}

// Two nodes that store at one time can write the same version, so a record is the kept
// one only with the same time and content.
func TestListFleetStewards_SameVersionWithOtherContent(t *testing.T) {
	kept := fleetStorage.DNARecord{Version: 3, StoredAt: time.Unix(100, 0), ContentHash: "a"}
	assert.True(t, sameDNARecord(&kept, &fleetStorage.DNARecord{Version: 3, StoredAt: time.Unix(100, 0).UTC(), ContentHash: "a"}))
	assert.False(t, sameDNARecord(&kept, &fleetStorage.DNARecord{Version: 4, StoredAt: time.Unix(100, 0), ContentHash: "a"}))
	assert.False(t, sameDNARecord(&kept, &fleetStorage.DNARecord{Version: 3, StoredAt: time.Unix(101, 0), ContentHash: "a"}))
	assert.False(t, sameDNARecord(&kept, &fleetStorage.DNARecord{Version: 3, StoredAt: time.Unix(100, 0), ContentHash: "b"}))
}

// A list of the whole fleet gives back the kept DNA of a steward that it no longer reads
// from the store. A list for one tenant leaves the DNA of the others kept.
func TestListFleetStewards_DropsKeptDNA(t *testing.T) {
	f := newLoadedEntryFixture(t)
	listedByID(t, f.nodeB)
	require.Contains(t, f.nodeB.keptDNA.Keys(), "cluster-member")

	connectTo(t, f.nodeB)
	f.nodeB.ListFleetStewards(context.WithValue(context.Background(), ctxkeys.TenantID, "tenant-other"))
	assert.Contains(t, f.nodeB.keptDNA.Keys(), "cluster-member")
	listedByID(t, f.nodeB)
	assert.Empty(t, f.nodeB.keptDNA.Keys())
}

// A device whose tenant only its DNA record holds stays listed with that tenant, as
// unread, when the DNA of the record cannot be decoded.
func TestListFleetStewards_UnreadableDNAOfADeviceKnownFromItsRecordOnly(t *testing.T) {
	dataDir := t.TempDir()
	storage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = storage.Close() })
	require.NoError(t, storage.Store(context.Background(), "history-only",
		makeTestDNA("history-only", map[string]string{"hostname": "host"}),
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "dna.db")+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	_, err = db.Exec(`DELETE FROM device_tenant WHERE device_id = ?`, "history-only")
	require.NoError(t, err)
	mapping, err := storage.ListDeviceTenants(context.Background())
	require.NoError(t, err)
	require.NotContains(t, mapping, "history-only")
	breakStoredColumn(t, dataDir, "dna_json", "history-only")

	listed := listedByID(t, NewControllerServiceWithStorage(logging.NewNoopLogger(), storage))

	require.Contains(t, listed, "history-only")
	assert.Equal(t, "tenant-a", listed["history-only"].TenantID)
	assert.True(t, listed["history-only"].DNAUnread())
}

// cancellingStewardStore ends a context when the fleet list reads the steward records,
// which it does after it has listed the DNA history.
type cancellingStewardStore struct {
	business.StewardStore
	cancel context.CancelFunc
}

func (s *cancellingStewardStore) ListStewards(ctx context.Context) ([]*business.StewardRecord, error) {
	records, err := s.StewardStore.ListStewards(ctx)
	s.cancel()
	return records, err
}

// A list whose context has ended, before it starts or before the stored DNA is read,
// still holds a steward with an entry on the node, as unread and without the DNA of the
// entry.
func TestListFleetStewards_EndedContext(t *testing.T) {
	for name, endsDuringList := range map[string]bool{"before the list": false, "before the read of stored DNA": true} {
		t.Run(name, func(t *testing.T) {
			storage := newTestFleetStorage(t)
			node := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
			require.NoError(t, node.RegisterStewardWithAttributes("away", "tenant-a", "addr", "active",
				map[string]string{"hostname": "entry-host"}))
			storeHostDNA(t, storage, "away", "stored-host")
			ctx, cancel := context.WithCancel(ctxkeys.WithSystem(context.Background()))
			defer cancel()
			if endsDuringList {
				node.SetStewardStore(&cancellingStewardStore{
					StewardStore: pkgtesting.SetupTestStorage(t).GetStewardStore(), cancel: cancel})
			} else {
				cancel()
			}

			listed := node.ListFleetStewards(ctx)

			require.Error(t, ctx.Err())
			require.Len(t, listed, 1)
			assert.True(t, listed[0].DNAUnread())
			assert.Empty(t, listed[0].DNA.GetFragments())
		})
	}
}
