// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	stewarddna "github.com/cfgis/cfgms/features/steward/dna"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
)

func storedDNATestID(i int) string { return fmt.Sprintf("steward-%05d", i) }

func storeHostDNA(t testing.TB, storage *fleetStorage.Manager, id, hostname string) {
	t.Helper()
	require.NoError(t, storage.Store(context.Background(), id,
		makeTestDNA(id, map[string]string{"hostname": hostname, "os": "linux"}), nil))
}

// breakStoredColumn sets one column of the stored records of a device to text
// that cannot be read.
func breakStoredColumn(t *testing.T, dataDir, column, id string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "dna.db")+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	queries := map[string]string{
		"dna_json":  `UPDATE dna_history SET dna_json = '{' WHERE device_id = ?`,
		"timestamp": `UPDATE dna_history SET timestamp = 'never' WHERE device_id = ?`,
	}
	result, err := db.Exec(queries[column], id)
	require.NoError(t, err)
	changed, err := result.RowsAffected()
	require.NoError(t, err)
	require.Positive(t, changed)
}

func hostnameOf(stored StoredDNA) string {
	return FlattenDNAFragments(stored.DNA.GetFragments())["hostname"]
}

func TestStoredDNAOf_ManyBatches(t *testing.T) {
	storage := newTestFleetStorage(t)
	service := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	before := time.Now()

	total := 2*storedDNABatch + 10
	ids := make([]string, total)
	want := map[string]string{}
	for i := range total {
		ids[i] = storedDNATestID(i)
		if i%100 == 0 || i == storedDNABatch-1 || i == total-1 {
			storeHostDNA(t, storage, ids[i], "host-"+ids[i])
			want[ids[i]] = "host-" + ids[i]
		}
	}
	storeHostDNA(t, storage, "not-asked", "host")

	found, err := service.StoredDNAOf(context.Background(), append(ids, ids[0]))
	require.NoError(t, err)
	got := map[string]string{}
	for id, stored := range found {
		got[id] = hostnameOf(stored)
		assert.False(t, stored.Unreadable, id)
		assert.WithinRange(t, stored.StoredAt, before.Add(-time.Second), time.Now().Add(time.Second), id)
	}
	assert.Equal(t, want, got)

	none, err := service.StoredDNAOf(context.Background(), nil)
	require.NoError(t, err)
	assert.Empty(t, none)
}

// A record that cannot be decoded, and one whose row cannot be read at all, mark
// their own steward and hide no other one. The registry never answers for them.
func TestStoredDNAOf_BadRecords(t *testing.T) {
	for _, column := range []string{"dna_json", "timestamp"} {
		t.Run(column, func(t *testing.T) {
			dataDir := t.TempDir()
			storage := openFleetStorageAt(t, dataDir)
			t.Cleanup(func() { _ = storage.Close() })
			service := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
			for _, id := range []string{"good-1", "bad", "good-2"} {
				storeHostDNA(t, storage, id, "host-"+id)
			}
			require.NoError(t, service.RegisterStewardWithAttributes("bad", "tenant-a", "addr", "active",
				map[string]string{"hostname": "registry"}))
			storeHostDNA(t, storage, "bad", "host-newest")
			breakStoredColumn(t, dataDir, column, "bad")

			found, err := service.StoredDNAOf(context.Background(), []string{"good-1", "bad", "good-2", "absent"})
			require.NoError(t, err)
			require.Len(t, found, 3)
			assert.Equal(t, StoredDNA{Unreadable: true}, found["bad"])
			assert.Equal(t, "host-good-1", hostnameOf(found["good-1"]))
			assert.Equal(t, "host-good-2", hostnameOf(found["good-2"]))
		})
	}
}

// A full snapshot without a time gets the time it arrived, and a reconnect, which stores the
// record again, does not make it look newer. A snapshot with a time keeps it.
func TestSyncDNA_TimeOfTheSnapshot(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()
	service := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, service.RegisterStewardWithAttributes("dev", "tenant-a", "addr", "active",
		map[string]string{"hostname": "host", "os": "linux"}))
	lastUpdated := func(s *ControllerService) time.Time {
		found, err := s.StoredDNAOf(ctx, []string{"dev"})
		require.NoError(t, err)
		require.NotNil(t, found["dev"].DNA.GetLastUpdated())
		return found["dev"].DNA.GetLastUpdated().AsTime()
	}
	sync := func(at *timestamppb.Timestamp) {
		dna := makeTestDNA("dev", map[string]string{"hostname": "host", "os": "linux"})
		dna.LastUpdated = at
		result, err := service.SyncDNA(ctx, dna)
		require.NoError(t, err)
		require.Equal(t, DNAStored, result.Outcome)
	}

	before := time.Now()
	sync(nil)
	arrived := lastUpdated(service)
	assert.WithinRange(t, arrived, before, time.Now())

	first, err := storage.GetLatest(ctx, "dev")
	require.NoError(t, err)
	restarted := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	restarted.EnsureSteward("dev", "", "active")
	again, err := storage.GetLatest(ctx, "dev")
	require.NoError(t, err)
	require.Greater(t, again.Version, first.Version, "the reconnect stored the record again")
	assert.Equal(t, arrived, lastUpdated(restarted))

	collected := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	sync(timestamppb.New(collected))
	assert.Equal(t, collected, lastUpdated(service))
}

// The answer is the record stored last, also when another node stored it, and
// the registry answers only when there is no record.
func TestStoredDNAOf_OtherNodeAndRegistry(t *testing.T) {
	dataDir := t.TempDir()
	nodeA, nodeB := dnaReadNode(t, dataDir), dnaReadNode(t, dataDir)
	require.NoError(t, nodeA.RegisterSteward(dnaReadSteward, "tenant-a", "addr", "active"))
	syncDNARead(t, nodeA, "host-1", "config-1")
	require.NoError(t, nodeB.LoadFromStorage(context.Background()))
	syncDNARead(t, nodeA, "host-2", "config-2")

	nodeB.mu.Lock()
	nodeB.stewards["registry-only"] = &StewardInfo{ID: "registry-only",
		DNA: makeTestDNA("registry-only", map[string]string{"hostname": "in-memory"})}
	nodeB.stewards["no-dna"] = &StewardInfo{ID: "no-dna", DNA: &commonpb.DNA{Id: "no-dna"}}
	nodeB.mu.Unlock()

	found, err := nodeB.StoredDNAOf(context.Background(), []string{dnaReadSteward, "registry-only", "no-dna"})
	require.NoError(t, err)
	require.Len(t, found, 2)
	assert.Equal(t, "host-2", hostnameOf(found[dnaReadSteward]))
	assert.Equal(t, "in-memory", hostnameOf(found["registry-only"]))
	assert.True(t, found["registry-only"].StoredAt.IsZero())

	without := NewControllerService(logging.NewNoopLogger())
	found, err = without.StoredDNAOf(context.Background(), []string{dnaReadSteward})
	require.NoError(t, err)
	assert.Empty(t, found)
}

func TestStoredDNAOf_ContextEnded(t *testing.T) {
	storage := newTestFleetStorage(t)
	service := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	storeHostDNA(t, storage, "steward-1", "host-1")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ids := range [][]string{{"steward-1"}, nil} {
		found, err := service.StoredDNAOf(ctx, ids)
		assert.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, found)
	}
}

func TestStoredTagsOf(t *testing.T) {
	service := NewControllerService(logging.NewNoopLogger())
	ctx := context.Background()
	tagged, err := service.StoredTagsOf(ctx, []string{"steward-1"})
	require.NoError(t, err)
	assert.Empty(t, tagged)

	store := newTagStoreForTest(t)
	require.NoError(t, store.Set(ctx, "steward-1", []string{"env-prod"}))
	service.SetTagStore(store)
	tagged, err = service.StoredTagsOf(ctx, []string{"steward-1", "steward-2"})
	require.NoError(t, err)
	require.Len(t, tagged, 1)
	assert.Equal(t, []string{"env-prod"}, tagged["steward-1"].Tags)
	assert.False(t, tagged["steward-1"].ChangedAt.IsZero())
}

// The DNA of this host, as the steward collects it, with an inventory of 400
// packages, stored for 5000 devices.
func BenchmarkStoredDNAOf5000(b *testing.B) {
	dna, err := stewarddna.NewCollector(logging.NewNoopLogger()).Collect(context.Background())
	require.NoError(b, err)
	packages := sdna.MapState{}
	for i := range 400 {
		packages[fmt.Sprintf("package-name-%03d", i)] = fmt.Sprintf("%d.%d.1-2ubuntu3 amd64 vendor-a", i%9, i%31)
	}
	software, err := sdna.NewFragment("host:software_inventory", "gatherer", packages)
	require.NoError(b, err)
	dna.Fragments = append(dna.Fragments, software)
	cfg := fleetStorage.DefaultConfig()
	cfg.DataDir = b.TempDir()
	cfg.EnableDeduplication = false
	storage, err := fleetStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(b, err)
	b.Cleanup(func() { _ = storage.Close() })
	ids := make([]string, 5000)
	for i := range ids {
		ids[i] = storedDNATestID(i)
		dna.Id = ids[i]
		require.NoError(b, storage.Store(context.Background(), ids[i], dna, nil))
	}
	service := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	encoded, err := json.Marshal(dna)
	require.NoError(b, err)

	b.ResetTimer()
	for b.Loop() {
		found, err := service.StoredDNAOf(context.Background(), ids)
		require.NoError(b, err)
		require.Len(b, found, len(ids))
	}
	b.ReportMetric(float64(len(encoded)), "DNA-JSON-bytes")
	b.ReportMetric(float64(len(dna.GetFragments())), "fragments")
}
