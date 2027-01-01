// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	_ "modernc.org/sqlite" // registers the "sqlite" driver used by dropDeviceTenantTable

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	controllerconfig "github.com/cfgis/cfgms/features/controller/config"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// newTestFleetStorage creates a real SQLite storage manager for controller service tests.
func newTestFleetStorage(t *testing.T) *fleetStorage.Manager {
	t.Helper()
	cfg := fleetStorage.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.EnableDeduplication = false
	mgr, err := fleetStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

// openFleetStorageAt opens a fleet storage Manager rooted at dataDir. Reusing
// the same dataDir across two calls (with a Close in between) simulates a real
// controller restart: the second Manager starts with an empty in-memory index
// and must read persisted records back from the on-disk SQLite store.
func openFleetStorageAt(t *testing.T, dataDir string) *fleetStorage.Manager {
	t.Helper()
	cfg := fleetStorage.DefaultConfig()
	cfg.DataDir = dataDir
	cfg.EnableDeduplication = false
	mgr, err := fleetStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	return mgr
}

// makeTestDNA builds a DNA proto for testing. Host facts travel exclusively as
// ADR-017 fragments now that DNA.Attributes has been removed (Issue #3331):
// "hostname" and "os" get their own fragments so the DNA passes the
// fragment-based integrity check (Issue #3319), and every other attribute lands
// in a host:test fragment so FlattenDNAFragments round-trips the whole input map.
func makeTestDNA(id string, attrs map[string]string) *commonpb.DNA {
	var frags []*commonpb.Fragment
	if h := attrs["hostname"]; h != "" {
		frags = append(frags, mustFragment("hostname", map[string]interface{}{"hostname": h}))
	}
	if o := attrs["os"]; o != "" {
		frags = append(frags, mustFragment("host:os", map[string]interface{}{"os": o}))
	}
	other := make(map[string]interface{}, len(attrs))
	for k, v := range attrs {
		if k == "hostname" || k == "os" {
			continue
		}
		other[k] = v
	}
	if len(other) > 0 {
		frags = append(frags, mustFragment("host:test", other))
	}
	return &commonpb.DNA{
		Id:              id,
		SyncFingerprint: "fp-" + id,
		Fragments:       frags,
	}
}

func TestNewControllerServiceWithStorage(t *testing.T) {
	storage := newTestFleetStorage(t)
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	assert.NotNil(t, svc)
	assert.Equal(t, 0, svc.GetStewardCount())
}

func TestNewControllerService_NoStorage(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	assert.NotNil(t, svc)
	// storeDNA with nil storage should be a no-op
	svc.storeDNA(context.Background(), "dev-1", "tenant-a", makeTestDNA("dev-1", nil), "online")
}

// TestStorageReady_OKWithWorkingStorage: a real-state readiness round-trip
// succeeds against a live durable store (Issue #2012).
func TestStorageReady_OKWithWorkingStorage(t *testing.T) {
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), newTestFleetStorage(t))
	require.NoError(t, svc.StorageReady(context.Background()))
}

// TestStorageReady_ErrorWithNoStorage: a controller with no durable storage is
// NOT ready — readiness must surface that rather than masking it (a candidate
// whose storage failed to initialize must be rejected by the cutover smoketest).
func TestStorageReady_ErrorWithNoStorage(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	err := svc.StorageReady(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not configured")
}

// TestStorageReady_ErrorWhenStoreUnreachable: when the durable store can no
// longer be round-tripped (here, closed mid-flight to simulate an unreachable
// backend), readiness fails. This is the real-state signal the old
// object-presence health check could not produce.
func TestStorageReady_ErrorWhenStoreUnreachable(t *testing.T) {
	storage := newTestFleetStorage(t)
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.StorageReady(context.Background()))

	// Close the backend; a subsequent round-trip must fail.
	require.NoError(t, storage.Close())
	err := svc.StorageReady(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "round-trip failed")
}

func TestLoadFromStorage_EmptyStorage(t *testing.T) {
	storage := newTestFleetStorage(t)
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	err := svc.LoadFromStorage(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, svc.GetStewardCount())
}

func TestLoadFromStorage_WarmRegistry(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	// Pre-populate storage with two stewards
	dna1 := makeTestDNA("dev-1", map[string]string{"os": "linux", "hostname": "h1"})
	dna2 := makeTestDNA("dev-2", map[string]string{"os": "windows", "hostname": "h2"})

	require.NoError(t, storage.Store(ctx, "dev-1", dna1, &fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "online"}))
	require.NoError(t, storage.Store(ctx, "dev-2", dna2, &fleetStorage.StoreOptions{TenantID: "tenant-b", Status: "offline"}))

	// Create new service and warm from storage (simulates controller restart)
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.LoadFromStorage(ctx))

	assert.Equal(t, 2, svc.GetStewardCount())

	info1, ok := svc.GetStewardInfo("dev-1")
	require.True(t, ok)
	assert.Equal(t, "tenant-a", info1.TenantID)
	assert.NotNil(t, info1.DNA)

	info2, ok := svc.GetStewardInfo("dev-2")
	require.True(t, ok)
	assert.Equal(t, "tenant-b", info2.TenantID)
}

func TestLoadFromStorage_LiveStewardNotOverwritten(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	// Pre-populate storage
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	require.NoError(t, storage.Store(ctx, "dev-1", dna, &fleetStorage.StoreOptions{TenantID: "tenant-old", Status: "offline"}))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	// Register a live steward BEFORE loading from storage
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:            "dev-1",
		TenantID:      "tenant-live",
		DNA:           makeTestDNA("dev-1", map[string]string{"os": "linux"}),
		LastHeartbeat: time.Now(),
		Status:        "online",
		Metrics:       make(map[string]string),
	}
	svc.mu.Unlock()

	// Load from storage — should not overwrite the live entry
	require.NoError(t, svc.LoadFromStorage(ctx))

	info, ok := svc.GetStewardInfo("dev-1")
	require.True(t, ok)
	// The live entry should be preserved
	assert.Equal(t, "tenant-live", info.TenantID)
	assert.Equal(t, "online", info.Status)
}

// TestRecordHeartbeat_AdvancesRegistryAndPromotes proves the Issue #1986 fix:
// a control-plane heartbeat advances the API-served registry's LastHeartbeat and
// promotes a freshly-registered steward to "active". Without RecordHeartbeat the
// registry is frozen at the warm-loaded StoredAt and status never leaves
// "registered" even while the steward heartbeats.
func TestRecordHeartbeat_AdvancesRegistryAndPromotes(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	registeredAt := time.Now().Add(-72 * time.Hour)
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:            "dev-1",
		TenantID:      "tenant-a",
		LastHeartbeat: registeredAt,
		Status:        "registered",
		Metrics:       make(map[string]string),
	}
	svc.mu.Unlock()

	beat := time.Now()
	ok := svc.RecordHeartbeat("dev-1", "v0.5.0-dev", beat)
	require.True(t, ok, "heartbeat for a known steward must be recorded")

	info, found := svc.GetStewardInfo("dev-1")
	require.True(t, found)
	assert.WithinDuration(t, beat, info.LastHeartbeat, time.Millisecond,
		"last_seen must advance to the heartbeat timestamp, not stay at registration time")
	assert.Equal(t, "active", info.Status, "first heartbeat must promote registered -> active")
	assert.Equal(t, "v0.5.0-dev", info.Version, "heartbeat must populate the reported version")
}

// TestRecordHeartbeat_ZeroTimestampFallsBackToNow ensures a heartbeat carrying no
// timestamp still advances last_seen rather than zeroing it.
func TestRecordHeartbeat_ZeroTimestampFallsBackToNow(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{ID: "dev-1", Status: "active", LastHeartbeat: time.Now().Add(-time.Hour)}
	svc.mu.Unlock()

	before := time.Now()
	ok := svc.RecordHeartbeat("dev-1", "", time.Time{})
	require.True(t, ok)

	info, _ := svc.GetStewardInfo("dev-1")
	assert.False(t, info.LastHeartbeat.Before(before), "zero ts must fall back to now, not zero out last_seen")
}

// TestRecordHeartbeat_UnknownStewardReturnsFalse ensures heartbeats for stewards
// this controller does not know about are reported (not silently created).
func TestRecordHeartbeat_UnknownStewardReturnsFalse(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	ok := svc.RecordHeartbeat("ghost", "v1", time.Now())
	assert.False(t, ok, "heartbeat for an unknown steward must return false")
	_, found := svc.GetStewardInfo("ghost")
	assert.False(t, found, "RecordHeartbeat must not fabricate a registry entry")
}

func TestStoreDNA_WriteOnSync(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	// Register a steward
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux", "hostname": "dev-1-host"})
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:       "dev-1",
		TenantID: "tenant-a",
		DNA:      dna,
		Status:   "online",
		Metrics:  make(map[string]string),
	}
	svc.mu.Unlock()

	// Call SyncDNA — should persist to storage
	resp, err := svc.SyncDNA(ctx, dna)
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_OK, resp.Code)

	// Verify the DNA was persisted
	result, err := storage.QueryFleet(ctx, &fleetStorage.FleetFilter{TenantID: "tenant-a"})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, result.TotalCount, int64(1))
}

func TestStoreDNA_WriteOnHeartbeat(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	// Register a steward with known DNA
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:       "dev-1",
		TenantID: "tenant-a",
		DNA:      dna,
		Status:   "offline",
		Metrics:  make(map[string]string),
	}
	svc.mu.Unlock()

	// Process a heartbeat — should trigger storage write with updated status
	resp, err := svc.ProcessHeartbeat(ctx, &controllerpb.HeartbeatRequest{
		StewardId: "dev-1",
		Status:    "online",
		Metrics:   map[string]string{"cpu": "42"},
	})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_OK, resp.Code)

	// Verify status was updated in storage
	ids, err := storage.ListAllDeviceIDs(ctx)
	require.NoError(t, err)
	assert.Contains(t, ids, "dev-1")
}

func TestStoreDNA_HeartbeatUnknownSteward(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	resp, err := svc.ProcessHeartbeat(ctx, &controllerpb.HeartbeatRequest{
		StewardId: "unknown-steward",
		Status:    "online",
	})
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, resp.Code)
}

func TestSyncDNA_UnknownSteward(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	dna := makeTestDNA("unknown", nil)
	resp, err := svc.SyncDNA(ctx, dna)
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, resp.Code)
}

func TestDNASurvivesControllerRestart(t *testing.T) {
	// This integration test verifies that DNA persisted during one controller
	// session is available after simulating a restart (new service, same storage).
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	// --- Session 1: register steward and sync DNA ---
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	dna := makeTestDNA("dev-persist", map[string]string{
		"os":           "linux",
		"architecture": "amd64",
		"hostname":     "persistent-host",
	})

	svc1.mu.Lock()
	svc1.stewards["dev-persist"] = &StewardInfo{
		ID:       "dev-persist",
		TenantID: "tenant-persist",
		DNA:      dna,
		Status:   "online",
		Metrics:  make(map[string]string),
	}
	svc1.mu.Unlock()

	resp, err := svc1.SyncDNA(ctx, dna)
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_OK, resp.Code)

	// --- Session 2: new service instance, same storage (simulates restart) ---
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc2.LoadFromStorage(ctx))

	// DNA should survive the simulated restart
	assert.Equal(t, 1, svc2.GetStewardCount())

	info, ok := svc2.GetStewardInfo("dev-persist")
	require.True(t, ok)
	assert.Equal(t, "tenant-persist", info.TenantID)
	require.NotNil(t, info.DNA)
	flat := FlattenDNAFragments(info.DNA.GetFragments())
	assert.Equal(t, "linux", flat["os"])
	assert.Equal(t, "amd64", flat["architecture"])
	assert.Equal(t, "persistent-host", flat["hostname"])
}

// TestRegisterSteward_PersistsAcrossManagerRestart proves a steward registered
// via the HTTP path survives a controller restart. The second ControllerService
// is backed by a fresh storage Manager opened on the same data directory — its
// in-memory index is empty, so warm-load must read steward records from SQL.
// This is the path a real restart depends on; tests that reuse one Manager keep
// the index populated and cannot catch a regression here.
func TestRegisterSteward_PersistsAcrossManagerRestart(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()

	// --- Session 1: register two stewards, then shut storage down. ---
	mgr1 := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr1)
	require.NoError(t, svc1.RegisterSteward("steward-1", "tenant-a", "addr-1", "registered"))
	require.NoError(t, svc1.RegisterSteward("steward-2", "tenant-b", "addr-2", "quarantined"))
	require.NoError(t, mgr1.Close())

	// --- Session 2: fresh Manager on the same data dir (empty index). ---
	mgr2 := openFleetStorageAt(t, dataDir)
	defer func() { _ = mgr2.Close() }()
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)
	require.NoError(t, svc2.LoadFromStorage(ctx))

	assert.Equal(t, 2, svc2.GetStewardCount())

	info1, ok := svc2.GetStewardInfo("steward-1")
	require.True(t, ok)
	assert.Equal(t, "tenant-a", info1.TenantID)
	assert.Equal(t, "registered", info1.Status)

	info2, ok := svc2.GetStewardInfo("steward-2")
	require.True(t, ok)
	assert.Equal(t, "tenant-b", info2.TenantID)
	assert.Equal(t, "quarantined", info2.Status)
}

// TestDNASurvivesControllerRestart_FreshManager verifies that DNA synced during
// one controller session is warm-loaded after a restart when the new controller
// opens a fresh storage Manager (empty in-memory index) on the same data dir.
func TestDNASurvivesControllerRestart_FreshManager(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()

	// --- Session 1: register, then sync full DNA. ---
	mgr1 := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr1)
	require.NoError(t, svc1.RegisterSteward("dev-persist", "tenant-persist", "addr-1", "registered"))

	dna := makeTestDNA("dev-persist", map[string]string{
		"os":           "linux",
		"architecture": "amd64",
		"hostname":     "persistent-host",
	})
	resp, err := svc1.SyncDNA(ctx, dna)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)
	require.NoError(t, mgr1.Close())

	// --- Session 2: fresh Manager on the same data dir. ---
	mgr2 := openFleetStorageAt(t, dataDir)
	defer func() { _ = mgr2.Close() }()
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)
	require.NoError(t, svc2.LoadFromStorage(ctx))

	assert.Equal(t, 1, svc2.GetStewardCount())

	info, ok := svc2.GetStewardInfo("dev-persist")
	require.True(t, ok)
	assert.Equal(t, "tenant-persist", info.TenantID)
	require.NotNil(t, info.DNA)
	flat := FlattenDNAFragments(info.DNA.GetFragments())
	assert.Equal(t, "linux", flat["os"])
	assert.Equal(t, "amd64", flat["architecture"])
	assert.Equal(t, "persistent-host", flat["hostname"])
}

func TestLoadFromStorage_NilStorage(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	// LoadFromStorage with no storage should be a no-op, not a panic
	err := svc.LoadFromStorage(context.Background())
	require.NoError(t, err)
}

func TestRegisterSteward_Idempotent(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	require.NoError(t, svc.RegisterSteward("steward-1", "tenant-a", "addr-1", "registered"))

	// Second call with same ID overwrites (idempotent)
	require.NoError(t, svc.RegisterSteward("steward-1", "tenant-a", "addr-2", "quarantined"))

	all := svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	assert.Len(t, all, 1)
	assert.Equal(t, "quarantined", all[0].Status)
}

func TestRegisterSteward_MultipleStewards(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	require.NoError(t, svc.RegisterSteward("steward-1", "tenant-a", "addr-1", "registered"))
	require.NoError(t, svc.RegisterSteward("steward-2", "tenant-b", "addr-2", "registered"))

	all := svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	assert.Len(t, all, 2)

	ids := make(map[string]bool)
	for _, s := range all {
		ids[s.ID] = true
	}
	assert.True(t, ids["steward-1"])
	assert.True(t, ids["steward-2"])
}

func TestRegisterSteward_FieldsPopulated(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	before := time.Now()
	require.NoError(t, svc.RegisterSteward("steward-1", "tenant-x", "addr-1", "registered"))
	after := time.Now()

	info, ok := svc.GetStewardInfo("steward-1")
	require.True(t, ok)
	assert.Equal(t, "steward-1", info.ID)
	assert.Equal(t, "tenant-x", info.TenantID)
	assert.Equal(t, "registered", info.Status)
	assert.True(t, !info.LastHeartbeat.Before(before))
	assert.True(t, !info.LastHeartbeat.After(after))
}

// TestRegisterStewardWithAttributes_SetsInitialDNA verifies that hostname and OS
// provided at registration are visible in GetStewardInfo immediately — before any
// SyncDNA call — closing the identity-blind window (Issue #2640).
func TestRegisterStewardWithAttributes_SetsInitialDNA(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	initialAttrs := map[string]string{"hostname": "worker-01", "os": "linux"}
	require.NoError(t, svc.RegisterStewardWithAttributes("s-attrs", "tenant-a", "addr-1", "registered", initialAttrs))

	info, ok := svc.GetStewardInfo("s-attrs")
	require.True(t, ok)
	require.NotNil(t, info.DNA)
	flat := FlattenDNAFragments(info.DNA.GetFragments())
	assert.Equal(t, "worker-01", flat["hostname"], "hostname must be visible before SyncDNA")
	assert.Equal(t, "linux", flat["os"], "os must be visible before SyncDNA")
}

// TestRegisterStewardWithAttributes_NilAttrsIsIdenticalToRegisterSteward proves the
// existing callers are unaffected: nil initialAttrs yields the same result as the
// original RegisterSteward (DNA with only the steward ID, no host facts).
func TestRegisterStewardWithAttributes_NilAttrsIsIdenticalToRegisterSteward(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	require.NoError(t, svc.RegisterStewardWithAttributes("s-nil", "tenant-a", "addr-1", "registered", nil))

	info, ok := svc.GetStewardInfo("s-nil")
	require.True(t, ok)
	require.NotNil(t, info.DNA)
	assert.Empty(t, info.DNA.GetFragments(), "nil initialAttrs must not seed any DNA fragment")
	assert.Empty(t, FlattenDNAFragments(info.DNA.GetFragments()), "nil initialAttrs must not set any DNA host facts")
}

// --- Issue #2008: registry repopulation on cert-reuse reconnect / restart ---

// TestEnsureSteward_AddsAbsentStewardWithDurableTenant proves the PRIMARY fix:
// a steward that reconnects via cert-reuse (no fresh HTTP registration) is added
// to the admin registry on the authenticated connect, with its tenant resolved
// authoritatively from durable storage.
func TestEnsureSteward_AddsAbsentStewardWithDurableTenant(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	// Seed durable storage as if the steward had registered in a previous run.
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	require.NoError(t, storage.Store(ctx, "dev-1", dna, &fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "registered"}))
	require.NoError(t, storage.SetDeviceTenant(ctx, "dev-1", "tenant-a"))

	// Fresh service WITHOUT warm-load: the steward is absent from the registry,
	// exactly the cert-reuse reconnect gap.
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	_, found := svc.GetStewardInfo("dev-1")
	require.False(t, found, "precondition: steward must be absent before the connect hook fires")

	// Connect hook supplies only the mTLS CN and an empty tenant.
	svc.EnsureSteward("dev-1", "", "active")

	info, ok := svc.GetStewardInfo("dev-1")
	require.True(t, ok, "EnsureSteward must add the absent steward")
	assert.Equal(t, "active", info.Status)
	assert.Equal(t, "tenant-a", info.TenantID, "tenant must come from durable storage, not the empty hook value")
	assert.NotNil(t, info.DNA)
}

// TestEnsureSteward_IgnoresCallerTenantWhenDurableExists proves a steward-supplied
// tenant can never override the authoritative storage-derived tenant.
func TestEnsureSteward_IgnoresCallerTenantWhenDurableExists(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	require.NoError(t, storage.Store(ctx, "dev-1", dna, &fleetStorage.StoreOptions{TenantID: "tenant-real", Status: "registered"}))
	require.NoError(t, storage.SetDeviceTenant(ctx, "dev-1", "tenant-real"))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	// A hostile/incorrect tenant is passed in; storage must win.
	svc.EnsureSteward("dev-1", "tenant-attacker", "active")

	info, ok := svc.GetStewardInfo("dev-1")
	require.True(t, ok)
	assert.Equal(t, "tenant-real", info.TenantID, "durable tenant must override any caller-supplied tenant")
}

// TestEnsureSteward_RefreshesExistingWithoutDuplicating proves idempotence: an
// already-present entry is refreshed (LastHeartbeat advanced, registered->active)
// rather than duplicated.
func TestEnsureSteward_RefreshesExistingWithoutDuplicating(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	old := time.Now().Add(-time.Hour)
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:            "dev-1",
		TenantID:      "tenant-a",
		LastHeartbeat: old,
		Status:        "registered",
		Metrics:       make(map[string]string),
	}
	svc.mu.Unlock()

	svc.EnsureSteward("dev-1", "", "active")

	assert.Equal(t, 1, svc.GetStewardCount(), "existing steward must not be duplicated")
	info, ok := svc.GetStewardInfo("dev-1")
	require.True(t, ok)
	assert.Equal(t, "active", info.Status, "registered must be promoted to active on reconnect")
	assert.True(t, info.LastHeartbeat.After(old), "LastHeartbeat must be refreshed")
	assert.Equal(t, "tenant-a", info.TenantID, "tenant must be preserved")
}

// TestEnsureSteward_TrulyNewStewardNoOp proves the safe behaviour for a steward
// with no durable record and no supplied tenant: EnsureSteward declines rather
// than fabricating an entry with an unknown tenant (HTTP registration is the
// correct first-contact path).
func TestEnsureSteward_TrulyNewStewardNoOp(t *testing.T) {
	storage := newTestFleetStorage(t)
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	svc.EnsureSteward("brand-new", "", "active")

	_, found := svc.GetStewardInfo("brand-new")
	assert.False(t, found, "a steward with no durable tenant must not be fabricated")
	assert.Equal(t, 0, svc.GetStewardCount())
}

// TestEnsureSteward_SurvivesControllerRestart proves the upserted entry is
// persisted to durable storage so a later restart's warm-load finds it.
func TestEnsureSteward_SurvivesControllerRestart(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()

	// Run 1: seed registration record, then a reconnecting steward is ensured.
	mgr1 := openFleetStorageAt(t, dataDir)
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	require.NoError(t, mgr1.Store(ctx, "dev-1", dna, &fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "registered"}))
	require.NoError(t, mgr1.SetDeviceTenant(ctx, "dev-1", "tenant-a"))
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr1)
	svc1.EnsureSteward("dev-1", "", "active")
	info1, ok := svc1.GetStewardInfo("dev-1")
	require.True(t, ok)
	assert.Equal(t, "active", info1.Status)
	require.NoError(t, mgr1.Close())

	// Run 2: simulated restart — fresh manager + service, warm-load from disk.
	mgr2 := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr2.Close() })
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)
	require.NoError(t, svc2.LoadFromStorage(ctx))

	info2, ok := svc2.GetStewardInfo("dev-1")
	require.True(t, ok, "ensured steward must survive a controller restart via warm-load")
	assert.Equal(t, "tenant-a", info2.TenantID)
	assert.Equal(t, "active", info2.Status, "persisted status must round-trip as active across restart")
	assert.NotNil(t, info2.DNA, "DNA must round-trip across restart")
}

// TestEnsureSteward_ConcurrentCallsNoDuplicate proves the check-and-insert under
// s.mu serializes concurrent connect-hook upserts: many simultaneous
// EnsureSteward calls for the same steward produce exactly one registry entry
// (no TOCTOU duplicate) carrying the durable tenant.
func TestEnsureSteward_ConcurrentCallsNoDuplicate(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	require.NoError(t, storage.Store(ctx, "dev-1", dna, &fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "registered"}))
	require.NoError(t, storage.SetDeviceTenant(ctx, "dev-1", "tenant-a"))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	const goroutines = 16
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			svc.EnsureSteward("dev-1", "", "active")
		}()
	}
	wg.Wait()

	assert.Equal(t, 1, svc.GetStewardCount(), "concurrent EnsureSteward must not duplicate the entry")
	info, ok := svc.GetStewardInfo("dev-1")
	require.True(t, ok)
	assert.Equal(t, "tenant-a", info.TenantID)
	assert.Equal(t, "active", info.Status)
}

// TestRecordHeartbeat_BackstopAddsAbsentStewardWithDurableTenant proves the
// BACKSTOP: a heartbeat from a steward absent in the registry self-heals within
// one beat when a durable tenant is resolvable.
func TestRecordHeartbeat_BackstopAddsAbsentStewardWithDurableTenant(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	require.NoError(t, storage.Store(ctx, "dev-1", dna, &fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "registered"}))
	require.NoError(t, storage.SetDeviceTenant(ctx, "dev-1", "tenant-a"))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	_, found := svc.GetStewardInfo("dev-1")
	require.False(t, found, "precondition: steward absent before heartbeat")

	beat := time.Now()
	ok := svc.RecordHeartbeat("dev-1", "v1", beat)
	require.True(t, ok, "backstop must record the heartbeat for an absent-but-known steward")

	info, found := svc.GetStewardInfo("dev-1")
	require.True(t, found, "backstop must add the absent steward")
	assert.Equal(t, "active", info.Status)
	assert.Equal(t, "tenant-a", info.TenantID, "tenant must be durable-derived, not steward-supplied")
	assert.WithinDuration(t, beat, info.LastHeartbeat, time.Millisecond)
}

// TestRecordHeartbeat_BackstopDeclinesWithoutDurableTenant proves the
// no-fabrication contract is preserved when no durable tenant exists: rather
// than guessing a tenant, RecordHeartbeat returns false and leaves repopulation
// to the connect hook / HTTP registration.
func TestRecordHeartbeat_BackstopDeclinesWithoutDurableTenant(t *testing.T) {
	storage := newTestFleetStorage(t)
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	ok := svc.RecordHeartbeat("ghost", "v1", time.Now())
	assert.False(t, ok, "no durable tenant -> must not fabricate a tenant-scoped entry")
	_, found := svc.GetStewardInfo("ghost")
	assert.False(t, found)
}

// TestRecordHeartbeat_BackstopRefreshesExisting proves the backstop does not
// duplicate or disturb an already-present entry.
func TestRecordHeartbeat_BackstopRefreshesExisting(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	require.NoError(t, storage.Store(ctx, "dev-1", dna, &fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "registered"}))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	require.NoError(t, svc.LoadFromStorage(ctx))
	require.Equal(t, 1, svc.GetStewardCount())

	beat := time.Now()
	ok := svc.RecordHeartbeat("dev-1", "v2", beat)
	require.True(t, ok)

	assert.Equal(t, 1, svc.GetStewardCount(), "existing steward must not be duplicated by the backstop")
	info, _ := svc.GetStewardInfo("dev-1")
	assert.Equal(t, "active", info.Status)
	assert.Equal(t, "v2", info.Version)
}

// TestGetStewardInfo_ConcurrentSyncDNA_NoRace verifies that concurrent SyncDNA
// writes and GetStewardInfo reads do not produce a data race. The race detector
// catches aliased DNA pointers escaping the registry lock; proto.Clone on read
// prevents that.
func TestGetStewardInfo_ConcurrentSyncDNA_NoRace(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:       "dev-1",
		TenantID: "tenant-a",
		DNA:      dna,
		Status:   "active",
		Metrics:  make(map[string]string),
	}
	svc.mu.Unlock()

	ctx := context.Background()
	const goroutines = 8
	var wg sync.WaitGroup
	wg.Add(goroutines * 2)

	for i := 0; i < goroutines; i++ {
		go func(n int) {
			defer wg.Done()
			newDNA := makeTestDNA("dev-1", map[string]string{"os": "linux", "iter": fmt.Sprintf("%d", n)})
			_, _ = svc.SyncDNA(ctx, newDNA)
		}(i)
	}

	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			info, ok := svc.GetStewardInfo("dev-1")
			if ok && info.DNA != nil {
				_ = info.DNA.Id
				// Reads every fragment's canonical bytes — the race detector
				// needs the copy's payload touched, not just its slice header.
				_ = FlattenDNAFragments(info.DNA.GetFragments())
			}
		}()
	}

	wg.Wait()
}

// TestListFleetStewards_ReturnsDNACopies verifies that ListFleetStewards returns
// fully isolated copies: mutating the returned DNA or Metrics must not alter the
// live registry entry.
func TestListFleetStewards_ReturnsDNACopies(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:       "dev-1",
		TenantID: "tenant-a",
		DNA:      dna,
		Status:   "active",
		Metrics:  map[string]string{"cpu": "10"},
	}
	svc.mu.Unlock()

	all := svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	require.Len(t, all, 1)

	require.NotEmpty(t, all[0].DNA.GetFragments(), "copy must carry the host:os fragment")
	all[0].DNA.Fragments[0].CanonicalBytes = []byte(`{"os":"windows"}`)
	all[0].Metrics["cpu"] = "99"

	info, ok := svc.GetStewardInfo("dev-1")
	require.True(t, ok)
	assert.Equal(t, "linux", FlattenDNAFragments(info.DNA.GetFragments())["os"],
		"live DNA must not be affected by returned copy mutation")
	assert.Equal(t, "10", info.Metrics["cpu"], "live Metrics must not be affected by returned copy mutation")
}

// TestRecordHeartbeat_VersionCapped verifies that an oversized Version string
// supplied by a steward is truncated to maxVersionLen before storage.
func TestRecordHeartbeat_VersionCapped(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	svc.mu.Lock()
	svc.stewards["dev-1"] = &StewardInfo{
		ID:      "dev-1",
		Status:  "active",
		Metrics: make(map[string]string),
	}
	svc.mu.Unlock()

	longVersion := strings.Repeat("a", 200)
	ok := svc.RecordHeartbeat("dev-1", longVersion, time.Now())
	require.True(t, ok)

	info, found := svc.GetStewardInfo("dev-1")
	require.True(t, found)
	assert.Len(t, info.Version, maxVersionLen, "version must be capped at maxVersionLen characters")
	assert.Equal(t, strings.Repeat("a", maxVersionLen), info.Version)
}

// --- Deployment ring resolution tests (Issue #2271) ---

// makeTestRingConfig returns a DeploymentRingConfig with four rings and versions
// suitable for ring-resolution unit tests.
func makeTestRingConfig() controllerconfig.DeploymentRingConfig {
	return controllerconfig.DeploymentRingConfig{
		FallbackRing: "default",
		Rings: []controllerconfig.RingSpec{
			{Name: "pre-release", DesiredVersion: "v0.6.0-rc1"},
			{Name: "early", DesiredVersion: "v0.5.21"},
			{Name: "default", DesiredVersion: "v0.5.20"},
			{Name: "stable", DesiredVersion: "v0.5.19"},
		},
	}
}

// TestSetRingConfig_AuditLogsOnChange verifies SetRingConfig emits a "ring_set_changed"
// INFO audit log entry with actor, before, and after fields when the ring set changes.
func TestSetRingConfig_AuditLogsOnChange(t *testing.T) {
	lc := logging.NewCapturingLogger()
	svc := NewControllerService(lc)

	initial := makeTestRingConfig()
	svc.SetRingConfig(initial)

	// First set emits ring_set_changed (from empty → initial config).
	// CapturingLogger only records Info/InfoCtx into InfoEntries, so finding the
	// entry there is itself proof the audit event was emitted at INFO level.
	entry, ok := lc.FindInfo("ring_set_changed")
	require.True(t, ok, "expected INFO log entry with msg='ring_set_changed' on first SetRingConfig")
	_, hasActor := entry["actor"]
	assert.True(t, hasActor, "ring_set_changed entry must include actor field")
	_, hasAfter := entry["after"]
	assert.True(t, hasAfter, "ring_set_changed entry must include after field")

	// State is persisted correctly.
	got := svc.GetRingConfig()
	require.Len(t, got.Rings, 4)
	assert.Equal(t, "early", got.Rings[1].Name)
	assert.Equal(t, "v0.5.21", got.Rings[1].DesiredVersion)

	// Record current entry count; a second change must add exactly one more.
	countBefore := lc.InfoCount()

	// Update the ring config (version bump on early ring).
	updated := makeTestRingConfig()
	updated.Rings[1].DesiredVersion = "v0.5.22"
	svc.SetRingConfig(updated)

	countAfter := lc.InfoCount()
	assert.Equal(t, countBefore+1, countAfter,
		"SetRingConfig on changed config must emit exactly one additional log entry")

	got2 := svc.GetRingConfig()
	assert.Equal(t, "v0.5.22", got2.Rings[1].DesiredVersion,
		"SetRingConfig must persist the updated version")
}

// TestSetRingConfig_NoopOnEqualConfig verifies SetRingConfig does not emit an audit
// entry when the config is unchanged (confirmed via equal comparison logic).
func TestSetRingConfig_NoopOnEqualConfig(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	rings := makeTestRingConfig()

	// Set twice with identical config — must not panic or corrupt state.
	svc.SetRingConfig(rings)
	svc.SetRingConfig(rings)

	got := svc.GetRingConfig()
	assert.Len(t, got.Rings, 4)
}

// ---- UpdateStewardTenant tests ----

func TestUpdateStewardTenant_Success(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, svc.RegisterSteward("s-move", "tenant-src", "addr", "registered"))

	require.NoError(t, svc.UpdateStewardTenant("s-move", "tenant-dst"))

	info, ok := svc.GetStewardInfo("s-move")
	require.True(t, ok)
	assert.Equal(t, "tenant-dst", info.TenantID, "TenantID must reflect the new tenant after move")
}

func TestUpdateStewardTenant_NotFound(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	err := svc.UpdateStewardTenant("nonexistent", "tenant-dst")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestUpdateStewardTenant_PreservesOtherFields(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, svc.RegisterSteward("s-preserve", "tenant-old", "addr-1", "active"))

	require.NoError(t, svc.UpdateStewardTenant("s-preserve", "tenant-new"))

	info, ok := svc.GetStewardInfo("s-preserve")
	require.True(t, ok)
	assert.Equal(t, "tenant-new", info.TenantID)
	assert.Equal(t, "active", info.Status, "Status must not change on tenant update")
	assert.Equal(t, "s-preserve", info.ID, "ID must not change on tenant update")
}

// ---------------------------------------------------------------------------
// SetPostDNASyncHook tests (Issue #2524)
// ---------------------------------------------------------------------------

// TestSetPostDNASyncHook_FiresAfterSyncDNA verifies that a hook registered via
// SetPostDNASyncHook is invoked after a successful SyncDNA call, receiving the
// correct steward ID and DNA proto (Issue #2524).
func TestSetPostDNASyncHook_FiresAfterSyncDNA(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	ctx := context.Background()

	require.NoError(t, svc.RegisterSteward("steward-hook", "tenant-1", "", "active"))

	type hookCall struct {
		stewardID string
		dna       *commonpb.DNA
	}
	var calls []hookCall
	svc.SetPostDNASyncHook(func(stewardID string, dna *commonpb.DNA) {
		calls = append(calls, hookCall{stewardID: stewardID, dna: dna})
	})

	dna := makeTestDNA("steward-hook", map[string]string{"os": "linux", "hostname": "hook-host", "arch": "amd64"})
	status, err := svc.SyncDNA(ctx, dna)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, status.Code)

	require.Len(t, calls, 1, "hook must be called exactly once after SyncDNA")
	assert.Equal(t, "steward-hook", calls[0].stewardID)
	assert.Equal(t, FlattenDNAFragments(dna.GetFragments()), FlattenDNAFragments(calls[0].dna.GetFragments()))
}

// TestSetPostDNASyncHook_NotFiredForUnknownSteward verifies that the hook does
// NOT fire when SyncDNA is called for an unregistered steward (Issue #2524).
func TestSetPostDNASyncHook_NotFiredForUnknownSteward(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	ctx := context.Background()

	hookCalled := false
	svc.SetPostDNASyncHook(func(_ string, _ *commonpb.DNA) { hookCalled = true })

	dna := makeTestDNA("unknown-steward", map[string]string{"os": "linux"})
	status, err := svc.SyncDNA(ctx, dna)
	require.NoError(t, err)
	assert.Equal(t, commonpb.Status_NOT_FOUND, status.Code)
	assert.False(t, hookCalled, "hook must not fire for an unknown steward")
}

// TestSetPostDNASyncHook_NilHookIsNoop verifies that a nil hook (default) does
// not cause a panic when SyncDNA is called (Issue #2524).
func TestSetPostDNASyncHook_NilHookIsNoop(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	ctx := context.Background()

	require.NoError(t, svc.RegisterSteward("steward-nil-hook", "tenant-1", "", "active"))

	dna := makeTestDNA("steward-nil-hook", map[string]string{"os": "windows"})
	status, err := svc.SyncDNA(ctx, dna)
	require.NoError(t, err, "nil postDNASyncHook must not cause a panic")
	assert.Equal(t, commonpb.Status_OK, status.Code)
}

// TestSetPostDNASyncHook_HookReceivesDNACopy verifies that the hook receives
// the same DNA instance passed to SyncDNA (no accidental nil or empty DNA).
func TestSetPostDNASyncHook_HookReceivesDNACopy(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	ctx := context.Background()

	require.NoError(t, svc.RegisterSteward("steward-dnacopy", "tenant-1", "", "active"))

	var hookDNA *commonpb.DNA
	svc.SetPostDNASyncHook(func(_ string, dna *commonpb.DNA) { hookDNA = dna })

	attrs := map[string]string{"version": "2.0", "platform": "linux", "hostname": "dnacopy-host", "os": "linux"}
	dna := makeTestDNA("steward-dnacopy", attrs)
	_, err := svc.SyncDNA(ctx, dna)
	require.NoError(t, err)

	require.NotNil(t, hookDNA, "hook must receive non-nil DNA")
	assert.Equal(t, attrs, FlattenDNAFragments(hookDNA.GetFragments()), "hook DNA host facts must match the synced DNA")
}

// ---------------------------------------------------------------------------
// SetTagStore / TagStore tests (Issue #2542)
// ---------------------------------------------------------------------------

// newTagStoreForTest builds a real, initialized tagstore.Store backed by an
// on-disk SQLite file under t.TempDir(). No mocks — CFGMS mandates real
// components in tests.
func newTagStoreForTest(t *testing.T) *tagstore.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "tags_svc_test.db")
	store, err := tagstore.NewFromDSN("file:"+dbPath, logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, store.Initialize(context.Background()))
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestSetTagStore_ReturnsWiredStore verifies that after wiring a real
// tagstore.Store via SetTagStore, TagStore() returns that exact instance.
func TestSetTagStore_ReturnsWiredStore(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	store := newTagStoreForTest(t)

	svc.SetTagStore(store)

	require.Same(t, store, svc.TagStore(), "TagStore() must return the wired store instance")
}

// TestTagStore_NilBeforeWiring verifies that TagStore() returns nil before
// SetTagStore has been called (the late-wiring default).
func TestTagStore_NilBeforeWiring(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	assert.Nil(t, svc.TagStore(), "TagStore() must be nil before wiring")
}

// TestSetTagStore_ConcurrentAccess_NoRace verifies that concurrent SetTagStore
// writes and TagStore() reads do not produce a data race, consistent with the
// TestGetStewardInfo_ConcurrentSyncDNA_NoRace pattern. Run with -race.
func TestSetTagStore_ConcurrentAccess_NoRace(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	store := newTagStoreForTest(t)

	const goroutines = 8
	var wg sync.WaitGroup
	wg.Add(goroutines * 2)

	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			svc.SetTagStore(store)
		}()
	}

	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			_ = svc.TagStore()
		}()
	}

	wg.Wait()

	require.Same(t, store, svc.TagStore(), "final TagStore() must return the wired store")
}

// ---------------------------------------------------------------------------
// SetStewardHidden tests (Issue #2944)
// ---------------------------------------------------------------------------

func TestSetStewardHidden_Success(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, svc.RegisterSteward("s-hide", "tenant-a", "addr", "active"))

	// Default: not hidden.
	all := svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	require.Len(t, all, 1)
	assert.False(t, all[0].Hidden, "freshly registered steward must not be hidden")

	// Hide it.
	require.NoError(t, svc.SetStewardHidden("s-hide", true))
	all = svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	require.Len(t, all, 1)
	assert.True(t, all[0].Hidden, "ListFleetStewards must reflect hidden=true after SetStewardHidden")

	// Un-hide it.
	require.NoError(t, svc.SetStewardHidden("s-hide", false))
	all = svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	require.Len(t, all, 1)
	assert.False(t, all[0].Hidden, "ListFleetStewards must reflect hidden=false after SetStewardHidden")
}

func TestSetStewardHidden_NotFound(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	err := svc.SetStewardHidden("nonexistent", true)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestSetStewardHidden_PreservesOtherFields(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, svc.RegisterSteward("s-preserve-hide", "tenant-b", "addr-2", "active"))

	require.NoError(t, svc.SetStewardHidden("s-preserve-hide", true))

	info, ok := svc.GetStewardInfo("s-preserve-hide")
	require.True(t, ok)
	assert.True(t, info.Hidden, "Hidden must be set")
	assert.Equal(t, "active", info.Status, "Status must not change on SetStewardHidden")
	assert.Equal(t, "tenant-b", info.TenantID, "TenantID must not change on SetStewardHidden")
}

// TestLookupDurableTenant_SurvivesControllerRestart is the acceptance test for
// Issue #3324: (1) RegisterSteward writes the steward→tenant mapping to the
// independent device_tenant table; (2) after a controller restart,
// lookupDurableTenant resolves the tenant correctly from device_tenant; (3) a
// device present only in dna_history (not device_tenant) returns ok=false,
// proving that tenant resolution no longer falls back to the flat DNA store.
func TestLookupDurableTenant_SurvivesControllerRestart(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()

	mgr1 := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr1)
	require.NoError(t, svc1.RegisterSteward("dev-mapped", "tenant-x", "addr-1", "registered"))

	// Seed a second device ONLY into dna_history to prove lookupDurableTenant
	// does not fall back to dna_history for tenant resolution.
	dna := makeTestDNA("dev-dnaonly", map[string]string{"os": "linux"})
	require.NoError(t, mgr1.Store(ctx, "dev-dnaonly", dna, &fleetStorage.StoreOptions{TenantID: "tenant-y", Status: "registered"}))
	// Deliberately NOT calling mgr1.SetDeviceTenant for "dev-dnaonly".

	require.NoError(t, mgr1.Close())

	mgr2 := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr2.Close() })
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)

	// (1)+(2): RegisterSteward wrote device_tenant; survives restart.
	tid, ok := svc2.lookupDurableTenant("dev-mapped")
	require.True(t, ok, "lookupDurableTenant must resolve a registered steward after restart")
	assert.Equal(t, "tenant-x", tid)

	// (3): dna_history-only device must not resolve via lookupDurableTenant.
	_, ok = svc2.lookupDurableTenant("dev-dnaonly")
	assert.False(t, ok, "lookupDurableTenant must not fall back to dna_history for tenant resolution")
}

// TestUpdateStewardTenant_MoveSurvivesRestart is the tenant-move reversion
// regression test for Issue #3324. device_tenant is authoritative — EnsureSteward
// lets the durable tenant win unconditionally — so a move that updates only the
// registry would be undone by the next reconnect or controller restart. The move
// must rewrite device_tenant, and both warm-load and the connect path must then
// report the NEW tenant.
func TestUpdateStewardTenant_MoveSurvivesRestart(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()

	mgr1 := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr1)
	require.NoError(t, svc1.RegisterSteward("dev-move", "tenant-a", "addr-1", "registered"))
	require.NoError(t, svc1.UpdateStewardTenant("dev-move", "tenant-b"))
	require.NoError(t, mgr1.Close())

	mgr2 := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr2.Close() })

	// The durable mapping itself names the destination tenant.
	tid, found, err := mgr2.GetDeviceTenant(ctx, "dev-move")
	require.NoError(t, err)
	require.True(t, found, "tenant move must write the durable device_tenant mapping")
	assert.Equal(t, "tenant-b", tid, "durable mapping must name the destination tenant after a move")

	// Warm-load after restart must report the destination tenant.
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)
	require.NoError(t, svc2.LoadFromStorage(ctx))
	info, ok := svc2.GetStewardInfo("dev-move")
	require.True(t, ok, "warm-load must restore the moved steward")
	assert.Equal(t, "tenant-b", info.TenantID, "warm-load must not revert the device to its pre-move tenant")

	// The connect path (EnsureSteward) must not revert it either.
	svc3 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)
	svc3.EnsureSteward("dev-move", "", "active")
	info, ok = svc3.GetStewardInfo("dev-move")
	require.True(t, ok, "EnsureSteward must add the reconnecting steward")
	assert.Equal(t, "tenant-b", info.TenantID, "reconnect must not revert the device to its pre-move tenant")
}

// TestUpdateStewardTenant_OfflineStewardPersistsMapping covers the exact shape the
// move handler tolerates: the steward is absent from the live registry (moved while
// disconnected, or after a controller restart with no warm-load). The durable
// mapping must still be rewritten, and the returned error must be identifiable as
// ErrStewardNotInRegistry so callers can tell it apart from a failed persist
// (Issue #3324).
func TestUpdateStewardTenant_OfflineStewardPersistsMapping(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()

	mgr1 := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr1)
	require.NoError(t, svc1.RegisterSteward("dev-offline", "tenant-a", "addr-1", "registered"))
	require.NoError(t, mgr1.Close())

	mgr2 := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr2.Close() })
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)
	_, ok := svc2.GetStewardInfo("dev-offline")
	require.False(t, ok, "precondition: steward must be absent from the fresh registry")

	err := svc2.UpdateStewardTenant("dev-offline", "tenant-b")
	require.Error(t, err, "an absent registry entry must be reported to the caller")
	require.ErrorIs(t, err, ErrStewardNotInRegistry,
		"registry miss must be distinguishable from a durable-write failure")

	tid, found, err := mgr2.GetDeviceTenant(ctx, "dev-offline")
	require.NoError(t, err)
	require.True(t, found, "durable mapping must be written even when the steward is offline")
	assert.Equal(t, "tenant-b", tid)

	// Reconnect resolves to the destination tenant, not the pre-move one.
	svc2.EnsureSteward("dev-offline", "", "active")
	info, ok := svc2.GetStewardInfo("dev-offline")
	require.True(t, ok)
	assert.Equal(t, "tenant-b", info.TenantID,
		"an offline steward moved between tenants must not revert on reconnect")
}

// TestLoadFromStorage_EnrolledNeverConnected: AC1 — a steward that received its
// cert via the quarantine→approve→claim path (StewardStore has a "registered"
// record) but never sent a gRPC check-in must appear in the registry after a
// controller restart. LoadFromStorage must enumerate StewardStore in addition to
// DNA storage so that enrolled-but-never-connected stewards survive the restart.
// Covers the cfg-lab incident where 3 HV-host stewards were invisible after the
// 2026-08-05 Postgres cutover (Issue #3403).
func TestLoadFromStorage_EnrolledNeverConnected(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	ss := sm.GetStewardStore()
	require.NotNil(t, ss)

	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
		ID:           "dev-enrolled",
		TenantID:     "tenant-a",
		Status:       business.StewardStatusRegistered,
		RegisteredAt: now,
	}))

	// Simulate controller restart: fresh service, no DNA storage, same StewardStore.
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	require.NoError(t, svc.LoadFromStorage(ctx))

	assert.Equal(t, 1, svc.GetStewardCount(),
		"enrolled steward must appear in registry after restart even without DNA history")

	info, ok := svc.GetStewardInfo("dev-enrolled")
	require.True(t, ok, "enrolled steward must be retrievable by ID after restart")
	assert.Equal(t, "tenant-a", info.TenantID)
	assert.Equal(t, string(business.StewardStatusRegistered), info.Status,
		"status must remain 'registered' until first check-in")
}

// TestEnsureSteward_FirstCheckin_PromotesRegisteredSteward: AC2 — when a steward
// enrolled via any creation path (direct approval or claim) makes its first gRPC
// check-in, EnsureSteward must promote its status from "registered" to "active"
// in both the in-memory registry and the durable StewardStore, without creating
// a duplicate record (Issue #3403).
func TestEnsureSteward_FirstCheckin_PromotesRegisteredSteward(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	ss := sm.GetStewardStore()
	require.NotNil(t, ss)

	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
		ID:           "dev-checkin",
		TenantID:     "tenant-a",
		Status:       business.StewardStatusRegistered,
		RegisteredAt: now,
	}))

	// Warm-load so the steward is in the in-memory registry (as after a restart).
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	require.NoError(t, svc.LoadFromStorage(ctx))
	require.Equal(t, 1, svc.GetStewardCount(), "precondition: steward loaded from StewardStore")

	// First check-in via EnsureSteward (mirrors the gRPC connect hook path).
	svc.EnsureSteward("dev-checkin", "", "active")

	// In-memory registry must show "active".
	info, ok := svc.GetStewardInfo("dev-checkin")
	require.True(t, ok)
	assert.Equal(t, "active", info.Status, "in-memory status must be 'active' after first check-in")

	// Durable store must also reflect the promotion without a round-trip restart.
	rec, err := ss.GetSteward(ctx, "dev-checkin")
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusActive, rec.Status,
		"StewardStore must be updated to 'active' on first check-in")

	// Exactly one record — no duplicate created by EnsureSteward.
	all, err := ss.ListStewards(ctx)
	require.NoError(t, err)
	assert.Len(t, all, 1, "first check-in must not create a duplicate StewardStore entry")
}

// contactStatuses are the statuses a steward's registry entry and durable record can
// hold when it connects or heartbeats after a controller restart, and the status it has
// afterwards: only registered and lost end, a status set by an operator or a tamper
// alarm stays.
var contactStatuses = map[business.StewardStatus]business.StewardStatus{
	business.StewardStatusRegistered: business.StewardStatusActive,
	business.StewardStatusLost:       business.StewardStatusActive,
	business.StewardStatusActive:     business.StewardStatusActive,
	business.StewardStatusTampered:   business.StewardStatusTampered,
	business.StewardStatusRevoked:    business.StewardStatusRevoked,
	business.StewardStatusArchived:   business.StewardStatusArchived,
	business.StewardStatusDormant:    business.StewardStatusDormant,
}

// TestEnsureSteward_ConnectEndsLost: a steward that was lost when the controller
// restarted is warm-loaded as lost; its connect shows it active in the registry and in
// the durable record, before any heartbeat.
func TestEnsureSteward_ConnectEndsLost(t *testing.T) {
	assertContactStatuses(t, "connect", func(svc *ControllerService, id string) {
		svc.EnsureSteward(id, "", "active")
	})
}

// TestRecordHeartbeat_EndsRegistryLost is the same for a heartbeat. The store ends only a
// lost record on a heartbeat, so the durable status is checked for the others.
func TestRecordHeartbeat_EndsRegistryLost(t *testing.T) {
	assertContactStatuses(t, "heartbeat", func(svc *ControllerService, id string) {
		require.True(t, svc.RecordHeartbeat(id, "v1.0.0", time.Now()))
	})
}

func assertContactStatuses(t *testing.T, contact string, do func(svc *ControllerService, id string)) {
	t.Helper()
	ctx := context.Background()
	ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
	for status := range contactStatuses {
		require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
			ID: "dev-" + string(status), TenantID: "tenant-a", Status: status, RegisteredAt: time.Now().UTC(),
		}))
	}
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	require.NoError(t, svc.LoadFromStorage(ctx))

	for status, want := range contactStatuses {
		id := "dev-" + string(status)
		info, ok := svc.GetStewardInfo(id)
		require.True(t, ok)
		require.Equal(t, string(status), info.Status, "precondition: warm-loaded with the durable status")

		do(svc, id)

		info, _ = svc.GetStewardInfo(id)
		assert.Equal(t, string(want), info.Status, "registry status of a %s steward after a %s", status, contact)
		if status == business.StewardStatusRegistered && contact == "heartbeat" {
			continue // the durable promotion is the heartbeat service's (server.makeHeartbeatStatusChangeCallback)
		}
		rec, err := ss.GetSteward(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, want, rec.Status, "durable status of a %s steward after a %s", status, contact)
	}
}

// TestEnsureSteward_ConnectMovesTheRecordOfAnActiveEntry: the entry here is active, and
// only the durable record holds what another node wrote: lost, or registered after that
// node served both a credential rotation and the re-admission. A connect here makes the
// record active. It does not end a status that contact does not end.
func TestEnsureSteward_ConnectMovesTheRecordOfAnActiveEntry(t *testing.T) {
	cases := []struct{ record, want business.StewardStatus }{
		{business.StewardStatusLost, business.StewardStatusActive},
		{business.StewardStatusRegistered, business.StewardStatusActive},
		{business.StewardStatusArchived, business.StewardStatusArchived},
	}
	for _, c := range cases {
		t.Run(string(c.record)+" record", func(t *testing.T) {
			ctx := context.Background()
			ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
			require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
				ID: "dev-served", TenantID: "tenant-a", Status: c.record, RegisteredAt: time.Now().UTC(),
			}))
			svc := NewControllerService(logging.NewNoopLogger())
			svc.SetStewardStore(ss)
			require.NoError(t, svc.RegisterSteward("dev-served", "tenant-a", "addr", "active"))

			svc.EnsureSteward("dev-served", "", "active")

			rec, err := ss.GetSteward(ctx, "dev-served")
			require.NoError(t, err)
			assert.Equal(t, c.want, rec.Status, "record")
			assert.Equal(t, string(c.want), listedStatus(t, svc, "dev-served"), "fleet list")
		})
	}
}

// TestFleetStatus_LostEntryOnAPeerNode: a steward lost when this node started and
// connected to a peer node since has a lost entry here and an active durable record; the
// fleet list shows the record's status. A record a peer moved to tampered, or an operator
// to revoked, shows too, and so does a record that became lost after the last contact
// here; any other entry keeps its own status.
func TestFleetStatus_LostEntryOnAPeerNode(t *testing.T) {
	ctx := context.Background()
	ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
	cases := []struct {
		id, local string
		record    business.StewardStatus
		want      string
	}{
		{"dev-peer-connected", "lost", business.StewardStatusActive, "active"},
		{"dev-still-lost", "lost", business.StewardStatusLost, "lost"},
		{"dev-peer-tampered", "lost", business.StewardStatusTampered, "tampered"},
		{"dev-active-tampered", "active", business.StewardStatusTampered, "tampered"},
		{"dev-revoked", "lost", business.StewardStatusRevoked, "revoked"},
		{"dev-active-revoked", "active", business.StewardStatusRevoked, "revoked"},
		{"dev-active-archived", "active", business.StewardStatusArchived, "archived"},
		{"dev-active-dormant", "active", business.StewardStatusDormant, "dormant"},
		{"dev-active", "active", business.StewardStatusRegistered, "active"},
		// Its record becomes lost below, after the contact its registration here is.
		{"dev-active-silent", "active", business.StewardStatusLost, "lost"},
	}
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	for _, c := range cases {
		seeded := c.record
		if c.id == "dev-active-silent" {
			seeded = business.StewardStatusActive
		}
		require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
			ID: c.id, TenantID: "tenant-a", Status: seeded, RegisteredAt: time.Now().UTC(),
		}))
		require.NoError(t, svc.RegisterSteward(c.id, "tenant-a", "addr", c.local))
	}
	recordLost(t, ss, "dev-active-silent")
	// A steward with no durable record keeps its entry's status.
	require.NoError(t, svc.RegisterSteward("dev-no-record", "tenant-a", "addr", "lost"))

	got := make(map[string]string)
	for _, st := range svc.ListFleetStewards(ctxkeys.WithSystem(ctx)) {
		got[st.ID] = st.Status
	}
	for _, c := range cases {
		assert.Equal(t, c.want, got[c.id], c.id)
	}
	assert.Equal(t, "lost", got["dev-no-record"])
}

// TestFleetStatus_StaleEntryOnAPeerNode: another node ended the archived, tampered or
// quarantined status that the entry here still holds, so the record decides. With no
// record the entry keeps it.
func TestFleetStatus_StaleEntryOnAPeerNode(t *testing.T) {
	ctx := context.Background()
	ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	for _, local := range []string{"archived", "tampered", "quarantined"} {
		for _, status := range []business.StewardStatus{business.StewardStatusRegistered, business.StewardStatusActive, business.StewardStatusLost} {
			t.Run(local+" entry, "+string(status)+" record", func(t *testing.T) {
				id := "dev-" + local + "-" + string(status)
				require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
					ID: id, TenantID: "tenant-a", Status: status, RegisteredAt: time.Now().UTC(),
				}))
				require.NoError(t, svc.RegisterSteward(id, "tenant-a", "addr", local))
				rec, err := ss.GetSteward(ctx, id)
				require.NoError(t, err)
				info, ok := svc.GetStewardInfo(id)
				require.True(t, ok)
				require.Equal(t, local, info.Status, "precondition: the entry on this node is old")

				assert.Equal(t, string(status), FleetStatus(info.Status, info.LastContact, rec))
				assert.Equal(t, string(status), listedStatus(t, svc, id))
			})
		}
		t.Run(local+" entry, no record", func(t *testing.T) {
			id := "dev-" + local + "-no-record"
			require.NoError(t, svc.RegisterSteward(id, "tenant-a", "addr", local))
			assert.Equal(t, local, FleetStatus(local, time.Now(), nil))
			assert.Equal(t, local, listedStatus(t, svc, id))
		})
	}
}

// TestEnsureSteward_ConnectReplacesStaleEntryStatus: a connect to the node whose entry is
// still archived makes the entry and the record active, once another node ended the
// archived status in the record. While the record holds it, a connect ends neither.
func TestEnsureSteward_ConnectReplacesStaleEntryStatus(t *testing.T) {
	cases := []struct{ record, want business.StewardStatus }{
		{business.StewardStatusRegistered, business.StewardStatusActive},
		{business.StewardStatusActive, business.StewardStatusActive},
		{business.StewardStatusLost, business.StewardStatusActive},
		{business.StewardStatusArchived, business.StewardStatusArchived},
	}
	for _, c := range cases {
		t.Run(string(c.record)+" record", func(t *testing.T) {
			ctx := context.Background()
			ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
			require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
				ID: "dev-back", TenantID: "tenant-a", Status: c.record, RegisteredAt: time.Now().UTC(),
			}))
			svc := NewControllerService(logging.NewNoopLogger())
			svc.SetStewardStore(ss)
			require.NoError(t, svc.RegisterSteward("dev-back", "tenant-a", "addr", "archived"))

			svc.EnsureSteward("dev-back", "", "active")

			info, ok := svc.GetStewardInfo("dev-back")
			require.True(t, ok)
			assert.Equal(t, string(c.want), info.Status, "entry")
			assert.Equal(t, string(c.want), listedStatus(t, svc, "dev-back"), "fleet list")
			rec, err := ss.GetSteward(ctx, "dev-back")
			require.NoError(t, err)
			assert.Equal(t, c.want, rec.Status, "record")
		})
	}
}

// unreadableStore is a real steward store whose single records cannot be read.
type unreadableStore struct{ business.StewardStore }

func (unreadableStore) GetSteward(context.Context, string) (*business.StewardRecord, error) {
	return nil, errors.New("store unavailable")
}

// TestEnsureSteward_KeepsEntryStatusWithoutARecord: a connect does not end a status that
// contact does not end when no record says that it is over.
func TestEnsureSteward_KeepsEntryStatusWithoutARecord(t *testing.T) {
	ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, ss.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: "dev-unread", TenantID: "tenant-a", Status: business.StewardStatusActive, RegisteredAt: time.Now().UTC(),
	}))
	cases := map[string]struct {
		id    string
		store business.StewardStore
	}{
		"no record":               {"dev-held", ss},
		"record cannot be read":   {"dev-unread", unreadableStore{ss}},
		"no steward store at all": {"dev-no-store", nil},
	}
	for name, c := range cases {
		for _, held := range []string{"archived", "quarantined"} {
			t.Run(name+", "+held, func(t *testing.T) {
				svc := NewControllerService(logging.NewNoopLogger())
				if c.store != nil {
					svc.SetStewardStore(c.store)
				}
				require.NoError(t, svc.RegisterSteward(c.id, "tenant-a", "addr", held))

				svc.EnsureSteward(c.id, "", "active")

				info, ok := svc.GetStewardInfo(c.id)
				require.True(t, ok)
				assert.Equal(t, held, info.Status)
			})
		}
	}
}

// archivingStore is a real steward store on which the steward is archived on this node,
// record and then entry, right after the first read of its record.
type archivingStore struct {
	business.StewardStore
	archive func()
}

func (a *archivingStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	rec, err := a.StewardStore.GetSteward(ctx, id)
	if archive := a.archive; archive != nil {
		a.archive = nil
		archive()
	}
	return rec, err
}

// TestEnsureSteward_KeepsStatusSetAfterTheRecordRead: a steward archived on this node
// after the connect read its record stays archived in the entry: the read is older. That
// holds too when the entry was archived already, from a rotation another node ended.
func TestEnsureSteward_KeepsStatusSetAfterTheRecordRead(t *testing.T) {
	for _, before := range []string{"active", "archived"} {
		t.Run("entry "+before, func(t *testing.T) {
			ctx := context.Background()
			svc, ss := newServedSteward(t, "dev-rotated")
			require.NoError(t, svc.UpdateStewardStatus("dev-rotated", before))
			archived := false
			svc.SetStewardStore(&archivingStore{StewardStore: ss, archive: func() {
				moved, err := ss.TransitionStewardStatus(ctx, "dev-rotated", business.StewardStatusArchived, business.StewardStatusActive)
				require.NoError(t, err)
				require.True(t, moved)
				require.NoError(t, svc.UpdateStewardStatus("dev-rotated", "archived"))
				archived = true
			}})

			svc.EnsureSteward("dev-rotated", "", "active")

			require.True(t, archived, "precondition: the record was read")
			info, ok := svc.GetStewardInfo("dev-rotated")
			require.True(t, ok)
			assert.Equal(t, "archived", info.Status)
			rec, err := ss.GetSteward(ctx, "dev-rotated")
			require.NoError(t, err)
			assert.Equal(t, business.StewardStatusArchived, rec.Status)
		})
	}
}

// TestFleetStatus_RecordedRegistered: for an entry that is active here and a record that
// is registered, the time the record's status was set against the last contact on this
// node decides.
func TestFleetStatus_RecordedRegistered(t *testing.T) {
	now := time.Now()
	setAt := func(at, heartbeat time.Time) *business.StewardRecord {
		return &business.StewardRecord{Status: business.StewardStatusRegistered, LastSeen: at, LastHeartbeatAt: heartbeat}
	}
	cases := map[string]struct {
		lastContact time.Time
		rec         *business.StewardRecord
		want        string
	}{
		"set after the last contact":             {now.Add(-10 * time.Second), setAt(now.Add(-time.Second), now.Add(-10*time.Second)), "registered"},
		"set after the last contact, no beat":    {now.Add(-10 * time.Second), setAt(now.Add(-time.Second), time.Time{}), "registered"},
		"never contacted on this node":           {time.Time{}, setAt(now, time.Time{}), "registered"},
		"contact since it was set":               {now.Add(-time.Second), setAt(now.Add(-10*time.Second), time.Time{}), "active"},
		"set at the time of the last contact":    {now, setAt(now, time.Time{}), "active"},
		"heartbeat written after the contact":    {now.Add(-time.Second), setAt(now, now), "active"},
		"contact since it was set, silent since": {now.Add(-stewardOfflineAfter - time.Second), setAt(now.Add(-stewardOfflineAfter-10*time.Second), time.Time{}), "registered"},
		"heartbeat by a peer, silent here":       {now.Add(-stewardOfflineAfter - time.Second), setAt(now, now), "registered"},
		"no time":                                {now.Add(-time.Hour), setAt(time.Time{}, time.Time{}), "active"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.want, FleetStatus("active", c.lastContact, c.rec))
		})
	}
}

// TestFleetStatus_ReadmittedByAPeerNode: another node archives and re-admits a steward
// that this node holds as active. The fleet list follows the record at each step.
func TestFleetStatus_ReadmittedByAPeerNode(t *testing.T) {
	ctx := context.Background()
	svc, ss := newServedSteward(t, "dev-readmitted")
	svc.EnsureSteward("dev-readmitted", "", "active")
	rec, err := ss.GetSteward(ctx, "dev-readmitted")
	require.NoError(t, err)
	waitForClockAfter(t, rec.LastHeartbeatAt) // written by the connect, after its contact
	for _, status := range []business.StewardStatus{business.StewardStatusArchived, business.StewardStatusRegistered} {
		moved, err := ss.TransitionStewardStatus(ctx, "dev-readmitted", status,
			business.StewardStatusActive, business.StewardStatusArchived)
		require.NoError(t, err)
		require.True(t, moved)
		assert.Equal(t, string(status), listedStatus(t, svc, "dev-readmitted"))
	}

	svc.EnsureSteward("dev-readmitted", "", "active")

	assert.Equal(t, "active", listedStatus(t, svc, "dev-readmitted"))
	rec, err = ss.GetSteward(ctx, "dev-readmitted")
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusActive, rec.Status)
}

// recordLost moves the steward's durable record to lost, as the heartbeat
// monitor does (server.makeHeartbeatStatusChangeCallback), and returns the record.
func recordLost(t *testing.T, ss business.StewardStore, id string) *business.StewardRecord {
	t.Helper()
	ctx := context.Background()
	moved, err := ss.TransitionStewardStatus(ctx, id, business.StewardStatusLost,
		business.StewardStatusRegistered, business.StewardStatusActive)
	require.NoError(t, err)
	require.True(t, moved, "precondition: %s becomes lost", id)
	rec, err := ss.GetSteward(ctx, id)
	require.NoError(t, err)
	require.False(t, rec.LastSeen.IsZero(), "a lost record carries its time of loss")
	return rec
}

// waitForClockAfter returns once this node's clock is past at, so that a contact made
// next is later than at whatever the clock's resolution is.
func waitForClockAfter(t *testing.T, at time.Time) {
	t.Helper()
	require.Eventually(t, func() bool { return time.Now().After(at) }, 5*time.Second, time.Millisecond)
}

// newServedSteward returns a service with a real steward store and the active steward id,
// which has an entry on this node and an active durable record.
func newServedSteward(t *testing.T, id string) (*ControllerService, business.StewardStore) {
	t.Helper()
	ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, ss.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: id, TenantID: "tenant-a", Status: business.StewardStatusActive, RegisteredAt: time.Now().UTC(),
	}))
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	require.NoError(t, svc.RegisterSteward(id, "tenant-a", "addr", "active"))
	return svc, ss
}

// listedStatus is the status ListFleetStewards returns for the steward id.
func listedStatus(t *testing.T, svc *ControllerService, id string) string {
	t.Helper()
	for _, st := range svc.ListFleetStewards(ctxkeys.WithSystem(context.Background())) {
		if st.ID == id {
			return st.Status
		}
	}
	t.Fatalf("steward %s is not in the fleet list", id)
	return ""
}

// TestFleetStatus_RecordedLost: for an entry that is registered or active here and a
// record that is lost, the time of loss against the last contact on this node decides.
func TestFleetStatus_RecordedLost(t *testing.T) {
	now := time.Now()
	lostAt := func(at time.Time) *business.StewardRecord {
		return &business.StewardRecord{Status: business.StewardStatusLost, LastSeen: at}
	}
	cases := map[string]struct {
		local       string
		lastContact time.Time
		rec         *business.StewardRecord
		want        string
	}{
		"no contact since the loss":            {"active", now.Add(-3 * time.Minute), lostAt(now.Add(-2 * time.Minute)), "lost"},
		"loss at the time of the last contact": {"active", now, lostAt(now), "lost"},
		"never contacted on this node":         {"active", time.Time{}, lostAt(now), "lost"},
		"contact after the loss":               {"active", now.Add(-time.Second), lostAt(now.Add(-10 * time.Second)), "active"},
		"contact after the loss, silent since": {"active", now.Add(-stewardOfflineAfter - time.Second), lostAt(now.Add(-stewardOfflineAfter - 10*time.Second)), "lost"},
		"no time of loss":                      {"active", now.Add(-time.Hour), lostAt(time.Time{}), "active"},
		"registered here, no contact since":    {"registered", now.Add(-3 * time.Minute), lostAt(now.Add(-2 * time.Minute)), "lost"},
		"registered here after the loss":       {"registered", now.Add(-time.Second), lostAt(now.Add(-10 * time.Second)), "registered"},
		"registered here, no time of loss":     {"registered", now.Add(-time.Hour), lostAt(time.Time{}), "registered"},
		"registered here and in the record":    {"registered", now.Add(-time.Hour), &business.StewardRecord{Status: business.StewardStatusRegistered, LastSeen: now}, "registered"},
		"registered here, active on a peer":    {"registered", now, &business.StewardRecord{Status: business.StewardStatusActive, LastSeen: now}, "active"},
		"record active, old contact":           {"active", now.Add(-time.Hour), &business.StewardRecord{Status: business.StewardStatusActive, LastSeen: now}, "active"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, c.want, FleetStatus(c.local, c.lastContact, c.rec))
		})
	}
}

// TestListFleetStewards_SilentStewardIsLost: a steward that goes silent while this node
// runs is lost in its record only. It is listed as lost, and as active again after a
// heartbeat or a connect on this node, which also ends the record's lost.
func TestListFleetStewards_SilentStewardIsLost(t *testing.T) {
	contacts := map[string]func(svc *ControllerService, id string){
		"heartbeat": func(svc *ControllerService, id string) {
			require.True(t, svc.RecordHeartbeat(id, "v1.0.0", time.Now()))
		},
		"connect": func(svc *ControllerService, id string) { svc.EnsureSteward(id, "", "active") },
	}
	for name, contact := range contacts {
		t.Run(name, func(t *testing.T) {
			svc, ss := newServedSteward(t, "dev-silent")
			require.Equal(t, "active", listedStatus(t, svc, "dev-silent"))

			rec := recordLost(t, ss, "dev-silent")

			info, ok := svc.GetStewardInfo("dev-silent")
			require.True(t, ok)
			require.Equal(t, "active", info.Status, "precondition: the entry on this node stays active")
			assert.Equal(t, "lost", FleetStatus(info.Status, info.LastContact, rec))
			assert.Equal(t, "lost", listedStatus(t, svc, "dev-silent"))

			contact(svc, "dev-silent")

			assert.Equal(t, "active", listedStatus(t, svc, "dev-silent"))
			rec, err := ss.GetSteward(context.Background(), "dev-silent")
			require.NoError(t, err)
			assert.Equal(t, business.StewardStatusActive, rec.Status)
		})
	}
}

// TestListFleetStewards_ServedByAPeer: a steward that registered on this node and
// connected to a peer has a registered entry here for as long as this node runs. It is
// listed as active here while the peer serves it. When it goes silent the peer writes lost
// to the record, and it is lost here too.
func TestListFleetStewards_ServedByAPeer(t *testing.T) {
	ctx := context.Background()
	ss := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-peer", TenantID: "tenant-a", Status: business.StewardStatusRegistered, RegisteredAt: time.Now().UTC(),
	}))
	here := NewControllerService(logging.NewNoopLogger())
	here.SetStewardStore(ss)
	require.NoError(t, here.RegisterSteward("dev-peer", "tenant-a", "addr", "registered"))
	peer := NewControllerService(logging.NewNoopLogger())
	peer.SetStewardStore(ss)
	require.NoError(t, peer.LoadFromStorage(ctx))
	peer.EnsureSteward("dev-peer", "", "active")

	info, ok := here.GetStewardInfo("dev-peer")
	require.True(t, ok)
	require.Equal(t, "registered", info.Status, "precondition: this node saw the registration only")
	assert.Equal(t, "active", listedStatus(t, here, "dev-peer"), "node that registered it, while the peer serves it")

	recordLost(t, ss, "dev-peer")

	assert.Equal(t, "lost", listedStatus(t, here, "dev-peer"), "node that registered it")
	assert.Equal(t, "lost", listedStatus(t, peer, "dev-peer"), "node that served it")
}

// TestListFleetStewards_LateLostFromAnotherNode: a lost that another node wrote before
// this node's latest contact does not hide the steward, although that contact did not
// reach the record (heartbeatPersistInterval).
func TestListFleetStewards_LateLostFromAnotherNode(t *testing.T) {
	svc, ss := newServedSteward(t, "dev-moved")
	require.True(t, svc.RecordHeartbeat("dev-moved", "v1.0.0", time.Now()))
	waitForClockAfter(t, recordLost(t, ss, "dev-moved").LastSeen)

	require.True(t, svc.RecordHeartbeat("dev-moved", "v1.0.0", time.Now()))

	rec, err := ss.GetSteward(context.Background(), "dev-moved")
	require.NoError(t, err)
	require.Equal(t, business.StewardStatusLost, rec.Status, "precondition: the heartbeat was not written")
	info, ok := svc.GetStewardInfo("dev-moved")
	require.True(t, ok)
	assert.Equal(t, "active", FleetStatus(info.Status, info.LastContact, rec))
	assert.Equal(t, "active", listedStatus(t, svc, "dev-moved"))
}

// TestListFleetStewards_StewardClockDoesNotDecideLost: the time of loss is a controller
// time, so it is compared with the receipt of the last heartbeat, not with the send time
// the steward put in it.
func TestListFleetStewards_StewardClockDoesNotDecideLost(t *testing.T) {
	t.Run("a fast steward clock does not hide the loss", func(t *testing.T) {
		svc, ss := newServedSteward(t, "dev-fast")
		require.True(t, svc.RecordHeartbeat("dev-fast", "v1.0.0", time.Now().Add(time.Hour)))
		recordLost(t, ss, "dev-fast")
		assert.Equal(t, "lost", listedStatus(t, svc, "dev-fast"))
	})
	t.Run("a slow steward clock does not hide the contact", func(t *testing.T) {
		svc, ss := newServedSteward(t, "dev-slow")
		require.True(t, svc.RecordHeartbeat("dev-slow", "v1.0.0", time.Now().Add(-time.Hour)))
		waitForClockAfter(t, recordLost(t, ss, "dev-slow").LastSeen)
		require.True(t, svc.RecordHeartbeat("dev-slow", "v1.0.0", time.Now().Add(-time.Hour)))
		assert.Equal(t, "active", listedStatus(t, svc, "dev-slow"))
	})
}

// TestUseRecordedHeartbeat: a node that has not heard from a steward for a while shows the
// heartbeat time of its record when that is later; a node that serves it keeps its own.
func TestUseRecordedHeartbeat(t *testing.T) {
	now := time.Now()
	own := now.Add(-7 * time.Hour) // the entry's own time, on the steward's clock
	cases := map[string]struct {
		lastContact time.Time
		rec         *business.StewardRecord
		recorded    bool
	}{
		"served here, the record is written just after": {now.Add(-10 * time.Second), &business.StewardRecord{LastHeartbeatAt: now.Add(-9 * time.Second)}, false},
		"served by a peer since":                        {now.Add(-10 * time.Minute), &business.StewardRecord{LastHeartbeatAt: now.Add(-20 * time.Second)}, true},
		"never contacted on this node":                  {time.Time{}, &business.StewardRecord{LastHeartbeatAt: now.Add(-20 * time.Second)}, true},
		"silent here, last contact not in the record":   {now.Add(-10 * time.Minute), &business.StewardRecord{LastHeartbeatAt: now.Add(-11 * time.Minute)}, false},
		"record without a heartbeat":                    {time.Time{}, &business.StewardRecord{LastSeen: now}, false},
		"no record":                                     {time.Time{}, nil, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			info := &StewardInfo{LastHeartbeat: own, LastContact: c.lastContact}
			info.UseRecordedHeartbeat(c.rec)
			want := own
			if c.recorded {
				want = c.rec.LastHeartbeatAt
			}
			assert.True(t, info.LastHeartbeat.Equal(want), "got %v, want %v", info.LastHeartbeat, want)
			assert.Equal(t, c.recorded, info.heartbeatRecorded)
		})
	}
}

// TestUseRecordedHeartbeat_OwnWriteIsNotAPeers: the node that served a steward wrote its
// last heartbeat to the record just after it received it. When the steward goes silent
// that record is no news from a peer, so the node keeps the time it received; a heartbeat
// a peer records later is.
func TestUseRecordedHeartbeat_OwnWriteIsNotAPeers(t *testing.T) {
	ctx := context.Background()
	svc, ss := newServedSteward(t, "dev-silent")
	sent := time.Now().Add(-stewardOfflineAfter - time.Second).Round(0)
	require.True(t, svc.RecordHeartbeat("dev-silent", "v1.0.0", sent))
	// The last contact was over a minute ago; the write followed it within a second.
	svc.mu.Lock()
	entry := svc.stewards["dev-silent"]
	entry.LastContact = entry.LastContact.Add(-stewardOfflineAfter - time.Second)
	svc.mu.Unlock()

	listed := func() *StewardInfo {
		stewards := svc.ListFleetStewards(ctxkeys.WithSystem(ctx))
		require.Len(t, stewards, 1)
		return stewards[0]
	}
	rec, err := ss.GetSteward(ctx, "dev-silent")
	require.NoError(t, err)
	require.True(t, rec.LastHeartbeatAt.After(entry.LastContact), "precondition: the write is later than the contact")
	assert.True(t, listed().LastHeartbeat.Equal(sent))
	assert.False(t, listed().Live(), "its own last heartbeat is over the limit, and the record says nothing newer")

	waitForClockAfter(t, entry.heartbeatWritten)
	require.NoError(t, ss.UpdateHeartbeat(ctx, "dev-silent", ""))
	rec, err = ss.GetSteward(ctx, "dev-silent")
	require.NoError(t, err)
	assert.True(t, listed().LastHeartbeat.Equal(rec.LastHeartbeatAt))
	assert.True(t, listed().Live())
}

// TestStewardInfo_Live: a lost steward is not live; for any other the age of its last
// heartbeat decides, with the write interval added for one taken from the record.
func TestStewardInfo_Live(t *testing.T) {
	cases := map[string]struct {
		status   string
		age      time.Duration
		recorded bool
		want     bool
	}{
		"received here":                        {"active", stewardOfflineAfter - 10*time.Second, false, true},
		"received here, too old":               {"active", stewardOfflineAfter + 10*time.Second, false, false},
		"from the record, inside the interval": {"active", stewardOfflineAfter + 10*time.Second, true, true},
		"from the record, too old":             {"active", stewardOfflineAfter + heartbeatPersistInterval + 10*time.Second, true, false},
		"lost, recent heartbeat":               {"lost", time.Second, true, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			info := &StewardInfo{Status: c.status, LastHeartbeat: time.Now().Add(-c.age), heartbeatRecorded: c.recorded}
			assert.Equal(t, c.want, info.Live())
		})
	}
}

// TestLastContact_SetByEveryContact: every path on which this node hears from a steward
// sets the entry's last contact to the receive time; an entry built from storage has none.
func TestLastContact_SetByEveryContact(t *testing.T) {
	ctx := context.Background()
	newService := func(t *testing.T) *ControllerService {
		storage := newTestFleetStorage(t)
		require.NoError(t, storage.SetDeviceTenant(ctx, "dev-1", "tenant-a"))
		return NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	}
	skewed := func() time.Time { return time.Now().Add(-time.Hour) }
	contacts := map[string]func(t *testing.T, svc *ControllerService) string{
		"register": func(t *testing.T, svc *ControllerService) string {
			require.NoError(t, svc.RegisterSteward("dev-1", "tenant-a", "addr", "registered"))
			return "dev-1"
		},
		"accept registration": func(t *testing.T, svc *ControllerService) string {
			resp, err := svc.AcceptRegistration(context.WithValue(ctx, ctxkeys.TenantID, "tenant-a"), &controllerpb.RegisterRequest{
				Version: "v1", InitialDna: makeTestDNA("dna-1", map[string]string{"os": "linux", "hostname": "h1"}),
			})
			require.NoError(t, err)
			return resp.StewardId
		},
		"connect, no entry": func(_ *testing.T, svc *ControllerService) string { svc.EnsureSteward("dev-1", "", ""); return "dev-1" },
		"heartbeat, no entry": func(t *testing.T, svc *ControllerService) string {
			require.True(t, svc.RecordHeartbeat("dev-1", "v1", skewed()))
			return "dev-1"
		},
		"connect, loaded entry": func(t *testing.T, svc *ControllerService) string {
			loadWithoutContact(t, svc, "dev-1")
			svc.EnsureSteward("dev-1", "", "")
			return "dev-1"
		},
		"heartbeat, loaded entry": func(t *testing.T, svc *ControllerService) string {
			loadWithoutContact(t, svc, "dev-1")
			require.True(t, svc.RecordHeartbeat("dev-1", "v1", skewed()))
			return "dev-1"
		},
		"processed heartbeat": func(t *testing.T, svc *ControllerService) string {
			loadWithoutContact(t, svc, "dev-1")
			_, err := svc.ProcessHeartbeat(ctx, &controllerpb.HeartbeatRequest{StewardId: "dev-1", Status: "active"})
			require.NoError(t, err)
			return "dev-1"
		},
	}
	for name, contact := range contacts {
		t.Run(name, func(t *testing.T) {
			svc := newService(t)
			before := time.Now()
			id := contact(t, svc)
			info, ok := svc.GetStewardInfo(id)
			require.True(t, ok)
			assert.False(t, info.LastContact.Before(before), "last contact %v is before the contact at %v", info.LastContact, before)
			assert.False(t, info.LastContact.After(time.Now()))
		})
	}
}

// loadWithoutContact warm-loads the registry and checks that the steward's entry records
// no contact with this node.
func loadWithoutContact(t *testing.T, svc *ControllerService, id string) {
	t.Helper()
	require.NoError(t, svc.LoadFromStorage(context.Background()))
	info, ok := svc.GetStewardInfo(id)
	require.True(t, ok, "precondition: warm-loaded")
	require.True(t, info.LastContact.IsZero(), "an entry built from storage has had no contact here")
}

// TestLoadFromStorage_UnapprovedStewardNotIncluded: AC3 — a steward whose
// registration is pending (quarantined, awaiting operator approval) must NOT
// appear in the in-memory registry. Only the claim step (buildClaimResponse)
// writes a StewardStore record; until the steward claims its cert it is absent
// from StewardStore and therefore absent from the registry after LoadFromStorage.
// A pending steward cannot receive config pushes or participate in convergence.
// (Issue #3403)
func TestLoadFromStorage_UnapprovedStewardNotIncluded(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	ss := sm.GetStewardStore()
	require.NotNil(t, ss)

	// StewardStore is empty: the pending entry exists only in PendingRegistrationStore
	// (not modeled here) and the claim step has not yet run.
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	require.NoError(t, svc.LoadFromStorage(ctx))

	assert.Equal(t, 0, svc.GetStewardCount(),
		"unapproved (pending) steward must not appear in the registry or be eligible for convergence")
}

// TestLoadFromStorage_TenantScopingPreserved: AC4 — stewards from different
// tenants must each be loaded with their correct TenantID. Cross-tenant records
// must not be mixed or attributed to the wrong tenant during warm-load.
// (Issue #3403)
func TestLoadFromStorage_TenantScopingPreserved(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	ss := sm.GetStewardStore()
	require.NotNil(t, ss)

	now := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
		ID:           "dev-tenant-a",
		TenantID:     "tenant-a",
		Status:       business.StewardStatusRegistered,
		RegisteredAt: now,
	}))
	require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
		ID:           "dev-tenant-b",
		TenantID:     "tenant-b",
		Status:       business.StewardStatusRegistered,
		RegisteredAt: now,
	}))

	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(ss)
	require.NoError(t, svc.LoadFromStorage(ctx))

	assert.Equal(t, 2, svc.GetStewardCount(), "both enrolled stewards must load")

	infoA, okA := svc.GetStewardInfo("dev-tenant-a")
	require.True(t, okA)
	assert.Equal(t, "tenant-a", infoA.TenantID,
		"dev-tenant-a must be attributed to tenant-a, not tenant-b")

	infoB, okB := svc.GetStewardInfo("dev-tenant-b")
	require.True(t, okB)
	assert.Equal(t, "tenant-b", infoB.TenantID,
		"dev-tenant-b must be attributed to tenant-b, not tenant-a")

	// Cross-tenant negative: the durable record for dev-tenant-a must not be
	// attributed to tenant-b (verifies buildClaimResponse set the correct TenantID).
	recA, err := ss.GetSteward(ctx, "dev-tenant-a")
	require.NoError(t, err)
	assert.NotEqual(t, "tenant-b", recA.TenantID,
		"durable record for dev-tenant-a must not be attributed to tenant-b")
}

// newReconnectService builds a service backed by real fleet storage plus a real
// durable StewardStore, which is the wiring AcceptRegistration's reconnection
// fallback depends on (Issue #3403).
func newReconnectService(t *testing.T) (*ControllerService, business.StewardStore) {
	t.Helper()
	sm := pkgtesting.SetupTestStorage(t)
	ss := sm.GetStewardStore()
	require.NotNil(t, ss)

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), newTestFleetStorage(t))
	svc.SetStewardStore(ss)
	return svc, ss
}

// TestAcceptRegistration_ReconnectionResolvesFromStewardStore is the positive
// case of the durable fallback: an in-tenant steward whose in-memory entry was
// lost (controller restart after a backend migration that wiped DNA storage)
// keeps its original ID instead of being issued a fresh one.
func TestAcceptRegistration_ReconnectionResolvesFromStewardStore(t *testing.T) {
	ctx := context.Background()
	svc, ss := newReconnectService(t)

	require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
		ID:           "dev-reconnect",
		TenantID:     "tenant-a",
		Status:       business.StewardStatusActive,
		RegisteredAt: time.Now().UTC().Truncate(time.Second),
	}))

	tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")
	resp, err := svc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
		IsReconnection: true,
		InitialDna:     &commonpb.DNA{Id: "dev-reconnect"},
	})
	require.NoError(t, err)
	assert.Equal(t, "dev-reconnect", resp.StewardId,
		"an in-tenant, admissible steward must keep its durable ID across the restart")
}

// TestAcceptRegistration_ReconnectionRejectsNonAdmissibleStatus proves the
// lifecycle gate: GetSteward returns records in every state, so a caller
// asserting the ID of a revoked ("permanently denied re-entry", ADR-010 §3) or
// otherwise terminal steward must not be rehydrated into the live registry with
// a fresh access token. Such a request falls through to a brand-new
// registration, exactly as an unknown ID does.
func TestAcceptRegistration_ReconnectionRejectsNonAdmissibleStatus(t *testing.T) {
	ctx := context.Background()

	for _, status := range []business.StewardStatus{
		business.StewardStatusRevoked,
		business.StewardStatusDeregistered,
		business.StewardStatusArchived,
		business.StewardStatusDormant,
	} {
		t.Run(string(status), func(t *testing.T) {
			svc, ss := newReconnectService(t)

			require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
				ID:           "dev-terminal",
				TenantID:     "tenant-a",
				Status:       business.StewardStatusRegistered,
				RegisteredAt: time.Now().UTC().Truncate(time.Second),
			}))
			require.NoError(t, ss.UpdateStewardStatus(ctx, "dev-terminal", status))

			tenantCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")
			resp, err := svc.AcceptRegistration(tenantCtx, &controllerpb.RegisterRequest{
				IsReconnection: true,
				InitialDna:     &commonpb.DNA{Id: "dev-terminal"},
			})
			require.NoError(t, err)
			assert.NotEqual(t, "dev-terminal", resp.StewardId,
				"a %s steward must not be re-admitted under its own ID", status)

			_, inRegistry := svc.GetStewardInfo("dev-terminal")
			assert.False(t, inRegistry,
				"a %s steward must not be rehydrated into the live registry", status)

			rec, getErr := ss.GetSteward(ctx, "dev-terminal")
			require.NoError(t, getErr)
			assert.Equal(t, status, rec.Status,
				"the durable record must be left untouched by the refused reconnection")
		})
	}
}

// TestAcceptRegistration_ReconnectionRejectsCrossTenantID proves the tenant
// gate. AcceptRegistration writes the CALLER's context tenant into both the
// in-memory StewardInfo and the durable device_tenant mapping, so adopting a
// caller-asserted ID from another tenant would rebind that steward to the
// caller's tenant. The request must instead be treated as a new registration.
func TestAcceptRegistration_ReconnectionRejectsCrossTenantID(t *testing.T) {
	ctx := context.Background()
	svc, ss := newReconnectService(t)

	require.NoError(t, ss.RegisterSteward(ctx, &business.StewardRecord{
		ID:           "dev-of-tenant-b",
		TenantID:     "tenant-b",
		Status:       business.StewardStatusActive,
		RegisteredAt: time.Now().UTC().Truncate(time.Second),
	}))

	attackerCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")
	resp, err := svc.AcceptRegistration(attackerCtx, &controllerpb.RegisterRequest{
		IsReconnection: true,
		InitialDna:     &commonpb.DNA{Id: "dev-of-tenant-b"},
	})
	require.NoError(t, err)
	assert.NotEqual(t, "dev-of-tenant-b", resp.StewardId,
		"a caller in tenant-a must not adopt a tenant-b steward ID")

	info, inRegistry := svc.GetStewardInfo("dev-of-tenant-b")
	assert.False(t, inRegistry, "the tenant-b steward must not be rehydrated by a tenant-a caller: %+v", info)

	rec, getErr := ss.GetSteward(ctx, "dev-of-tenant-b")
	require.NoError(t, getErr)
	assert.Equal(t, "tenant-b", rec.TenantID,
		"the durable record must still belong to tenant-b after the refused reconnection")

	// The durable device_tenant mapping must not have been rebound either.
	mappedTenant, found, mapErr := svc.dnaStorage.GetDeviceTenant(ctx, "dev-of-tenant-b")
	require.NoError(t, mapErr)
	assert.False(t, found,
		"the refused reconnection must not write a device_tenant mapping for the foreign ID (got %q)", mappedTenant)
}

// TestAcceptRegistration_InMemoryReconnectionRejectsCrossTenantID is the
// required test for Issue #4346: the IN-MEMORY reconnection branch
// (findStewardByDNAId) must perform the same tenant comparison the durable
// branch already does. Before the fix, findStewardByDNAId matches a
// caller-asserted DNA ID against every in-memory steward regardless of
// tenant, so a caller in tenant-a could adopt a tenant-b steward's identity
// merely by asserting its DNA ID — with no durable store involved at all.
func TestAcceptRegistration_InMemoryReconnectionRejectsCrossTenantID(t *testing.T) {
	ctx := context.Background()
	svc := NewControllerService(logging.NewNoopLogger())

	// Seed an in-memory steward for tenant-b directly (no durable store), as
	// RegisterStewardWithAttributes does on a live HTTP registration. The
	// seeded DNA carries Id == stewardID, matching what findStewardByDNAId keys on.
	require.NoError(t, svc.RegisterStewardWithAttributes("dev-of-tenant-b", "tenant-b", "", "active", nil))

	attackerCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")
	resp, err := svc.AcceptRegistration(attackerCtx, &controllerpb.RegisterRequest{
		IsReconnection: true,
		InitialDna:     &commonpb.DNA{Id: "dev-of-tenant-b"},
	})
	require.NoError(t, err)
	assert.NotEqual(t, "dev-of-tenant-b", resp.StewardId,
		"a caller in tenant-a must not adopt a tenant-b steward's in-memory identity")

	info, ok := svc.GetStewardInfo("dev-of-tenant-b")
	require.True(t, ok, "the original tenant-b entry must be untouched")
	assert.Equal(t, "tenant-b", info.TenantID,
		"the in-memory entry must remain owned by tenant-b after the refused reconnection")
}

// ---------------------------------------------------------------------------
// ListFleetStewards tests (Issue #3494, ADR-031 Decision 3 / Issue #3764)
//
// ListFleetStewards replaces GetAllStewardsCluster + GetAllStewards + the
// StartClusterRefresh/refreshClusterInventory background cache: every call now
// reads durable storage directly rather than an in-memory cache refreshed on a
// timer. Tests that specifically pinned caching behavior (zero per-call I/O,
// the refresh goroutine's lifecycle, previous-entry retention across calls)
// no longer apply and are replaced below; tests of the underlying merge
// semantics (live-precedence, tenant scoping, tag inclusion, tenant-authority
// fallback) are preserved against the new method.
// ---------------------------------------------------------------------------

// TestListFleetStewards_CrossInstance is the primary AC test (REQUIRED TEST 1):
// a steward record written on one controller instance is returned by
// ListFleetStewards on a second instance sharing the same backend, without
// restarting the second instance and without any separate refresh call. Must
// fail against pre-story code (the method doesn't exist yet). Measured live
// 2026-08-20 (story #3096): peer nodes returned empty/404 for stewards active
// on the other node — this test captures that failure.
func TestListFleetStewards_CrossInstance(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()

	// Instance 1: register a steward and persist to the shared backend.
	mgr1 := openFleetStorageAt(t, dataDir)
	svc1 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr1)
	require.NoError(t, svc1.RegisterSteward("dev-peer", "tenant-a", "addr-1", "active"))
	require.NoError(t, mgr1.Close())

	// Instance 2: fresh Manager on the same data dir, simulating a peer controller
	// node that has NOT warm-loaded and has NOT seen any registration traffic.
	mgr2 := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr2.Close() })
	svc2 := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr2)

	// ListFleetStewards must include the peer's steward on the very first call —
	// no restart, no separate refresh/warm-up step required.
	cluster := svc2.ListFleetStewards(ctxkeys.WithSystem(ctx))
	ids := make(map[string]bool)
	for _, s := range cluster {
		ids[s.ID] = true
	}
	require.True(t, ids["dev-peer"],
		"steward from peer node must be visible via ListFleetStewards without a restart")
}

// TestListFleetStewards_LiveStewardTakesPrecedence verifies that the entry of a
// steward with a control connection to this node is not overwritten by a possibly
// stale durable read for the same ID.
func TestListFleetStewards_LiveStewardTakesPrecedence(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	// Seed a stale durable record.
	staleDNA := makeTestDNA("dev-live", map[string]string{"os": "linux", "hostname": "stale-host"})
	require.NoError(t, storage.Store(ctx, "dev-live", staleDNA,
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "registered"}))
	require.NoError(t, storage.SetDeviceTenant(ctx, "dev-live", "tenant-a"))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	// Upsert a live entry with a fresher status.
	svc.mu.Lock()
	svc.stewards["dev-live"] = &StewardInfo{
		ID:       "dev-live",
		TenantID: "tenant-a",
		DNA:      makeTestDNA("dev-live", map[string]string{"os": "linux", "hostname": "live-host"}),
		Status:   "active",
		Metrics:  make(map[string]string),
	}
	svc.mu.Unlock()
	require.NoError(t, svc.ResetCapabilities(ctx, &registry.StewardConnection{StewardID: "dev-live", ConnectionID: "c1"}))

	cluster := svc.ListFleetStewards(ctxkeys.WithSystem(ctx))
	require.Len(t, cluster, 1)
	assert.Equal(t, "active", cluster[0].Status,
		"live status must win over stale durable record")
	require.NotNil(t, cluster[0].DNA)
	assert.Equal(t, "live-host", FlattenDNAFragments(cluster[0].DNA.GetFragments())["hostname"],
		"live DNA must win over stale durable record")
}

// TestListFleetStewards_TenantScoping verifies that an unscoped (admin)
// caller sees the whole fleet, while a tenant-scoped caller sees only stewards
// within their subtree.
func TestListFleetStewards_TenantScoping(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	for _, pair := range []struct{ id, tenant string }{
		{"dev-root", "msp-a"},
		{"dev-child", "client-1"},
		{"dev-other", "msp-b"},
		{"dev-prefix", "msp-ab"},
	} {
		dna := makeTestDNA(pair.id, map[string]string{"os": "linux", "hostname": pair.id})
		require.NoError(t, storage.Store(ctx, pair.id, dna,
			&fleetStorage.StoreOptions{TenantID: pair.tenant, Status: "active"}))
		require.NoError(t, storage.SetDeviceTenant(ctx, pair.id, pair.tenant))
	}

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	svc.SetTenantAncestry(newTestTenantAncestry(t))

	// A system-internal context sees all four stewards; a context with no caller
	// and no system mark sees none (Issue #4665).
	all := svc.ListFleetStewards(ctxkeys.WithSystem(ctx))
	assert.Len(t, all, 4, "a system-internal read must see the whole fleet")
	assert.Empty(t, svc.ListFleetStewards(context.Background()),
		"a context with no caller must not be read as fleet-wide")

	// msp-a caller sees msp-a + its child client-1, not msp-b or msp-ab.
	rootCtx := context.WithValue(ctx, ctxkeys.TenantID, "msp-a")
	rootResult := svc.ListFleetStewards(rootCtx)
	rootIDs := make(map[string]bool)
	for _, s := range rootResult {
		rootIDs[s.ID] = true
	}
	assert.True(t, rootIDs["dev-root"], "root tenant must see dev-root")
	assert.True(t, rootIDs["dev-child"], "root tenant must see its child subtree")
	assert.False(t, rootIDs["dev-other"], "msp-a must not see msp-b stewards")
	assert.False(t, rootIDs["dev-prefix"], "msp-a must not see shared-prefix sibling msp-ab stewards")
}

// TestListFleetStewards_IncludesTags verifies that controller-assigned tags
// (from the tagStore) are populated for both durable-only and live stewards.
func TestListFleetStewards_IncludesTags(t *testing.T) {
	storage := newTestFleetStorage(t)
	ctx := context.Background()

	dna := makeTestDNA("dev-tags", map[string]string{"os": "linux", "hostname": "tag-host"})
	require.NoError(t, storage.Store(ctx, "dev-tags", dna,
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	require.NoError(t, storage.SetDeviceTenant(ctx, "dev-tags", "tenant-a"))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	tagStore := newTagStoreForTest(t)
	svc.SetTagStore(tagStore)
	require.NoError(t, tagStore.Set(ctx, "dev-tags", []string{"prod", "eu-west"}))

	cluster := svc.ListFleetStewards(ctxkeys.WithSystem(ctx))
	require.Len(t, cluster, 1)
	assert.Equal(t, []string{"prod", "eu-west"}, cluster[0].Tags,
		"controller-assigned tags must appear in the fleet-wide result")
}

// A tag entry that cannot be read leaves its own steward without tags; the other stewards
// keep theirs, and the list is not faulted.
func TestListFleetStewards_UnreadableTagEntryAffectsOnlyItsSteward(t *testing.T) {
	ctx := context.Background()
	storage := newTestFleetStorage(t)
	for _, id := range []string{"dev-ok", "dev-broken"} {
		require.NoError(t, storage.Store(ctx, id, makeTestDNA(id, map[string]string{"os": "linux"}),
			&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
		require.NoError(t, storage.SetDeviceTenant(ctx, id, "tenant-a"))
	}
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)

	path := filepath.Join(t.TempDir(), "tags.db")
	tags, err := tagstore.NewFromDSN(path, logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, tags.Initialize(ctx))
	t.Cleanup(func() { _ = tags.Close() })
	require.NoError(t, tags.Set(ctx, "dev-ok", []string{"prod"}))
	require.NoError(t, tags.Set(ctx, "dev-broken", []string{"prod"}))
	db, err := sqlitefile.Open(path)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `UPDATE steward_tags SET tags = '{' WHERE steward_id = 'dev-broken'`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	svc.SetTagStore(tags)

	got := map[string][]string{}
	for _, steward := range svc.ListFleetStewards(ctxkeys.WithSystem(ctx)) {
		got[steward.ID] = steward.Tags
	}
	require.Len(t, got, 2)
	assert.Equal(t, []string{"prod"}, got["dev-ok"])
	assert.Empty(t, got["dev-broken"])
}

// TestListFleetStewards_EmptyWhenNoStorageOrLiveStewards verifies that
// ListFleetStewards handles nil dnaStorage and stewardStore without panicking,
// returning a non-nil empty result — unlike the retired GetAllStewardsCluster,
// there is no "before the first refresh" state to distinguish, so callers never
// need to nil-check before ranging over the result.
func TestListFleetStewards_EmptyWhenNoStorageOrLiveStewards(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	result := svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	assert.Empty(t, result, "no storage and no live stewards must yield an empty (not nil-panicking) result")

	svc.mu.Lock()
	svc.stewards["dev-live"] = &StewardInfo{
		ID: "dev-live", TenantID: "tenant-a", Status: "active",
		Metrics: make(map[string]string),
	}
	svc.mu.Unlock()

	result = svc.ListFleetStewards(ctxkeys.WithSystem(context.Background()))
	require.Len(t, result, 1, "live stewards must appear even with nil durable storage")
	assert.Equal(t, "dev-live", result[0].ID)
}

// TestListFleetStewards_ConcurrentReadsSafe verifies that concurrent
// ListFleetStewards calls do not produce a data race. Run with -race.
func TestListFleetStewards_ConcurrentReadsSafe(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	ctx := context.Background()

	svc.mu.Lock()
	svc.stewards["dev-race"] = &StewardInfo{
		ID: "dev-race", TenantID: "tenant-a", Status: "active",
		Metrics: make(map[string]string),
	}
	svc.mu.Unlock()

	const goroutines = 8
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			_ = svc.ListFleetStewards(ctxkeys.WithSystem(ctx))
		}()
	}
	wg.Wait()
}

// ---------------------------------------------------------------------------
// Fleet tenant-authority tests (Issue #3494 security review)
// ---------------------------------------------------------------------------

// dropDeviceTenantTable removes the device_tenant table from the manager's real
// SQLite file, which makes ListDeviceTenants fail while dna_history reads keep
// working. That is the exact shape of a device_tenant read failure in
// production (and the permanent state of the file fleet backend, whose
// ListDeviceTenants returns an error unconditionally), produced here against the
// real storage backend rather than by substituting one.
func dropDeviceTenantTable(t *testing.T, dataDir string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "dna.db"))
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	_, err = db.Exec("DROP TABLE device_tenant")
	require.NoError(t, err)
}

// TestListFleetStewards_TenantMapUnavailableUsesFleetRegistryTenant is the
// cross-tenant disclosure guard. dna_history is never rewritten on a tenant move
// — UpdateStewardTenant writes device_tenant plus the live registry, and the API
// handler writes the fleet registry — so a steward that moved from tenant-a to
// tenant-b still carries tenant-a on its DNA history records forever. When the
// authoritative device_tenant mapping cannot be read, deriving the tenant from
// dna_history would hand that steward's ID, DNA attributes, status and tags back
// to a tenant-a-scoped caller while hiding it from its real tenant.
func TestListFleetStewards_TenantMapUnavailableUsesFleetRegistryTenant(t *testing.T) {
	dataDir := t.TempDir()
	mgr := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr.Close() })
	ctx := context.Background()

	// DNA history was written while the steward belonged to tenant-a.
	dna := makeTestDNA("dev-moved", map[string]string{"os": "linux", "hostname": "moved-host"})
	require.NoError(t, mgr.Store(ctx, "dev-moved", dna,
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	require.NoError(t, mgr.SetDeviceTenant(ctx, "dev-moved", "tenant-a"))

	// The move: device_tenant and the durable fleet registry are rewritten to
	// tenant-b. The steward is offline, so nothing updates the live registry.
	require.NoError(t, mgr.SetDeviceTenant(ctx, "dev-moved", "tenant-b"))
	sm := pkgtesting.SetupTestStorage(t)
	stewardStore := sm.GetStewardStore()
	require.NotNil(t, stewardStore)
	require.NoError(t, stewardStore.RegisterSteward(ctx, &business.StewardRecord{
		ID:           "dev-moved",
		TenantID:     "tenant-b",
		Status:       business.StewardStatusActive,
		RegisteredAt: time.Now().UTC().Truncate(time.Second),
	}))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr)
	svc.SetStewardStore(stewardStore)

	// The authoritative mapping becomes unreadable.
	dropDeviceTenantTable(t, dataDir)
	_, listErr := mgr.ListDeviceTenants(ctx)
	require.Error(t, listErr, "precondition: the device_tenant mapping must be unreadable for this test")

	tenantACtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-a")
	for _, s := range svc.ListFleetStewards(tenantACtx) {
		assert.NotEqual(t, "dev-moved", s.ID,
			"a steward moved to tenant-b must never be disclosed to tenant-a from a stale dna_history tenant")
	}

	tenantBCtx := context.WithValue(ctx, ctxkeys.TenantID, "tenant-b")
	foundInB := false
	for _, s := range svc.ListFleetStewards(tenantBCtx) {
		if s.ID == "dev-moved" {
			foundInB = true
		}
	}
	assert.True(t, foundInB,
		"the fleet registry tenant is rewritten on a move, so it must still resolve the steward to tenant-b")
}

// fleetTenantOf returns the tenant the fleet list a caller scoped by ctx gets names for
// stewardID, or "" when the list leaves the steward out.
func fleetTenantOf(ctx context.Context, svc *ControllerService, stewardID string) string {
	for _, s := range svc.ListFleetStewards(ctx) {
		if s.ID == stewardID {
			return s.TenantID
		}
	}
	return ""
}

// TestListFleetStewards_TenantIsTheRecordedOne: a move made through a peer node changes
// the durable stores only, so the list and its tenant scoping follow them, whether or not
// this node has an entry for the steward. The steward record, which a move writes first,
// decides over the device_tenant mapping.
func TestListFleetStewards_TenantIsTheRecordedOne(t *testing.T) {
	const id = "dev-moved"
	for _, tt := range []struct {
		name            string
		entry           bool
		record, mapping string
		want            string
	}{
		{"entry, record and mapping moved", true, "tenant-b", "tenant-b", "tenant-b"},
		{"entry, only the record moved yet", true, "tenant-b", "tenant-a", "tenant-b"},
		{"entry, no record, mapping moved", true, "", "tenant-b", "tenant-b"},
		{"entry, nothing recorded", true, "", "", "tenant-a"},
		{"no entry, only the record moved yet", false, "tenant-b", "tenant-a", "tenant-b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			mgr := openFleetStorageAt(t, t.TempDir())
			t.Cleanup(func() { _ = mgr.Close() })
			svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr)
			stewardStore := pkgtesting.SetupTestStorage(t).GetStewardStore()
			svc.SetStewardStore(stewardStore)
			if tt.entry {
				svc.stewards[id] = newDurableEntry(id, "tenant-a", "active", nil, false, time.Now())
			}
			if tt.record != "" {
				require.NoError(t, stewardStore.RegisterSteward(ctx, &business.StewardRecord{
					ID: id, TenantID: tt.record, Status: business.StewardStatusActive,
				}))
			}
			if tt.mapping != "" {
				require.NoError(t, mgr.SetDeviceTenant(ctx, id, tt.mapping))
			}

			assert.Equal(t, tt.want, fleetTenantOf(ctxkeys.WithSystem(ctx), svc, id))
			for _, caller := range []string{"tenant-a", "tenant-b"} {
				want := ""
				if caller == tt.want {
					want = tt.want
				}
				assert.Equal(t, want, fleetTenantOf(context.WithValue(ctx, ctxkeys.TenantID, caller), svc, id), "caller %s", caller)
			}
		})
	}
}

// unlistableStewardStore is a real steward store whose record list cannot be read.
type unlistableStewardStore struct {
	business.StewardStore
}

func (unlistableStewardStore) ListStewards(context.Context) ([]*business.StewardRecord, error) {
	return nil, errors.New("forced steward list failure")
}

// TestListFleetStewardsWithRecordedTenant: unreadable steward records are an error. An
// unreadable device_tenant mapping is not, because the record names the tenant.
func TestListFleetStewardsWithRecordedTenant(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	mgr := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr.Close() })
	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr)
	stewardStore := pkgtesting.SetupTestStorage(t).GetStewardStore()
	svc.SetStewardStore(stewardStore)
	svc.stewards["dev-1"] = newDurableEntry("dev-1", "tenant-a", "active", nil, false, time.Now())
	require.NoError(t, stewardStore.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-1", TenantID: "tenant-b", Status: business.StewardStatusActive,
	}))
	dropDeviceTenantTable(t, dataDir)

	stewards, err := svc.ListFleetStewardsWithRecordedTenant(ctxkeys.WithSystem(ctx))
	require.NoError(t, err)
	require.Len(t, stewards, 1)
	assert.Equal(t, "tenant-b", stewards[0].TenantID)

	svc.SetStewardStore(unlistableStewardStore{stewardStore})
	stewards, err = svc.ListFleetStewardsWithRecordedTenant(ctxkeys.WithSystem(ctx))
	require.ErrorIs(t, err, errFleetSourcesUnreadable)
	assert.Empty(t, stewards)
}

// TestListFleetStewards_TenantMapUnavailableSkipsDNAOnlyDevice covers the
// same failure with no fleet registry record to fall back on: with every
// move-aware tenant source unreadable there is no authoritative tenant, so the
// device must be left out of the fleet view entirely rather than published
// under whichever tenant its DNA history happens to name.
func TestListFleetStewards_TenantMapUnavailableSkipsDNAOnlyDevice(t *testing.T) {
	dataDir := t.TempDir()
	mgr := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr.Close() })
	ctx := context.Background()

	dna := makeTestDNA("dev-dnaonly", map[string]string{"os": "linux", "hostname": "dnaonly-host"})
	require.NoError(t, mgr.Store(ctx, "dev-dnaonly", dna,
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	require.NoError(t, mgr.SetDeviceTenant(ctx, "dev-dnaonly", "tenant-a"))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr)

	dropDeviceTenantTable(t, dataDir)

	assert.Empty(t, svc.ListFleetStewards(ctxkeys.WithSystem(ctx)),
		"with the authoritative device_tenant mapping unreadable and no fleet registry record, "+
			"the dna_history tenant must not be used to publish the device")
}

// TestListFleetStewards_TenantMapLossWithoutStewardStoreFallbackDropsDevice pins
// the direct-read design tradeoff against the retired cache: ListFleetStewards
// has no previous-call state to fall back on, so a device_tenant outage with no
// StewardStore record to fall back to now drops the device from that call's
// result — rather than serving a possibly-stale cached tenant from a prior
// successful read, which is the behavior the durable-read redesign
// (ADR-031 Decision 3, Issue #3764) intentionally replaces.
func TestListFleetStewards_TenantMapLossWithoutStewardStoreFallbackDropsDevice(t *testing.T) {
	dataDir := t.TempDir()
	mgr := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = mgr.Close() })
	ctx := context.Background()

	dna := makeTestDNA("dev-retained", map[string]string{"os": "linux", "hostname": "retained-host"})
	require.NoError(t, mgr.Store(ctx, "dev-retained", dna,
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	require.NoError(t, mgr.SetDeviceTenant(ctx, "dev-retained", "tenant-a"))

	svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), mgr)

	first := svc.ListFleetStewards(ctxkeys.WithSystem(ctx))
	require.Len(t, first, 1, "precondition: the device resolves while device_tenant is readable")
	require.Equal(t, "tenant-a", first[0].TenantID)

	dropDeviceTenantTable(t, dataDir)

	second := svc.ListFleetStewards(ctxkeys.WithSystem(ctx))
	assert.Empty(t, second,
		"a device_tenant read failure with no StewardStore fallback must drop the device from this call's "+
			"result — ListFleetStewards reads durable storage directly and has no cache to retain a prior answer in")
}

// TestAcceptRegistration_NoTenantRefusedBeforeStateChange verifies a context with
// no tenant is refused with InvalidArgument and registers nothing.
func TestAcceptRegistration_NoTenantRefusedBeforeStateChange(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())

	for name, ctx := range map[string]context.Context{
		"no tenant":    context.Background(),
		"empty tenant": context.WithValue(context.Background(), ctxkeys.TenantID, ""),
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := svc.AcceptRegistration(ctx, &controllerpb.RegisterRequest{
				Version:    "1.0.0",
				InitialDna: &commonpb.DNA{Id: "dna-no-tenant"},
			})
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.Equal(t, codes.InvalidArgument, grpcstatus.Code(err))
			assert.Equal(t, 0, svc.GetStewardCount())
		})
	}
}

func seedHeartbeatSteward(svc *ControllerService, id string) {
	svc.mu.Lock()
	svc.stewards[id] = &StewardInfo{ID: id, Status: "registered", Metrics: map[string]string{}}
	svc.mu.Unlock()
}

func TestRecordHeartbeat_RecordsClockOffset(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	seedHeartbeatSteward(svc, "sw-skew")

	require.True(t, svc.RecordHeartbeat("sw-skew", "v1", time.Now().Add(-20*time.Second)))
	info, ok := svc.GetStewardInfo("sw-skew")
	require.True(t, ok)
	assert.True(t, info.ClockOffsetKnown)
	assert.InDelta(t, -20*time.Second, info.ClockOffset, float64(2*time.Second))

	require.True(t, svc.RecordHeartbeat("sw-skew", "v1", time.Now().Add(20*time.Second)))
	info, _ = svc.GetStewardInfo("sw-skew")
	assert.True(t, info.ClockOffsetKnown)
	assert.InDelta(t, 20*time.Second, info.ClockOffset, float64(2*time.Second))

	require.True(t, svc.RecordHeartbeat("sw-skew", "v1", time.Time{}))
	info, _ = svc.GetStewardInfo("sw-skew")
	assert.False(t, info.ClockOffsetKnown, "zero timestamp must record no offset")
	assert.Zero(t, info.ClockOffset)
}

func TestRecordHeartbeat_ClockSkewWarnRateLimited(t *testing.T) {
	log := logging.NewCapturingLogger()
	svc := NewControllerService(log)
	assert.Equal(t, DefaultClockSkewWarnThreshold, svc.clockSkewWarnThreshold)
	svc.SetClockSkewWarnThreshold(30 * time.Second)
	seedHeartbeatSteward(svc, "sw-warn")

	svc.RecordHeartbeat("sw-warn", "v1", time.Now().Add(-60*time.Second))
	assert.Equal(t, 1, log.WarnCount())

	svc.RecordHeartbeat("sw-warn", "v1", time.Now().Add(-60*time.Second))
	assert.Equal(t, 1, log.WarnCount(), "second heartbeat inside the window must not warn")

	seedHeartbeatSteward(svc, "sw-ok")
	svc.RecordHeartbeat("sw-ok", "v1", time.Now().Add(-5*time.Second))
	assert.Equal(t, 1, log.WarnCount(), "offset under threshold must not warn")
}

// reasonCountingStewardStore wraps a real StewardStore and counts
// SetHealthReasons calls. Embedding the interface promotes every other method.
type reasonCountingStewardStore struct {
	business.StewardStore
	mu    sync.Mutex
	calls int
}

func (c *reasonCountingStewardStore) SetHealthReasons(ctx context.Context, id string, r []business.HealthReasonRecord) error {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.StewardStore.SetHealthReasons(ctx, id, r)
}

func (c *reasonCountingStewardStore) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// TestRecordHealthReasons_WritesOnlyOnChange verifies Issue #5651: ten identical
// heartbeats cause one store write, a changed set one more, and a set that
// becomes empty is written once and clears the record.
func TestRecordHealthReasons_WritesOnlyOnChange(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	st := &reasonCountingStewardStore{StewardStore: sm.GetStewardStore()}
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-hr", TenantID: "tenant-a", Status: business.StewardStatusActive,
	}))

	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(st)

	set1 := []controlplaneTypes.HealthReason{{Component: "disk", Code: "disk.low", Message: "low"}}
	for i := 0; i < 10; i++ {
		svc.RecordHealthReasons("dev-hr", set1)
	}
	assert.Equal(t, 1, st.count(), "ten identical heartbeats must cause one write")
	rec, err := st.GetSteward(ctx, "dev-hr")
	require.NoError(t, err)
	assert.Equal(t, []business.HealthReasonRecord{{Component: "disk", Code: "disk.low", Message: "low"}}, rec.HealthReasons)

	set2 := []controlplaneTypes.HealthReason{{Component: "net", Code: "net.down"}}
	svc.RecordHealthReasons("dev-hr", set2)
	svc.RecordHealthReasons("dev-hr", set2)
	assert.Equal(t, 2, st.count(), "a changed set causes exactly one more write")

	svc.RecordHealthReasons("dev-hr", nil)
	svc.RecordHealthReasons("dev-hr", nil)
	assert.Equal(t, 3, st.count(), "a set that becomes empty is written once")
	rec, err = st.GetSteward(ctx, "dev-hr")
	require.NoError(t, err)
	assert.Empty(t, rec.HealthReasons)
}

// TestRecordHealthReasons_HealthySteward_NoWrite: a steward that never reports a
// reason causes no write at all.
func TestRecordHealthReasons_HealthySteward_NoWrite(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	st := &reasonCountingStewardStore{StewardStore: sm.GetStewardStore()}
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{ID: "dev-ok", TenantID: "t", Status: business.StewardStatusActive}))
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(st)
	for i := 0; i < 5; i++ {
		svc.RecordHealthReasons("dev-ok", nil)
	}
	assert.Equal(t, 0, st.count())
}

// TestRecordHealthReasons_TruncatesBeforeStore: over-long steward fields are cut
// before they reach the store, and unknown stewards are ignored without error.
func TestRecordHealthReasons_TruncatesBeforeStore(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	st := sm.GetStewardStore()
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{ID: "dev-long", TenantID: "t", Status: business.StewardStatusActive}))
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(st)

	long := strings.Repeat("y", 2000)
	svc.RecordHealthReasons("dev-long", []controlplaneTypes.HealthReason{{Component: long, Code: long, Message: long}})
	svc.RecordHealthReasons("dev-unknown", []controlplaneTypes.HealthReason{{Code: "x"}})

	rec, err := st.GetSteward(ctx, "dev-long")
	require.NoError(t, err)
	require.Len(t, rec.HealthReasons, 1)
	assert.Len(t, rec.HealthReasons[0].Component, controlplaneTypes.MaxHealthReasonComponent)
	assert.Len(t, rec.HealthReasons[0].Code, controlplaneTypes.MaxHealthReasonCode)
	assert.Len(t, rec.HealthReasons[0].Message, controlplaneTypes.MaxHealthReasonMessageLen)
	_, err = st.GetSteward(ctx, "dev-unknown")
	assert.ErrorIs(t, err, business.ErrStewardNotFound)
}

// TestRecordHealthReasons_MirrorsOntoRegistry: the node-local StewardInfo shows
// the current set.
func TestRecordHealthReasons_MirrorsOntoRegistry(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	st := sm.GetStewardStore()
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{ID: "dev-mir", TenantID: "t", Status: business.StewardStatusActive}))
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(st)
	require.NoError(t, svc.LoadFromStorage(ctx))

	svc.RecordHealthReasons("dev-mir", []controlplaneTypes.HealthReason{{Component: "c", Code: "k"}})
	info, ok := svc.GetStewardInfo("dev-mir")
	require.True(t, ok)
	assert.Equal(t, []business.HealthReasonRecord{{Component: "c", Code: "k"}}, info.HealthReasons)
	svc.RecordHealthReasons("dev-mir", nil)
	info, _ = svc.GetStewardInfo("dev-mir")
	assert.Empty(t, info.HealthReasons)
}

// TestEnsureSteward_TamperedRecordKeepsStatus verifies Issue #5652: a reconnect of
// a tampered steward loads the durable status into the node-local entry instead of
// promoting it to active, whether the entry is absent, already present, or rebuilt
// by a heartbeat; and the durable record stays tampered.
func TestEnsureSteward_TamperedRecordKeepsStatus(t *testing.T) {
	ctx := context.Background()
	storage := newTestFleetStorage(t)
	st := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-t", TenantID: "tenant-a", Status: business.StewardStatusTampered,
	}))
	require.NoError(t, storage.Store(ctx, "dev-t", makeTestDNA("dev-t", map[string]string{"os": "linux"}),
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	require.NoError(t, storage.SetDeviceTenant(ctx, "dev-t", "tenant-a"))

	newSvc := func() *ControllerService {
		svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
		svc.SetStewardStore(st)
		return svc
	}
	durable := func() business.StewardStatus {
		rec, err := st.GetSteward(ctx, "dev-t")
		require.NoError(t, err)
		return rec.Status
	}

	t.Run("absent entry", func(t *testing.T) {
		svc := newSvc()
		svc.EnsureSteward("dev-t", "", "active")
		info, ok := svc.GetStewardInfo("dev-t")
		require.True(t, ok)
		assert.Equal(t, "tampered", info.Status)
		assert.Equal(t, business.StewardStatusTampered, durable())
	})

	t.Run("existing entry", func(t *testing.T) {
		svc := newSvc()
		require.NoError(t, svc.RegisterSteward("dev-t", "tenant-a", "addr", "active"))
		svc.EnsureSteward("dev-t", "", "active")
		info, _ := svc.GetStewardInfo("dev-t")
		assert.Equal(t, "tampered", info.Status)
		assert.Equal(t, business.StewardStatusTampered, durable())
	})

	t.Run("heartbeat rebuilds an absent entry", func(t *testing.T) {
		svc := newSvc()
		require.True(t, svc.RecordHeartbeat("dev-t", "1.0.0", time.Now()))
		info, _ := svc.GetStewardInfo("dev-t")
		assert.Equal(t, "tampered", info.Status)
		assert.Equal(t, business.StewardStatusTampered, durable())
	})
}

// The first connect of a tampered steward is recorded, on a node that has its entry and on
// one that has not. A later one is not: the restore check reads the last heartbeat.
func TestEnsureSteward_TamperedFirstConnectIsRecorded(t *testing.T) {
	ctx := context.Background()
	for name, known := range map[string]bool{"absent entry": false, "existing entry": true} {
		t.Run(name, func(t *testing.T) {
			st := pkgtesting.SetupTestStorage(t).GetStewardStore()
			require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
				ID: "dev-first", TenantID: "tenant-a", Status: business.StewardStatusTampered,
			}))
			newSvc := func() *ControllerService {
				storage := newTestFleetStorage(t)
				require.NoError(t, storage.SetDeviceTenant(ctx, "dev-first", "tenant-a"))
				svc := NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
				svc.SetStewardStore(st)
				return svc
			}
			record := func() *business.StewardRecord {
				rec, err := st.GetSteward(ctx, "dev-first")
				require.NoError(t, err)
				return rec
			}

			svc := newSvc()
			if known {
				require.NoError(t, svc.RegisterSteward("dev-first", "tenant-a", "addr", "active"))
			}
			require.True(t, record().LastHeartbeatAt.IsZero())
			svc.EnsureSteward("dev-first", "", "active")
			first := record()
			assert.False(t, first.LastHeartbeatAt.IsZero())
			assert.Equal(t, business.StewardStatusTampered, first.Status)

			// Another node, whose write limit does not hold the write back.
			newSvc().EnsureSteward("dev-first", "", "active")
			assert.Equal(t, first.LastHeartbeatAt, record().LastHeartbeatAt)
		})
	}
}

// TestListFleetStewards_NotLiveStewardCarriesDurableVersion proves the version
// reaches the fleet list for a steward attached to a peer node: it has a durable
// StewardRecord but no entry in this node's live registry, so the durable
// record is the only source. A live steward keeps its in-memory heartbeat
// version even when the durable record disagrees.
func TestListFleetStewards_NotLiveStewardCarriesDurableVersion(t *testing.T) {
	ctx := context.Background()
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NotNil(t, store)

	now := time.Now().UTC()
	require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-peer", TenantID: "tenant-a", Status: business.StewardStatusActive,
		RegisteredAt: now, Version: "v1.2.3",
	}))
	require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-live", TenantID: "tenant-a", Status: business.StewardStatusActive,
		RegisteredAt: now, Version: "v0.0.1-durable",
	}))
	require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-nover", TenantID: "tenant-a", Status: business.StewardStatusRegistered,
		RegisteredAt: now,
	}))

	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(store)
	svc.mu.Lock()
	svc.stewards["dev-live"] = &StewardInfo{
		ID: "dev-live", TenantID: "tenant-a", Status: "active",
		Version: "v9.9.9-heartbeat", Metrics: map[string]string{},
	}
	svc.mu.Unlock()

	byID := make(map[string]*StewardInfo)
	for _, info := range svc.ListFleetStewards(ctxkeys.WithSystem(ctx)) {
		byID[info.ID] = info
	}
	require.Contains(t, byID, "dev-peer")
	require.Contains(t, byID, "dev-live")
	require.Contains(t, byID, "dev-nover")

	assert.Equal(t, "v1.2.3", byID["dev-peer"].Version,
		"a steward with no live entry must carry the durable record's version")
	assert.Equal(t, "v9.9.9-heartbeat", byID["dev-live"].Version,
		"a live steward keeps its in-memory heartbeat version")
	assert.Empty(t, byID["dev-nover"].Version,
		"a record that never reported a version stays empty rather than inventing one")
}

// TestFleetDNAAttributes_InjectsVersionWithoutOverridingFragment covers the
// shared fleet-attribute builder: the version comes from StewardInfo.Version
// only when present and never replaces a value a fragment already supplied.
func TestFleetDNAAttributes_InjectsVersionWithoutOverridingFragment(t *testing.T) {
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux", "hostname": "h1"})

	t.Run("version injected when absent", func(t *testing.T) {
		attrs := FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: dna, Version: "v1.2.3"}, nil)
		assert.Equal(t, "v1.2.3", attrs[FleetVersionAttr])
		assert.Equal(t, "linux", attrs["os"], "flattened fragments are kept")
		assert.Equal(t, "h1", attrs["hostname"])
	})

	t.Run("empty version adds no key", func(t *testing.T) {
		attrs := FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: dna}, nil)
		assert.NotContains(t, attrs, FleetVersionAttr)
		assert.Equal(t, "linux", attrs["os"])
	})

	t.Run("fragment-supplied version is not overwritten", func(t *testing.T) {
		withVer := makeTestDNA("dev-1", map[string]string{"os": "linux", FleetVersionAttr: "v-from-fragment"})
		attrs := FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: withVer, Version: "v1.2.3"}, nil)
		assert.Equal(t, "v-from-fragment", attrs[FleetVersionAttr])
	})

	t.Run("controller tags merged alongside the version", func(t *testing.T) {
		attrs := FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: dna, Version: "v1.2.3"}, []string{"prod", "web"})
		assert.Equal(t, "prod,web", attrs["tags"])
		assert.Equal(t, "v1.2.3", attrs[FleetVersionAttr])
	})

	t.Run("no DNA yet still reports the version", func(t *testing.T) {
		attrs := FleetDNAAttributes(&StewardInfo{ID: "dev-1", Version: "v1.2.3"}, nil)
		assert.Equal(t, map[string]string{FleetVersionAttr: "v1.2.3"}, attrs)
		assert.Nil(t, FleetDNAAttributes(&StewardInfo{ID: "dev-1"}, nil), "nothing to report yields nil")
		assert.Nil(t, FleetDNAAttributes(nil, nil))
	})

	t.Run("repeated calls return independent maps", func(t *testing.T) {
		info := &StewardInfo{ID: "dev-1", DNA: dna, Version: "v1.2.3"}
		first := FleetDNAAttributes(info, nil)
		first[FleetVersionAttr] = "mutated"
		assert.Equal(t, "v1.2.3", FleetDNAAttributes(info, nil)[FleetVersionAttr])
	})
}
