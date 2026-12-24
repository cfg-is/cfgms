// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package business_test — real-provider contract tests for StewardStore.
//
// This file deliberately diverges from every other *_test.go in this package.
// All other files use in-memory fixture doubles implementing the interface.
// This file requires the real provider implementations so that a new provider
// that fails the invariant is caught — an in-memory double written to pass
// would not catch a provider-layer bug.
//
// Direct pkg/storage/providers/* imports are allowlisted exclusively in files
// whose basename is providers_test.go by scripts/check-providers.sh:43. Any
// other filename here would fail make check-architecture.
package business_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/database"
	"github.com/cfgis/cfgms/pkg/storage/providers/flatfile"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// newContractFlatFileStewardStore returns a fresh FlatFileStewardStore backed
// by a temporary directory. The cleanup is registered on t.
func newContractFlatFileStewardStore(t *testing.T) business.StewardStore {
	t.Helper()
	store, err := flatfile.NewFlatFileStewardStore(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// newContractSQLiteStewardStore returns a fresh in-memory SQLiteStewardStore.
func newContractSQLiteStewardStore(t *testing.T) business.StewardStore {
	t.Helper()
	store, err := (&sqlite.SQLiteProvider{}).CreateStewardStore(map[string]interface{}{"path": ":memory:"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// newContractDatabaseStewardStoreOrSkip returns a live DatabaseStewardStore, or
// skips when PostgreSQL is not available (short mode, no password, or a failed
// connect/ping). Once the database answers a ping, a store-initialisation error
// fails the test. The skip is intentional: the database
// provider's own integration tests gate the PR merge, so skipping here on a
// machine without PostgreSQL is safe. The test must still pass in CI, where the
// merge-queue run has a real database and CFGMS_TEST_DB_PASSWORD is set.
func newContractDatabaseStewardStoreOrSkip(t *testing.T) business.StewardStore {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping database provider: short mode")
	}
	password := os.Getenv("CFGMS_TEST_DB_PASSWORD")
	if password == "" {
		t.Skip("CFGMS_TEST_DB_PASSWORD not set — skipping database provider for contract test")
	}
	port := 5432
	if portStr := os.Getenv("CFGMS_TEST_DB_PORT"); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil {
			port = p
		}
	}
	dsn := fmt.Sprintf("host=localhost port=%d dbname=cfgms_test user=cfgms_test password=%s sslmode=disable",
		port, password)
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("PostgreSQL not available for contract test: %v", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		t.Skipf("PostgreSQL not available for contract test: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := database.NewDatabaseStewardStore(db, map[string]interface{}{})
	if err != nil {
		// The database is reachable, so an init failure (e.g. a schema migration
		// error) is a real defect and must not be hidden by a skip.
		t.Fatalf("PostgreSQL reachable but database steward store failed to initialise: %v", err)
	}
	return store
}

// contractStewardRec returns a StewardRecord with sensible defaults.
func contractStewardRec(id, tenantID, deviceID string) *business.StewardRecord {
	return &business.StewardRecord{
		ID:        id,
		TenantID:  tenantID,
		Hostname:  "host-" + id,
		Platform:  "linux",
		Arch:      "amd64",
		Version:   "1.0.0",
		IPAddress: "10.0.0.1",
		Status:    business.StewardStatusRegistered,
		DeviceID:  deviceID,
	}
}

// assertStewardDeviceIDUniquePerTenant is the shared invariant body. It runs
// against whatever StewardStore the caller provides and asserts:
//
//   - A different steward in the same tenant claiming an already-held device_id
//     is rejected with ErrStewardDeviceIDConflict.
//   - The same device_id in a DIFFERENT tenant succeeds (cross-tenant namespacing).
//   - An empty DeviceID is exempt from the uniqueness constraint (multiple stewards
//     may have DeviceID == "").
//   - Re-registering the SAME steward returns the benign ErrStewardAlreadyExists,
//     not ErrStewardDeviceIDConflict, so idempotent retries remain safe.
//   - GetStewardByDeviceID is unambiguous after conflict rejection — the property
//     the revocation gate in handlers_registration_refresh.go depends on.
func assertStewardDeviceIDUniquePerTenant(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()

	// Use a unique suffix per call so that concurrent or repeated runs against a
	// live database (database provider) never collide.
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	devID := "contract-device-shared-1"
	tenantA := "contract-tenant-a-" + suffix
	tenantB := "contract-tenant-b-" + suffix
	firstID := "contract-steward-a-" + suffix
	secondID := "contract-steward-b-" + suffix
	otherID := "contract-steward-c-" + suffix
	blankAID := "contract-steward-blank-a-" + suffix
	blankBID := "contract-steward-blank-b-" + suffix

	// First steward claims devID in tenantA.
	first := contractStewardRec(firstID, tenantA, devID)
	require.NoError(t, store.RegisterSteward(ctx, first))

	// A different steward asserting the same device_id in the same tenant.
	second := contractStewardRec(secondID, tenantA, devID)
	err := store.RegisterSteward(ctx, second)
	require.Error(t, err, "a second steward must not take a device_id already held in the tenant")
	assert.ErrorIs(t, err, business.ErrStewardDeviceIDConflict,
		"the conflict must be ErrStewardDeviceIDConflict, not the benign ErrStewardAlreadyExists")

	// Cross-tenant: the same device_id in a different tenant is a separate namespace.
	other := contractStewardRec(otherID, tenantB, devID)
	assert.NoError(t, store.RegisterSteward(ctx, other),
		"same device_id under a different tenant must be allowed")

	// Empty DeviceID means "not yet asserted" and must not collide with itself.
	blankA := contractStewardRec(blankAID, tenantA, "")
	blankB := contractStewardRec(blankBID, tenantA, "")
	require.NoError(t, store.RegisterSteward(ctx, blankA))
	assert.NoError(t, store.RegisterSteward(ctx, blankB),
		"rows with empty DeviceID must be excluded from the uniqueness constraint")

	// Re-registering the SAME steward stays the benign ErrStewardAlreadyExists so
	// idempotent claim retries remain safe.
	dupSelf := contractStewardRec(firstID, tenantA, devID)
	selfErr := store.RegisterSteward(ctx, dupSelf)
	require.Error(t, selfErr)
	assert.ErrorIs(t, selfErr, business.ErrStewardAlreadyExists,
		"the same steward written twice must remain ErrStewardAlreadyExists")

	// GetStewardByDeviceID must be unambiguous within the tenant — the revocation
	// gate depends on this lookup returning exactly one record.
	got, getErr := store.GetStewardByDeviceID(ctx, devID)
	require.NoError(t, getErr)
	require.NotNil(t, got)
}

// TestStewardStoreContract_DeviceIDUniquePerTenant asserts tenant-scoped device_id
// uniqueness and is parametrized across all three StewardStore providers.
//
// A provider that does not enforce the invariant fails this test. The invariant is
// required because buildClaimResponse (features/controller/api/handlers_registration.go)
// uses a check-then-act sequence: two concurrent claims can both pass the
// GetStewardByDeviceID guard before either commits, and only the store-level
// backstop decides the winner (Issue #3403, Issue #3508).
func TestStewardStoreContract_DeviceIDUniquePerTenant(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		store := newContractFlatFileStewardStore(t)
		assertStewardDeviceIDUniquePerTenant(t, store)
	})
	t.Run("sqlite", func(t *testing.T) {
		store := newContractSQLiteStewardStore(t)
		assertStewardDeviceIDUniquePerTenant(t, store)
	})
	t.Run("database", func(t *testing.T) {
		store := newContractDatabaseStewardStoreOrSkip(t)
		assertStewardDeviceIDUniquePerTenant(t, store)
	})
}

// assertDeregisteredStewardReleasesDeviceID is the Issue #4534 contract: a
// decommissioned (deregistered) steward stops reserving its device_id, the device
// can enroll again under a new steward ID, lookups resolve to the live record, and
// the live record reserves the device as before.
func assertDeregisteredStewardReleasesDeviceID(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-release-" + suffix
	devID := fmt.Sprintf("%064x", time.Now().UnixNano())
	oldID, newID, thirdID := "steward-a-"+suffix, "steward-z-"+suffix, "steward-c-"+suffix

	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(oldID, tenant, devID)))
	require.NoError(t, store.DeregisterSteward(ctx, oldID))

	// The machine re-enrolls under a new ID. newID sorts AFTER oldID, so the
	// lookups below prove a live record wins over a deregistered one rather than
	// winning by ID order.
	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(newID, tenant, devID)),
		"a deregistered record must not block re-enrolling the same device")

	got, err := store.GetStewardByDeviceIDForTenant(ctx, devID, tenant)
	require.NoError(t, err)
	assert.Equal(t, newID, got.ID, "the tenant-scoped lookup resolves to the live record")
	got, err = store.GetStewardByDeviceID(ctx, devID)
	require.NoError(t, err)
	assert.Equal(t, newID, got.ID, "the unscoped lookup (registration refresh) resolves to the live record")

	old, err := store.GetSteward(ctx, oldID)
	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusDeregistered, old.Status)
	assert.Equal(t, devID, old.DeviceID, "the deregistered record keeps its device_id for history matching")

	err = store.RegisterSteward(ctx, contractStewardRec(thirdID, tenant, devID))
	require.Error(t, err)
	assert.ErrorIs(t, err, business.ErrStewardDeviceIDConflict, "the live record still reserves the device")
}

// TestStewardStoreContract_DeregisteredReleasesDeviceID runs the Issue #4534
// contract across all three StewardStore providers.
func TestStewardStoreContract_DeregisteredReleasesDeviceID(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		assertDeregisteredStewardReleasesDeviceID(t, newContractFlatFileStewardStore(t))
	})
	t.Run("sqlite", func(t *testing.T) {
		assertDeregisteredStewardReleasesDeviceID(t, newContractSQLiteStewardStore(t))
	})
	t.Run("database", func(t *testing.T) {
		assertDeregisteredStewardReleasesDeviceID(t, newContractDatabaseStewardStoreOrSkip(t))
	})
}

// assertHeartbeatEndsOnlyLost: a heartbeat moves a lost record to active and keeps
// every other status, whoever set it.
func assertHeartbeatEndsOnlyLost(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	for status, want := range map[business.StewardStatus]business.StewardStatus{
		business.StewardStatusLost:         business.StewardStatusActive,
		business.StewardStatusRegistered:   business.StewardStatusRegistered,
		business.StewardStatusActive:       business.StewardStatusActive,
		business.StewardStatusTampered:     business.StewardStatusTampered,
		business.StewardStatusDeregistered: business.StewardStatusDeregistered,
		business.StewardStatusRevoked:      business.StewardStatusRevoked,
		business.StewardStatusArchived:     business.StewardStatusArchived,
		business.StewardStatusDormant:      business.StewardStatusDormant,
	} {
		id := "steward-hb-" + string(status) + "-" + suffix
		require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id, "tenant-hb-"+suffix, "dev-hb-"+string(status)+"-"+suffix)))
		require.NoError(t, store.UpdateStewardStatus(ctx, id, status))
		require.NoError(t, store.UpdateHeartbeat(ctx, id, "v3.0.0"))
		got, err := store.GetSteward(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, want, got.Status, "status after a heartbeat of a %s steward", status)
		assert.Equal(t, "v3.0.0", got.Version)
	}
}

// TestStewardStoreContract_HeartbeatEndsOnlyLost runs the contract across all three
// StewardStore providers.
func TestStewardStoreContract_HeartbeatEndsOnlyLost(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) { assertHeartbeatEndsOnlyLost(t, newContractFlatFileStewardStore(t)) })
	t.Run("sqlite", func(t *testing.T) { assertHeartbeatEndsOnlyLost(t, newContractSQLiteStewardStore(t)) })
	t.Run("database", func(t *testing.T) { assertHeartbeatEndsOnlyLost(t, newContractDatabaseStewardStoreOrSkip(t)) })
}

// assertHealthReasonsRoundTrip is the Issue #5651 contract: SetHealthReasons is
// read back by GetSteward and by every list path, an empty set clears it, a
// fresh record has none, and an unknown steward reports ErrStewardNotFound.
func assertHealthReasonsRoundTrip(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-hr-" + suffix
	id := "steward-hr-" + suffix
	other := "steward-hr-other-" + suffix

	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id, tenant, "dev-hr-"+suffix)))
	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(other, tenant, "dev-hr2-"+suffix)))

	// A record with no field set reads back with no reasons.
	got, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Empty(t, got.HealthReasons)

	reasons := []business.HealthReasonRecord{
		{Component: "disk", Code: "disk.low", Message: "free space below 5%"},
		{Component: "module", Code: "module.failed"},
	}
	require.NoError(t, store.SetHealthReasons(ctx, id, reasons))

	find := func(list []*business.StewardRecord) *business.StewardRecord {
		for _, r := range list {
			if r.ID == id {
				return r
			}
		}
		return nil
	}
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, reasons, got.HealthReasons)

	all, err := store.ListStewards(ctx)
	require.NoError(t, err)
	require.NotNil(t, find(all))
	assert.Equal(t, reasons, find(all).HealthReasons)

	reg, err := store.ListStewardsByStatus(ctx, business.StewardStatusRegistered)
	require.NoError(t, err)
	require.NotNil(t, find(reg))
	assert.Equal(t, reasons, find(reg).HealthReasons)

	seen, err := store.GetStewardsSeen(ctx, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.NotNil(t, find(seen))
	assert.Equal(t, reasons, find(seen).HealthReasons)

	byDev, err := store.GetStewardByDeviceIDForTenant(ctx, "dev-hr-"+suffix, tenant)
	require.NoError(t, err)
	assert.Equal(t, reasons, byDev.HealthReasons)

	// The other steward is untouched.
	o, err := store.GetSteward(ctx, other)
	require.NoError(t, err)
	assert.Empty(t, o.HealthReasons)

	// Replace, not append.
	replacement := []business.HealthReasonRecord{{Component: "net", Code: "net.down", Message: "m"}}
	require.NoError(t, store.SetHealthReasons(ctx, id, replacement))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, replacement, got.HealthReasons)

	// An empty set clears.
	require.NoError(t, store.SetHealthReasons(ctx, id, nil))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Empty(t, got.HealthReasons)
	all, err = store.ListStewards(ctx)
	require.NoError(t, err)
	assert.Empty(t, find(all).HealthReasons)

	assert.ErrorIs(t, store.SetHealthReasons(ctx, "ghost-"+suffix, reasons), business.ErrStewardNotFound)
}

func TestStewardStoreContract_HealthReasons(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		assertHealthReasonsRoundTrip(t, newContractFlatFileStewardStore(t))
	})
	t.Run("sqlite", func(t *testing.T) {
		assertHealthReasonsRoundTrip(t, newContractSQLiteStewardStore(t))
	})
	t.Run("database", func(t *testing.T) {
		assertHealthReasonsRoundTrip(t, newContractDatabaseStewardStoreOrSkip(t))
	})
}

// assertLauncherIdentityRoundTrip is the launcher identity contract:
// SetLauncherIdentity is read back by GetSteward and by every list path, it
// replaces the pair (an empty member clears that member), it leaves the
// heartbeat timestamps, the version and other records alone, RegisterSteward
// persists a pair given at registration, the change status and the declared
// version with its placement state and error travel with it, and an unknown
// steward reports ErrStewardNotFound.
func assertLauncherIdentityRoundTrip(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-li-" + suffix
	id := "steward-li-" + suffix
	other := "steward-li-other-" + suffix
	sum := strings.Repeat("ab", 32)

	rec := contractStewardRec(id, tenant, "dev-li-"+suffix)
	rec.Version = "v2.0.0"
	require.NoError(t, store.RegisterSteward(ctx, rec))
	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(other, tenant, "dev-li2-"+suffix)))

	// A record with no launcher reported reads back empty.
	got, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Empty(t, got.LauncherVersion)
	assert.Empty(t, got.LauncherSHA256)
	before := got.LastHeartbeatAt

	require.NoError(t, store.SetLauncherIdentity(ctx, id, launcherReport("v1.4.0", sum, "", "")))

	find := func(list []*business.StewardRecord) *business.StewardRecord {
		for _, r := range list {
			if r.ID == id {
				return r
			}
		}
		return nil
	}
	check := func(r *business.StewardRecord, wantVersion, wantSum string) {
		t.Helper()
		require.NotNil(t, r)
		assert.Equal(t, wantVersion, r.LauncherVersion)
		assert.Equal(t, wantSum, r.LauncherSHA256)
	}

	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	check(got, "v1.4.0", sum)
	assert.Equal(t, "v2.0.0", got.Version, "the steward version is untouched")
	assert.Equal(t, before, got.LastHeartbeatAt, "the heartbeat timestamp is untouched")

	all, err := store.ListStewards(ctx)
	require.NoError(t, err)
	check(find(all), "v1.4.0", sum)

	reg, err := store.ListStewardsByStatus(ctx, business.StewardStatusRegistered)
	require.NoError(t, err)
	check(find(reg), "v1.4.0", sum)

	seen, err := store.GetStewardsSeen(ctx, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	check(find(seen), "v1.4.0", sum)

	byDev, err := store.GetStewardByDeviceIDForTenant(ctx, "dev-li-"+suffix, tenant)
	require.NoError(t, err)
	check(byDev, "v1.4.0", sum)

	byDevAny, err := store.GetStewardByDeviceID(ctx, "dev-li-"+suffix)
	require.NoError(t, err)
	check(byDevAny, "v1.4.0", sum)

	// A heartbeat keeps the launcher identity.
	require.NoError(t, store.UpdateHeartbeat(ctx, id, "v2.0.1"))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	check(got, "v1.4.0", sum)

	// The other steward is untouched.
	o, err := store.GetSteward(ctx, other)
	require.NoError(t, err)
	check(o, "", "")

	// The pair is replaced as a unit: a launcher too old to report a version.
	other64 := strings.Repeat("cd", 32)
	require.NoError(t, store.SetLauncherIdentity(ctx, id, launcherReport("", other64, "", "")))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	check(got, "", other64)

	// A pair given at registration is persisted.
	withPair := contractStewardRec("steward-li-reg-"+suffix, tenant, "dev-li3-"+suffix)
	withPair.LauncherVersion, withPair.LauncherSHA256 = "v1.5.0", sum
	require.NoError(t, store.RegisterSteward(ctx, withPair))
	got, err = store.GetSteward(ctx, withPair.ID)
	require.NoError(t, err)
	check(got, "v1.5.0", sum)

	// The launcher change status travels with the pair, reads back through every
	// read path, and is replaced as part of the set. A record that never had one
	// reads back empty (checked above for the other steward).
	require.NoError(t, store.SetLauncherIdentity(ctx, id, launcherReport("v1.4.0", sum, "pending", "v1.5.0")))
	checkChange := func(r *business.StewardRecord, wantState, wantVersion string) {
		t.Helper()
		require.NotNil(t, r)
		assert.Equal(t, wantState, r.LauncherChangeState)
		assert.Equal(t, wantVersion, r.LauncherChangeVersion)
	}
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	check(got, "v1.4.0", sum)
	checkChange(got, "pending", "v1.5.0")
	all, err = store.ListStewards(ctx)
	require.NoError(t, err)
	checkChange(find(all), "pending", "v1.5.0")
	byDev, err = store.GetStewardByDeviceID(ctx, "dev-li-"+suffix)
	require.NoError(t, err)
	checkChange(byDev, "pending", "v1.5.0")
	o, err = store.GetSteward(ctx, other)
	require.NoError(t, err)
	checkChange(o, "", "")

	require.NoError(t, store.SetLauncherIdentity(ctx, id, launcherReport("v1.5.0", sum, "rolled_back", "v1.5.0")))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	check(got, "v1.5.0", sum)
	checkChange(got, "rolled_back", "v1.5.0")

	require.NoError(t, store.SetLauncherIdentity(ctx, id, launcherReport("v1.5.0", sum, "", "")))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	checkChange(got, "", "")

	// A change status given at registration is persisted.
	withChange := contractStewardRec("steward-li-chg-"+suffix, tenant, "dev-li4-"+suffix)
	withChange.LauncherChangeState, withChange.LauncherChangeVersion = "committed", "v1.6.0"
	require.NoError(t, store.RegisterSteward(ctx, withChange))
	got, err = store.GetSteward(ctx, withChange.ID)
	require.NoError(t, err)
	checkChange(got, "committed", "v1.6.0")

	// The declared launcher version and its placement state and error travel
	// with the rest of the report, read back through every read path and are
	// replaced as part of the set; the change status and identity are kept by
	// the caller passing them again.
	failed := business.LauncherReport{
		LauncherVersion: "v1.5.0", LauncherSHA256: sum,
		LauncherChangeState: "rolled_back", LauncherChangeVersion: "v1.6.0",
		LauncherDeclaredVersion: "v1.6.0", LauncherPlacementState: "failed",
		LauncherPlacementError: "no launcher guard can run: no systemd unit directory",
	}
	require.NoError(t, store.SetLauncherIdentity(ctx, id, failed))
	checkPlacement := func(r *business.StewardRecord, want business.LauncherReport) {
		t.Helper()
		require.NotNil(t, r)
		assert.Equal(t, want, business.LauncherReportOf(r))
	}
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	checkPlacement(got, failed)
	all, err = store.ListStewards(ctx)
	require.NoError(t, err)
	checkPlacement(find(all), failed)
	reg, err = store.ListStewardsByStatus(ctx, business.StewardStatusRegistered)
	require.NoError(t, err)
	checkPlacement(find(reg), failed)
	seen, err = store.GetStewardsSeen(ctx, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	checkPlacement(find(seen), failed)
	byDev, err = store.GetStewardByDeviceIDForTenant(ctx, "dev-li-"+suffix, tenant)
	require.NoError(t, err)
	checkPlacement(byDev, failed)
	byDevAny, err = store.GetStewardByDeviceID(ctx, "dev-li-"+suffix)
	require.NoError(t, err)
	checkPlacement(byDevAny, failed)
	o, err = store.GetSteward(ctx, other)
	require.NoError(t, err)
	assert.Empty(t, o.LauncherDeclaredVersion)
	assert.Empty(t, o.LauncherPlacementState)
	assert.Empty(t, o.LauncherPlacementError)

	// A heartbeat keeps the placement report.
	require.NoError(t, store.UpdateHeartbeat(ctx, id, "v2.0.2"))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	checkPlacement(got, failed)

	none := failed
	none.LauncherDeclaredVersion, none.LauncherPlacementState, none.LauncherPlacementError = "", "none", ""
	require.NoError(t, store.SetLauncherIdentity(ctx, id, none))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	checkPlacement(got, none)

	// A placement report given at registration is persisted.
	withPlacement := contractStewardRec("steward-li-plc-"+suffix, tenant, "dev-li5-"+suffix)
	withPlacement.LauncherDeclaredVersion, withPlacement.LauncherPlacementState = "v1.7.0", "ok"
	require.NoError(t, store.RegisterSteward(ctx, withPlacement))
	got, err = store.GetSteward(ctx, withPlacement.ID)
	require.NoError(t, err)
	assert.Equal(t, "v1.7.0", got.LauncherDeclaredVersion)
	assert.Equal(t, "ok", got.LauncherPlacementState)
	assert.Empty(t, got.LauncherPlacementError)

	assert.ErrorIs(t, store.SetLauncherIdentity(ctx, "ghost-"+suffix, launcherReport("v1", sum, "", "")), business.ErrStewardNotFound)
}

// launcherReport is a launcher report with no declared version or placement
// state.
func launcherReport(launcherVersion, launcherSHA256, changeState, changeVersion string) business.LauncherReport {
	return business.LauncherReport{
		LauncherVersion: launcherVersion, LauncherSHA256: launcherSHA256,
		LauncherChangeState: changeState, LauncherChangeVersion: changeVersion,
	}
}

func TestStewardStoreContract_LauncherIdentity(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		assertLauncherIdentityRoundTrip(t, newContractFlatFileStewardStore(t))
	})
	t.Run("sqlite", func(t *testing.T) {
		assertLauncherIdentityRoundTrip(t, newContractSQLiteStewardStore(t))
	})
	t.Run("database", func(t *testing.T) {
		assertLauncherIdentityRoundTrip(t, newContractDatabaseStewardStoreOrSkip(t))
	})
}

// assertRebindStewardIdentityIf is the Issue #5722 contract: the compare-and-swap
// rebind applies only while the stored identity key equals the expected old key,
// reports ErrIdentityKeyChanged otherwise without changing anything, lets exactly
// one of several concurrent callers holding the same expected key win, and
// reports ErrStewardNotFound for an unknown steward like RebindStewardIdentity.
func assertRebindStewardIdentityIf(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-cas-" + suffix
	id := "steward-cas-" + suffix
	oldKey := []byte("key-old-" + suffix)

	rec := contractStewardRec(id, tenant, "dev-old-"+suffix)
	rec.IdentityKeyPub, rec.KeyProtectionLevel = oldKey, "file"
	require.NoError(t, store.RegisterSteward(ctx, rec))
	require.NoError(t, store.SetStewardProvenance(ctx, id, `{"machine_id":"m1"}`))

	// Wrong expected key: ErrIdentityKeyChanged and nothing changes.
	err := store.RebindStewardIdentityIf(ctx, id, []byte("not-the-key"), "dev-x-"+suffix, []byte("key-x"), "tpm", "ecdsa-p256")
	require.ErrorIs(t, err, business.ErrIdentityKeyChanged)
	got, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "dev-old-"+suffix, got.DeviceID)
	assert.Equal(t, oldKey, got.IdentityKeyPub)
	assert.Equal(t, "file", got.KeyProtectionLevel)
	assert.JSONEq(t, `{"machine_id":"m1"}`, got.LastProvenanceJSON)

	// Correct expected key: succeeds, stores the new fields and clears provenance.
	newKey := []byte("key-new-" + suffix)
	require.NoError(t, store.RebindStewardIdentityIf(ctx, id, oldKey, "dev-new-"+suffix, newKey, "tpm", "ecdsa-p256"))
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "dev-new-"+suffix, got.DeviceID)
	assert.Equal(t, newKey, got.IdentityKeyPub)
	assert.Equal(t, "tpm", got.KeyProtectionLevel)
	assert.Equal(t, "ecdsa-p256", got.KeyAlgorithm)
	assert.Empty(t, got.LastProvenanceJSON)

	// Replaying the old expected key now fails.
	err = store.RebindStewardIdentityIf(ctx, id, oldKey, "dev-again-"+suffix, []byte("k3"), "file", "")
	assert.ErrorIs(t, err, business.ErrIdentityKeyChanged)

	// Unknown steward: same error as RebindStewardIdentity.
	err = store.RebindStewardIdentityIf(ctx, "ghost-"+suffix, oldKey, "dev-z", []byte("k"), "file", "")
	assert.ErrorIs(t, err, business.ErrStewardNotFound)
	err = store.RebindStewardIdentity(ctx, "ghost-"+suffix, "dev-z", []byte("k"), "file", "")
	assert.ErrorIs(t, err, business.ErrStewardNotFound)

	// Concurrent rebinds from the same expected key: exactly one wins.
	const racers = 8
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = store.RebindStewardIdentityIf(ctx, id, newKey, fmt.Sprintf("dev-race-%d-%s", i, suffix), []byte(fmt.Sprintf("key-race-%d", i)), "file", "")
		}(i)
	}
	wg.Wait()
	wins := 0
	for _, e := range errs {
		if e == nil {
			wins++
			continue
		}
		assert.ErrorIs(t, e, business.ErrIdentityKeyChanged)
	}
	assert.Equal(t, 1, wins, "exactly one concurrent rebind may win")
}

// TestStewardStoreContract_RebindStewardIdentityIf runs the Issue #5722
// contract across all three StewardStore providers.
func TestStewardStoreContract_RebindStewardIdentityIf(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		assertRebindStewardIdentityIf(t, newContractFlatFileStewardStore(t))
	})
	t.Run("sqlite", func(t *testing.T) {
		assertRebindStewardIdentityIf(t, newContractSQLiteStewardStore(t))
	})
	t.Run("database", func(t *testing.T) {
		assertRebindStewardIdentityIf(t, newContractDatabaseStewardStoreOrSkip(t))
	})
}

// moveAfter moves the steward once the clock has passed the last recorded move,
// so that two moves never carry the same time.
func moveAfter(t *testing.T, store business.StewardStore, id, from, to string) {
	t.Helper()
	ctx := context.Background()
	rec, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	if n := len(rec.TenantMoves); n > 0 {
		for !time.Now().After(rec.TenantMoves[n-1].At) {
			time.Sleep(time.Millisecond)
		}
	}
	require.NoError(t, store.UpdateStewardTenant(ctx, id, from, to))
}

// assertStewardTenantMoves is the tenant history contract: every applied move is
// recorded with its time, a refused or empty move is not, every read path returns
// the history, and no other write changes it.
func assertStewardTenantMoves(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	id, dev := "steward-mv-"+suffix, "dev-mv-"+suffix
	a, b, c := "tenant-a-"+suffix, "tenant-b-"+suffix, "tenant-c-"+suffix

	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id, a, dev)))
	got, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Empty(t, got.TenantMoves)

	start := time.Now()
	moveAfter(t, store, id, a, b)
	moveAfter(t, store, id, b, c)

	// A lost compare-and-swap, a move to the same tenant and an unknown steward.
	assert.ErrorIs(t, store.UpdateStewardTenant(ctx, id, a, b), business.ErrStewardNotFound)
	require.NoError(t, store.UpdateStewardTenant(ctx, id, c, c))
	assert.ErrorIs(t, store.UpdateStewardTenant(ctx, "ghost-"+suffix, a, b), business.ErrStewardNotFound)

	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	want := got.TenantMoves
	require.Len(t, want, 2)
	assert.Equal(t, a, want[0].FromTenantID)
	assert.Equal(t, b, want[1].FromTenantID)
	assert.False(t, want[0].At.Before(start.Add(-time.Second)))
	assert.False(t, want[1].At.After(time.Now()))
	assert.Equal(t, c, got.TenantID)
	assert.Equal(t, a, got.TenantAt(want[0].At.Add(-time.Nanosecond)))
	assert.Equal(t, b, got.TenantAt(want[0].At))
	assert.Equal(t, c, got.TenantAt(want[1].At))

	// Every other writer of the record keeps the history.
	require.NoError(t, store.UpdateHeartbeat(ctx, id, "2.0.0"))
	require.NoError(t, store.UpdateStewardStatus(ctx, id, business.StewardStatusActive))
	_, err = store.TransitionStewardStatus(ctx, id, business.StewardStatusLost, business.StewardStatusActive)
	require.NoError(t, err)
	require.NoError(t, store.SetStewardHidden(ctx, id, true))
	require.NoError(t, store.SetHealthReasons(ctx, id, []business.HealthReasonRecord{{Component: "disk", Code: "disk.low"}}))
	require.NoError(t, store.SetLauncherIdentity(ctx, id, launcherReport("v1", "", "", "")))
	require.NoError(t, store.ResetCapabilities(ctx, id, "conn"))
	_, err = store.DeclareCapabilities(ctx, id, "conn", business.StewardCapabilityRecord{})
	require.NoError(t, err)
	require.NoError(t, store.SetStewardProvenance(ctx, id, `{"machine_id":"m"}`))
	require.NoError(t, store.RebindStewardIdentity(ctx, id, dev, []byte("k1"), "file", ""))
	require.NoError(t, store.RebindStewardIdentityIf(ctx, id, []byte("k1"), dev, []byte("k2"), "file", ""))
	assert.ErrorIs(t, store.RegisterSteward(ctx, contractStewardRec(id, a, dev)), business.ErrStewardAlreadyExists)

	check := func(path string, recs ...*business.StewardRecord) {
		t.Helper()
		for _, r := range recs {
			if r.ID == id {
				assert.Equal(t, c, r.TenantID, path)
				assert.Equal(t, want, r.TenantMoves, path)
				return
			}
		}
		assert.Fail(t, "steward not returned", path)
	}
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	check("GetSteward", got)
	got, err = store.GetStewardByDeviceID(ctx, dev)
	require.NoError(t, err)
	check("GetStewardByDeviceID", got)
	got, err = store.GetStewardByDeviceIDForTenant(ctx, dev, c)
	require.NoError(t, err)
	check("GetStewardByDeviceIDForTenant", got)
	list, err := store.ListStewards(ctx)
	require.NoError(t, err)
	check("ListStewards", list...)
	list, err = store.ListStewardsByStatus(ctx, business.StewardStatusLost)
	require.NoError(t, err)
	check("ListStewardsByStatus", list...)
	list, err = store.GetStewardsSeen(ctx, start.Add(-time.Hour))
	require.NoError(t, err)
	check("GetStewardsSeen", list...)

	// A storage migration copies a record with RegisterSteward.
	carried := contractStewardRec("steward-mv-copy-"+suffix, c, "dev-mv-copy-"+suffix)
	carried.TenantMoves = want
	require.NoError(t, store.RegisterSteward(ctx, carried))
	got, err = store.GetSteward(ctx, carried.ID)
	require.NoError(t, err)
	assert.Equal(t, want, got.TenantMoves)

	// Concurrent moves from one tenant: one wins and only that one is recorded.
	const racers = 8
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = store.UpdateStewardTenant(ctx, id, c, fmt.Sprintf("tenant-race-%d-%s", i, suffix))
		}(i)
	}
	wg.Wait()
	winner := ""
	for i, e := range errs {
		if e == nil {
			assert.Empty(t, winner, "exactly one concurrent move may win")
			winner = fmt.Sprintf("tenant-race-%d-%s", i, suffix)
			continue
		}
		assert.ErrorIs(t, e, business.ErrStewardNotFound)
	}
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, winner, got.TenantID)
	require.Len(t, got.TenantMoves, 3)
	assert.Equal(t, want, got.TenantMoves[:2])
	assert.Equal(t, c, got.TenantMoves[2].FromTenantID)
}

func TestStewardStoreContract_TenantMoves(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		assertStewardTenantMoves(t, newContractFlatFileStewardStore(t))
	})
	t.Run("sqlite", func(t *testing.T) {
		assertStewardTenantMoves(t, newContractSQLiteStewardStore(t))
	})
	t.Run("database", func(t *testing.T) {
		assertStewardTenantMoves(t, newContractDatabaseStewardStoreOrSkip(t))
	})
}

// ---------------------------------------------------------------------------
// AuditStore.AppendChainedEntry contract (Issue #3754)
// ---------------------------------------------------------------------------

// newContractFlatFileAuditStore returns a fresh FlatFileAuditStore backed by a
// temporary directory.
func newContractFlatFileAuditStore(t *testing.T) business.AuditStore {
	t.Helper()
	store, err := flatfile.NewFlatFileAuditStore(t.TempDir(), 90)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// newContractSQLiteAuditStore returns a fresh in-memory SQLiteAuditStore.
func newContractSQLiteAuditStore(t *testing.T) business.AuditStore {
	t.Helper()
	store, err := (&sqlite.SQLiteProvider{}).CreateAuditStore(map[string]interface{}{"path": ":memory:"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// newContractDatabaseAuditStoreOrSkip returns a live DatabaseAuditStore, or skips
// when PostgreSQL is not available. A store-initialisation failure against a
// reachable database fails the test — see newContractDatabaseStewardStoreOrSkip.
func newContractDatabaseAuditStoreOrSkip(t *testing.T) business.AuditStore {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping database provider: short mode")
	}
	password := os.Getenv("CFGMS_TEST_DB_PASSWORD")
	if password == "" {
		t.Skip("CFGMS_TEST_DB_PASSWORD not set — skipping database provider for contract test")
	}
	port := 5432
	if portStr := os.Getenv("CFGMS_TEST_DB_PORT"); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil {
			port = p
		}
	}
	dsn := fmt.Sprintf("host=localhost port=%d dbname=cfgms_test user=cfgms_test password=%s sslmode=disable",
		port, password)
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("PostgreSQL not available for contract test: %v", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		t.Skipf("PostgreSQL not available for contract test: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := database.NewDatabaseAuditStore(db, map[string]interface{}{})
	if err != nil {
		// The database is reachable, so an init failure (e.g. a schema migration
		// error) is a real defect and must not be hidden by a skip.
		t.Fatalf("PostgreSQL reachable but database audit store failed to initialise: %v", err)
	}
	return store
}

// contractAuditEntry returns an AuditEntry with every AppendChainedEntry-required
// field set. Chain fields (SequenceNumber, PreviousChecksum, Checksum) are
// deliberately left zero — the story's core contract is that the store, not the
// caller, assigns them.
func contractAuditEntry(id, action, resourceID string) *business.AuditEntry {
	return &business.AuditEntry{
		ID:           id,
		Timestamp:    time.Now().UTC(),
		EventType:    business.AuditEventConfiguration,
		Action:       action,
		UserID:       "contract-user",
		UserType:     business.AuditUserTypeHuman,
		ResourceType: "contract-resource",
		ResourceID:   resourceID,
		Result:       business.AuditResultSuccess,
		Severity:     business.AuditSeverityMedium,
		Source:       "contract-test",
		Version:      "1.0",
	}
}

// contractChecksum is a deterministic stand-in for audit.Manager's HMAC checksum.
// Its output depends on SequenceNumber and PreviousChecksum, so asserting on it
// proves AppendChainedEntry invokes computeChecksum AFTER assigning those fields,
// not before — the interface's other hard requirement (checksums come from the
// manager's key, not the store, so the store can never compute Checksum itself).
func contractChecksum(e *business.AuditEntry) string {
	// Hashed to a fixed 64 hex characters so the value fits the checksum
	// varchar(64) column on PostgreSQL.
	sum := sha256.Sum256([]byte(fmt.Sprintf("chk-%d-%s-%s", e.SequenceNumber, e.PreviousChecksum, e.ID)))
	return hex.EncodeToString(sum[:])
}

// assertAuditChainAppendGapFreeAndLinked is the shared invariant body for
// AppendChainedEntry, run against every AuditStore provider. It asserts:
//   - Sequential appends for one tenant receive SequenceNumbers 1..N, no gaps.
//   - Each entry's PreviousChecksum equals the prior entry's Checksum.
//   - computeChecksum runs after SequenceNumber/PreviousChecksum are assigned.
//   - A different tenant's chain starts at SequenceNumber 1 independently
//     (tenant isolation — the story's chain-head lock must be per-tenant).
//   - entry.TenantID is set to the tenantID argument.
//   - The assignment is durably persisted, not just mutated on the caller's
//     pointer, verified via a GetLastAuditEntry round trip.
func assertAuditChainAppendGapFreeAndLinked(t *testing.T, store business.AuditStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA := "contract-audit-tenant-a-" + suffix
	tenantB := "contract-audit-tenant-b-" + suffix

	const n = 5
	var checksums []string
	for i := 0; i < n; i++ {
		entry := contractAuditEntry(fmt.Sprintf("contract-entry-a-%s-%d", suffix, i), "contract_action", fmt.Sprintf("res-%d", i))
		require.NoError(t, store.AppendChainedEntry(ctx, tenantA, entry, contractChecksum))

		assert.Equal(t, uint64(i+1), entry.SequenceNumber, "entry %d must get SequenceNumber %d", i, i+1)
		assert.Equal(t, tenantA, entry.TenantID, "AppendChainedEntry must set entry.TenantID to the tenantID argument")
		if i == 0 {
			assert.Empty(t, entry.PreviousChecksum, "first entry in a tenant's chain must have empty PreviousChecksum")
		} else {
			assert.Equal(t, checksums[i-1], entry.PreviousChecksum,
				"entry %d PreviousChecksum must equal entry %d's Checksum", i, i-1)
		}
		assert.Equal(t, contractChecksum(entry), entry.Checksum,
			"Checksum must be computeChecksum's output, called after sequence assignment")
		checksums = append(checksums, entry.Checksum)
	}

	// Tenant isolation: a different tenant's chain starts at 1 independently.
	otherEntry := contractAuditEntry("contract-entry-b-"+suffix, "contract_action", "res-other")
	require.NoError(t, store.AppendChainedEntry(ctx, tenantB, otherEntry, contractChecksum))
	assert.Equal(t, uint64(1), otherEntry.SequenceNumber, "a different tenant's chain must start at SequenceNumber 1")
	assert.Empty(t, otherEntry.PreviousChecksum, "a different tenant's first entry must have empty PreviousChecksum")

	// Round-trip through GetLastAuditEntry to prove the assignment was durably
	// persisted, not just mutated on the caller's pointer.
	last, err := store.GetLastAuditEntry(ctx, tenantA)
	require.NoError(t, err)
	require.NotNil(t, last)
	assert.Equal(t, uint64(n), last.SequenceNumber)
	assert.Equal(t, checksums[n-1], last.Checksum)
}

// TestAuditStoreContract_AppendChainedEntry is parametrized across all three
// AuditStore providers per CLAUDE.md's central-provider testing rule: a new
// provider (or a regression in an existing one) that fails to serialize chain
// assignment correctly fails this test.
func TestAuditStoreContract_AppendChainedEntry(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		store := newContractFlatFileAuditStore(t)
		assertAuditChainAppendGapFreeAndLinked(t, store)
	})
	t.Run("sqlite", func(t *testing.T) {
		store := newContractSQLiteAuditStore(t)
		assertAuditChainAppendGapFreeAndLinked(t, store)
	})
	t.Run("database", func(t *testing.T) {
		store := newContractDatabaseAuditStoreOrSkip(t)
		assertAuditChainAppendGapFreeAndLinked(t, store)
	})
}

// TestTriggerStoreContract_ConfigUpgrade runs the shared TriggerConfigUpgradeStore
// contract against every provider that has a trigger store.
func TestTriggerStoreContract_ConfigUpgrade(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		store, err := (&sqlite.SQLiteProvider{}).CreateTriggerStore(map[string]interface{}{"path": ":memory:"})
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		allowed, err := store.(business.TriggerConfigUpgradeStore).SealedConfigAllowed(context.Background())
		require.NoError(t, err)
		assert.True(t, allowed, "one controller owns the database")
		business.TriggerConfigUpgradeStoreContract(t, store)
	})
	t.Run("database", func(t *testing.T) {
		business.TriggerConfigUpgradeStoreContract(t, newContractDatabaseTriggerStoreOrSkip(t))
	})
}

// newContractDatabaseTriggerStoreOrSkip returns a trigger store that the database
// provider opened, or skips as newContractDatabaseStewardStoreOrSkip does. The store
// answers from the schema version record, which only the provider creates.
func newContractDatabaseTriggerStoreOrSkip(t *testing.T) business.TriggerStore {
	t.Helper()
	newContractDatabaseStewardStoreOrSkip(t)
	port := 5432
	if p, err := strconv.Atoi(os.Getenv("CFGMS_TEST_DB_PORT")); err == nil {
		port = p
	}
	provider := &database.DatabaseProvider{}
	t.Cleanup(func() { _ = provider.Close() })
	store, err := provider.CreateTriggerStore(map[string]interface{}{
		"host": "localhost", "port": port, "database": "cfgms_test", "username": "cfgms_test",
		"password": os.Getenv("CFGMS_TEST_DB_PASSWORD"), "sslmode": "disable",
	})
	require.NoError(t, err)
	return store
}
