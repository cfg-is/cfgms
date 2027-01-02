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
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/audit"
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

// assertRecordConnectionFailure is the RecordConnectionFailure contract: it replaces the
// reason set of a registered steward with no heartbeat, At round trips, every other state
// refuses it without a write, and an unknown steward reports ErrStewardNotFound.
func assertRecordConnectionFailure(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-cf-" + suffix
	register := func(name string) string {
		id := "steward-cf-" + name + "-" + suffix
		require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id, tenant, "dev-cf-"+name+"-"+suffix)))
		return id
	}
	failure := func(code string, at time.Time) business.HealthReasonRecord {
		return business.HealthReasonRecord{Component: "control_connection", Code: code, Message: "message of " + code, At: at}
	}
	first := failure("connection.no_answer", time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	second := failure("connection.refused", first.At.Add(time.Minute))

	id := register("never")
	require.NoError(t, store.SetHealthReasons(ctx, id, []business.HealthReasonRecord{{Component: "disk", Code: "disk.low"}}))
	before, err := store.GetSteward(ctx, id)
	require.NoError(t, err)

	for _, reason := range []business.HealthReasonRecord{first, second} {
		applied, err := store.RecordConnectionFailure(ctx, id, reason)
		require.NoError(t, err)
		assert.True(t, applied)
		got, err := store.GetSteward(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, []business.HealthReasonRecord{reason}, got.HealthReasons)
		assert.Equal(t, before.Status, got.Status)
		assert.Equal(t, before.LastSeen, got.LastSeen)
		assert.True(t, got.LastHeartbeatAt.IsZero())
	}

	refused := map[string]string{}
	heard := register("heard")
	require.NoError(t, store.UpdateHeartbeat(ctx, heard, ""))
	refused["heartbeat recorded"] = heard
	for _, status := range []business.StewardStatus{
		business.StewardStatusActive, business.StewardStatusLost,
		business.StewardStatusTampered, business.StewardStatusDeregistered, business.StewardStatusRevoked,
	} {
		other := register(string(status))
		require.NoError(t, store.UpdateStewardStatus(ctx, other, status))
		refused[string(status)] = other
	}
	for name, refusedID := range refused {
		was, err := store.GetSteward(ctx, refusedID)
		require.NoError(t, err)
		applied, err := store.RecordConnectionFailure(ctx, refusedID, first)
		require.NoError(t, err, name)
		assert.False(t, applied, name)
		now, err := store.GetSteward(ctx, refusedID)
		require.NoError(t, err)
		assert.Equal(t, was.HealthReasons, now.HealthReasons, name)
	}

	applied, err := store.RecordConnectionFailure(ctx, "steward-cf-unknown-"+suffix, first)
	assert.ErrorIs(t, err, business.ErrStewardNotFound)
	assert.False(t, applied)
}

func TestStewardStoreContract_RecordConnectionFailure(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		assertRecordConnectionFailure(t, newContractFlatFileStewardStore(t))
	})
	t.Run("sqlite", func(t *testing.T) {
		assertRecordConnectionFailure(t, newContractSQLiteStewardStore(t))
	})
	t.Run("database", func(t *testing.T) {
		assertRecordConnectionFailure(t, newContractDatabaseStewardStoreOrSkip(t))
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

// assertStewardRunRoundTrip is the last run contract: RecordRun is read back by
// GetSteward and by every list path and changes nothing else on the record, a
// later report replaces it, an older report is refused while the stored one was
// received less than 10 minutes before and applies after that, RegisterSteward
// persists a result, UpdateStewardTenant strips its details, a report after it keeps
// them only for a configuration of the new tenant, and an unknown
// steward reports ErrStewardNotFound.
func assertStewardRunRoundTrip(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-run-" + suffix
	id := "steward-run-" + suffix
	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id, tenant, "dev-run-"+suffix)))

	before, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Nil(t, before.LastRun)

	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	failed := business.StewardRunResult{
		ReportedAt: base, ReceivedAt: base.Add(time.Second), ConfigVersion: "v7", Status: "ERROR",
		NotApplied:        []business.StewardResourceNotApplied{{Resource: "motd", Module: "file", Reason: "no such directory"}},
		NotAppliedOmitted: 3, TenantID: tenant,
	}
	record := func(run business.StewardRunResult) bool {
		run.ConfigID = business.StewardConfigID(tenant, "c0")
		applied, err := store.RecordRun(ctx, id, run)
		require.NoError(t, err)
		return applied
	}
	stored := func() *business.StewardRunResult {
		got, err := store.GetSteward(ctx, id)
		require.NoError(t, err)
		return got.LastRun
	}
	require.True(t, record(failed))
	after, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	require.Equal(t, &failed, after.LastRun)
	after.LastRun = nil
	assert.Equal(t, before, after, "RecordRun must change no other field")

	byStatus, err := store.ListStewardsByStatus(ctx, before.Status)
	require.NoError(t, err)
	all, err := store.ListStewards(ctx)
	require.NoError(t, err)
	seen, err := store.GetStewardsSeen(ctx, before.LastSeen.Add(-time.Hour))
	require.NoError(t, err)
	byDevice, err := store.GetStewardByDeviceID(ctx, "dev-run-"+suffix)
	require.NoError(t, err)
	forTenant, err := store.GetStewardByDeviceIDForTenant(ctx, "dev-run-"+suffix, tenant)
	require.NoError(t, err)
	assert.Equal(t, &failed, byDevice.LastRun)
	assert.Equal(t, &failed, forTenant.LastRun)
	for name, list := range map[string][]*business.StewardRecord{"by status": byStatus, "all": all, "seen": seen} {
		found := false
		for _, r := range list {
			if r.ID == id {
				found = true
				assert.Equal(t, &failed, r.LastRun, name)
			}
		}
		assert.True(t, found, name)
	}

	clean := business.StewardRunResult{ReportedAt: base.Add(time.Minute), ReceivedAt: base.Add(time.Minute), Status: "OK", TenantID: tenant}
	require.True(t, record(clean))
	assert.Equal(t, &clean, stored())

	older := failed
	older.ReceivedAt = clean.ReceivedAt.Add(10*time.Minute - time.Second)
	assert.False(t, record(older), "an older report within the period is refused")
	assert.Equal(t, &clean, stored())

	older.ReceivedAt = clean.ReceivedAt.Add(10 * time.Minute)
	assert.True(t, record(older), "an older report counts after the period")
	assert.Equal(t, &older, stored())

	given := contractStewardRec("steward-run-reg-"+suffix, tenant, "dev-run2-"+suffix)
	given.LastRun = &failed
	require.NoError(t, store.RegisterSteward(ctx, given))
	got, err := store.GetSteward(ctx, given.ID)
	require.NoError(t, err)
	assert.Equal(t, &failed, got.LastRun)

	// A move keeps that the run was incomplete and drops what it contained.
	movedTo := "tenant-run-to-" + suffix
	require.NoError(t, store.UpdateStewardTenant(ctx, given.ID, tenant, movedTo))
	got, err = store.GetSteward(ctx, given.ID)
	require.NoError(t, err)
	assert.Equal(t, movedTo, got.TenantID)
	assert.Equal(t, &business.StewardRunResult{ReportedAt: failed.ReportedAt, ReceivedAt: failed.ReceivedAt,
		Status: "ERROR", NotAppliedOmitted: 4}, got.LastRun)
	assert.True(t, got.LastRun.Incomplete())
	assertRunsAfterMove(t, store, given.ID, tenant, movedTo, failed)

	_, err = store.RecordRun(ctx, "ghost-"+suffix, clean)
	assert.ErrorIs(t, err, business.ErrStewardNotFound)
}

// assertRunsAfterMove requires that a steward that moved from tenant from to tenant
// to keeps the details of a report only when it is of a configuration of to, in any
// order of the reports.
func assertRunsAfterMove(t *testing.T, store business.StewardStore, id, from, to string, run business.StewardRunResult) {
	t.Helper()
	at := run.ReportedAt
	for _, step := range []struct {
		name, configID string
		named          bool
	}{
		{"queued run of the previous tenant", business.StewardConfigID(from, "c1"), false},
		{"steward that names no configuration", "", false},
		{"identifier without a tenant", "c1", false},
		{"run of the new tenant", business.StewardConfigID(to, "c1"), true},
		{"late run of the previous tenant", business.StewardConfigID(from, "c1"), false},
		{"next run of the new tenant", business.StewardConfigID(to, "c2"), true},
	} {
		at = at.Add(time.Minute)
		run.ReportedAt, run.ReceivedAt, run.ConfigID = at, at, step.configID
		applied, err := store.RecordRun(context.Background(), id, run)
		require.NoError(t, err)
		require.True(t, applied, step.name)
		got, err := store.GetSteward(context.Background(), id)
		require.NoError(t, err)

		want := business.StewardRunResult{ReportedAt: at, ReceivedAt: at, Status: run.Status,
			NotAppliedOmitted: len(run.NotApplied) + run.NotAppliedOmitted}
		if step.named {
			want = run
			want.ConfigID = ""
		}
		want.TenantID = to
		assert.Equal(t, &want, got.LastRun, step.name)
	}
}

func TestStewardStoreContract_LastRun(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) { assertStewardRunRoundTrip(t, newContractFlatFileStewardStore(t)) })
	t.Run("sqlite", func(t *testing.T) { assertStewardRunRoundTrip(t, newContractSQLiteStewardStore(t)) })
	t.Run("database", func(t *testing.T) { assertStewardRunRoundTrip(t, newContractDatabaseStewardStoreOrSkip(t)) })
}

var suffixCount atomic.Int64

// uniqueSuffix returns a text that no other call returns. The clock alone is not enough:
// two calls within one tick of it read the same time.
func uniqueSuffix() string {
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), suffixCount.Add(1))
}

// removalRequest returns a valid pending removal with every text field set.
func removalRequest(id string) business.StewardRemoval {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	return business.StewardRemoval{ID: id, State: business.StewardRemovalPending,
		RequestedBy: "admin-1", RequestedAt: at, UpdatedAt: at, Reason: "waits", Left: []string{"log files"}}
}

// assertStewardRemovalRoundTrip is the removal contract: CompareAndSetRemoval
// writes only on the stored revision, is read back by GetSteward and every list
// path and changes nothing else on the record.
func assertStewardRemovalRoundTrip(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := uniqueSuffix()
	tenant, id, device := "tenant-rm-"+suffix, "steward-rm-"+suffix, "dev-rm-"+suffix
	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id, tenant, device)))
	before, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Nil(t, before.Removal)

	first := removalRequest("exec-1")
	stored, applied, err := store.CompareAndSetRemoval(ctx, id, 1, first)
	require.NoError(t, err)
	assert.False(t, applied, "no removal is stored, so revision 1 is wrong")
	assert.Nil(t, stored)

	first.Revision, first.TenantID = 99, "someone-else"
	stored, applied, err = store.CompareAndSetRemoval(ctx, id, 0, first)
	require.NoError(t, err)
	assert.False(t, applied, "the removal names another tenant than the steward's")
	assert.Nil(t, stored)

	first.TenantID = ""
	stored, applied, err = store.CompareAndSetRemoval(ctx, id, 0, first)
	require.NoError(t, err)
	require.True(t, applied)
	want := first
	want.Revision, want.TenantID = 1, tenant
	assert.Equal(t, &want, stored)

	after, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, &want, after.Removal)
	after.Removal = nil
	assert.Equal(t, before, after, "CompareAndSetRemoval must change no other field, last_seen included")
	assertRemovalListed(t, store, id, device, tenant, before.LastSeen, &want)

	for _, expect := range []int64{0, 2, -1} {
		stored, applied, err = store.CompareAndSetRemoval(ctx, id, expect, removalRequest("exec-2"))
		require.NoError(t, err)
		assert.False(t, applied, "revision %d", expect)
		assert.Equal(t, &want, stored, "a conflict returns the present removal")
	}

	sentAt := first.RequestedAt.Add(time.Minute)
	next := *stored
	next.State, next.Sends, next.Reason = business.StewardRemovalFinished, 2, ""
	next.SentAt, next.StartedAt, next.EndedAt = &sentAt, &sentAt, &sentAt
	next.SentRevision = 1
	stored, applied, err = store.CompareAndSetRemoval(ctx, id, 1, next)
	require.NoError(t, err)
	require.True(t, applied)
	next.Revision = 2
	assert.Equal(t, &next, stored)
	got, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, &next, got.Removal)

	invalid := removalRequest("exec 3")
	_, applied, err = store.CompareAndSetRemoval(ctx, id, 2, invalid)
	require.Error(t, err)
	assert.False(t, applied)
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, &next, got.Removal, "an invalid removal writes nothing")

	_, _, err = store.CompareAndSetRemoval(ctx, "ghost-"+suffix, 0, removalRequest("exec-4"))
	assert.ErrorIs(t, err, business.ErrStewardNotFound)
}

func assertRemovalListed(t *testing.T, store business.StewardStore, id, device, tenant string, seenAt time.Time, want *business.StewardRemoval) {
	t.Helper()
	ctx := context.Background()
	byStatus, err := store.ListStewardsByStatus(ctx, business.StewardStatusRegistered)
	require.NoError(t, err)
	all, err := store.ListStewards(ctx)
	require.NoError(t, err)
	seen, err := store.GetStewardsSeen(ctx, seenAt.Add(-time.Hour))
	require.NoError(t, err)
	byDevice, err := store.GetStewardByDeviceID(ctx, device)
	require.NoError(t, err)
	forTenant, err := store.GetStewardByDeviceIDForTenant(ctx, device, tenant)
	require.NoError(t, err)
	assert.Equal(t, want, byDevice.Removal)
	assert.Equal(t, want, forTenant.Removal)
	for name, list := range map[string][]*business.StewardRecord{"by status": byStatus, "all": all, "seen": seen} {
		found := false
		for _, r := range list {
			if r.ID == id {
				found = true
				assert.Equal(t, want, r.Removal, name)
			}
		}
		assert.True(t, found, name)
	}
}

// assertStewardRemovalOneWriterWins starts concurrent writers on one revision and
// requires that exactly one applies and the others get what it stored.
func assertStewardRemovalOneWriterWins(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := uniqueSuffix()
	id := "steward-rm-race-" + suffix
	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id, "tenant-"+suffix, "dev-race-"+suffix)))

	type result struct {
		stored  *business.StewardRemoval
		applied bool
		err     error
	}
	const writers = 8
	start, results := make(chan struct{}), make(chan result, writers)
	for i := range writers {
		go func() {
			<-start
			stored, applied, err := store.CompareAndSetRemoval(ctx, id, 0, removalRequest("exec-"+strconv.Itoa(i)))
			results <- result{stored, applied, err}
		}()
	}
	close(start)
	var winners []string
	seen := map[string]bool{}
	for range writers {
		r := <-results
		require.NoError(t, r.err)
		require.NotNil(t, r.stored)
		seen[r.stored.ID] = true
		if r.applied {
			winners = append(winners, r.stored.ID)
		}
	}
	require.Len(t, winners, 1)
	assert.Equal(t, map[string]bool{winners[0]: true}, seen)
}

// assertStewardRemovalMove moves a steward with a removal in each state: an open
// one ends, as cancelled when no command was sent and as failed otherwise.
func assertStewardRemovalMove(t *testing.T, store business.StewardStore) {
	t.Helper()
	const moved = "the steward was moved to another tenant"
	const afterSend = moved + "; what happened on the device is not known"
	for _, tc := range []struct {
		state  business.StewardRemovalState
		sent   bool
		want   business.StewardRemovalState
		reason string
	}{
		{business.StewardRemovalPending, false, business.StewardRemovalCancelled, moved},
		{business.StewardRemovalSigning, false, business.StewardRemovalCancelled, moved},
		{business.StewardRemovalPending, true, business.StewardRemovalFailed, afterSend},
		{business.StewardRemovalSigning, true, business.StewardRemovalFailed, afterSend},
		{business.StewardRemovalSent, true, business.StewardRemovalFailed, afterSend},
		{business.StewardRemovalStarted, true, business.StewardRemovalFailed, afterSend},
		{business.StewardRemovalFinished, true, business.StewardRemovalFinished, ""},
		{business.StewardRemovalFailed, true, business.StewardRemovalFailed, ""},
		{business.StewardRemovalCancelled, false, business.StewardRemovalCancelled, ""},
	} {
		got, request, to := movedRemoval(t, store, tc.state, tc.sent)
		require.NotNil(t, got, tc.state)
		assert.Equal(t, tc.want, got.State, tc.state)
		assert.Equal(t, tc.reason, got.Reason, tc.state)
		assert.Equal(t, tc.reason != "", got.EndedAt != nil, tc.state)
		assert.Equal(t, int64(2), got.Revision, tc.state)
		assert.Equal(t, to, got.TenantID, tc.state)
		assert.Empty(t, got.RequestedBy, tc.state)
		assert.Empty(t, got.Left, tc.state)
		assert.True(t, got.UpdatedAt.After(request.UpdatedAt), tc.state)
		assert.Equal(t, request.ID, got.ID, tc.state)
	}
}

// storedRemoval registers a steward with a removal in the given state.
func storedRemoval(t *testing.T, store business.StewardStore, state business.StewardRemovalState, sent bool) (string, string, business.StewardRemoval) {
	t.Helper()
	ctx := context.Background()
	suffix := uniqueSuffix()
	id, tenant := "steward-rm-st-"+suffix, "tenant-from-"+suffix
	record := contractStewardRec(id, tenant, "dev-st-"+suffix)
	record.IdentityKeyPub = []byte("key-" + suffix)
	require.NoError(t, store.RegisterSteward(ctx, record))
	request := removalRequest("exec-st")
	request.State = state
	if sent {
		at := request.RequestedAt.Add(time.Minute)
		request.SentAt, request.SentRevision, request.Sends = &at, 1, 1
	}
	_, applied, err := store.CompareAndSetRemoval(ctx, id, 0, request)
	require.NoError(t, err)
	require.True(t, applied)
	return id, tenant, request
}

// movedRemoval moves such a steward and returns its removal. A write based on the
// state before the move must be refused.
func movedRemoval(t *testing.T, store business.StewardStore, state business.StewardRemovalState,
	sent bool) (*business.StewardRemoval, business.StewardRemoval, string) {
	t.Helper()
	ctx := context.Background()
	id, from, request := storedRemoval(t, store, state, sent)
	to := "tenant-to-" + id
	require.NoError(t, store.UpdateStewardTenant(ctx, id, from, to))
	got, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	_, applied, err := store.CompareAndSetRemoval(ctx, id, 1, request)
	require.NoError(t, err)
	assert.False(t, applied, "a write based on the state before the move is refused")
	return got.Removal, request, to
}

// assertStewardRemovalRebind rebinds the identity of a steward with a removal in
// each state, with both rebind methods: an open or failed removal ends as cancelled,
// also after a send, a cancelled one stays and a finished one is dropped.
func assertStewardRemovalRebind(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	for _, guarded := range []bool{false, true} {
		for _, state := range []business.StewardRemovalState{
			business.StewardRemovalPending, business.StewardRemovalSigning, business.StewardRemovalSent,
			business.StewardRemovalStarted, business.StewardRemovalFinished, business.StewardRemovalFailed,
			business.StewardRemovalCancelled,
		} {
			name := fmt.Sprintf("%s guarded=%t", state, guarded)
			id, _, request := storedRemoval(t, store, state, true)
			before, err := store.GetSteward(ctx, id)
			require.NoError(t, err)

			require.ErrorIs(t, store.RebindStewardIdentityIf(ctx, id, []byte("not-the-key"), "dev-x-"+id, []byte("k"), "file", ""),
				business.ErrIdentityKeyChanged)
			unchanged, err := store.GetSteward(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, before.Removal, unchanged.Removal, name)

			if guarded {
				require.NoError(t, store.RebindStewardIdentityIf(ctx, id, before.IdentityKeyPub, "dev-new-"+id, []byte("new"), "file", ""))
			} else {
				require.NoError(t, store.RebindStewardIdentity(ctx, id, "dev-new-"+id, []byte("new"), "file", ""))
			}
			after, err := store.GetSteward(ctx, id)
			require.NoError(t, err)
			if state == business.StewardRemovalFinished {
				assert.Nil(t, after.Removal, name)
				continue
			}
			got := after.Removal
			require.NotNil(t, got, name)
			assert.Equal(t, business.StewardRemovalCancelled, got.State, name)
			assert.Equal(t, int64(2), got.Revision, name)
			if state == business.StewardRemovalCancelled {
				assert.Equal(t, before.Removal.Reason, got.Reason, name)
				continue
			}
			assert.Equal(t, "the steward's device identity was changed", got.Reason, name)
			assert.NotNil(t, got.EndedAt, name)
			assert.Equal(t, request.RequestedBy, got.RequestedBy, name)
		}
	}
}

// assertStewardRemovalRegistration covers registration: an imported record keeps
// its removal, registering an existing ID again changes nothing, and a new
// enrollment of a deregistered device starts without one.
func assertStewardRemovalRegistration(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := uniqueSuffix()
	tenant, id, device := "tenant-rm-reg-"+suffix, "steward-rm-reg-"+suffix, "dev-rm-reg-"+suffix
	imported := contractStewardRec(id, tenant, device)
	removal := removalRequest("exec-imported")
	removal.Revision, removal.TenantID = 7, tenant
	imported.Removal = &removal
	require.NoError(t, store.RegisterSteward(ctx, imported))
	got, err := store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, &removal, got.Removal)

	require.NoError(t, store.DeregisterSteward(ctx, id))
	assert.ErrorIs(t, store.RegisterSteward(ctx, contractStewardRec(id, tenant, device)), business.ErrStewardAlreadyExists)
	got, err = store.GetSteward(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, &removal, got.Removal)

	require.NoError(t, store.RegisterSteward(ctx, contractStewardRec(id+"-new", tenant, device)))
	got, err = store.GetSteward(ctx, id+"-new")
	require.NoError(t, err)
	assert.Nil(t, got.Removal)
}

func TestStewardStoreContract_Removal(t *testing.T) {
	for name, open := range map[string]func(*testing.T) business.StewardStore{
		"flatfile": newContractFlatFileStewardStore,
		"sqlite":   newContractSQLiteStewardStore,
		"database": newContractDatabaseStewardStoreOrSkip,
	} {
		t.Run(name, func(t *testing.T) {
			store := open(t)
			assertStewardRemovalRoundTrip(t, store)
			assertStewardRemovalOneWriterWins(t, store)
			assertStewardRemovalMove(t, store)
			assertStewardRemovalRebind(t, store)
			assertStewardRemovalRegistration(t, store)
		})
	}
}

func TestStewardRunResult_Incomplete(t *testing.T) {
	var none *business.StewardRunResult
	assert.False(t, none.Incomplete())
	assert.False(t, (&business.StewardRunResult{Status: "OK"}).Incomplete())
	assert.True(t, (&business.StewardRunResult{Status: "ERROR"}).Incomplete())
	assert.True(t, (&business.StewardRunResult{Status: "OK", NotAppliedOmitted: 1}).Incomplete())
	assert.True(t, (&business.StewardRunResult{Status: "RETRY_EXHAUSTED"}).Incomplete())
	assert.True(t, (&business.StewardRunResult{Status: "OK",
		NotApplied: []business.StewardResourceNotApplied{{Resource: "r"}}}).Incomplete())
}

func TestDecodeStewardRun_UnreadableIsNotCompliantUntilTheNextReport(t *testing.T) {
	assert.Nil(t, business.DecodeStewardRun("", "t"))
	for _, stored := range []string{"not json", "{}", "null"} {
		run := business.DecodeStewardRun(stored, "t")
		assert.True(t, run.Incomplete(), stored)
		assert.True(t, business.StewardRunSupersedes(run, business.StewardRunResult{ReportedAt: time.Now(), Status: "OK"}), stored)
	}
}

func TestEncodeStewardRun_DoesNotGrowMarkup(t *testing.T) {
	reason := strings.Repeat("<&>", 100)
	run := &business.StewardRunResult{Status: "ERROR", TenantID: "t", NotApplied: []business.StewardResourceNotApplied{{Resource: "r", Reason: reason}}}
	encoded, err := business.EncodeStewardRun(run)
	require.NoError(t, err)
	assert.Contains(t, encoded, reason)
	assert.Equal(t, run, business.DecodeStewardRun(encoded, "t"))
}

// A controller version that does not know the last run moves a steward without
// changing the stored result.
func TestDecodeStewardRun_OfAnotherTenantHasNoDetails(t *testing.T) {
	encoded, applied, err := business.ApplyStewardRun("", "from", business.StewardRunResult{
		Status: "ERROR", ReceivedAt: time.Now(), ConfigID: business.StewardConfigID("from", "c1"),
		NotApplied: []business.StewardResourceNotApplied{{Resource: "r", Module: "file", Reason: "x"}}})
	require.NoError(t, err)
	require.True(t, applied)
	require.Len(t, business.DecodeStewardRun(encoded, "from").NotApplied, 1)

	stored := business.DecodeStewardRun(encoded, "to")
	assert.Empty(t, stored.NotApplied)
	assert.Equal(t, 1, stored.NotAppliedOmitted)
}

// Only a report that names a configuration of the record's tenant keeps its details,
// whatever the record says about earlier runs.
func TestNextStewardRun_KeepsDetailsOnlyForTheTenantOfTheConfiguration(t *testing.T) {
	const tenant = "tenant-a"
	previous := &business.StewardRunResult{Status: "ERROR", TenantID: tenant}
	for _, tc := range []struct {
		name, recordTenant, configID string
		named                        bool
	}{
		{"identifier of the tenant", tenant, business.StewardConfigID(tenant, "c1"), true},
		{"identifier of another tenant", tenant, business.StewardConfigID("tenant-b", "c1"), false},
		{"no identifier", tenant, "", false},
		{"identifier without a tenant", tenant, "c1", false},
		{"record without a tenant", "", business.StewardConfigID("", "c1"), false},
	} {
		for _, existing := range []*business.StewardRunResult{nil, previous} {
			run := business.StewardRunResult{Status: "ERROR", ReceivedAt: time.Now(), ConfigID: tc.configID,
				NotApplied: []business.StewardResourceNotApplied{{Resource: "r", Module: "file", Reason: "x"}}}
			next := business.NextStewardRun(existing, tc.recordTenant, run)
			assert.True(t, next.Incomplete(), tc.name)
			assert.Equal(t, 1, len(next.NotApplied)+next.NotAppliedOmitted, tc.name)
			assert.Equal(t, tc.named, len(next.NotApplied) == 1, tc.name)
		}
	}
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

// auditAddresses are the texts that a caller can give and what an entry holds then.
var auditAddresses = []struct{ given, address, detail string }{
	{"192.0.2.10", "192.0.2.10", ""},
	{"::ffff:192.0.2.11", "192.0.2.11", ""},
	{"2001:db8::1", "2001:db8::1", ""},
	{"2001:0DB8:0000:0000:0000:0000:0000:0002", "2001:db8::2", ""},
	{"2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1", ""},
	{"::192.0.2.12", "::c000:20c", ""},
	{"", "", ""},
	{"fe80::1%eth0", "fe80::1", "fe80::1%eth0"},
	{"proxy.example.com", "", "proxy.example.com"},
}

// forEachAuditStore runs the test with every provider of an audit store.
func forEachAuditStore(t *testing.T, test func(*testing.T, business.AuditStore)) {
	t.Helper()
	t.Run("flatfile", func(t *testing.T) { test(t, newContractFlatFileAuditStore(t)) })
	t.Run("sqlite", func(t *testing.T) { test(t, newContractSQLiteAuditStore(t)) })
	t.Run("database", func(t *testing.T) { test(t, newContractDatabaseAuditStoreOrSkip(t)) })
}

// TestAuditStoreContract_Address writes the text of an address on each write path and reads
// the same text, also one that the audit manager does not write: an entry can come from
// another store.
func TestAuditStoreContract_Address(t *testing.T) {
	forEachAuditStore(t, func(t *testing.T, store business.AuditStore) {
		ctx := context.Background()
		tenant := fmt.Sprintf("audit-address-%d", time.Now().UnixNano())
		for path, write := range map[string]func(*business.AuditEntry) error{
			"entry": func(e *business.AuditEntry) error { return store.StoreAuditEntry(ctx, e) },
			"batch": func(e *business.AuditEntry) error {
				return store.StoreAuditBatch(ctx, []*business.AuditEntry{e})
			},
			"chain": func(e *business.AuditEntry) error {
				return store.AppendChainedEntry(ctx, tenant+"-chain", e, contractChecksum)
			},
		} {
			for i, tc := range auditAddresses {
				entry := contractAuditEntry(fmt.Sprintf("%s-%s-%d", tenant, path, i), "contract_address", "res")
				entry.TenantID, entry.IPAddress = tenant+"-"+path, tc.given
				if path != "chain" {
					entry.SequenceNumber, entry.Checksum = uint64(i+1), contractChecksum(entry)
				}
				require.NoError(t, write(entry), "%s %q", path, tc.given)
				got, err := store.GetAuditEntry(ctx, entry.ID)
				require.NoError(t, err)
				assert.Equal(t, tc.given, got.IPAddress, path)
			}
		}
	})
}

// TestAuditManager_AddressKeepsTheChain records events with an address through the audit
// manager, reads them back and checks the chain of their checksums.
func TestAuditManager_AddressKeepsTheChain(t *testing.T) {
	forEachAuditStore(t, func(t *testing.T, store business.AuditStore) {
		ctx := context.Background()
		tenant := fmt.Sprintf("audit-chain-%d", time.Now().UnixNano())
		manager, err := audit.NewManager(store, "contract-test")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, manager.Stop(ctx)) })
		changes := []map[string]interface{}{nil, {}, {"name": "value"}}
		for i, tc := range auditAddresses {
			event := audit.AuthorizationEvent(
				tenant, "contract-user", "resource", strconv.Itoa(i), "read", business.AuditResultSuccess,
			).Request("", "GET", "/", tc.given, "agent").Detail("text", "<a> & é").
				Detail("values", map[string]interface{}{"b": []string{"x"}, "a": 1.5, "none": nil})
			if i > 0 { // the first entry has no changes at all
				event = event.Changes(nil, changes[i%len(changes)], nil)
			}
			require.NoError(t, manager.RecordEventDurable(ctx, event), tc.given)
		}

		entries, err := manager.QueryEntries(ctx, &business.AuditFilter{TenantID: tenant})
		require.NoError(t, err)
		require.Len(t, entries, len(auditAddresses))
		for _, entry := range entries {
			i, err := strconv.Atoi(entry.ResourceID)
			require.NoError(t, err)
			assert.Equal(t, auditAddresses[i].address, entry.IPAddress)
			detail, _ := entry.Details["ip_address_text"].(string)
			assert.Equal(t, auditAddresses[i].detail, detail)
		}
		assert.Empty(t, manager.VerifyChain(entries))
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

// TestNonceStoreContract_Expiry runs the shared expiry contract against every provider
// that has a nonce store.
func TestNonceStoreContract_Expiry(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) {
		store, err := flatfile.NewFlatFileNonceStore(t.TempDir())
		require.NoError(t, err)
		business.NonceStoreExpiryContract(t, store)
	})
	t.Run("sqlite", func(t *testing.T) {
		store, err := (&sqlite.SQLiteProvider{}).CreateNonceStore(map[string]interface{}{"path": ":memory:"})
		require.NoError(t, err)
		if closer, ok := store.(interface{ Close() error }); ok {
			t.Cleanup(func() { _ = closer.Close() })
		}
		business.NonceStoreExpiryContract(t, store)
	})
	t.Run("database", func(t *testing.T) {
		store, err := newContractDatabaseProviderOrSkip(t).CreateNonceStore(contractDatabaseConfig())
		require.NoError(t, err)
		business.NonceStoreExpiryContract(t, store)
	})
}

// newContractDatabaseTriggerStoreOrSkip returns a trigger store that the database
// provider opened, or skips as newContractDatabaseStewardStoreOrSkip does. The store
// answers from the schema version record, which only the provider creates.
func newContractDatabaseTriggerStoreOrSkip(t *testing.T) business.TriggerStore {
	t.Helper()
	store, err := newContractDatabaseProviderOrSkip(t).CreateTriggerStore(contractDatabaseConfig())
	require.NoError(t, err)
	return store
}

// newContractDatabaseProviderOrSkip returns a database provider for
// contractDatabaseConfig, or skips as newContractDatabaseStewardStoreOrSkip does.
func newContractDatabaseProviderOrSkip(t *testing.T) *database.DatabaseProvider {
	t.Helper()
	newContractDatabaseStewardStoreOrSkip(t)
	provider := &database.DatabaseProvider{}
	t.Cleanup(func() { _ = provider.Close() })
	return provider
}

func contractDatabaseConfig() map[string]interface{} {
	port := 5432
	if p, err := strconv.Atoi(os.Getenv("CFGMS_TEST_DB_PORT")); err == nil {
		port = p
	}
	return map[string]interface{}{
		"host": "localhost", "port": port, "database": "cfgms_test", "username": "cfgms_test",
		"password": os.Getenv("CFGMS_TEST_DB_PASSWORD"), "sslmode": "disable",
	}
}

// TestWorkflowExecutionStoreContract_Cleanup runs the shared
// WorkflowExecutionCleanupStore contract against every provider that implements it.
func TestWorkflowExecutionStoreContract_Cleanup(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "executions.db")
		store, err := (&sqlite.SQLiteProvider{}).CreateWorkflowExecutionStore(map[string]interface{}{"path": path})
		require.NoError(t, err)
		sqliteStore, ok := store.(*sqlite.SQLiteWorkflowExecutionStore)
		require.True(t, ok)
		t.Cleanup(func() {
			require.NoError(t, sqliteStore.Close())
			// SQLite removes the log with the last connection. Windows does not remove an
			// open file, so a connection left open fails the test only there.
			require.NoFileExists(t, path+"-wal", "a connection to the database is still open")
		})
		business.WorkflowExecutionCleanupStoreContract(t, store)
	})
	t.Run("database", func(t *testing.T) {
		newContractDatabaseStewardStoreOrSkip(t)
		port := 5432
		if p, err := strconv.Atoi(os.Getenv("CFGMS_TEST_DB_PORT")); err == nil {
			port = p
		}
		provider := &database.DatabaseProvider{}
		t.Cleanup(func() { _ = provider.Close() })
		store, err := provider.CreateWorkflowExecutionStore(map[string]interface{}{
			"host": "localhost", "port": port, "database": "cfgms_test", "username": "cfgms_test",
			"password": os.Getenv("CFGMS_TEST_DB_PASSWORD"), "sslmode": "disable",
		})
		require.NoError(t, err)
		business.WorkflowExecutionCleanupStoreContract(t, store)
	})
}

// assertImportKeepsTimes checks that ImportSteward stores the times of the record, also for a
// record that exists, and that RegisterSteward sets the registration time itself.
func assertImportKeepsTimes(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-imp-" + suffix
	registered := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Millisecond)
	seen := registered.Add(time.Hour)
	heartbeat := registered.Add(30 * time.Minute)

	rec := func(name string) *business.StewardRecord {
		r := contractStewardRec("steward-"+name+"-"+suffix, tenant, "dev-"+name+"-"+suffix)
		r.Status = business.StewardStatusRegistered
		r.RegisteredAt = registered
		r.LastSeen = seen
		return r
	}
	read := func(id string) *business.StewardRecord {
		got, err := store.GetSteward(ctx, id)
		require.NoError(t, err)
		return got
	}

	waiting := rec("waiting")
	require.NoError(t, store.ImportSteward(ctx, waiting))
	got := read(waiting.ID)
	assert.True(t, registered.Equal(got.RegisteredAt), "registered_at: %s", got.RegisteredAt)
	assert.True(t, seen.Equal(got.LastSeen), "last_seen: %s", got.LastSeen)
	assert.True(t, got.LastHeartbeatAt.IsZero(), "last_heartbeat_at: %s", got.LastHeartbeatAt)
	assert.True(t, got.NeverConnected())

	connected := rec("connected")
	connected.LastHeartbeatAt = heartbeat
	removal := removalRequest("exec-" + suffix)
	removal.TenantID, removal.Revision = tenant, 4
	connected.Removal = &removal
	require.NoError(t, store.ImportSteward(ctx, connected))
	got = read(connected.ID)
	assert.Equal(t, &removal, got.Removal, "a copied steward keeps its agent removal")
	assert.True(t, heartbeat.Equal(got.LastHeartbeatAt), "last_heartbeat_at: %s", got.LastHeartbeatAt)
	assert.False(t, got.NeverConnected())

	// A record that exists takes the status and the times, and nothing else.
	again := rec("waiting")
	again.Hostname = "other-host"
	again.Status = business.StewardStatusLost
	again.RegisteredAt = registered.Add(time.Minute)
	again.LastSeen = seen.Add(time.Minute)
	again.LastHeartbeatAt = heartbeat
	require.NoError(t, store.ImportSteward(ctx, again))
	got = read(waiting.ID)
	assert.Equal(t, business.StewardStatusLost, got.Status)
	assert.Equal(t, waiting.Hostname, got.Hostname)
	assert.True(t, again.RegisteredAt.Equal(got.RegisteredAt), "registered_at: %s", got.RegisteredAt)
	assert.True(t, again.LastSeen.Equal(got.LastSeen), "last_seen: %s", got.LastSeen)
	assert.True(t, heartbeat.Equal(got.LastHeartbeatAt), "last_heartbeat_at: %s", got.LastHeartbeatAt)
	// An empty status is stored as registered; no heartbeat time leaves the stored one.
	again = rec("waiting")
	again.Status = ""
	require.NoError(t, store.ImportSteward(ctx, again))
	got = read(waiting.ID)
	assert.Equal(t, business.StewardStatusRegistered, got.Status)
	assert.True(t, heartbeat.Equal(got.LastHeartbeatAt), "last_heartbeat_at: %s", got.LastHeartbeatAt)
	assert.False(t, got.NeverConnected())

	conflict := rec("conflict")
	conflict.DeviceID = waiting.DeviceID
	assert.ErrorIs(t, store.ImportSteward(ctx, conflict), business.ErrStewardDeviceIDConflict)
	assert.Error(t, store.ImportSteward(ctx, nil))
	assert.Error(t, store.ImportSteward(ctx, &business.StewardRecord{TenantID: tenant}))

	live := rec("live")
	require.NoError(t, store.RegisterSteward(ctx, live))
	got = read(live.ID)
	assert.True(t, got.RegisteredAt.After(seen), "RegisterSteward must set registered_at: %s", got.RegisteredAt)
	assert.True(t, got.LastSeen.After(seen), "RegisterSteward must set last_seen: %s", got.LastSeen)
	assert.True(t, registered.Equal(live.RegisteredAt), "the caller's record must not change")
}

// assertRegisterHasNoHeartbeat checks that RegisterSteward of the SQL providers stores no
// heartbeat time, whatever the record holds.
func assertRegisterHasNoHeartbeat(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	rec := contractStewardRec("steward-nohb-"+suffix, "tenant-nohb-"+suffix, "dev-nohb-"+suffix)
	rec.LastHeartbeatAt = time.Now().UTC()
	require.NoError(t, store.RegisterSteward(ctx, rec))
	got, err := store.GetSteward(ctx, rec.ID)
	require.NoError(t, err)
	assert.True(t, got.LastHeartbeatAt.IsZero(), "last_heartbeat_at: %s", got.LastHeartbeatAt)
}

func TestStewardStoreContract_RegisterHasNoHeartbeat(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { assertRegisterHasNoHeartbeat(t, newContractSQLiteStewardStore(t)) })
	t.Run("database", func(t *testing.T) { assertRegisterHasNoHeartbeat(t, newContractDatabaseStewardStoreOrSkip(t)) })
}

func TestStewardStoreContract_ImportKeepsTimes(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) { assertImportKeepsTimes(t, newContractFlatFileStewardStore(t)) })
	t.Run("sqlite", func(t *testing.T) { assertImportKeepsTimes(t, newContractSQLiteStewardStore(t)) })
	t.Run("database", func(t *testing.T) { assertImportKeepsTimes(t, newContractDatabaseStewardStoreOrSkip(t)) })
}

// assertImportDeviceIDPair checks that ImportSteward takes a deregistered and a live steward
// with one tenant and device ID, whichever comes first, and refuses a second live one. The
// IDs hold the status, so the deregistered one sorts first: the device lookup cannot pass
// on the ID order alone.
func assertImportDeviceIDPair(t *testing.T, store business.StewardStore) {
	t.Helper()
	ctx := context.Background()
	for _, order := range [][]business.StewardStatus{
		{business.StewardStatusDeregistered, business.StewardStatusLost},
		{business.StewardStatusLost, business.StewardStatusDeregistered},
	} {
		t.Run(string(order[0])+" first", func(t *testing.T) {
			suffix := fmt.Sprintf("%d", time.Now().UnixNano())
			tenant, device := "tenant-pair-"+suffix, "dev-pair-"+suffix
			rec := func(name string, status business.StewardStatus) *business.StewardRecord {
				r := contractStewardRec("steward-"+name+"-"+suffix, tenant, device)
				r.Status = status
				return r
			}
			for _, status := range order {
				require.NoError(t, store.ImportSteward(ctx, rec(string(status), status)), "import the %s steward", status)
			}
			for _, status := range order {
				got, err := store.GetSteward(ctx, rec(string(status), status).ID)
				require.NoError(t, err)
				assert.Equal(t, status, got.Status)
				assert.Equal(t, device, got.DeviceID)
			}
			got, err := store.GetStewardByDeviceIDForTenant(ctx, device, tenant)
			require.NoError(t, err)
			assert.Equal(t, business.StewardStatusLost, got.Status, "the device lookup returns the live record")

			second := rec("second", business.StewardStatusRegistered)
			assert.ErrorIs(t, store.ImportSteward(ctx, second), business.ErrStewardDeviceIDConflict)
		})
	}
}

// TestStewardStoreContract_ImportDeviceIDPair runs assertImportDeviceIDPair on every provider.
func TestStewardStoreContract_ImportDeviceIDPair(t *testing.T) {
	t.Run("flatfile", func(t *testing.T) { assertImportDeviceIDPair(t, newContractFlatFileStewardStore(t)) })
	t.Run("sqlite", func(t *testing.T) { assertImportDeviceIDPair(t, newContractSQLiteStewardStore(t)) })
	t.Run("database", func(t *testing.T) { assertImportDeviceIDPair(t, newContractDatabaseStewardStoreOrSkip(t)) })
}
