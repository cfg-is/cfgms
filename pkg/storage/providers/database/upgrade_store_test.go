// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// pgInsufficientPrivilege is the SQLSTATE of a statement refused for lack of a
// privilege (here: CREATEROLE or GRANT rights the test role does not have).
const pgInsufficientPrivilege = "42501"

const (
	upgradeProbeRole     = "cfgms_upgrade_probe"
	upgradeProbePassword = "cfgms_upgrade_probe_pw" // #nosec G101 -- throwaway role in a disposable test database
)

// upgradeTestRecord returns an UpgradeRecord with every mandatory field set.
func upgradeTestRecord(id, stewardID, tenantID string) *business.UpgradeRecord {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &business.UpgradeRecord{
		ID:        id,
		StewardID: stewardID,
		TenantID:  tenantID,
		Version:   "v2.0.0",
		Platform:  "linux",
		Arch:      "amd64",
		SHA256:    "deadbeefdeadbeefdeadbeefdeadbeef",
		Status:    business.UpgradeStatusDispatched,
		InitiatedBy: business.InitiatedByIdentity{
			Subject:    "operator@example.com",
			TenantID:   tenantID,
			AuthMethod: "mtls",
		},
		Publisher:       "cfgms",
		SignatureDigest: "sha256:cafebabe",
		BundleSignature: []byte{0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04},
		CreatedAt:       now,
		OperationNonce:  []byte{0xde, 0xad, 0xbe, 0xef},
		DispatchedAt:    now,
	}
}

// TestUpgradeStore_Contract runs the shared UpgradeStore contract (Issue #5977)
// against PostgreSQL.
func TestUpgradeStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)
	business.UpgradeStoreContract(t, store)
}

// TestUpgradeStore_ContractUnderRLS runs the same contract as a non-superuser
// role. Superusers bypass row-level security even under FORCE, so only a
// non-superuser connection proves that the by-ID read, the listings and the
// tenant-scoped writes work under the policies the cluster actually runs with
// (migration 010, Issue #3478).
func TestUpgradeStore_ContractUnderRLS(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	_, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)

	probe := provisionUpgradeProbe(t, db)
	// The probe cannot own the table, so it cannot run the schema DDL: build the
	// store directly on the probe pool, as a controller connected as a
	// non-superuser service role would after the schema exists.
	business.UpgradeStoreContract(t, &DatabaseUpgradeStore{db: probe})
}

// TestUpgradeStore_PersistsAcrossReopen writes an upgrade, drops the store and
// opens a new one on the same database (a controller restart), then reads the
// record back with its status, signature provenance and completion time.
func TestUpgradeStore_PersistsAcrossReopen(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	first, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)
	rec := upgradeTestRecord("upg-reopen", "steward-reopen", "tenant-reopen")
	require.NoError(t, first.CreateUpgrade(ctx, rec))
	require.NoError(t, first.UpdateUpgradeStatus(ctx, "upg-reopen", business.UpgradeStatusFailed, "checksum mismatch"))
	require.NoError(t, first.Close())

	second, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)
	got, err := second.GetUpgrade(ctx, "upg-reopen")
	require.NoError(t, err)
	assert.Equal(t, business.UpgradeStatusFailed, got.Status)
	assert.Equal(t, "checksum mismatch", got.ErrorMessage)
	assert.Equal(t, rec.BundleSignature, got.BundleSignature)
	assert.Equal(t, rec.Publisher, got.Publisher)
	require.NotNil(t, got.CompletedAt)

	list, err := second.ListUpgradesBySteward(ctx, "steward-reopen")
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "upg-reopen", list[0].ID)
}

// TestUpgradeStore_TwoNodesShareRecords proves the cluster property the store
// exists for: two nodes, each with its own connection pool and store handle on
// one database, see each other's records and status updates.
func TestUpgradeStore_TwoNodesShareRecords(t *testing.T) {
	dbA := setupTestDatabase(t)
	t.Cleanup(func() { _ = dbA.Close() })
	dbB := getTestDB(t)
	t.Cleanup(func() { _ = dbB.Close() })
	ctx := context.Background()

	nodeA, err := NewDatabaseUpgradeStore(dbA, getTestConfig())
	require.NoError(t, err)
	nodeB, err := NewDatabaseUpgradeStore(dbB, getTestConfig())
	require.NoError(t, err)

	require.NoError(t, nodeA.CreateUpgrade(ctx, upgradeTestRecord("upg-shared", "steward-shared", "tenant-shared")))

	got, err := nodeB.GetUpgrade(ctx, "upg-shared")
	require.NoError(t, err, "a record created on one node must be readable on another")
	assert.Equal(t, "steward-shared", got.StewardID)

	require.NoError(t, nodeB.UpdateUpgradeStatus(ctx, "upg-shared", business.UpgradeStatusRolledBack, "operator rollback"))
	got, err = nodeA.GetUpgrade(ctx, "upg-shared")
	require.NoError(t, err)
	assert.Equal(t, business.UpgradeStatusRolledBack, got.Status, "a status update on one node must be visible on another")
}

// TestUpgradeStore_CreateErrors covers the refusals that keep the audit trail
// intact: a nil record, a missing signature and a duplicate ID.
func TestUpgradeStore_CreateErrors(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)

	require.Error(t, store.CreateUpgrade(ctx, nil))

	unsigned := upgradeTestRecord("upg-unsigned", "steward-e", "tenant-e")
	unsigned.BundleSignature = nil
	require.Error(t, store.CreateUpgrade(ctx, unsigned))

	rec := upgradeTestRecord("upg-dup", "steward-e", "tenant-e")
	require.NoError(t, store.CreateUpgrade(ctx, rec))
	err = store.CreateUpgrade(ctx, rec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
}

// TestUpgradeStore_AbsentNonceRoundTrips proves a record without an operation
// nonce is stored and read back without one.
func TestUpgradeStore_AbsentNonceRoundTrips(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)

	rec := upgradeTestRecord("upg-nononce", "steward-n", "tenant-n")
	rec.OperationNonce = nil
	require.NoError(t, store.CreateUpgrade(ctx, rec))
	got, err := store.GetUpgrade(ctx, "upg-nononce")
	require.NoError(t, err)
	assert.Empty(t, got.OperationNonce)
}

// TestUpgradeStore_SchemaIdempotent proves the table creation can run on every
// startup of every node.
func TestUpgradeStore_SchemaIdempotent(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	schemas := NewDatabaseSchemas()
	require.NoError(t, schemas.CreateUpgradeRecordsTable(ctx, db))
	require.NoError(t, schemas.CreateUpgradeRecordsTable(ctx, db))

	var reg *string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_regclass('cfgms_upgrade_records')::text`).Scan(&reg))
	require.NotNil(t, reg, "cfgms_upgrade_records must exist")
}

// TestUpgradeStore_AddsPreviousVersionToExistingTable proves a
// cfgms_upgrade_records table without previous_version gains the column when the
// store starts, reads its old record with an empty previous version and stores a
// new one.
func TestUpgradeStore_AddsPreviousVersionToExistingTable(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	_, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `ALTER TABLE cfgms_upgrade_records DROP COLUMN previous_version`)
	require.NoError(t, err)
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	require.NoError(t, setTenantLocal(ctx, tx, "tenant-old"))
	_, err = tx.ExecContext(ctx, `
		INSERT INTO cfgms_upgrade_records (id, steward_id, tenant_id, version, platform, arch, sha256, status,
			initiated_by_subject, initiated_by_tenant, initiated_by_auth_method,
			publisher, signature_digest, bundle_signature, created_at, dispatched_at)
		VALUES ('old-upgrade', 'steward-old', 'tenant-old', 'v1.0.0', 'linux', 'amd64', 'abc', 'committed',
			'operator', 'tenant-old', 'mtls', 'cfgms', 'sha256:cafe', '\xcafe', now(), now())`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	store, err := NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)
	_, err = NewDatabaseUpgradeStore(db, getTestConfig())
	require.NoError(t, err)

	got, err := store.GetUpgrade(ctx, "old-upgrade")
	require.NoError(t, err)
	assert.Equal(t, "v1.0.0", got.Version)
	assert.Empty(t, got.PreviousVersion)

	rec := upgradeTestRecord("new-upgrade", "steward-old", "tenant-old")
	rec.PreviousVersion = "v1.0.0"
	require.NoError(t, store.CreateUpgrade(ctx, rec))
	got, err = store.GetUpgrade(ctx, "new-upgrade")
	require.NoError(t, err)
	assert.Equal(t, "v1.0.0", got.PreviousVersion)
}

// TestDatabaseProvider_CreateUpgradeStore proves the provider creator returns a
// working store on the shared pool.
func TestDatabaseProvider_CreateUpgradeStore(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	provider := &DatabaseProvider{}
	t.Cleanup(func() { _ = provider.Close() })

	store, err := provider.CreateUpgradeStore(getTestConfig())
	require.NoError(t, err)
	require.NotNil(t, store)
	ctx := context.Background()
	require.NoError(t, store.CreateUpgrade(ctx, upgradeTestRecord("upg-provider", "steward-p", "tenant-p")))
	got, err := store.GetUpgrade(ctx, "upg-provider")
	require.NoError(t, err)
	assert.Equal(t, "steward-p", got.StewardID)
}

// TestDatabaseProvider_CreateUpgradeStore_BadConfig proves a configuration the
// provider cannot connect with is reported, not turned into a nil store.
func TestDatabaseProvider_CreateUpgradeStore_BadConfig(t *testing.T) {
	provider := &DatabaseProvider{}
	t.Cleanup(func() { _ = provider.Close() })

	store, err := provider.CreateUpgradeStore(map[string]interface{}{})
	require.Error(t, err)
	assert.Nil(t, store)
}

// provisionUpgradeProbe creates a non-superuser role with only the table
// privileges the upgrade store needs and returns a pool connected as that role.
func provisionUpgradeProbe(t *testing.T, db *sql.DB) *sql.DB {
	t.Helper()
	return provisionTableProbe(t, db, upgradeProbeRole, upgradeProbePassword, tableUpgradeRecords)
}

// provisionTableProbe creates (or re-creates) the non-superuser, non-BYPASSRLS
// role named role with SELECT, INSERT and UPDATE on each of tables (the
// privileges a store needs; no DELETE) and returns a pool connected as that
// role. The tables must already exist and live in one schema. Superusers bypass
// row-level security even under FORCE, so only such a role proves a store works
// under the policies a cluster runs with.
//
//duplication:justified pkg/storage/providers/database/rollout_store_test.go -- same non-superuser probe-role provisioning as provisionRolloutProbe; the role name and tables are parameters here
func provisionTableProbe(t *testing.T, db *sql.DB, role, password string, tables ...string) *sql.DB {
	t.Helper()
	ctx := context.Background()
	require.NotEmpty(t, tables, "a probe role needs at least one table")

	var schemaName string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT n.nspname FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relname = $1
		ORDER BY array_position(current_schemas(false), n.nspname)
		LIMIT 1`, tables[0]).Scan(&schemaName), "must resolve the schema %s lives in", tables[0])
	schemaIdent := pq.QuoteIdentifier(schemaName)
	roleIdent := pq.QuoteIdentifier(role)

	_, _ = db.ExecContext(ctx, fmt.Sprintf(`DROP OWNED BY %s`, roleIdent))
	stmts := []string{
		fmt.Sprintf(`DROP ROLE IF EXISTS %s`, roleIdent),
		fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD %s`, roleIdent, pq.QuoteLiteral(password)),
		fmt.Sprintf(`ALTER ROLE %s SET search_path = %s, public`, roleIdent, schemaIdent),
		fmt.Sprintf(`GRANT USAGE ON SCHEMA %s TO %s`, schemaIdent, roleIdent),
	}
	for _, table := range tables {
		stmts = append(stmts, fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE ON %s TO %s`, pq.QuoteIdentifier(table), roleIdent))
	}
	for _, stmt := range stmts {
		_, err := db.ExecContext(ctx, stmt)
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == pgInsufficientPrivilege {
			t.Skipf("cannot provision a non-superuser probe role (needs CREATEROLE): %v", err)
		}
		require.NoError(t, err, "provisioning probe role %s", role)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), fmt.Sprintf(`DROP OWNED BY %s`, roleIdent))
		_, _ = db.ExecContext(context.Background(), fmt.Sprintf(`DROP ROLE IF EXISTS %s`, roleIdent))
	})

	cfg := getTestConfig()
	probe, err := sql.Open("postgres", fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=%s sslmode=%s",
		cfg["host"], cfg["port"], cfg["database"], role, password, cfg["sslmode"]))
	require.NoError(t, err)
	t.Cleanup(func() { _ = probe.Close() })
	require.NoError(t, probe.Ping())
	return probe
}
