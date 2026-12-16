// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestScriptRunStore_Contract runs the shared ScriptRunStore contract (Issue
// #4528) against PostgreSQL.
func TestScriptRunStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseScriptRunStore(db, getTestConfig())
	require.NoError(t, err)
	business.ScriptRunStoreContract(t, store)
}

// TestExecutionQueueStore_Contract runs the shared ExecutionQueueStore contract
// (Issue #4528), including the concurrent-claim guarantee, against PostgreSQL.
func TestExecutionQueueStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseExecutionQueueStore(db, getTestConfig())
	require.NoError(t, err)
	business.ExecutionQueueStoreContract(t, store)
}

// TestScriptRunTables_UseCfgmsPrefix asserts the shared run tables carry the
// cfgms_ prefix and that the unprefixed names are not created (Issue #4548).
// Schema creation runs twice to prove it is idempotent.
func TestScriptRunTables_UseCfgmsPrefix(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	schemas := NewDatabaseSchemas()
	require.NoError(t, schemas.CreateScriptRunTables(ctx, db))
	require.NoError(t, schemas.CreateScriptRunTables(ctx, db))

	exists := func(name string) bool {
		var reg *string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, name).Scan(&reg))
		return reg != nil
	}
	for _, name := range []string{"cfgms_script_runs", "cfgms_script_run_jobs", "cfgms_execution_grants"} {
		require.True(t, exists(name), "%s must exist", name)
	}
	for _, name := range []string{"script_runs", "script_run_jobs", "execution_grants"} {
		require.False(t, exists(name), "%s must not exist", name)
	}
}

// TestScriptRunStore_GrantOriginMixedVersions: a grant row written by N-1 SQL (no
// origin column in the insert) reads back with no known origin, which the relay
// refuses; N-1 SQL still reads a grant written with an origin (Epic #6900).
func TestScriptRunStore_GrantOriginMixedVersions(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseScriptRunStore(db, getTestConfig())
	require.NoError(t, err)
	ctx := context.Background()
	now := time.Now().UTC()

	_, err = db.ExecContext(ctx, `INSERT INTO cfgms_execution_grants
		(execution_id, device_id, tenant_id, scope_json, created_at, expires_at, consumed)
		VALUES ($1, $2, $3, $4, $5, $6, false)`, "exec-n1", "dev-1", "tenant-1", `["runs:read"]`, now, now.Add(time.Hour))
	require.NoError(t, err)
	g, err := store.LookupGrant(ctx, "dev-1", "exec-n1")
	require.NoError(t, err)
	assert.False(t, g.Origin.Known(), "a grant written by N-1 has no known origin")

	origin := business.RunOrigin{Kind: business.RunOriginGrant, ID: "grant-1", Tenant: "tenant-1"}
	require.NoError(t, store.CreateExecutionGrant(ctx, &business.ExecutionGrant{DeviceID: "dev-1", TenantID: "tenant-1",
		ExecutionID: "exec-n", Scope: []string{"runs:read"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: origin}))
	var tenantID string
	var consumed bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT tenant_id, consumed FROM cfgms_execution_grants
		WHERE execution_id = $1 AND device_id = $2`, "exec-n", "dev-1").Scan(&tenantID, &consumed), "the N-1 read of an N grant")
	assert.Equal(t, "tenant-1", tenantID)
	assert.False(t, consumed)
	g, err = store.LookupGrant(ctx, "dev-1", "exec-n")
	require.NoError(t, err)
	assert.Equal(t, origin, g.Origin)
}
