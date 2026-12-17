// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

func TestRunStore_CreateGrantNeverRevivesAnEndedGrant(t *testing.T) {
	store := newTestRunStore(t)
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, time.Hour, business.RunOrigin{}))
	require.NoError(t, store.EndGrant("dev-1", "exec-1"))

	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, time.Hour, business.RunOrigin{}))
	_, err := store.LookupGrant("dev-1", "exec-1")
	assert.ErrorIs(t, err, ErrGrantConsumed, "a completion end is never cleared by a re-create")
	require.NoError(t, store.CreateExecutionGrant("dev-2", "tenant-2", "exec-1", []string{"runs:write"}, time.Hour, business.RunOrigin{}))
	_, err = store.LookupGrant("dev-2", "exec-1")
	assert.ErrorIs(t, err, ErrGrantNotFound, "a re-create never moves the grant to another device")
}

func TestRunStore_CreateGrantKeepsTheExpiryOfALiveGrant(t *testing.T) {
	store := newTestRunStore(t)
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 5*time.Minute, business.RunOrigin{}))
	first, err := store.LookupGrant("dev-1", "exec-1")
	require.NoError(t, err)

	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read", "runs:write"}, 50*time.Minute, business.RunOrigin{}))
	g, err := store.LookupGrant("dev-1", "exec-1")
	require.NoError(t, err)
	assert.True(t, first.CreatedAt.Equal(g.CreatedAt), "a re-create keeps created_at")
	assert.True(t, first.ExpiresAt.Equal(g.ExpiresAt), "a re-create never extends a live grant")
	assert.Equal(t, []string{"runs:read"}, g.Scope, "a re-create never widens a live grant")
}

func TestRunStore_FailedSendEndIsRevivedWithinTheScriptTimeoutCap(t *testing.T) {
	store := newTestRunStore(t)
	now := time.Now().UTC()
	firstCreated := now.Add(-50 * time.Minute)
	require.NoError(t, store.createExecutionGrantAt(firstCreated, "dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 5*time.Minute, scriptmodule.MaxScriptTimeout, business.RunOrigin{}))
	require.NoError(t, store.EndGrantAfterFailedSend("dev-1", "exec-1"))
	_, err := store.LookupGrant("dev-1", "exec-1")
	require.ErrorIs(t, err, ErrGrantConsumed, "a failed send ends the grant")

	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 30*time.Minute, business.RunOrigin{}))
	g, err := store.LookupGrant("dev-1", "exec-1")
	require.NoError(t, err, "the re-send revives a grant ended by a failed send")
	assert.WithinDuration(t, firstCreated, g.CreatedAt, time.Second, "the first created_at is kept")
	assert.WithinDuration(t, firstCreated.Add(scriptmodule.MaxScriptTimeout), g.ExpiresAt, time.Second,
		"repeated failed sends never stretch access past the script timeout cap from the first creation")

	// A failed send followed by a cancel stays ended.
	require.NoError(t, store.EndGrantAfterFailedSend("dev-1", "exec-1"))
	require.NoError(t, store.EndGrant("dev-1", "exec-1"))
	require.NoError(t, store.EndGrantAfterFailedSend("dev-1", "exec-1"))
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 30*time.Minute, business.RunOrigin{}))
	_, err = store.LookupGrant("dev-1", "exec-1")
	assert.ErrorIs(t, err, ErrGrantConsumed, "an EndGrant end overrides a failed-send end for good")
}

func TestRunStore_EndGrantIsBoundToTheDevice(t *testing.T) {
	store := newTestRunStore(t)
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, time.Hour, business.RunOrigin{}))
	require.NoError(t, store.EndGrant("dev-other", "exec-1"))
	_, err := store.LookupGrant("dev-1", "exec-1")
	assert.NoError(t, err, "another device cannot end the grant")
	require.NoError(t, store.EndGrant("dev-1", "exec-1"))
	_, err = store.LookupGrant("dev-1", "exec-1")
	assert.ErrorIs(t, err, ErrGrantConsumed)
}

func TestNewScriptExecution_CarriesDeclaredTimeout(t *testing.T) {
	qe := newScriptExecution(scriptExecutionSpec{
		executionID: "e1", runID: "run", jobID: "job", tenantID: "t", scriptRef: "s1",
		shell: scriptmodule.ShellBash, timeout: 90 * time.Second, workflow: &WorkflowOrigin{ExecutionID: "x"},
	})
	assert.Equal(t, 90*time.Second, qe.Timeout)
}

// A grant keeps the origin it was first created with, across a reopen of the store;
// a grant written by an N-1 controller (a table without the origin column, migrated
// by Init) reads the zero origin, which is not known, and N-1 SQL still reads a grant
// written here (Epic #6900).
func TestRunStore_GrantOriginStoredAndN1RowsReadUnknown(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "runs.db")
	db, err := sqlitefile.Open(path)
	require.NoError(t, err)
	// The N-1 table, as an earlier release created it, with one grant in it.
	_, err = db.Exec(`CREATE TABLE execution_grants (
    execution_id TEXT NOT NULL PRIMARY KEY, device_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
    scope_json TEXT NOT NULL, created_at DATETIME NOT NULL, expires_at DATETIME NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0)`)
	require.NoError(t, err)
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO execution_grants VALUES (?, ?, ?, ?, ?, ?, 0)`,
		"exec-old", "dev-1", "tenant-1", `["runs:read"]`, now, now.Add(time.Hour))
	require.NoError(t, err)

	store := NewRunStoreSQL(db)
	require.NoError(t, store.Init(ctx))
	old, err := store.LookupGrant("dev-1", "exec-old")
	require.NoError(t, err)
	assert.False(t, old.Origin.Known(), "an N-1 grant has no known origin")

	origin := business.RunOrigin{Kind: business.RunOriginGrant, ID: "grant-1", Tenant: "tenant-1"}
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-new", []string{"runs:read"}, time.Hour, origin))
	var scope string
	require.NoError(t, db.QueryRow(`SELECT scope_json FROM execution_grants WHERE execution_id = ? AND device_id = ?`,
		"exec-new", "dev-1").Scan(&scope), "the N-1 read of a grant written now")
	assert.Equal(t, `["runs:read"]`, scope)
	require.NoError(t, db.Close())

	reopened, err := NewRunStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	require.NoError(t, reopened.Init(ctx))
	g, err := reopened.LookupGrant("dev-1", "exec-new")
	require.NoError(t, err)
	assert.Equal(t, origin, g.Origin, "the origin survives a restart")
}
