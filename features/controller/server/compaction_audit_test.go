// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// compactionEntries returns the audit entries of compactions by action.
func compactionEntries(t *testing.T, manager *audit.Manager) map[string]*business.AuditEntry {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, manager.Flush(ctx))
	entries, err := manager.QueryEntries(ctx, &business.AuditFilter{TenantID: audit.SystemTenantID, Limit: 100,
		Actions: []string{auditActionCompactionStarted, auditActionCompactionFinished, auditActionCompactionFailed}})
	require.NoError(t, err)
	byAction := map[string]*business.AuditEntry{}
	for _, entry := range entries {
		require.NotContains(t, byAction, entry.Action)
		byAction[entry.Action] = entry
	}
	return byAction
}

// A started controller compacts a database file that is due and records the start and the
// end in its audit trail.
func TestServer_CompactionIsAudited(t *testing.T) {
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	cfg := relayWiringConfig(t)
	storageManager, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	require.NoError(t, err)
	require.NoError(t, storageManager.Close())
	db, err := sqlitefile.Open(cfg.Storage.SQLitePath)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO script_run_text_erase (id, compacted) VALUES (1, 0) ON CONFLICT (id) DO UPDATE SET compacted = 0`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	srv, _ := relayWiringStart(t, cfg)
	var entries map[string]*business.AuditEntry
	require.Eventually(t, func() bool {
		entries = compactionEntries(t, srv.auditManager)
		return len(entries) == 2
	}, time.Minute, 50*time.Millisecond)

	started, finished := entries[auditActionCompactionStarted], entries[auditActionCompactionFinished]
	require.NotNil(t, started)
	require.NotNil(t, finished)
	assert.NotZero(t, started.Details["size_before_bytes"])
	assert.Equal(t, business.AuditResultSuccess, finished.Result)
	assert.Equal(t, started.Details["size_before_bytes"], finished.Details["size_before_bytes"])
	assert.NotZero(t, finished.Details["size_after_bytes"])
	assert.Contains(t, finished.Details, "duration_ms")
}

// The entry of a failed compaction holds the kind of the failure and nothing of its text.
func TestCompactionAudit_Failure(t *testing.T) {
	manager, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Stop(context.Background()) })

	compactionAudit(manager, logging.NewNoopLogger())(controllerrun.CompactionEvent{
		State: controllerrun.CompactionFailed, Reason: controllerrun.CompactionReasonDiskSpace,
		Duration: 1500 * time.Millisecond, BytesBefore: 4096,
	})

	entries := compactionEntries(t, manager)
	require.Len(t, entries, 1)
	failed := entries[auditActionCompactionFailed]
	require.NotNil(t, failed)
	assert.Equal(t, business.AuditResultFailure, failed.Result)
	assert.Equal(t, business.AuditSeverityMedium, failed.Severity)
	assert.EqualValues(t, 4096, failed.Details["size_before_bytes"])
	assert.EqualValues(t, 1500, failed.Details["duration_ms"])
	assert.Equal(t, controllerrun.CompactionReasonDiskSpace, failed.Details["reason"])
}

// A controller without an audit manager compacts all the same.
func TestCompactionAudit_WithoutAuditManager(t *testing.T) {
	assert.Nil(t, compactionAudit(nil, logging.NewNoopLogger()))
}
