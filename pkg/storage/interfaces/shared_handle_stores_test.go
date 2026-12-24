// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package interfaces_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

// TestOSSStorageManager_LogsSurviveReopen proves that the OSS manager supplies a
// durable log store in a file of its own, and that Close closes it.
func TestOSSStorageManager_LogsSurviveReopen(t *testing.T) {
	dir := t.TempDir()
	flat, db := filepath.Join(dir, "flatfile"), filepath.Join(dir, "cfgms.db")
	ctx := context.Background()
	sm, err := interfaces.CreateOSSStorageManager(flat, db)
	require.NoError(t, err)
	store := sm.GetLogStore()
	require.NotNil(t, store)
	require.FileExists(t, filepath.Join(dir, "cfgms-logs.db"))
	require.NoError(t, store.Append(ctx, timeseries.LogBatch{StewardID: "s-1", Entries: []timeseries.LogEntry{{
		TenantID: "t-1", Source: timeseries.LogSourceSteward, Kind: timeseries.LogKindEntry,
		Time: time.Now(), Received: time.Now(), Message: "started",
	}}}))
	require.NoError(t, sm.Close())
	_, err = store.Status(ctx, "s-1")
	require.ErrorContains(t, err, "database is closed")

	reopened, err := interfaces.CreateOSSStorageManager(flat, db)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	entries, err := reopened.GetLogStore().Query(ctx, timeseries.LogQuery{StewardID: "s-1", Limit: 10})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "started", entries[0].Message)
}

// TestOSSStorageManager_UpgradeAndBatchJobRecordsSurviveReopen proves the
// upgrade and batch job stores the OSS manager takes from the shared bundle
// handle (Issue #6672) are durable: records written through the manager are
// readable from a manager reopened on the same paths, and Close shuts the
// shared handle.
func TestOSSStorageManager_UpgradeAndBatchJobRecordsSurviveReopen(t *testing.T) {
	dir := t.TempDir()
	flat, db := filepath.Join(dir, "flatfile"), filepath.Join(dir, "cfgms.db")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	sm, err := interfaces.CreateOSSStorageManager(flat, db)
	require.NoError(t, err)
	require.NotNil(t, sm.GetUpgradeStore())
	require.NotNil(t, sm.GetBatchJobStore())

	require.NoError(t, sm.GetUpgradeStore().CreateUpgrade(ctx, &business.UpgradeRecord{
		ID: "upg-6672", StewardID: "s-1", TenantID: "t-1", Version: "v1.2.3",
		Platform: "linux", Arch: "amd64", SHA256: "abc123", Status: business.UpgradeStatusDispatched,
		InitiatedBy: business.InitiatedByIdentity{Subject: "admin", TenantID: "t-1", AuthMethod: "api_key"},
		Publisher:   "cfgms", SignatureDigest: "sha256:dead", BundleSignature: []byte{1, 2, 3},
		CreatedAt: now, OperationNonce: []byte{9}, DispatchedAt: now,
	}))
	require.NoError(t, sm.GetBatchJobStore().CreateBatchJob(ctx, &business.BatchJob{
		ID: "job-6672", TenantID: "t-1", Selector: "tag:prod",
		Config: business.BatchJobConfig{BatchSize: 1}, Targets: []string{"s-1"},
		Status: business.BatchJobStatusRunning, CreatedAt: now, UpdatedAt: now,
		Steps: []business.BatchStep{{Index: 0, StewardIDs: []string{"s-1"}, Status: business.BatchStepStatusRunning}},
	}))

	upgrade, batch := sm.GetUpgradeStore(), sm.GetBatchJobStore()
	require.NoError(t, sm.Close())
	_, err = upgrade.GetUpgrade(ctx, "upg-6672")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "database is closed")
	_, err = batch.GetBatchJob(ctx, "job-6672")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "database is closed")

	reopened, err := interfaces.CreateOSSStorageManager(flat, db)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	gotUpgrade, err := reopened.GetUpgradeStore().GetUpgrade(ctx, "upg-6672")
	require.NoError(t, err)
	assert.Equal(t, "s-1", gotUpgrade.StewardID)
	gotJob, err := reopened.GetBatchJobStore().GetBatchJob(ctx, "job-6672")
	require.NoError(t, err)
	assert.Equal(t, "t-1", gotJob.TenantID)
}
