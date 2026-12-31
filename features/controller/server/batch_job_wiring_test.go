// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests for wireBatchJobStore (Issue #6568): the controller-startup call site
// that hands the rolling batch job store the storage provider created, and an
// executor built over it, to the HTTP API server, with no in-memory fallback.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// batchJobCreateBody is a valid POST /api/v1/jobs body: a selector that parses
// and a positive batch size.
const batchJobCreateBody = `{"selector":"all","batch_size":1}`

// seedJobsAPIKey stores a jobs:write API key for upgradeWiringTenant in the
// controller secret store, the durable record every controller node loads API
// keys from, and returns the plaintext. No env-seeded test key holds
// jobs:write. cfg is the configuration of the server that serves the key, and
// that server must not be built yet: it indexes the store's API keys at startup.
func seedJobsAPIKey(t *testing.T, cfg *config.Config) string {
	t.Helper()
	store, err := api.NewSecretStore(cfg)
	require.NoError(t, err)

	keyBytes := make([]byte, 32)
	_, err = rand.Read(keyBytes)
	require.NoError(t, err)
	key := "batch-job-wiring-" + hex.EncodeToString(keyBytes)
	sum := sha256.Sum256([]byte(key))
	keyHash := hex.EncodeToString(sum[:])
	require.NoError(t, store.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key:         keyHash,
		Value:       keyHash,
		TenantID:    upgradeWiringTenant,
		CreatedBy:   "batch-job-wiring-test",
		Description: "batch job wiring test key",
		Tags:        []string{"api-key"},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: string(secretsif.SecretTypeAPIKey),
			"id":                            "batch-job-wiring-key",
			"permissions":                   "jobs:write",
		},
	}))
	require.NoError(t, store.Close())
	return key
}

// batchJobWiringJob is a job under the seeded key's tenant with two targets and
// one completed step. Empty ID lists are written as empty, non-nil slices, the
// form the stores return, so a job read back can be compared as a whole.
func batchJobWiringJob(id string) *business.BatchJob {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &business.BatchJob{
		ID:       id,
		TenantID: upgradeWiringTenant,
		Selector: "all",
		Config:   business.BatchJobConfig{BatchSize: 1, PreviousConfigRef: "cfg-v1"},
		Targets:  []string{"steward-batch-a", "steward-batch-b"},
		Status:   business.BatchJobStatusRunning,
		ControlActions: []business.BatchJobControlAction{
			{Action: business.BatchJobActionPause, Actor: "batch-job-wiring-key", At: now.Add(time.Second)},
			{Action: business.BatchJobActionResume, Actor: "batch-job-wiring-key", At: now.Add(2 * time.Second)},
		},
		Steps: []business.BatchStep{{
			Index:      0,
			StewardIDs: []string{"steward-batch-a"},
			Status:     business.BatchStepStatusCompleted,
			FailedIDs:  []string{},
		}},
		CreatedAt:   now,
		UpdatedAt:   now,
		InitiatedBy: "batch-job-wiring-key",
	}
}

// uniqueBatchJobID returns a job id no earlier run used: the PostgreSQL test
// database is shared between runs.
func uniqueBatchJobID(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 8)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return prefix + "-" + hex.EncodeToString(b)
}

// assertJobBody checks that a GET body carries the job's id, tenant and targets.
func assertJobBody(t *testing.T, body string, job *business.BatchJob) {
	t.Helper()
	assert.Contains(t, body, job.ID)
	assert.Contains(t, body, job.TenantID)
	for _, target := range job.Targets {
		assert.Contains(t, body, target)
	}
}

// TestWireBatchJobStore_SQLiteProviderStoreIsWiredAndDurable proves the
// single-node shape: the SQLite provider's creator supplies the store, New wires
// it to the router, and a job written through that store survives a restart of
// the storage manager on the same files.
//
// Against a server.go that builds its own memory store again this test fails at
// the GET: the job is written to the provider's store, which the handlers would
// not read, so GET /api/v1/jobs/{id} answers 404 NOT_FOUND instead of 200.
func TestWireBatchJobStore_SQLiteProviderStoreIsWiredAndDurable(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	key := seedJobsAPIKey(t, cfg)
	srv := upgradeWiringServer(t, cfg)

	store := srv.storageManager.GetBatchJobStore()
	require.NotNil(t, store, "the SQLite provider implements BatchJobStoreCreator")

	code, body := callUpgradeAPI(t, srv, key, http.MethodGet, "/api/v1/jobs/no-such-job", "")
	assert.Equal(t, http.StatusNotFound, code, "a wired store answers not-found, not 503: %s", body)

	job := batchJobWiringJob("job-sqlite-durable")
	require.NoError(t, store.CreateBatchJob(context.Background(), job))
	code, body = callUpgradeAPI(t, srv, key, http.MethodGet, "/api/v1/jobs/"+job.ID, "")
	require.Equal(t, http.StatusOK, code, "the router must read the provider's store: %s", body)
	assertJobBody(t, body, job)

	// A second manager on the same flatfile root and SQLite file (a restart).
	restarted, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = restarted.Close() })
	require.NotNil(t, restarted.GetBatchJobStore())
	got, err := restarted.GetBatchJobStore().GetBatchJob(context.Background(), job.ID)
	require.NoError(t, err)
	assert.Equal(t, job, got, "the job, its targets and its steps are unchanged after the restart")
}

// TestWireBatchJobStore_ProviderWithoutCreatorLeavesEndpointAt503 is the
// no-fallback rule: a server whose provider has no BatchJobStoreCreator holds no
// batch job store, and every batch job endpoint answers 503 SERVICE_UNAVAILABLE.
// The POST, with a valid body, answering 503 rather than 202 is the proof that
// no memory store was constructed in its place: handleCreateJob checks for a nil
// store before anything else, and any store would have accepted the job.
func TestWireBatchJobStore_ProviderWithoutCreatorLeavesEndpointAt503(t *testing.T) {
	installSQLiteWithoutOptionalStoreCreators(t)
	cfg := servernewCharConfig(t)
	key := seedJobsAPIKey(t, cfg)
	srv := upgradeWiringServer(t, cfg)

	require.Nil(t, srv.storageManager.GetBatchJobStore(),
		"a provider without BatchJobStoreCreator leaves the manager's store nil; nothing falls back to memory")

	for _, req := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/jobs", batchJobCreateBody},
		{http.MethodGet, "/api/v1/jobs/no-such-job", ""},
		{http.MethodGet, "/api/v1/jobs", ""},
	} {
		code, body := callUpgradeAPI(t, srv, key, req.method, req.path, req.body)
		assert.Equal(t, http.StatusServiceUnavailable, code, "%s %s: %s", req.method, req.path, body)
		assert.Contains(t, body, "SERVICE_UNAVAILABLE", "%s %s", req.method, req.path)
	}
}

// TestWireBatchJobStore_NoPublisherRefusesPostWith503: a server built without
// transport configuration has no command publisher. The batch job store is still
// wired, but no executor is, so POST /api/v1/jobs answers 503
// SERVICE_UNAVAILABLE and stores nothing, while the GET endpoints read the store.
// The POST resolves to a registered steward, so a job that was accepted would be
// dispatched through the absent publisher.
func TestWireBatchJobStore_NoPublisherRefusesPostWith503(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	key := seedJobsAPIKey(t, cfg)
	srv := upgradeWiringServer(t, cfg)

	require.Nil(t, srv.commandPublisher, "a server built without transport configuration has no command publisher")
	require.NotNil(t, srv.storageManager.GetBatchJobStore(), "the SQLite provider implements BatchJobStoreCreator")
	require.NoError(t, srv.controllerService.RegisterSteward("steward-no-publisher", upgradeWiringTenant, "127.0.0.1:0", "online"))

	code, body := callUpgradeAPI(t, srv, key, http.MethodPost, "/api/v1/jobs", batchJobCreateBody)
	require.Equal(t, http.StatusServiceUnavailable, code, "a job must not be accepted without a command publisher: %s", body)
	assert.Contains(t, body, "SERVICE_UNAVAILABLE")

	code, body = callUpgradeAPI(t, srv, key, http.MethodGet, "/api/v1/jobs?limit=500", "")
	require.Equal(t, http.StatusOK, code, "the list still reads the store: %s", body)
	var list struct {
		Data []json.RawMessage `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &list), body)
	assert.Empty(t, list.Data, "the refused POST must store no job: %s", body)

	code, body = callUpgradeAPI(t, srv, key, http.MethodGet, "/api/v1/jobs/no-such-job", "")
	assert.Equal(t, http.StatusNotFound, code, "a wired store answers not-found, not 503: %s", body)
}

func TestWireBatchJobStore_NilArgumentsAreNoops(t *testing.T) {
	t.Parallel()
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "batch-job-wiring-nil.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })

	assert.NotPanics(t, func() { wireBatchJobStore(nil, sm, nil, nil, logging.NewNoopLogger()) })
	assert.NotPanics(t, func() { wireBatchJobStore(newBareAPIServer(t), nil, nil, nil, logging.NewNoopLogger()) })
}

// batchJobNode builds one controller Server of a two-node test from cfg with its
// batch job store and executor rewired to the store in sm.
func batchJobNode(t *testing.T, cfg *config.Config, sm *interfaces.StorageManager) (*Server, business.BatchJobStore) {
	t.Helper()
	srv := upgradeWiringServer(t, cfg)
	wireBatchJobStore(srv.httpServer, sm, &serverBatchjobFleetQuery{svc: srv.controllerService}, srv.commandPublisher, logging.NewNoopLogger())
	store := sm.GetBatchJobStore()
	require.NotNil(t, store)
	return srv, store
}

// requireCrossNodeBatchJobs is the shared body of the two-node tests. nodeA and
// nodeB are separate controller Servers whose batch job stores are separate
// handles on one shared database. A job created through node A's store must be
// returned by GET /api/v1/jobs/{id} on node B and listed by GET /api/v1/jobs on
// node B.
func requireCrossNodeBatchJobs(t *testing.T, key string, nodeB *Server, storeA business.BatchJobStore) {
	t.Helper()
	job := batchJobWiringJob(uniqueBatchJobID(t, "job-cross-node"))
	require.NoError(t, storeA.CreateBatchJob(context.Background(), job))

	code, body := callUpgradeAPI(t, nodeB, key, http.MethodGet, "/api/v1/jobs/"+job.ID, "")
	require.Equal(t, http.StatusOK, code, "node B must return a job created through node A: %s", body)
	assertJobBody(t, body, job)

	code, body = callUpgradeAPI(t, nodeB, key, http.MethodGet, "/api/v1/jobs?limit=500", "")
	require.Equal(t, http.StatusOK, code, body)
	assert.Contains(t, body, job.ID, "node B must list a job created through node A")
}

// TestWireBatchJobStore_TwoNodesShareBatchJobs is the cluster property: two
// controller Servers, each on its own cluster storage manager (its own
// connection pool) to one database. A job created through the first node's
// store is read and listed through the second node's router. It skips when
// PostgreSQL is unreachable (Docker integration tier).
func TestWireBatchJobStore_TwoNodesShareBatchJobs(t *testing.T) {
	smA := clusterStorageManagerOrSkip(t)
	smB := clusterStorageManagerOrSkip(t)
	require.Equal(t, "database", smA.GetProviderName())
	require.NotNil(t, smA.GetBatchJobStore(), "the database provider implements BatchJobStoreCreator")
	require.NotSame(t, smA.GetBatchJobStore(), smB.GetBatchJobStore(), "each node holds its own store handle")

	_, storeA := batchJobNode(t, servernewCharConfig(t), smA)
	cfgB := servernewCharConfig(t)
	key := seedJobsAPIKey(t, cfgB)
	nodeB, _ := batchJobNode(t, cfgB, smB)
	requireCrossNodeBatchJobs(t, key, nodeB, storeA)
}

// TestWireBatchJobStore_TwoNodesShareBatchJobs_SQLite runs the cross-node
// scenario over two SQLite store handles on one file, which needs no external
// infrastructure.
func TestWireBatchJobStore_TwoNodesShareBatchJobs_SQLite(t *testing.T) {
	t.Parallel()
	sharedDB := filepath.Join(t.TempDir(), "shared-batch-jobs.db")
	smA, err := interfaces.CreateOSSStorageManager(t.TempDir(), sharedDB)
	require.NoError(t, err)
	t.Cleanup(func() { _ = smA.Close() })
	smB, err := interfaces.CreateOSSStorageManager(t.TempDir(), sharedDB)
	require.NoError(t, err)
	t.Cleanup(func() { _ = smB.Close() })
	require.NotSame(t, smA.GetBatchJobStore(), smB.GetBatchJobStore(), "each node holds its own store handle")

	_, storeA := batchJobNode(t, servernewCharConfig(t), smA)
	cfgB := servernewCharConfig(t)
	key := seedJobsAPIKey(t, cfgB)
	nodeB, _ := batchJobNode(t, cfgB, smB)
	requireCrossNodeBatchJobs(t, key, nodeB, storeA)
}

// TestWireBatchJobStore_InMemoryStorageServesJobs runs the job endpoints over
// the storage manager every test server gets from pkg/testing.SetupTestStorage,
// whose SQLite path is an in-memory database. Jobs with steps written through
// the manager's store are listed by GET /api/v1/jobs and returned by
// GET /api/v1/jobs/{id}.
//
// Against a store that lets its pool open a second connection to the in-memory
// DSN the list answers 500: the step read lands on a connection whose database
// has no batch_steps table.
func TestWireBatchJobStore_InMemoryStorageServesJobs(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	key := seedJobsAPIKey(t, cfg)
	srv, store := batchJobNode(t, cfg, pkgtesting.SetupTestStorage(t))

	jobs := []*business.BatchJob{batchJobWiringJob("job-in-memory-1"), batchJobWiringJob("job-in-memory-2")}
	for _, job := range jobs {
		require.NoError(t, store.CreateBatchJob(context.Background(), job))
	}

	code, body := callUpgradeAPI(t, srv, key, http.MethodGet, "/api/v1/jobs", "")
	require.Equal(t, http.StatusOK, code, "the list must read jobs and their steps: %s", body)
	for _, job := range jobs {
		assert.Contains(t, body, job.ID)
	}

	for _, job := range jobs {
		code, body = callUpgradeAPI(t, srv, key, http.MethodGet, "/api/v1/jobs/"+job.ID, "")
		require.Equal(t, http.StatusOK, code, body)
		assertJobBody(t, body, job)
	}
}

// batchJobOnlySQLite is the real SQLite provider with BusinessStoreOpener hidden
// (embedding only StorageProvider drops OpenBusinessStores) and
// CreateBatchJobStore forwarded, so CreateOSSStorageManager takes its per-store
// path and wireOSSSQLiteExtraStores wires the batch job store.
type batchJobOnlySQLite struct {
	interfaces.StorageProvider
	creator interfaces.BatchJobStoreCreator
}

func (p batchJobOnlySQLite) CreateBatchJobStore(cfg map[string]interface{}) (business.BatchJobStore, error) {
	return p.creator.CreateBatchJobStore(cfg)
}

// TestCreateOSSStorageManager_NonBundleSQLiteProviderWiresBatchJobStore covers
// the per-store wiring site: a SQLite provider without the bundle opener still
// supplies a working batch job store, and closing the manager closes it.
func TestCreateOSSStorageManager_NonBundleSQLiteProviderWiresBatchJobStore(t *testing.T) {
	original, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	creator, ok := original.(interfaces.BatchJobStoreCreator)
	require.True(t, ok, "the sqlite provider implements BatchJobStoreCreator")
	wrapper := batchJobOnlySQLite{StorageProvider: original, creator: creator}
	_, isOpener := interface{}(wrapper).(interfaces.BusinessStoreOpener)
	require.False(t, isOpener, "the wrapper must not implement BusinessStoreOpener")
	interfaces.RegisterStorageProvider(wrapper)
	t.Cleanup(func() { interfaces.RegisterStorageProvider(original) })

	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "batch-job-non-bundle.db"))
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = sm.Close()
		}
	})

	store := sm.GetBatchJobStore()
	require.NotNil(t, store, "wireOSSSQLiteExtraStores wires the batch job store")
	ctx := context.Background()
	job := batchJobWiringJob("job-non-bundle")
	require.NoError(t, store.CreateBatchJob(ctx, job))
	got, err := store.GetBatchJob(ctx, job.ID)
	require.NoError(t, err)
	assert.Equal(t, job.Targets, got.Targets)
	require.NoError(t, store.HealthCheck(ctx))

	require.NoError(t, sm.Close())
	closed = true
	assert.Error(t, store.HealthCheck(ctx), "closing the manager closes its batch job store")
}
