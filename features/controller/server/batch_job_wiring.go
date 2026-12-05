// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/batchjob"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
)

// wireBatchJobStore hands the batch job store, and a rolling-batch executor
// built over it, to the HTTP API server (Issue #6568; the endpoints are from
// Issue #2296).
//
// The store comes from the configured storage provider's optional
// interfaces.BatchJobStoreCreator: the shared database provider in a cluster,
// the SQLite provider on a single node. A job, its targets and its steps
// therefore survive a controller restart and read the same from every node. A
// provider without the creator leaves GetBatchJobStore nil; then neither the
// store nor the executor is set and the batch job endpoints keep answering 503
// SERVICE_UNAVAILABLE — there is no in-memory fallback. A nil interface is
// checked before SetBatchJobStore so the server is never handed a typed nil.
//
// publisher is the concrete *commands.Publisher so a controller built without
// one (no transport configuration or no certificate manager) is detected as a
// true nil pointer. Then the store is still set, so GET /api/v1/jobs and
// GET /api/v1/jobs/{id} read it, but no executor is built: POST /api/v1/jobs
// answers 503 SERVICE_UNAVAILABLE and stores nothing.
func wireBatchJobStore(httpServer *api.Server, storageManager *interfaces.StorageManager, fleetQuery batchjob.FleetQuery, publisher *commands.Publisher, logger logging.Logger) {
	if httpServer == nil || storageManager == nil {
		return
	}
	store := storageManager.GetBatchJobStore()
	if store == nil {
		logger.Warn("Storage provider supplies no batch job store; the batch job endpoints answer 503",
			"provider", logging.SanitizeLogValue(storageManager.GetProviderName()))
		return
	}
	httpServer.SetBatchJobStore(store)
	if publisher == nil {
		logger.Warn("no command publisher; batch job execution is disabled and POST /api/v1/jobs answers 503",
			"provider", logging.SanitizeLogValue(storageManager.GetProviderName()))
		return
	}
	httpServer.SetBatchJobExecutor(batchjob.NewRollingBatchExecutor(
		store,
		fleetQuery,
		publisher,
		batchjob.NewDnaRoleQuorumChecker(),
		logger,
	))
	logger.Info("Batch job store and executor wired to HTTP API server",
		"provider", logging.SanitizeLogValue(storageManager.GetProviderName()))
}
