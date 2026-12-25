// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"time"

	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	loginterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
	"github.com/cfgis/cfgms/pkg/logging/providers/file"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// auditActionLogEntriesCleaned is the audit action of a pass over the controller's stored
// log entries.
const auditActionLogEntriesCleaned = "log_entries_cleaned"

// logCleanupAuditTimeout bounds how long an event waits for a place in the audit queue.
const logCleanupAuditTimeout = 5 * time.Second

// defaultLogFiles returns the settings of the log files of a controller that has none set.
var defaultLogFiles = file.DefaultFileConfig

// startLogCleanup starts the background cleanup of the controller's own log. A process
// without an open log provider, such as a tool that builds a Server, has none.
func (s *Server) startLogCleanup(logger logging.Logger) (stop func()) {
	manager := logging.GetGlobalLoggingManager()
	if manager == nil || !manager.IsOpen() {
		return func() {}
	}
	return controllerrun.StartLogCleanup(workflow.PresentLogForm(), logger,
		logCleanupAudit(s.auditManager, logger), storedLogs(manager.GetProvider())...)
}

// storedLogs returns the logs that the controller may have written: that of provider, and
// the files in the default directory, which stay there when another provider or directory
// is configured later.
func storedLogs(provider loginterfaces.LoggingProvider) []loginterfaces.StoredEntryEditor {
	defaults := file.NewStoredFiles(defaultLogFiles())
	editor, ok := provider.(loginterfaces.StoredEntryEditor)
	if !ok {
		return []loginterfaces.StoredEntryEditor{defaults}
	}
	if own, isFile := provider.(*file.FileProvider); isFile && own.WritesTo(defaultLogFiles()) {
		return []loginterfaces.StoredEntryEditor{editor}
	}
	return []loginterfaces.StoredEntryEditor{editor, defaults}
}

// logCleanupAudit returns the observer that records a pass. The event holds the number of
// changed entries only.
func logCleanupAudit(auditManager *audit.Manager, logger logging.Logger) func(changed int, finished bool) {
	if auditManager == nil {
		return nil
	}
	return func(changed int, finished bool) {
		ctx, cancel := context.WithTimeout(context.Background(), logCleanupAuditTimeout)
		defer cancel()
		event := audit.SystemEvent(audit.SystemTenantID, auditActionLogEntriesCleaned,
			"Pass over the stored log entries of the controller").
			Detail("entries_changed", changed)
		if !finished {
			event = event.Result(business.AuditResultFailure).Severity(business.AuditSeverityMedium)
		}
		if err := auditManager.RecordEvent(ctx, event); err != nil {
			logger.Warn("Failed to record log cleanup audit event", "error", logging.SanitizeLogValue(err.Error()))
		}
	}
}
