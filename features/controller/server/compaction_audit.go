// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"time"

	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The audit actions of a compaction of the controller's SQLite database file.
const (
	auditActionCompactionStarted  = "database_compaction_started"
	auditActionCompactionFinished = "database_compaction_finished"
	auditActionCompactionFailed   = "database_compaction_failed"
)

// compactionAuditTimeout bounds how long an event waits for a place in the audit queue.
// The entry itself is written in the background, which may have to wait for the compaction
// to release the write lock.
const compactionAuditTimeout = 5 * time.Second

// compactionAudit returns the observer that records the start and the end of each
// compaction. The events hold durations, sizes and the kind of a failure only.
func compactionAudit(auditManager *audit.Manager, logger logging.Logger) func(controllerrun.CompactionEvent) {
	if auditManager == nil {
		return nil
	}
	return func(e controllerrun.CompactionEvent) {
		ctx, cancel := context.WithTimeout(context.Background(), compactionAuditTimeout)
		defer cancel()
		if err := auditManager.RecordEvent(ctx, compactionAuditEvent(e)); err != nil {
			logger.Warn("Failed to record database compaction audit event",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

func compactionAuditEvent(e controllerrun.CompactionEvent) *audit.AuditEventBuilder {
	event := func(action, description string) *audit.AuditEventBuilder {
		return audit.SystemEvent(audit.SystemTenantID, action, description).Detail("size_before_bytes", e.BytesBefore)
	}
	switch e.State {
	case controllerrun.CompactionStarted:
		return event(auditActionCompactionStarted, "Compaction of the controller database started")
	case controllerrun.CompactionFinished:
		return event(auditActionCompactionFinished, "Compaction of the controller database finished").
			Detail("duration_ms", e.Duration.Milliseconds()).
			Detail("size_after_bytes", e.BytesAfter)
	default:
		return event(auditActionCompactionFailed, "Compaction of the controller database failed").
			Detail("duration_ms", e.Duration.Milliseconds()).
			Detail("reason", e.Reason).
			Result(business.AuditResultFailure).
			Severity(business.AuditSeverityMedium)
	}
}
