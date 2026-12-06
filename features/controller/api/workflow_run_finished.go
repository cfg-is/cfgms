// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// workflowRunFinishedAuditAction is the audit action of a run that reached a terminal
// state; workflow.run records only that it started.
const workflowRunFinishedAuditAction = "workflow.run.finished"

// RunFinishedAuditHook returns the engine's run-finished hook
// (workflow.WithRunFinishedHook): it records workflow.run.finished under the run's tenant
// for every execution that carries a run record — the final status, the execution ID,
// who started it and on what authority, the version, the owner tenant and the fan-out ID
// when set. It records no inputs, variables or error text. A nil manager records nothing.
func RunFinishedAuditHook(manager *audit.Manager, logger logging.Logger) func(workflow.FinishedRun) {
	return func(run workflow.FinishedRun) {
		if manager == nil {
			return
		}
		safeName := logging.SanitizeLogValue(run.WorkflowName)
		details := map[string]interface{}{
			"workflow_name":    safeName,
			"workflow_version": logging.SanitizeLogValue(run.Record.Version),
			"execution_id":     logging.SanitizeLogValue(run.ExecutionID),
			"status":           string(run.Status),
			"permissions_of":   string(run.Record.Authority),
			"started_by_kind":  string(run.Record.StartedBy.Kind),
		}
		if run.Record.OwnerTenant != "" {
			details["owner_tenant"] = run.Record.OwnerTenant
		}
		if run.Record.FanoutID != "" {
			details["fanout_id"] = run.Record.FanoutID
		}
		result := business.AuditResultSuccess
		if run.Status != workflow.StatusCompleted {
			result = business.AuditResultFailure
		}
		userType := business.AuditUserTypeAPI
		if run.Record.StartedBy.Kind == workflow.RunInitiatorUser {
			userType = business.AuditUserTypeHuman
		}
		b := audit.NewEventBuilder().
			Tenant(run.TenantID).
			Type(business.AuditEventAuthorization).
			Action(workflowRunFinishedAuditAction).
			User(run.Record.StartedBy.ID, userType).
			Resource("workflow", safeName, safeName).
			Result(result).
			Severity(business.AuditSeverityMedium).
			Details(details)
		ctx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
		defer cancel()
		if err := manager.RecordEvent(ctx, b); err != nil {
			// The ids come from a run record that also names who started the run, so they
			// are logged shortened (logging.RedactedID), like the fan-out log lines.
			logger.Warn("Failed to emit workflow run finished audit event",
				"execution_id", logging.RedactedID(run.ExecutionID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
}
