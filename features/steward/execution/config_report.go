// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package execution

import (
	"fmt"
	"time"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// addResourceResults puts the results of all resources in the report: grouped per module, and
// one or more apply outcomes per resource.
func addResourceResults(report *cpTypes.ConfigStatusReport, results []ResourceResult) {
	for _, result := range results {
		addModuleResult(report.Modules, result)
		report.ApplyOutcomes = append(report.ApplyOutcomes, applyOutcomeRecords(result)...)
	}
}

// addModuleResult counts one resource in the status of its module.
func addModuleResult(modules map[string]cpTypes.ModuleStatus, result ResourceResult) {
	status, exists := modules[result.ModuleName]
	if !exists {
		status = cpTypes.ModuleStatus{
			Name:      result.ModuleName,
			Status:    "OK",
			Timestamp: time.Now(),
			Details:   make(map[string]interface{}),
		}
	}

	counts := moduleCountsFrom(status.Details)
	counts.total++

	switch result.Status {
	case StatusSuccess, StatusNoChange:
		counts.success++
	case StatusFailed, StatusTimeout:
		counts.errors++
		status.Status = "ERROR"
		addResourceError(status.Details, "errors", result)
	case StatusSkipped:
		// Skipped resources are counted but don't set ERROR status
	case StatusNonCompliant:
		// Drift detected in monitor mode — not corrected, not an execution error.
		counts.nonCompliant++
		replaceOK(&status, "NON_COMPLIANT")
	case StatusDeferred:
		// Reboot-gated action deferred outside window — not an error; retried next pass.
		counts.deferred++
		replaceOK(&status, "DEFERRED")
	case StatusRetryExhausted:
		// Bounded auto-retry gave up — a distinct, operator-actionable terminal state,
		// not a generic error and not an automatic-retry-next-pass deferral.
		counts.retryExhausted++
		replaceOK(&status, "RETRY_EXHAUSTED")
		addResourceError(status.Details, "retry_exhausted_errors", result)
	}

	counts.writeTo(status.Details)
	status.Message = counts.message()
	modules[result.ModuleName] = status
}

// replaceOK sets the status of a module that had no other result than OK so far.
func replaceOK(status *cpTypes.ModuleStatus, to string) {
	if status.Status == "OK" {
		status.Status = to
	}
}

// addResourceError appends the error of a resource, when it has one, to the list under key.
func addResourceError(details map[string]interface{}, key string, result ResourceResult) {
	if result.Error == "" {
		return
	}
	list, _ := details[key].([]string)
	details[key] = append(list, fmt.Sprintf("%s: %s", result.ResourceName, result.Error))
}

// moduleCounts counts the resources of one module by result.
type moduleCounts struct {
	success, errors, nonCompliant, deferred, retryExhausted, total int
}

// moduleCountsFrom reads the counts from the details of a module; a missing one is 0.
func moduleCountsFrom(details map[string]interface{}) moduleCounts {
	var c moduleCounts
	c.success, _ = details["success_count"].(int)
	c.errors, _ = details["error_count"].(int)
	c.nonCompliant, _ = details["non_compliant_count"].(int)
	c.deferred, _ = details["deferred_count"].(int)
	c.retryExhausted, _ = details["retry_exhausted_count"].(int)
	c.total, _ = details["total_count"].(int)
	return c
}

func (c moduleCounts) writeTo(details map[string]interface{}) {
	details["success_count"] = c.success
	details["error_count"] = c.errors
	details["non_compliant_count"] = c.nonCompliant
	details["deferred_count"] = c.deferred
	details["retry_exhausted_count"] = c.retryExhausted
	details["total_count"] = c.total
}

// message names the most serious result of the module.
func (c moduleCounts) message() string {
	switch {
	case c.errors > 0:
		return fmt.Sprintf("Applied %d/%d resources (%d errors)", c.success, c.total, c.errors)
	case c.nonCompliant > 0:
		return fmt.Sprintf("Monitored %d resources (%d non-compliant)", c.total, c.nonCompliant)
	case c.retryExhausted > 0:
		return fmt.Sprintf("Applied %d/%d resources (%d retry-exhausted)", c.success, c.total, c.retryExhausted)
	case c.deferred > 0:
		return fmt.Sprintf("Deferred %d/%d resources (outside reboot_window)", c.deferred, c.total)
	default:
		return fmt.Sprintf("Applied %d resources", c.total)
	}
}

// applyOutcomeRecords returns the apply-outcome records of one resource (ADR-022 §6, Issue
// #3375). The status classification mirrors addModuleResult so the two views stay
// consistent. A module that reported audited writes contributes one record per write
// (Operation + Changed); otherwise a single record with both empty.
func applyOutcomeRecords(result ResourceResult) []cpTypes.ApplyOutcomeRecord {
	status := applyOutcomeStatus(result.Status)
	now := time.Now()
	ops := result.Operations
	if len(ops) == 0 {
		ops = []string{""}
	}
	records := make([]cpTypes.ApplyOutcomeRecord, 0, len(ops))
	for _, op := range ops {
		records = append(records, cpTypes.ApplyOutcomeRecord{
			ResourceID: result.ResourceName,
			ModuleName: result.ModuleName,
			Status:     status,
			Error:      result.Error,
			Operation:  op,
			Changed:    op != "",
			Timestamp:  now,
		})
	}
	return records
}

// setReportStatus sets the status and message of the whole configuration to its most serious
// result. The report keeps its OK when there is none. moduleFailed says that a required
// module is not usable.
func setReportStatus(report *cpTypes.ConfigStatusReport, exec ExecutionReport, moduleFailed bool) {
	switch {
	case moduleFailed || exec.FailedCount > 0 || len(exec.Errors) > 0:
		report.Status = "ERROR"
		report.Message = "Configuration applied with errors"
	case exec.NonCompliantCount > 0:
		report.Status = "NON_COMPLIANT"
		report.Message = "Configuration monitored: drift detected but not corrected"
	case exec.RetryExhaustedCount > 0:
		report.Status = "RETRY_EXHAUSTED"
		report.Message = "Configuration applied: bounded auto-retry exhausted for at least one resource, needs an operator"
	case exec.DeferredCount > 0:
		report.Status = "DEFERRED"
		report.Message = "Configuration partially deferred: reboot-gated actions outside window"
	}
}
