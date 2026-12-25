// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package rbac - Sensitive operation controls for admin actions
package rbac

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/cfgis/cfgms/pkg/audit"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

var (
	// ErrJustificationRequired is returned when a sensitive operation lacks justification
	ErrJustificationRequired = errors.New("justification required for sensitive operation")

	// ErrJustificationLength is returned when a justification is present but shorter or
	// longer than allowed
	ErrJustificationLength = errors.New("justification length not allowed")
)

// M-AUTH-2: Sensitive operation tracking (security audit finding)
// These operations require additional justification and audit logging

// SensitiveOperationType defines categories of sensitive operations
type SensitiveOperationType string

const (
	// Permission management operations
	SensitiveOpCreateRole SensitiveOperationType = "create_role"
	SensitiveOpDeleteRole SensitiveOperationType = "delete_role"
	SensitiveOpModifyRole SensitiveOperationType = "modify_role"
	SensitiveOpAssignRole SensitiveOperationType = "assign_role"
	SensitiveOpRevokeRole SensitiveOperationType = "revoke_role"

	// Permission operations
	SensitiveOpCreatePermission SensitiveOperationType = "create_permission"
	SensitiveOpDeletePermission SensitiveOperationType = "delete_permission"

	// User management operations
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpCreateUser SensitiveOperationType = "create_user"
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpDeleteUser SensitiveOperationType = "delete_user"
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpModifyUser SensitiveOperationType = "modify_user"

	// System configuration operations
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpModifyConfig SensitiveOperationType = "modify_config"
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpDisableSecurity SensitiveOperationType = "disable_security"
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpViewAuditLogs SensitiveOperationType = "view_audit_logs"
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpModifyAuditLogs SensitiveOperationType = "modify_audit_logs"

	// Data operations
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpBulkDelete SensitiveOperationType = "bulk_delete"
	// TODO(#742): enforce when user management moves through Manager
	SensitiveOpDataExport SensitiveOperationType = "data_export"
)

// SensitiveOperationContext contains context for a sensitive operation
// M-AUTH-2: Required information for auditing sensitive admin operations
type SensitiveOperationContext struct {
	OperationType SensitiveOperationType
	SubjectID     string // User performing the operation
	TenantID      string
	ResourceID    string                 // Resource being operated on
	Justification string                 // Required justification for the operation
	Metadata      map[string]interface{} // Additional context
}

// ValidateSensitiveOperation validates that a sensitive operation has proper justification
// M-AUTH-2: Enforces justification requirement for sensitive operations
func ValidateSensitiveOperation(opCtx *SensitiveOperationContext) error {
	if opCtx == nil {
		return errors.New("operation context required for sensitive operations")
	}

	// M-AUTH-2: Justification is mandatory for all sensitive operations
	trimmed := strings.TrimSpace(opCtx.Justification)
	if trimmed == "" {
		return fmt.Errorf("%w: operation '%s' requires justification",
			ErrJustificationRequired, opCtx.OperationType)
	}

	// M-AUTH-2: Minimum justification length (prevent empty/trivial justifications)
	if len(trimmed) < 10 {
		return fmt.Errorf("%w: too short (minimum 10 characters): operation '%s'",
			ErrJustificationLength, opCtx.OperationType)
	}

	// M-AUTH-2: Maximum justification length (prevent abuse)
	if len(opCtx.Justification) > 1000 {
		return fmt.Errorf("%w: too long (maximum 1000 characters): operation '%s'",
			ErrJustificationLength, opCtx.OperationType)
	}

	return nil
}

// IsSensitiveOperation checks if an operation type is sensitive
func IsSensitiveOperation(opType SensitiveOperationType) bool {
	sensitiveOps := map[SensitiveOperationType]bool{
		SensitiveOpCreateRole:       true,
		SensitiveOpDeleteRole:       true,
		SensitiveOpModifyRole:       true,
		SensitiveOpAssignRole:       true,
		SensitiveOpRevokeRole:       true,
		SensitiveOpCreatePermission: true,
		SensitiveOpDeletePermission: true,
		SensitiveOpCreateUser:       true,
		SensitiveOpDeleteUser:       true,
		SensitiveOpModifyUser:       true,
		SensitiveOpModifyConfig:     true,
		SensitiveOpDisableSecurity:  true,
		SensitiveOpViewAuditLogs:    true,
		SensitiveOpModifyAuditLogs:  true,
		SensitiveOpBulkDelete:       true,
		SensitiveOpDataExport:       true,
	}

	return sensitiveOps[opType]
}

// AuditSensitiveOperation logs a sensitive operation with full context
// M-AUTH-2: Comprehensive audit logging for sensitive admin operations
func (m *Manager) AuditSensitiveOperation(ctx context.Context, opCtx *SensitiveOperationContext, result business.AuditResult, operationErr error) {
	if m.auditManager == nil {
		return
	}

	// M-AUTH-2: Create detailed audit event for sensitive operation using existing audit helpers
	event := audit.UserManagementEvent(
		opCtx.TenantID,
		opCtx.SubjectID,
		opCtx.ResourceID,
		"sensitive_"+string(opCtx.OperationType),
	).
		Resource("sensitive_operation", opCtx.ResourceID, string(opCtx.OperationType)).
		Result(result).
		// M-AUTH-2: Include justification in audit trail
		Detail("justification", opCtx.Justification).
		Detail("operation_type", string(opCtx.OperationType)).
		// M-AUTH-2: Mark as sensitive operation
		Detail("security_classification", "sensitive_admin_operation").
		Severity(business.AuditSeverityHigh)

	// M-AUTH-2: Include any additional metadata
	for key, value := range opCtx.Metadata {
		event = event.Detail(key, value)
	}

	// M-AUTH-2: Record error if operation failed
	if operationErr != nil {
		event = event.Error("SENSITIVE_OPERATION_FAILED", operationErr.Error())
	}

	// Record the audit event. Issue #764: surface queue-full / manager-stopped
	// errors via the operator log instead of silently discarding them.
	if err := m.auditManager.RecordEvent(ctx, event); err != nil {
		slog.Warn("rbac: failed to record sensitive-operation audit event",
			"error", err,
			"operation_type", string(opCtx.OperationType),
		)
	}
}

// GetSensitiveOperationJustification retrieves justification from context
// M-AUTH-2: Helper to extract justification from request context
func GetSensitiveOperationJustification(ctx context.Context) string {
	if justification, ok := ctx.Value(operationJustificationKey).(string); ok {
		return justification
	}
	return ""
}

// contextKey is a private type for context keys to avoid collisions
type contextKey string

const (
	// operationJustificationKey is the context key for operation justification
	operationJustificationKey contextKey = "operation_justification"
)

// WithSensitiveOperationJustification adds justification to context
// M-AUTH-2: Helper to add justification to request context
func WithSensitiveOperationJustification(ctx context.Context, justification string) context.Context {
	return context.WithValue(ctx, operationJustificationKey, justification)
}
