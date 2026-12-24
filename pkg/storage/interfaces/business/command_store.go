// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package business defines business-data storage contracts for CFGMS
package business

import (
	"context"
	"time"
)

// CommandStatus is a typed string enum for command execution states.
type CommandStatus string

const (
	CommandStatusPending   CommandStatus = "pending"
	CommandStatusExecuting CommandStatus = "executing"
	CommandStatusCompleted CommandStatus = "completed"
	CommandStatusFailed    CommandStatus = "failed"
	CommandStatusCancelled CommandStatus = "cancelled"
)

// DeliveryStatus is a typed string enum for the outbox delivery lifecycle of a
// command/notification destined for a steward (ADR-031 Decision 2). It is
// orthogonal to CommandStatus: CommandStatus tracks whether the receiving
// steward has executed the command; DeliveryStatus tracks whether the command
// has reached that steward.
//
// What counts as reached depends on the command type. A send that returns nil
// only proves that the local stream took the command: on a connection that is
// already dead it arrives nowhere. A sync_config is safe to repeat, so its record
// waits for the steward: it stays DeliveryStatusPending after a send, is sent again
// on the steward's next connect, and becomes DeliveryStatusAcknowledged when the
// steward reports the sync completed. Every other type becomes
// DeliveryStatusDelivered when the local send succeeds and is not sent again.
type DeliveryStatus string

const (
	// DeliveryStatusPending means the row is durable and is sent again when the
	// steward connects. For a sync_config it means that the steward has not
	// confirmed the sync: it may have been sent (see
	// DeliveryDetailSentAwaitingSteward). For every other type no send has
	// succeeded yet (never attempted, or every attempt so far failed transiently).
	DeliveryStatusPending DeliveryStatus = "pending"
	// DeliveryStatusDelivered means that the local send to the steward succeeded.
	// A sync_config does not take this status from a send.
	DeliveryStatusDelivered DeliveryStatus = "delivered"
	// DeliveryStatusAcknowledged means that the steward reported the sync_config
	// completed. Only sync_config records reach it. It is terminal:
	// UpdateDeliveryStatus never moves a record out of it.
	DeliveryStatusAcknowledged DeliveryStatus = "acknowledged"
	// DeliveryStatusFailed means delivery terminally failed (e.g. steward
	// deregistered) and will not be retried.
	DeliveryStatusFailed DeliveryStatus = "failed"
	// DeliveryStatusRejected means the steward received the command and refused it
	// on its receive path (Issue #4569). DeliveryDetail carries the reason code.
	// It is terminal: UpdateDeliveryStatus never moves a record out of it.
	DeliveryStatusRejected DeliveryStatus = "rejected"
)

// DeliveryDetailSigningFormRefusedReissue is the DeliveryDetail of a rejected
// record whose command was signed in the floor (v1) form for a connection that
// then declared itself current after the capability grace period: the current
// steward refuses the stamped v1 form, so the command did not run. Operator text:
// "command was not run and must be re-issued". It is written by the controller
// itself, never taken from a steward's report, so it is not one of the steward
// rejection reason codes.
const DeliveryDetailSigningFormRefusedReissue = "signing_form_refused_reissue"

// DeliveryDetailCommandTypeUnsupportedByPeer is the DeliveryDetail of a rejected
// record whose command type the target steward's connection does not handle: the
// controller did not send it, and it ends here instead of staying pending for
// every reconnect. Operator text: "steward too old for this command". It is
// written by the controller itself, never taken from a steward's report, so it is
// not one of the steward rejection reason codes.
const DeliveryDetailCommandTypeUnsupportedByPeer = "command_type_unsupported_by_peer"

// DeliveryDetailPushCrossingNotActive is the DeliveryDetail of a rejected config
// push record whose push came from a root caller subject to the ADR-025 crossing
// boundary, when no crossing that admits that caller was active for the steward's
// tenant at the time of a later delivery: the controller did not send it then, and it
// ends here instead of staying pending for every reconnect. An earlier send may have
// reached the steward without a confirmation. Operator text: "no
// active tenant crossing; push again". It is written by the controller itself,
// never taken from a steward's report, so it is not one of the steward rejection
// reason codes.
const DeliveryDetailPushCrossingNotActive = "push_crossing_not_active"

// DeliveryDetailPushOriginUnknown is the DeliveryDetail of a rejected config push
// record for a steward of a tenant below root, when the push record is missing or
// does not show whether its caller was subject to the ADR-025 crossing boundary:
// the controller did not send it at that delivery, and it ends here because the answer
// can never become known. An earlier send may have reached the steward without a
// confirmation. Operator text: "origin of the push unknown; push again". It is
// written by the controller itself, never taken from a steward's report, so it is
// not one of the steward rejection reason codes.
const DeliveryDetailPushOriginUnknown = "push_origin_unknown_push_again"

// DeliveryDetailSentAwaitingSteward is the DeliveryDetail of a pending sync_config
// record that the controller sent and the steward has not confirmed yet. It is the
// normal state for the moment between the send and the steward's report, and no
// action is needed: if the send was lost, the controller sends the sync again when
// the steward connects. Operator text: "sent, waiting for the steward to confirm".
// It is written by the controller itself, never taken from a steward's report, so
// it is not one of the steward rejection reason codes.
const DeliveryDetailSentAwaitingSteward = "sent_awaiting_steward"

// DeliveryDetailStewardReportedFailure is the DeliveryDetail of a pending
// sync_config record whose sync the steward reported as failed: it could not fetch,
// verify or apply the configuration. The controller sends the sync again when the
// steward connects. Operator text: "the steward could not apply the configuration;
// see the steward's log". The code is written by the controller itself and stands in
// for the steward's own failure text, which is not copied. It is not one of the
// steward rejection reason codes.
const DeliveryDetailStewardReportedFailure = "steward_reported_failure"

// DeliveryDetailCoveredByPrefix begins the DeliveryDetail of a pending sync_config
// record that was not sent itself on the steward's connect, because one sync delivers
// the whole current configuration: the ID of the command sent instead follows it. When
// the steward confirms exactly that command this record is acknowledged with it;
// otherwise it stays pending and is sent or covered again when the steward connects.
// Config push records are never covered. Operator text: "delivered together with command
// <ID>". It is written by the controller itself, never taken from a steward's report, so
// it is not one of the steward rejection reason codes.
const DeliveryDetailCoveredByPrefix = "covered_by_command:"

// DeliveryDetailStewardNotConnected is the DeliveryDetail of a pending sync_config
// record that was not sent because the steward was not connected. The controller sends it
// when the steward connects. Operator text: "waiting for the steward to connect". It is
// written by the controller itself, never taken from a steward's report, so it is not one
// of the steward rejection reason codes.
const DeliveryDetailStewardNotConnected = "steward_not_connected"

// DeliveryDetailSendFailed is the DeliveryDetail of a pending sync_config record whose
// send failed, or ended without showing whether the steward got the command. The
// controller sends it again when the steward connects. Operator text: "sending failed; see
// the controller's log". The code stands in for the error itself, which only the log
// holds. It is written by the controller itself, never taken from a steward's report, so
// it is not one of the steward rejection reason codes.
const DeliveryDetailSendFailed = "send_failed"

// CommandRecord persists the full lifecycle of a command dispatched to a steward.
// It is the durable state backing the steward command handler so that dispatch
// state survives a process restart and forms a crash-survivable audit trail.
//
// DeliveryStatus/DeliveryDetail (Issue #3757, ADR-031 Decision 2) track the
// controller-side outbox delivery lifecycle (pending -> acknowledged for a
// sync_config, pending -> delivered for every other type, terminal failures recorded
// distinctly) and are independent of Status, which tracks the steward-side execution
// lifecycle.
type CommandRecord struct {
	ID             string                 `json:"id"`
	Type           string                 `json:"type"`
	StewardID      string                 `json:"steward_id"`
	TenantID       string                 `json:"tenant_id"`
	Payload        map[string]interface{} `json:"payload,omitempty"`
	Status         CommandStatus          `json:"status"`
	IssuedAt       time.Time              `json:"issued_at"`
	StartedAt      *time.Time             `json:"started_at,omitempty"`
	CompletedAt    *time.Time             `json:"completed_at,omitempty"`
	Result         map[string]interface{} `json:"result,omitempty"`
	ErrorMessage   string                 `json:"error_message,omitempty"`
	IssuedBy       string                 `json:"issued_by,omitempty"`
	DeliveryStatus DeliveryStatus         `json:"delivery_status,omitempty"`
	DeliveryDetail string                 `json:"delivery_detail,omitempty"`
}

// CommandTransition records a single state change in the command audit trail.
// Transitions are immutable — once recorded they are never updated or deleted
// by anything other than PurgeExpiredRecords (which purges by parent record age).
type CommandTransition struct {
	CommandID    string        `json:"command_id"`
	Status       CommandStatus `json:"status"`
	Timestamp    time.Time     `json:"timestamp"`
	ErrorMessage string        `json:"error_message,omitempty"`
}

// CommandFilter constrains ListCommandRecords queries.
type CommandFilter struct {
	StewardID string        // filter by steward
	TenantID  string        // filter by tenant
	Status    CommandStatus // filter by status ("" = all)
	IssuedBy  string        // filter by issuer
	Limit     int           // 0 = no limit
	Offset    int
}

// CommandStore defines the storage interface for command dispatch state.
// Implementations must be safe for concurrent use.
type CommandStore interface {
	// CreateCommandRecord creates a new command record.
	// The record must have a non-empty ID; status is set to pending on creation.
	// DeliveryStatus is persisted as given, defaulting to DeliveryStatusPending
	// when the caller leaves it empty. A corresponding transition entry is
	// recorded for audit purposes.
	CreateCommandRecord(ctx context.Context, record *CommandRecord) error

	// CreateCommandRecords atomically creates a batch of command records in a
	// single database transaction: every record commits, or none do (Issue #3757,
	// ADR-031 Decision 2). This is the seam a caller like handleConfigPush uses so
	// that the durable delivery row(s) for a fan-out commit together as one fact
	// rather than leaving a partial set of stewards silently un-queued. The records
	// may belong to different tenants (a write on a tenant's subtree). Each record
	// follows the same defaulting rules as CreateCommandRecord.
	CreateCommandRecords(ctx context.Context, records []*CommandRecord) error

	// CreatePushAndCommandRecords atomically creates a PushRecord (the "config
	// write") together with its batch of per-steward delivery records in a
	// single transaction: the push and every delivery row commit together, or
	// none do (Issue #3757, ADR-031 Decision 2 — "a command/notification row
	// commits in the same transaction as the state change that requires it").
	// push may be nil when the caller has no PushRecord to persist for this
	// batch (only the delivery rows commit, per CreateCommandRecords' rules);
	// records may be empty when push should be persisted with no targeted
	// stewards. This is the transactional-CommandStore seam handlers_push.go
	// uses instead of the separate, independently-committing PushStore.CreatePush
	// + CreateCommandRecords calls it replaces — both writes share the same
	// SQL storage tier (PushRecord and CommandRecord are both backed by the
	// database/sqlite providers), which is what makes one shared transaction
	// possible without crossing a pluggable-provider boundary.
	CreatePushAndCommandRecords(ctx context.Context, push *PushRecord, records []*CommandRecord) error

	// UpdateCommandStatus transitions a command to a new status.
	// result is serialised to JSON and stored in the result column.
	// A corresponding transition entry is appended to the audit trail.
	UpdateCommandStatus(ctx context.Context, id string, status CommandStatus, result map[string]interface{}, errorMessage string) error

	// UpdateDeliveryStatus transitions a command record's outbox DeliveryStatus
	// (Issue #3757, ADR-031 Decision 2). detail carries a human-readable reason
	// (e.g. a sanitized transport error) and is stored verbatim in DeliveryDetail;
	// callers must sanitize any error-derived value before passing it here
	// (logging.SanitizeLogValue) since detail is also written to logs by callers.
	// DeliveryStatusRejected and DeliveryStatusAcknowledged are terminal: a record
	// already in one of them is left unchanged and ErrDeliveryStatusTerminal is
	// returned (Issue #4569). This closes the race where the steward's answer, a
	// rejection or a confirmation, arrives before the sender's own write.
	// Returns ErrCommandNotFound if no record exists for id.
	UpdateDeliveryStatus(ctx context.Context, id string, status DeliveryStatus, detail string) error

	// ListPendingDeliveries returns every command record targeting stewardID whose
	// DeliveryStatus is still DeliveryStatusPending (Issue #3757). It is read on a
	// steward's reconnect to drain any delivery that was queued while it was
	// unreachable or sent without a confirmation — the row survived any controller
	// restart in the interim, so nothing queued for it is ever silently lost.
	//
	// tenantChain is the steward's CURRENT tenant and its ancestors, leaf first,
	// built by the caller from the tenant hierarchy (TenantStore.GetTenantPath). It
	// is mandatory: implementations must restrict the result to records whose
	// TenantID is in it, compared for equality — the only tenants that can
	// legitimately have targeted a steward living there, since a push fans out over
	// a tenant subtree. steward_id alone is not a tenant boundary: the binding is
	// mutable (POST /api/v1/stewards/{id}/move, Issue #2341), so rows written under
	// a previous tenant keep that tenant_id while staying attached to the same
	// steward_id, and an unfiltered read hands the previous tenant's ID and the
	// issuing operator's principal ID to a caller in the new tenant.
	//
	// The filter belongs in the query itself — neither SQL backend has a
	// compensating control (the Postgres read path does not set app.current_tenant,
	// and its command_records SELECT policy is permissive when that setting is
	// unset; SQLite has no row-level security at all). Returns
	// ErrCommandTenantIDRequired when tenantChain is empty or holds an empty ID: an
	// unscoped read of this set is never correct.
	ListPendingDeliveries(ctx context.Context, stewardID string, tenantChain []string) ([]*CommandRecord, error)

	// GetCommandRecord retrieves the current state of a command by ID.
	GetCommandRecord(ctx context.Context, id string) (*CommandRecord, error)

	// ListCommandRecords returns commands matching the optional filter.
	ListCommandRecords(ctx context.Context, filter *CommandFilter) ([]*CommandRecord, error)

	// ListCommandsByDevice returns all commands dispatched to the given steward.
	ListCommandsByDevice(ctx context.Context, stewardID string) ([]*CommandRecord, error)

	// ListCommandsByStatus returns all commands in the given status.
	ListCommandsByStatus(ctx context.Context, status CommandStatus) ([]*CommandRecord, error)

	// GetCommandAuditTrail returns all state transitions for a command in
	// chronological order (oldest first). The initial creation counts as the
	// first transition (status = pending).
	GetCommandAuditTrail(ctx context.Context, commandID string) ([]*CommandTransition, error)

	// PurgeExpiredRecords deletes commands in completed or failed status whose
	// issued_at is older than olderThan. Executing and pending records are never
	// purged. Returns the number of records deleted.
	PurgeExpiredRecords(ctx context.Context, olderThan time.Time) (int64, error)

	// HealthCheck verifies the store is operational.
	HealthCheck(ctx context.Context) error

	// Close releases the store's resources.
	Close() error
}

// Common CommandStore errors.
var (
	// ErrDeliveryStatusTerminal is returned by UpdateDeliveryStatus when the record
	// exists but is already DeliveryStatusRejected or DeliveryStatusAcknowledged and
	// so was not changed.
	ErrDeliveryStatusTerminal = &CommandValidationError{
		Field:   "delivery_status",
		Message: "delivery status is terminal (rejected or acknowledged)",
		Code:    "DELIVERY_STATUS_TERMINAL",
	}
	ErrCommandNotFound = &CommandValidationError{
		Field:   "id",
		Message: "command record not found",
		Code:    "COMMAND_NOT_FOUND",
	}
	ErrCommandIDRequired = &CommandValidationError{
		Field:   "id",
		Message: "command ID is required",
		Code:    "COMMAND_ID_REQUIRED",
	}
	ErrCommandStewardIDRequired = &CommandValidationError{
		Field:   "steward_id",
		Message: "steward ID is required",
		Code:    "COMMAND_STEWARD_ID_REQUIRED",
	}
	// ErrCommandTenantIDRequired is returned by tenant-scoped reads (currently
	// ListPendingDeliveries) when the caller supplies no tenant. Those reads fail
	// closed rather than degrading to an unscoped query across every tenant's
	// records.
	ErrCommandTenantIDRequired = &CommandValidationError{
		Field:   "tenant_id",
		Message: "tenant ID is required",
		Code:    "COMMAND_TENANT_ID_REQUIRED",
	}
)

// CommandValidationError represents a validation failure for CommandStore operations.
type CommandValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
	Code    string `json:"code"`
}

func (e *CommandValidationError) Error() string {
	return e.Field + ": " + e.Message
}
