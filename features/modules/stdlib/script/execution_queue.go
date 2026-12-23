// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ErrJobAlreadyTerminal reports that a result arrived for a job the run store
// already holds in a terminal status (cancelled, expired, ...). The late result
// is ignored; the job record is unchanged.
var ErrJobAlreadyTerminal = errors.New("job already terminal")

// JobAlreadyTerminalError is the typed form of ErrJobAlreadyTerminal. It carries
// the status the run store recorded for the job, so the caller can audit what the
// late result was ignored against. errors.Is matches ErrJobAlreadyTerminal.
type JobAlreadyTerminalError struct {
	JobID  string
	Status string
}

func (e *JobAlreadyTerminalError) Error() string {
	return fmt.Sprintf("%s: job %s is %s", ErrJobAlreadyTerminal.Error(), e.JobID, e.Status)
}

// Is reports a match with ErrJobAlreadyTerminal.
func (e *JobAlreadyTerminalError) Is(target error) bool { return target == ErrJobAlreadyTerminal }

// ExecutionQueue manages pending script executions for offline devices.
// All state is persisted through a QueueStore, so executions survive controller
// restarts. The state machine enforces: queued → dispatched → completed/failed.
// Dispatched executions that receive no completion callback within dispatchTimeout
// are automatically re-queued for retry on next steward reconnect.
type ExecutionQueue struct {
	store           QueueStore
	scriptRepo      ScriptRepository // optional; the library a pinned or unpinned execution is resolved from
	monitor         *ExecutionMonitor
	tracker         ExecutionTracker // optional; writes durable audit records on terminal state
	guardMu         sync.RWMutex
	guardResolver   GuardResolver        // optional; a guarded command is cancelled when none is registered
	scopeLookup     PrivilegeScopeLookup // optional; current RequiredAPIScope, read for an execution that refuses API access
	apiScopeLookup  APIScopeLookup       // decides a pinned execution's API scope at dispatch; without it such an execution stays queued
	maxAge          time.Duration        // Maximum time to keep queued executions
	dispatchTimeout time.Duration        // Maximum time a dispatched execution may wait before re-queue
	stopCh          chan struct{}
	stopOnce        sync.Once
}

// ScriptRepository returns the repository the queue resolves library scripts
// from, or nil when none is wired. Exposed so startup wiring can be tested.
func (q *ExecutionQueue) ScriptRepository() ScriptRepository { return q.scriptRepo }

// QueuedExecution represents a script execution waiting for a device to come online.
// ScriptRef identifies the script in the repository. A library execution is bound
// to one version by WithPin when it is queued; prepare delivers that version or
// fails with ErrPinMismatch.
type QueuedExecution struct {
	ExecutionID      string                 `json:"execution_id"`
	ScriptID         string                 `json:"script_id"`
	ScriptVersion    string                 `json:"script_version"` // not stored by the queue: WithPin fixes the version, an entry without a pin resolves the latest at prepare
	ScriptRef        string                 `json:"script_ref"`     // script identifier in the repository
	Shell            ShellType              `json:"shell"`
	Parameters       map[string]string      `json:"parameters"`
	Environment      map[string]string      `json:"environment"`
	Timeout          time.Duration          `json:"timeout"`
	QueuedAt         time.Time              `json:"queued_at"`
	ExpiresAt        time.Time              `json:"expires_at"`
	State            QueueState             `json:"state"`
	ExecutionContext ExecutionContext       `json:"execution_context,omitempty"` // run-as context (system or logged_in_user)
	Metadata         map[string]interface{} `json:"metadata"`
	// Kind is QueueKindStewardAction for a structured steward action (Action is
	// then set); empty or QueueKindScript for a script execution.
	Kind   string             `json:"kind,omitempty"`
	Action *StewardActionSpec `json:"action,omitempty"`

	// pin and guard are set only by WithPin and WithGuard. QueueExecution alone
	// copies them into the reserved Metadata keys; entryToQueued reads them back.
	pin   *executionPin
	guard *executionGuard
	// origin is set only by WithOrigin (or read back from the reserved key); nil
	// when the entry records no run origin.
	origin *business.RunOrigin
	// stored is set only by entryToQueued: the entry was read back from the queue.
	// retryOfStored is set only by RetryCopy of such an entry, so QueueExecution
	// queues the dispatcher's retry of a queued step again (see QueueStepExecution).
	stored, retryOfStored bool
}

// MetaOperatorPrincipal is the QueuedExecution.Metadata key that records the
// person whose run now of a script-run workflow created the execution, and the
// operator API calls that queue an inline command or a steward action. A library
// script's queue entry carries it only from the workflow script step of a person's
// run now (run.ScriptStep.OperatorPrincipal); a schedule, event, grant, API key or
// other workflow run never does. The dispatcher turns it into the
// operator-origin marker on the command it sends (Issue #5665).
const MetaOperatorPrincipal = "operator_principal"

// MetaJobSendTracked is the QueuedExecution.Metadata key that selects the
// executions whose run job records when the command was last handed to its
// steward, and is closed by the controller when the queue entry expires
// (run.Manager.ExpireScriptJobs). Inline command runs and library script steps
// set it to true. It is never
// forwarded to the steward and is not part of the de-duplication key.
const MetaJobSendTracked = "job_send_tracked"

// JobSendTracked reports whether metadata sets MetaJobSendTracked to true.
func JobSendTracked(metadata map[string]interface{}) bool {
	tracked, ok := metadata[MetaJobSendTracked].(bool)
	return ok && tracked
}

// NewExecutionQueue creates a new ExecutionQueue backed by the provided QueueStore.
//
// If store is nil, an InMemoryQueueStore is used (suitable for testing and dev).
// If scriptRepo is nil, PrepareExecutionForDevice will leave ScriptContent empty.
// If maxAge is 0, defaults to 24 hours.
// If dispatchTimeout is 0, defaults to 1 hour.
func NewExecutionQueue(
	monitor *ExecutionMonitor,
	maxAge time.Duration,
	store QueueStore,
	scriptRepo ScriptRepository,
	dispatchTimeout time.Duration,
) *ExecutionQueue {
	if maxAge == 0 {
		maxAge = 24 * time.Hour
	}
	if dispatchTimeout == 0 {
		dispatchTimeout = 1 * time.Hour
	}
	if store == nil {
		store = NewInMemoryQueueStore()
	}

	q := &ExecutionQueue{
		store:           store,
		scriptRepo:      scriptRepo,
		monitor:         monitor,
		maxAge:          maxAge,
		dispatchTimeout: dispatchTimeout,
		stopCh:          make(chan struct{}),
	}

	go q.backgroundMaintenance()

	return q
}

// QueueExecution queues a script execution for a device.
// Dedup: same ScriptRef + deviceID + parameters (+ kind and action) → returns
// ErrDuplicateExecution and queues nothing. An inline command's key also covers
// its shell and text, so only an identical command is a duplicate; a pinned
// execution's key also covers the pin's owner tenant, version and approval hash
// (dedupKey). The caller ends the duplicate's job: an inline command run and a
// library script step record it cancelled with result code "deduplicated"; a
// steward action run leaves it as it is.
//
// A library script (one naming a ScriptRef or ScriptID) is refused with
// ErrLibraryScriptNeedsStep unless it is the retry copy of an entry the queue
// held: a workflow script step queues one through QueueStepExecution. An inline
// command and a steward action are queued here.
func (q *ExecutionQueue) QueueExecution(deviceID string, execution *QueuedExecution) error {
	if execution.isLibraryScript() && !execution.retryOfStored {
		return ErrLibraryScriptNeedsStep
	}
	return q.enqueue(deviceID, execution)
}

// enqueue stores the execution for deviceID; QueueExecution and
// QueueStepExecution decide first whether it may be queued.
func (q *ExecutionQueue) enqueue(deviceID string, execution *QueuedExecution) error {
	now := time.Now()
	if execution.QueuedAt.IsZero() {
		execution.QueuedAt = now
	}
	if execution.ExpiresAt.IsZero() {
		execution.ExpiresAt = execution.QueuedAt.Add(q.maxAge)
	}

	metadata, err := execution.metadataWithReserved()
	if err != nil {
		return err
	}

	scriptRef := execution.ScriptRef
	if scriptRef == "" {
		scriptRef = execution.ScriptID
	}

	entry := &QueueEntry{
		ExecutionID:      execution.ExecutionID,
		DeviceID:         deviceID,
		ScriptRef:        scriptRef,
		Shell:            execution.Shell,
		Parameters:       execution.Parameters,
		Environment:      execution.Environment,
		Timeout:          execution.Timeout,
		QueuedAt:         execution.QueuedAt,
		ExpiresAt:        execution.ExpiresAt,
		State:            QueueStateQueued,
		ParamHash:        execution.dedupKey(scriptRef, deviceID),
		ExecutionContext: execution.ExecutionContext,
		Metadata:         metadata,
		Kind:             execution.Kind,
		Action:           execution.Action,
	}

	if err := q.store.Enqueue(entry); err != nil {
		if err == ErrDuplicateExecution {
			return ErrDuplicateExecution
		}
		return fmt.Errorf("failed to enqueue execution: %w", err)
	}

	return nil
}

// DequeueForDevice retrieves all pending executions for a device and transitions
// them to the dispatched state. This is called when a device comes online (heartbeat
// received). It also re-dispatches any previously-dispatched executions that the
// steward has not yet reported completion for (handles steward reconnect).
func (q *ExecutionQueue) DequeueForDevice(deviceID string) ([]*QueuedExecution, error) {
	entries, err := q.store.Dequeue(deviceID)
	if err != nil {
		return nil, fmt.Errorf("failed to dequeue for device %s: %w", deviceID, err)
	}

	if len(entries) == 0 {
		return nil, nil
	}

	result := make([]*QueuedExecution, 0, len(entries))
	for _, entry := range entries {
		exec := entryToQueued(entry)
		if err := q.checkGuard(context.Background(), exec); err != nil {
			q.cancelGuarded(deviceID, exec, err)
			continue
		}
		result = append(result, exec)
	}

	if len(result) == 0 {
		return nil, nil
	}
	return result, nil
}

// PeekForDevice returns pending (queued + dispatched) executions without changing state.
func (q *ExecutionQueue) PeekForDevice(deviceID string) []*QueuedExecution {
	entries, err := q.store.List(deviceID)
	if err != nil {
		return nil
	}

	result := make([]*QueuedExecution, 0, len(entries))
	for _, entry := range entries {
		result = append(result, entryToQueued(entry))
	}

	return result
}

// ActiveEntryState returns the state of executionID among deviceID's active
// (queued + dispatched) entries, or "" when it is not active: cancelled,
// completed, failed, expired or never queued for that device. Unlike
// PeekForDevice it reports a store failure instead of an empty result.
func (q *ExecutionQueue) ActiveEntryState(deviceID, executionID string) (QueueState, error) {
	entries, err := q.store.List(deviceID)
	if err != nil {
		return "", fmt.Errorf("failed to list executions for device %s: %w", deviceID, err)
	}
	for _, entry := range entries {
		if entry.ExecutionID == executionID && entry.DeviceID == deviceID {
			return entry.State, nil
		}
	}
	return "", nil
}

// ActiveExecution returns deviceID's active (queued or dispatched) execution
// executionID, or nil when it is not active for that device. It reads that one
// entry, so another entry of the device that the store cannot read does not matter.
func (q *ExecutionQueue) ActiveExecution(deviceID, executionID string) (*QueuedExecution, error) {
	entry, err := q.LookupEntry(executionID)
	if errors.Is(err, ErrQueueEntryNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if entry.DeviceID != deviceID || (entry.State != QueueStateQueued && entry.State != QueueStateDispatched) {
		return nil, nil
	}
	return entryToQueued(entry), nil
}

// LookupEntry returns the stored entry of executionID in any state, or an error
// wrapping ErrQueueEntryNotFound when the queue holds none.
func (q *ExecutionQueue) LookupEntry(executionID string) (*QueueEntry, error) {
	entry, err := q.store.Get(executionID)
	if err != nil {
		return nil, fmt.Errorf("failed to look up execution %s: %w", executionID, err)
	}
	return entry, nil
}

// HasActiveJobEntry reports whether the queue holds an active (queued or
// dispatched) entry of deviceID that belongs to the run job jobID.
func (q *ExecutionQueue) HasActiveJobEntry(deviceID, jobID string) (bool, error) {
	entries, err := q.store.List(deviceID)
	if err != nil {
		return false, fmt.Errorf("failed to list active executions: %w", err)
	}
	for _, entry := range entries {
		if id, _ := entry.Metadata["job_id"].(string); id == jobID {
			return true, nil
		}
	}
	return false, nil
}

// MaxAge is how long a queued execution waits before it expires, unless it
// carries its own expiry.
func (q *ExecutionQueue) MaxAge() time.Duration { return q.maxAge }

// GetQueueDepth returns the number of active (queued + dispatched) executions for a device.
func (q *ExecutionQueue) GetQueueDepth(deviceID string) int {
	entries, err := q.store.List(deviceID)
	if err != nil {
		return 0
	}
	return len(entries)
}

// GetTotalQueueDepth returns the total number of active executions across all devices.
func (q *ExecutionQueue) GetTotalQueueDepth() int {
	entries, err := q.store.List("")
	if err != nil {
		return 0
	}
	return len(entries)
}

// CancelExecution removes a specific execution from the active queue.
func (q *ExecutionQueue) CancelExecution(deviceID, executionID string) error {
	if err := q.store.Cancel(deviceID, executionID); err != nil {
		return err
	}

	if q.monitor != nil {
		// UpdateDeviceStatus is best-effort: the monitor may not have an entry for
		// every queued execution (tracking is optional). Ignore the error intentionally.
		_ = q.monitor.UpdateDeviceStatus(executionID, deviceID, StatusCancelled, nil, nil) //nolint:errcheck // monitor is optional audit side-channel
	}

	return nil
}

// SetExecutionTracker sets the durable execution tracker. When set,
// AcknowledgeCompletion writes one ExecutionRecord per device on terminal state.
func (q *ExecutionQueue) SetExecutionTracker(t ExecutionTracker) {
	q.tracker = t
}

// AcknowledgeCompletion records the completion of a dispatched execution.
// This is called when the steward reports back with the execution result.
// state must be QueueStateCompleted or QueueStateFailed.
func (q *ExecutionQueue) AcknowledgeCompletion(executionID, deviceID string, state QueueState, result *ExecutionResult) error {
	// Fetch the queue entry metadata before acknowledging so we can build the
	// tracking record. We look through active (dispatched) entries for this device.
	var entry *QueueEntry
	if q.tracker != nil {
		if entries, err := q.store.List(deviceID); err == nil {
			for _, e := range entries {
				if e.ExecutionID == executionID {
					entry = e
					break
				}
			}
		}
	}

	if err := q.store.AcknowledgeCompletion(executionID, deviceID, state, result); err != nil {
		return fmt.Errorf("failed to acknowledge completion: %w", err)
	}

	if q.monitor != nil {
		var monitorStatus ExecutionStatus
		switch state {
		case QueueStateCompleted:
			monitorStatus = StatusCompleted
		default:
			monitorStatus = StatusFailed
		}
		// UpdateDeviceStatus is best-effort: the monitor may not have an entry for
		// every queued execution (tracking is optional). Ignore the error intentionally.
		_ = q.monitor.UpdateDeviceStatus(executionID, deviceID, monitorStatus, result, nil) //nolint:errcheck // monitor is optional audit side-channel
	}

	// Write durable tracking record — best-effort, must not fail the acknowledgement.
	if q.tracker != nil && entry != nil {
		rec := buildQueueTrackingRecord(entry, state, result)
		_ = q.tracker.Record(context.Background(), rec) //nolint:errcheck // tracker is optional audit side-channel
	}

	return nil
}

// buildQueueTrackingRecord converts a QueueEntry and completion result into an
// ExecutionRecord for durable audit storage.
func buildQueueTrackingRecord(entry *QueueEntry, state QueueState, result *ExecutionResult) *ExecutionRecord {
	rec := &ExecutionRecord{
		ExecutionID: entry.ExecutionID,
		DeviceID:    entry.DeviceID,
		ScriptRef:   entry.ScriptRef,
		Shell:       string(entry.Shell),
		State:       string(state),
		QueuedAt:    entry.QueuedAt,
		CompletedAt: time.Now(),
	}

	if entry.DispatchedAt != nil {
		rec.DispatchedAt = *entry.DispatchedAt
	}

	// Extract workflow metadata threaded through QueueEntry.Metadata.
	if v, ok := entry.Metadata["workflow_run_id"]; ok {
		rec.WorkflowRunID, _ = v.(string)
	}
	if v, ok := entry.Metadata["workflow_name"]; ok {
		rec.WorkflowName, _ = v.(string)
	}

	if result != nil {
		rec.ExitCode = result.ExitCode
		rec.Stdout = result.Stdout
		rec.Stderr = result.Stderr
		rec.DurationMs = result.Duration.Milliseconds()
	}

	return rec
}

// PrepareExecutionForDevice prepares an execution for immediate delivery to a device.
// It resolves the script content from the script repository: the pinned version, or
// the latest for an entry without a pin. The prepared environment carries only the
// execution's own variables; a script run is never given an API key. When the
// repository is a TenantScriptResolver an unpinned entry is resolved for tenantID
// (or Metadata["tenant_id"]) and a missing tenant fails closed.
func (q *ExecutionQueue) PrepareExecutionForDevice(ctx context.Context, deviceID, tenantID string, execution *QueuedExecution) (*PreparedExecution, error) {
	// Second guard evaluation: the last check before the bytes go to the steward.
	if err := q.checkGuard(ctx, execution); err != nil {
		q.cancelGuarded(deviceID, execution, err)
		return nil, err
	}

	scriptRef := execution.ScriptRef
	if scriptRef == "" {
		scriptRef = execution.ScriptID
	}

	script, err := q.resolveLibraryScript(ctx, tenantID, scriptRef, execution)
	if err != nil {
		return nil, err
	}

	prepared := &PreparedExecution{
		ExecutionID: execution.ExecutionID,
		ScriptID:    execution.ScriptID,
		Shell:       execution.Shell,
		Timeout:     execution.Timeout,
		Environment: make(map[string]string),
		PreparedAt:  time.Now(),
		ScriptRef:   scriptRef,
	}
	setPreparedContent(prepared, script, execution)
	if execution.pin != nil {
		scope, err := q.decideAPIScope(ctx, execution, script)
		if err != nil {
			return nil, err
		}
		prepared.APIScope, prepared.APIScopeDecided = scope, true
	}

	for k, v := range execution.Environment {
		prepared.Environment[k] = v
	}

	return prepared, nil
}

// resolveLibraryScript resolves the latest (or pinned) library script for
// scriptRef. It returns nil, nil when there is no scriptRef or no repository is
// wired; a pinned execution in either case fails closed. With a
// TenantScriptResolver the library is resolved for tenantID (or
// Metadata["tenant_id"]); neither present fails closed — no global fallback.
func (q *ExecutionQueue) resolveLibraryScript(ctx context.Context, tenantID, scriptRef string, execution *QueuedExecution) (*VersionedScript, error) {
	if execution.pin != nil {
		if q.scriptRepo == nil {
			return nil, fmt.Errorf("%w: no script library is wired", ErrPinMismatch)
		}
		if scriptRef == "" {
			return nil, fmt.Errorf("%w: pinned execution has no script reference", ErrPinMismatch)
		}
		// Pinned: one read of the owner's exact version; the hash check and the
		// bytes sent both come from this object.
		return q.resolvePinned(scriptRef, execution)
	}
	if scriptRef == "" || q.scriptRepo == nil {
		return nil, nil
	}

	pinVersion := execution.ScriptVersion // empty = resolve latest
	var script *VersionedScript
	var err error
	if resolver, ok := q.scriptRepo.(TenantScriptResolver); ok {
		libTenant := tenantForExecution(tenantID, execution)
		if libTenant == "" {
			return nil, fmt.Errorf("failed to resolve script %q from repository: %w", scriptRef, ErrTenantRequired)
		}
		script, err = resolver.GetForTenant(libTenant, scriptRef, pinVersion)
	} else {
		script, err = q.scriptRepo.Get(scriptRef, pinVersion)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to resolve script %q from repository: %w", scriptRef, err)
	}
	return script, nil
}

// setPreparedContent fills the script content, version and signature from the
// resolved library script. Without one, an inline (ad-hoc) execution supplies its
// body through Metadata["inline_script_content"]: SynthesizeCommandRun threads the
// literal script there because there is no scriptRef to look up (Issue #1995,
// root cause A).
func setPreparedContent(prepared *PreparedExecution, script *VersionedScript, execution *QueuedExecution) {
	if script != nil {
		prepared.ScriptContent = script.Content
		prepared.ScriptVersion = script.Metadata.Version.String()
		if sig := script.Signature; sig != nil {
			prepared.SignatureAlgorithm = sig.Algorithm
			prepared.SignatureValue = sig.Signature
			prepared.SignaturePublicKey = sig.PublicKey
		}
		return
	}
	if prepared.ScriptRef != "" {
		return
	}
	if inline, ok := execution.Metadata["inline_script_content"].(string); ok {
		prepared.ScriptContent = inline
	}
}

// PreparedExecution represents a script execution ready for immediate delivery.
type PreparedExecution struct {
	ExecutionID   string            `json:"execution_id"`
	ScriptID      string            `json:"script_id"`
	ScriptVersion string            `json:"script_version"` // resolved version
	ScriptContent string            `json:"script_content"` // resolved content
	Shell         ShellType         `json:"shell"`
	Timeout       time.Duration     `json:"timeout"`
	Environment   map[string]string `json:"environment"`
	PreparedAt    time.Time         `json:"prepared_at"`

	// Library identity and stored signature, set for a library run only. The
	// dispatcher forwards them so the steward can verify the script against its
	// trusted keys.
	ScriptRef          string `json:"script_ref,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	SignatureValue     string `json:"signature_value,omitempty"`
	SignaturePublicKey string `json:"signature_public_key,omitempty"`

	// APIScope is the API scope the execution's relay grant holds, decided at this
	// dispatch from the pinned content (decideAPIScope); APIScopeDecided is true
	// for every pinned execution. An unpinned execution leaves both unset and gets no
	// API scope (a stored required_api_scope is never a grant scope).
	APIScope        []string `json:"api_scope,omitempty"`
	APIScopeDecided bool     `json:"-"`
}

// ListQueuedExecutions returns all active (queued + dispatched) executions.
func (q *ExecutionQueue) ListQueuedExecutions() map[string][]*QueuedExecution {
	entries, err := q.store.List("")
	if err != nil {
		return make(map[string][]*QueuedExecution)
	}

	result := make(map[string][]*QueuedExecution)
	for _, entry := range entries {
		result[entry.DeviceID] = append(result[entry.DeviceID], entryToQueued(entry))
	}

	return result
}

// GetStatistics returns queue statistics.
func (q *ExecutionQueue) GetStatistics() QueueStatistics {
	stats, err := q.store.GetStats()
	if err != nil {
		return QueueStatistics{
			DeviceQueueDepths: make(map[string]int),
		}
	}

	return QueueStatistics{
		TotalDevicesWithQueue: len(stats.DeviceQueueDepths),
		TotalQueuedExecutions: stats.QueuedCount + stats.DispatchedCount,
		ExpiredExecutions:     stats.ExpiredCount,
		DeviceQueueDepths:     stats.DeviceQueueDepths,
	}
}

// QueueStatistics provides insights into the execution queue.
type QueueStatistics struct {
	TotalDevicesWithQueue int            `json:"total_devices_with_queue"`
	TotalQueuedExecutions int            `json:"total_queued_executions"`
	ExpiredExecutions     int            `json:"expired_executions"`
	OldestQueuedAt        time.Time      `json:"oldest_queued_at"`
	DeviceQueueDepths     map[string]int `json:"device_queue_depths"`
}

// backgroundMaintenance runs periodic queue maintenance until Stop is called.
func (q *ExecutionQueue) backgroundMaintenance() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			q.performMaintenance()
		case <-q.stopCh:
			return
		}
	}
}

// performMaintenance expires stale queued entries and re-queues timed-out
// dispatched entries. A failed step is logged and tried again on the next cycle;
// it does not stop the other step.
func (q *ExecutionQueue) performMaintenance() {
	logger := logging.ForModule("script").WithField("component", "execution_queue")
	if _, err := q.store.CleanupExpired(); err != nil {
		logger.Error("Execution queue maintenance failed to expire queued executions",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	if _, err := q.store.RequeueStale(q.dispatchTimeout); err != nil {
		logger.Error("Execution queue maintenance failed to re-queue timed-out executions",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// Stop halts the background maintenance goroutine. Safe to call more than once.
func (q *ExecutionQueue) Stop() {
	q.stopOnce.Do(func() {
		close(q.stopCh)
	})
}

// entryToQueued converts a QueueEntry to a QueuedExecution for API compatibility.
func entryToQueued(entry *QueueEntry) *QueuedExecution {
	exec := &QueuedExecution{
		ExecutionID:      entry.ExecutionID,
		ScriptID:         entry.ScriptRef, // ScriptRef doubles as ScriptID
		ScriptRef:        entry.ScriptRef,
		Shell:            entry.Shell,
		Timeout:          entry.Timeout,
		QueuedAt:         entry.QueuedAt,
		ExpiresAt:        entry.ExpiresAt,
		State:            entry.State,
		ExecutionContext: entry.ExecutionContext,
		Kind:             entry.Kind,
		stored:           true,
	}

	exec.Action = entry.Action.clone()

	// maps.Clone keeps a nil map nil and copies a non-nil one.
	exec.Parameters = maps.Clone(entry.Parameters)
	exec.Environment = maps.Clone(entry.Environment)

	if entry.Metadata != nil {
		exec.Metadata = make(map[string]interface{}, len(entry.Metadata))
		for k, v := range entry.Metadata {
			exec.Metadata[k] = v
		}
		exec.pin, exec.guard = reservedFromMetadata(entry.Metadata)
		exec.origin = originFromMetadata(entry.Metadata)
	}

	return exec
}
