// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// sharedRunStore adapts a business.ScriptRunStore — the cluster-shared run
// store (Issue #4528) — to RunStore, so every controller node reads and
// completes the same runs.
type sharedRunStore struct {
	store business.ScriptRunStore
}

// NewSharedRunStore returns a RunStore backed by the storage provider's
// ScriptRunStore. It opens encrypted command texts with the key derived from the
// controller secret in secrets.
func NewSharedRunStore(store business.ScriptRunStore, secrets secretsif.SecretStore, logger logging.Logger) RunStore {
	return newSealedRunStore(&sharedRunStore{store: store}, secrets, logger)
}

func toBusinessRun(r *RunRecord) (*business.ScriptRun, error) {
	filter, err := json.Marshal(r.Filter)
	if err != nil {
		return nil, fmt.Errorf("run store: marshal filter: %w", err)
	}
	return &business.ScriptRun{
		RunID: r.RunID, TenantID: r.TenantID, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt,
		Status: string(r.Status), FilterJSON: filter, ScriptRef: r.ScriptRef,
		InlineContent: r.InlineContent, Shell: string(r.Shell),
		JobCount: r.JobCount, CompletedJobs: r.CompletedJobs, FailedJobs: r.FailedJobs,
		Kind: r.Kind, ActionJSON: r.ActionJSON,
		ScriptVersion: r.ScriptVersion, ScriptHash: r.ScriptHash, ScriptVersionRequested: r.ScriptVersionRequested,
		WorkflowExecutionID: r.WorkflowExecutionID, WorkflowName: r.WorkflowName,
	}, nil
}

func fromBusinessRun(b *business.ScriptRun) *RunRecord {
	r := &RunRecord{
		RunID: b.RunID, TenantID: b.TenantID, CreatedBy: b.CreatedBy, CreatedAt: b.CreatedAt,
		Status: RunStatus(b.Status), ScriptRef: b.ScriptRef, InlineContent: b.InlineContent,
		Shell: scriptmodule.ShellType(b.Shell), JobCount: b.JobCount,
		CompletedJobs: b.CompletedJobs, FailedJobs: b.FailedJobs,
		Kind: b.Kind, ActionJSON: b.ActionJSON,
		ScriptVersion: b.ScriptVersion, ScriptHash: b.ScriptHash, ScriptVersionRequested: b.ScriptVersionRequested,
		WorkflowExecutionID: b.WorkflowExecutionID, WorkflowName: b.WorkflowName,
	}
	if len(b.FilterJSON) > 0 {
		_ = json.Unmarshal(b.FilterJSON, &r.Filter)
	}
	return r
}

func fromBusinessJob(b *business.ScriptRunJob) *JobRecord {
	return &JobRecord{
		JobID: b.JobID, RunID: b.RunID, DeviceID: b.DeviceID, ExecutionID: b.ExecutionID,
		Status: JobStatus(b.Status), CreatedAt: b.CreatedAt, CompletedAt: b.CompletedAt,
		Output: b.Output, Stderr: b.Stderr, ExitCode: b.ExitCode,
		ResultCode: b.ResultCode, DispatchedAt: b.DispatchedAt,
		ScriptVersion: b.ScriptVersion, ScriptHash: b.ScriptHash,
	}
}

func toBusinessJob(j *JobRecord) *business.ScriptRunJob {
	return &business.ScriptRunJob{
		JobID: j.JobID, RunID: j.RunID, DeviceID: j.DeviceID, ExecutionID: j.ExecutionID,
		Status: string(j.Status), CreatedAt: j.CreatedAt, CompletedAt: j.CompletedAt,
		Output: j.Output, Stderr: j.Stderr, ExitCode: j.ExitCode,
		ResultCode: j.ResultCode, DispatchedAt: j.DispatchedAt,
		ScriptVersion: j.ScriptVersion, ScriptHash: j.ScriptHash,
	}
}

// completedAtFor mirrors RunStoreSQL: a terminal status stamps completed_at now.
func completedAtFor(status JobStatus) *time.Time {
	if !status.IsTerminal() {
		return nil
	}
	t := time.Now().UTC()
	return &t
}

func (s *sharedRunStore) CreateRun(r *RunRecord) error {
	b, err := toBusinessRun(r)
	if err != nil {
		return err
	}
	return s.store.CreateRun(context.Background(), b)
}

func (s *sharedRunStore) CreateJob(j *JobRecord) error {
	return s.store.CreateJob(context.Background(), toBusinessJob(j))
}

func (s *sharedRunStore) GetRun(runID string) (*RunRecord, error) {
	b, err := s.store.GetRun(context.Background(), runID)
	if errors.Is(err, business.ErrScriptRunNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return fromBusinessRun(b), nil
}

func (s *sharedRunStore) ListRuns(tenantID string, limit, offset int) ([]*RunRecord, error) {
	bs, err := s.store.ListRuns(context.Background(), tenantID, limit, offset)
	if err != nil {
		return nil, err
	}
	runs := make([]*RunRecord, 0, len(bs))
	for _, b := range bs {
		runs = append(runs, fromBusinessRun(b))
	}
	return runs, nil
}

func (s *sharedRunStore) ListRunJobs(runID string) ([]*JobRecord, error) {
	bs, err := s.store.ListRunJobs(context.Background(), runID)
	if err != nil {
		return nil, err
	}
	jobs := make([]*JobRecord, 0, len(bs))
	for _, b := range bs {
		jobs = append(jobs, fromBusinessJob(b))
	}
	return jobs, nil
}

func (s *sharedRunStore) UpdateJobStatus(jobID string, status JobStatus, executionID string) error {
	return s.store.UpdateJobStatus(context.Background(), jobID, string(status), executionID, completedAtFor(status))
}

func (s *sharedRunStore) UpdateJobResult(jobID string, status JobStatus, executionID, output, stderr string, exitCode int) (bool, error) {
	return s.store.UpdateJobResult(context.Background(), jobID, string(status), executionID, output, stderr, exitCode, completedAtFor(status))
}

func (s *sharedRunStore) UpdateJobResultCode(jobID, code string) (bool, error) {
	return s.store.UpdateJobResultCode(context.Background(), jobID, code)
}

func (s *sharedRunStore) MarkJobDispatched(jobID string, at time.Time) (bool, error) {
	return s.store.MarkJobDispatched(context.Background(), jobID, at)
}

func (s *sharedRunStore) ListStaleActionJobs(pendingBefore, dispatchedBefore time.Time) ([]*JobRecord, error) {
	bs, err := s.store.ListStaleActionJobs(context.Background(), pendingBefore, dispatchedBefore)
	if err != nil {
		return nil, err
	}
	jobs := make([]*JobRecord, 0, len(bs))
	for _, b := range bs {
		jobs = append(jobs, fromBusinessJob(b))
	}
	return jobs, nil
}

func (s *sharedRunStore) ExpireJobIfStatus(jobID string, fromStatus JobStatus, resultCode, detail string, at time.Time) (bool, error) {
	return s.store.ExpireJobIfStatus(context.Background(), jobID, string(fromStatus), resultCode, detail, at)
}

func (s *sharedRunStore) StampJobSent(jobID string, at time.Time) (bool, error) {
	return s.store.StampJobSent(context.Background(), jobID, at)
}

func (s *sharedRunStore) ClearJobSent(jobID string, at time.Time) (bool, error) {
	return s.store.ClearJobSent(context.Background(), jobID, at)
}

func (s *sharedRunStore) ExpireUnsentJob(jobID, detail string, at time.Time) (bool, error) {
	return s.store.ExpireUnsentJob(context.Background(), jobID, detail, at)
}

func (s *sharedRunStore) SetJobExecution(jobID, executionID string) (bool, error) {
	return s.store.SetJobExecution(context.Background(), jobID, executionID)
}

func (s *sharedRunStore) ListOpenScriptJobs(createdBefore time.Time) ([]*JobRecord, error) {
	bs, err := s.store.ListOpenScriptJobs(context.Background(), createdBefore)
	if err != nil {
		return nil, err
	}
	jobs := make([]*JobRecord, 0, len(bs))
	for _, b := range bs {
		jobs = append(jobs, fromBusinessJob(b))
	}
	return jobs, nil
}

func (s *sharedRunStore) ListUnfinishedRuns(pendingBefore time.Time) ([]string, error) {
	return s.store.ListUnfinishedRuns(context.Background(), pendingBefore)
}

func (s *sharedRunStore) FinishRun(runID string, status RunStatus) error {
	return s.store.FinishRun(context.Background(), runID, string(status))
}

func (s *sharedRunStore) UpdateRunStatus(runID string, status RunStatus) error {
	return s.store.UpdateRunStatus(context.Background(), runID, string(status))
}

func (s *sharedRunStore) UpdateRunCounts(runID string, completedJobs, failedJobs int) error {
	return s.store.UpdateRunCounts(context.Background(), runID, completedJobs, failedJobs)
}

func (s *sharedRunStore) CreateExecutionGrant(deviceID, tenantID, executionID string, scope []string, ttl time.Duration, origin business.RunOrigin) error {
	now := time.Now().UTC()
	return s.store.CreateExecutionGrant(context.Background(), &business.ExecutionGrant{
		DeviceID: deviceID, TenantID: tenantID, ExecutionID: executionID, Scope: scope,
		CreatedAt: now, ExpiresAt: now.Add(ttl), MaxLifetime: scriptmodule.MaxScriptTimeout, Origin: origin,
	})
}

func (s *sharedRunStore) LookupGrant(deviceID, executionID string) (*ExecutionGrant, error) {
	g, err := s.store.LookupGrant(context.Background(), deviceID, executionID)
	switch {
	case errors.Is(err, business.ErrExecutionGrantNotFound):
		return nil, ErrGrantNotFound
	case errors.Is(err, business.ErrExecutionGrantConsumed):
		return nil, ErrGrantConsumed
	case err != nil:
		return nil, err
	}
	return &ExecutionGrant{
		DeviceID: g.DeviceID, TenantID: g.TenantID, ExecutionID: g.ExecutionID, Scope: g.Scope,
		CreatedAt: g.CreatedAt, ExpiresAt: g.ExpiresAt, Consumed: g.Consumed, Origin: g.Origin,
	}, nil
}

func (s *sharedRunStore) EndGrant(deviceID, executionID string) error {
	return s.store.EndGrant(context.Background(), deviceID, executionID)
}

func (s *sharedRunStore) EndGrantAfterFailedSend(deviceID, executionID string) error {
	return s.store.EndGrantAfterFailedSend(context.Background(), deviceID, executionID)
}

// sharedQueueStore adapts a business.ExecutionQueueStore — the cluster-shared
// execution queue (Issue #4528) — to the script module's QueueStore. The full
// QueueEntry travels as the row payload; the store's State/DispatchedAt/
// CompletedAt columns are authoritative on read. Every method accepts entries in
// both stored formats: the one this build writes, and the sealed one
// (queue_seal.go), which carries a keyed de-duplication value.
type sharedQueueStore struct {
	store  business.ExecutionQueueStore
	sealer queueSealer
	logger logging.Logger
	// reported holds the execution IDs of entries already logged as unopenable.
	// It is per process: a restart reports them again.
	reported sync.Map
	// outOfReach is set while the listing over all devices leaves out sealed
	// entries for want of the key.
	outOfReach atomic.Bool
}

// NewSharedQueueStore returns a scriptmodule.QueueStore backed by the storage
// provider's ExecutionQueueStore. secrets holds the sealing key shared by every
// node; without it no entry is queued and no sealed entry is read or claimed.
func NewSharedQueueStore(store business.ExecutionQueueStore, secrets secretsif.SecretStore, logger logging.Logger) scriptmodule.QueueStore {
	logger = loggerOrNoop(logger)
	return &sharedQueueStore{store: store, sealer: queueSealer{secrets: secrets, logger: logger}, logger: logger}
}

func loggerOrNoop(logger logging.Logger) logging.Logger {
	if logger == nil {
		return logging.NewNoopLogger()
	}
	return logger
}

func (s *sharedQueueStore) decode(b *business.ExecutionQueueEntry) (*scriptmodule.QueueEntry, error) {
	e := &scriptmodule.QueueEntry{}
	if err := s.unmarshalPayload(b, e); err != nil {
		return nil, fmt.Errorf("execution queue: decode entry %s: %w", b.ExecutionID, err)
	}
	e.ExecutionID = b.ExecutionID
	e.DeviceID = b.DeviceID
	e.State = scriptmodule.QueueState(b.State)
	e.DispatchedAt = b.DispatchedAt
	e.CompletedAt = b.CompletedAt
	return e, nil
}

// unmarshalPayload decodes a payload of either stored format into e. Its errors
// carry no payload content.
func (s *sharedQueueStore) unmarshalPayload(b *business.ExecutionQueueEntry, e *scriptmodule.QueueEntry) error {
	var probe sealedPayload
	if err := json.Unmarshal(b.Payload, &probe); err != nil {
		return errors.New("payload is not a queue entry")
	}
	if probe.Sealed != nil {
		return s.unsealPayload(b, probe.Sealed, e)
	}
	if err := json.Unmarshal(b.Payload, e); err != nil {
		return errors.New("payload is not a queue entry")
	}
	return nil
}

// unsealPayload opens a sealed payload into e. The row's expiry must be the sealed
// one: the store decides on the column, which is outside the encrypted payload.
func (s *sharedQueueStore) unsealPayload(b *business.ExecutionQueueEntry, sealed *sealedEntry, e *scriptmodule.QueueEntry) error {
	keys, err := s.sealer.keysNamed(context.Background(), sealed.KeyID)
	if err != nil {
		return err
	}
	plaintext, err := keys.open(b.ExecutionID, b.DeviceID, sealed)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(plaintext, e); err != nil {
		return errors.New("payload is not a queue entry")
	}
	// A database column may keep less precision than the payload.
	if e.ExpiresAt.Sub(b.ExpiresAt).Abs() > time.Millisecond {
		return errors.New("expiry does not match the sealed entry")
	}
	return nil
}

// decodeAll decodes the entries it can. One that cannot be opened is logged and
// left out, so that it does not stop the others of its device being delivered. On a
// node without the sealing key the sealed entries are sound but out of reach: it
// returns the entries that need no key, and an error that counts the others.
func (s *sharedQueueStore) decodeAll(bs []*business.ExecutionQueueEntry) ([]*scriptmodule.QueueEntry, error) {
	out := make([]*scriptmodule.QueueEntry, 0, len(bs))
	outOfReach := 0
	var keyErr error
	for _, b := range bs {
		e, err := s.decode(b)
		switch {
		case err == nil:
			out = append(out, e)
		case errors.Is(err, errQueueKeyUnavailable):
			outOfReach++
			keyErr = err
		default:
			s.reportUnopenable(b.ExecutionID, err)
		}
	}
	if keyErr != nil {
		return out, fmt.Errorf("sealed entries that need the key: %d: %w", outOfReach, keyErr)
	}
	return out, nil
}

// reportUnopenable logs an entry once, by execution ID and cause.
func (s *sharedQueueStore) reportUnopenable(executionID string, err error) {
	if _, seen := s.reported.LoadOrStore(executionID, struct{}{}); seen {
		return
	}
	s.logger.Warn("Execution queue: skipping an entry that cannot be opened",
		"execution_id", logging.SanitizeLogValue(executionID),
		"error", logging.SanitizeLogValue(err.Error()))
}

// storedRow builds the row to store for entry. AlternateParamHash is the keyed
// value a sealed entry of the same execution carries.
func (s *sharedQueueStore) storedRow(entry *scriptmodule.QueueEntry) (*business.ExecutionQueueEntry, error) {
	keys, err := s.sealer.keys(context.Background())
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode entry: %w", err)
	}
	return &business.ExecutionQueueEntry{
		ExecutionID: entry.ExecutionID, DeviceID: entry.DeviceID, ParamHash: entry.ParamHash,
		State: string(entry.State), QueuedAt: entry.QueuedAt, ExpiresAt: entry.ExpiresAt,
		DispatchedAt: entry.DispatchedAt, CompletedAt: entry.CompletedAt, Payload: payload,
		AlternateParamHash: keys.dedupValue(entry.ParamHash),
	}, nil
}

func (s *sharedQueueStore) Enqueue(entry *scriptmodule.QueueEntry) error {
	row, err := s.storedRow(entry)
	if err != nil {
		return fmt.Errorf("execution queue: entry %s was not stored: %w", entry.ExecutionID, err)
	}
	err = s.store.Enqueue(context.Background(), row)
	if errors.Is(err, business.ErrDuplicateQueuedExecution) {
		return scriptmodule.ErrDuplicateExecution
	}
	return err
}

// Dequeue claims nothing while this node cannot load the sealing key and the
// device has a sealed entry; entries that need no key are delivered without it.
func (s *sharedQueueStore) Dequeue(deviceID string) ([]*scriptmodule.QueueEntry, error) {
	ctx := context.Background()
	if _, err := s.sealer.existingKeys(ctx); err != nil {
		if _, err := s.List(deviceID); err != nil {
			return nil, err
		}
	}
	bs, err := s.store.Dequeue(ctx, deviceID, time.Now())
	if err != nil {
		return nil, err
	}
	return s.decodeAll(bs)
}

func (s *sharedQueueStore) AcknowledgeCompletion(executionID, deviceID string, state scriptmodule.QueueState, _ *scriptmodule.ExecutionResult) error {
	return s.store.AcknowledgeCompletion(context.Background(), executionID, deviceID, string(state), time.Now())
}

func (s *sharedQueueStore) Cancel(deviceID, executionID string) error {
	return s.store.Cancel(context.Background(), deviceID, executionID)
}

func (s *sharedQueueStore) RequeueStale(dispatchTimeout time.Duration) (int, error) {
	now := time.Now()
	return s.store.RequeueStale(context.Background(), now.Add(-dispatchTimeout), now)
}

func (s *sharedQueueStore) CleanupExpired() (int, error) {
	return s.store.CleanupExpired(context.Background(), time.Now())
}

// List with a device returns an error while this node cannot load the sealing key
// and the device has a sealed entry. Without a device it returns the entries it can
// read, so that one sealed entry does not hide the work of every other device.
func (s *sharedQueueStore) List(deviceID string) ([]*scriptmodule.QueueEntry, error) {
	bs, err := s.store.List(context.Background(), deviceID)
	if err != nil {
		return nil, err
	}
	entries, err := s.decodeAll(bs)
	if deviceID == "" {
		s.reportOutOfReach(err)
		return entries, nil
	}
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// reportOutOfReach logs when a listing over all devices starts to leave out sealed
// entries, and when it no longer does. err is that of decodeAll.
func (s *sharedQueueStore) reportOutOfReach(err error) {
	if err == nil {
		if s.outOfReach.CompareAndSwap(true, false) {
			s.logger.Info("Execution queue: every sealed entry can be read again")
		}
		return
	}
	if s.outOfReach.CompareAndSwap(false, true) {
		s.logger.Warn("Execution queue: this node cannot load the sealing key; sealed entries wait for it or for another node",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

func (s *sharedQueueStore) Get(executionID string) (*scriptmodule.QueueEntry, error) {
	b, err := s.store.Get(context.Background(), executionID)
	if errors.Is(err, business.ErrExecutionQueueEntryNotFound) {
		return nil, fmt.Errorf("execution %s: %w", executionID, scriptmodule.ErrQueueEntryNotFound)
	}
	if err != nil {
		return nil, err
	}
	return s.decode(b)
}

func (s *sharedQueueStore) GetStats() (scriptmodule.QueueStoreStats, error) {
	b, err := s.store.GetStats(context.Background())
	if err != nil {
		return scriptmodule.QueueStoreStats{}, err
	}
	return scriptmodule.QueueStoreStats{
		TotalEntries:      b.TotalEntries,
		QueuedCount:       b.CountsByState[business.ExecutionQueueStateQueued],
		DispatchedCount:   b.CountsByState[business.ExecutionQueueStateDispatched],
		CompletedCount:    b.CountsByState[business.ExecutionQueueStateCompleted],
		FailedCount:       b.CountsByState[business.ExecutionQueueStateFailed],
		ExpiredCount:      b.CountsByState[business.ExecutionQueueStateExpired],
		CancelledCount:    b.CountsByState[business.ExecutionQueueStateCancelled],
		DeviceQueueDepths: b.DeviceQueueDepths,
	}, nil
}
