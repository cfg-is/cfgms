// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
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
// ScriptRunStore.
func NewSharedRunStore(store business.ScriptRunStore) RunStore {
	return &sharedRunStore{store: store}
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

func (s *sharedRunStore) ExpireJobIfStatus(jobID string, fromStatus JobStatus, resultCode string, at time.Time) (bool, error) {
	return s.store.ExpireJobIfStatus(context.Background(), jobID, string(fromStatus), resultCode, at)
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
// QueueEntry travels as the row payload, encrypted, and the stored
// de-duplication value is keyed (queue_seal.go); the store never sees either in
// plain form. The store's State/DispatchedAt/CompletedAt columns are
// authoritative on read. A payload a previous build wrote in plain form is still
// read, and CleanupExpired encrypts such rows.
type sharedQueueStore struct {
	store  business.ExecutionQueueStore
	sealer queueSealer
	logger logging.Logger
	// reported holds the execution IDs of entries already logged as unopenable.
	// It is per process: a restart reports them again.
	reported sync.Map
}

// NewSharedQueueStore returns a scriptmodule.QueueStore backed by the storage
// provider's ExecutionQueueStore. secrets holds the sealing key shared by every
// node; without it Enqueue refuses and nothing is stored.
func NewSharedQueueStore(store business.ExecutionQueueStore, secrets secretsif.SecretStore, logger logging.Logger) scriptmodule.QueueStore {
	return &sharedQueueStore{store: store, sealer: queueSealer{secrets: secrets}, logger: loggerOrNoop(logger)}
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

// unmarshalPayload opens a sealed payload, or takes a previous build's plain one
// as it is, and decodes it into e. Its errors carry no payload content.
func (s *sharedQueueStore) unmarshalPayload(b *business.ExecutionQueueEntry, e *scriptmodule.QueueEntry) error {
	var probe sealedPayload
	if err := json.Unmarshal(b.Payload, &probe); err != nil {
		return errors.New("payload is not a queue entry")
	}
	plaintext := b.Payload
	if probe.Sealed != nil {
		keys, err := s.sealer.keys(context.Background())
		if err != nil {
			return err
		}
		if plaintext, err = keys.open(b.ExecutionID, b.DeviceID, probe.Sealed); err != nil {
			return err
		}
	}
	if err := json.Unmarshal(plaintext, e); err != nil {
		return errors.New("payload is not a queue entry")
	}
	return nil
}

// decodeAll decodes the entries it can. One that cannot be opened is logged and
// left out, so that it does not stop the others of its device being delivered.
func (s *sharedQueueStore) decodeAll(bs []*business.ExecutionQueueEntry) []*scriptmodule.QueueEntry {
	out := make([]*scriptmodule.QueueEntry, 0, len(bs))
	for _, b := range bs {
		e, err := s.decode(b)
		if err != nil {
			s.reportUnopenable(b.ExecutionID, err)
			continue
		}
		out = append(out, e)
	}
	return out
}

// reportUnopenable logs an entry once, naming only its execution ID.
func (s *sharedQueueStore) reportUnopenable(executionID string, err error) {
	if _, seen := s.reported.LoadOrStore(executionID, struct{}{}); seen {
		return
	}
	message := "Execution queue: skipping an entry that cannot be opened"
	if errors.Is(err, errSealedUnderAnotherKey) {
		message = "Execution queue: skipping an entry sealed under another key"
	}
	s.logger.Warn(message, "execution_id", logging.SanitizeLogValue(executionID))
}

// readEntries loads the keys before fetch runs, so that a node that cannot open
// sealed entries never claims rows.
func (s *sharedQueueStore) readEntries(fetch func(context.Context) ([]*business.ExecutionQueueEntry, error)) ([]*scriptmodule.QueueEntry, error) {
	ctx := context.Background()
	if _, err := s.sealer.keys(ctx); err != nil {
		return nil, fmt.Errorf("execution queue: entries cannot be opened: %w", err)
	}
	bs, err := fetch(ctx)
	if err != nil {
		return nil, err
	}
	return s.decodeAll(bs), nil
}

// sealedRow builds the row to store for entry. The plain ParamHash is only
// compared by the store against rows a previous build wrote.
func (s *sharedQueueStore) sealedRow(entry *scriptmodule.QueueEntry) (*business.ExecutionQueueEntry, error) {
	keys, err := s.sealer.keys(context.Background())
	if err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode entry: %w", err)
	}
	payload, err := keys.seal(entry.ExecutionID, entry.DeviceID, plaintext)
	if err != nil {
		return nil, err
	}
	return &business.ExecutionQueueEntry{
		ExecutionID: entry.ExecutionID, DeviceID: entry.DeviceID, ParamHash: keys.dedupValue(entry.ParamHash),
		State: string(entry.State), QueuedAt: entry.QueuedAt, ExpiresAt: entry.ExpiresAt,
		DispatchedAt: entry.DispatchedAt, CompletedAt: entry.CompletedAt, Payload: payload,
		OlderFormatParamHash: entry.ParamHash,
	}, nil
}

func (s *sharedQueueStore) Enqueue(entry *scriptmodule.QueueEntry) error {
	row, err := s.sealedRow(entry)
	if err != nil {
		return fmt.Errorf("execution queue: entry %s was not stored because it could not be encrypted: %w", entry.ExecutionID, err)
	}
	err = s.store.Enqueue(context.Background(), row)
	if errors.Is(err, business.ErrDuplicateQueuedExecution) {
		return scriptmodule.ErrDuplicateExecution
	}
	return err
}

func (s *sharedQueueStore) Dequeue(deviceID string) ([]*scriptmodule.QueueEntry, error) {
	return s.readEntries(func(ctx context.Context) ([]*business.ExecutionQueueEntry, error) {
		return s.store.Dequeue(ctx, deviceID, time.Now())
	})
}

func (s *sharedQueueStore) AcknowledgeCompletion(executionID, deviceID string, state scriptmodule.QueueState, _ *scriptmodule.ExecutionResult) error {
	return s.store.AcknowledgeCompletion(context.Background(), executionID, deviceID, string(state), time.Now())
}

func (s *sharedQueueStore) Cancel(deviceID, executionID string) error {
	return s.store.Cancel(context.Background(), deviceID, executionID)
}

func (s *sharedQueueStore) RequeueStale(dispatchTimeout time.Duration) (int, error) {
	return s.store.RequeueStale(context.Background(), time.Now().Add(-dispatchTimeout))
}

func (s *sharedQueueStore) CleanupExpired() (int, error) {
	return s.expireAndConvert(context.Background())
}

func (s *sharedQueueStore) List(deviceID string) ([]*scriptmodule.QueueEntry, error) {
	return s.readEntries(func(ctx context.Context) ([]*business.ExecutionQueueEntry, error) {
		return s.store.List(ctx, deviceID)
	})
}

// expireAndConvert expires overdue entries and then encrypts rows a previous
// build wrote, also when expiring failed. The returned count and error are those
// of expiring.
func (s *sharedQueueStore) expireAndConvert(ctx context.Context) (int, error) {
	expired, err := s.store.CleanupExpired(ctx, time.Now())
	if older, ok := s.store.(business.ExecutionQueueOlderFormatStore); ok {
		s.convertOlderFormat(ctx, older)
	}
	return expired, err
}

// Bounds of one conversion pass; what is left is taken by the next one, which
// starts from the beginning again.
const (
	olderFormatPageSize = 100
	olderFormatMaxPages = 10
)

// convertOlderFormat encrypts older-format rows, visiting each listed row once.
// A row that cannot be converted now does not hold back the pages behind it.
func (s *sharedQueueStore) convertOlderFormat(ctx context.Context, older business.ExecutionQueueOlderFormatStore) {
	keys, err := s.sealer.keys(ctx)
	if err != nil {
		s.logger.Warn("Execution queue: entries written by a previous build cannot be encrypted now",
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	total, after := 0, ""
	for page := 0; page < olderFormatMaxPages; page++ {
		next, converted := s.convertOlderPage(ctx, older, keys, after)
		total += converted
		if next == "" {
			break
		}
		after = next
	}
	if total > 0 {
		s.logger.Info("Execution queue: encrypted entries written by a previous build", "converted", total)
	}
}

// convertOlderPage converts the page of rows after the given execution ID. next
// is the cursor of the following page, empty when this one was the last.
func (s *sharedQueueStore) convertOlderPage(ctx context.Context, older business.ExecutionQueueOlderFormatStore, keys *queueKeys, after string) (next string, converted int) {
	rows, err := older.ListOlderFormat(ctx, after, olderFormatPageSize)
	if err != nil {
		s.logger.Warn("Execution queue: listing entries to encrypt failed",
			"error", logging.SanitizeLogValue(err.Error()))
		return "", 0
	}
	for _, row := range rows {
		if s.convertOlderEntry(ctx, older, keys, row) {
			converted++
		}
	}
	if len(rows) < olderFormatPageSize {
		return "", converted
	}
	return rows[len(rows)-1].ExecutionID, converted
}

// convertOlderEntry seals one row's stored payload as it is and hands it back.
// A row that changed meanwhile, or whose execution is already queued in the
// current format, is left for a later pass.
func (s *sharedQueueStore) convertOlderEntry(ctx context.Context, older business.ExecutionQueueOlderFormatStore, keys *queueKeys, row *business.ExecutionQueueEntry) bool {
	replaced, err := replaceOlderEntry(ctx, older, keys, row)
	if err != nil && !errors.Is(err, business.ErrDuplicateQueuedExecution) {
		s.logger.Warn("Execution queue: encrypting an entry failed",
			"execution_id", logging.SanitizeLogValue(row.ExecutionID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	return replaced && err == nil
}

func replaceOlderEntry(ctx context.Context, older business.ExecutionQueueOlderFormatStore, keys *queueKeys, row *business.ExecutionQueueEntry) (bool, error) {
	payload, err := keys.seal(row.ExecutionID, row.DeviceID, row.Payload)
	if err != nil {
		return false, err
	}
	sealed := *row
	sealed.ParamHash = keys.dedupValue(row.ParamHash)
	sealed.Payload = payload
	return older.ReplaceOlderFormat(ctx, &sealed)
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
