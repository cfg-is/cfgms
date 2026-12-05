// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package memory provides in-memory storage implementations for development and testing.
package memory

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// BatchJobStore is a thread-safe in-memory implementation of business.BatchJobStore.
// Used in tests and development environments where durable batch-job persistence
// is not required. All mutations deep-copy the stored record to prevent aliasing.
type BatchJobStore struct {
	mu   sync.RWMutex
	jobs map[string]*business.BatchJob
}

// NewBatchJobStore returns an initialised in-memory BatchJobStore.
func NewBatchJobStore() *BatchJobStore {
	return &BatchJobStore{jobs: make(map[string]*business.BatchJob)}
}

// CreateBatchJob inserts a new batch job. Returns an error if a record with
// the same ID already exists.
func (s *BatchJobStore) CreateBatchJob(_ context.Context, job *business.BatchJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.jobs[job.ID]; exists {
		return fmt.Errorf("batch job %q already exists", job.ID)
	}
	s.jobs[job.ID] = deepCopyJob(job)
	return nil
}

// TransitionBatchJobStatus applies t when the stored status and pause reason are the expected ones.
func (s *BatchJobStore) TransitionBatchJobStatus(_ context.Context, id string, t business.BatchJobTransition) error {
	if err := t.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return business.ErrBatchJobNotFound
	}
	if j.Status != t.From || j.PauseReason != t.FromPauseReason {
		return business.ErrBatchJobStatusConflict
	}
	j.Status = t.To
	j.PauseReason = t.PauseReason
	if t.Action != nil {
		j.ControlActions = append(j.ControlActions, *t.Action)
	}
	j.UpdatedAt = time.Now().UTC()
	return nil
}

// UpdateBatchTargets replaces the resolved target steward IDs for the job.
func (s *BatchJobStore) UpdateBatchTargets(_ context.Context, id string, targets []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return business.ErrBatchJobNotFound
	}
	j.Targets = append([]string(nil), targets...)
	j.UpdatedAt = time.Now().UTC()
	return nil
}

// StartBatchStep stores step when the job is running and holds controlActions control actions.
func (s *BatchJobStore) StartBatchStep(_ context.Context, jobID string, step business.BatchStep, controlActions int) error {
	if step.Status != business.BatchStepStatusRunning {
		return fmt.Errorf("%w: a started step must be running", business.ErrInvalidBatchJobTransition)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return business.ErrBatchJobNotFound
	}
	if j.Status != business.BatchJobStatusRunning || len(j.ControlActions) != controlActions {
		return business.ErrBatchJobStatusConflict
	}
	putStep(j, step)
	return nil
}

// UpdateBatchStep upserts the step identified by step.Index within the job.
// A matching index is replaced in-place; an unrecognised index appends a new step.
func (s *BatchJobStore) UpdateBatchStep(_ context.Context, jobID string, step business.BatchStep) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return business.ErrBatchJobNotFound
	}
	putStep(j, step)
	return nil
}

// putStep replaces the step with step.Index in j or appends step.
func putStep(j *business.BatchJob, step business.BatchStep) {
	cp := copyStep(step)
	j.UpdatedAt = time.Now().UTC()
	for i := range j.Steps {
		if j.Steps[i].Index == step.Index {
			j.Steps[i] = cp
			return
		}
	}
	j.Steps = append(j.Steps, cp)
}

// GetBatchJob retrieves a deep copy of the batch job identified by id.
func (s *BatchJobStore) GetBatchJob(_ context.Context, id string) (*business.BatchJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	j, ok := s.jobs[id]
	if !ok {
		return nil, business.ErrBatchJobNotFound
	}
	return deepCopyJob(j), nil
}

// ListBatchJobsByTenant returns deep copies of all jobs belonging to tenantID.
func (s *BatchJobStore) ListBatchJobsByTenant(_ context.Context, tenantID string) ([]*business.BatchJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*business.BatchJob
	for _, j := range s.jobs {
		if j.TenantID == tenantID {
			out = append(out, deepCopyJob(j))
		}
	}
	return out, nil
}

// ListBatchJobs returns deep copies of jobs ordered by created_at DESC with pagination.
// An empty tenantID returns all jobs across tenants.
func (s *BatchJobStore) ListBatchJobs(_ context.Context, tenantID string, limit, offset int) ([]*business.BatchJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*business.BatchJob
	for _, j := range s.jobs {
		if tenantID == "" || j.TenantID == tenantID {
			out = append(out, deepCopyJob(j))
		}
	}
	sort.Slice(out, func(i, k int) bool {
		return out[i].CreatedAt.After(out[k].CreatedAt)
	})
	if offset >= len(out) {
		return []*business.BatchJob{}, nil
	}
	out = out[offset:]
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *BatchJobStore) HealthCheck(_ context.Context) error { return nil }
func (s *BatchJobStore) Initialize(_ context.Context) error  { return nil }
func (s *BatchJobStore) Close() error                        { return nil }

var _ business.BatchJobStore = (*BatchJobStore)(nil)

// deepCopyJob returns a fully independent copy of job, preventing aliasing
// between the store's internal state and caller-held pointers.
func deepCopyJob(j *business.BatchJob) *business.BatchJob {
	cp := *j
	cp.Targets = append([]string(nil), j.Targets...)
	cp.ControlActions = append([]business.BatchJobControlAction{}, j.ControlActions...)
	cp.Steps = make([]business.BatchStep, len(j.Steps))
	for i, s := range j.Steps {
		cp.Steps[i] = copyStep(s)
	}
	return &cp
}

// copyStep returns an independent copy of a BatchStep.
func copyStep(s business.BatchStep) business.BatchStep {
	cp := s
	cp.StewardIDs = append([]string(nil), s.StewardIDs...)
	cp.FailedIDs = append([]string(nil), s.FailedIDs...)
	if s.StartedAt != nil {
		t := *s.StartedAt
		cp.StartedAt = &t
	}
	if s.CompletedAt != nil {
		t := *s.CompletedAt
		cp.CompletedAt = &t
	}
	return cp
}
