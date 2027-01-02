// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval

import (
	"context"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// casTries bounds how often one change is decided again after another writer.
const casTries = 5

// decision returns the removal to store for the steward's current record, or nil
// to store nothing.
type decision func(*business.StewardRecord) (*business.StewardRemoval, error)

// change applies decide with a compare-and-set, deciding again when the removal
// changed in between. It returns the steward's record, whose Removal is what is
// stored, and whether it wrote. A write that changes the state is recorded as
// caused by actor; with a nil actor nothing is recorded.
func (s *Service) change(ctx context.Context, stewardID string, actor *Actor, decide decision) (*business.StewardRecord, bool, error) {
	for range casTries {
		record, err := s.Store.GetSteward(ctx, stewardID)
		if err != nil {
			return nil, false, fmt.Errorf("agentremoval: read the steward: %w", err)
		}
		next, err := decide(record)
		if err != nil || next == nil {
			return record, false, err
		}
		applied, err := s.swap(ctx, record, actor, *next)
		if err != nil || applied {
			return record, applied, err
		}
	}
	return nil, false, ErrConflict
}

// swap stores next over the removal record holds. When it applied, record holds
// the stored removal.
func (s *Service) swap(ctx context.Context, record *business.StewardRecord, actor *Actor, next business.StewardRemoval) (bool, error) {
	var revision int64
	var state business.StewardRemovalState
	if record.Removal != nil {
		revision, state = record.Removal.Revision, record.Removal.State
	}
	next.UpdatedAt = s.now()
	stored, applied, err := s.Store.CompareAndSetRemoval(ctx, record.ID, revision, next)
	if err != nil {
		return false, fmt.Errorf("agentremoval: write the removal: %w", err)
	}
	if !applied {
		return false, nil
	}
	record.Removal = stored
	if actor != nil && stored.State != state {
		s.audit(ctx, record, *actor)
	}
	return true, nil
}

// audit records the record's removal as caused by actor.
func (s *Service) audit(ctx context.Context, record *business.StewardRecord, actor Actor) {
	if s.Record != nil {
		s.Record(ctx, record, record.Removal.Clone(), actor)
	}
}

// unknownSteward reports whether err means there is no record of the steward.
func unknownSteward(err error) bool { return errors.Is(err, business.ErrStewardNotFound) }
