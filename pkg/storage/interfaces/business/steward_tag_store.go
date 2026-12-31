// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package business

import (
	"context"
	"time"
)

// StewardTagEntry is the stored controller tags of one steward.
type StewardTagEntry struct {
	StewardID string
	// Tags is nil only when the entry is Unreadable. An entry can have no tags.
	Tags []string
	// ChangedAt is the time the tags were last written.
	ChangedAt time.Time
	// Unreadable says that the stored list cannot be decoded; Tags is then empty. Only
	// ListStewardTags returns such an entry.
	Unreadable bool
}

// StewardTagCarryOver names one state of one entry of a store that a StewardTagStore replaces.
type StewardTagCarryOver struct {
	// Source is unique to this state of the entry.
	Source    string
	StewardID string
	// ChangedAt is the time that the replaced store has for the entry, or zero when it is
	// not known.
	ChangedAt time.Time
}

// StewardTagStore holds the operator-assigned tags of stewards for every controller node
// of a cluster (Issue #7477). The tag rules (format, order, merge) belong to the caller,
// features/controller/tagstore; the store keeps the lists as they are given.
//
// An entry has no tenant: it is keyed by steward ID. Code that shows or changes an entry
// for a user authorizes that user for the steward first; the store does not.
type StewardTagStore interface {
	// GetStewardTags returns the entry of stewardID, or nil when it has none.
	GetStewardTags(ctx context.Context, stewardID string) (*StewardTagEntry, error)

	// ListStewardTags returns the entry of each of stewardIDs that has one, by steward ID. An
	// entry that cannot be decoded is marked Unreadable and does not hide the others.
	ListStewardTags(ctx context.Context, stewardIDs []string) (map[string]StewardTagEntry, error)

	// UpdateStewardTags calls change with the current tags of stewardID (empty when it has no
	// entry) and stores what it returns. The read, the call and the write are atomic with
	// respect to every other writer of the entry on every node. When change returns an error
	// nothing is stored and that error is returned, wrapped or as it is. change must not use
	// the store. It returns the stored tags.
	UpdateStewardTags(ctx context.Context, stewardID string, change func(current []string) ([]string, error)) ([]string, error)

	// DeleteStewardTags removes the entry of stewardID. No entry is no error.
	DeleteStewardTags(ctx context.Context, stewardID string) error

	// CarryOverStewardTags is UpdateStewardTags, once for each entry.Source. The first call for
	// a source stores the result of merge and records the source in the same transaction, and
	// returns true. A later
	// call, from any node, stores nothing, does not call merge and returns false. So an entry
	// that is carried over again after a restart cannot bring back a tag removed since. When
	// merge or the write fails, the source is not recorded.
	//
	// merge gets the current tags and exists, which is false when the steward has no entry. An
	// entry whose tags were all removed exists and has no tags. A new entry gets
	// entry.ChangedAt as its time (the current time when it is zero), and an entry whose list merge returns unchanged keeps its own.
	CarryOverStewardTags(ctx context.Context, entry StewardTagCarryOver, merge func(current []string, exists bool) ([]string, error)) (carried bool, err error)

	// CarriedOverStewardTagSources returns those of sources that CarryOverStewardTags has recorded.
	CarriedOverStewardTagSources(ctx context.Context, sources []string) (map[string]bool, error)
}
