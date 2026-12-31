// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package tagstore

import (
	"context"
	"fmt"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// sharedBackend keeps the tags in the store that every controller node of a cluster uses.
type sharedBackend struct {
	store  business.StewardTagStore
	logger logging.Logger
}

// NewShared returns a Store over shared, so that every controller node that uses the same
// shared store has the same tags. The owner of shared closes it.
func NewShared(shared business.StewardTagStore, logger logging.Logger) *Store {
	return &Store{backend: &sharedBackend{store: shared, logger: logger}, logger: logger}
}

func (b *sharedBackend) initialize(context.Context) error { return nil }

func (b *sharedBackend) close() error { return nil }

func (b *sharedBackend) set(ctx context.Context, stewardID string, tags []string) error {
	_, err := b.update(ctx, stewardID, func([]string) ([]string, error) { return tags, nil })
	return err
}

func (b *sharedBackend) get(ctx context.Context, stewardID string) ([]string, error) {
	entry, err := b.store.GetStewardTags(ctx, stewardID)
	if err != nil {
		return nil, fmt.Errorf("tagstore: get tags for %s: %w", logging.SanitizeLogValue(stewardID), err)
	}
	if entry == nil {
		return []string{}, nil
	}
	return entry.Tags, nil
}

func (b *sharedBackend) update(ctx context.Context, stewardID string, fn func([]string) ([]string, error)) ([]string, error) {
	var changeErr error
	updated, err := b.store.UpdateStewardTags(ctx, stewardID, func(current []string) (next []string, err error) {
		next, changeErr = fn(current)
		return next, changeErr
	})
	if changeErr != nil {
		return nil, changeErr
	}
	if err != nil {
		return nil, fmt.Errorf("tagstore: update tags for %s: %w", logging.SanitizeLogValue(stewardID), err)
	}
	return updated, nil
}

func (b *sharedBackend) delete(ctx context.Context, stewardID string) error {
	if err := b.store.DeleteStewardTags(ctx, stewardID); err != nil {
		return fmt.Errorf("tagstore: delete tags for %s: %w", logging.SanitizeLogValue(stewardID), err)
	}
	return nil
}

func (b *sharedBackend) taggedFor(ctx context.Context, stewardIDs []string) (map[string]Tagged, error) {
	entries, err := b.store.ListStewardTags(ctx, stewardIDs)
	if err != nil {
		return nil, fmt.Errorf("tagstore: get tagged: %w", err)
	}
	result := make(map[string]Tagged, len(entries))
	for stewardID, entry := range entries {
		if entry.Unreadable {
			b.logger.Warn("TaggedFor: failed to decode a tag entry",
				"steward_id", logging.SanitizeLogValue(stewardID))
			result[stewardID] = Tagged{Unreadable: true}
			continue
		}
		result[stewardID] = Tagged{Tags: entry.Tags, ChangedAt: entry.ChangedAt}
	}
	return result, nil
}
