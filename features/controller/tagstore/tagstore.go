// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package tagstore provides a durable controller-side tag store keyed by steward ID.
//
// Tags are controller-owned: they are never steward-reported, survive controller
// restarts, and are not clobbered when the controller replaces a steward's DNA
// on each DNARefreshLoop cycle. This separation is the clobber-proof source of
// truth for operator-assigned steward metadata used by the selector engine (S1b).
package tagstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
)

// tagRE validates tag values: lowercase alphanumeric start, then alphanumeric-or-hyphen,
// total 1–64 characters. Keeps tags selector-safe and DNS-label-compatible.
var tagRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ErrInvalidTag is returned when a tag value does not match ^[a-z0-9][a-z0-9-]{0,63}$.
var ErrInvalidTag = errors.New("invalid tag: must match ^[a-z0-9][a-z0-9-]{0,63}$")

// Store is the durable controller-side tag store. Tags are keyed by steward ID; each
// steward has a list of tags without duplicates. The store survives controller restarts.
// NewFromDSN keeps the tags in a SQLite file of this node, NewShared in a store that
// every controller node uses.
type Store struct {
	backend backend
	logger  logging.Logger
}

// backend is where a Store keeps the entries. Set and Update of the Store validate the
// tags; a backend keeps the lists as they are given. The methods have the semantics of the Store methods
// of the same name.
type backend interface {
	initialize(ctx context.Context) error
	close() error
	set(ctx context.Context, stewardID string, tags []string) error
	get(ctx context.Context, stewardID string) ([]string, error)
	update(ctx context.Context, stewardID string, fn func([]string) ([]string, error)) ([]string, error)
	delete(ctx context.Context, stewardID string) error
	taggedFor(ctx context.Context, stewardIDs []string) (map[string]Tagged, error)
}

// Initialize prepares the store. For a SQLite store it creates the steward_tags table if
// it does not already exist; for a shared store it does nothing. Safe to call multiple
// times (idempotent).
func (s *Store) Initialize(ctx context.Context) error {
	return s.backend.initialize(ctx)
}

// Shared reports whether every controller node that uses the same storage has the tags of
// this store.
func (s *Store) Shared() bool {
	_, shared := s.backend.(*sharedBackend)
	return shared
}

// Close releases the database connection of a SQLite store. A shared store has nothing of
// its own to close.
func (s *Store) Close() error {
	return s.backend.close()
}

// Set replaces the full tag list for stewardID. An empty slice clears all tags but
// keeps the row (use Delete to remove the entry entirely).
// Returns ErrInvalidTag if any tag fails validation, or an error if any tag is duplicated.
func (s *Store) Set(ctx context.Context, stewardID string, tags []string) error {
	if err := validateTags(tags); err != nil {
		return err
	}
	return s.backend.set(ctx, stewardID, tags)
}

// Get returns the tag list for stewardID.
// Returns an empty slice (not an error) when no entry exists for the steward.
func (s *Store) Get(ctx context.Context, stewardID string) ([]string, error) {
	return s.backend.get(ctx, stewardID)
}

// Update atomically reads the current tag list for stewardID, applies fn, and writes the
// result back, so that concurrent POST/DELETE requests for the same steward, through any
// node that uses the same store, cannot silently overwrite each other's changes. fn
// receives the current tag list (never nil) and returns the desired new list; it must not
// use the store. If fn returns an error or an invalid list the store is not modified.
// Returns the new tag list on success.
func (s *Store) Update(ctx context.Context, stewardID string, fn func([]string) ([]string, error)) ([]string, error) {
	return s.backend.update(ctx, stewardID, func(current []string) ([]string, error) {
		next, err := fn(current)
		if err != nil {
			return nil, err
		}
		if err := validateTags(next); err != nil {
			return nil, err
		}
		return next, nil
	})
}

// Delete removes the tag entry for stewardID.
// Returns nil (not an error) when no entry exists.
func (s *Store) Delete(ctx context.Context, stewardID string) error {
	return s.backend.delete(ctx, stewardID)
}

// Tagged is the tag entry of a steward.
type Tagged struct {
	Tags []string
	// ChangedAt is the time the tags were last written.
	ChangedAt time.Time
	// Unreadable says that the entry cannot be decoded. ChangedAt is then empty, and Tags
	// too unless only the time of the change cannot be decoded.
	Unreadable bool
}

// TagsUnknown reports that the tags of the entry cannot be decoded. They are known when only
// the time of the change cannot be.
func (t Tagged) TagsUnknown() bool { return t.Unreadable && t.Tags == nil }

// TaggedFor returns the tag entry of each of the stewards that has one. An entry
// that cannot be decoded is marked Unreadable and does not hide the others.
func (s *Store) TaggedFor(ctx context.Context, stewardIDs []string) (map[string]Tagged, error) {
	return s.backend.taggedFor(ctx, stewardIDs)
}

// --- helpers -----------------------------------------------------------------

// validateTags checks that every tag in the slice is syntactically valid and
// that there are no duplicates within the slice.
func validateTags(tags []string) error {
	seen := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		if !tagRE.MatchString(t) {
			return fmt.Errorf("%w: %q", ErrInvalidTag, t)
		}
		if _, dup := seen[t]; dup {
			return fmt.Errorf("tagstore: duplicate tag %q", t)
		}
		seen[t] = struct{}{}
	}
	return nil
}

// marshalTags serialises a tag slice to a JSON array string.
func marshalTags(tags []string) (string, error) {
	if tags == nil {
		tags = []string{}
	}
	b, err := json.Marshal(tags)
	if err != nil {
		return "", fmt.Errorf("tagstore: marshal: %w", err)
	}
	return string(b), nil
}

// unmarshalTags parses a JSON array string into a tag slice.
func unmarshalTags(encoded string) ([]string, error) {
	if encoded == "" || strings.EqualFold(encoded, "null") {
		return []string{}, nil
	}
	var tags []string
	if err := json.Unmarshal([]byte(encoded), &tags); err != nil {
		return nil, fmt.Errorf("tagstore: unmarshal: %w", err)
	}
	if tags == nil {
		return []string{}, nil
	}
	return tags, nil
}
