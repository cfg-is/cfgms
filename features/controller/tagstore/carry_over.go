// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package tagstore

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// carriedSourcesBatch is how many sources one CarriedOverStewardTagSources call asks for.
const carriedSourcesBatch = 1000

// localRow is a row of the SQLite steward_tags table as it is stored.
type localRow struct {
	stewardID, tags, updatedAt string
}

// source names this state of this row: the SHA-256 of the three texts, each with its
// length in front of it.
func (r localRow) source() string {
	h := sha256.New()
	for _, field := range []string{r.stewardID, r.tags, r.updatedAt} {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		h.Write(length[:])
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// carryOverCounts are the rows that were carried over, and how many of them differed from
// the entry the shared store already had.
type carryOverCounts struct {
	carried, differed int
}

// CarryOverFrom adds the tags of local, the SQLite store of this node, to the shared
// store s. Each state of a local row is carried over once, so a tag removed through the
// shared store does not come back when the node starts again, and a row changed since it
// was carried over is carried again. The shared entry becomes the union of both lists:
// no tag is lost, and a tag removed on another node can be back. Each row that is carried
// over is logged with its lists before the union is stored. The local rows are not
// changed. The first row that cannot be carried over ends the call with an error that
// names its steward.
func (s *Store) CarryOverFrom(ctx context.Context, local *Store) error {
	shared, isShared := s.backend.(*sharedBackend)
	file, isFile := local.backend.(*sqliteBackend)
	if !isShared || !isFile {
		return errors.New("tagstore: tags are carried over from a SQLite store to a shared store")
	}
	rows, err := file.localRows(ctx)
	if err != nil {
		return err
	}
	var counts carryOverCounts
	for batch := range slices.Chunk(rows, carriedSourcesBatch) {
		if err := s.carryOverBatch(ctx, shared, batch, &counts); err != nil {
			return err
		}
	}
	if counts.carried > 0 {
		s.logger.Info("Steward tags of this node carried over to the shared store",
			"local_rows", len(rows), "carried", counts.carried, "differed", counts.differed)
	}
	return nil
}

// localRows returns every row of the steward_tags table as it is stored.
func (b *sqliteBackend) localRows(ctx context.Context) ([]localRow, error) {
	rows, err := b.db.QueryContext(ctx,
		`SELECT steward_id, tags, updated_at FROM steward_tags ORDER BY steward_id`)
	if err != nil {
		return nil, fmt.Errorf("tagstore: read local tags: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var result []localRow
	for rows.Next() {
		var row localRow
		if err := rows.Scan(&row.stewardID, &row.tags, &row.updatedAt); err != nil {
			return nil, fmt.Errorf("tagstore: read local tags of %s: %w",
				logging.SanitizeLogValue(row.stewardID), err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tagstore: read local tags: %w", err)
	}
	return result, nil
}

// carryOverBatch carries the rows of batch that are not carried over yet.
func (s *Store) carryOverBatch(ctx context.Context, shared *sharedBackend, batch []localRow, counts *carryOverCounts) error {
	sources := make([]string, len(batch))
	for i, row := range batch {
		sources[i] = row.source()
	}
	done, err := shared.store.CarriedOverStewardTagSources(ctx, sources)
	if err != nil {
		return fmt.Errorf("tagstore: read which tags are carried over, from steward %s on: %w",
			logging.SanitizeLogValue(batch[0].stewardID), err)
	}
	for i, row := range batch {
		if done[sources[i]] {
			continue
		}
		if err := s.carryOverRow(ctx, shared, sources[i], row, counts); err != nil {
			return fmt.Errorf("tagstore: carry over tags of steward %s: %w",
				logging.SanitizeLogValue(row.stewardID), err)
		}
	}
	return nil
}

// changedAt returns the time of the last change, or zero when it cannot be read.
func (r localRow) changedAt() time.Time {
	changedAt, err := time.Parse(time.RFC3339Nano, r.updatedAt)
	if err != nil {
		return time.Time{}
	}
	return changedAt
}

// carryOverRow stores the union of the shared tags and the tags of row. The lists are
// logged before the commit: a node that stops right after it does not carry the row again.
func (s *Store) carryOverRow(ctx context.Context, shared *sharedBackend, source string, row localRow, counts *carryOverCounts) error {
	local, err := unmarshalTags(row.tags)
	if err != nil {
		return err
	}
	var differed bool
	entry := business.StewardTagCarryOver{Source: source, StewardID: row.stewardID, ChangedAt: row.changedAt()}
	carried, err := shared.store.CarryOverStewardTags(ctx, entry,
		func(current []string, exists bool) ([]string, error) {
			stored := unionTags(current, local)
			before := unionTags(current, nil)
			differed = exists && !slices.Equal(before, unionTags(local, nil))
			s.logCarryOver(row.stewardID, before, local, stored, differed)
			if slices.Equal(before, stored) {
				return current, nil
			}
			return stored, nil
		})
	if err != nil || !carried {
		return err
	}
	counts.carried++
	if differed {
		counts.differed++
	}
	return nil
}

func (s *Store) logCarryOver(stewardID string, shared, local, stored []string, differed bool) {
	fields := []any{
		"steward_id", logging.SanitizeLogValue(stewardID),
		"shared_tags", sanitizedTags(shared),
		"node_tags", sanitizedTags(local),
		"stored_tags", sanitizedTags(stored),
	}
	if differed {
		s.logger.Warn("Steward tags of this node differ from the shared ones: the union is stored, and a tag that was removed on another node can be back", fields...)
		return
	}
	s.logger.Info("Carrying over the steward tags of this node", fields...)
}

// sanitizedTags returns tags as one log value. Each tag is sanitized alone, so a long list
// is not cut off.
func sanitizedTags(tags []string) string {
	safe := make([]string, len(tags))
	for i, tag := range tags {
		safe[i] = logging.SanitizeLogValue(tag)
	}
	return strings.Join(safe, ",")
}

// unionTags returns the tags of a and b, sorted and each once.
func unionTags(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, tag := range list {
			set[tag] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(set))
}
