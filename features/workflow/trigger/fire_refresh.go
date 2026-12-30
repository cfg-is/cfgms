// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"crypto/sha256"
	"reflect"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// fireSeen is the stored config payload a node's copy of a trigger last took its fire
// fields from: the copy (entry) and the payload's hash. A copy that was replaced, or a
// payload that changed, no longer matches and is read again.
type fireSeen struct {
	entry *Trigger
	hash  [sha256.Size]byte
}

// refreshFireFieldsLocked takes the fire fields (LastFire, RecentFires, ScheduleFailures) of
// record, which has the same updated_at as this node's copy existing, onto a copy that
// replaces the entry: a fire record does not change updated_at. Nothing else is taken and no registration changes.
// A store without the conditional update holds no fire records (they stay in the firing
// node's memory). A payload that does not decode leaves the copy as it is. Caller holds
// tm.mutex for writing.
func (tm *TriggerManagerImpl) refreshFireFieldsLocked(ctx context.Context, existing *Trigger, record *business.TriggerRecord) {
	if _, durable := tm.triggerStore.(business.TriggerStateUpdater); !durable {
		return
	}
	seen := fireSeen{entry: existing, hash: sha256.Sum256(record.ConfigPayload)}
	if tm.fireSeen[record.ID] == seen {
		return
	}
	if tm.fireSeen == nil {
		tm.fireSeen = make(map[string]fireSeen)
	}
	stored, err := triggerFromRecord(record)
	if err != nil {
		tm.fireSeen[record.ID] = seen
		tm.logger.WarnCtx(ctx, "failed to read a stored trigger's fire record",
			"trigger_id", logging.RedactedID(record.ID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	if !reflect.DeepEqual(existing.LastFire, stored.LastFire) || !reflect.DeepEqual(existing.RecentFires, stored.RecentFires) ||
		!reflect.DeepEqual(existing.ScheduleFailures, stored.ScheduleFailures) {
		next := *existing
		next.LastFire, next.RecentFires, next.ScheduleFailures = stored.LastFire, stored.RecentFires, stored.ScheduleFailures
		tm.triggers[record.ID] = &next
		seen.entry = &next
	}
	tm.fireSeen[record.ID] = seen
}

// pruneFireSeenLocked forgets the triggers that are not in the store.
func (tm *TriggerManagerImpl) pruneFireSeenLocked(inStore map[string]bool) {
	for id := range tm.fireSeen {
		if !inStore[id] {
			delete(tm.fireSeen, id)
		}
	}
}
