// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"slices"
	"time"

	"github.com/cfgis/cfgms/api/proto/common"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/pkg/logging"
)

// storedDNABatch is the number of stewards one fleet query names. Each name is
// one SQL parameter, and a statement takes at most 32766 of them in SQLite and
// 65535 in PostgreSQL. Each query also reads the version of every stored record,
// so a small batch costs more in total, and a large one holds more records at
// once and delays writes for longer.
const storedDNABatch = 1000

// StoredDNA is the DNA stored last for a steward.
type StoredDNA struct {
	// DNA is nil when the record cannot be read.
	DNA *common.DNA
	// StoredAt is the time the record was stored. It is zero when the DNA comes
	// from this node's registry.
	StoredAt time.Time
	// Unreadable says that the stored record cannot be read.
	Unreadable bool
}

// StoredDNAOf returns the DNA stored last for each of the stewards, by the rule
// of GetStewardDNA. A steward with no DNA is absent from the map. A steward
// whose record cannot be read is present and marked Unreadable. The only error
// is that of a context that ended.
//
// It does no tenant check: the caller authorizes each steward first.
func (s *ControllerService) StoredDNAOf(ctx context.Context, stewardIDs []string) (map[string]StoredDNA, error) {
	unique := slices.Compact(slices.Sorted(slices.Values(stewardIDs)))
	found := make(map[string]StoredDNA, len(unique))
	// An empty batch is never queried: a fleet query without names reads every
	// device.
	for batch := range slices.Chunk(unique, storedDNABatch) {
		if err := s.addStoredDNA(ctx, batch, found); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return found, nil
}

// addStoredDNA puts the DNA of one batch of stewards into found. When the batch
// cannot be read as a whole, it reads each steward by itself, so that one bad
// record does not hide the others.
func (s *ControllerService) addStoredDNA(ctx context.Context, batch []string, found map[string]StoredDNA) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := s.latestDNARecords(ctx, batch)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		s.logger.Warn("Failed to read stored DNA of a batch; reading each steward",
			"count", len(batch),
			"error", logging.SanitizeLogValue(err.Error()))
	}
	for _, id := range batch {
		var stored StoredDNA
		if err != nil {
			stored = s.storedDNAOfOne(ctx, id)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
		} else {
			record := records[id]
			// A fleet query returns a record it cannot decode without DNA.
			stored = s.storedDNAFrom(id, record, record == nil || record.DNA != nil)
		}
		if stored.DNA != nil || stored.Unreadable {
			found[id] = stored
		}
	}
	return nil
}

// latestDNARecords returns the latest stored record of each named device that
// has one.
func (s *ControllerService) latestDNARecords(ctx context.Context, deviceIDs []string) (map[string]*fleetStorage.DNARecord, error) {
	if s.dnaStorage == nil {
		return nil, nil
	}
	result, err := s.dnaStorage.QueryFleet(ctx, &fleetStorage.FleetFilter{DeviceIDs: deviceIDs})
	if err != nil {
		return nil, err
	}
	records := make(map[string]*fleetStorage.DNARecord, len(result.Records))
	for _, r := range result.Records {
		records[r.DeviceID] = &fleetStorage.DNARecord{DeviceID: r.DeviceID, DNA: r.DNA, StoredAt: r.StoredAt}
	}
	return records, nil
}

// storedDNAOfOne reads the DNA stored last for one steward.
func (s *ControllerService) storedDNAOfOne(ctx context.Context, stewardID string) StoredDNA {
	record, readOK := s.readLatestDNA(ctx, stewardID)
	return s.storedDNAFrom(stewardID, record, readOK)
}

// storedDNAFrom is the rule for which DNA answers for a steward, given the read
// of its stored record: a record that cannot be read is never replaced by an
// older answer, and this node's registry answers only when there is no record.
// The DNA is nil, and not Unreadable, when the steward has none.
func (s *ControllerService) storedDNAFrom(stewardID string, record *fleetStorage.DNARecord, readOK bool) StoredDNA {
	if !readOK {
		return StoredDNA{Unreadable: true}
	}
	var stored StoredDNA
	if record != nil {
		stored = StoredDNA{DNA: record.DNA, StoredAt: record.StoredAt}
	} else {
		stored.DNA = s.registryDNA(stewardID)
	}
	if len(stored.DNA.GetFragments()) == 0 {
		// The DNA of a steward that has not sent any: an empty one that carries the
		// steward ID stands for it in the registry and, after registration or a
		// connect, in the store.
		return StoredDNA{}
	}
	return stored
}

// StoredTagsOf returns the tags of each of the stewards with the time they were
// last changed. A steward with no tag entry is absent, and the map is empty when
// no tag store is configured.
//
// It does no tenant check: the caller authorizes each steward first.
func (s *ControllerService) StoredTagsOf(ctx context.Context, stewardIDs []string) (map[string]tagstore.Tagged, error) {
	store := s.TagStore()
	if store == nil {
		return map[string]tagstore.Tagged{}, ctx.Err()
	}
	return store.TaggedFor(ctx, stewardIDs)
}
