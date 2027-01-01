// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/cfgis/cfgms/api/proto/common"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/pkg/cache"
	"github.com/cfgis/cfgms/pkg/logging"
)

// fleetList is one ListFleetStewards result while it is built.
type fleetList struct {
	service      *ControllerService
	src          fleetSources
	callerTenant string
	// waiting holds the devices whose stored DNA must be read: the fleet entry of a
	// steward with an entry on this node, nil for one without.
	waiting map[string]*StewardInfo
	result  []*StewardInfo
}

// addLive puts the entry of a steward that has an entry on this node, live, into the
// result, or into waiting when its stored DNA must be read.
func (l *fleetList) addLive(ctx context.Context, live *StewardInfo, needsStored bool) {
	entry := l.service.liveFleetEntry(ctx, l.src, live, l.callerTenant)
	switch {
	case entry == nil:
	case needsStored:
		l.waiting[live.ID] = entry
	default:
		l.result = append(l.result, entry)
	}
}

// addDurable puts a device without an entry on this node into waiting. One whose recorded
// tenant is outside the caller's scope is left out before its DNA is read.
func (l *fleetList) addDurable(ctx context.Context, deviceID string) {
	tenantID := l.src.recordedTenant(deviceID, "")
	if tenantID == "" || clusterTenantInScope(ctx, l.service.tenantAncestry, l.service.logger, l.callerTenant, tenantID) {
		l.waiting[deviceID] = nil
	}
}

// addStored reads the stored records of the waiting devices and adds their entries to
// the result. A device whose record is not read is taken as unread: all of them when the
// DNA history cannot be listed, the rest when the context ends.
func (l *fleetList) addStored(ctx context.Context) {
	ids := slices.Sorted(maps.Keys(l.waiting))
	if l.callerTenant == "" {
		l.service.dropKeptDNA(ids)
	}
	if !l.src.historyUnread {
		// The only error is that of an ended context; what it left is added below.
		if err := l.service.eachStoredRecord(ctx, ids, l.service.keptDNARecords, func(id string, record *fleetStorage.DNARecord, readOK bool) {
			l.add(ctx, id, record, readOK)
		}); err != nil {
			l.service.logger.Warn("ListFleetStewards: read of stored DNA ended early",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	for _, id := range ids {
		if _, left := l.waiting[id]; left {
			l.add(ctx, id, nil, false)
		}
	}
}

// add puts the entry of one waiting device into the result, given the read of its
// stored record.
func (l *fleetList) add(ctx context.Context, id string, record *fleetStorage.DNARecord, readOK bool) {
	entry := l.waiting[id]
	delete(l.waiting, id)
	if entry == nil {
		entry = l.service.durableFleetEntry(ctx, l.src, id, l.callerTenant, record, readOK)
	} else {
		l.service.useStoredDNA(entry, record, readOK)
	}
	if entry != nil {
		l.result = append(l.result, entry)
	}
}

// newKeptDNA returns the cache of keptDNARecords: the last record read of each steward. A
// record is served only after a check that it is still the latest one, so its age does not
// make it wrong. One that is over its lifetime is read again.
func newKeptDNA() *cache.Cache {
	return cache.NewCache(cache.CacheConfig{Name: "fleet-stored-dna", DefaultTTL: 24 * time.Hour})
}

// keptDNARecords is latestDNARecords for the fleet list, which reads the same stewards on
// every call. It asks the store which record of each device is the latest, without the
// DNA, and reads the DNA only of those whose latest record is not in keptDNA.
func (s *ControllerService) keptDNARecords(ctx context.Context, deviceIDs []string) (map[string]*fleetStorage.DNARecord, error) {
	records, err := s.queryDNARecords(ctx, &fleetStorage.FleetFilter{DeviceIDs: deviceIDs, WithoutDNA: true})
	if err != nil {
		return nil, err
	}
	var changed []string
	for id, latest := range records {
		if kept, ok := s.keptDNA.Get(id); ok && sameDNARecord(kept.(*fleetStorage.DNARecord), latest) {
			latest.DNA = cloneDNA(kept.(*fleetStorage.DNARecord).DNA)
		} else {
			changed = append(changed, id)
		}
	}
	if len(changed) == 0 {
		return records, nil
	}
	read, err := s.latestDNARecords(ctx, changed)
	if err != nil {
		return nil, err
	}
	for _, id := range changed {
		record, ok := read[id]
		if !ok { // removed since the first query
			delete(records, id)
			continue
		}
		records[id] = record
		if record.DNA != nil {
			kept := *record
			kept.DNA = cloneDNA(record.DNA)
			_ = s.keptDNA.Set(id, &kept, 0) // never fails
		}
	}
	return records, nil
}

// sameDNARecord reports whether a and b are one stored record. A store writes a version
// again when two nodes choose the same one, so the time and the content decide too.
func sameDNARecord(a, b *fleetStorage.DNARecord) bool {
	return a.Version == b.Version && a.StoredAt.Equal(b.StoredAt) && a.ContentHash == b.ContentHash
}

// dropKeptDNA gives back the kept records of the devices that a list of the whole fleet
// did not read from the store: they are connected to this node now, gone, or not listed
// because a source could not be read.
func (s *ControllerService) dropKeptDNA(read []string) {
	if s.keptDNA == nil {
		return
	}
	inUse := make(map[string]struct{}, len(read))
	for _, id := range read {
		inUse[id] = struct{}{}
	}
	s.keptDNA.DeleteMany(slices.DeleteFunc(s.keptDNA.Keys(), func(id string) bool {
		_, ok := inUse[id]
		return ok
	}))
}

// useStoredDNA gives entry, a copy of a registry entry without its DNA, the DNA that
// answers for it by the rule of storedDNAFrom. When that rule names none, the DNA of
// the registry entry stays. An unreadable record leaves a stub marked dnaUnread.
func (s *ControllerService) useStoredDNA(entry *StewardInfo, record *fleetStorage.DNARecord, readOK bool) {
	stored := s.storedDNAFrom(entry.ID, record, readOK)
	entry.dnaUnread = stored.Unreadable
	switch {
	case stored.Unreadable:
		entry.DNA = &common.DNA{Id: entry.ID}
	case stored.DNA != nil:
		entry.DNA = stored.DNA
	default:
		entry.DNA = s.registryDNA(entry.ID)
	}
}

// warnUnreadDNA logs one summary of the listed stewards whose stored DNA could not be
// read.
func (s *ControllerService) warnUnreadDNA(stewards []*StewardInfo) {
	var count int
	var example string
	for _, steward := range stewards {
		if steward.dnaUnread {
			count++
			example = steward.ID
		}
	}
	if count > 0 {
		s.logger.Warn("ListFleetStewards: stewards listed without their DNA, which cannot be read",
			"count", count,
			"example_steward_id", logging.SanitizeLogValue(example))
	}
}
