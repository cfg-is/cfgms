// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"maps"
	"slices"

	"github.com/cfgis/cfgms/api/proto/common"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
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

// addStored reads the stored records of the waiting devices and adds their entries to
// the result. A device whose record is not read is taken as unread: all of them when the
// DNA history cannot be listed, the rest when the context ends.
func (l *fleetList) addStored(ctx context.Context) {
	ids := slices.Sorted(maps.Keys(l.waiting))
	if !l.src.historyUnread {
		// The only error is that of an ended context; what it left is added below.
		if err := l.service.eachStoredRecord(ctx, ids, func(id string, record *fleetStorage.DNARecord, readOK bool) {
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
