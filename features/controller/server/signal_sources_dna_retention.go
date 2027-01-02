// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"sync"

	"github.com/cfgis/cfgms/pkg/logging"
)

func init() { registerSignalSource(registerDNARetentionSignals) }

// registerDNARetentionSignals registers the counters of removed DNA history records and
// of failed sweeps, and the sampler that refreshes them each collection tick. They count
// the work of this controller node. Without DNA storage nothing is registered.
func registerDNARetentionSignals(s *Server) error {
	if s.dnaStorageManager == nil {
		return nil
	}
	signals := s.healthCollector.Signals()
	removedCounter, err := signals.RegisterCounter("cfgms_dna_history_removed_records_total",
		"Historical DNA records this controller node removed because they were over the age or count limit.", nil)
	if err != nil {
		return err
	}
	failuresCounter, err := signals.RegisterCounter("cfgms_dna_history_sweep_failures_total",
		"DNA history sweeps on this controller node with a fault, on one or more devices or while listing them.", nil)
	if err != nil {
		return err
	}

	// Add(0) exports both series as 0 before the first removal or failure.
	if err := errors.Join(removedCounter.Add(0, nil), failuresCounter.Add(0, nil)); err != nil {
		return err
	}

	removed := cumulativeFeed{counter: removedCounter}
	failures := cumulativeFeed{counter: failuresCounter}
	storage := s.dnaStorageManager
	var mu sync.Mutex // a slow tick's sampler may overlap the next one
	s.healthCollector.RegisterSampler(func(context.Context) {
		mu.Lock()
		defer mu.Unlock()
		totals := storage.RetentionTotals()
		err := errors.Join(removed.advance(totals.RemovedRecords), failures.advance(totals.FailedSweeps))
		if err != nil {
			s.logger.Warn("Failed to record DNA history counters", "error", logging.SanitizeLogValue(err.Error()))
		}
	})
	return nil
}
