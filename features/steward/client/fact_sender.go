// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	// defaultReportOnlyFactInterval is how often a report-only link, which has no
	// convergence run, reads the facts of the host.
	defaultReportOnlyFactInterval = 30 * time.Minute

	// defaultBackgroundReadWait is how long the send of a run waits for the
	// background read. It is the time the collector gives such a read.
	defaultBackgroundReadWait = 5 * time.Minute
)

// factTiming holds the intervals of the fact sender. Zero means the default.
type factTiming struct {
	reportOnlyInterval time.Duration
	backgroundReadWait time.Duration
}

// factSender reads the facts of the host and sends what changed. One goroutine
// does this for a connection (run), so two of its sends never overlap. It reads after
// each convergence run, or on its own interval on a report-only link, and when a
// background read of the collector ends. A message has all host fragments. What starts a read never carries a
// value: the sender reads the current facts, and PublishDNAUpdate decides
// whether they differ from the last ones sent.
type factSender struct {
	c      *TransportClient
	timing factTiming

	// every is the sender's own interval. Zero when convergence runs start the reads.
	every time.Duration

	// covered is the number of ended background reads that led to a comparison.
	covered uint64
}

func (c *TransportClient) newFactSender() *factSender {
	return &factSender{c: c, timing: factTiming{
		reportOnlyInterval: cmp.Or(c.factTiming.reportOnlyInterval, defaultReportOnlyFactInterval),
		backgroundReadWait: cmp.Or(c.factTiming.backgroundReadWait, defaultBackgroundReadWait),
	}}
}

// signalRunEnded tells the fact sender that the convergence run of the tick at
// ticked has ended. It never blocks: a signal that is still pending covers this run
// too.
func (c *TransportClient) signalRunEnded(ticked time.Time) {
	select {
	case c.runEnded <- ticked:
	default:
	}
}

// startFactSender starts the sender that follows the convergence runs. It ends with
// ctx or Disconnect; the returned channel is closed then.
func (c *TransportClient) startFactSender(ctx context.Context) <-chan struct{} {
	c.mu.RLock()
	hasCollector := c.dnaCollector != nil
	c.mu.RUnlock()
	if !hasCollector {
		c.logger.Warn("No DNA collector is configured; the facts of this device are not sent")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.newFactSender().run(ctx)
	}()
	return done
}

func (s *factSender) run(ctx context.Context) {
	var tick <-chan time.Time
	if s.every > 0 {
		ticker := time.NewTicker(s.every)
		defer ticker.Stop()
		tick = ticker.C
	}
	for !s.c.dnaPublishEnded(ctx) {
		// A background read that ended before this look counts, also one from
		// before the sender started.
		ended, _, next := s.backgroundRuns()
		if ended != s.covered {
			s.covered = ended
			s.guarded(ctx, s.compare)
			continue
		}
		select {
		case <-ctx.Done():
		case <-s.c.factSenderStop:
		case <-next:
		case ticked := <-s.c.runEnded:
			s.guarded(ctx, func(ctx context.Context) { s.afterRun(ctx, ticked) })
		case ticked := <-tick:
			s.guarded(ctx, func(ctx context.Context) { s.afterRun(ctx, ticked) })
		}
	}
}

func (s *factSender) guarded(ctx context.Context, fn func(context.Context)) {
	s.c.guard(componentDNARefresh, func() { fn(ctx) })
}

// afterRun sends the changes since the last send in one message, with the facts of
// a background read that is due. The observe sweep of the run is requested after
// that: this send would remove the host fragments of a sweep that had answered already.
func (s *factSender) afterRun(ctx context.Context, ticked time.Time) {
	s.awaitBackgroundRead(ctx, ticked)
	// A run that ended during the wait is covered by the read below.
	select {
	case <-s.c.runEnded:
	default:
	}
	// Taken before the read: a run that ends during it asks for its sweep after its
	// own read. Deferred, so a read that panics does not lose the sweep.
	if s.c.observeSweepDue.Swap(false) {
		defer s.requestSweep(ctx)
	}
	s.compare(ctx)
}

func (s *factSender) requestSweep(ctx context.Context) {
	if !s.c.dnaPublishEnded(ctx) {
		s.c.triggerObserveSweep(ctx)
	}
}

// awaitBackgroundRead starts the background read when it is due and waits for the
// end of the one in progress, at most backgroundReadWait. One that takes longer is
// compared when it ends.
func (s *factSender) awaitBackgroundRead(ctx context.Context, ticked time.Time) {
	if background, ok := s.background(); ok {
		background.StartBackgroundRun(ticked)
	}
	ended, running, next := s.backgroundRuns()
	if running {
		limit := time.NewTimer(s.timing.backgroundReadWait)
		defer limit.Stop()
		select {
		case <-next:
		case <-limit.C:
		case <-ctx.Done():
		case <-s.c.factSenderStop:
		}
		ended, _, _ = s.backgroundRuns()
	}
	s.covered = ended
}

// compare reads the facts and sends them when a fragment differs from the last send.
func (s *factSender) compare(ctx context.Context) {
	err := s.c.PublishCurrentDNA(ctx)
	if err != nil && !errors.Is(err, errDNAPublishEnded) {
		s.c.logger.Warn("Device facts not sent; the next read sends them",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// background returns the collector when it reads in background runs. It is looked up
// each time, because EnterReportOnly replaces the collector.
func (s *factSender) background() (backgroundCollector, bool) {
	s.c.mu.RLock()
	defer s.c.mu.RUnlock()
	background, ok := s.c.dnaCollector.(backgroundCollector)
	return background, ok
}

// backgroundRuns is BackgroundRuns of the collector. For a collector without
// background runs none ever ends.
func (s *factSender) backgroundRuns() (ended uint64, running bool, next <-chan struct{}) {
	if background, ok := s.background(); ok {
		return background.BackgroundRuns()
	}
	return s.covered, false, nil
}
