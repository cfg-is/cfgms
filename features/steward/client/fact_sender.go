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

	// defaultModuleChangeWait is the time from the first signal of a module change
	// to its send. The targeted reconcile starts 1.5 seconds after a monitor event,
	// so one change normally gives one send with its final state.
	defaultModuleChangeWait = 5 * time.Second
)

// factTiming holds the intervals of the fact sender. Zero means the default.
type factTiming struct {
	reportOnlyInterval time.Duration
	backgroundReadWait time.Duration
	moduleChangeWait   time.Duration
	sendMinGap         time.Duration
	sendsWindow        time.Duration
	runSendMaxAge      time.Duration
}

// factSender reads the facts of the host and sends what changed. One goroutine
// does this for a connection (run), so two of its sends never overlap. It reads after
// each convergence run, or on its own interval on a report-only link, and when a
// background read of the collector ends. After a change of module state between two
// runs it reads the module state only. A message has all host fragments. What starts
// a read never carries a value: the sender reads the current facts, and
// publishDNAUpdate decides whether they differ from the last ones sent.
//
// factSendLimit bounds the sends. What it holds back stays pending, and its facts
// are read when it may go out: so a change that is held back does not change the
// stored set or the root in the heartbeat.
type factSender struct {
	c      *TransportClient
	timing factTiming
	limit  factSendLimit

	// every is the sender's own interval. Zero when convergence runs start the reads.
	every time.Duration

	// covered is the number of ended background reads that led to a comparison.
	covered uint64

	// runTicked is the tick of the last run that ended and whose facts were not read
	// yet, or the end of a background read that a run went out without. Zero when
	// there is none.
	runTicked time.Time
	// runUntil is how long that run waits for the background read. Zero until the
	// limit has allowed the run once.
	runUntil time.Time
	// readGivenUp is set when a run went out without a background read that was in
	// progress or that began during the run's own read.
	readGivenUp bool
	// moduleDue is the time from which a signalled module change may be read. Zero
	// when none is pending.
	moduleDue time.Time
}

func (c *TransportClient) newFactSender() *factSender {
	t := c.factTiming
	return &factSender{
		c: c,
		timing: factTiming{
			reportOnlyInterval: cmp.Or(t.reportOnlyInterval, defaultReportOnlyFactInterval),
			backgroundReadWait: cmp.Or(t.backgroundReadWait, defaultBackgroundReadWait),
			moduleChangeWait:   cmp.Or(t.moduleChangeWait, defaultModuleChangeWait),
		},
		limit: factSendLimit{
			minGap:    cmp.Or(t.sendMinGap, defaultFactSendMinGap),
			window:    cmp.Or(t.sendsWindow, defaultFactSendsWindow),
			runMaxAge: cmp.Or(t.runSendMaxAge, defaultRunSendMaxAge),
			history:   cmp.Or(c.factSends, &c.ownFactSends),
		},
	}
}

// signalModuleChanged tells the fact sender that module state may have changed
// between two runs. It never blocks: a signal that is still pending covers this one.
func (c *TransportClient) signalModuleChanged() {
	select {
	case c.moduleChanged <- struct{}{}:
	default:
	}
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
	s.limit.history.begin(time.Now())
	var tick <-chan time.Time
	if s.every > 0 {
		ticker := time.NewTicker(s.every)
		defer ticker.Stop()
		tick = ticker.C
	}
	for !s.c.dnaPublishEnded(ctx) {
		// A background read that ended before this look counts, also one from
		// before the sender started.
		ended, running, next := s.backgroundRuns()
		if ended != s.covered {
			s.covered = ended
			s.backgroundReadEnded(ctx)
			continue
		}
		send, at := s.nextPending(running)
		if send != nil && !time.Now().Before(at) {
			s.guarded(ctx, send)
			continue
		}
		s.wait(ctx, next, tick, send != nil, at)
	}
}

// backgroundReadEnded has the facts of an ended background read sent. The send
// limit holds when a run asked for the read: for the run that waits for it, or for
// one more run when that one went out without it.
func (s *factSender) backgroundReadEnded(ctx context.Context) {
	givenUp := s.readGivenUp
	s.readGivenUp = false
	switch {
	case !s.runUntil.IsZero():
	case givenUp:
		s.runTicked = time.Now()
	default:
		s.guarded(ctx, s.compare)
	}
}

// nextPending returns the pending send that may go out first, and that time. The
// send is nil when none is pending. reading reports a background read in progress.
func (s *factSender) nextPending(reading bool) (send func(context.Context), at time.Time) {
	if !s.runTicked.IsZero() {
		send, at = s.afterRun, s.runDueAt(reading)
	}
	if s.moduleDue.IsZero() {
		return send, at
	}
	if moduleAt := s.moduleDueAt(); send == nil || moduleAt.Before(at) {
		return s.afterModuleChange, moduleAt
	}
	return send, at
}

// runDueAt returns when the pending run may go out. Once the limit allows it, this
// starts the background read when that one is due, and the run waits for the end of
// the read in progress, at most backgroundReadWait.
func (s *factSender) runDueAt(reading bool) time.Time {
	at := s.limit.runAllowedAt()
	if s.runUntil.IsZero() {
		now := time.Now()
		if now.Before(at) {
			return at
		}
		if background, ok := s.background(); ok {
			background.StartBackgroundRun(s.runTicked)
			_, reading, _ = background.BackgroundRuns()
		}
		s.runUntil = now.Add(s.timing.backgroundReadWait)
	}
	if reading {
		return later(at, s.runUntil)
	}
	return at
}

// moduleDueAt returns when the pending module change may go out. While the offline
// queue holds events it stays pending: another message with all fragments would only
// join the queue, and only the last state counts.
func (s *factSender) moduleDueAt() time.Time {
	at := later(s.moduleDue, s.limit.eventAllowedAt())
	if now := time.Now(); !now.Before(at) && s.c.hasQueuedEvents() {
		s.moduleDue = now.Add(s.limit.minGap)
		return s.moduleDue
	}
	return at
}

// wait blocks until something may have to be read: a background read or a run
// ended, module state changed, the own interval is over, or a pending send may go
// out at the time at.
func (s *factSender) wait(ctx context.Context, background <-chan struct{}, tick <-chan time.Time, pending bool, at time.Time) {
	var allowed <-chan time.Time
	if pending {
		timer := time.NewTimer(time.Until(at))
		defer timer.Stop()
		allowed = timer.C
	}
	select {
	case <-ctx.Done():
	case <-s.c.factSenderStop:
	case <-background:
	case <-allowed:
	case s.runTicked = <-s.c.runEnded:
	case s.runTicked = <-tick:
	case <-s.c.moduleChanged:
		// Later signals do not extend the wait.
		if s.moduleDue.IsZero() {
			s.moduleDue = time.Now().Add(s.timing.moduleChangeWait)
		}
	}
}

func (s *factSender) guarded(ctx context.Context, fn func(context.Context)) {
	s.c.guard(componentDNARefresh, func() { fn(ctx) })
}

// afterRun sends the changes since the last send in one message. The observe sweep
// of the run is requested after that: this send would remove the host fragments of
// a sweep that had answered already.
func (s *factSender) afterRun(ctx context.Context) {
	s.runTicked, s.runUntil = time.Time{}, time.Time{}
	s.covered, s.readGivenUp, _ = s.backgroundRuns()
	// A run that ended meanwhile is covered by the read below.
	select {
	case <-s.c.runEnded:
	default:
	}
	// Taken before the read: a run that ends during it asks for its sweep after its
	// own read. Deferred, so a read that panics does not lose the sweep.
	if s.c.observeSweepDue.Swap(false) {
		defer s.requestSweep(ctx)
	}
	if s.sendFacts(ctx) {
		s.limit.history.record(time.Now(), true)
	}
	// The read above starts a background read that became due just now.
	if ended, running, _ := s.backgroundRuns(); running || ended != s.covered {
		s.readGivenUp = true
	}
}

func (s *factSender) requestSweep(ctx context.Context) {
	if !s.c.dnaPublishEnded(ctx) {
		s.c.triggerObserveSweep(ctx)
	}
}

// afterModuleChange sends the module state when it differs from the last send. It
// reads nothing else and starts no process.
func (s *factSender) afterModuleChange(ctx context.Context) {
	s.moduleDue = time.Time{}
	sent, err := s.c.publishModuleChange(ctx)
	if sent {
		s.limit.history.record(time.Now(), false)
	}
	s.logFailure(err)
}

// compare is sendFacts outside the send limit.
func (s *factSender) compare(ctx context.Context) { s.sendFacts(ctx) }

// sendFacts reads all facts and sends them when a fragment differs from the last
// send. It reports whether there was something to send. A module change signalled
// before the read is covered by it.
func (s *factSender) sendFacts(ctx context.Context) (sent bool) {
	s.c.mu.RLock()
	collector := s.c.dnaCollector
	s.c.mu.RUnlock()
	if collector == nil {
		return false
	}
	sent, err := s.c.collectAndPublishDNA(ctx, collector)
	if err == nil {
		s.moduleDue = time.Time{}
	}
	s.logFailure(err)
	return sent
}

func (s *factSender) logFailure(err error) {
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
