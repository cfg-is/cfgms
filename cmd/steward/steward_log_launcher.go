// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"errors"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/logging"
)

// memoryMarkDir is the directory in the launcher's log directory that holds the mark
// of a run whose log is in memory.
const memoryMarkDir = "steward-memory"

// openLauncher opens what lies in dir, the log directory of the launcher that
// supervises this process: the launcher's log, which is sent like the steward's own,
// and the mark. The directory lies in the launcher's install root and not in the
// steward's data directory, so a locked steward uses it too. dir is "" when there is
// no launcher, or one that keeps no log.
//
// It is called once, before the log is sent or bound.
func (s *stewardLog) openLauncher(dir string, logger logging.Logger) {
	if dir == "" {
		return
	}
	reader, err := logoutbox.OpenReader(dir, logoutbox.ReaderOptions{})
	if err != nil {
		logger.Warn("The launcher's log is not sent to the controller", "error", logging.SanitizeLogValue(err.Error()))
	} else {
		s.launcher = reader
	}
	if err := s.openMark(filepath.Join(dir, memoryMarkDir)); err != nil {
		logger.Warn("A restart may not show which log entries of this run were not sent",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// openMark makes this run leave a mark for as long as its log is in memory only, and
// takes over the loss of an earlier run that ended with one.
func (s *stewardLog) openMark(dir string) error {
	mark, err := logoutbox.OpenMark(dir)
	if err != nil {
		return err
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	loss, known := mark.Loss()
	lost := !loss.From.IsZero()
	switch {
	case lost:
		to := loss.Until
		if to.IsZero() {
			to = s.started
		}
		s.setGap(loss.From, to, true)
		s.gapOwner, s.markFrom = loss.Owner, loss.From
	case known:
		s.gap = nil // no earlier run lost anything
	}
	if !lost {
		s.markFrom = s.started
	}
	if err := mark.Set(logoutbox.Loss{From: s.markFrom, Owner: loss.Owner}); err != nil {
		if !lost {
			// It must not go on to say that nothing was lost.
			err = errors.Join(err, mark.Forget())
		}
		return err
	}
	s.mark = mark
	return nil
}

// moveMark says that what was logged until from has been sent. A mark that cannot be
// changed makes a later gap larger than it is, so an error is not reported here and
// in updateMark; the next call tries again.
func (s *stewardLog) moveMark(from time.Time) {
	s.markFrom = from
	_ = s.mark.Set(logoutbox.Loss{From: from, Owner: s.owner})
}

// updateMark is called with reading held after something was sent or when the
// disk may have taken what was in memory.
func (s *stewardLog) updateMark() {
	q := s.diskQueue()
	switch {
	case s.mark == nil:
	case q != nil:
		if !q.Busy() {
			s.endMark()
		}
	case s.gap != nil: // covers this run too
	case s.lastMemory != nil && s.lastMemory.Entry != nil:
		s.moveMark(s.lastMemory.Entry.Time)
	case s.gapReturned:
		s.moveMark(s.started)
	}
}

// endMark says that everything logged from now on is on disk. The loss of an earlier
// run stays in the mark until it was sent.
func (s *stewardLog) endMark() {
	if s.gap != nil && s.gapSure {
		_ = s.mark.Set(logoutbox.Loss{From: s.gap.Gap.From, Until: s.gap.Gap.To, Owner: s.gapOwner})
		return
	}
	if s.mark.Set(logoutbox.Loss{}) == nil {
		s.mark = nil
	}
}

// bindMark is called with reading held when the log has a new owner. A loss of another
// one is not his: he only learns that the log starts now.
func (s *stewardLog) bindMark() {
	if s.gap != nil && s.gapOwner != "" && s.gapOwner != s.owner {
		s.gapOwner, s.markFrom = "", s.started
		s.setGapNow()
	}
	switch {
	case s.mark == nil:
	case s.diskQueue() != nil:
		s.updateMark()
	default:
		s.moveMark(s.markFrom)
	}
}
