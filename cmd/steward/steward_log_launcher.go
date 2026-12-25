// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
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

// openMark takes over the loss of an earlier run, and makes this one leave a mark for as
// long as something is not sent that only this process knows.
func (s *stewardLog) openMark(dir string) error {
	mark, err := logoutbox.OpenMark(dir)
	if err != nil {
		return err
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	loss, known := mark.Loss()
	switch {
	case !known:
		// The first run under a launcher, or a run before could not leave its mark.
		s.setGap(s.started, s.started, true)
	case loss.From.IsZero():
		s.gap = nil
	default:
		to := loss.Until
		if to.IsZero() {
			to = s.started
		}
		s.setGap(loss.From, to, true)
		s.gapOwner = loss.Owner
	}
	s.mark, s.markFrom = mark, s.started
	return s.updateMark()
}

// wantedMark is what the next run has to know if this one ends now.
func (s *stewardLog) wantedMark() logoutbox.Loss {
	var loss logoutbox.Loss
	if s.gap != nil && s.gapSure {
		loss = logoutbox.Loss{From: s.gap.Gap.From, Until: s.gap.Gap.To, Owner: s.gapOwner}
	}
	if q := s.diskQueue(); q != nil && !q.Busy() {
		return loss // the disk has all the rest
	}
	if loss.From.IsZero() || s.markFrom.Before(loss.From) {
		loss.From = s.markFrom
	}
	loss.Until = time.Time{}
	if s.owner != "" {
		loss.Owner = s.owner
	}
	return loss
}

// updateMark is called with reading held whenever wantedMark may have changed. After an
// error, which openMark reports, the next call tries again.
func (s *stewardLog) updateMark() error {
	if s.mark == nil {
		return nil
	}
	want := s.wantedMark()
	if s.marked != nil && *s.marked == want {
		return nil
	}
	s.marked = nil
	if err := s.mark.Set(want); err != nil {
		return err
	}
	s.marked = &want
	return nil
}
