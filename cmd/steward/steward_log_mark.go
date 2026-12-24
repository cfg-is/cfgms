// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"path/filepath"

	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/logging"
)

// memoryMarkDir is the directory in the launcher's log directory that holds the mark
// of a run whose log is in memory. A locked steward may write there.
const memoryMarkDir = "steward-memory"

// markRun makes this run leave a mark in launcherLogDir for as long as its log is in
// memory only, and reports what an earlier run lost that ended with one. Without
// a launcher, dir is "" and such a loss is not known.
func (s *stewardLog) markRun(launcherLogDir string, logger logging.Logger) {
	if launcherLogDir == "" {
		return
	}
	if err := s.openMark(filepath.Join(launcherLogDir, memoryMarkDir)); err != nil {
		logger.Warn("A restart will not show which log entries of this run were not sent",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

func (s *stewardLog) openMark(dir string) error {
	mark, err := logoutbox.OpenMark(dir)
	if err != nil {
		return err
	}
	s.reading.Lock()
	defer s.reading.Unlock()
	if earlier := mark.Time(); !earlier.IsZero() {
		// The mark stays until this gap was sent: it then also covers this run.
		s.setGap(earlier, s.started, true)
	} else {
		if err := mark.Set(s.started); err != nil {
			return err
		}
		s.gap = nil // no earlier run lost anything
	}
	s.mark = mark
	return nil
}

// updateMark is called with reading held after something was sent or the log went to
// disk. A mark that cannot be changed makes a later gap larger than it is, so
// an error is not reported; the next call tries again.
func (s *stewardLog) updateMark() {
	switch {
	case s.mark == nil || s.gap != nil:
	case s.diskQueue() != nil:
		if s.mark.Clear() == nil {
			s.mark = nil
		}
	case s.lastMemory != nil && s.lastMemory.Entry != nil:
		_ = s.mark.Set(s.lastMemory.Entry.Time)
	case s.gapReturned:
		_ = s.mark.Set(s.started)
	}
}
