// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
)

// Levels of the launcher's log entries.
const (
	levelInfo  = "INFO"
	levelWarn  = "WARN"
	levelError = "ERROR"
)

const (
	logComponent = "launcher"
	logPrefix    = "launcher: "
)

// launcherLogLimits bound the launcher's log. The launcher logs a few lines for each
// start of a steward.
var launcherLogLimits = logoutbox.Limits{MaxBytes: 2 << 20, SegmentBytes: 256 << 10}

// openLauncherLog opens the store in dir, which on Windows only SYSTEM and
// Administrators may read: it lies in the install root, which every user can.
// Behind the queue a disk that hangs holds up the launcher for a second at most.
func openLauncherLog(dir string) (logoutbox.Appender, error) {
	w, err := openLauncherStore(dir)
	if err != nil {
		return nil, err
	}
	return logoutbox.NewQueue(w, nil, 0), nil
}

func openLauncherStore(dir string) (*logoutbox.Writer, error) {
	if err := launcherupdate.EnsureLogDir(dir); err != nil {
		return nil, err
	}
	return logoutbox.OpenWriter(dir, launcherLogLimits)
}

// logf logs one line; see logLine.
func (s *Supervisor) logf(level, format string, args ...any) {
	s.logLine(level, fmt.Sprintf(format, args...))
}

// logLine keeps line for the controller and writes it to Stderr, with the prefix that
// tells it from the steward's output there. Normal operation (INFO) is only kept: the
// service manager records starts and stops itself. An entry that cannot be kept shows
// up as a gap.
func (s *Supervisor) logLine(level, line string) {
	line = strings.TrimPrefix(strings.TrimRight(line, "\n"), logPrefix)
	if s.Stderr != nil && level != levelInfo {
		_, _ = fmt.Fprintln(s.Stderr, logPrefix+line)
	}
	if s.Log != nil {
		_ = s.Log.Append(logoutbox.Entry{Time: time.Now().UTC(), Level: level, Component: logComponent, Message: line})
	}
}

// logExit logs how a run of the steward ended.
func (s *Supervisor) logExit(version string, ranFor time.Duration, err error) {
	if err != nil {
		s.logf(levelInfo, "steward version %q ended after %s: %v", version, ranFor, err)
		return
	}
	s.logf(levelInfo, "steward version %q ended after %s", version, ranFor)
}

// warnWriter logs each Write as one line at WARN.
type warnWriter struct{ s *Supervisor }

func (w warnWriter) Write(p []byte) (int, error) {
	w.s.logLine(levelWarn, string(p))
	return len(p), nil
}
