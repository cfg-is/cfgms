// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/version"
)

// The launcher commit marker (ADR-013 Amendment 1, point 6). A steward places
// a new launcher at the fixed path, writes <Root>/launchers/pending.json and
// starts a guard that restarts the service. The new launcher proves it works
// by writing <Root>/launchers/commit.json with the SHA-256 of its own
// executable once the steward under it has stayed up past the startup window
// (a version commit). The guard compares that hash with the one it placed.

// cacheLauncherHash hashes the launcher's own executable once, when Supervise
// starts. Later a steward may rename a new launcher over the same path; the
// running process keeps the old file, so a hash taken then would name bytes
// that are not running.
func (s *Supervisor) cacheLauncherHash() {
	executable := s.executable
	if executable == nil {
		executable = os.Executable
	}
	path, err := executable()
	if err == nil {
		s.launcherHash, err = computeBinaryHash(path)
	}
	s.launcherHashErr = err
}

// writeLauncherCommit writes the launcher commit marker when a launcher change
// is pending, and nothing otherwise. Errors are logged and never stop
// supervision: without a marker the guard restores the previous launcher.
func (s *Supervisor) writeLauncherCommit() {
	p := launcherupdate.Paths{Root: s.Layout.Root}
	pending, err := launcherupdate.ReadPending(p)
	if err != nil {
		_, _ = fmt.Fprintf(s.Stderr, "launcher: read pending launcher change: %v\n", err)
		return
	}
	if pending == nil {
		return
	}
	if s.launcherHashErr != nil {
		_, _ = fmt.Fprintf(s.Stderr, "launcher: write launcher commit marker: hash own executable: %v\n", s.launcherHashErr)
		return
	}
	// Wall-clock time, not s.clock: the guard compares it with times it took
	// in another process.
	if err := launcherupdate.WriteCommit(p, launcherupdate.Commit{
		SHA256:      s.launcherHash,
		Version:     version.Short(),
		CommittedAt: time.Now(),
	}); err != nil {
		_, _ = fmt.Fprintf(s.Stderr, "launcher: write launcher commit marker: %v\n", err)
	}
}
