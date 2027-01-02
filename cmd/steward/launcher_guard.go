// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// buildLauncherGuardCommand returns the hidden `cfgms-steward launcher-guard`
// subcommand (ADR-013 Amendment 1, point 6). The steward registers and starts
// it outside the steward service through the OS facility (a systemd unit on
// Linux, a LaunchDaemon on macOS, a scheduled task on Windows) after it placed
// a new launcher; on Linux and macOS the OS also starts it at boot while the
// change is pending. It takes no flags and no arguments, and works only on the
// fixed launcher paths. It restarts the service, waits for the new launcher's
// commit marker and restores the previous launcher when the marker does not
// come. With no change pending it removes its Linux or macOS registration and
// exits.
func buildLauncherGuardCommand() *cobra.Command {
	return &cobra.Command{
		Use:    launcherupdate.GuardSubcommand,
		Short:  "Finish a pending launcher change (started by the steward)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			// RunGuard also appends to launchers/guard.log once it holds
			// guard.lock and the launcher directories passed the trust check.
			return launcherupdate.RunGuard(ctx, os.Stderr)
		},
	}
}

// commandExitStatus is the process exit status for a non-nil error returned by
// the root command: launcherupdate.GuardExitCannotRetry for a launcher guard
// error that carries launcherupdate.ErrGuardCannotRetry (the Linux guard unit
// does not restart on it; on macOS, where launchd has no such exception, 0 so
// that the guard job is not restarted), 1 for every other error.
func commandExitStatus(err error) int { return launcherupdate.GuardExitStatus(err) }
