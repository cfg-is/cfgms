// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Package launcherupdate places a new launcher (cfgms-steward-launcher) at its
// fixed path on an installed steward and guards the change, as ADR-013
// Amendment 1 (points 5 and 6) describes.
//
// # Files under the launcher root
//
//	<Root>/launchers/<version>/<LauncherName>  a staged, verified launcher
//	<Root>/launchers/previous/<LauncherName>   copy of the launcher that ran before the change
//	<Root>/launchers/pending.json              the change in progress (Pending)
//	<Root>/launchers/commit.json               written by the NEW launcher once its steward stayed up (Commit)
//	<Root>/launchers/result.json               how the last change ended (Result)
//	<Root>/launchers/guard.lock                held by the one running guard
//
// The launcher is copied next to the fixed path through a temp file
// (Paths.IncomingTempPrefix) that is renamed to Paths.IncomingPath and then
// into the fixed path.
//
// # Flow
//
// The steward verifies a launcher, then Place stages it, keeps a copy of the
// running launcher as previous, writes pending.json (the intent, before
// anything at the fixed path changes), moves the new launcher to the fixed
// path with a hash check (putAtFixedPath) and registers and starts the guard
// through an OS facility (GuardSpawner): on Linux the systemd unit
// cfgms-launcher-guard.service (/etc/systemd/system, enabled for boot,
// Restart=on-failure), on macOS the LaunchDaemon com.cfgms.launcher-guard
// (/Library/LaunchDaemons, RunAtLoad, restarted on an unsuccessful exit), on
// Windows the scheduled task \CFGMS\LauncherGuard (SYSTEM, boot trigger,
// started at once with /Run).
//
// The registration is kept until the change commits or rolls back, so after a
// reboot during the change the OS starts the guard again, and it restores the
// previous launcher when the new one cannot start.
// A guard that starts with no pending.json removes its registration and exits;
// a guard that ends the change removes it as its last step (GuardRegistration).
// Only one guard acts on a change, however it was started: the one holding
// guard.lock.
//
// The guard (Guard, RunGuard) is the steward binary from its versioned path,
// run as `cfgms-steward launcher-guard`. It restarts the steward service
// (ServiceController) and waits for the new launcher's commit marker, which
// the launcher writes once its steward stayed up while pending.json exists.
// When the marker does not come in time, it puts previous back at the fixed
// path and restarts the service again. It acts only while pending.json still
// names the change it started with, so an install or uninstall can cancel a
// change by removing pending.json.
//
// The OS mechanics of the registration (unit file, plist, scheduled task, the
// trust checks on the directories and the executable) are in
// features/steward/detachedjob; this package decides what runs and when.
//
// The launcher binary writes its commit marker through this package, so it
// links everything the package imports: the standard library, golang.org/x/sys,
// features/steward/detachedjob and the pkg/ helpers atomicfile and version,
// and on Windows also github.com/go-ole/go-ole, through which detachedjob
// reads the guard task's state from Task Scheduler.
package launcherupdate
