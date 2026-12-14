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
// path with a hash check (putAtFixedPath) and starts the guard through the
// OS's one-shot facility (GuardSpawner).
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
// This package imports only the standard library and small pkg/ helpers so
// that the launcher binary can write its commit marker through it.
package launcherupdate
