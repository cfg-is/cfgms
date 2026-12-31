// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

// GuardSubcommand is the fixed steward subcommand that runs the guard. The
// guard is always started as `<steward exe> launcher-guard` with no other
// argument.
const GuardSubcommand = "launcher-guard"

// ErrGuardRunning is returned by GuardSpawner.Spawn when the OS already holds
// an active guard registration.
var ErrGuardRunning = errors.New("launcherupdate: a launcher guard is already running")

// guardRestartThrottle is the macOS guard job's ThrottleInterval, in seconds
// (detachedjob.Job.Plist): launchd starts a guard that exited unsuccessfully again no
// sooner than this. While it waits, the job is not "not running", so Spawn
// reports ErrGuardRunning although no guard holds guard.lock; Place's wait for
// a running guard covers it on macOS (runningGuardWaitFor). It is defined for
// every OS so that wait can be computed and tested everywhere.
const guardRestartThrottle = detachedjob.LaunchdThrottleSeconds

// ErrFixedPathMayBeEmpty is returned when moving a launcher into the fixed
// path failed and putting the launcher that was there back failed too. The
// fixed path may then be empty; the caller keeps pending.json and restores
// launchers/previous/.
var ErrFixedPathMayBeEmpty = errors.New("launcherupdate: the launcher fixed path may be empty")

// ErrUnsupported is returned by a mechanism that is not built for this OS yet,
// and by Preflight when the OS facility the guard runs through (GuardFacility)
// is missing on this host.
var ErrUnsupported = errors.New("launcherupdate: launcher replacement is not supported on this OS")

// ErrNoGuardCanRun wraps a GuardSpawner.Preflight error returned by Place and
// EnsureGuard: no launcher guard can run on this host, and nothing was
// written.
var ErrNoGuardCanRun = errors.New("launcherupdate: no launcher guard can run")

// ErrGuardStartFailed wraps the GuardSpawner.Spawn error of a placement or an
// EnsureGuard whose guard could not be started.
var ErrGuardStartFailed = errors.New("launcherupdate: start launcher guard")

// ServiceController restarts the steward's OS service (its name is fixed per
// OS). Restart returns once the service manager has started the service
// again; it does not wait for the steward to connect.
type ServiceController interface {
	Restart(ctx context.Context) error
}

// GuardSpawner starts `<stewardExe> launcher-guard` outside the steward
// service, through a declared OS facility with fixed arguments (ADR-013
// Amendment 1, point 6), so that the guard lives through the service restart
// it performs. The registration (a systemd unit enabled for boot on Linux, a
// LaunchDaemon in /Library/LaunchDaemons on macOS, a scheduled task with a
// boot trigger on Windows) also starts the guard at boot while the change is
// pending, and the guard removes it once no change is pending
// (GuardRegistration).
//
// Preflight reports, without starting or changing anything, whether Spawn can
// start a guard from stewardExe on this host: ErrUnsupported when the OS
// mechanism is not built or its facility is missing, another error when
// stewardExe is not a valid guard executable (also one another account could
// replace, ErrUntrustedDir, on every OS: checkGuardExeTrusted). Place and
// EnsureGuard call it before they write anything.
type GuardSpawner interface {
	Preflight(stewardExe string) error
	Spawn(ctx context.Context, stewardExe string) error
}

// NewServiceController and NewGuardSpawner return the real mechanism for the
// running OS; installAtFixedPath moves an already-verified file that sits next
// to the fixed path into it. All three are defined per OS in mechanism_<os>.go.
