// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"errors"
)

// GuardSubcommand is the fixed steward subcommand that runs the guard. The
// guard is always started as `<steward exe> launcher-guard` with no other
// argument.
const GuardSubcommand = "launcher-guard"

// ErrGuardRunning is returned by GuardSpawner.Spawn when the OS already holds
// an active guard registration.
var ErrGuardRunning = errors.New("launcherupdate: a launcher guard is already running")

// ErrFixedPathMayBeEmpty is returned when moving a launcher into the fixed
// path failed and putting the launcher that was there back failed too. The
// fixed path may then be empty; the caller keeps pending.json and restores
// launchers/previous/.
var ErrFixedPathMayBeEmpty = errors.New("launcherupdate: the launcher fixed path may be empty")

// ErrUnsupported is returned by a mechanism that is not built for this OS yet.
var ErrUnsupported = errors.New("launcherupdate: launcher replacement is not supported on this OS")

// ServiceController restarts the steward's OS service (its name is fixed per
// OS). Restart returns once the service manager has started the service
// again; it does not wait for the steward to connect.
type ServiceController interface {
	Restart(ctx context.Context) error
}

// GuardSpawner starts `<stewardExe> launcher-guard` outside the steward
// service, through the OS's one-shot facility (ADR-013 Amendment 1, point 6),
// so that the guard lives through the service restart it performs.
//
// Preflight reports, without starting or changing anything, whether Spawn can
// start a guard from stewardExe on this host: ErrUnsupported when the OS
// mechanism is not built or its facility is missing, another error when
// stewardExe is not a valid guard executable. Place and EnsureGuard call it
// before they write anything.
type GuardSpawner interface {
	Preflight(stewardExe string) error
	Spawn(ctx context.Context, stewardExe string) error
}

// NewServiceController and NewGuardSpawner return the real mechanism for the
// running OS; installAtFixedPath moves an already-verified file that sits next
// to the fixed path into it. All three are defined per OS in mechanism_<os>.go.
