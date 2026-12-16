// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Mutual exclusion between steward-binary upgrades and launcher placements
// (ADR-013 Amendment 1). Both end in a service restart, so neither starts while
// the other is in progress in this process.
package client

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/logging"
)

var (
	// errLauncherChangeInProgress refuses a steward-binary upgrade step while
	// a launcher placement runs or a launcher change is pending.
	errLauncherChangeInProgress = errors.New("a launcher change is in progress; retried later")
	// errStewardBinaryUpgradeInProgress refuses a launcher placement while a
	// steward-binary upgrade step runs or its restart is pending.
	errStewardBinaryUpgradeInProgress = errors.New("launcher placement: a steward binary upgrade is in progress; retried later")
)

// upgradeExclusionState is the in-process state both sides check. Each side
// sets its own flag before it checks the other's, so with these sequentially
// consistent atomics the two can never both proceed. The zero value is ready.
type upgradeExclusionState struct {
	// binaryInFlight counts steward-binary upgrade steps in progress (a push
	// or self-fetch run, a launcher swap); steps nest.
	binaryInFlight atomic.Int32
	// binaryRestartPending is set once a swapped binary waits for the restart
	// that starts it; the process ends at that restart.
	binaryRestartPending atomic.Bool
	// launcherPlacing is set while PlaceLauncher runs (it holds launcherPlaceMu).
	launcherPlacing atomic.Bool
}

// stewardBinaryUpgradeStarted marks one steward-binary upgrade step as in
// progress without checking the launcher side; the caller defers the returned
// func. beginStewardBinaryUpgrade is the checked form.
func (c *TransportClient) stewardBinaryUpgradeStarted() (done func()) {
	c.upgradeExclusion.binaryInFlight.Add(1)
	return func() { c.upgradeExclusion.binaryInFlight.Add(-1) }
}

// beginStewardBinaryUpgrade marks a steward-binary upgrade step in progress,
// or refuses with errLauncherChangeInProgress while a launcher placement runs
// or a readable pending.json records a launcher change.
func (c *TransportClient) beginStewardBinaryUpgrade() (done func(), err error) {
	done = c.stewardBinaryUpgradeStarted()
	if err := c.launcherChangeInProgress(); err != nil {
		done()
		return nil, err
	}
	return done, nil
}

// launcherChangeInProgress reports, as an errLauncherChangeInProgress error,
// a launcher placement running in this process or a pending launcher change.
// An unreadable pending.json counts as no change pending (warned once).
func (c *TransportClient) launcherChangeInProgress() error {
	if c.upgradeExclusion.launcherPlacing.Load() {
		return fmt.Errorf("%w: a launcher placement is running", errLauncherChangeInProgress)
	}
	if !c.isLauncherManaged() {
		return nil
	}
	paths, _ := c.launcherUpdateMechanism()
	pending, err := launcherupdate.ReadPending(paths)
	if err != nil {
		// A steward binary upgrade is the recovery path, and no guard can act
		// on an unreadable pending.json either: treat it as no change pending.
		// Launcher convergence stays fail-closed on it.
		c.warnLauncherKeyed(launcherWarnBinaryPendingUnreadable, err.Error(),
			"The pending launcher change cannot be read; steward binary upgrades proceed as if none were pending",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	if pending != nil {
		return fmt.Errorf("%w: the change to launcher %s is pending", errLauncherChangeInProgress, pending.Version)
	}
	return nil
}

// stewardBinaryUpgradeBusy reports whether a steward-binary upgrade step is in
// progress or a swapped binary waits for its restart. A desired_version that
// differs from the running version is not by itself an upgrade in progress.
func (c *TransportClient) stewardBinaryUpgradeBusy() bool {
	return c.upgradeExclusion.binaryInFlight.Load() > 0 || c.upgradeExclusion.binaryRestartPending.Load()
}

// launcherPlacementStarted marks a launcher placement as running, or refuses
// with errStewardBinaryUpgradeInProgress. The caller holds launcherPlaceMu and
// defers the returned func.
func (c *TransportClient) launcherPlacementStarted() (done func(), err error) {
	c.upgradeExclusion.launcherPlacing.Store(true)
	done = func() { c.upgradeExclusion.launcherPlacing.Store(false) }
	if c.stewardBinaryUpgradeBusy() {
		done()
		return nil, errStewardBinaryUpgradeInProgress
	}
	return done, nil
}
