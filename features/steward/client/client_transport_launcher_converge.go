// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Steward-side launcher convergence on a declared version (ADR-013 Amendment 1,
// points 3 to 5).
package client

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/version"
)

// Kinds of launcher-convergence warning that are logged once per value.
const (
	launcherWarnInvalid    = "invalid_version"
	launcherWarnDowngrade  = "downgrade_refused"
	launcherWarnRolledBack = "rolled_back"
	// launcherWarnReportedVersion: the committed launcher reports a version
	// other than the declared one.
	launcherWarnReportedVersion = "reported_version"
	// launcherWarnPendingUnreadable / launcherWarnResultUnreadable: a marker
	// cannot be read (keyed by the error text).
	launcherWarnPendingUnreadable = "pending_unreadable"
	launcherWarnResultUnreadable  = "result_unreadable"
	// launcherWarnBinaryPendingUnreadable: a steward binary upgrade proceeds
	// past an unreadable pending.json (keyed by the error text).
	launcherWarnBinaryPendingUnreadable = "binary_pending_unreadable"
)

// stewardProcessStart is when this steward process started, read once at
// package initialization. It carries a monotonic clock reading, so time.Since
// on it is not moved by changes to the wall clock.
var stewardProcessStart = time.Now()

// launcherPlacementSettleMargin is how far past the launcher's startup window
// a steward process must have run before it places a declared launcher. The
// launcher starts measuring its child before the steward's runtime records
// stewardProcessStart, so the window alone would already be enough; the
// margin keeps the guard's restart clear of the boundary instead of on it,
// whatever the timer slack and scheduling delay on a loaded host.
const launcherPlacementSettleMargin = 15 * time.Second

// LauncherPlacementSettle is how long a steward process must have run before
// it places a declared launcher (ADR-013 Amendment 1). Placing starts the
// guard, which restarts the service at once. The launcher takes a service stop
// that ends a steward run shorter than its startup window for a failed startup
// and rolls the steward back unless that version is already known-good, so a
// placement right after a steward binary upgrade would roll the upgrade back.
// A run longer than the window ends as a clean shutdown whatever the
// known-good state.
const LauncherPlacementSettle = launcherupdate.DefaultStartupWindow + launcherPlacementSettleMargin

// launcherConvergeState is the per-process launcher-convergence state. The
// zero value is ready to use.
type launcherConvergeState struct {
	// running is set while one convergence call runs, so the convergence tick
	// and the config-apply path never download or place a launcher at once.
	running atomic.Bool

	// async tracks the convergence runs the config-apply path started.
	async sync.WaitGroup

	// applySeq numbers the declarations the config-apply path observed. A
	// convergence run that waited for the steward to settle acts only if its
	// declaration is still the latest one; a later apply runs its own.
	applySeq atomic.Uint64

	mu sync.Mutex
	// warned holds, per warning kind, the value last warned about, so a
	// condition that holds on every tick is logged at warn level once.
	warned map[string]string
	// firstDeclaration is the first launcher declaration (possibly empty) this
	// process observed since it started or last placed a launcher;
	// declarationChanged is set once another declaration was observed. A
	// rolled-back version may be retried only after the declaration changed.
	declarationSeen    bool
	firstDeclaration   string
	declarationChanged bool

	// processStart, when set, replaces stewardProcessStart, and settleAfter,
	// when set, replaces time.After in the settle wait. Injectable for
	// testing. Protected by mu.
	processStart time.Time
	settleAfter  func(time.Duration) <-chan time.Time
}

// untilSettled is how much longer this steward process must run before it may
// place a launcher (LauncherPlacementSettle), or 0 once it has run that long.
func (s *launcherConvergeState) untilSettled() time.Duration {
	s.mu.Lock()
	start := s.processStart
	s.mu.Unlock()
	if start.IsZero() {
		start = stewardProcessStart
	}
	return max(LauncherPlacementSettle-time.Since(start), 0)
}

// waitSettled blocks until this steward process has run LauncherPlacementSettle
// and reports true, or reports false once ctx ends first.
func (s *launcherConvergeState) waitSettled(ctx context.Context) bool {
	for {
		d := s.untilSettled()
		if d == 0 {
			return true
		}
		s.mu.Lock()
		after := s.settleAfter
		s.mu.Unlock()
		if after == nil {
			after = time.After
		}
		select {
		case <-ctx.Done():
			return false
		case <-after(d):
		}
	}
}

// observeDeclaration records a launcher declaration seen on a convergence call.
func (s *launcherConvergeState) observeDeclaration(desired string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.declarationSeen {
		s.declarationSeen, s.firstDeclaration = true, desired
		return
	}
	if desired != s.firstDeclaration {
		s.declarationChanged = true
	}
}

// rollbackRetryReleased reports whether a rolled-back version may be placed
// again: this process has seen a declaration other than it (another version,
// or none during a halt) before it is declared again.
func (s *launcherConvergeState) rollbackRetryReleased(rolledBack string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.declarationChanged || (s.declarationSeen && s.firstDeclaration != rolledBack)
}

// placedDeclaration starts the observation again after a placement, so a
// version placed again that rolls back is blocked until the next change.
func (s *launcherConvergeState) placedDeclaration(desired string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.declarationSeen, s.firstDeclaration, s.declarationChanged = true, desired, false
}

// warnOnce reports whether kind has not yet been warned about for value, and
// records value as warned.
func (s *launcherConvergeState) warnOnce(kind, value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.warned == nil {
		s.warned = make(map[string]string)
	}
	if s.warned[kind] == value {
		return false
	}
	s.warned[kind] = value
	return true
}

// triggerLauncherConvergence brings the launcher that supervises this steward
// to the declared steward.upgrade.desired_launcher_version. Each convergence
// tick calls it, so a steward that was offline converges when it comes back;
// the config-apply path uses startLauncherConvergence. allowLauncherDowngrade comes from the delivered config
// only; it authorizes a declared version older than the running launcher.
//
// It never fails the caller: every refusal or error is logged and the next
// tick tries again, except a version whose change rolled back, which is not
// retried until this process has seen the declaration change (another version
// or a halt) and name it again. Until this steward process has run
// LauncherPlacementSettle a tick does nothing and does not wait.
func (c *TransportClient) triggerLauncherConvergence(ctx context.Context, desiredLauncherVersion string, allowLauncherDowngrade bool) {
	c.launcherConverge.observeDeclaration(desiredLauncherVersion)
	c.convergeLauncher(ctx, desiredLauncherVersion, allowLauncherDowngrade)
}

// startLauncherConvergence is triggerLauncherConvergence for the config-apply
// path: the declaration is observed now and the convergence runs in a
// goroutine, so a sync_config does not wait for a launcher download. The
// goroutine's context is the steward's run context when wired and is
// cancelled when the client disconnects. The running flag keeps it from
// overlapping a tick.
//
// On a steward that has not yet run LauncherPlacementSettle, the goroutine
// first waits until it has, so a steward that has just started places the
// launcher soon after the startup window instead of on a later tick. After the
// wait it acts only if no later config apply observed another declaration.
func (c *TransportClient) startLauncherConvergence(desiredLauncherVersion string, allowLauncherDowngrade bool) {
	seq := c.launcherConverge.applySeq.Add(1)
	c.launcherConverge.observeDeclaration(desiredLauncherVersion)
	if desiredLauncherVersion == "" {
		return
	}
	ctx, cancel := c.launcherConvergenceContext()
	c.launcherConverge.async.Add(1)
	go func() {
		defer c.launcherConverge.async.Done()
		defer cancel()
		if !c.launcherConverge.waitSettled(ctx) || c.launcherConverge.applySeq.Load() != seq {
			c.logger.Debug("Launcher convergence from the config apply ended before placement (client stopped or a later config arrived)",
				"desired_launcher_version", logging.SanitizeLogValue(desiredLauncherVersion))
			return
		}
		c.convergeLauncher(ctx, desiredLauncherVersion, allowLauncherDowngrade)
	}()
}

// launcherConvergenceContext derives the context of an asynchronous launcher
// convergence from the steward's run context (a background root while that is
// not wired yet) and cancels it when the client disconnects.
func (c *TransportClient) launcherConvergenceContext() (context.Context, context.CancelFunc) {
	c.mu.RLock()
	base := c.shutdownCtx
	c.mu.RUnlock()
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	if stop := c.convergenceStop; stop != nil {
		go func() {
			select {
			case <-stop:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, cancel
}

// convergeLauncher is one launcher convergence run for an observed declaration.
func (c *TransportClient) convergeLauncher(ctx context.Context, desiredLauncherVersion string, allowLauncherDowngrade bool) {
	if desiredLauncherVersion == "" {
		return
	}
	if wait := c.launcherConverge.untilSettled(); wait > 0 {
		// The guard's restart would end this run inside the launcher's
		// startup window; the next tick (or a waiting config apply) retries.
		c.logger.Debug("Steward has not run past the launcher's startup window; launcher convergence waits",
			"desired_launcher_version", logging.SanitizeLogValue(desiredLauncherVersion),
			"wait", wait.Round(time.Second).String())
		return
	}
	if !c.launcherConverge.running.CompareAndSwap(false, true) {
		c.logger.Debug("Launcher convergence already running; skipped",
			"desired_launcher_version", logging.SanitizeLogValue(desiredLauncherVersion))
		return
	}
	defer c.launcherConverge.running.Store(false)

	if c.stewardBinaryUpgradeBusy() {
		c.logger.Debug("Steward binary upgrade in progress; launcher convergence retries on the next tick",
			"desired_launcher_version", logging.SanitizeLogValue(desiredLauncherVersion))
		return
	}
	if !c.launcherPlacementWanted(desiredLauncherVersion, allowLauncherDowngrade) {
		return
	}
	if err := c.PlaceLauncher(ctx, desiredLauncherVersion, allowLauncherDowngrade); err != nil {
		c.logger.Warn("Launcher convergence: placement failed; retrying on the next convergence tick",
			"desired_launcher_version", logging.SanitizeLogValue(desiredLauncherVersion),
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	c.launcherConverge.placedDeclaration(desiredLauncherVersion)
}

// launcherPlacementWanted reports whether the declared launcher version should
// be fetched and placed now. Every check here runs before any download.
func (c *TransportClient) launcherPlacementWanted(desired string, allowDowngrade bool) bool {
	if !stewardBinaryVersionRe.MatchString(desired) || !version.IsSemantic(desired) {
		c.warnLauncher(launcherWarnInvalid, desired,
			"desired_launcher_version has an invalid format; launcher convergence skipped")
		return false
	}
	if !c.isLauncherManaged() {
		c.logger.Debug("Steward is not launcher-managed; launcher convergence skipped",
			"desired_launcher_version", logging.SanitizeLogValue(desired))
		return false
	}
	running := launcherVersionFromEnv()
	if running == desired {
		return false
	}
	return c.launcherChangeAllowed(desired, running, allowDowngrade)
}

// launcherChangeAllowed reports whether a new change from the running launcher
// to desired is admitted: none is pending (its guard owns it), the last change
// to desired neither committed with the bytes still at the fixed path nor
// rolled back, and an older desired is authorized.
func (c *TransportClient) launcherChangeAllowed(desired, running string, allowDowngrade bool) bool {
	paths, _ := c.launcherUpdateMechanism()
	pending, err := launcherupdate.ReadPending(paths)
	if err != nil {
		c.warnLauncherKeyed(launcherWarnPendingUnreadable, err.Error(),
			"Launcher convergence: cannot read the pending launcher change; retrying on the next convergence tick",
			"desired_launcher_version", logging.SanitizeLogValue(desired),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	if pending != nil {
		c.logger.Debug("Launcher change pending; launcher convergence waits for its guard",
			"pending_version", logging.SanitizeLogValue(pending.Version),
			"desired_launcher_version", logging.SanitizeLogValue(desired))
		return false
	}
	result, err := launcherupdate.ReadResult(paths)
	if err != nil {
		c.warnLauncherKeyed(launcherWarnResultUnreadable, err.Error(),
			"Launcher convergence: cannot read the last launcher change result; retrying on the next convergence tick",
			"desired_launcher_version", logging.SanitizeLogValue(desired),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	if launcherAlreadyCommitted(paths, result, desired) {
		// The launcher reports another version (or none) than the one its
		// committed change placed. Placing it again would restart the service
		// on every tick and change nothing.
		c.warnLauncher(launcherWarnReportedVersion, desired,
			"The committed desired_launcher_version is at the fixed path but the running launcher reports another version or none; not placed again",
			"running_launcher_version", logging.SanitizeLogValue(running))
		return false
	}
	if launcherRolledBack(result, desired) && !c.launcherConverge.rollbackRetryReleased(desired) {
		c.warnLauncher(launcherWarnRolledBack, desired,
			"The last change to desired_launcher_version rolled back; not retried until the declaration changes (another version or a halt) and names it again",
			"reason", logging.SanitizeLogValue(result.Reason))
		return false
	}
	if err := launcherupdate.CheckDowngrade(desired, running, allowDowngrade); err != nil {
		c.warnLauncher(launcherWarnDowngrade, desired,
			"desired_launcher_version is older than the running launcher and allow_launcher_downgrade is not set; launcher convergence skipped",
			"running_launcher_version", logging.SanitizeLogValue(running))
		return false
	}
	return true
}

// launcherAlreadyCommitted reports whether the last launcher change committed
// desired and the fixed path still holds the bytes it committed.
func launcherAlreadyCommitted(p launcherupdate.Paths, last *launcherupdate.Result, desired string) bool {
	if last == nil || last.State != launcherupdate.StateCommitted || last.Version != desired {
		return false
	}
	sha, err := launcherupdate.FileSHA256(p.LauncherPath)
	return err == nil && sha == last.SHA256
}

// launcherRolledBack reports whether the last launcher change ended in a
// rollback of exactly the desired version. Such a version is not placed again
// automatically: every tick would otherwise restart the service into a
// launcher that cannot start.
func launcherRolledBack(last *launcherupdate.Result, desired string) bool {
	return last != nil && last.State == launcherupdate.StateRolledBack && last.Version == desired
}

// warnLauncher logs msg at warn level the first time kind holds for value and
// at debug level after that.
func (c *TransportClient) warnLauncher(kind, value, msg string, kv ...interface{}) {
	kv = append([]interface{}{"desired_launcher_version", logging.SanitizeLogValue(value)}, kv...)
	c.warnLauncherKeyed(kind, value, msg, kv...)
}

// warnLauncherKeyed logs msg at warn level the first time kind holds for key
// and at debug level after that.
func (c *TransportClient) warnLauncherKeyed(kind, key, msg string, kv ...interface{}) {
	if c.launcherConverge.warnOnce(kind, key) {
		c.logger.Warn(msg, kv...)
		return
	}
	c.logger.Debug(msg, kv...)
}
