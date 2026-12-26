// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Steward-side launcher convergence on a declared version (ADR-013 Amendment 1,
// points 3 to 5).
package client

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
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

	// runSeq numbers the convergence runs the config-apply path started. A
	// run that waited for the steward to settle acts only if no later one was
	// started meanwhile, so the runs of repeated fetches of one declaration
	// do not all act when the steward settles.
	runSeq atomic.Uint64

	// gateWaitHook, when set, is called when observeFetched waits for a
	// placement in progress (placeGate). Test seam.
	gateWaitHook func()

	// placeGate orders the acceptance of a config fetch against a launcher
	// placement: placeIfDeclared holds it across its declaration check and
	// the placement, and observeFetched takes it to record an accepted
	// fetch. A fetch accepted while a placement runs is therefore recorded
	// after that placement ended (the change was placed before the fetch was
	// accepted), and a placement that starts after the acceptance sees it.
	placeGate sync.Mutex

	mu sync.Mutex
	// observedSeq is the config fetch sequence number of the newest
	// declaration observed through observeFetched; an observation of an
	// older fetch is ignored.
	observedSeq uint64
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

	// declared is the latest launcher declaration (possibly empty) this
	// process observed and declaredAllow its allow_launcher_downgrade;
	// declaredSeen is set once it observed one. failure is
	// the placement failure recorded for a declared version, nil when none.
	// verdict is set once a convergence run in this process judged the
	// current declaration: it recorded a failure for it, or cleared it
	// because the declared launcher runs, a change is pending or the
	// placement succeeded. A change of declaration resets it. Together they
	// are the placement report the heartbeat carries.
	declared      string
	declaredAllow bool
	declaredSeen  bool
	failure       *launcherPlacementFailure
	verdict       bool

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

// launcherPlacementFailure is why placing a declared launcher version failed
// or cannot run on this host.
type launcherPlacementFailure struct {
	version string
	reason  string
}

// observeFetched records the launcher declaration (empty for a removal) of
// config fetch fetchSeq and its allow_launcher_downgrade, ordered by fetch: an observation of a fetch older
// than the newest one observed is ignored. The config-apply path observes a
// fetch as soon as it accepts it (a verified config, or the controller's "no
// configuration"), before its apply and before it waits for the config-apply
// lock, so a placement re-checking its declaration sees it at once. It reports
// whether this is the first observation of a newer fetch, which starts the
// config-apply convergence run for that declaration; an ignored observation,
// or a repeated one of the newest fetch (a convergence tick of its stored
// config), reports false.
func (s *launcherConvergeState) observeFetched(fetchSeq uint64, desired string, allowDowngrade bool) (newer bool) {
	if newer, done := s.observeUnchanged(fetchSeq, desired, allowDowngrade); done {
		return newer
	}
	if !s.placeGate.TryLock() {
		if hook := s.gateWaitHook; hook != nil {
			hook()
		}
		s.placeGate.Lock()
	}
	defer s.placeGate.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if fetchSeq < s.observedSeq {
		return false
	}
	newer = fetchSeq > s.observedSeq
	s.observedSeq = fetchSeq
	s.observeLocked(desired, allowDowngrade)
	return newer
}

// observeUnchanged is observeFetched for an observation that changes no
// placement's check: one of an older fetch (ignored), or one that declares
// what is already declared. It does not wait for a placement in progress and
// reports done; for any other observation it changes nothing and reports
// done false.
func (s *launcherConvergeState) observeUnchanged(fetchSeq uint64, desired string, allowDowngrade bool) (newer, done bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fetchSeq < s.observedSeq {
		return false, true
	}
	if !s.declaredSeen || s.declared != desired || s.declaredAllow != allowDowngrade {
		return false, false
	}
	newer = fetchSeq > s.observedSeq
	s.observedSeq = fetchSeq
	s.observeLocked(desired, allowDowngrade)
	return newer, true
}

// observeLocked records desired as the latest launcher declaration, with s.mu
// held. A declaration other than the last one observed drops the recorded
// failure and the verdict: the next convergence run for it reaches its own.
func (s *launcherConvergeState) observeLocked(desired string, allowDowngrade bool) {
	if s.declaredSeen && desired != s.declared {
		s.failure, s.verdict = nil, false
	}
	s.declared, s.declaredAllow, s.declaredSeen = desired, allowDowngrade, true
	if !s.declarationSeen {
		s.declarationSeen, s.firstDeclaration = true, desired
		return
	}
	if desired != s.firstDeclaration {
		s.declarationChanged = true
	}
}

// stillDeclared reports whether desired is the latest launcher declaration
// this process observed, or no declaration was observed yet. A run that
// relies on a downgrade authorization (needsAuthorization: an older version
// than the running launcher, see downgradeReliedOn) needs it to be still
// declared too. A run for a declaration that was replaced or removed (a
// halt, a removed configuration) or whose needed downgrade authorization was
// withdrawn meanwhile places nothing.
func (s *launcherConvergeState) stillDeclared(desired string, needsAuthorization bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.declaredSeen || (s.declared == desired && (!needsAuthorization || s.declaredAllow))
}

// downgradeReliedOn reports whether placing desired over the running launcher
// relies on the declaration's allow_launcher_downgrade: it is set, and
// desired is not admitted without it (launcherupdate.CheckDowngrade).
func downgradeReliedOn(desired, running string, allowDowngrade bool) bool {
	return allowDowngrade && launcherupdate.CheckDowngrade(desired, running, false) != nil
}

// placeIfDeclared runs place only while desired, with the downgrade
// authorization when the placement needs it, is still the latest launcher
// declaration (stillDeclared), holding placeGate across the check and place,
// and reports errLauncherDeclarationChanged otherwise. No config fetch that
// changes the declaration is accepted between the check and the end of place.
func (s *launcherConvergeState) placeIfDeclared(desired string, needsAuthorization bool, place func() error) error {
	s.placeGate.Lock()
	defer s.placeGate.Unlock()
	if !s.stillDeclared(desired, needsAuthorization) {
		return errLauncherDeclarationChanged
	}
	return place()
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

// recordFailure records that placing version failed for reason, the verdict
// on the current declaration. A run for an older declaration that ends after
// a newer one was observed records nothing: the newer one's run reaches its
// own verdict.
func (s *launcherConvergeState) recordFailure(version, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.declaredSeen && version != s.declared {
		return
	}
	s.failure = &launcherPlacementFailure{version: version, reason: reason}
	s.verdict = s.declaredSeen
}

// clearFailure records that a run found nothing to report for version: the
// declared launcher runs, a change is pending (its guard owns it) or the
// placement succeeded. It drops a failure recorded for version and is the
// verdict on the current declaration when version is that declaration. A run
// for an older declaration that ends after a newer one was observed changes
// nothing for the newer one.
func (s *launcherConvergeState) clearFailure(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil && s.failure.version == version {
		s.failure = nil
	}
	if s.declaredSeen && version == s.declared {
		s.verdict = true
	}
}

// placementReport returns the declared launcher version and the placement
// state and error the heartbeat reports:
//
//   - all empty (not reported) before this process observed any
//     declaration, and for a declared version no convergence run in this
//     process has judged yet (after a restart, a change of declaration, or
//     while runs are skipped for a transient reason), so the controller keeps
//     the status it stored instead of hearing "ok" before any check;
//   - "none" as soon as the declaration is empty;
//   - "failed" with the reason (valid UTF-8, cut to
//     cpTypes.MaxLauncherPlacementErrorLen bytes) when the verdict recorded a
//     failure for exactly the declared version;
//   - otherwise "ok".
func (s *launcherConvergeState) placementReport() (declared, state, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.declaredSeen:
		return "", "", ""
	case s.declared == "":
		return "", cpTypes.LauncherPlacementNone, ""
	case !s.verdict:
		return "", "", ""
	case s.failure != nil && s.failure.version == s.declared:
		return validUTF8(s.declared), cpTypes.LauncherPlacementFailed, cpTypes.TruncateLauncherPlacementError(s.failure.reason)
	default:
		return validUTF8(s.declared), cpTypes.LauncherPlacementOK, ""
	}
}

// validUTF8 drops the bytes of s that are not valid UTF-8: a heartbeat string
// field must be valid UTF-8 or the whole heartbeat fails to marshal.
func validUTF8(s string) string { return strings.ToValidUTF8(s, "") }

// launcherPlacement returns the placement report for the heartbeat (see
// launcherConvergeState.placementReport). It is reported whether or not the
// steward is launcher-managed.
func (c *TransportClient) launcherPlacement() (declared, state, reason string) {
	return c.launcherConverge.placementReport()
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

// startLauncherConvergence starts the convergence run of the config-apply
// path for a declaration observeFetched observed when the fetch was accepted
// (newer is what it returned; false starts nothing). The convergence runs in a
// goroutine, so a sync_config does not wait for a launcher download. The
// goroutine's context is the steward's run context when wired and is
// cancelled when the client disconnects. The running flag keeps it from
// overlapping a tick.
//
// On a steward that has not yet run LauncherPlacementSettle, the goroutine
// first waits until it has, so a steward that has just started places the
// launcher soon after the startup window instead of on a later tick. After the
// wait it acts only if no later run was started and its declaration (with the
// downgrade authorization when it needs it) is still the latest one accepted:
// a halt or another version accepted meanwhile ends it, a later fetch of the
// same declaration whose apply did not start a run does not.
func (c *TransportClient) startLauncherConvergence(newer bool, desiredLauncherVersion string, allowLauncherDowngrade bool) {
	if desiredLauncherVersion == "" || !newer || c.reportOnly.Load() {
		return
	}
	run := c.launcherConverge.runSeq.Add(1)
	ctx, cancel := c.launcherConvergenceContext()
	c.launcherConverge.async.Add(1)
	go func() {
		defer c.launcherConverge.async.Done()
		defer cancel()
		if !c.launcherConverge.waitSettled(ctx) || c.launcherConverge.runSeq.Load() != run ||
			!c.launcherConverge.stillDeclared(desiredLauncherVersion, downgradeReliedOn(desiredLauncherVersion, launcherVersionFromEnv(), allowLauncherDowngrade)) {
			c.logger.Debug("Launcher convergence from the config apply ended before placement (client stopped, a later run started, or the declaration changed)",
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
	return c.untilDisconnect(base)
}

// untilDisconnect derives a context from base that also ends when the client disconnects.
func (c *TransportClient) untilDisconnect(base context.Context) (context.Context, context.CancelFunc) {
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
	c.recordPlacementOutcome(ctx, desiredLauncherVersion, c.PlaceLauncher(ctx, desiredLauncherVersion, allowLauncherDowngrade))
}

// recordPlacementOutcome logs and records the result err of placing desired.
// A placement that ends with ctx done was interrupted because the client
// stops (the guard restarting the service stops the steward): it is logged at
// info level and records nothing; a change it placed is left to its guard,
// which commits or rolls it back. A placement whose declaration changed
// during the download placed nothing for a declaration no longer in force: it
// is logged at debug level and records nothing.
func (c *TransportClient) recordPlacementOutcome(ctx context.Context, desired string, err error) {
	if err == nil {
		c.launcherConverge.clearFailure(desired)
		c.launcherConverge.placedDeclaration(desired)
		return
	}
	if errors.Is(err, errLauncherDeclarationChanged) {
		c.logger.Debug("The launcher declaration changed during the download; launcher convergence left to the latest one",
			"desired_launcher_version", logging.SanitizeLogValue(desired))
		return
	}
	if ctx.Err() != nil {
		c.logger.Info("Launcher convergence: placement interrupted because the steward is stopping; a placed change is left to its launcher guard",
			"desired_launcher_version", logging.SanitizeLogValue(desired),
			"reason", logging.SanitizeLogValue(err.Error()))
		return
	}
	c.logger.Warn("Launcher convergence: placement failed; retrying on the next convergence tick",
		"desired_launcher_version", logging.SanitizeLogValue(desired),
		"error", logging.SanitizeLogValue(err.Error()))
	switch {
	case errors.Is(err, errStewardBinaryUpgradeInProgress):
		// Transient: a steward binary upgrade started.
	case errors.Is(err, launcherupdate.ErrChangePending):
		// A change appeared meanwhile; its guard owns it.
		c.launcherConverge.clearFailure(desired)
	default:
		c.launcherConverge.recordFailure(desired, launcherPlacementReason(err))
	}
}

// launcherPlacementPrefix starts every PlaceLauncher error. The reported
// reason never carries the error text.
const launcherPlacementPrefix = "launcher placement: "

// Reported reasons for a placement that failed, by category. The reason the
// heartbeat carries is one of these fixed phrases, with at most one fixed
// detail our own code defines (launcherReasonDetail); the full error, which
// can carry command output (systemctl, launchctl, schtasks in a non-UTF-8 code
// page), a task account name or SID, or a local path, stays in the steward's
// own warn log.
const (
	// No guard can run on this host: GuardSpawner.Preflight refused, before
	// any download or write.
	launcherReasonNoGuard = "no launcher guard can run on this host"
	// The new launcher was at the fixed path but its guard could not be
	// started; Place put the previous launcher back or left the change to a
	// guard that may still act.
	launcherReasonGuardStart = "the launcher guard could not be started"
	// A step of placing the verified launcher (staging, keeping the previous
	// launcher, pending.json, the move into the fixed path) failed.
	launcherReasonPlace = "the launcher could not be placed at the fixed path"
	// Any other error.
	launcherReasonFailed = "the launcher placement failed"

	launcherReasonNotManaged     = "steward is not launcher-managed"
	launcherReasonInvalidVersion = "the declared launcher version is not a valid version"
	launcherReasonDowngrade      = "downgrade from the running launcher is not authorized (allow_launcher_downgrade is not set)"
	launcherReasonPendingRead    = "cannot read the pending launcher change"
	launcherReasonResultRead     = "cannot read the last launcher change result"
)

// Fixed details appended to a category reason, each for a sentinel error our
// own code defines (launcherReasonDetail).
const (
	launcherDetailUntrusted      = "a steward or launcher directory can be changed by another account"
	launcherDetailGuardRunning   = "another launcher guard is running and did not take the change"
	launcherDetailGuardNotUp     = "the guard did not report running in time"
	launcherDetailHashMismatch   = "the staged launcher does not match the verified SHA-256"
	launcherDetailFixedPathEmpty = "the launcher fixed path may be empty"
)

// launcherDetail maps a sentinel error to the fixed detail reported for it.
type launcherDetail struct {
	sentinel error
	detail   string
}

// launcherNoGuardDetails, launcherGuardStartDetails and launcherPlaceDetails
// are the details each category reports, first match wins.
var (
	launcherNoGuardDetails = []launcherDetail{
		{launcherupdate.ErrUnsupported, launcherupdate.GuardFacility + " is not available"},
		{launcherupdate.ErrUntrustedDir, launcherDetailUntrusted},
	}
	launcherGuardStartDetails = []launcherDetail{
		{launcherupdate.ErrGuardRunning, launcherDetailGuardRunning},
		{launcherupdate.ErrGuardNotStarted, launcherDetailGuardNotUp},
		{launcherupdate.ErrUntrustedDir, launcherDetailUntrusted},
	}
	launcherPlaceDetails = []launcherDetail{
		{launcherupdate.ErrFixedPathMayBeEmpty, launcherDetailFixedPathEmpty},
		{launcherupdate.ErrHashMismatch, launcherDetailHashMismatch},
		{launcherupdate.ErrUntrustedDir, launcherDetailUntrusted},
	}
)

// launcherReasonDetail is category, followed by ": " and the detail of the
// first entry of details whose sentinel err wraps, or category alone.
func launcherReasonDetail(category string, err error, details []launcherDetail) string {
	for _, d := range details {
		if errors.Is(err, d.sentinel) {
			return category + ": " + d.detail
		}
	}
	return category
}

// launcherPlacementReason is the reason the heartbeat reports for a
// PlaceLauncher error. It is always a fixed phrase, never the error text:
// the phrase of a launcherReportedError (a download, signature or setup
// failure), otherwise the category of the error with a fixed detail where our
// own code defines one. An admin can tell "this host cannot run a guard" (and
// why, when it is the missing OS facility) from a download or signature
// failure and from a guard that failed to start.
func launcherPlacementReason(err error) string {
	var reported *launcherReportedError
	var placeStep *launcherPlaceStepError
	switch {
	case errors.As(err, &reported):
		return reported.reason
	case errors.Is(err, launcherupdate.ErrNoGuardCanRun):
		return launcherReasonDetail(launcherReasonNoGuard, err, launcherNoGuardDetails)
	case errors.Is(err, launcherupdate.ErrGuardStartFailed):
		return launcherReasonDetail(launcherReasonGuardStart, err, launcherGuardStartDetails)
	case errors.Is(err, ErrNotLauncherManaged):
		return launcherReasonNotManaged
	case errors.Is(err, launcherupdate.ErrInvalidVersion):
		return launcherReasonInvalidVersion
	case errors.Is(err, launcherupdate.ErrDowngradeRefused):
		return launcherReasonDowngrade
	case errors.As(err, &placeStep):
		return launcherReasonDetail(launcherReasonPlace, err, launcherPlaceDetails)
	default:
		return launcherReasonFailed
	}
}

// launcherPlacementWanted reports whether the declared launcher version should
// be fetched and placed now. Every check here runs before any download.
func (c *TransportClient) launcherPlacementWanted(desired string, allowDowngrade bool) bool {
	if !c.launcherConverge.stillDeclared(desired, downgradeReliedOn(desired, launcherVersionFromEnv(), allowDowngrade)) {
		c.logger.Debug("The launcher declaration changed before placement; launcher convergence left to the latest one",
			"desired_launcher_version", logging.SanitizeLogValue(desired))
		return false
	}
	if !stewardBinaryVersionRe.MatchString(desired) || !version.IsSemantic(desired) {
		c.warnLauncher(launcherWarnInvalid, desired,
			"desired_launcher_version has an invalid format; launcher convergence skipped")
		c.launcherConverge.recordFailure(desired, launcherReasonInvalidVersion)
		return false
	}
	if !c.isLauncherManaged() {
		c.logger.Debug("Steward is not launcher-managed; launcher convergence skipped",
			"desired_launcher_version", logging.SanitizeLogValue(desired))
		c.launcherConverge.recordFailure(desired, launcherReasonNotManaged)
		return false
	}
	running := launcherVersionFromEnv()
	if running == desired {
		c.launcherConverge.clearFailure(desired)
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
		c.launcherConverge.recordFailure(desired, launcherReasonPendingRead)
		return false
	}
	if pending != nil {
		c.logger.Debug("Launcher change pending; launcher convergence waits for its guard",
			"pending_version", logging.SanitizeLogValue(pending.Version),
			"desired_launcher_version", logging.SanitizeLogValue(desired))
		c.launcherConverge.clearFailure(desired)
		return false
	}
	result, err := launcherupdate.ReadResult(paths)
	if err != nil {
		c.warnLauncherKeyed(launcherWarnResultUnreadable, err.Error(),
			"Launcher convergence: cannot read the last launcher change result; retrying on the next convergence tick",
			"desired_launcher_version", logging.SanitizeLogValue(desired),
			"error", logging.SanitizeLogValue(err.Error()))
		c.launcherConverge.recordFailure(desired, launcherReasonResultRead)
		return false
	}
	if launcherAlreadyCommitted(paths, result, desired) {
		// The launcher reports another version (or none) than the one its
		// committed change placed. Placing it again would restart the service
		// on every tick and change nothing.
		c.warnLauncher(launcherWarnReportedVersion, desired,
			"The committed desired_launcher_version is at the fixed path but the running launcher reports another version or none; not placed again",
			"running_launcher_version", logging.SanitizeLogValue(running))
		c.launcherConverge.recordFailure(desired, "the launcher committed at the fixed path runs as "+
			launcherVersionOrNone(running)+", not the declared version; not placed again")
		return false
	}
	if launcherRolledBack(result, desired) && !c.launcherConverge.rollbackRetryReleased(desired) {
		c.warnLauncher(launcherWarnRolledBack, desired,
			"The last change to desired_launcher_version rolled back; not retried until the declaration changes (another version or a halt) and names it again",
			"reason", logging.SanitizeLogValue(result.Reason))
		c.launcherConverge.recordFailure(desired, rolledBackReason(result.Reason))
		return false
	}
	if err := launcherupdate.CheckDowngrade(desired, running, allowDowngrade); err != nil {
		c.warnLauncher(launcherWarnDowngrade, desired,
			"desired_launcher_version is older than the running launcher and allow_launcher_downgrade is not set; launcher convergence skipped",
			"running_launcher_version", logging.SanitizeLogValue(running))
		c.launcherConverge.recordFailure(desired, "downgrade from the running launcher "+
			logging.SanitizeLogValue(running)+" is not authorized (allow_launcher_downgrade is not set)")
		return false
	}
	return true
}

// launcherVersionOrNone names a running launcher version for a reported
// reason: the version, or "no version" for a launcher that reports none.
func launcherVersionOrNone(running string) string {
	if running == "" {
		return "no version"
	}
	return logging.SanitizeLogValue(running)
}

// rolledBackReason is the reported reason for a declared version whose last
// change rolled back and is not retried yet, with the rollback reason the
// guard recorded when there is one.
func rolledBackReason(rollback string) string {
	out := "the last change to this version rolled back; it is retried after the declaration changes"
	if rollback != "" {
		out += ": " + logging.SanitizeLogValue(rollback)
	}
	return out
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
