// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Steward-side launcher placement (ADR-013 Amendment 1, points 2, 3 and 5).
package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/version"
)

// launcherAuthenticatedRoute is the steward-authenticated launcher download.
// There is no anonymous launcher route, so there is no fallback.
const launcherAuthenticatedRoute = "/api/v1/public/launchers-authenticated"

// ErrNotLauncherManaged is returned by PlaceLauncher on a steward that no
// launcher supervises: there is no launcher to replace and no service whose
// restart would start a new one.
var ErrNotLauncherManaged = errors.New("launcher placement: steward is not launcher-managed")

// errLauncherDeclarationChanged is returned by PlaceLauncher when the launcher
// declaration it places was replaced or removed (a halt, a removed
// configuration) during the download: nothing is placed and it is not a
// placement failure.
var errLauncherDeclarationChanged = errors.New("launcher placement: the launcher declaration changed during the download; nothing placed")

// launcherReportedError is a launcher placement error whose text can carry
// detail the steward must not report to the controller in its heartbeat: a
// download error can carry the request URL or a response header value (a
// Location the HTTP client could not follow), a signature error the
// X-CFGMS-Publisher value, a download-setup error the configured controller
// base URL. Error returns the full text for the steward's own log; reason is
// the fixed phrase the heartbeat reports instead (launcherPlacementReason).
type launcherReportedError struct {
	reason string
	err    error
}

func (e *launcherReportedError) Error() string { return e.err.Error() }

func (e *launcherReportedError) Unwrap() error { return e.err }

// Fixed reasons reported for launcher download and signature failures.
const (
	launcherReasonFetchNotConfigured = "the controller download address is not configured on this steward"
	launcherReasonFetchSetup         = "the launcher download cannot be prepared on this steward"
	launcherReasonDownloadFailed     = "the launcher download from the controller failed"
	launcherReasonSignature          = "the publisher signature of the downloaded launcher did not verify"
	launcherReasonNoExecutable       = "the steward executable cannot be located"
)

// launcherPlaceStepError marks an error launcherupdate.Place returned, so the
// reported reason can tell a placement step that failed from an error before
// it (launcherPlacementReason).
type launcherPlaceStepError struct{ err error }

func (e *launcherPlaceStepError) Error() string { return e.err.Error() }

func (e *launcherPlaceStepError) Unwrap() error { return e.err }

// launcherPrepareError wraps a prepareSelfFetch error with its reported reason.
func launcherPrepareError(err error) error {
	reason := launcherReasonFetchSetup
	if errors.Is(err, errSelfFetchNotConfigured) {
		reason = launcherReasonFetchNotConfigured
	}
	return &launcherReportedError{reason: reason, err: err}
}

// launcherDownloadError wraps a download error with its reported reason: the
// HTTP status the controller answered, or a fixed phrase.
func launcherDownloadError(err error) error {
	reason := launcherReasonDownloadFailed
	var statusErr *upgradeHTTPStatusError
	if errors.As(err, &statusErr) {
		reason = fmt.Sprintf("the controller answered HTTP %d to the launcher download", statusErr.code)
	}
	return &launcherReportedError{reason: reason, err: err}
}

// PlaceLauncher downloads launcherVersion for this steward's own platform and
// arch from the steward-authenticated route, verifies the publisher signature
// with the publisher key built into the steward over the digest it computed and
// the coordinates it asked for, and hands it to launcherupdate.Place, which
// applies the downgrade rule, places it at the fixed path and starts the guard.
//
// The controller supplies only the version and the downgrade authorization;
// every path is fixed in the steward. A launcher that is already current is not
// an error. Any failure leaves the running launcher at the fixed path.
func (c *TransportClient) PlaceLauncher(ctx context.Context, launcherVersion string, downgradeAuthorized bool) error {
	if !c.isLauncherManaged() {
		return ErrNotLauncherManaged
	}
	if !stewardBinaryVersionRe.MatchString(launcherVersion) || !version.IsSemantic(launcherVersion) {
		return fmt.Errorf("launcher placement: %w: %q", launcherupdate.ErrInvalidVersion, launcherVersion)
	}
	exe, err := stewardExecutable()
	if err != nil {
		return fmt.Errorf("launcher placement: %w", &launcherReportedError{reason: launcherReasonNoExecutable, err: err})
	}

	c.launcherPlaceMu.Lock()
	defer c.launcherPlaceMu.Unlock()
	placing, err := c.launcherPlacementStarted()
	if err != nil {
		return err
	}
	defer placing()

	// Place checks this again; asking first avoids a download on a host where
	// no guard can run (an OS whose mechanism is not built, a host without
	// systemd).
	paths, spawner := c.launcherUpdateMechanism()
	if err := spawner.Preflight(exe); err != nil {
		return fmt.Errorf("launcher placement: %w: %w", launcherupdate.ErrNoGuardCanRun, err)
	}

	src, sha, err := c.fetchVerifiedLauncher(ctx, launcherVersion)
	if err != nil {
		return fmt.Errorf("launcher placement: %w", err)
	}
	defer func() { _ = os.Remove(src) }()

	return c.placeVerifiedLauncher(ctx, paths, spawner, launcherupdate.PlaceRequest{
		Version:             launcherVersion,
		SHA256:              sha,
		SourcePath:          src,
		RunningVersion:      launcherVersionFromEnv(),
		StewardExe:          exe,
		DowngradeAuthorized: downgradeAuthorized,
	})
}

// placeVerifiedLauncher hands a downloaded and verified launcher to
// launcherupdate.Place. It checks again, right before Place, that no
// steward-binary upgrade started during the download and that req.Version is
// still the declared launcher version (errLauncherDeclarationChanged); no
// config fetch is accepted between that check and the end of Place
// (placeIfDeclared). The caller holds launcherPlaceMu.
func (c *TransportClient) placeVerifiedLauncher(ctx context.Context, paths launcherupdate.Paths, spawner launcherupdate.GuardSpawner, req launcherupdate.PlaceRequest) error {
	if c.stewardBinaryUpgradeBusy() {
		return errStewardBinaryUpgradeInProgress
	}
	err := c.launcherConverge.placeIfDeclared(req.Version, downgradeReliedOn(req.Version, req.RunningVersion, req.DowngradeAuthorized), func() error {
		return launcherupdate.Place(ctx, paths, req, spawner, time.Now)
	})
	if errors.Is(err, errLauncherDeclarationChanged) {
		return err
	}
	if errors.Is(err, launcherupdate.ErrAlreadyCurrent) {
		c.logger.Info("Launcher already current; nothing placed",
			"version", logging.SanitizeLogValue(req.Version))
		return nil
	}
	if err != nil {
		return fmt.Errorf("launcher placement: %w", &launcherPlaceStepError{err: err})
	}
	c.logLauncherPlaced(req)
	return nil
}

// fetchVerifiedLauncher downloads the launcher to a temp file under
// <certStoreDir>/upgrades and verifies its publisher signature. It returns the
// temp file and the SHA-256 computed over the downloaded bytes; on error no
// temp file is left.
func (c *TransportClient) fetchVerifiedLauncher(ctx context.Context, launcherVersion string) (path, sha string, err error) {
	target, err := c.prepareSelfFetch()
	if err != nil {
		return "", "", launcherPrepareError(err)
	}
	res, found, err := c.fetchSelfBinaryFromRoute(ctx, launcherAuthenticatedRoute, target.base, target.tenants,
		launcherVersion, target.platform, target.arch, target.tmpPath)
	if err != nil {
		return "", "", launcherDownloadError(err)
	}
	if !found {
		_ = os.Remove(target.tmpPath)
		// Every part is a validated version or the steward's own platform and
		// arch, so the text is also the reported reason.
		notFound := fmt.Sprintf("launcher %s not found for %s/%s under any tenant", launcherVersion, target.platform, target.arch)
		return "", "", &launcherReportedError{reason: notFound, err: errors.New(notFound)}
	}
	if err := c.verifyLauncherSignature(res, launcherVersion, target.platform, target.arch); err != nil {
		_ = os.Remove(target.tmpPath)
		return "", "", &launcherReportedError{reason: launcherReasonSignature, err: fmt.Errorf("launcher signature: %w", err)}
	}
	return target.tmpPath, res.sha, nil
}

// verifyLauncherSignature verifies the X-CFGMS-Signature of a launcher download
// as a launcher signature (cfgms-launcher-v1|hash|version|platform|arch). The
// hash is the digest computed over the received bytes and the coordinates are
// the ones the steward asked for; nothing the controller echoes is trusted.
func (c *TransportClient) verifyLauncherSignature(res selfFetchResult, launcherVersion, platform, arch string) error {
	sigBytes, err := selfFetchSignature(res.headers)
	if err != nil {
		return err
	}
	sig := bundle.BundleSignature{
		Publisher: trust.CFGMSPublisherIdentity().Name,
		Algorithm: "ed25519",
		Signature: sigBytes,
	}
	return trust.VerifyLauncherSignature(res.sha, launcherVersion, platform, arch, sig, c.publisherTrustStore())
}

// logLauncherPlaced records a placed launcher. A placement under an authorized
// rollback is an audit line at warn level, like a steward-binary rollback.
func (c *TransportClient) logLauncherPlaced(req launcherupdate.PlaceRequest) {
	kv := []interface{}{
		"version", logging.SanitizeLogValue(req.Version),
		"sha256", logging.SanitizeLogValue(req.SHA256),
		"running_version", logging.SanitizeLogValue(req.RunningVersion),
	}
	if req.DowngradeAuthorized {
		c.logger.Warn("Launcher placed under an authorized rollback; guard started",
			append(kv, "operation", "launcher_rollback_authorized", "downgrade_authorized", true)...)
		return
	}
	c.logger.Info("Launcher placed at the fixed path; guard started", kv...)
}

// launcherUpdateMechanism returns the launcher paths and guard spawner: the
// fixed production ones, or the test overrides.
func (c *TransportClient) launcherUpdateMechanism() (launcherupdate.Paths, launcherupdate.GuardSpawner) {
	c.mu.RLock()
	pathsOverride := c.launcherUpdatePathsOverride
	spawner := c.launcherGuardSpawnerOverride
	c.mu.RUnlock()
	paths := launcherupdate.DefaultPaths()
	if pathsOverride != nil {
		paths = *pathsOverride
	}
	if spawner == nil {
		spawner = launcherupdate.NewGuardSpawner()
	}
	return paths, spawner
}

// EnsureLauncherGuard starts the launcher guard at steward start when a
// launcher change is pending and its guard is gone (for example after a
// reboot). It does nothing for a steward that no launcher supervises.
func EnsureLauncherGuard(ctx context.Context) error {
	if os.Getenv(version.EnvStewardLauncherManaged) != "1" {
		return nil
	}
	return ensureLauncherGuardAt(ctx, launcherupdate.DefaultPaths(), launcherupdate.NewGuardSpawner())
}

func ensureLauncherGuardAt(ctx context.Context, p launcherupdate.Paths, spawner launcherupdate.GuardSpawner) error {
	exe, err := stewardExecutable()
	if err != nil {
		return err
	}
	return launcherupdate.EnsureGuard(ctx, p, spawner, exe)
}

// stewardExecutable is the running steward binary (its versioned path under the
// launcher root), which the guard runs from.
func stewardExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate steward executable: %w", err)
	}
	return filepath.Clean(exe), nil
}
