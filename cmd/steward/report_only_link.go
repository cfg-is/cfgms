// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
)

// reportOnlyConnectBudget bounds how long connectReportOnly keeps dialing. A
// link that cannot be established inside it hands control back to the caller
// instead of retrying a possibly swapped address forever.
var reportOnlyConnectBudget = 2 * time.Minute

// Errors returned by connectReportOnly. Each is checked with errors.Is so the
// caller can fall to the right recovery: a missing identity or an unusable
// anchor is S19/S20's, not a reason to dial.
var (
	// errReportOnlyNoIdentity: no stored identity could be loaded.
	errReportOnlyNoIdentity = errors.New("report-only link: no stored identity")

	// errReportOnlyAnchor: the CA the link would trust does not verify against
	// its anchor. Nothing is dialed.
	errReportOnlyAnchor = errors.New("report-only link: trust anchor does not verify")

	// errReportOnlyNoClientCert: the cert store holds no valid client
	// certificate, so there is no identity to present.
	errReportOnlyNoClientCert = errors.New("report-only link: no valid client certificate")
)

// reportOnlyAnchor returns the CA the report-only link trusts the controller
// through: the install-pinned CA when the steward was installed that way, else
// the CA recorded in the identity, which must re-derive to the pin recorded
// with it. Both are data-folder material, so neither ranks above the other, and
// an attacker who can rewrite one can rewrite the other. The baked publisher
// fingerprint is deliberately absent: it gates operator actions and repair
// signatures, never connecting or reporting, so a controller root rotation
// cannot strand a locked host.
//
// It reads, and never writes, the installer CA file.
func reportOnlyAnchor(id *StewardIdentity, trustSrc TrustSource, logger logging.Logger) (string, error) {
	return reportOnlyAnchorFrom(id, trustSrc, func() string { return resolveRegistrationCACertPath(logger) })
}

// reportOnlyAnchorFrom is reportOnlyAnchor with the installer CA file that
// installerCA names.
func reportOnlyAnchorFrom(id *StewardIdentity, trustSrc TrustSource, installerCA func() string) (string, error) {
	identityCA, err := verifyPersistedCA(id.CACertPEM, id.CAPinFingerprint)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errReportOnlyAnchor, err)
	}
	if trustSrc != trustSourceInstallPinned {
		return identityCA, nil
	}

	path := installerCA()
	if path == "" {
		return "", fmt.Errorf("%w: install-pinned steward has no installer CA", errReportOnlyAnchor)
	}
	// #nosec G304 -- the installer CA option or the fixed service CA path, as
	// resolveRegistrationCACertPath gives it.
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%w: installer CA unreadable", errReportOnlyAnchor)
	}
	installCA, err := verifyPersistedCA(string(raw), id.CAPinFingerprint)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errReportOnlyAnchor, err)
	}
	if installCA != identityCA {
		return "", fmt.Errorf("%w: identity CA differs from the installer CA", errReportOnlyAnchor)
	}
	return installCA, nil
}

// connectReportOnly opens a report-only link to the controller with the stored
// mTLS identity (see client.TransportConfig.ReportOnly). It dials the stored
// identity's transport address, which is delivered only in registration and
// refresh responses and is not the controller URL, and trusts the server only
// through the anchor reportOnlyAnchor names: a swapped address fails the
// handshake unless the attacker holds a certificate chained to that anchor. The
// controller URL is never read from the identity file and no registration token
// is needed.
//
// A CA that does not verify against its anchor returns errReportOnlyAnchor and
// dials nothing. A stored identity that cannot be loaded at all is S19/S20's
// case and returns errReportOnlyNoIdentity.
func connectReportOnly(ctx context.Context, certStoreDir string, trustSrc TrustSource, logger logging.Logger) (*client.TransportClient, error) {
	return connectReportOnlyLink(ctx, certStoreDir, trustSrc, reportOnlyLinkOptions{}, logger)
}

// reportOnlyLinkOptions tunes connectReportOnlyLink for the tamper alarm.
type reportOnlyLinkOptions struct {
	// anchorPEM, when set, is the CA the link trusts instead of the one
	// reportOnlyAnchor derives. The caller has already verified it against the
	// identity's pin (reconstructPinnedCA).
	anchorPEM string
	// prepare runs on the client before it connects, so a handler it installs
	// sees everything the controller sends on connect.
	prepare func(tc *client.TransportClient)
	// controllerURL is the controller URL the steward registers with; the
	// revocation manifest base defaults to it.
	controllerURL string
}

// connectReportOnlyLink is connectReportOnly with options.
func connectReportOnlyLink(ctx context.Context, certStoreDir string, trustSrc TrustSource, opts reportOnlyLinkOptions, logger logging.Logger) (*client.TransportClient, error) {
	id, err := loadIdentity(certStoreDir)
	if err != nil || id == nil {
		return nil, errReportOnlyNoIdentity
	}
	anchorPEM := opts.anchorPEM
	if anchorPEM == "" {
		anchorPEM, err = reportOnlyAnchor(id, trustSrc, logger)
	}
	if err != nil {
		return nil, err
	}
	certMgr, err := loadReportOnlyCertManager(certStoreDir)
	if err != nil {
		return nil, err
	}

	httpsBase := resolveControllerHTTPSBaseURL(opts.controllerURL, logger)

	tc, err := client.NewTransportClient(&client.TransportConfig{
		ReportOnly:            true,
		ControllerURL:         id.TransportAddress,
		CACertPEM:             anchorPEM,
		CertManager:           certMgr,
		CertStoreDir:          certStoreDir,
		HostAttributes:        hostAttributes,
		InitialConnectTimeout: reportOnlyConnectBudget,
		// Host facts only: no module DNA source, no osquery source.
		DNACollector: reportOnlyHostFacts(logger),
		Logger:       logger,
		// The revocation manifest for locked operator actions is fetched from
		// here and verified against the baked root alone.
		ControllerHTTPSBaseURL: httpsBase,
		// Locked, it runs only with a person's signature (features/steward/commands).
		Remover: newAgentRemover(httpsBase, certStoreDir, logger),
	})
	if err != nil {
		return nil, fmt.Errorf("report-only link: failed to create client: %w", err)
	}
	tc.SetStewardID(id.StewardID)
	tc.SetTenantID(id.TenantID)
	applyStartupReasons(tc)
	if err := tc.EnableLockedTools(lockedToolsConfig()); err != nil {
		return nil, fmt.Errorf("report-only link: locked tools: %w", err)
	}
	if opts.prepare != nil {
		opts.prepare(tc)
	}

	if err := tc.Connect(ctx); err != nil {
		_ = tc.Disconnect(context.Background())
		return nil, fmt.Errorf("report-only link: connect failed: %w", err)
	}
	return tc, nil
}

// reportOnlyDNA is the host-facts DNA collector every report-only link in this
// process shares, built by the first link that needs it.
//
// A dna.Collector caches hardware facts for its own lifetime and starts its slow
// software and security collection detached from any link, bounded only by its
// own timeout. With a collector per link, every open of the tamper alarm's link
// (a redial after a repair among them) re-ran the hardware collection and left
// one more slow collection running after the link closed. On Windows each run
// starts many PowerShell and WMI processes; enough of them at once starve the
// host until opening the link takes tens of seconds. One shared collector caches
// hardware once and runs at most one slow collection at a time, no more often
// than its re-collection interval.
var (
	reportOnlyDNAMu sync.Mutex
	reportOnlyDNA   *dnaCollectorAdapter
)

// reportOnlyHostFacts returns the shared report-only host-facts collector,
// building it with logger on first use.
func reportOnlyHostFacts(logger logging.Logger) *dnaCollectorAdapter {
	reportOnlyDNAMu.Lock()
	defer reportOnlyDNAMu.Unlock()
	if reportOnlyDNA == nil {
		reportOnlyDNA = newDNACollectorAdapter(logger, nil)
	}
	return reportOnlyDNA
}

// loadReportOnlyCertManager opens the cert store and requires a valid client
// certificate in it: the report-only link authenticates with the stored
// identity and never enrolls.
func loadReportOnlyCertManager(certStoreDir string) (*cert.Manager, error) {
	certMgr, err := loadStoredCertManager(certStoreDir)
	switch {
	case errors.Is(err, errNoValidClientCert):
		return nil, errReportOnlyNoClientCert
	case err != nil:
		return nil, fmt.Errorf("report-only link: %w", err)
	}
	return certMgr, nil
}

// errNoValidClientCert is returned by loadStoredCertManager when the store holds
// no valid client certificate.
var errNoValidClientCert = errors.New("no valid client certificate found in cert store")

// loadStoredCertManager opens the cert store and requires a valid (non-expired)
// client certificate in it.
func loadStoredCertManager(certStoreDir string) (*cert.Manager, error) {
	certMgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath:    certStoreDir,
		LoadExistingCA: true,
	})
	if err != nil {
		return nil, fmt.Errorf("cert store not loadable: %w", err)
	}
	certs, err := certMgr.ListCertificates()
	if err != nil {
		return nil, fmt.Errorf("cert list unavailable: %w", err)
	}
	if !hasValidClientCert(certs) {
		return nil, errNoValidClientCert
	}
	return certMgr, nil
}

// lockedToolsConfig is how a locked steward verifies operator actions: against
// the baked root list only. The local config may only restrict it: a config that
// disables the remote terminal is honoured, and one that cannot be read is
// treated as disabling it.
func lockedToolsConfig() client.LockedToolsConfig {
	disableTerminal := true
	if cfg, err := loadConnectedRuntimeConfig(true); err == nil {
		disableTerminal = !cfg.Steward.RemoteTerminal.IsEnabled()
	}
	return client.LockedToolsConfig{
		MatchesBakedRoot:      matchesBakedRoot,
		BakedRootReason:       bakedRootReason,
		DisableRemoteTerminal: disableTerminal,
	}
}
