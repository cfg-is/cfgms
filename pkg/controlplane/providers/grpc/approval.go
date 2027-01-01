// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// StewardApprovalChecker is the extension point for the approval-gate epic
// (#1690–#1698). When injected via WithApprovalChecker, the ControlChannel
// handler calls it for every connecting steward before admitting the stream.
//
// Implementors return (false, nil) to reject the steward, (true, nil) to admit
// it, or (_, err) when the check cannot be completed. Errors are fail-closed.
//
// The default behaviour (no checker injected) is equivalent to always returning
// (true, nil): all mTLS-authenticated stewards are admitted.
type StewardApprovalChecker interface {
	// IsApproved returns true when the steward identified by stewardID is
	// permitted to open a ControlChannel stream.
	IsApproved(ctx context.Context, stewardID string) (bool, error)
}

// WithApprovalChecker injects a StewardApprovalChecker into the Provider.
// The checker is called in server mode whenever a steward opens a ControlChannel.
// Intended for the approval-gate epic (#1690–#1698); production code that does
// not need approval gating should leave the default (nil, always-admit).
func WithApprovalChecker(checker StewardApprovalChecker) option {
	return func(p *Provider) {
		p.approvalChecker = checker
	}
}

type stewardStoreApprovalChecker struct {
	store business.StewardStore
}

// NewStewardStoreApprovalChecker builds the production admission checker. Only
// stewards in reconnect-capable lifecycle states may open a ControlChannel.
func NewStewardStoreApprovalChecker(store business.StewardStore) StewardApprovalChecker {
	return &stewardStoreApprovalChecker{store: store}
}

func (c *stewardStoreApprovalChecker) IsApproved(ctx context.Context, stewardID string) (bool, error) {
	if c.store == nil {
		return false, fmt.Errorf("steward approval store is unavailable")
	}
	record, err := c.store.GetSteward(ctx, stewardID)
	if err != nil {
		// "No such steward" is a determinate authorization answer, not a failure
		// of the approval service: a steward with no record is definitively not
		// approved. Reporting it as an error made ControlChannel answer
		// codes.Unavailable ("steward approval service unavailable"), which the
		// client treats as a transient transport fault and retries — so a steward
		// holding a still-valid mTLS cert whose record is gone reconnected
		// indefinitely while the controller logged the miss at ERROR on every
		// attempt. Observed live on the cfg-lab cluster (story #3096): three such
		// stewards produced ~1 reconnect/second each and 78 MB of controller log
		// in a day. Denying with (false, nil) is equally fail-closed — admission
		// is still refused — but it is reported as PermissionDenied, the
		// determinate answer it actually is.
		if errors.Is(err, business.ErrStewardNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("load steward approval state: %w", err)
	}
	return record.Status.MayConnect(), nil
}

// defaultRevocationRecheckInterval bounds how long an already-open
// ControlChannel survives the revocation of its client-certificate serial or a
// steward status that is not admitted.
const defaultRevocationRecheckInterval = 30 * time.Second

// CertRevocationChecker reports whether a client-certificate serial is
// revoked. *cert.Manager satisfies it. A non-nil error means the status cannot
// be determined and callers must fail closed.
type CertRevocationChecker interface {
	IsRevoked(serial string) (bool, error)
}

// WithRevocationChecker injects the certificate revocation checker consulted by
// Register and ControlChannel admission, and by the periodic re-check of open
// control channels (Issue #4930). Nil (default) disables the check.
func WithRevocationChecker(checker CertRevocationChecker) option {
	return func(p *Provider) {
		p.revocationChecker = checker
	}
}

// WithRevocationRecheckInterval overrides how often an open ControlChannel
// re-checks its peer serial and the approval of its steward. Non-positive values
// keep the default (30s).
func WithRevocationRecheckInterval(d time.Duration) option {
	return func(p *Provider) {
		p.revocationRecheckInterval = d
	}
}

func (p *Provider) recheckInterval() time.Duration {
	if p.revocationRecheckInterval > 0 {
		return p.revocationRecheckInterval
	}
	return defaultRevocationRecheckInterval
}

// peerCertSerial returns the decimal serial of the verified client certificate.
func peerCertSerial(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", fmt.Errorf("no peer info in context")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return "", fmt.Errorf("no peer certificate")
	}
	return tlsInfo.State.PeerCertificates[0].SerialNumber.String(), nil
}

// checkPeerRevocation refuses a peer whose certificate serial is revoked
// (PermissionDenied) or whose status cannot be determined (Unavailable,
// fail-closed). It returns the peer serial; with no checker it admits and
// returns "".
func (p *Provider) checkPeerRevocation(ctx context.Context, stewardID string) (string, error) {
	if p.revocationChecker == nil {
		return "", nil
	}
	serial, err := peerCertSerial(ctx)
	if err != nil {
		return "", status.Errorf(codes.Unauthenticated, "failed to read peer certificate serial")
	}
	revoked, err := p.revocationChecker.IsRevoked(serial)
	if err != nil {
		p.logger.Error("certificate revocation check error, rejecting (fail-closed)",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"serial", logging.SanitizeLogValue(serial),
			"error", logging.SanitizeLogValue(err.Error()))
		return "", status.Error(codes.Unavailable, "certificate revocation service unavailable")
	}
	if revoked {
		p.logger.Warn("steward rejected: client certificate revoked",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"serial", logging.SanitizeLogValue(serial))
		if p.peerCredentialObserver != nil {
			p.peerCredentialObserver.ObserveRevokedPeer(ctx, stewardID, serial)
		}
		return "", status.Error(codes.PermissionDenied, "client certificate revoked")
	}
	return serial, nil
}

// checkApproval is the approval gate (Issue #1719), checked before admitting a stream
// and again while it is open (recheckAdmission). At admission, store and service
// failures deny admission; an unavailable authorization dependency must not turn into
// fleet-wide implicit approval.
func (p *Provider) checkApproval(ctx context.Context, stewardID string) error {
	if p.approvalChecker == nil {
		return nil
	}
	admitted, err := p.approvalChecker.IsApproved(ctx, stewardID)
	if err != nil {
		p.logger.Error("steward approval check error",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return status.Error(codes.Unavailable, "steward approval service unavailable")
	}
	if !admitted {
		p.logger.Warn("steward ControlChannel not approved",
			"steward_id", logging.SanitizeLogValue(stewardID))
		return status.Error(codes.PermissionDenied, "steward reconnect not approved")
	}
	return nil
}

// approvalRecheckTimeout ends the approval lookup of an open stream in a store that does
// not answer in time. An eviction of the stream waits for the lookup.
const approvalRecheckTimeout = 10 * time.Second

// admissionTick returns the channel on which an open stream repeats its admission
// checks, and a function that stops it. The channel is nil, and never fires, when
// there is nothing to repeat: no approval checker, and no serial or no revocation
// checker.
func (p *Provider) admissionTick(peerSerial string) (<-chan time.Time, func()) {
	if p.approvalChecker == nil && (peerSerial == "" || p.revocationChecker == nil) {
		return nil, func() {}
	}
	ticker := time.NewTicker(p.recheckInterval())
	return ticker.C, ticker.Stop
}

// recheckAdmission repeats the revocation and the approval check for an open stream.
// It returns PermissionDenied when the stream must close. A lookup error keeps the
// stream open: a transient store error must not tear down the whole fleet, the next
// tick retries, and new admissions still fail closed.
func (p *Provider) recheckAdmission(ctx context.Context, stewardID, peerSerial string) error {
	if p.serialRevokedSince(stewardID, peerSerial) {
		return status.Error(codes.PermissionDenied, "client certificate revoked")
	}
	if p.approvalChecker == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, approvalRecheckTimeout)
	defer cancel()
	if err := p.checkApproval(ctx, stewardID); status.Code(err) == codes.PermissionDenied {
		return err
	}
	return nil
}

// serialRevokedSince reports whether the peer serial of an open stream is revoked now.
// A lookup error is logged and reports false.
func (p *Provider) serialRevokedSince(stewardID, peerSerial string) bool {
	if peerSerial == "" || p.revocationChecker == nil {
		return false
	}
	revoked, err := p.revocationChecker.IsRevoked(peerSerial)
	if err != nil {
		p.logger.Error("revocation re-check failed, keeping stream open",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	if revoked {
		p.logger.Warn("closing steward ControlChannel: certificate revoked",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"serial", logging.SanitizeLogValue(peerSerial))
	}
	return revoked
}

// observeAdmittedPeer tells the peer credential observer which certificate serial
// an admitted stream presented (Issue #5727).
func (p *Provider) observeAdmittedPeer(ctx context.Context, stewardID, serial string) {
	if p.peerCredentialObserver != nil && serial != "" {
		p.peerCredentialObserver.ObserveAdmittedPeer(ctx, stewardID, serial)
	}
}

// observeAcceptedPeer tells the peer credential observer which certificate serial
// a connection was accepted on. The observer uses a store, so it runs beside the
// caller, which goes on to serve an eviction and the re-checks of the stream. Stop
// waits for it as for a capability write; once shutdown has begun, nothing is reported.
func (p *Provider) observeAcceptedPeer(ctx context.Context, stewardID, serial string) {
	if p.peerCredentialObserver == nil || serial == "" {
		return
	}
	if _, ok := p.beginCapabilityWrite(); !ok {
		return
	}
	go func() {
		defer p.endCapabilityWrite()
		p.peerCredentialObserver.ObserveAcceptedPeer(ctx, stewardID, serial)
	}()
}
