// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/logging"
)

// awaitPendingApproval polls a registration the controller queued for operator
// approval and connects once it is approved.
func (c connectParams) awaitPendingApproval(ctx context.Context, httpClient *registration.HTTPClient, pending *registration.RegistrationPendingResponse, pollTimeout time.Duration) (*client.TransportClient, error) {
	// Controller returned HTTP 202: registration is pending operator approval.
	// Persist the pending_id so restarts resume this record rather than creating
	// a duplicate (Issue #1899).
	c.logger.Info("Registration is pending operator approval — polling for approval",
		"pending_id", logging.SanitizeLogValue(pending.PendingID),
		"steward_id", logging.SanitizeLogValue(pending.StewardID),
		"tenant_id", logging.SanitizeLogValue(pending.TenantID))
	// Persist the private key generated for this CSR alongside the pending ID
	// (Issue #3780 follow-up) so a restart during the quarantine poll window can
	// resume this same key rather than losing the ability to pair an eventually
	// claimed certificate with a usable identity.
	pendingKeyPEM, pendingKeyErr := httpClient.PendingClientKeyPEM()
	if pendingKeyErr != nil {
		c.logger.Warn("Failed to retrieve steward private key for pending-registration persistence; a restart during quarantine will require re-registration",
			"error", logging.SanitizeLogValue(pendingKeyErr.Error()))
	}
	if saveErr := savePendingState(c.certStoreDir, PendingState{PendingID: pending.PendingID, ClientKeyPEM: pendingKeyPEM}); saveErr != nil {
		c.logger.Warn("Failed to persist pending registration ID; restart will re-register", "error", logging.SanitizeLogValue(saveErr.Error()))
	}
	approved, pollErr := pollForApproval(ctx, httpClient, pending.PendingID, c.token,
		pollTimeout, 5*time.Second, 60*time.Second, c.logger)
	if pollErr != nil {
		// A stop mid-poll keeps the pending registration (see the resume path).
		clearPendingUnlessStopped(ctx, c.certStoreDir)
		return nil, pollErr
	}
	if approved == nil {
		// 410 immediately after registration — controller record vanished unexpectedly.
		_ = clearPendingState(c.certStoreDir)
		return nil, fmt.Errorf("registration approval timed out after %s; re-run with a fresh token if needed", pollTimeout)
	}
	enrichApprovedWithDeviceIdentity(approved, c.ks)
	_ = clearPendingState(c.certStoreDir)
	return connectWithApprovedRegistration(ctx, *approved, c.certStoreDir, c.token, c.controllerURL, c.trustSrc, c.installCAPEM, c.priorCAPin, c.runtimeCfg, c.publicBeta, c.logger)
}

// readmitPlan decides whether a failed stored-identity reconnect files a
// re-admission request (attempt) or ends the connect attempt with the reconnect
// error (stop). Neither means fall through to registering with the token.
func (c connectParams) readmitPlan(unreachable bool) (attempt, stop bool) {
	if c.ks == nil || c.ks.DeviceID() == "" {
		return false, unreachable
	}
	// An unreachable control plane files new re-admission requests on a
	// jittered, hourly pace: across a fleet-wide outage every steward would
	// otherwise re-admit together every budget cycle. A refusal is never
	// paced, nor is collecting a request already filed.
	if unreachable && !hasOpenReadmission(c.certStoreDir) && !unreachableReadmission.due(c.certStoreDir, time.Now()) {
		return false, true
	}
	return true, false
}

// readmitAfterReconnectFailure is the re-admission step of the connect path
// (Issue #4532): a steward is never left unable to get back in. Whenever its
// stored identity fails — refused by the controller, locally unusable (e.g. an
// expired client certificate), or unreachable for the whole connect budget — it
// asks the controller to re-admit this device, proving it with its device key.
// Tenant policy decides whether that is granted at once or queued for operator
// approval; the stored identity is kept until a replacement is issued, and the
// next cycle tries it again first. handled is false when the caller should go
// on to register with the configured token.
func (c connectParams) readmitAfterReconnectFailure(ctx context.Context, reconnErr error) (*client.TransportClient, bool, error) {
	if reconnErr == nil {
		return nil, false, nil
	}
	c.logger.Warn("Stored-identity reconnect failed; requesting re-admission with the device key",
		"error", logging.SanitizeLogValue(reconnErr.Error()))
	attempt, stop := c.readmitPlan(errors.Is(reconnErr, errStoredIdentityUnreachable))
	if stop {
		return nil, true, reconnErr
	}
	if !attempt {
		return nil, false, nil
	}
	storedID, _ := loadIdentity(c.certStoreDir)
	tc, readmitErr := readmitWithDeviceKey(ctx, storedID, c.ks, c.certStoreDir, c.token, c.controllerURL, c.trustSrc, c.installCAPEM, c.runtimeCfg, c.publicBeta, c.logger)
	return c.afterReadmit(tc, readmitErr, reconnErr)
}

// afterReadmit maps the outcome of a re-admission attempt to the connect result.
func (c connectParams) afterReadmit(tc *client.TransportClient, readmitErr, reconnErr error) (*client.TransportClient, bool, error) {
	switch {
	case readmitErr == nil:
		clearReadmissionState(c.certStoreDir)
		return tc, true, nil
	case errors.Is(readmitErr, registration.ErrRefreshPending),
		errors.Is(readmitErr, registration.ErrRefreshRejected),
		errors.Is(readmitErr, errStoredIdentityUnreachable):
		// errStoredIdentityUnreachable here: re-admission issued and stored a
		// new identity but its connect failed; the next cycle tries it first.
		return nil, true, readmitErr
	case errors.Is(readmitErr, registration.ErrControllerRootRefused),
		errors.Is(readmitErr, errReadmittedIdentityNotStored):
		// The stored identity is unchanged: the next cycle tries it again.
		return nil, true, readmitErr
	case errors.Is(readmitErr, registration.ErrRefreshUnknownDevice):
		c.logger.Warn("Controller has no record of this device; registering with the configured token")
	case errors.Is(reconnErr, errStoredIdentityUnreachable):
		// Neither the control plane nor the re-admission endpoint answered:
		// retry the stored identity on the next cycle.
		return nil, true, fmt.Errorf("%w; re-admission unavailable: %v", reconnErr, readmitErr)
	default:
		c.logger.Warn("Re-admission failed; registering with the configured token",
			"error", logging.SanitizeLogValue(readmitErr.Error()))
	}
	return nil, false, nil
}
