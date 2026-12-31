// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"fmt"
	"time"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/logging"
)

// revokeIssuedTimeout bounds the revoke of a session cfg issued and could not store.
const revokeIssuedTimeout = 10 * time.Second

// sessionKeyUnusableError is the refusal to use a stored session whose device key is
// missing or unusable on this device (ADR-014 Amendment 1, A1.8). Nothing is sent to
// the controller with the session's token; there is no way to move the session to a new
// key, so the operator signs in again.
type sessionKeyUnusableError struct{ connection string }

func (e *sessionKeyUnusableError) Error() string {
	return fmt.Sprintf("the stored session for %s cannot be used on this device: its device key is missing or unusable. "+
		"Sign in again with \"cfg connect\", \"cfg login\" or \"cfg credential enrol\".", logging.SanitizeLogValue(e.connection))
}

func (e *sessionKeyUnusableError) Unwrap() error { return errDeviceKeyUnusable }

// sessionClientConfig is the configuration of a client that uses the stored session rec
// with its device key: the token goes out as a DPoP-bound session, a renewed token and
// a changed clock offset are written back to the record (the key fields survive both).
func sessionClientConfig(rec *sessionRecord, key *deviceKey, tlsInsecure bool, serverName string) *APIClientConfig {
	// Use the stored controller CA certificate. A record without one leaves the client on
	// the system cert pool, which verifies the controller only when this machine's trust
	// store has the controller CA.
	var caCertPEM []byte
	if rec.CACertPEM != "" {
		caCertPEM = []byte(rec.CACertPEM)
	}
	// Write-backs go only to the record of this very session and key: another process
	// may have signed in since, and its record must never take this session's token or
	// offset.
	sessionID, thumbprint := rec.SessionID, key.thumbprint
	writeBack := func(apply func(stored *sessionRecord)) {
		_ = updateSessionRecord(sessionTokenKey, func(stored *sessionRecord) bool {
			if stored.SessionID != sessionID || stored.KeyThumbprint != thumbprint {
				return false
			}
			apply(stored)
			return true
		})
	}
	return &APIClientConfig{
		BaseURL:      rec.ControllerURL,
		SessionToken: rec.Token,
		DeviceKey:    key,
		ClockOffset:  time.Duration(rec.ClockOffsetMS) * time.Millisecond,
		CACertPEM:    caCertPEM,
		TLSInsecure:  tlsInsecure,
		ServerName:   serverName,
		OnTokenRenewed: func(newToken string) error {
			writeBack(func(stored *sessionRecord) { stored.Token = newToken })
			return nil
		},
		OnClockOffset: func(offset time.Duration) {
			writeBack(func(stored *sessionRecord) { stored.ClockOffsetMS = offset.Milliseconds() })
		},
	}
}

// boundSessionClientConfig loads the device key of the stored session rec and returns
// the configuration of a client that uses it. A record whose key is missing or unusable
// (also a record from before sessions were bound) is a *sessionKeyUnusableError.
func boundSessionClientConfig(rec *sessionRecord, tlsInsecure bool, serverName string) (*APIClientConfig, error) {
	key, err := sessionDeviceKey(rec)
	if err != nil {
		return nil, &sessionKeyUnusableError{connection: rec.ConnectionName}
	}
	return sessionClientConfig(rec, key, tlsInsecure, serverName), nil
}

// newBundleClientConfig is the mTLS client configuration of a bundle. apiURL overrides
// the bundle's controller URL when non-empty; serverName defaults to the URL's host.
func newBundleClientConfig(b *certbundle.Bundle, apiURL string, tlsInsecure bool, serverName string) *APIClientConfig {
	baseURL := apiURL
	if baseURL == "" {
		baseURL = b.ControllerURL
	}
	return &APIClientConfig{
		BaseURL:       baseURL,
		ClientCertPEM: []byte(b.CertPEM),
		ClientKeyPEM:  []byte(b.KeyPEM),
		CACertPEM:     []byte(b.CAPEM),
		ServerName:    resolveBundleServerName(baseURL, serverName),
		TLSInsecure:   tlsInsecure,
	}
}

// bundleSignIn describes one sign-in that exchanges an admin bundle for a bearer
// session: `cfg connect` (first time and reconnect) and `cfg credential enrol`.
type bundleSignIn struct {
	bundle      *certbundle.Bundle
	controller  string
	connection  string
	caCertPEM   string
	tlsInsecure bool
	serverName  string
	// errPrefix starts the message of the build, issue and store failures
	// ("" or "failed to ").
	errPrefix string
}

// run issues a session for a new device key, stores the session bound to that key and
// returns the controller's answer. A session that cannot be stored is revoked before
// the error is returned.
func (s *bundleSignIn) run(ctx context.Context) (*sessionIssueResponse, error) {
	var resp *sessionIssueResponse
	var offset time.Duration
	key, err := withNewDeviceKey(func(key *deviceKey) error {
		cfg := newBundleClientConfig(s.bundle, s.controller, s.tlsInsecure, s.serverName)
		cfg.DeviceKey = key
		client, err := NewAPIClient(cfg)
		if err != nil {
			return fmt.Errorf("%sbuild mTLS client: %w", s.errPrefix, err)
		}
		if resp, err = client.IssueSession(ctx, s.connection); err != nil {
			return fmt.Errorf("%sissue session: %w", s.errPrefix, err)
		}
		offset = client.clockOffset()
		return nil
	})
	if err != nil {
		return nil, err
	}
	rec := &sessionRecord{
		Token:          resp.Token,
		SessionID:      resp.SessionID,
		ControllerURL:  s.controller,
		ConnectionName: s.connection,
		AbsoluteExpiry: resp.AbsoluteExpiry,
		CACertPEM:      s.caCertPEM,
	}
	if err := storeIssuedSession(rec, key, offset, s.tlsInsecure, s.serverName); err != nil {
		return nil, fmt.Errorf("%sstore session token: %w", s.errPrefix, err)
	}
	return resp, nil
}

// storeIssuedSession stores a session the controller has just issued, bound to key. A
// session that cannot be stored ends with the command (its key may exist only in
// memory), so on failure it is revoked at once, best effort; the returned error is the
// store failure, with the failed revoke added when there was one.
func storeIssuedSession(rec *sessionRecord, key *deviceKey, offset time.Duration, tlsInsecure bool, serverName string) error {
	rec.ClockOffsetMS = offset.Milliseconds()
	if storeErr := storeBoundSession(sessionTokenKey, rec, key); storeErr != nil {
		return revokeAfterFailure(rec, key, tlsInsecure, serverName, storeErr)
	}
	return nil
}

// revokeAfterFailure revokes the session rec describes, best effort, after cause kept
// the command from storing or using it, then releases key, which no stored item names,
// and returns cause, with the failed revoke added when there was one.
func revokeAfterFailure(rec *sessionRecord, key *deviceKey, tlsInsecure bool, serverName string, cause error) error {
	revokeErr := revokeIssuedSession(rec, key, tlsInsecure, serverName)
	releaseDeviceKey(key)
	if revokeErr != nil {
		return fmt.Errorf("%w (the session just issued could not be revoked and ends at its expiry: %s)",
			cause, logging.SanitizeLogValue(revokeErr.Error()))
	}
	return cause
}

// revokeIssuedSession revokes the session rec describes with the key it is bound to.
func revokeIssuedSession(rec *sessionRecord, key *deviceKey, tlsInsecure bool, serverName string) error {
	cfg := sessionClientConfig(rec, key, tlsInsecure, serverName)
	// The record was not stored: nothing is written back for this client.
	cfg.OnTokenRenewed, cfg.OnClockOffset = nil, nil
	client, err := NewAPIClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), revokeIssuedTimeout)
	defer cancel()
	return client.RevokeSession(ctx, rec.SessionID)
}
