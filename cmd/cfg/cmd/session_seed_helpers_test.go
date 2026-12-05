// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
)

// The helpers in this file seed and clear stored records and build bundle clients
// for tests. Production code stores a session only together with its device key
// (storeBoundSession), so a record with no key can be written only from here: tests
// use it for records that predate key binding and for web-record fixtures.

// storeSessionToken writes rec under the person's session key with no device key.
func storeSessionToken(rec *sessionRecord) error {
	return storeSessionRecord(sessionTokenKey, rec)
}

// deleteSessionToken removes the active session record from the OS keychain.
// Returns nil when the key is not present (idempotent).
func deleteSessionToken() error {
	return deleteSessionRecord(sessionTokenKey)
}

// newClientFromBundleData builds an mTLS-capable APIClient from a parsed Bundle struct.
// apiURL overrides bundle.ControllerURL when non-empty.
// tlsInsecure skips server certificate verification (development only; prints a warning banner).
// serverName overrides the TLS server name for certificate verification; when empty, the
// hostname from apiURL is used.
func newClientFromBundleData(b *certbundle.Bundle, apiURL string, tlsInsecure bool, serverName string) (*APIClient, error) {
	return NewAPIClient(newBundleClientConfig(b, apiURL, tlsInsecure, serverName))
}
