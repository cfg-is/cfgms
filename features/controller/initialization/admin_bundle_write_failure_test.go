// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package initialization

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// TestRun_BundleWriteFailureRevokesTheCertificate verifies that a first boot
// whose system admin bundle cannot be written fails, leaves no live credential
// and does not record the bundle as issued.
//
// The bundle file name is longer than a file system allows, so bundle.Write
// fails on every platform and for every user, root included. The directory is
// writable: only the order in issueAdminBundle keeps the marker from being
// written there.
func TestRun_BundleWriteFailureRevokesTheCertificate(t *testing.T) {
	root := controllerDataRoot(t)
	bundlePath := filepath.Join(root, strings.Repeat("n", 300)+".bundle.yaml")
	cfg := makeTestConfig(t, root, filepath.Join(root, "ca"), bundlePath)

	result, err := Run(cfg, logging.NewNoopLogger())

	require.ErrorContains(t, err, "failed to write admin bundle")
	assert.Nil(t, result)
	assert.False(t, isBundleMarkerPresent(bundlePath), "the bundle must not be recorded as issued")

	// The account binding names the serial that was issued for the bundle. A
	// fresh manager reads the revocation that Run persisted.
	serials := boundSerials(t, accountRecord(t, cfg, systemAdminUsername))
	require.Len(t, serials, 1, "one certificate was issued for the failed bundle")
	fresh, err := loadCertManager(cfg)
	require.NoError(t, err)
	issued, err := fresh.GetCertificateByCommonName(systemAdminUsername)
	require.NoError(t, err)
	require.Len(t, issued, 1, "no other system admin certificate may exist")
	assert.Equal(t, serials[0], issued[0].SerialNumber)
	revoked, err := fresh.IsRevoked(serials[0])
	require.NoError(t, err)
	assert.True(t, revoked, "the undelivered certificate must be revoked")
}
