// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build unix

package cmd

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
)

// newCountingRenewalServer stands in for the controller: it counts every request
// and answers each with a valid 200 renewal response, so a renewal that is not
// refused before the request visibly reaches the controller.
func newCountingRenewalServer(t *testing.T, requests *atomic.Int32) *httptest.Server {
	t.Helper()
	certPEM, caPEM, serial := renewedCertResponse(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"certificate_pem":    certPEM,
				"ca_certificate_pem": caPEM,
				"serial_number":      serial,
				"expires_at":         time.Now().Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339),
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// linkBundle creates a symbolic link to bundleFilePath in the same directory,
// points the package-level bundlePath at it and returns the link path.
func linkBundle(t *testing.T, bundleFilePath string) string {
	t.Helper()
	link := filepath.Join(filepath.Dir(bundleFilePath), "link.bundle.yaml")
	require.NoError(t, os.Symlink(bundleFilePath, link))
	bundlePath = link
	return link
}

// TestCredentialRenewCmd_SymlinkBundleRefusedBeforeRequest asserts that a bundle
// path that is a symbolic link is refused before anything is sent: the controller
// revokes the old certificate when it answers, and the renewed bundle could not be
// saved through the link afterwards.
func TestCredentialRenewCmd_SymlinkBundleRefusedBeforeRequest(t *testing.T) {
	for _, tc := range []struct {
		name       string
		unattended bool
	}{
		{name: "interactive", unattended: false},
		{name: "unattended", unattended: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := newCountingRenewalServer(t, &requests)

			// 24h from now is inside the 30-day renewal window.
			bundleFilePath := setCredentialRenewFlags(t, srv.URL, time.Now().Add(24*time.Hour))
			credentialRenewUnattended = tc.unattended
			link := linkBundle(t, bundleFilePath)

			before, err := os.ReadFile(bundleFilePath)
			require.NoError(t, err)

			var runErr error
			captureStdout(t, func() {
				runErr = runCredentialRenew(credentialRenewCmd, nil)
			})

			require.Error(t, runErr)
			assert.True(t, errors.Is(runErr, certbundle.ErrSymlinkTarget), "error must wrap ErrSymlinkTarget: %v", runErr)
			assert.Contains(t, runErr.Error(), link)
			assert.Contains(t, runErr.Error(), "--bundle")
			assert.Contains(t, runErr.Error(), "CFGMS_ADMIN_BUNDLE")
			assert.Equal(t, int32(0), requests.Load(), "no request may reach the controller when the bundle cannot be saved")

			info, err := os.Lstat(link)
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link must still be a symbolic link")
			target, err := os.Readlink(link)
			require.NoError(t, err)
			assert.Equal(t, bundleFilePath, target)

			after, err := os.ReadFile(bundleFilePath)
			require.NoError(t, err)
			assert.Equal(t, before, after, "the bundle file must be unchanged")

			entries, err := os.ReadDir(filepath.Dir(bundleFilePath))
			require.NoError(t, err)
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			sort.Strings(names)
			assert.Equal(t, []string{filepath.Base(bundleFilePath), filepath.Base(link)}, names)
		})
	}
}

// TestCredentialRenewCmd_Unattended_NotYetDue_SymlinkBundle asserts that the
// not-yet-due --unattended path is unchanged for a bundle path that is a link:
// nothing to do, exit 0, no request.
func TestCredentialRenewCmd_Unattended_NotYetDue_SymlinkBundle(t *testing.T) {
	var requests atomic.Int32
	srv := newCountingRenewalServer(t, &requests)

	// 200 days from now is well outside the 30-day renewal window.
	bundleFilePath := setCredentialRenewFlags(t, srv.URL, time.Now().Add(200*24*time.Hour))
	credentialRenewUnattended = true
	linkBundle(t, bundleFilePath)

	// The error is checked after captureStdout has restored os.Stdout: a
	// require inside the closure would leave it redirected for later tests.
	var runErr error
	output := captureStdout(t, func() {
		runErr = runCredentialRenew(credentialRenewCmd, nil)
	})

	require.NoError(t, runErr)
	assert.Equal(t, int32(0), requests.Load(), "no renewal request may be made when the certificate is not yet due")
	assert.Contains(t, output, "not yet due")
}
