// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package service

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoveLegacyRegistrationToken_DarwinRewritesFloorPlist(t *testing.T) {
	path := writeDefinition(t, "com.cfgms.steward.plist",
		floorLaunchdPlist("--regtoken "+legacyTestToken+" --controller-url https://ctrl.example.com:8443"), 0o644)
	saved := legacyPlistPath
	legacyPlistPath = path
	t.Cleanup(func() { legacyPlistPath = saved })

	outcome, err := RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenRemoved, outcome)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, floorLaunchdPlist("--regtoken "+LegacyTokenPlaceholder+" --controller-url https://ctrl.example.com:8443"), string(data))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "the plist keeps the mode launchd loaded it with")

	outcome, err = RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenAlreadyRemoved, outcome)
}

func TestRemoveLegacyRegistrationToken_DarwinCurrentPlistUntouched(t *testing.T) {
	plist := generateLaunchdPlist("/etc/cfgms/registration-token", "https://ctrl.example.com:8443")
	path := writeDefinition(t, "com.cfgms.steward.plist", plist, 0o600)
	saved := legacyPlistPath
	legacyPlistPath = path
	t.Cleanup(func() { legacyPlistPath = saved })

	outcome, err := RemoveLegacyRegistrationToken()
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenNone, outcome)
}

func TestLegacyPlistPathIsTheInstalledPlist(t *testing.T) {
	assert.Equal(t, "/Library/LaunchDaemons/com.cfgms.steward.plist", darwinPlistPath)
	assert.Equal(t, darwinPlistPath, legacyPlistPath)
}
