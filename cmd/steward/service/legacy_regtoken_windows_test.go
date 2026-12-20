// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package service

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestRewriteServiceCommandLineLegacyToken: the SCM binary path of a
// floor-installed service is split, rewritten and joined back in the form
// CreateService wrote it, with only the token value changed.
func TestRewriteServiceCommandLineLegacyToken(t *testing.T) {
	compose := func(childArgs string) string {
		return windows.ComposeCommandLine(append([]string{windowsLauncherPath}, floorSCMArgv(childArgs)...))
	}
	for _, tc := range childArgsCases {
		t.Run(tc.name, func(t *testing.T) {
			got, outcome := rewriteServiceCommandLineLegacyToken(compose(tc.in))
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, compose(tc.want), got)
			assert.NotContains(t, got, legacyTestToken)
		})
	}
}

// TestRemoveLegacyTokenFromService rewrites a throwaway service registered with
// the v0.10.5 arguments in the real SCM, then checks a second run writes nothing.
func TestRemoveLegacyTokenFromService(t *testing.T) {
	requireElevatedToken(t, "creating and changing a service needs Administrator")
	scm, err := mgr.Connect()
	require.NoError(t, err)
	defer func() { _ = scm.Disconnect() }()

	name := fmt.Sprintf("CFGMSLegacyTokenTest_%d", os.Getpid())
	childArgs := "--regtoken " + legacyTestToken + " --controller-url https://ctrl.example.com:8443"
	s, err := scm.CreateService(name, windowsLauncherPath,
		mgr.Config{StartType: mgr.StartManual, DisplayName: windowsDisplayName, Description: windowsDescription},
		floorSCMArgv(childArgs)...)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = s.Delete()
		_ = s.Close()
	})

	outcome, err := removeLegacyTokenFromService(name)
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenRemoved, outcome)

	cfg, err := s.Config()
	require.NoError(t, err)
	assert.NotContains(t, cfg.BinaryPathName, legacyTestToken)
	argv, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	require.NoError(t, err)
	assert.Equal(t, append([]string{windowsLauncherPath}, floorSCMArgv(
		"--regtoken "+LegacyTokenPlaceholder+" --controller-url https://ctrl.example.com:8443")...), argv)
	assert.Equal(t, windowsDescription, cfg.Description, "the rest of the configuration is kept")
	assert.Equal(t, uint32(mgr.StartManual), cfg.StartType)

	outcome, err = removeLegacyTokenFromService(name)
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenAlreadyRemoved, outcome, "a second run writes nothing")
}

// TestRemoveLegacyTokenFromService_Missing: no registered service is not an error.
func TestRemoveLegacyTokenFromService_Missing(t *testing.T) {
	requireElevatedToken(t, "opening a service by name needs a service control manager connection")
	outcome, err := removeLegacyTokenFromService(fmt.Sprintf("CFGMSLegacyTokenMissing_%d", os.Getpid()))
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenNoDefinition, outcome)
}
