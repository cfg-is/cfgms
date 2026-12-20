// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration/identity"
	"github.com/cfgis/cfgms/pkg/version"
)

// legacyFlagSecret stands in for the token a floor-installed service
// definition passes with --regtoken.
const legacyFlagSecret = "tok_floor_5ecre7"

// useCertStoreDir points the steward's identity store at a new temp directory,
// holding a stored identity when withIdentity is set.
func useCertStoreDir(t *testing.T, withIdentity bool) string {
	t.Helper()
	dir := t.TempDir()
	prev := certStoreDirResolver
	certStoreDirResolver = func() string { return dir }
	t.Cleanup(func() { certStoreDirResolver = prev })
	if withIdentity {
		require.NoError(t, saveIdentity(dir, advertiseTestIdentity("ctrl.example.com:4433")))
		require.True(t, hasStoredIdentity())
	}
	return dir
}

// setLauncherManaged sets or clears the marker the launcher puts on its child.
func setLauncherManaged(t *testing.T, managed bool) {
	t.Helper()
	if managed {
		t.Setenv(version.EnvStewardLauncherManaged, "1")
	} else {
		t.Setenv(version.EnvStewardLauncherManaged, "")
	}
}

// legacyFlagForms are the two forms a floor-installed definition may pass.
var legacyFlagForms = [][]string{
	{"--regtoken", legacyFlagSecret},
	{"--regtoken=" + legacyFlagSecret},
}

// TestRootCommand_LegacyRegtokenIgnoredWithStoredIdentity: a v0.10.5 launcher
// passes --regtoken to an upgraded steward. With a stored identity the steward
// starts with no token, whether or not a launcher supervises it.
func TestRootCommand_LegacyRegtokenIgnoredWithStoredIdentity(t *testing.T) {
	useCertStoreDir(t, true)
	for _, managed := range []bool{true, false} {
		for _, form := range legacyFlagForms {
			args := append(append([]string{}, form...), "--controller-url", "https://ctrl.example.com:8443")
			t.Run(fmt.Sprintf("managed=%v %s", managed, form[0]), func(t *testing.T) {
				setLauncherManaged(t, managed)
				token, started, err := runRootWithSeam(t, args...)
				require.NoError(t, err)
				assert.True(t, started, "the steward starts on its stored identity")
				assert.Empty(t, token, "the --regtoken value is never used")
			})
		}
	}
}

// TestRootCommand_LegacyRegtokenRefusedWithoutStoredIdentity: without a stored
// identity the value would be needed, so --regtoken is refused and names
// --regtoken-file.
func TestRootCommand_LegacyRegtokenRefusedWithoutStoredIdentity(t *testing.T) {
	useCertStoreDir(t, false)
	for _, managed := range []bool{true, false} {
		for _, form := range legacyFlagForms {
			t.Run(fmt.Sprintf("managed=%v %s", managed, form[0]), func(t *testing.T) {
				setLauncherManaged(t, managed)
				_, started, err := runRootWithSeam(t, form...)
				require.Error(t, err)
				assert.False(t, started)
				assert.Contains(t, err.Error(), "--regtoken-file")
				assert.NotContains(t, err.Error(), legacyFlagSecret)
			})
		}
	}
}

// TestRootCommand_LegacyRegtokenWithTokenFileRefused: --regtoken beside
// --regtoken-file is refused even with a stored identity.
func TestRootCommand_LegacyRegtokenWithTokenFileRefused(t *testing.T) {
	useCertStoreDir(t, true)
	_, started, err := runRootWithSeam(t, "--regtoken", legacyFlagSecret, "--regtoken-file", "/nonexistent/token")
	require.ErrorIs(t, err, errLegacyTokenFlag)
	assert.False(t, started)
	assert.NotContains(t, err.Error(), legacyFlagSecret)
}

// TestInstallCommand_RefusesLegacyRegtokenWithStoredIdentity: install never
// accepts --regtoken, even on a registered host.
func TestInstallCommand_RefusesLegacyRegtokenWithStoredIdentity(t *testing.T) {
	useCertStoreDir(t, true)
	for _, form := range legacyFlagForms {
		root := buildRootCommand()
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs(append([]string{"install"}, form...))
		err := root.Execute()
		require.ErrorIs(t, err, errLegacyTokenFlag)
		assert.NotContains(t, err.Error(), legacyFlagSecret)
	}
}

// TestRootCommand_LegacyRegtokenHiddenFromHelp: the accepted flag is not offered.
func TestRootCommand_LegacyRegtokenHiddenFromHelp(t *testing.T) {
	root := buildRootCommand()
	flag := root.Flags().Lookup(legacyTokenFlagName)
	require.NotNil(t, flag)
	assert.True(t, flag.Hidden)
	assert.NotContains(t, root.UsageString(), "--regtoken ")
}

// setLauncherChild sets launcherChild, the marker a current launcher puts on
// the steward it starts, for the test.
func setLauncherChild(t *testing.T, child bool) {
	t.Helper()
	prev := launcherChild
	launcherChild = child
	t.Cleanup(func() { launcherChild = prev })
}

// useInteractiveSeam replaces interactive mode with a recorder and returns
// whether it ran.
func useInteractiveSeam(t *testing.T) *bool {
	t.Helper()
	ran := new(bool)
	prev := rootRunInteractive
	rootRunInteractive = func() error { *ran = true; return nil }
	t.Cleanup(func() { rootRunInteractive = prev })
	return ran
}

// TestRootCommand_LauncherChildWithoutFlagsRunsAsService: once the launcher
// drops the legacy pair, a floor-installed definition may leave the steward no
// flags (or only --controller-url). The steward a current launcher started
// then runs as a service steward instead of prompting for a token.
func TestRootCommand_LauncherChildWithoutFlagsRunsAsService(t *testing.T) {
	useCertStoreDir(t, true)
	setLauncherManaged(t, true)
	setLauncherChild(t, true)
	interactive := useInteractiveSeam(t)
	for _, args := range [][]string{nil, {"--controller-url", "https://ctrl.example.com:8443"}} {
		token, started, err := runRootWithSeam(t, args...)
		require.NoError(t, err, "args %q", args)
		assert.True(t, started, "args %q: the launcher's steward child must not enter interactive mode", args)
		assert.Empty(t, token)
	}
	assert.False(t, *interactive)
}

// TestRootCommand_LauncherManagedOnlyWithoutFlagsIsInteractive:
// CFGMS_STEWARD_LAUNCHER_MANAGED is inherited by everything the steward runs
// (a script, a package installer). A cfgms-steward such a child starts with no
// flags has only that variable, not the launcher's child marker, so it enters
// interactive mode as before and never starts a second steward.
func TestRootCommand_LauncherManagedOnlyWithoutFlagsIsInteractive(t *testing.T) {
	useCertStoreDir(t, true)
	setLauncherManaged(t, true)
	setLauncherChild(t, false)
	interactive := useInteractiveSeam(t)

	_, started, err := runRootWithSeam(t)
	require.NoError(t, err)
	assert.True(t, *interactive, "no launcher child marker: interactive mode")
	assert.False(t, started, "a second steward must not start")
}

// TestConsumeLauncherChildMarker: the marker is read once and removed from the
// environment at once, so no process the steward starts inherits it.
func TestConsumeLauncherChildMarker(t *testing.T) {
	for value, want := range map[string]bool{"1": true, "0": false, "": false, "true": false} {
		t.Setenv(version.EnvStewardLauncherChild, value)
		assert.Equal(t, want, consumeLauncherChildMarker(), "%s=%q", version.EnvStewardLauncherChild, value)
		_, present := os.LookupEnv(version.EnvStewardLauncherChild)
		assert.False(t, present, "%s=%q stays in the environment", version.EnvStewardLauncherChild, value)
	}
	assert.False(t, consumeLauncherChildMarker(), "a second read finds no marker")
}

// TestCheckLegacyTokenFlag_LogsWithoutValue: the ignored value is never logged.
func TestCheckLegacyTokenFlag_LogsWithoutValue(t *testing.T) {
	useCertStoreDir(t, true)
	for _, form := range legacyFlagForms {
		cmd := &cobra.Command{Use: "t", RunE: func(*cobra.Command, []string) error { return nil }}
		addLegacyTokenFlag(cmd)
		require.NoError(t, cmd.ParseFlags(form))

		logger := logging.NewCapturingLogger()
		given, err := checkLegacyTokenFlag(cmd, "", logger)
		require.NoError(t, err)
		assert.True(t, given)
		_, logged := logger.FindWarn(legacyTokenIgnoredMessage)
		assert.True(t, logged, "the ignored flag is logged")
		assert.NotContains(t, fmt.Sprint(logger.WarnMessages, logger.WarnEntries), legacyFlagSecret)
	}
}

// useLegacyTokenRemoval replaces the service definition rewrite with a recorder
// returning outcome and err, so no test touches the host's service definition.
func useLegacyTokenRemoval(t *testing.T, outcome service.LegacyTokenOutcome, err error) <-chan struct{} {
	t.Helper()
	called := make(chan struct{}, 4)
	prev := removeLegacyRegistrationToken
	removeLegacyRegistrationToken = func() (service.LegacyTokenOutcome, error) {
		called <- struct{}{}
		return outcome, err
	}
	t.Cleanup(func() { removeLegacyRegistrationToken = prev })
	return called
}

// TestStartLegacyTokenRemoval_LauncherManagedWithIdentity: a registered,
// launcher-managed steward rewrites the definition in the background.
func TestStartLegacyTokenRemoval_LauncherManagedWithIdentity(t *testing.T) {
	useCertStoreDir(t, true)
	setLauncherManaged(t, true)
	called := useLegacyTokenRemoval(t, service.LegacyTokenRemoved, nil)

	require.True(t, startLegacyTokenRemoval(logging.NewCapturingLogger()))
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("the service definition rewrite never ran")
	}
}

// TestStartLegacyTokenRemoval_NotLauncherManaged: a steward no launcher
// supervises has no floor service definition to rewrite.
func TestStartLegacyTokenRemoval_NotLauncherManaged(t *testing.T) {
	useCertStoreDir(t, true)
	setLauncherManaged(t, false)
	called := useLegacyTokenRemoval(t, service.LegacyTokenRemoved, nil)

	assert.False(t, startLegacyTokenRemoval(logging.NewCapturingLogger()))
	assert.Empty(t, called)
}

// TestRemoveLegacyTokenAtStart_NeedsStoredIdentity: without a stored identity
// the steward may still need its token, so the definition is left alone.
func TestRemoveLegacyTokenAtStart_NeedsStoredIdentity(t *testing.T) {
	useCertStoreDir(t, false)
	called := useLegacyTokenRemoval(t, service.LegacyTokenRemoved, nil)

	removeLegacyTokenAtStart(logging.NewCapturingLogger())
	assert.Empty(t, called)
}

// TestRemoveLegacyTokenAtStart_LogsOutcome: each outcome is logged, and a
// failure is logged as a warning with the sanitized error.
func TestRemoveLegacyTokenAtStart_LogsOutcome(t *testing.T) {
	useCertStoreDir(t, true)
	for _, tc := range []struct {
		outcome service.LegacyTokenOutcome
		err     error
		find    func(*logging.CapturingLogger) (logging.LogEntry, bool)
	}{
		{service.LegacyTokenRemoved, nil, func(l *logging.CapturingLogger) (logging.LogEntry, bool) {
			return l.FindInfo("Replaced the registration token in the service definition with a placeholder")
		}},
		{service.LegacyTokenReloaded, nil, func(l *logging.CapturingLogger) (logging.LogEntry, bool) {
			return l.FindInfo("Reloaded the service definition that already held the registration token placeholder")
		}},
		{service.LegacyTokenUnrecognized, nil, func(l *logging.CapturingLogger) (logging.LogEntry, bool) {
			return l.FindWarn("The service definition holds --regtoken in a form the steward does not rewrite; left unchanged")
		}},
		{service.LegacyTokenNone, nil, func(l *logging.CapturingLogger) (logging.LogEntry, bool) {
			return l.FindDebug("No registration token to remove from the service definition")
		}},
		{service.LegacyTokenRemoved, errors.New("systemd did not reload\nforged line"), func(l *logging.CapturingLogger) (logging.LogEntry, bool) {
			return l.FindWarn("Could not remove the registration token from the service definition")
		}},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			useLegacyTokenRemoval(t, tc.outcome, tc.err)
			logger := logging.NewCapturingLogger()
			removeLegacyTokenAtStart(logger)
			entry, ok := tc.find(logger)
			require.True(t, ok)
			assert.Equal(t, string(tc.outcome), entry["outcome"])
			if tc.err != nil {
				assert.NotContains(t, entry["error"], "\n", "the error is sanitized")
			}
		})
	}
}

// TestRunRootCommand_LegacyTokenDoesNotReachRegistration: the run seam sees no
// token when --regtoken is the only token argument on a registered host.
func TestRunRootCommand_LegacyTokenDoesNotReachRegistration(t *testing.T) {
	useCertStoreDir(t, true)
	setLauncherManaged(t, true)
	var got []string
	prev := rootRunSteward
	rootRunSteward = func(_ context.Context, token, _, _ string) error {
		got = append(got, token)
		return nil
	}
	t.Cleanup(func() { rootRunSteward = prev })

	root := buildRootCommand()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"--regtoken", legacyFlagSecret})
	require.NoError(t, root.Execute())
	assert.Equal(t, []string{""}, got)
}

// runStewardInternalRecordingOrder runs runStewardInternal briefly for a
// registered, launcher-managed steward whose data directory check returns
// dirErr, and returns the order in which the data directory check and the
// legacy token removal ran. With wantRemoval it waits for the removal, which
// runs in the background, before it returns.
func runStewardInternalRecordingOrder(t *testing.T, dirErr error, wantRemoval bool) []string {
	t.Helper()
	t.Setenv("CFGMS_LOG_DIR", t.TempDir())
	newStoredIdentityFixture(t, "127.0.0.1:4433")
	setLauncherManaged(t, true)
	resetStartupReasons(t)

	var mu sync.Mutex
	var order []string
	record := func(step string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, step)
	}
	prevCheck := dataDirCheck
	dataDirCheck = func(logging.Logger) error { record("data-dir-check"); return dirErr }
	t.Cleanup(func() { dataDirCheck = prevCheck })
	prevRemoval := removeLegacyRegistrationToken
	removeLegacyRegistrationToken = func() (service.LegacyTokenOutcome, error) {
		record("legacy-token-removal")
		return service.LegacyTokenNone, nil
	}
	t.Cleanup(func() { removeLegacyRegistrationToken = prevRemoval })

	cf := connectFuncT(func(context.Context, string, string, TrustSource, string,
		identity.KeyStore, bool, logging.Logger) (*client.TransportClient, error) {
		return nil, errors.New("controller unreachable")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	require.NoError(t, runStewardInternal(ctx, "", "", "", cf))

	snapshot := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), order...)
	}
	if wantRemoval {
		require.Eventually(t, func() bool {
			for _, step := range snapshot() {
				if step == "legacy-token-removal" {
					return true
				}
			}
			return false
		}, 10*time.Second, 10*time.Millisecond, "a registered, launcher-managed steward removes the token")
	}
	return snapshot()
}

// TestRunStewardInternal_LegacyTokenRemovalAfterDataDirCheck: the removal reads
// the stored identity from the data directory, so it starts only once the data
// directory check (the Windows lockdown) has completed.
func TestRunStewardInternal_LegacyTokenRemovalAfterDataDirCheck(t *testing.T) {
	order := runStewardInternalRecordingOrder(t, nil, true)
	assert.Equal(t, []string{"data-dir-check", "legacy-token-removal"}, order[:2],
		"the data directory check completes before the removal starts")
}

// TestRunStewardInternal_NoLegacyTokenRemovalAfterFailedDataDirCheck: a refused
// data directory is never read, so the removal does not run.
func TestRunStewardInternal_NoLegacyTokenRemovalAfterFailedDataDirCheck(t *testing.T) {
	order := runStewardInternalRecordingOrder(t, errors.New("data directory is not secure"), false)
	assert.NotContains(t, order, "legacy-token-removal")
}
