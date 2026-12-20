// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"errors"
	"os"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/version"
)

// Floor-installed service definitions.
//
// Release v0.10.5 (the floor) installed the service to run the launcher with
// --child-args "--regtoken TOKEN [--controller-url U]". The current launcher
// drops that pair, but a v0.10.5 launcher still passes it to a steward binary
// that was upgraded under it. The root command therefore accepts a hidden
// --regtoken: with a stored identity the value is ignored, without one the
// steward refuses it and names --regtoken-file. The value is never used or
// logged. install does not accept --regtoken.
//
// A registered, launcher-managed steward also rewrites the installed service
// definition so the value becomes service.LegacyTokenPlaceholder
// (service.RemoveLegacyRegistrationToken).

// legacyTokenFlagName is the hidden root flag a floor-installed definition passes.
const legacyTokenFlagName = "regtoken"

// rejectedTokenFlag is the removed flag as it appears in a pflag error; use --regtoken-file.
const rejectedTokenFlag = "--" + legacyTokenFlagName // use --regtoken-file

// errLegacyTokenFlag refuses --regtoken where its value would be needed. It
// never echoes the value.
var errLegacyTokenFlag = errors.New("--regtoken is not supported: pass the token in a root-only file with --regtoken-file PATH")

// regtokenFlagError turns pflag's unknown-flag error for --regtoken (on a
// subcommand such as install, where it is not defined) into errLegacyTokenFlag.
func regtokenFlagError(_ *cobra.Command, err error) error {
	if err != nil && err.Error() == "unknown flag: "+rejectedTokenFlag {
		return errLegacyTokenFlag
	}
	return err
}

// addLegacyTokenFlag adds the hidden --regtoken flag to the root command. Its
// value is parsed and discarded: nothing reads it.
func addLegacyTokenFlag(root *cobra.Command) {
	var discarded string
	root.Flags().StringVar(&discarded, legacyTokenFlagName, "", "removed: use --regtoken-file")
	_ = root.Flags().MarkHidden(legacyTokenFlagName)
}

// legacyTokenIgnoredMessage is logged when --regtoken is ignored; never with the value.
const legacyTokenIgnoredMessage = "Ignoring the legacy --regtoken argument (value not logged); the steward starts on its stored identity"

// checkLegacyTokenFlag reports whether --regtoken was given. It is accepted
// (and ignored) only for a steward that holds a stored identity and was not
// also given --regtoken-file; otherwise errLegacyTokenFlag is returned.
func checkLegacyTokenFlag(cmd *cobra.Command, regTokenFile string, logger logging.Logger) (bool, error) {
	if !cmd.Flags().Changed(legacyTokenFlagName) {
		return false, nil
	}
	if regTokenFile != "" || !hasStoredIdentity() {
		return true, errLegacyTokenFlag
	}
	logger.Warn(legacyTokenIgnoredMessage, "operation", "legacy_regtoken_ignored")
	return true, nil
}

// launcherChild reports whether a current launcher started this process as its
// steward child. main sets it from consumeLauncherChildMarker before anything
// else runs; tests set it directly.
var launcherChild bool

// consumeLauncherChildMarker reads version.EnvStewardLauncherChild, which the
// launcher sets on the steward it starts, and removes it from this process's
// environment at once so no script, installer or other process the steward
// starts inherits it (version.EnvStewardLauncherManaged is inherited by them).
// It reports true only for the value "1" and only when the variable could be
// removed: a marker that would leak to children is not trusted.
func consumeLauncherChildMarker() bool {
	child := os.Getenv(version.EnvStewardLauncherChild) == "1"
	if err := os.Unsetenv(version.EnvStewardLauncherChild); err != nil {
		return false
	}
	return child
}

// launcherManaged reports whether a launcher supervises this steward: the
// launcher sets version.EnvStewardLauncherManaged on its child.
func launcherManaged() bool {
	return os.Getenv(version.EnvStewardLauncherManaged) == "1"
}

// removeLegacyRegistrationToken rewrites the installed service definition;
// tests replace it so they never touch the host's service definition.
var removeLegacyRegistrationToken = service.RemoveLegacyRegistrationToken

// startLegacyTokenRemoval rewrites a floor-installed service definition in the
// background for a launcher-managed steward with a stored identity, and
// reports whether it started. It never delays the start: even the identity
// check runs in the background.
func startLegacyTokenRemoval(logger logging.Logger) bool {
	if !launcherManaged() {
		return false
	}
	go removeLegacyTokenAtStart(logger)
	return true
}

// removeLegacyTokenAtStart runs the rewrite when a stored identity exists and
// logs the outcome. A failure is logged, never fatal. Without a stored identity
// the definition is left alone: the steward may still need its token.
func removeLegacyTokenAtStart(logger logging.Logger) {
	if !hasStoredIdentity() {
		return
	}
	outcome, err := removeLegacyRegistrationToken()
	if err != nil {
		logger.Warn("Could not remove the registration token from the service definition",
			"operation", "legacy_regtoken_removal", "outcome", string(outcome),
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	switch outcome {
	case service.LegacyTokenRemoved:
		logger.Info("Replaced the registration token in the service definition with a placeholder",
			"operation", "legacy_regtoken_removal", "outcome", string(outcome))
	case service.LegacyTokenReloaded:
		logger.Info("Reloaded the service definition that already held the registration token placeholder",
			"operation", "legacy_regtoken_removal", "outcome", string(outcome))
	case service.LegacyTokenUnrecognized:
		logger.Warn("The service definition holds --regtoken in a form the steward does not rewrite; left unchanged",
			"operation", "legacy_regtoken_removal", "outcome", string(outcome))
	default:
		logger.Debug("No registration token to remove from the service definition",
			"operation", "legacy_regtoken_removal", "outcome", string(outcome))
	}
}
