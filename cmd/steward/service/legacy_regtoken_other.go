// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !linux && !windows && !darwin

package service

// RemoveLegacyRegistrationToken has no service definition to rewrite on this
// platform: no release installed a service here.
func RemoveLegacyRegistrationToken() (LegacyTokenOutcome, error) {
	return LegacyTokenNoDefinition, nil
}
