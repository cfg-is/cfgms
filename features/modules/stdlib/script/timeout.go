// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import "time"

const (
	// DefaultScriptTimeout is the execution timeout of a script that declares none.
	// The steward applies it to a script command that arrives without
	// timeout_seconds, and the controller sends it (and sizes the run's relay
	// grant) as the same value.
	DefaultScriptTimeout = 5 * time.Minute
	// MaxScriptTimeout caps the timeout of any script, on the controller and on
	// the steward.
	MaxScriptTimeout = 60 * time.Minute
)

// EffectiveScriptTimeout returns the one duration a script execution may run: the
// declared timeout, else DefaultScriptTimeout, never above MaxScriptTimeout. The
// controller sends it as timeout_seconds and uses it as the lifetime of the run's
// relay grant.
func EffectiveScriptTimeout(declared time.Duration) time.Duration {
	if declared <= 0 {
		return DefaultScriptTimeout
	}
	if declared > MaxScriptTimeout {
		return MaxScriptTimeout
	}
	return declared
}
