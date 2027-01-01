// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import "testing"

// requireSequential marks a test that changes state the whole test process shares.
// The testing package panics when one test uses both Setenv and Parallel, in either
// order, so such a test fails at once if it is made parallel.
func requireSequential(t *testing.T) {
	t.Helper()
	t.Setenv("CFGMS_TEST_SEQUENTIAL", "1")
}

// RequireSequential is requireSequential for the tests of package api_test.
var RequireSequential = requireSequential
