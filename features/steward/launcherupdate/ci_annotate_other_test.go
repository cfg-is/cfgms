// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import "testing"

// ciReportOnFailure annotates failures only on the Windows CI legs
// (ci_annotate_windows_test.go), whose job logs are the hardest to reach.
// Elsewhere it does nothing, so tests built on every OS can call it.
func ciReportOnFailure(testing.TB) {}
