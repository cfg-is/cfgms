// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import "testing"

// ciReportOnFailure and ciAnnotate annotate failures only on the Windows CI
// legs (ci_annotate_windows_test.go), whose job logs are the hardest to
// reach. Elsewhere they do nothing, so tests built on every OS can call them.
func ciReportOnFailure(testing.TB) {}

func ciAnnotate(testing.TB, string) {}
