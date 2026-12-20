// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

//duplication:justified features/steward/launcherupdate/ci_annotate_windows_test.go -- test-only helper per package; Go test helpers cannot be shared across packages without a new exported package

// ciReportOnFailure prints a GitHub Actions error command naming the test when
// it ends failed, so the check run's annotations show which test failed
// and its first error line.
func ciReportOnFailure(t testing.TB) {
	t.Cleanup(func() {
		if t.Failed() {
			ciError(t.Name(), t.Name()+": failed")
		}
	})
}

// ciError prints msg as a GitHub Actions error command titled title, so it is
// readable from the check run's annotations where the job log is not. It does
// nothing outside GitHub Actions.
func ciError(title, msg string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	escape := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	fmt.Printf("::error title=%s::%s\n", strings.NewReplacer(":", "%3A", ",", "%2C").Replace(escape.Replace(title)), escape.Replace(msg))
}

// ciMask registers value as a secret with GitHub Actions (::add-mask::), so the
// runner prints *** for it in every later line of the job log. It does nothing
// outside GitHub Actions, and nothing for a value a log line could not mask
// (empty or multi-line).
func ciMask(value string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || value == "" || strings.ContainsAny(value, "\r\n") {
		return
	}
	fmt.Printf("::add-mask::%s\n", value)
}
