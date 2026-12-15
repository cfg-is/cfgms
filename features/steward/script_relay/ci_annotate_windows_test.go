// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package scriptrelay

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

//duplication:justified features/steward/launcherupdate/ci_annotate_windows_test.go -- test-only helper per package; Go test helpers cannot be shared across packages without a new exported package

// ciReportOnFailure prints a GitHub Actions error command naming the test when
// it ends failed, so the check run's annotations show which Windows test failed
// and its first error line.
func ciReportOnFailure(t testing.TB) {
	t.Cleanup(func() {
		if !t.Failed() || os.Getenv("GITHUB_ACTIONS") != "true" {
			return
		}
		escape := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
		name := escape.Replace(t.Name())
		fmt.Printf("::error title=%s::%s\n", strings.NewReplacer(":", "%3A", ",", "%2C").Replace(name), name+": failed")
	})
}
