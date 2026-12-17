// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// The Windows tests of this package run only on the native Windows CI legs.
// There, a failure is printed as a GitHub Actions error command as well as in
// the test output, so the check run's annotations name the failed test and
// its error.

// ciAnnotate prints msg as a workflow error command on GitHub Actions and does
// nothing elsewhere.
func ciAnnotate(t testing.TB, msg string) { ciCommand(t, "error", msg) }

// ciNotice prints msg as a workflow notice command on GitHub Actions, so an
// observation a passing test makes is readable from the check run's
// annotations.
func ciNotice(t testing.TB, msg string) { ciCommand(t, "notice", msg) }

func ciCommand(t testing.TB, level, msg string) {
	ciCommandLine(level, t.Name(), t.Name()+": "+msg)
}

// ciCommandLine prints a workflow command of level (error, notice) with
// title and msg on GitHub Actions and does nothing elsewhere.
func ciCommandLine(level, title, msg string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	escape := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	fmt.Printf("::%s title=%s::%s\n", level, escape.Replace(strings.NewReplacer(":", "%3A", ",", "%2C").Replace(title)), escape.Replace(msg))
}

// ciReported holds the tests ciReportOnFailure already registered.
var ciReported sync.Map

// ciReportOnFailure annotates the test's name when it ends failed. Calling it
// more than once for a test registers one report.
func ciReportOnFailure(t testing.TB) {
	if _, dup := ciReported.LoadOrStore(t, true); dup {
		return
	}
	t.Cleanup(func() {
		if t.Failed() {
			ciAnnotate(t, "failed")
		}
	})
}

// mustNoError is require.NoError that also annotates the error.
func mustNoError(t testing.TB, err error, msgAndArgs ...any) {
	t.Helper()
	if err != nil {
		ciAnnotate(t, fmt.Sprint(append([]any{err.Error(), " "}, msgAndArgs...)...))
	}
	require.NoError(t, err, msgAndArgs...)
}
