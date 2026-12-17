// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The Windows TestMain is in helper_windows_test.go: it also dispatches the
// helper programs the Windows real-mechanism tests run.

//go:build !windows

package launcherupdate

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(runWithBinDir(m)) }
