// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build !windows

package api

import (
	"os"
	"testing"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// chainScriptRoot returns the process the chain's relay serves: the test
// process, so the scripts it starts are descendants of the reported root.
func chainScriptRoot(t *testing.T) script.StartedProcess {
	t.Helper()
	return script.StartedProcess{PID: os.Getpid()}
}
