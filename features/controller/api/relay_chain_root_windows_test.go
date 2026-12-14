// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package api

import (
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

var (
	chainJobOnce sync.Once
	chainJob     windows.Handle
	chainJobErr  error
)

// chainScriptRoot returns the process the chain's relay serves: the test
// process, assigned once to a Job Object every process it starts afterwards
// joins, so the scripts it starts are members of the reported job. The job has
// no limits and is never terminated.
func chainScriptRoot(t *testing.T) script.StartedProcess {
	t.Helper()
	chainJobOnce.Do(func() {
		chainJob, chainJobErr = windows.CreateJobObject(nil, nil)
		if chainJobErr == nil {
			chainJobErr = windows.AssignProcessToJobObject(chainJob, windows.CurrentProcess())
		}
	})
	require.NoError(t, chainJobErr, "put the test process in a job")
	return script.StartedProcess{PID: os.Getpid(), Job: uintptr(chainJob)}
}
