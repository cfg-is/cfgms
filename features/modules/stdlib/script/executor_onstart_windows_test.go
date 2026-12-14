// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package script

import (
	"context"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// TestExecute_OnStartReportsRootInJob_Windows verifies the OnStart hook is
// called once with the script's root process and a Job Object the root already
// belongs to when the hook runs.
func TestExecute_OnStartReportsRootInJob_Windows(t *testing.T) {
	isProcessInJob := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
	type report struct {
		p     StartedProcess
		inJob bool
		err   error
	}
	var reports []report
	e := NewExecutor(&ScriptConfig{Content: "echo hi\r\n", Shell: ShellCmd, Timeout: 30 * time.Second})
	e.SetOnStart(func(p StartedProcess) {
		r := report{p: p}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.PID)) //nolint:gosec // a live child pid
		if err != nil {
			r.err = err
		} else {
			var in int32
			ok, _, callErr := isProcessInJob.Call(uintptr(h), p.Job, uintptr(unsafe.Pointer(&in))) //nolint:gosec // Win32 output parameter
			if ok == 0 {
				r.err = callErr
			}
			r.inJob = in != 0
			_ = windows.CloseHandle(h)
		}
		reports = append(reports, r)
	})
	res, err := e.Execute(context.Background())
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode, res.Stderr)
	require.Len(t, reports, 1, "OnStart is called exactly once")
	require.NoError(t, reports[0].err)
	assert.Equal(t, res.PID, reports[0].p.PID)
	assert.NotZero(t, reports[0].p.Job, "the root process has a job")
	assert.True(t, reports[0].inJob, "the root process is in the reported job when the hook runs")
}
