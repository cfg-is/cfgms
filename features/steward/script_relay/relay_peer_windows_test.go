// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// TestNewProcessRoot_RequiresJob proves a run without a Job Object cannot be
// recorded, so its relay refuses every connection.
func TestNewProcessRoot_RequiresJob(t *testing.T) {
	_, err := newProcessRoot(script.StartedProcess{PID: 4242}, -1)
	assert.ErrorIs(t, err, errNoJob)

	_, err = isProcessInJob(windows.CurrentProcess(), 0)
	assert.ErrorIs(t, err, errNoJob, "a NULL job would ask about any job")
}

// TestProcessRoot_JobMembership proves the job check on real handles: the test
// process is not a member of a fresh job, and the duplicated handle is the
// relay's own (closing the original does not invalidate it).
func TestProcessRoot_JobMembership(t *testing.T) {
	job, err := windows.CreateJobObject(nil, nil)
	require.NoError(t, err)
	root, err := newProcessRoot(script.StartedProcess{PID: 1, Job: uintptr(job)}, -1)
	require.NoError(t, err)
	defer root.close()
	require.NoError(t, windows.CloseHandle(job))

	in, err := isProcessInJob(windows.CurrentProcess(), root.job)
	require.NoError(t, err)
	assert.False(t, in, "the test process is not in the run's job")
}

// TestRelay_NoJobRefusesAll proves a relay whose run reported no job refuses
// the test process dialing its pipe: nothing is published.
func TestRelay_NoJobRefusesAll(t *testing.T) {
	published := 0
	r, err := NewRelay("exec-nojob", "steward-1", nil, func(context.Context, *cpTypes.Event) { published++ }, logging.NewNoopLogger())
	require.NoError(t, err)
	r.Start(context.Background())
	defer r.Stop()
	r.ScriptStarted(script.StartedProcess{PID: 4242})

	requireRefusedPipe(t, r.SocketPath())
	assert.Zero(t, published)
}
