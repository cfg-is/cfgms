// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

func TestRunStore_CreateGrantNeverRevivesAnEndedGrant(t *testing.T) {
	store := newTestRunStore(t)
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, time.Hour))
	require.NoError(t, store.EndGrant("dev-1", "exec-1"))

	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, time.Hour))
	_, err := store.LookupGrant("dev-1", "exec-1")
	assert.ErrorIs(t, err, ErrGrantConsumed, "a completion end is never cleared by a re-create")
	require.NoError(t, store.CreateExecutionGrant("dev-2", "tenant-2", "exec-1", []string{"runs:write"}, time.Hour))
	_, err = store.LookupGrant("dev-2", "exec-1")
	assert.ErrorIs(t, err, ErrGrantNotFound, "a re-create never moves the grant to another device")
}

func TestRunStore_CreateGrantKeepsTheExpiryOfALiveGrant(t *testing.T) {
	store := newTestRunStore(t)
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 5*time.Minute))
	first, err := store.LookupGrant("dev-1", "exec-1")
	require.NoError(t, err)

	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read", "runs:write"}, 50*time.Minute))
	g, err := store.LookupGrant("dev-1", "exec-1")
	require.NoError(t, err)
	assert.True(t, first.CreatedAt.Equal(g.CreatedAt), "a re-create keeps created_at")
	assert.True(t, first.ExpiresAt.Equal(g.ExpiresAt), "a re-create never extends a live grant")
	assert.Equal(t, []string{"runs:read"}, g.Scope, "a re-create never widens a live grant")
}

func TestRunStore_FailedSendEndIsRevivedWithinTheScriptTimeoutCap(t *testing.T) {
	store := newTestRunStore(t)
	now := time.Now().UTC()
	firstCreated := now.Add(-50 * time.Minute)
	require.NoError(t, store.createExecutionGrantAt(firstCreated, "dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 5*time.Minute, scriptmodule.MaxScriptTimeout))
	require.NoError(t, store.EndGrantAfterFailedSend("dev-1", "exec-1"))
	_, err := store.LookupGrant("dev-1", "exec-1")
	require.ErrorIs(t, err, ErrGrantConsumed, "a failed send ends the grant")

	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 30*time.Minute))
	g, err := store.LookupGrant("dev-1", "exec-1")
	require.NoError(t, err, "the re-send revives a grant ended by a failed send")
	assert.WithinDuration(t, firstCreated, g.CreatedAt, time.Second, "the first created_at is kept")
	assert.WithinDuration(t, firstCreated.Add(scriptmodule.MaxScriptTimeout), g.ExpiresAt, time.Second,
		"repeated failed sends never stretch access past the script timeout cap from the first creation")

	// A failed send followed by a cancel stays ended.
	require.NoError(t, store.EndGrantAfterFailedSend("dev-1", "exec-1"))
	require.NoError(t, store.EndGrant("dev-1", "exec-1"))
	require.NoError(t, store.EndGrantAfterFailedSend("dev-1", "exec-1"))
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, 30*time.Minute))
	_, err = store.LookupGrant("dev-1", "exec-1")
	assert.ErrorIs(t, err, ErrGrantConsumed, "an EndGrant end overrides a failed-send end for good")
}

func TestRunStore_EndGrantIsBoundToTheDevice(t *testing.T) {
	store := newTestRunStore(t)
	require.NoError(t, store.CreateExecutionGrant("dev-1", "tenant-1", "exec-1", []string{"runs:read"}, time.Hour))
	require.NoError(t, store.EndGrant("dev-other", "exec-1"))
	_, err := store.LookupGrant("dev-1", "exec-1")
	assert.NoError(t, err, "another device cannot end the grant")
	require.NoError(t, store.EndGrant("dev-1", "exec-1"))
	_, err = store.LookupGrant("dev-1", "exec-1")
	assert.ErrorIs(t, err, ErrGrantConsumed)
}

func TestNewScriptExecution_CarriesDeclaredTimeout(t *testing.T) {
	qe := newScriptExecution(scriptExecutionSpec{
		executionID: "e1", runID: "run", jobID: "job", tenantID: "t", scriptRef: "s1",
		shell: scriptmodule.ShellBash, timeout: 90 * time.Second,
	})
	assert.Equal(t, 90*time.Second, qe.Timeout)
}
