// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// An apply goes on when its client is disconnected. The client that replaces it on
// the same host waits for that apply; the client of another steward does not.
func TestConfigApply_NextClientOfTheHostWaitsForTheApplyInProgress(t *testing.T) {
	// It waits beside the other parallel tests of the package.
	t.Parallel()
	newClient := func(dir string) *TransportClient {
		c, err := NewTransportClient(&TransportConfig{
			ControllerURL: "127.0.0.1:1", CertStoreDir: dir, Logger: logging.NewNoopLogger(),
		})
		require.NoError(t, err)
		return c
	}
	dir := t.TempDir()
	first, next, other := newClient(dir), newClient(dir), newClient(t.TempDir())

	require.NoError(t, first.lockConfigApply())
	require.NoError(t, first.Disconnect(context.Background()))

	require.NoError(t, other.lockConfigApply())
	other.configApplyMu.Unlock()

	waits := next.awaitConfigApplyWait()
	locked := make(chan error, 1)
	go func() { locked <- next.lockConfigApply() }()
	awaitClosed(t, waits, "the wait of the next client")
	require.Empty(t, locked, "the next client applies beside the one in progress")

	first.configApplyMu.Unlock()
	require.NoError(t, awaitResult(t, locked, "the wait of the next client"))
	next.configApplyMu.Unlock()
}
