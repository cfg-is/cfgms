// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// awaitMargin is what testContext leaves of the test binary's deadline, so that a
// wait that never ends fails its test, with its message, before the binary panics.
const awaitMargin = 30 * time.Second

// testContext is bounded by the test binary's own deadline (-timeout) and nothing
// shorter. It is for work the code under test finishes in its own time, where any
// shorter window measures the runner and not the behavior.
func testContext(t *testing.T) context.Context {
	t.Helper()
	deadline, ok := t.Deadline()
	if !ok {
		return context.Background()
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline.Add(-awaitMargin))
	t.Cleanup(cancel)
	return ctx
}

// await polls cond until it holds, for as long as testContext allows.
func await(t *testing.T, tick time.Duration, cond func() bool, msg string) {
	t.Helper()
	window := 24 * time.Hour
	if deadline, ok := testContext(t).Deadline(); ok {
		window = time.Until(deadline)
	}
	require.Eventually(t, cond, window, tick, msg)
}
