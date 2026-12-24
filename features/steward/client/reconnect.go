// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"time"
)

// runWithReconnect calls run until it returns nil or the caller stops (ctx ends
// or stop is closed), and waits emitterBackoff between two calls. failed handles
// an error of run: it gets the number of failures in a row before this one and
// returns the number that decides the wait.
func runWithReconnect(ctx context.Context, stop <-chan struct{}, run func() error, failed func(err error, attempt int) int) {
	attempt := 0
	for !stopped(ctx, stop) {
		err := run()
		if err == nil || stopped(ctx, stop) {
			return
		}
		attempt = failed(err, attempt)
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-time.After(emitterBackoff(attempt)):
		}
		attempt++
	}
}
