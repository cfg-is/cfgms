// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlstore

import (
	"sync/atomic"
	"time"
)

// PurgeDue reports whether a best-effort purge throttled by last and interval may run at
// now (unix seconds), and claims the slot when it may: the compare-and-swap on last lets
// one caller win each interval. last holds the unix time of the previous purge, zero
// before the first one. A zero or negative interval means fallback; an interval shorter
// than a second lets every call run.
func PurgeDue(last *atomic.Int64, interval, fallback time.Duration, now int64) bool {
	if interval <= 0 {
		interval = fallback
	}
	prev := last.Load()
	return now-prev >= int64(interval/time.Second) && last.CompareAndSwap(prev, now)
}
